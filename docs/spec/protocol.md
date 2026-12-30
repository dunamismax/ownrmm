# Agent protocol v1

How an OwnRMM agent talks to the server: enrollment, the authenticated channel, every message on it, the limits on each, and the release manifest an agent accepts updates from. `ownrmm-proto` (`P0.5`) is built from this document, then the server's agent channel (`P1.3`, `P1.4`) and the agent (`P1.5`).

**Status:** written 2026-12-10 for `P0.4`. `ownrmm-proto` implements the wire types and checks, `ownrmm-server` (`P1.3`, `P1.4`) and `ownrmm-agent-core` (`P1.5`) the two peers. PR-145 to PR-152 were added on 2026-12-12 and read independently on 2026-12-13 (`P1.2r`). The frames they needed, the job's states on the server, the order of cancellation and the deadlines are PR-153 to PR-158, written and read on 2026-12-13 (`P1.4a`); `ownrmm-proto` holds the frames. The original second pass is done; its corrections are listed [at the end](#second-pass), followed by [what was added after it](#after-the-second-pass), by [the amendments of 2026-12-12 with their reading](#review-amendments--2026-12-12), by [the job contract with its reading](#the-job-contract--2026-12-13-p14a), by [the tenant lifecycle and enrollment contracts](#tenant-lifecycle-and-enrollment-contracts--2026-12-14-p13a) (`P1.3a`, PR-159 to PR-162), and by [the inventory contract](#inventory--2026-12-14-p16a) (`P1.6a`, PR-163 to PR-167, paired with [inventory.md](inventory.md)).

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

Contents: [1. Roles and words](#1-roles-and-words) · [2. Transport](#2-transport) · [3. Encoding](#3-encoding) · [4. Signatures](#4-signatures) · [5. Enrollment](#5-enrollment) · [6. The channel and its handshake](#6-the-channel-and-its-handshake) · [7. Frames](#7-frames) · [8. Liveness](#8-liveness) · [9. Capabilities](#9-capabilities) · [10. Jobs](#10-jobs) · [11. Output](#11-output) · [12. Policy delivery](#12-policy-delivery) · [13. Updates and the release manifest](#13-updates-and-the-release-manifest) · [14. Reconnection](#14-reconnection) · [15. Revocation](#15-revocation) · [16. Limits](#16-limits) · [17. Errors and close codes](#17-errors-and-close-codes) · [18. Versions and compatibility](#18-versions-and-compatibility) · [19. Reserved for later phases](#19-reserved-for-later-phases) · [Second pass](#second-pass) · [After the second pass](#after-the-second-pass) · [Review amendments](#review-amendments--2026-12-12) · [The job contract](#the-job-contract--2026-12-13-p14a) · [Tenant lifecycle and enrollment contracts](#tenant-lifecycle-and-enrollment-contracts--2026-12-14-p13a) · [Inventory](#inventory--2026-12-14-p16a) · [Policy documents](#policy-documents--2026-12-16-p21a) · [Policy reports and delivery](#policy-reports-and-delivery--2026-12-16-p24a) · [Event log monitoring](#event-log-monitoring--2026-12-21-p26c) · [Agent uninstall](#agent-uninstall--2026-12-21-p26f) · [The interactive terminal](#the-interactive-terminal--2026-12-22-p43a) · [Signed intent](#signed-intent--2026-12-23-p46a)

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
- **PR-12.** A receiver ignores an object member it does not know, except in an envelope (PR-23). A member it knows but whose value has the wrong type, is out of range or is an enumeration value it does not know makes that one message invalid ([PR-57](#7-frames)); it does not close the connection. Where the message is a `job.offer` whose `job_id` can be read, the answer is the `job.ack` of PR-74 with `unsupported` or `invalid`, not an `error` frame, so the server learns which job was refused. Nor does the tolerance apply to a payload of signed-script mode (SI-19), or to the removed backup members named in PR-261.
- **PR-13.** Arbitrary bytes (keys, signatures, nonces, script output, an enveloped payload) are base64url without padding. A decoder refuses padding, characters outside the alphabet, and a final character whose unused bits are not zero, so every byte string has exactly one encoding.
- **PR-14.** A SHA-256 digest is 64 lowercase hexadecimal characters. Member names that hold one end in `sha256`.
- **PR-15.** A point in time is an integer count of milliseconds since 1970-01-01T00:00:00Z, in a member whose name ends in `_ms`. A duration is an integer in a member whose name ends in `_s` (seconds) or `_ms`. No protocol value is a formatted date or a local time.
- **PR-16.** An identifier (`device_id`, `job_id`, `session_id`) is a UUID as 36 lowercase characters with hyphens. The server creates every identifier of this protocol except the agent's random `journal_id` (PR-137); the agent treats one as an opaque string of that form. The console's `request_id` (PR-158) has the same form and never reaches an agent.
- **PR-17.** A version of the agent is `MAJOR.MINOR.PATCH`: three decimal integers from 0 to 65535 with no leading zero, and nothing else. Versions compare numerically, field by field.
- **PR-18.** A decoder checks the size of the whole message against its limit ([section 16](#16-limits)) before parsing it, refuses nesting deeper than 16 levels, and checks every string and array against the limit stated for its member after parsing. A decoder returns a typed error for every refusal and never panics, whatever bytes it is given.

Why JSON: it carries its own structure, so an old agent can skip what a newer server adds (PR-12); the wire limit is checked before parsing (measure decoded heap separately, including many tiny members and concurrent parses), and the same types serve the operator API and its generated TypeScript. Script output is the only bulk data, it is capped at 256 KiB a run (Q-11), and base64url costs it one third in size.

## 4. Signatures

- **PR-19.** Every signature in OwnRMM is pure Ed25519 (RFC 8032, section 5.1). A public key is 32 bytes and a signature is 64 bytes.
- **PR-20.** Verification is strict. A verifier requires `S` to be below the group order, as RFC 8032 section 5.1.7 does, and beyond the RFC it refuses a public key or an `R` that is a small-order point, and a public key or an `R` whose 32 bytes are not the canonical encoding of the point they decode to (encoding the decoded point again must give the same bytes). The equation checked is the one without the cofactor, `[S]B = R + [k]A`. The RFC allows an implementation either equation, and the two disagree on some signatures; fixing one means every implementation of this spec accepts or refuses a signature alike, and one point has one public key.
- **PR-21.** A signature is never made over bare data. The signed message is `purpose || 0x00 || payload`: the purpose string's ASCII bytes, one zero byte, then the payload bytes. A purpose is 1 to 64 characters from `a-z`, `0-9`, `.` and `-`. The one exception in form is `release-files`: a signature as OpenSSH writes it, in which the purpose stands as the namespace (UP-42).
- **PR-22.** The purposes of v1:

  | Purpose | Signed by | Verified by | Payload |
  | --- | --- | --- | --- |
  | `ownrmm.v1.enroll` | the key being enrolled | the server | [PR-31](#5-enrollment) |
  | `ownrmm.v1.handshake` | a device key | the server | [PR-45](#6-the-channel-and-its-handshake) |
  | `ownrmm.v1.release-manifest` | a release key | the agent | [PR-97](#13-updates-and-the-release-manifest) |
  | `ownrmm.v1.release-files` | a release key | a person, with `ssh-keygen` | [UP-42](self-update.md#before-a-release-is-signed): the list of a release's files, in OpenSSH's form and not in an envelope |
  | `ownrmm.v1.script` | an operator's signing key | the agent | [SI-15](signed-intent.md#5-what-an-operator-signs): one run of one script |
  | `ownrmm.v1.withdrawal` | an operator's signing key | the agent | [SI-21](signed-intent.md#5-what-an-operator-signs): takes such a statement back |
  | `ownrmm.v1.protection` | an operator's signing key | the agent | [PF-13, PF-14, PF-23, PF-24](protection-floor.md#5-signed-exceptions): allows less protection or a removal of the agent. The restart of PF-24 is withdrawn (Q-156) |
  | `ownrmm.v1.operator-keys` | a tenant root key | the agent | [SI-11](signed-intent.md#4-the-key-list): the operator keys a tenant trusts |
  | `ownrmm.v1.trust-change` | a tenant root key | the agent | [SI-7](signed-intent.md#3-trust-on-the-pc): a PC leaves signed-script mode or gets another root key |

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
- **PR-26.** A private key is used for one purpose family only: a device key signs `enroll` and `handshake`, a release key signs `release-manifest` and `release-files`, an operator's signing key signs `script`, `withdrawal` and `protection`, a tenant root key signs `operator-keys` and `trust-change`, and no key is ever used for a purpose of another family.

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
- **PR-133.** *The token on the machine.* For a fresh enrollment the agent durably saves one new key pair and the pending enrollment before sending. After a lost response or crash without a stored `device_id` it retries the same token with that same key (PR-35). A replacement token starts a new attempt with a new key. Never reuse the pending key with a different token. When a new attempt starts, the agent erases the abandoned pending private key; if the earlier attempt had committed on the server, its device stays there as one that never connected, for an operator to revoke. An agent that holds a `device_id` it has not been told is revoked does not enroll, whatever token it is given. The agent erases the token from its configuration as soon as it has stored a `device_id` or received `403`, and never writes it to a log. An agent that the server no longer knows, because the database was restored to before its enrollment ([threat-model.md](threat-model.md#6-what-remains), item 12), is in that position: its handshake ends in `4401`, it has not been told it is revoked, and a new token alone does not make it enroll. It returns only by a deliberate local reset by an administrator of the machine, which discards the `device_id` and the key and then enrolls as a new device. The owner decided on 2026-12-13 that a token is not enough there (Q-55 in `docs/decisions.md`).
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
- **PR-53.** The agent takes the server's time from `welcome`, refreshes it from every `heartbeat.ack` (never backward within one connection, PR-146), and measures the time since with a clock that the user cannot set and that keeps counting while the machine sleeps. Where the platform has no such clock, the agent discards its estimate when the machine resumes. Every decision that compares against a server time (PR-74, PR-78, PR-81) uses this estimate and never the machine's wall clock. An agent with no estimate makes no such decision: it waits for its next `welcome`. In signed-script mode the wall clock may also refuse what an operator signed, compared with a time the signer stated and never with a server time (SI-23).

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
  | `job.start_request` | agent → server | ask for a job's one start grant (PR-153). Feature `job.start-grant` |
  | `job.start_grant` | server → agent | the grant (PR-153). Feature `job.start-grant` |
  | `job.start_refusal` | server → agent | the job must not start (PR-154). Feature `job.start-grant` |
  | `inventory.chunk` | agent → server | one bounded chunk of an inventory section (PR-163). Feature `inventory.v1` |
  | `inventory.daily_services` | agent → server | scheduled services chunk zero (PR-163). Features `inventory.v1` and `inventory.daily-services.v1` |
  | `inventory.ack` | server → agent | acknowledgment of a chunk or completed section (PR-164). Feature `inventory.v1` |
  | `policy.set` | server → agent | the device's compiled policy ([section 12](#12-policy-delivery)) |
  | `policy.ack` | agent → server | reply to `policy.set` |
  | `policy.report` | agent → server | compliance and observation report for one family (PR-173). Feature `policy.report.v1` |
  | `policy.report_ack` | server → agent | acknowledgment of a policy report (PR-174). Feature `policy.report.v1` |
  | `event_log.report` | agent → server | bounded event-log match checkpoint for configured watch rules (PR-178). Feature `event-log.v1` |
  | `event_log.report_ack` | server → agent | acknowledgment of an event-log report (PR-179). Feature `event-log.v1` |
  | `agent.uninstall` | server → agent | operator-initiated remote uninstall command (PR-183). Feature `uninstall.v1` |
  | `agent.uninstall_report` | agent → server | final authenticated frame reporting removal before key erasure (PR-184). Feature `uninstall.v1` |
  | `agent.uninstall_ack` | server → agent | durable server receipt confirming recorded agent removal (PR-185). Feature `uninstall.v1` |
  | `remote_access.report` | agent → server | bounded running-process basenames and RustDesk relay observation (PR-188). Feature `remote-access.v1` |
  | `remote_access.report_ack` | server → agent | acknowledgment of a remote-access observation report (PR-189). Feature `remote-access.v1` |
  | `patch.report` | agent → server | what the last scan for updates found, and what the agent does about it (PR-192). Feature `patch.v1` |
  | `patch.report_ack` | server → agent | acknowledgment of a patch report (PR-193). Feature `patch.v1` |
  | `backup.report` | agent → server | what became of the backup jobs on the PC (PR-261). Feature `backup.v2` |
  | `backup.report_ack` | server → agent | the answer to it (PR-262). Feature `backup.v2` |
  | `terminal.open` | server → agent | start one interactive shell (PR-197). Feature `terminal.v1` |
  | `terminal.opened`, `terminal.refused` | agent → server | the answer to it (PR-197). Feature `terminal.v1` |
  | `terminal.input`, `terminal.resize`, `terminal.lease`, `terminal.close` | server → agent | what the operator typed, a new size, the authority's new end, and the end (PR-198). Feature `terminal.v1` |
  | `terminal.output` | agent → server | what the shell printed, and how much input it took (PR-198). Feature `terminal.v1` |
  | `terminal.closed` | agent → server | the last frame about a terminal (PR-199). Feature `terminal.v1` |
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

- **PR-66.** Everything in `hello`, and in every other frame from an agent, is written by whoever controls that machine. The server stores and shows it as text and decides nothing about tenancy, identity or permission from it. The name is stored again whenever it has changed (since `P4.6b2`), because an operator signs for the name that a PC has now (SI-31).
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

  An agent on macOS or Linux reports each Windows capability as unavailable with a `detail`. Only development builds run there: no macOS or Linux agent is planned (D-9, Q-138).
- **PR-68.** The server ignores a capability name it does not know. It treats a capability an agent did not report as unavailable.
- **PR-69.** The agent sends `hello` again when anything in it changes (an operating-system upgrade, a renamed machine), at most once a minute.

## 10. Jobs

A job is one thing the server asks one device to do. In v1 the only kind is `script`. The rule that shapes everything here: **a job runs at most once** (`P1.4`).

- **PR-70.** `job.offer`, at most 1 MiB:

  | Member | Value |
  | --- | --- |
  | `job_id` | the job |
  | `kind` | `script` |
  | `created_ms`, `expires_ms` | server times. `expires_ms` is after `created_ms` and at most 2,592,000,000 ms (30 days) after it (PR-146) |
  | `timeout_s` | 1 to 86,400 |
  | `output_cap_bytes` | 0 to 262,144; default 262,144 (Q-11) |
  | `script` | see PR-71 |
  | `reminder` | `true` in a reminder (PR-136), which carries no `script` |
  | `received` | in a reminder only: how many output bytes the server has stored for this job |
  | `statement`, `salt` | with a signed job only, and never in a reminder: PR-203 |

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
- **PR-135.** *Windows.* Windows gives a child process one command-line string, not a list, and no quoting is safe for every interpreter: `cmd` gives meaning to `&`, `|`, `%` and `^` after any quoting. On Windows, therefore, an offer for `powershell` or `cmd` with a non-empty `args` is `invalid`, and those scripts receive their parameters through `env` alone. The command line the agent builds holds only the interpreter's fixed options and the path of the script file, which the agent chooses and which contains no character taken from a frame. Two `env` names that differ only in case are `invalid` on Windows. For `powershell` the staged `.ps1` file is written as UTF-8 with a byte-order mark (`EF BB BF`), which Windows PowerShell 5.1 needs in order to read it as UTF-8. Settled in `P1.6g`: for `cmd` the staged `.cmd` file is written as UTF-8 without a byte-order mark (because `cmd.exe` treats a leading BOM as part of the first command token) with CRLF (`\r\n`) line endings; both interpreters receive Unicode `env` values via `CREATE_UNICODE_ENVIRONMENT` (UTF-16) and run in a hidden console (`CREATE_NO_WINDOW`) whose default stdout/stderr code page is the system OEM code page unless the script selects UTF-8 (for example `[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)` in PowerShell or `chcp 65001` in `cmd`).
- **PR-138.** *Which program runs.* Each `interpreter` names a fixed list of absolute paths for each operating system, written in this rule; the agent never searches `PATH` for one. On Windows: `powershell` is `WindowsPowerShell\v1.0\powershell.exe` and `cmd` is `cmd.exe`, each under the system directory that Windows itself reports, not one read from the environment. There are no lists for macOS and Linux, because no agent for them is planned (Q-138). The agent uses the first path that exists and that no account but the system's own can write, the file and every directory above it; otherwise the job is `unsupported`. The child starts in a directory made for that job, with a fixed base environment that the agent builds, to which `env` is added. The script file is readable by the service account alone and is removed when the job reaches a final state, and at agent start for any job left behind.
- **PR-144.** *Secret parameters.* A script may declare any of its parameters as secret (Q-29). This rule is what "secret" means on the wire, on the server and on the agent. `secret_env` is part of v1 itself, not a feature of PR-122: every agent reads it.
  1. *Where it travels.* A secret parameter travels only as a member of `env`, and the offer names it in `secret_env`. It never travels in `args`, in `stdin` or in `body`. A process's arguments are the part of it that other accounts on a machine can most widely read: Linux documents `/proc/<pid>/cmdline` with no access check, and guards `/proc/<pid>/environ` with a ptrace access check (Linux man-pages 6.19, proc_pid_cmdline(5) and proc_pid_environ(5), read 2026-12-10). On Windows `args` is already empty for `powershell` and `cmd` (PR-135).
  2. *Its form.* `secret_env` holds at most 64 names in ascending order of their bytes, each the name of a member of `env`, compared byte for byte. A name that `env` does not hold, a name twice, or names out of order make the offer `invalid` (PR-74). An empty `secret_env` means the same as an absent one, and the server omits it when it is empty. A reminder (PR-136) carries no `script` and so no `secret_env`.
  3. *The server.* The server keeps a secret parameter's value encrypted, as a secret that must be read back (TM-50), and sends it only in the job's full offer: never in a log, an `error` message, an operator API response or any other frame. It erases the value in the transaction that records the first of these: the job is acknowledged (PR-75); a `job.status`, `job.output` or `job.result` is accepted for it (an agent whose `job.ack` was lost can send these first, PR-83); or the job reaches a final state of PR-139. `busy` and `journal_full` erase nothing, because the full offer is sent again. Expiry is a recorded event, not something worked out when the job is next read: the server records `expired` and erases within 5 minutes of `expires_ms`, whether or not the device is connected. An acknowledged job is never offered in full again (PR-136), so nothing still needs the value.
  4. *The agent.* The agent never writes the value of any member of `args`, `env` or `stdin`, declared secret or not, to its log, to its journal, or to any frame it sends. An accepted job can wait for a running one (PR-76) or for a restart (PR-78), so the agent writes the offer's `args`, `env` and `stdin` to one file in the job's directory (PR-138), and that write is durable before the journal write of PR-74, rule 4. It deletes that file as soon as the process is created, or when the job reaches a final state without starting, and at agent start for any job that is not `accepted` in the journal. An `accepted` job whose file is missing or cannot be read never starts: its outcome is `failed_to_start`. A secret value therefore exists on the agent only in that file and in the child's environment. The job's directory itself lives until `job.result_ack`, because the output spool is in it (PR-85).
  5. *The audit log.* Every audit entry about the job records each member of `secret_env` by its name, with no value, and with no hash or signature computed over bytes that include the value (TM-50). Every other parameter is recorded as D-15 says.
  6. *Schedules.* In v1 only a job that an operator starts directly may carry a secret parameter. A schedule or a triggered remediation would have to keep the value between runs, which item 3 forbids; the server refuses one whose script declares a secret parameter, required or not (Q-39, decided for 1.0). `P2.7a` keeps this in two places: the statement that saves a rule, and a constraint on the job's row ([multi-tenancy.md](multi-tenancy.md#rules-and-their-occurrences--2026-12-22-p27a), MT-151).
  7. *What the rule cannot cover.* A script that prints a secret puts it in its own output, which is stored up to the cap and hashed (PR-129), and an interpreter that echoes its commands, or logging that the endpoint itself is set to do, can record an expanded value without the script asking. Settled in `P1.6g` for Windows: `powershell.exe` is started with `-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "<script>.ps1"` (avoiding user/machine profiles and interactive prompts; host-configured PowerShell Script Block Logging or Transcription remains outside agent control) and `cmd.exe` is started with `/d /q /s /c ""<script>.cmd""` (`/d` disables registry `AutoRun`, `/q` turns command echo off so expanded `%SECRET%` values are not echoed to output). The console says so where a script is written (threat model, section 6, item 7). A backup taken while a job waits holds the encrypted value for as long as the backup is kept; the key that decrypts it is not in the database, and a restored server must quarantine and reconcile those jobs and erase delivered or uncertain values before dispatch resumes (PR-148, TM-53).
- **PR-73.** The agent keeps a **journal** of jobs it has accepted: for each, the `job_id`, its state (`accepted`, `running`, or a final state of PR-77), its `expires_ms`, and its result once there is one. The journal is written atomically (AGENTS.md, section 8) and holds at most 4,096 entries.
- **PR-137.** A journal has a `journal_id`, a random identifier made when the journal is created, and the agent reports it in `hello`. A journal that cannot be read is never treated as empty: the agent makes a new journal with a new `journal_id`. When the `journal_id` a device reports differs from the last one the server saw for it, the agent no longer knows what it ran, so the server makes every job of that device that was offered and has no result `lost` (PR-139) and offers none of them again. An older copy may still have the same identifier. PR-147 covers this case.
- **PR-74.** On `job.offer` the agent answers with one `job.ack`, by the first rule that applies:
  1. *Known.* The `job_id` is in the journal: `{"job_id", "accepted": true, "duplicate": true, "state": ...}`. The agent does not start it again, whatever its state.
  2. *Reminder.* The offer is a reminder (PR-136) and the `job_id` is not in the journal: `{"job_id", "accepted": false, "reason": "unknown"}`. The agent never starts a job from a reminder.
  3. *Refused.* `{"job_id", "accepted": false, "reason": ...}` with `reason` one of: `expired` (the PR-53 estimate is at or past `expires_ms`), `unsupported` (the kind or interpreter is not available on this machine, or the connection does not carry the start grant, PR-149), `invalid` (a limit of PR-70, PR-71 or PR-135 is broken, an `env` name is one that PR-150 reserves, `secret_env` breaks PR-144, `body_sha256` is not the hash of `body`, `expires_ms` is not after `created_ms` or is more than 30 days after it, or `expires_ms` is more than 30 days and 60 seconds after the server's time, PR-146), `busy` (PR-76), or `journal_full`. Where more than one applies, a reason that ends the job (`expired`, `unsupported`, `invalid`) is given before one that leaves it queued (`busy`, `journal_full`); among the three that end it, the agent gives whichever it finds first, and the job ends either way. A refused job is not written to the journal. In signed-script mode two more reasons say that the check of the signature refused it, `unauthorized` and `not_ready`: PR-204.
  4. *Accepted.* The agent writes the job to the journal as `accepted`, and only after that write is durable sends `{"job_id", "accepted": true}`. PR-147 must also allow the start.
- **PR-75.** A job is *acknowledged* when the server has recorded a `job.ack` for it with `accepted: true`, or accepted its first status, output or result (PR-144) or its request for a start grant (PR-147); a refusal with `busy`, `journal_full` or `not_ready` does not acknowledge it. The server sends a full offer only for an eligible unacknowledged job (PR-145 to PR-148), and sends it again after every reconnect until the job is acknowledged or a result for it is stored. Because of rule 1 of PR-74, an offer that is repeated because the first `job.ack` was lost cannot start the job twice.
- **PR-136.** *Reminders.* For a job that the agent has acknowledged and that has no final state (PR-77, PR-139), and for a job that PR-148 still has to resolve (one cancelled after it was sent, or one ended by a restore), the server sends after each `hello` a **reminder**: a `job.offer` with `job_id`, `expires_ms`, `reminder: true` and `received`, and no `script`. The agent answers from its journal (PR-74, rule 1) and continues the job's output and result; if its journal entry is already final it sends the `job.result` again (PR-148). If the job is not in its journal it answers `unknown` (rule 2) and the server makes the job `lost`, or leaves it as it is if it already has a final state. A full script is thus sent only for a job nobody has acknowledged, and a reminder never authorizes a start.
- **PR-76.** The agent holds at most 4 jobs that are accepted and not final, runs at most 2 of them at once and queues the rest; a job whose start it has asked for holds one of those two places until its attempt is spent (PR-153); it answers `busy` to an offer beyond that, whatever the server believes. The server offers no more than 4 to one device, and after a `busy` it offers the job again when a result arrives from that device or after 5 minutes.
- **PR-77.** A job's states on the agent: `accepted` → `running` → one final state:

  | Final state | Meaning |
  | --- | --- |
  | `finished` | the process exited; `exit_code` says how |
  | `timed_out` | it ran past `timeout_s`; the agent ended its whole process tree |
  | `cancelled` | the server withdrew it: it sent `job.cancel`, closed with `4403` (PR-112), or refused its start as `cancelled` or `ended` (PR-154) |
  | `failed_to_start` | the interpreter could not be started |
  | `interrupted` | the agent or the machine stopped while it ran, or its one start grant is spent and this journal cannot say what became of it (PR-154). Nobody knows how far it got |
  | `expired` | it was accepted, and `expires_ms` was reached before it could start (PR-78), or the server refused its start as `expired` (PR-154) |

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
  | `check` | in signed-script mode only: why the check of the signature ended the job (PR-205) |

- **PR-80.** The server stores the result, writes the audit entry in the same transaction, and answers `job.result_ack` `{"job_id"}`. The agent keeps the result in its offline cache until it has that answer, and sends it again after every reconnect until then. A `job.result` for a job that is not this device's, whether the job exists or not, and one for a job that already holds a result from the agent, gets the same `job.result_ack` and changes nothing; the first of these also counts against the `error` limit of section 16. An agent can thus always clear its cache, and learns nothing about any job but its own.
- **PR-81.** The agent removes a journal entry only when both are true: its result has been acknowledged, and the server's time has reached its `expires_ms` (PR-146). Until then a repeated offer finds it (PR-74, rule 1; PR-231, item 7, for an end that could not be written), even one from a server that was restored from an older backup. A journal that is full refuses new jobs with `journal_full`; it never forgets an entry to make room. The server therefore gives a job no longer a life than it needs (a scheduled job's expiry is its next run at most, `P2.7`), and raises an alert on `journal_full`.
- **PR-82.** `job.cancel` `{"job_id"}`: the agent ends the job's whole process tree if it is running, or marks it so it never starts, and reports `cancelled`. Cancelling a job that is final or unknown changes nothing. A cancel that could not be delivered is sent again after the device's next `hello`, before any reminder, for every cancelled job that has no result and that PR-148 has not yet resolved. What the server records when an operator cancels, and what each side does when a cancel meets a grant, an expiry or a result, is PR-156.
- **PR-83.** After a reconnect the agent is the authority on what ran. For a job the server holds as offered, `lost`, `expired` or cancelled after offer (PR-148), and never for a job that already holds a result from the agent, the server takes a final state in a `job.ack` marked `duplicate`, and a `job.result`, over its own record, and writes an audit entry that says the agent's account replaced the server's. It never applies them to any other job. A `job.ack` marked `duplicate` whose state is `accepted` or `running` only tells the server what the agent holds: it acknowledges a job that was `sent` (PR-75) and changes nothing else. It never moves a job out of a final state or backward among the states of PR-155, never removes a recorded cancellation, and never resolves a cancel (PR-148).
- **PR-84.** A job for which no start grant is recorded when `expires_ms` is reached becomes `expired` on the server, acknowledged or not, and is not offered again: without a grant it has not started and now never will (PR-153, PR-156). A job with a recorded grant stays open until its result arrives, or until PR-139 ends it.
- **PR-139.** *The server's side of a job.* Beyond the agent's states, the server gives a job one of these final states of its own:

  | State | When |
  | --- | --- |
  | `expired` | no start grant was recorded for it before `expires_ms` (PR-84), or the agent answered `expired` |
  | `refused` | the agent answered `unsupported` or `invalid`; the reason is kept |
  | `lost` | it was offered and has no result, and: the device's `journal_id` changed (PR-137); or the agent answered a reminder with `unknown`; or 30 days have passed since `expires_ms`. Also every job with neither a result nor a final state in a database the instance was restored from, offered or not (PR-148) |
  | `revoked` | the device was revoked while the job had no result: the revoking transaction ends every such job of the device (PR-110) |
  | `cancelled` | an operator cancelled it before a start grant was recorded (PR-156). Stop full offers immediately. Only a never-offered job is certainly absent on the device. Apply PR-148 to any sent offer |

  `busy` and `journal_full` end nothing: the job stays queued (PR-76). No job is left without a final state for ever, and a job in one of these states no longer counts against the device's four. Every state the server keeps, and what moves a job from one to the next, is PR-155.
- **PR-128.** The server accepts a `job.ack`, `job.status`, `job.output` or `job.start_request` only for a job it offered to this device, and answers any other with `error` and code `not_allowed`, the same whether that job exists or not. `job.result` is answered as PR-80 says. A device can therefore not report on, add output to, or learn of another device's job, in its own tenant or any other.

### The start grant and the job's states

Written on 2026-12-13 (`P1.4a`) from PR-145 to PR-149, which say what these rules must achieve. [The last section](#the-job-contract--2026-12-13-p14a) lists what they decided, what each pairing of an old and a new peer does, and what their reading changed.

- **PR-153.** *The start grant (PR-147).* The feature `job.start-grant` carries three frames: `job.start_request`, `job.start_grant` and `job.start_refusal`. On a connection where both sides announced it, an agent creates a job's process only as this rule says. On any other connection no full offer is sent or accepted (PR-149), so no job's process is created at all.
  1. *The attempt.* An agent makes a job's **attempt** when it could start the job at once: the job is `accepted` in its journal, one of its two running places is free (PR-76), its connection is authenticated with `hello` sent and carries the feature, and it has an estimate of the server's time (PR-53) that is before the job's `expires_ms`. The attempt is a nonce of 32 bytes from a cryptographic random source. One job has at most one attempt in one agent process. The nonce lives in that process's memory and nowhere else: it is never written to the journal, a file or a log, and a new process cannot recover it. The attempt holds its running place until it is spent or discarded, and a job with an attempt counts as running for PR-130, so no update is installed between a grant and its process.
  2. *The request.* `job.start_request`, agent → server:

     | Member | Value |
     | --- | --- |
     | `job_id` | the job |
     | `nonce` | the attempt's nonce, base64url: exactly 32 bytes |

     The attempt is then **bound** to that request: to the connection it was sent on and to the request's `seq`. The agent notes when it sent the request, on the clock of PR-53.
  3. *The server's answer.* In one transaction the server takes the tenant's row, the device's row and the job's row, in that order (MT-95), and judges the request by PR-154. If nothing there refuses it and no grant is recorded for the job, the server records the grant on the job: the SHA-256 of the nonce's 32 bytes, and the time. In the same transaction it records the job as acknowledged if it was not (PR-75) and erases its sealed value (PR-144, item 3). Only after that transaction has committed does it send `job.start_grant`, server → agent, with `re` set to the request's `seq`:

     | Member | Value |
     | --- | --- |
     | `job_id` | the job |
     | `nonce` | the request's nonce, unchanged |

     If a grant is already recorded under this same nonce, and nothing of PR-154 refuses the request, the server records nothing new and sends the same `job.start_grant` again, in answer to this request. A job therefore has one grant record for as long as it exists, and it is made once. An offer, a reminder, or a request under any other nonce never makes a second one. The server stores the hash and never the nonce: it only ever compares it.
  4. *Before the process is created.* The agent makes the check below twice. It makes it when it reads a `job.start_grant`, and if any part fails it does nothing more with that frame. If all of it holds, it writes `running` to the journal and waits for that write to be durable (PR-141), unless the journal already says so. Then it makes the check again, and between that second check and the process it awaits nothing. The check:
     - the job's attempt exists and its nonce is not spent;
     - the grant's `job_id` and `nonce` are the attempt's, the grant arrived on the connection the attempt is bound to, and its `re` is the `seq` of the request the attempt is bound to;
     - that connection is open and alive by PR-62;
     - less than 30 seconds have passed, on the clock of PR-53, since that request was sent, and the clock does not place the request in the future;
     - the agent has an estimate of the server's time, and it is before `expires_ms` (PR-146).

     If all of it holds the second time, the agent spends the nonce and then creates the process, and sends `job.status`. A spent nonce is never used again, whatever becomes of the process. If any part fails the second time, because the connection closed or time ran out while the journal was written, the agent creates no process, and the attempt lives on unbound (item 5) unless the job has ended. The journal then says `running` for a job that has no process yet. PR-141 already covers an agent that stops in that state: the job is `interrupted`. An agent that is still running holds the job as waiting for its start, answers an offer or a reminder of it with `duplicate` and the journal's `running` (PR-74, rule 1), sends no `job.status` until a process exists, and gives its result a `started_ms` only if one ever did.
  5. *Asking again.* An attempt loses its binding and keeps its nonce when the connection it is bound to closes or is found dead (PR-62), when 30 seconds pass with no answer to its request, and when the second check of item 4 fails. A frame that fails the first check changes nothing: it is an answer to an older request, and the answer to the newer one is still to come. The agent then sends `job.start_request` again with the same nonce: on the same connection if that is still alive, or on the next one once it has sent `hello` there, and only while it could still start the job at once (item 1, with the attempt's own running place counted as free). It sends at most one request for one job in 30 seconds on one connection. Each request binds the attempt anew, so an answer to an earlier request, or one read from an earlier connection, fails the check of item 4 and starts nothing. Because the server answers the same nonce with the same grant, asking again never makes a second grant, across a reconnect or a restart of the server.
  6. *An attempt that ends without a start.* The agent discards the nonce, so that no later frame can use it, when the job is cancelled (PR-156), when its estimate reaches the job's `expires_ms`, when the server refuses the start (PR-154), and on `4403` (PR-112). An `accepted` job is `expired` as soon as the agent's estimate reaches its `expires_ms`, whether it has an attempt or is still waiting for a running place: the agent records it then and sends the result, and does not wait for a start to find it out (PR-78). An agent process that stops takes its attempts with it: the next process holds the job as its journal says and, if that is `accepted`, makes a new attempt with a new nonce.
  7. *What a grant is not.* It is not an envelope and nothing in it is signed (PR-147). It authorizes nothing by itself: an agent that reads a `job.start_grant` for a job with no attempt, or one that fails the first check of item 4, does nothing with it and sends no `error`. It says nothing about what the job is: the job is what the agent journalled from the full offer, and no member of a grant changes it.
- **PR-154.** *A refused start.* `job.start_refusal`, server → agent, with `re` set to the request's `seq`: `{"job_id", "reason"}`. The server answers a `job.start_request` with it for the first of these reasons that applies, judged under the locks of PR-153, item 3:

  | Reason | When | The job's outcome on the agent |
  | --- | --- | --- |
  | `already_granted` | a grant is recorded for the job under another nonce; or the server has seen the job start, under any nonce: it accepted a `job.status` or a `job.output` for it, or holds a result of it whose `started_ms` is not `null`. A `job.ack` marked `duplicate` with the state `running` is not such a sight: it is the journal's word, written before the process (PR-153, item 4) | `interrupted` |
  | `cancelled` | a cancellation is recorded for the job (PR-156) | `cancelled` |
  | `expired` | the server's clock is at or past the job's `expires_ms`, or the job is `expired` | `expired` |
  | `ended` | the job has any other final state (PR-139), or holds a result | `cancelled` |

  - *The agent.* It acts on a `job.start_refusal` only while the job has an attempt whose nonce is not spent, and otherwise does nothing with it: a refusal that answers an older request, read after a later request was granted and the process created, ends nothing. A refusal needs no other tie to the request it answers, because every reason is a fact about the job that does not pass. The agent then never starts the job. It discards the attempt, records the outcome in the table as the job's final state, deletes the job's parameter file (PR-144, item 4), and sends `job.result` with that state, `started_ms` `null` and `exit_code` `null`. A `job.cancel` or the agent's own estimate that ends the job first decides the state instead (PR-147).
  - *Why `already_granted` is `interrupted`, and why PR-77 gained no state.* The agent that is refused this way holds the job as `accepted` and has created no process for it. Its journal cannot prove that nobody did: the same refusal answers an agent that crashed between the grant and the journal write, where nothing ran, and an agent whose machine was put back to an earlier copy of the same journal after the job had started, where something did (PR-137, PR-147). The agent cannot tell which it is. A state that said "never started" would be false in the second case, so the outcome is the one that already means "nobody knows how far it got". `started_ms` is `null` because this journal recorded no start. In a result that says `interrupted`, a `null` `started_ms` never means that no process existed: the journal holds no start time (PR-73), so an agent that finds a job `running` when it starts (PR-78) has none to give either.
  - *What the server keeps of it.* A refusal changes nothing in the job's record. The agent's `job.result` then does, as PR-83 allows. A result whose `started_ms` is `null` never erases a start the server saw: the job keeps the time of the `job.status` it accepted, and its audit entry records that the result named none.
  - *A request that is neither granted nor refused.* A request for a job that the server never offered to this device, or holds as `queued`, is answered with `error` and `not_allowed` (PR-128); the agent treats that answer, when its `re` names the request the attempt is bound to, as a refusal with the reason `ended`. A request from a device that is revoked, or whose tenant is archived, gets no answer: the connection closes with `4403` (PR-110, MT-97). Any other `error` in answer to a request, and no answer at all, is item 5 of PR-153: the agent asks again and starts nothing meanwhile.
  - *The list is closed.* These four reasons are all this feature has. A reason the agent does not know makes the frame invalid (PR-12), the request then has no answer, and a request with no answer starts nothing. A later reason therefore needs a feature of its own (PR-121), so that a server sends it only to an agent that reads it.
  - *A start the server never granted.* A `job.status`, a `job.output` or a result that says a job started, for a job with no recorded grant, is still the agent's account (PR-83): the server stores it, makes the job `running` if it has no final state, treats it as started for the first row of the table above and as granted for PR-155 and PR-156, and records in the job's audit entry that no grant was recorded.
- **PR-155.** *The server's states of a job (PR-75, PR-139, PR-145).* Before its final state, a job on the server is in one of five states. It moves forward only, except from `sent` back to `queued`.

  | State | What it means | What moves it on |
  | --- | --- | --- |
  | `queued` | the job exists, and the device does not hold it: no full offer of it has been written to a connection, or the last one was answered `busy`, `journal_full` or `not_ready` (PR-204) | the claim that marks it `sent` commits (MT-42), and only then is the full offer written |
  | `sent` | a claim has committed and a full offer was written to a connection of its device, or was about to be, and nothing has acknowledged it. The agent may hold it | `job.ack` with `accepted: true`: `acknowledged`. `busy`, `journal_full` or `not_ready`: back to `queued`. `expired`: `expired`. `unsupported`, `invalid` or `unauthorized`: `refused`. A `job.start_request` that is granted: `granted` |
  | `acknowledged` | PR-75, with no grant recorded. The agent holds it and has not started it | a `job.start_request` that is granted: `granted` |
  | `granted` | a start grant is recorded (PR-153). Whether a process exists is the agent's to say | an accepted `job.status` or `job.output`: `running`. A `job.ack` marked `duplicate` with the state `running` does not move it (PR-83) |
  | `running` | the agent said the process started | a result |

  - From every one of the five, the job goes to a final state by the cancel or the expiry of PR-156 where they apply, by revocation or archive (`revoked`), and by a restore (`lost`, PR-148). From every one but `queued` it also goes there by a `job.result` (PR-80, PR-83) and by the other ways of becoming `lost` (PR-139). The agent does not hold a `queued` job: a result for one changes nothing (PR-148), and a changed `journal_id` does not make it `lost` (PR-137's "offered" means `sent` or later). After a reconnect a `sent` job stays `sent` and is offered in full again (PR-75).
  - A job in `sent`, `acknowledged`, `granted` or `running` holds one of its device's four slots (PR-145). A `queued` job holds one only for the moment it is being offered, and a job in a final state holds none.
  - The server knows that a job's process was never created, without asking the agent, exactly while no grant is recorded for it and it has seen no start (PR-154): in `queued`, `sent` and `acknowledged`. That is what lets a cancel and an expiry end such a job at once (PR-156, PR-84). From `granted` on, only the agent's account ends it, or `lost`.
  - The operator API shows these states and the final ones by these names. `granted` is new with this rule: the `jobs` table gains it, and the columns of the grant record, in the migration of `P1.4c`.
- **PR-156.** *Cancel, grant, expiry and result: which is first (PR-148).* Each of the four is a transaction that holds the job's row exclusively, after the tenant's row and the device's (MT-95, place 12), and so is every other transaction that changes a job's row: the ones that record a `job.ack`, a `job.status` or a `job.output` among them. For one job they therefore commit in an order, and each sees what the ones before it did.
  1. *A cancel before any grant.* The job is `queued`, `sent` or `acknowledged`. The server makes it `cancelled`, which is final, erases its sealed value and writes the audit entry, all in that transaction. The job has not started, because no grant was ever sent for it, and it never will: every later `job.start_request` for it is refused as `cancelled` (PR-154). It stops counting against the device's four at once. If it was `sent` or `acknowledged`, the agent may hold it in its journal, and a `job.cancel` is owed (item 4).
  2. *A cancel after the grant.* The job is `granted` or `running`. The server records the cancellation, with who asked and when, and leaves the state as it is: a process may exist, and only the agent can say what became of it. A `job.cancel` is owed. The job keeps its slot until the cancel is resolved (PR-148) or PR-139 ends it. The console shows three things apart: that a cancel was asked for, whether it has been delivered, and how the job ended.
  3. *A cancel of a job that has a final state or a result* changes nothing, and the operator is told so.
  4. *Delivering it.* The server sends an owed `job.cancel`, and after it the job's reminder, in the step that commits the cancel, if the device is connected (in PR-145's sense), and again after every later `hello` of that device until the cancel is resolved. After a `hello` it writes to the connection, in this order: every owed `job.cancel`; then every reminder (PR-136), among them one for each job whose cancel is not resolved, which is what resolves it (PR-148); then full offers.
  5. *The agent.* On `job.cancel` for a job it holds and has created no process for, the agent discards the attempt if there is one, records `cancelled`, deletes the parameter file (PR-144, item 4) and sends `job.result` with `started_ms` `null`. For a job whose process exists, it ends the whole tree, records `cancelled` and sends the result with the `started_ms` it reported. For a job that is final or not in its journal it does nothing, and the reminder that follows gets the answer of PR-74.
  6. *A grant and a cancel that cross.* The server can commit a grant and then a cancel while the first frame is still on its way, and it need not keep the two frames in the order of their commits. Whichever the agent reads first decides, and both orders are safe. If it reads `job.start_grant` first, the process is created and `job.cancel` ends it. If it reads `job.cancel` first, the attempt is discarded, and the grant that follows finds none and is ignored (PR-153, item 7). Either way the agent's result says `cancelled`, with a `started_ms` if it created the process and `null` if it did not.
  7. *Expiry.* The sweep that records an expiry (PR-84, PR-144) takes the same lock. It finds its jobs by the database's clock (MT-93), and the transaction that ends each one judges again under the job's lock, by the server's clock (PR-146), that `expires_ms` is reached and that no grant is recorded. A job with no grant at `expires_ms` becomes `expired`: a later request for it is refused as `expired`, and a later cancel changes nothing (item 3). A job with a grant is not ended by the sweep. Its agent creates no process at or past `expires_ms` (PR-153, item 4), and a request made again after it is refused as `expired`, so a granted job whose process does not yet exist ends `expired` by the agent's result. If no result ever comes, it is `lost` 30 days after `expires_ms` (PR-139).
  8. *A result.* Once a job holds a result, a cancel changes nothing (item 3) and a request is refused (PR-154). A result that arrives for a job the server has already ended as `cancelled` or `expired` is PR-83's case: it is stored as the agent's account, with its output, and the audit entry says it replaced the server's.
  9. *Revocation and archive.* A revocation holds the device's row exclusively and an archive the tenant's (PR-110, MT-97). Each ends every job of its scope that has no result as `revoked`, granted or not. A grant's transaction holds both of those rows before the job's, so no grant commits beside either: it commits before, and its job is ended as `revoked` with the rest, or it finds the device revoked and answers nothing (PR-154). The agent then follows PR-112.
  10. *A withdrawn approval* (Q-88). Withdrawing the approval of a script's version is a cancel of item 1 for every job made from that version that has no grant yet, asked for by the operator who withdrew it and made in the withdrawal's transaction. A job with a grant is not touched. [multi-tenancy.md](multi-tenancy.md), MT-99, says how its locks are taken; the audit entry is the withdrawal's own, with a count.
- **PR-157.** *Deadlines.* Every limit of time on a job, in one place. Each is judged with `now` as PR-146 defines it for that side, and each denies at equality: at the limit itself, the time is up. Signed-script mode adds the end of a statement and of the key list, judged by three clocks (SI-23), and changes none of these.

  | What | The limit | Who keeps it | Rule |
  | --- | --- | --- | --- |
  | A job's life | from `created_ms` to `expires_ms`, at most 2,592,000,000 ms; expired at `expires_ms` itself | both | PR-70, PR-146 |
  | The life an offer has left, by the agent's estimate | at most 30 days and 60 seconds, or the offer is `invalid` | agent | PR-74, PR-146 |
  | A full offer of an eligible job, with a slot free | within 30 seconds of becoming eligible | server | PR-145 |
  | Offering again after `busy` | when a result arrives from the device, or after 5 minutes | server | PR-76 |
  | Offering again after `journal_full` | after 5 minutes | server | PR-145 |
  | An answer to a `job.start_request` | good for less than 30 seconds from when the request was sent; the journal write of PR-153, item 4, is inside that time | agent | PR-153 |
  | Asking for a start again | when the answer's time is up, or after a reconnect; at most once in 30 seconds for a job on a connection | agent | PR-153 |
  | A recorded grant | as long as the job: it is resumed under the same nonce until the job ends, and never after `expires_ms` | both | PR-153, PR-154 |
  | A script's run | `timeout_s`, from the creation of the process, on the clock of PR-53 | agent | PR-77, PR-146 |
  | An owed `job.cancel` | in the step that commits the cancel; else after the device's next `hello`, before reminders | server | PR-156 |
  | Recording `expired` for a job with no grant | within 5 minutes of `expires_ms` while the server runs, and before any dispatch after it was stopped | server | PR-84, PR-144, PR-146 |
  | A job with a grant and no result | `lost` 30 days after `expires_ms` | server | PR-139 |
  | A journal entry | kept until its result is acknowledged and the server's time has reached `expires_ms` | agent | PR-81 |
- **PR-158.** *One request, one set of jobs (the operator API).* A lost reply to the request that makes a job would otherwise make two jobs when the console tries again, and each would run once. The request that makes jobs therefore carries `request_id`: an identifier in the form of PR-16 that the console makes once, for one decision by an operator to run something, and sends again unchanged whenever it retries that request. The server stores it with every job the request makes. A request whose `request_id` this operator has already used in this tenant makes nothing and writes no audit entry. If it asks for the same thing as the first, it is answered as the first was, with the same jobs. If it asks for anything else, it is refused with `409`. "The same thing" is the same request, member for member as it was sent (the script, the devices it names, the public parameters, the names of the secret ones and every option), apart from the secret values: those are not compared, because the server may hold them no longer and never keeps a hash of one (TM-50). A repeat is judged like any request before any of this (its permission and its step-up), so one that the gate refuses learns nothing, and a repeat can be refused where the first was not: after the version's approval was withdrawn, or once the proof has aged. One operator's changes run one at a time (MT-95), so two copies of a request cannot both find the key unused. The key is remembered for as long as the rows of its jobs are kept. `P1.4c` stores it, and the step that adds the route's types adds it to them.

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
- **PR-93.** The agent decodes `document`, checks its hash against `sha256`, and parses it. If the hash does not match, or the document is not valid, or it names another device, or a family in it has a major schema version the agent does not read, the agent answers `policy.ack` `{"sha256", "accepted": false, "reason": "hash_mismatch" | "invalid" | "unsupported_schema"}` and **keeps the policy it already holds**. A setting or a value it does not know, in a major version it does read, is not a reason to refuse: the agent accepts the document, enforces what it knows and reports the rest as not applicable (MT-61). An agent that holds no policy enforces none: it changes nothing on the machine until it has one. *In signed-script mode* the agent also refuses a policy that is below its protection floor, a known setting with a value it does not know included, and one that refused a policy and holds none holds Defender to the floor (PF-3, PF-4).
- **PR-94.** Otherwise the agent writes the document to its cache atomically, so that a power cut leaves either the old policy or the new one, and then answers `policy.ack` `{"sha256", "accepted": true}`. In signed-script mode the protection floor is written before the policy (PF-7). Enforcement follows on the agent's own schedule.
- **PR-95.** The server sends `policy.set` after `hello` whenever the `policy_sha256` an agent reports, in `hello` or a heartbeat, is not the hash of the policy the server has compiled for it. It compiles each family in a major schema version the agent listed in `policy_schemas`; a family the agent does not list, or lists only below what the server can still write, is left out, and the console shows the device as needing an agent update. It does not send a document the agent refused again until the document or the agent's `hello` has changed (or, in signed-script mode, a signed exception has arrived that it was refused for, PF-18), and it sends one device at most one `policy.set` a minute.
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
  | `retired_keys` | the identifiers of release keys that this release retires: at most 8, in ascending order, none twice, and never the one that signs it. Usually empty, and always there (UP-4) |

  `retired_keys` was added on 2026-12-24 (`P4.5a`), before any release was signed, so `format` stays `1`.

- **PR-98.** A release build of the agent has between one and three release public keys compiled in, and trusts no other key for this purpose. Nothing that arrives over the network, and no file the server can write, adds, removes or replaces one. A development key exists for tests and lab builds; it is compiled in only by a build feature that no release build enables, and CI checks that a release build refuses a manifest signed with it. The set changes only when a verified release is installed; how a key is retired or replaced, and why a retired key stays retired after a rollback, is PR-151.
- **PR-99.** The owner signs manifests with `ownrmm-cli release sign` on a machine that is offline (Q-9). The signing command needs no database and no network. It shows everything that it signs, reads the processor from the program's own header, and refuses a PC on which the agent is. The release key lies in a file under a passphrase, as a tenant's root key does (SI-43), and a file of one kind never opens as another. `ownrmm-cli release check-key` opens a copy of the key and signs nothing.
- **PR-100.** `update.offer`: `{"manifest": <envelope>}`. The agent verifies the envelope (PR-24) against its compiled-in keys and then requires, in order: `format` is `1`; `target_triple` is the triple this agent was built for; `version` is higher than the installed version (an equal or lower one is refused: no downgrade and no reinstall); the installed version is at least `min_version`; `size_bytes` is within the limit; and `retired_keys` does not name the key that signed it. [self-update.md](self-update.md#5-before-the-swap), UP-6, has the whole order, with the checks that need what this PC remembers, and each one's reason.
- **PR-101.** The agent downloads the file from `GET /v1/agent/releases/<sha256>` on the agent origin, under the transport rules of section 2, reading at most `size_bytes` bytes. It installs nothing unless the file's size and SHA-256 match the manifest exactly.
- **PR-102.** The agent reports with `update.status` `{"version", "state", "reason"}`, where `state` is `refused`, `downloading`, `verified`, `installed`, `failed` or `rolled_back`, and `reason` (at most 64 characters) names the check of PR-100 or PR-101 that failed, or why an install did. The reasons are a fixed list, `ownrmm_proto::update`. `installed` is sent when the update is finished, not when the program is in place. How the agent swaps its program and goes back by itself when the new one does not check in healthy is [self-update.md](self-update.md) (R-5).
- **PR-103.** A manifest is public and is not a secret. Its authority is its signature alone: the same manifest is valid from any server, a mirror or a file, and a manifest with any byte changed is refused.
- **PR-130.** The agent handles one update at a time, and answers an offer that arrives during another with `refused` and the reason `busy`. It installs only while no job is running. It refuses, with the reason `previously_failed`, a version it installed and rolled back from, and every lower one, whatever the reason of the rollback was, an unreachable server included. Only a higher verified release replaces it (PR-151; UP-3, UP-21), so a bad release cannot be installed and rolled back in a loop, and an outage costs a new number and not the release's content. Five swaps in a row that fail before the new program starts have the same effect (UP-7). A download that is interrupted is discarded and started again from the first byte at the next offer. The download needs no authentication: the file is public, and nothing is trusted about it until its size and hash match a manifest the agent has verified. The server answers that path only for the hash of a release it holds.
- **PR-142.** What the signature does and does not give. The server chooses *which* genuine release to offer and when, so it can hold agents on an old version or move them to any newer one the owner ever signed, including one later found to be bad; a manifest does not expire. It cannot offer anything the owner did not sign, and it cannot move an agent backwards. A release key that is taken can sign the highest possible version, after which an agent that accepts it refuses every genuine release; that is part of why [threat-model.md](threat-model.md#6-what-remains) calls the release key the one compromise OwnRMM does not survive.

## 14. Reconnection

- **PR-104.** After a connection ends, the agent waits before the next attempt. The first wait is uniformly random between 1 and 30 seconds. Each later wait has a ceiling that starts at 60 seconds and doubles up to 15 minutes, and is uniformly random between half the ceiling and the ceiling. A thousand agents dropped in the same instant therefore return spread over half a minute, not in the same second (`P1.5`). A wait drawn while a job runs is limited by PR-195.
- **PR-105.** The ceiling returns to its start only after a connection has stayed authenticated for 60 seconds. A connection that authenticates and drops at once does not reset it.
- **PR-106.** Before it closes a connection on purpose, the server sends `bye` `{"reason", "retry_after_s"}` where it can, with `retry_after_s` from 0 to 3600. The reasons: `restart` (then close code `1012`), `shutdown` (`1001`), `replaced` (`4409`) and `rate_limited` (`4429`). The agent then waits `retry_after_s` plus the first wait of PR-104. An HTTP `429` states the wait in a `retry-after` header as a number of seconds, and the agent reads no other form of it.
- **PR-107.** How the agent treats each ending:

  | Ending | Next attempt |
  | --- | --- |
  | Network error, TLS failure, a timeout of PR-127 or PR-131, `1001`, `1006`, `1012`, `4400`, `4408`, `4409`, `4413` | PR-104 |
  | `4429`, or HTTP `429` | after the wait stated by `bye` or `retry-after` (at most one hour; none stated counts as 60 seconds), then PR-104 |
  | `4401` (not authenticated) | PR-104, starting at the 15-minute ceiling, also while a job runs (PR-195) |
  | `4403` (revoked) | once an hour, give or take 10 minutes; see [section 15](#15-revocation) |
  | `unsupported_protocol` (PR-42) | once every 6 hours, give or take 1 |
  | Any other close code, and any other HTTP status in answer to the upgrade (a proxy answers `502` or `503` during every deploy) | PR-104 |

- **PR-108.** While it is disconnected the agent goes on enforcing the policy it holds, finishes the jobs that are running and keeps output and results for the reconnect. It starts no waiting job while disconnected. PR-78 and PR-147 apply after authentication. It accepts nothing new. An agent that cannot verify the server, or does not understand what it is told, does the same and weakens no protection (AGENTS.md, section 8).
- **PR-109.** A TLS failure is written to the local log with its cause where the agent can tell it: a clock outside the certificate's validity, an unknown issuer (possible interception), a name mismatch, or a pin mismatch (R-7).
- **PR-195.** *Waits while a job runs* (`P1.11`, Q-124). A revoked agent that missed its `4403` learns of it at its next handshake (PR-49), and its scripts can go on running until then. So when the agent draws a wait of PR-104 while a job is running, the ceiling of that wait is 60 seconds, whatever the ceiling has doubled to: the wait is uniformly random between 30 and 60 seconds. A first wait stays between 1 and 30 seconds.
  1. A job is running from the creation of its process until the agent has seen it end, as `heartbeat` counts it in `jobs_running` (PR-60). One that is being ended still counts. One that was accepted and not started does not, and neither does one that has ended and whose result has not been sent.
  2. A wait limited by this rule does not move the ceiling of PR-104. The first wait drawn with no job running uses the ceiling as it was, and doubling goes on from there. PR-105 resets it as before.
  3. What counts is the moment the wait is drawn. No job starts during a wait (PR-108), and a job that ends during one leaves that wait as it is.
  4. A wait the server stated (`retry_after_s` of `bye`, `retry-after` of a `429`, or the 60 seconds that count when none is stated) is kept in full. Only the wait of PR-104 that is added to it is limited.
  5. It applies to every wait of PR-104, whichever rule calls for it, a TLS failure included: the agent verifies the server each time and trusts nothing it could not verify. The exceptions are the endings with a wait of their own in PR-107: `4401`, `4403` and `unsupported_protocol`. On `4403` no job is left running (PR-112). On the other two a script can run through a wait of up to 15 minutes or 7 hours. The server answers `4401` to a device it does not know or cannot verify, never to one it knows is revoked (PR-49).
  6. This limits the wait, not the time to learn of a revocation. A silent connection (PR-62), a stalled attempt (PR-127, PR-131) and a wait the server stated (at most an hour) come on top, and an agent that cannot reach the server learns nothing.

## 15. Revocation

- **PR-110.** An operator revokes a device. In one transaction the server marks the device revoked, ends its unfinished jobs as `revoked` (PR-139) and writes the audit entry; then it closes the device's connection with `4403`, in the same step and not on a timer.
- **PR-111.** A revoked device's key is never accepted again: the handshake ends in `4403` (PR-49) for as long as the record exists, and the same key cannot be enrolled again (PR-36).
- **PR-112.** On `4403` the agent ends every running job's process tree, records each of those jobs and every job it had accepted and not started as `cancelled`, so none ever starts, and accepts nothing. It keeps enforcing the last policy it verified, so the machine's protection does not fall away with its enrollment. An agent that missed the `4403` does the same when a later handshake ends in one; PR-195 limits its waits while a job runs. It tries the channel again as PR-107 says; if a later handshake ends in `welcome` it was not revoked after all (a server mistake, or a database restored to before the revocation) and it returns to normal service. Otherwise it returns only by enrolling again (PR-41). `4403` is therefore not something a brief impostor can use to silence a fleet for long: an agent it reaches loses its running jobs and is back within about an hour.
- **PR-113.** Revoking a token stops further enrollments with it and changes nothing for devices it already enrolled.

## 16. Limits

Only the fields of PR-140 travel in `welcome.limits`. Other limits below apply independently. A peer cannot raise a built-in maximum.

| Limit | Value | When it is passed |
| --- | --- | --- |
| Enrollment request body | 8 KiB | `413` |
| Enrollment request body, time to arrive, from its headers to its last byte | 10 seconds | `408` |
| Enrollment requests from one client address | 30 in 5 minutes | `429` |
| Refused enrollments from one client address | 10 in 10 minutes | `429` for 10 full minutes from the tenth refusal (PR-159) |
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
| An answer to a `job.start_request`, from when the request was sent | good for less than 30 seconds | the agent uses no later answer to it, and asks again (PR-153) |
| `job.start_request` for one job on one connection | 1 in 30 seconds | the agent waits |
| Journal entries on the agent | 4,096 | `journal_full` |
| Audit entries for refused enrollments of one token; for failed handshakes of one device | 1 a minute; 1 an hour | counted, not audited (PR-125, PR-127) |
| Script body, arguments, environment, secret names, standard input | PR-71, PR-144 | `invalid` |
| Output kept for one job | `output_cap_bytes`, at most 262,144 (Q-11) | the agent discards the rest |
| Output piece; unacknowledged output for one job | 16,384 bytes; 65,536 bytes | the frame is invalid; the agent waits |
| Compiled policy document | 256 KiB | `invalid` |
| `policy.report` frame | `effective_limits.frame_bytes_to_server` (at most 256 KiB; at most 256 settings, 32 registered antivirus products, 64 unmanaged ASR rules, 64 unlisted exclusions per kind up to 1,024 B each) | `4413` or `error` `invalid` (PR-173) |
| `event_log.report` frame | `effective_limits.frame_bytes_to_server` (at most 256 KiB; 1 to 32 rule observations, at most 16 matched event IDs and 8 provider names up to 128 B each per rule; zero raw event message text) | `4413` or `error` `invalid` (PR-178) |
| Inventory section (assembled canonical JSON) | 1 MiB (1,048,576 bytes), at most 32 chunks of 1..=32,768 raw bytes | `inventory.ack` `rejected` (`size_mismatch` / `invalid_payload`) or `error` `invalid` (PR-163) |
| Incomplete multi-chunk inventory assemblies | 1 per connection, 64 server-wide, 30 s assembly timeout from first chunk | `inventory.ack` `rejected` (`assembly_busy`) or partial buffer dropped (PR-165) |
| Release manifest payload; release file | 4 KiB; 64 MiB | the offer is refused |
| Release downloads from one client address; at once from one address; at once, server-wide | 120 in 10 minutes; 50; 128 | `429`; `503` (PR-211) |
| One release download: in all; without the client taking anything | 60 minutes; 5 minutes | the server ends the connection (PR-211) |
| `error` frames a side has had to send to one peer | 10 a minute | that side closes with `4400` |
| `policy.set` to one device | 1 a minute | the server waits |
| Everything about an interactive terminal | [terminal.md](terminal.md#10-the-limits-in-one-place), section 10 | the terminal ends, or its frames wait. The connection stays open |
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
  | `not_allowed` | the frame is valid but not permitted now (a job frame for a job this device does not hold, a frame before `hello`, a frame of a feature that is not in force on this connection) |
  | `internal` | the receiver failed; the sender may retry later |

- **PR-117.** An `error` frame is never answered with an `error` frame.
- **PR-118.** The close codes this protocol uses:

  | Code | Name | Sent when |
  | --- | --- | --- |
  | `1000` | normal closure | the channel completed a terminal protocol operation cleanly (such as confirming `agent.uninstall_report`, PR-185) |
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
- **PR-122.** Optional behaviour is a **feature**: a name of at most 48 characters from `a-z`, `0-9`, `.` and `-`. The agent lists the features it speaks in `hello` and the server lists its own in `welcome`. A side sends a feature's frames only when both listed it, and a side that reads one on a connection where the feature is not in force answers `error` with `not_allowed` and does nothing else with it. Version 1 defines these features: `job.start-grant` (PR-153), `inventory.v1` and `inventory.daily-services.v1` (PR-163), `policy.report.v1` (PR-173), `event-log.v1` (PR-178), `uninstall.v1` (PR-182), `remote-access.v1` (PR-187), `patch.v1` (PR-191), `terminal.v1` (PR-196), `signed-mode.v1` (PR-200), `signed-job.v1` (PR-203), `update.v1` (PR-209), `install-updates.v1` (PR-230), `backup.v2` (PR-260; `backup.v1` retired before any release shipped under PR-149 and Q-247), `restart.v1` (PR-300) and `protection-floor.v1` (PR-270).
- **PR-123.** The server speaks every protocol version that any enrolled, unrevoked device last connected with. Ending support for a version is the owner's decision, and the console shows which devices it would strand before it is made.
- **PR-124.** Enrollment (`POST /v1/agent/enroll`) is versioned by its path and its purpose string. A change that an older agent could not follow gets a new path.

## 19. Reserved for later phases

These are named here so that v1 leaves room for them. Each is specified, as a feature (PR-122) or a new version, before it is built.

| Area | Step | What v1 already fixes |
| --- | --- | --- |
| Inventory | `P1.6` | specified in `P1.6a` as feature `inventory.v1` (`inventory.chunk`, `inventory.ack`) with optional `inventory.daily-services.v1` (`inventory.daily_services`, PR-163 to PR-167 and [inventory.md](inventory.md)) |
| Compliance and drift reports | `P2.1`, `P2.4a` | compiled and source policy document format in `P2.1a` (PR-168 to PR-172); feature `policy.report.v1` (`policy.report`, `policy.report_ack`) and policy delivery/ack state machine in `P2.4a` (PR-173 to PR-177) |
| Metrics beyond the heartbeat | `P2.6` | bounded Windows Event Log checkpoints specified in `P2.6c` as feature `event-log.v1` (`event_log.report`, `event_log.report_ack`; PR-178 to PR-181 and [alerting.md](alerting.md), `AL-12`) |
| Interactive terminal | `P4.3` | specified in `P4.3a` as feature `terminal.v1` (PR-196 to PR-199 and [terminal.md](terminal.md)); no transcript is kept (Q-11) |
| Signed-script mode | `P4.6` | the payloads and the check, specified in `P4.6a` ([signed-intent.md](signed-intent.md), `SI-n`). Their frames are PR-200 to PR-202, and the members of a signed job PR-203 to PR-205 |
| Update rollout and rollback | `P4.5` | the manifest and its checks (section 13) |

- **PR-143.** Two requirements bind signed-script mode before `P4.6` specifies the rest, because without them the mode protects nothing (D-13):
  1. *The server cannot switch it off.* An agent is in signed-script mode if and only if a tenant root key was installed on it locally (Q-10): at install time, or later by an administrator on the machine itself (SI-5). No frame, policy or setting from the server turns the mode off, changes the root key, or adds a trusted operator key that the root did not sign. A trust change that the root key signed for that one machine does the first two, whoever carries it (SI-7). What the server holds about the mode is a record of intent, which the console compares with what each agent reports.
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

**Read independently on 2026-12-13 (`P1.2r`).** What that reading changed is [at the end of this section](#independent-reading--2026-12-13-p12r), and its additions are written into the rules below. These requirements tighten the earlier rules. They name no frame: the fields, limits, feature name and both peers' state transitions of PR-147 to PR-149 are PR-153 to PR-158, in [section 10](#the-start-grant-and-the-jobs-states), written and read by `P1.4a`. Before implementing any other new message, record the same things here and obtain a reading of that contract by someone who did not write it. Never change the meaning of a deployed frame in place.

- **PR-145.** *Wakeups (D-4, MT-23, MT-42).* One listener outside the pool wakes the current authenticated connection by device. Remove only that connection's registration on close. After a listener reconnect and at least every 30 seconds, reconcile queued work for every connected device, even without notifications. Offer within 30 seconds of eligibility with a free slot. Serialize claims per device. Sent, acknowledged, granted and running jobs (PR-155) together consume at most four slots across transactions. Retry `busy` per PR-76, and `journal_full` after five minutes: the server cannot see an agent's journal, so it cannot know when there is space. Never let one blocked writer stop the scan.
  - *Eligible.* A job is eligible for a full offer only while all of these hold: it is queued, or sent and not acknowledged (PR-75); it has no final state and no recorded cancellation (PR-139, PR-148); the server's clock is before `expires_ms` (PR-146); its device is not revoked and its tenant is not archived; the device's connection is authenticated, its `hello` has been read (PR-58), and both sides announced the feature `job.start-grant`, which carries PR-147 (PR-149, PR-153); the job already holds one of the device's four slots, or one is free; its sealed value, if it has one, can be opened (PR-148); and the instance is not in quarantine after a restore (TM-53). "Connected" in this rule means authenticated with `hello` read.
  - *The cost of the reconcile.* It is one statement for each tenant that has a connected device, in that tenant's scope, over the queue's index: never one statement for each device. If measurement at 2,500 devices asks for one statement across tenants, its function is added to [multi-tenancy.md](multi-tenancy.md#7-paths-that-run-before-or-across-tenants) first (MT-36).
- **PR-146.** *Time (PR-53, PR-70, PR-84).* Require `0 < expires_ms - created_ms <= 2,592,000,000` without overflow and `now < expires_ms` at dispatch, acceptance and start. Keep PR-74's remaining-life check too. Suspend new work on an invalid estimate, a backward jump or an uncertain resume until resynchronization. Reconnect before relying on time again. Never set the OS clock, ignore certificate validity or infer fresh compliance from a heartbeat.
  - *Which clock.* `now` is the server's own clock on the server and the PR-53 estimate on the agent, never the machine's wall clock. At `expires_ms` itself a job is expired, on both sides: "by `expires_ms`" in PR-84 and PR-139 means before it.
  - *The life that remains.* The agent's estimate is behind the server's clock by at least the time its last sample took to arrive, so a job given the whole 30 days and offered at once has, by the estimate, a little more than 30 days left. PR-74's check of the life that remains therefore refuses only more than 30 days and 60 seconds. The life a job was given, `expires_ms - created_ms`, has no such allowance: both times are the server's (`P1.4a`).
  - *A backward jump.* The clock of PR-53 cannot run backward, so the jump is in what the server says. Within one connection the estimate never moves back: when a `heartbeat.ack` carries a `server_time_ms` behind the estimate, the agent keeps the later value. A `server_time_ms` more than 60 seconds behind the estimate is a backward jump: the agent discards its estimate, starts nothing, closes the connection and takes the time from its next `welcome` (PR-104). Confirmed by `P1.5b` (2026-12-14, `pr_146_measure_honest_estimate_lag_and_round_trip_spread` over 50 real local TLS 1.3 WebSocket round-trips on the owner's Mac: p50 RTT 66 µs, p95 89 µs, max 99 µs, max backward lag 1 ms; adding a conservative 10 s WAN/proxy spike plus 8.64 s for 100 ppm crystal drift over 24 h gives 18.64 s, leaving >3× headroom under both the 60 s backward-jump tolerance and `JOB_LIFE_LAG_MS` = 60 s, and comfortable margin under `START_ANSWER_MS` = 30 s). All three defaults stand unchanged.
  - *An uncertain resume* is a resume on a platform whose clock does not count sleep (PR-53). A jump of the machine's wall clock changes none of these decisions. It can only fail the certificate check, which the agent never works around.
  - *Timeouts.* `timeout_s` is measured on the clock of PR-53, so a job cannot outlast its timeout by sleeping. Confirmed in `P1.6c`/`P1.6g` on Windows: the clock behind PR-53 and `timeout_s` is `GetTickCount64()`, which counts elapsed milliseconds including system sleep and hibernation (`WindowsMonotonicClock::counts_sleep() == true`) and is unaffected by wall-clock changes.
  - *A server that was stopped* while a job's `expires_ms` passed records the expiry before it dispatches anything. The five minutes of PR-144, item 3, run while the server runs.
- **PR-147.** *One start (TM-15).* A lost acknowledgment does not prove non-execution. Require a fresh single-use start grant before process creation, bound to device, immutable job, authenticated connection and current boot attempt. The server durably records the grant once, under the job lock, before sending it. A repeat offer or reminder cannot mint another. The agent creates one unpredictable in-memory attempt nonce. On a detected disconnect before launch, stop and invalidate the connection binding. Only the same still-waiting process may resume that same grant on a fresh authenticated connection after reconnect or server restart, using the same nonce and a fresh challenge. Recheck that the job, device and tenant are still eligible. Never rebind after expiry, cancellation, revocation or an observed start. Consume the nonce before spawn. A resumed grant invalidates its previous binding and competes for the same atomic consumption. A late frame from the old connection cannot start work. Never persist or restore it on the agent. Journal `running` durably before spawning (PR-141). After an uncertain grant, reconcile evidence, report interruption or loss and never retry execution. Never auto-start a restored `accepted` record without this check. Test restoring the same journal ID before acceptance and before launch, with and without a lost acknowledgment. Restoring the server requires the dispatch freeze of TM-53. Rewinding a machine together with the agent's running memory has no software-only proof of freshness, and one machine is enough: a snapshot taken between the grant's arrival and the journal write starts the job again when it is resumed. Keep such snapshots disconnected and re-enroll from clean images ([threat-model.md](threat-model.md#7-assumptions)).
  - *Scope.* This rule is about a job's process. A process the agent starts for its own work under a policy it has verified carries nothing from a frame and needs no grant; otherwise the agent could not enforce while disconnected (D-17).
  - *When the agent asks.* Only when it could start the job at once (PR-76), with a nonce made for that job in that process. A grant is therefore never held while another job runs.
  - *Asking acknowledges.* A request for a grant can only come from an agent that has journalled the job. It acknowledges the job (PR-75) and is one of the edges of PR-144, item 3. A job with a recorded grant is never offered in full again.
  - *What the server keeps.* The durable record holds the SHA-256 of the nonce and not the nonce (PR-153), so that a resume is matched after the server restarts. "A fresh challenge" is the handshake challenge of the new connection (PR-44). A grant is not an envelope, and nothing in it is signed.
  - *Before the process is created.* The connection the grant is bound to is alive by PR-62 and the agent's estimate is before `expires_ms` (PR-146). PR-153 states the whole check and how long a grant may wait: less than 30 seconds from the request it answers.
  - *A refused request.* When the server refuses a grant, because one is already recorded under another nonce or the job is no longer eligible (PR-145), the agent never starts the job. Unless a `job.cancel` or its own estimate ends the job as `cancelled` or `expired` first, its outcome is the one PR-154 gives for the refusal's reason: `interrupted` with `started_ms` `null` when a grant is already recorded under another nonce. PR-77 has no state that means "granted and never started", and PR-154 says why none was added.
- **PR-148.** *Cancel and recovery (PR-80 to PR-84, PR-128, PR-139, PR-144).* Lock against grant, expiry and result. Before a grant, cancellation bars a grant. After any send, persist cancellation intent and send `job.cancel` before reminders on every reconnect until resolved. Show delivery and actual outcome separately. Preserve a late authentic result and its output even after cancellation or expiry, with a correction event. Never replace an existing agent result or reopen a revoked job. A result for a never-offered job gets the same empty acknowledgment as a foreign job and changes nothing. Clear sealed values on every PR-144 edge. Reconcile jobs without results by 30 days after expiry (PR-139), including acknowledged jobs. No indefinite slot leak.
  - *How a cancel is resolved.* `job.cancel` has no reply, so the server learns what it did from a reminder. After its `job.cancel`, each cancelled job that was ever sent and has no result is reminded (PR-136), acknowledged or not. `unknown` resolves it: the job stays `cancelled` and the device does not hold it. A `job.ack` marked `duplicate` with a final state, or a `job.result`, resolves it as the agent says (PR-83). An ack with the state `accepted` or `running` resolves nothing: the agent may have written it before it read the `job.cancel`, so the cancel stays owed and is sent again after the next `hello`. A job cancelled after its grant was recorded keeps its slot until then, or until PR-139 ends it; one cancelled before a grant is `cancelled` at once and holds none (PR-156).
  - *Results.* Every `job.result` is answered with `job.result_ack`, whatever the server did with it, so an agent can always clear its cache. It is applied only in the states PR-83 lists. An agent that is offered or reminded of a job whose journal entry is final sends its `job.result` again. If its spool is gone because that result was acknowledged once and the server has since forgotten it, PR-129's condition on `received` cannot be met and is waived: the server stores the result and records the difference.
  - *A sealed value that cannot be opened,* because the version of the key that sealed it is absent, makes its job not eligible (PR-145). The server raises an alert and never offers the job, and it expires under PR-84.
  - *After the server's database is restored (TM-53),* and before dispatch resumes, every job that has neither a result nor a final state in the restored database is ended as `lost` (PR-139) and its sealed value is erased, whether or not the backup says the job was offered: a backup cannot say what was delivered after it was taken. Such a job is never offered in full again. It is reminded, the reminder counts as its offer for PR-128, and the agent's account corrects it (PR-83). An agent that never held it answers `unknown` and the job stays `lost`. This costs the jobs that were still waiting when the backup was taken, which an operator starts again. The owner decided on 2026-12-13 that they do not run (Q-56 in `docs/decisions.md`).
- **PR-149.** *Compatibility (PR-42, PR-58, PR-120 to PR-124).* Store negotiated version and feature intersection per connection and last successful version per device. Test the oldest enrolled version and each later supported one against every server change, including a 180-day absence. Omit unnegotiated features. If a missing feature would remove a safety check, withhold that operation and report the required upgrade. Preserve the channel, compatible work and last verified protections. No unilateral version retirement. For PR-147 require a negotiated extension before the first executable job. Test both directions with a peer lacking it. Until the first release ships, no enrolled version exists, and the oldest is that release. An agent that is offered a job by a server that did not announce the feature answers `unsupported` (PR-74) and starts nothing. A server sends no full offer to an agent that did not announce it (PR-145), and the console shows that device as needing an update. The feature is `job.start-grant` (PR-153), and PR-122 names it. A frame of v1 is the same bytes whether or not the feature is in force: the feature adds three frame types and changes none.
- **PR-150.** *Containment (PR-135, PR-138).* Script parameters cannot override interpreter, search, loader, profile, temporary-directory or service environment settings. Define allowed parameter names and the fixed environment per backend before launch. Reject collisions after platform normalization. Verify exact parameter round trips with inert fixtures. Never treat a server-supplied executable path or command fragment as configuration. A parameter's name comes from the script's version (MT-70), and a technician supplies values only, so a reserved name is an author's mistake or a hostile server's attempt and never a way for a technician to gain anything. The server refuses a reserved name when a script is saved and when a job is queued, and the agent answers `invalid` to an offer that carries one (PR-74). Settled in `P1.6g` for Windows (and amended in `P6.2b` with `NODEFAULTCURRENTDIRECTORYINEXEPATH` and `CORECLR_`; enforced case-insensitively after ASCII uppercasing in `ownrmm-proto`, `ownrmm-server`, `ownrmm-agent-core` and `WindowsProcessRunner`): the reserved floor is `ownrmm_proto::job::RESERVED_ENV_NAMES` (`PATH`, `PATHEXT`, `NODEFAULTCURRENTDIRECTORYINEXEPATH`, `COMSPEC`, `SHELL`, `ENV`, `BASH_ENV`, `SHELLOPTS`, `PS4`, `CDPATH`, `IFS`, `FPATH`, `ZDOTDIR`, `PSMODULEPATH`, `PSEXECUTIONPOLICYPREFERENCE`, `PROMPT`, `HOME`, `USER`, `LOGNAME`, `USERNAME`, `USERPROFILE`, `HOMEDRIVE`, `HOMEPATH`, `APPDATA`, `LOCALAPPDATA`, `ALLUSERSPROFILE`, `PUBLIC`, `PROGRAMDATA`, `PROGRAMFILES`, `PROGRAMW6432`, `COMMONPROGRAMFILES`, `COMMONPROGRAMW6432`, `USERDOMAIN`, `COMPUTERNAME`, `LOGONSERVER`, `TEMP`, `TMP`, `TMPDIR`, `SYSTEMROOT`, `SYSTEMDRIVE`, `WINDIR`, `OS`, `NUMBER_OF_PROCESSORS`, `PROCESSOR_ARCHITECTURE`, `PROCESSOR_IDENTIFIER`, `PROCESSOR_LEVEL`, `PROCESSOR_REVISION`, `DRIVERDATA`, `GCONV_PATH`, `LOCPATH`, `NLSPATH`, `HOSTALIASES`, `RES_OPTIONS`, `TZDIR`, `OPENSSL_CONF`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, `ALL_PROXY`) plus `ownrmm_proto::job::RESERVED_ENV_PREFIXES` (`LD_`, `DYLD_`, `PYTHON`, `PSMODULE`, `POWERSHELL_`, `COR_`, `CORECLR_`, `COMPLUS_`, `DOTNET_`, `BASH_`, `OWNRMM_`), and the fixed Windows base environment is built from `GetSystemDirectoryW`, `GetComputerNameExW`, `GetSystemInfo` and a per-job protected `TEMP`/`TMP` directory without inheriting the parent's `PATH`, `ComSpec` or `PSModulePath`.
- **PR-151.** *Update health (PR-98 to PR-103, PR-130, Q-16).* Keep an independent old-program recovery path, a protected transaction record, and the exact previously verified binary and compatible state until local checks and a fresh handshake plus heartbeat acknowledgment succeed within 90 seconds of candidate start. Configure the probation interval so PR-59 allows that first heartbeat before the deadline. Maintain a single deadline across restarts or recover immediately on uncertainty. Only the local unfinished transaction may restore that predecessor. A network offer cannot select it. Keep the failed version barred across restart even if connectivity was lost. Recover service first, then offer a higher signed build. Offering a higher number alone never clears the bar. Report the failure when online. Never restore a consumed job, retired trust key or weaker mode with a file swap. [self-update.md](self-update.md) says how, rule by rule (`P4.5a`, 2026-12-24): the 90 seconds are UP-17, what healthy means is UP-18, compatible state is UP-2, and each cut is UP-25.
  - *The heartbeat.* PR-59 lets a first heartbeat wait a whole interval, which can be 300 seconds, and no 90-second deadline survives that. A candidate in probation sends its first heartbeat as soon as it has sent `hello`.
  - *Retired keys.* Release keys are compiled in (PR-98), so restoring the exact predecessor restores its keys with it. A retired key therefore stays retired only if something outside the program remembers it: a protected record of retired key identifiers that only grows. Every release, from the first one that can update itself, reads that record before it trusts a compiled-in key. A release that retires a key names it in its signed manifest (`retired_keys`, PR-97), the agent that installs it writes the identifier there before the swap (UP-4), recovery never removes it, and no frame and no file the server can write changes it.
  - *A new key.* A release signed only by a key that some supported agent does not hold names a `min_version` at or above the first release that holds that key, and the server keeps that release and offers it first (PR-142). Otherwise an agent that slept through the change refuses every later release.
  - *What recovery does not restore.* The job journal, the retired-key record, the record of barred versions, and the anchor and the record of signed-script mode (SI-9) stay as the candidate left them. A version that does not know the mode is never restored on a machine that is in it (SI-10).
  - *When a swap begins.* Only on a connection that is alive by PR-62. A probation that fails only because the server could not be reached still bars the version, as this rule says. The owner decided on 2026-12-13 that it does (Q-57 in `docs/decisions.md`).
- **PR-152.** *Signed execution (PR-143, TM-17, TM-18).* Check intent locally before every execution path. Bind the entire action including output cap, expiry, targets and parameters to an independent signer. Require durable anti-replay state and independent freshness for expiring grants and key lists. Server time alone cannot establish these against a hostile server. Refuse on uncertainty, missing trust or stale lists. A signature on terminal open cannot authenticate later input. Disable terminals and all other unsigned process-start paths in this mode until equally strong end-to-end authorization is specified and proved. The server cannot supply a replacement trust root or unsigned fallback. Freshness that does not depend on the server has one source on the agent: the time that has passed, on the clock of PR-53, since the agent last verified something the independent signer signed. Neither `server_time_ms` nor the machine's wall clock is one. A machine rolled back to a snapshot loses its anti-replay state with everything else, and a hostile server can then replay a signed job that ran after the snapshot, for as long as the job's expiry allows by a time the server supplies. `P4.6` closes that or states it as what remains (D-13 holds only while the endpoint is intact). `P4.6a` bounds it and states what is left ([signed-intent.md](signed-intent.md#13-what-remains), section 13, items 1 and 2).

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

- `P1.4a`: the frames of the grant (request, grant, refusal and its reasons), how long a grant may wait, the feature's name and PR-122's last sentence, and a final state for "granted and never started" if `interrupted` is not wanted. It also decides whether an operator's request to run a script carries a key that makes a repeated request the same job: a lost reply to that request otherwise makes two jobs, and each runs once. Written on 2026-12-13 as PR-153 to PR-158.
- `P1.5b`: the tolerance for a backward jump. `P1.6`: the clock behind `timeout_s` on Windows, and the reserved parameter names.
- `P4.5`: the retired-key record and its protection, and how often a deploy collides with a probation. `P4.6`: freshness, the rollback case, and whether a helper process of the agent's own is a path that needs a signature when a value from a policy reaches it.

**Considered and not adopted**

- Requiring a fixed prefix on every parameter name, in place of a reserved list. It is sturdier than a list, and it would change the names PR-71 allows. `P1.4a` may adopt it, since no script exists yet. It did not: see [the job contract](#the-job-contract--2026-12-13-p14a).
- Letting an agent that gets `4401` enroll again when it is given a new token. It would save a visit to the machine after a restore, and it lets a stray token on an enrolled machine make a second device. Left as the owner's question (Q-55).
- Running, after a restore, the jobs that were still queued in the backup. The agent's journal makes that safe unless it was lost too; the owner's decision of 2026-12-13 prefers the certain answer (Q-56).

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

## The job contract · 2026-12-13 (`P1.4a`)

PR-145 to PR-149 said what a start grant, a cancel and a version check must achieve, and named no frame. This step wrote the frames and everything both peers need to build from: PR-153 to PR-158, in [section 10](#the-start-grant-and-the-jobs-states). `ownrmm-proto` holds the three frames, the feature's name and the checks of time. Neither peer is built yet (`P1.4c` to `P1.4f` for the server, `P1.5d` for the agent).

**Decided**

- **The feature is `job.start-grant`,** and it is the one feature of version 1 (PR-122). Its frames are `job.start_request`, `job.start_grant` and `job.start_refusal` (PR-153, PR-154).
- **A grant is recorded once and resumed by its nonce.** The agent's nonce is 32 random bytes kept in memory alone, and the server keeps its SHA-256. The same nonce is answered with the same grant, so a resume needs no frame or flag of its own, and any other nonce is refused (PR-153).
- **How long a grant may wait: less than 30 seconds from the request it answers,** on the agent's clock of PR-53, checked when the grant is read and again immediately before the process is created, after the journal write. After that the agent asks again under the same nonce. A recorded grant itself lasts as long as its job (PR-153, PR-157).
- **`interrupted` stays the outcome of a start refused as `already_granted`,** and PR-77 gains no state. A journal cannot prove that a job whose grant is spent never started, because the journal may be an earlier copy (PR-154).
- **Four reasons for a refusal,** each with one outcome on the agent: `already_granted`, `cancelled`, `expired`, `ended` (PR-154).
- **The server's states gain `granted`,** between `acknowledged` and `running` (PR-155).
- **No grant means no start.** While no grant is recorded the server knows the job's process was never created. A cancel or an expiry then ends the job at once, also after it was acknowledged, and the slot is free (PR-84, PR-139, PR-148, PR-156). Before this step an acknowledged job waited for its agent's result, or for 30 days.
- **A cancel and a grant may cross on the wire in either order** (PR-156, item 6). After a `hello` the server writes owed cancels, then reminders, then full offers.
- **Time.** A job is expired at `expires_ms` itself, a job's given life is at most 30 days whatever is left of it, the life that remains is allowed 60 seconds more for the lag of the agent's estimate, and no check can overflow (PR-146; `ownrmm_proto::job::expired_at` and `FullOffer::check_times`). Before this step `ownrmm-proto` accepted a time equal to the expiry, and accepted a delayed offer of a job that was made to live longer than 30 days.
- **The request that makes jobs carries a key,** `request_id`, and a repeat of it is the same jobs (PR-158).
- **A script's version is locked when a job is made from it,** which is how the approval is established: [multi-tenancy.md](multi-tenancy.md#review-amendments--2026-12-12), MT-99.

**Earlier rules it changed:** PR-16, PR-56, PR-70, PR-74, PR-76, PR-77, PR-81, PR-82, PR-83, PR-84, PR-116, PR-122, PR-128, PR-139, PR-145, PR-146, PR-147, PR-148, PR-149, and two rows of section 16; MT-42 and MT-95 in [multi-tenancy.md](multi-tenancy.md#the-job-contract--2026-12-13-p14a); TM-15's list of rules. No rule's number changed, and no frame of version 1 changed: a test holds every frame of version 1 to the bytes an earlier build wrote.

**What each pairing does (PR-149)**

No release has shipped, so no enrolled agent lacks the feature today. The rows below are what holds once one could.

| Agent | Server | What happens |
| --- | --- | --- |
| announces `job.start-grant` | announces it | PR-153 to PR-156 |
| does not | announces it | The server sends that agent no full offer and no frame of the feature. Jobs for it stay `queued` and expire. Heartbeats, policy and updates go on unchanged, so the agent can be given the release that speaks the feature (R-12), and the console shows the device as needing it |
| announces it | does not | The agent sends no `job.start_request`. It answers any full offer with `unsupported` and creates no process. It answers reminders from its journal and enforces its policy as before |
| does not | does not | Neither creates a job's process by the rules of this document. The first release of each announces the feature, so this pairing is never shipped |

**Left to later steps**

- `P1.4c`: the `granted` state and the grant's columns on `jobs` (the nonce's hash, the time), the record of a cancellation and of its resolution, and `request_id` with its index. The expiry sweep ends every job with no grant, acknowledged or not (PR-84).
- `P1.4d`: the route that makes jobs takes `request_id` (PR-158) and locks the script's version (MT-99).
- `P1.4e`: the order after `hello` (PR-156, item 4), and the tests of a cancel that races a grant.
- `P1.5d`: the attempt, its binding and the two checks before the process (PR-153), with the journal's `running` written between them; every reason of PR-154 and its outcome.
- `P1.5b`: whether 30 seconds suits the spread of honest answers it measures, with the backward jump of PR-146.

**Considered and not adopted**

- *A final state for "granted and never started".* See PR-154: the agent that would report it cannot know it is true.
- *A flag or a second frame for a resume.* The nonce already says which attempt asks, and a flag would be one more thing a peer could set wrongly.
- *A `granted: true|false` member on one answering frame,* in the manner of `job.ack`. Two frame types keep a grant from ever being a refusal read wrongly.
- *An answer that restates the job* (its hash, its expiry). The grant would then be a second description of the job that could disagree with the journal's.
- *A fixed prefix on every parameter name,* in place of PR-150's reserved list, which the reading of 2026-12-13 left to this step. Names stay as PR-71 has them: a parameter's name comes from the script's author, who can already run anything, so the list guards against a mistake and not against an attacker.
- *Closing the connection when an answer is late.* It would turn a slow server into a reconnect storm. The agent asks again on the same connection.

### Independent reading · 2026-12-13 (`P1.4a`)

Done inside the authoring session's run by a reader with a fresh context, who was given the documents, the code in `ownrmm-proto` and fourteen cases to walk, and not the author's reasoning (Q-87). The cases: a lost message at every stage; a disconnect at each point between a grant and the process; the agent stopping at each point; a journal put back to an earlier copy with the same identifier; a server restart and a restore; a cancel at every stage, online and offline; every decision of time at its exact boundary; revocation and archive; each pairing of peers; two machines with one key; a repeated request; a version whose approval is withdrawn while a job is made; slots; and the code against the text. The reader found no sequence in which a job's process is created twice or offline under the rules as it read them, and found the following, all of which are now written into the rules.

**Holes closed**

- **A stale acknowledgment could drop a cancel, or reopen a job that had ended.** PR-83 let any `job.ack` marked `duplicate` replace the server's record, and PR-148 let it resolve a cancel. An ack that said `running`, written before the agent read the `job.cancel`, resolved the cancel, and the job ran on after a disconnect. One that said `accepted` put a restored `lost` job, or a `cancelled` one, back where a start could be granted. Only a final state in a duplicate ack, an `unknown` or a result changes the record or resolves a cancel now (PR-83, PR-148, PR-155).
- **A refusal could end a job whose process existed.** When a second request was granted and an older one was then refused as `already_granted`, the text had the agent record `interrupted` for a running job. The agent acts on a refusal only while the attempt's nonce is unspent (PR-154).
- **A job given the whole 30 days was refused when offered at once,** because the agent's estimate is behind the server's clock by the time its last sample travelled. The check of the life that remains allows 60 seconds more; the check of the life that was given allows none (PR-74, PR-146, PR-157; `FullOffer::check_times`).
- **An offer written before its claim committed** could leave an agent holding a job the server had as `queued`, and the job's start would then have been refused for no reason an operator gave. The claim commits first (PR-155).
- **A start the server never granted had no state,** and a cancel or an expiry would have ended it "at once" as never started. It is `running`, and counts as granted (PR-154, PR-155).

**Made precise**

- Which of the two checks unbinds an attempt: the second. A frame that fails the first is an answer to an older request and changes nothing (PR-153).
- A `queued` job is not held by the agent: no result ends it and a changed journal does not lose it (PR-155, PR-137).
- Every transaction that changes a job's row takes it, not only the four of PR-156.
- A `null` `started_ms` beside `interrupted` means the agent has no time to give, not that no process existed (PR-154, PR-156).
- An accepted job is `expired` as soon as the estimate reaches its expiry, with or without an attempt (PR-153). A job with an attempt counts as running for an update (PR-130).
- The sweep finds jobs by the database's clock, and the transaction that ends one judges again by the server's (PR-156).
- `request_id` is the one identifier the console makes (PR-16). "The same thing" is the same request apart from secret values, and a repeat can be refused where the first was not (PR-158).
- Among the three reasons that end an offer the agent gives whichever it finds first (PR-74).
- In the tenancy spec: MT-42 counts `granted` against the four, and MT-99 says which of its rows have a turn in the order.

**Code**

- `ownrmm_proto::job::judge_start` now holds the order of PR-154's reasons as a function with a test of every combination; before, the order was a comment. A seed for a `hello` that lists the feature was added. The doc comment on `already_granted` said "under this nonce" where the rule says "under any".

**Left as it is**

- `job.ack` still carries `re` only by convention. The hole it would have closed is closed by what a non-final duplicate ack may do.
- `error` with `not_allowed` has three causes (PR-116), and one of them ends a job when it answers a start request (PR-154). A correct agent meets the other two only before `hello` or without the feature, where it sends no request.
- An agent that is refused with a reason it does not know asks again every 30 seconds until the job expires, at a cost of two `error` frames a minute. No such reason exists, and PR-154 says a later one needs its own feature.

## Tenant lifecycle and enrollment contracts · 2026-12-14 (`P1.3a`)

Paired with [multi-tenancy.md](multi-tenancy.md#tenant-lifecycle-sites-devices-and-fleet--2026-12-14-p13a) (MT-100 to MT-106). No wire frame of version 1 changed. These rules fix the exact refusal lockout, audit entries, durable `duplicate_identity` alert, handshake deadline margin and open agent routes that `P1.3b` to `P1.3` build from.

- **PR-159.** *Enrollment refusal lockout, capacity and audit entries (PR-32 to PR-39, PR-125).*
  - *Ten full minutes.* The limit on refused enrollments in [section 16](#16-limits) counts refusals of PR-33 to PR-37 (`403 enrollment_refused`) in a fixed 10-minute window opened by the first refusal for one client address. When the tenth refusal occurs, enrollment requests from that client address are locked out and answered `429` (with `retry-after` in seconds, at least 1) for **10 full minutes (600 seconds) from the moment of that tenth refusal**, not merely until the end of the counting window. An active lockout is checked **before** spending `ENROLL_REQUESTS` (30 in 5 minutes) so `retry-after` reflects the lockout; concurrent refusals already in flight when the tenth hits do not extend `locked_until`. The table is bounded by `Bounds::limiter_keys` (65,536) with the same bounded strangers fallback as the other address limiters. `400`, `408`, `413`, `429` and `503` do not count towards this limit and are not audited or counted under PR-125 (PR-39).
  - *Check order and per-tenant device cap.* Inside the enrollment transaction, after locking the token's row (PR-34, MT-105), checks run in this exact order:
    1. PR-35 repeat: if a device enrolled by this same token already holds this public key and is not revoked, return its `device_id` with no use spent and no audit entry;
    2. same-token revoked device: if a device enrolled by this same token holds this public key and is revoked, refuse with reason `key_taken` (PR-36);
    3. token `revoked` (`revoked_at IS NOT NULL`), then `expired` (`now_ms >= expires_at`), then `exhausted` (`uses >= max_uses`) (PR-37);
    4. per-tenant device cap: if the tenant has reached `devices_per_tenant` ([multi-tenancy.md](multi-tenancy.md#tenant-lifecycle-sites-devices-and-fleet--2026-12-14-p13a), MT-104), refuse with reason `device_limit`;
    5. insert into `device_keys` (`ON CONFLICT (public_key) DO NOTHING`) and `devices` (storing `hostname`, `os_family`, `arch` and `agent_version` from `EnrollPayload` at admission, PR-31); if no row was inserted because another device in any tenant holds the key, refuse with reason `key_taken` (PR-36, MT-38).
    Every refusal above returns the identical `403 {"error": "enrollment_refused"}` of PR-39 and spends no use on the token.
  - *Site binding (PR-12, PR-28).* Extra members in the enrollment request body or proof payload (such as a `site_id` or `tenant_id`) are ignored per PR-12; the new device is bound strictly to the `tenant_id` and `site_id` stored on the token's row.
  - *Audit entries (MT-106).* A new device admitted by PR-37 writes one `device.enroll` entry in the tenant's chain, in the same transaction (`actor`: `device(device_id)`, `target`: `("device", device_id)`, `detail`: `site_id`, `enrollment_token_id`, `os_family`, `arch`, `agent_version`). A PR-35 repeat writes **no** audit entry. A refusal of an existing token in an active tenant writes `device.enroll_refused` (`actor`: `system`, `target`: `("enrollment_token", token_id)`, `detail`: `reason` in `{expired, exhausted, revoked, key_taken, device_limit}`, `client`: 8 hex characters of the salted client hash) only if `enrollment_tokens.last_refusal_audit_at` is null or at least 60,000 ms earlier than `now_ms`, updating `last_refusal_audit_at` in the same transaction under the token's lock. An unknown token, a malformed proof or a token belonging to an archived tenant writes no audit entry and is counted and logged periodically.

- **PR-160.** *The `duplicate_identity` event and durable alert (PR-51, TM-7).*
  - *Triggers and replacement lifecycle.* When a device authenticates on a new connection `C2` while an older authenticated connection `C1` exists for that device, the server registers `C2` as the device's active connection, moves `C1` into a bounded 5-second ping probe (during which `C1` immediately stops reading or sending protocol frames and awaits only its WebSocket pong or timeout, without blocking `C2`'s `welcome`), and closes `C1` with `4409`. A `duplicate_identity` event fires on either trigger:
    1. `live_pong`: `C1` answers the ping within 5 seconds; or
    2. `rapid_replace`: the device's connection is replaced 3 times within 10 minutes on the server's monotonic clock (tracked per device in a bounded in-memory map whose expired entries are pruned), whatever the pings said.
    If one replacement pair `(C1, C2)` satisfies both `rapid_replace` and `live_pong`, it is deduplicated to a single event (recording `rapid_replace` when the third replacement occurs and suppressing a duplicate event from `C1`'s pong for that same replacement pair).
  - *Revocation, archive and late-close safety (PR-110, PR-134, PR-145, MT-97).* When `C1` finishes closing (even after `C2` is already active), teardown removes the device's live mapping if and only if the mapping still points to `C1`'s `session_id`. A device revocation or tenant archive closes **both** the active connection `C2` and any superseded connection `C1` still in its 5-second ping window with `4403`. Likewise, if `C2`'s PR-134 second read finds `revoked = true`, `C2` unregisters only its own `session_id` and closes both `C2` and any displaced `C1` with `4403`.
  - *Durable storage before notification (`P1.3b`).* On either trigger, in one transaction in the device's tenant (taking tenant row shared, device row `FOR NO KEY UPDATE`, alert upsert, then tenant audit head; writing nothing if the tenant is archived):
    1. Upsert into `app.alerts`: `kind = "duplicate_identity"`, `severity = "high"`, `dedup_key = "duplicate_identity:<device_id>"`, `state = "open"`, `title = "Duplicate device identity detected"`, `detail = {"trigger", "replacements_in_window", "new_session_id", "previous_session_id"}`, `notify_due_at = now_ms`. On conflict with an existing non-resolved alert for the same `(tenant_id, dedup_key)` (`alerts_one_open_per_key`), set `occurrences = LEAST(occurrences + 1, 2147483647)`, update `last_seen_at = now_ms` and `detail`, and leave `state`, `opened_at` and `notify_due_at` unchanged. Any notification sweep (`P2.6`) reads only committed `app.alerts` rows, so the alert is always stored durably before any notification is sent.
    2. Append `duplicate_identity` to `app.audit_events` (`actor`: `system`, `target`: `("device", device_id)`, `detail`: `alert_id`, `trigger`, `replacements_in_window`, `new_session_id`, `previous_session_id`) whenever a new alert row was inserted, and otherwise at most once an hour per device (`devices.last_duplicate_audit_at` is null or at least 3,600,000 ms before `now_ms`). In **both** cases where an audit entry is written (on alert open and on subsequent hourly entries), update `devices.last_duplicate_audit_at = now_ms` in the same transaction.

- **PR-161.** *Handshake failure auditing and upgrade deadline margin (PR-43, PR-48, PR-49, PR-127).*
  - *Auditing.* A normal handshake that ends in `welcome` (without triggering PR-160) writes no audit entry. A failed handshake (`4401` or `4403`) for a known device in a non-archived tenant writes `device.handshake_failed` (`actor`: `system`, `target`: `("device", device_id)`, `detail`: `reason` in `{bad_signature, bad_claims, revoked}`, `client`: 8 hex chars) in the tenant's chain at most once an hour per device (`devices.last_handshake_failure_audit_at` null or at least 3,600,000 ms before `now_ms`), updating `last_handshake_failure_audit_at` in the same transaction. The read-only handshake lookup already reads `last_handshake_failure_audit_at`, so when less than an hour has elapsed the server skips opening a write transaction and locking the device row. A failed handshake for an unknown device or for a device of an archived tenant writes no audit entry (archived tenants are read-only, MT-7; unknown devices are counted and logged periodically, PR-125).
  - *Listener deadline margin.* The channel handshake closes with `4408` when PR-43's 10 seconds from the `101` upgrade run out. The agent listener's upgrade backstop deadline (`Bounds::agent_upgrade_timeout`) is 12 seconds — a 2-second margin above PR-43's 10 seconds — so the channel's `4408` close frame is reliably sent before the listener drops an incomplete upgrade with no close frame.

- **PR-162.** *Open agent routes (PR-7, PR-30, PR-42, TM-12).* The agent listener serves no operator route and requires no operator session. Its complete allowlist is `POST /v1/agent/enroll`, `GET /v1/agent/channel` and, since `P4.5s`, `GET /v1/agent/releases/{sha256}` (PR-211). Every other path answers `404 {"error": "not_found"}`, and a known path under another method answers `405 {"error": "method_not_allowed"}`.

### Independent reading · 2026-12-14 (`P1.3a`)

Read together with [multi-tenancy.md](multi-tenancy.md#independent-reading--2026-12-14-p13a) by the same fresh-context reader (Q-87). Corrections applied here: moved the two orphaned `P1.4a` bullets back above this section; fixed PR-160 so a displaced connection in its 5-second ping window stops handling frames immediately and is closed with `4403` on revocation, archive or PR-134 failure; made PR-159's refusal check order, `EnrollPayload` persistence and lockout window/ordering explicit; made PR-160's `last_duplicate_audit_at` update on alert open, dual-trigger deduplication, saturating `occurrences` and bounded memory map explicit; and noted PR-161's read-only fast path that skips a write transaction when less than an hour has elapsed since the last failed-handshake audit entry.

## Inventory · 2026-12-14 (`P1.6a`)

Paired with [inventory.md](inventory.md) (`IN-1` to `IN-15`) and [multi-tenancy.md](multi-tenancy.md#inventory-storage-and-routes--2026-12-14-p16a) (`MT-107` to `MT-110`). No existing frame of version 1 changed: inventory is negotiated as an optional v1 feature (`inventory.v1`, PR-122) adding two frame types (`inventory.chunk` and `inventory.ack`).

- **PR-163.** *Feature `inventory.v1` and `inventory.chunk` (IN-1, IN-5 to IN-8, PR-122).* Both peers announce `inventory.v1` in `hello.features` and `welcome.features` when they support it. On a connection where `inventory.v1` is in force, the agent sends each changed (or daily full-refresh) inventory section split into 1 to 32 `inventory.chunk` frames:

  | Member | Value |
  | --- | --- |
  | `section` | one of `hardware`, `os`, `network`, `software`, `services`, `accounts`, `readiness` (IN-1) |
  | `generation` | strictly monotonic per-device, per-section integer ≥ 1 (IN-9) |
  | `section_sha256` | SHA-256 of `ownrmm.v1.inventory.<section>\0<canonical_bytes>` (IN-6) |
  | `total_bytes` | complete canonical section length in bytes: 1 to 1,048,576 (1 MiB) |
  | `chunk_count` | total chunks for this section: 1 to 32 |
  | `chunk_index` | 0-based index of this chunk (`0..chunk_count`) |
  | `collected_at_ms` | endpoint collection time in Unix milliseconds (PR-15, IN-10) |
  | `time_source` | `server_estimate` (PR-53) or `device_wall_clock` (IN-10) |
  | `data` | base64url bytes (PR-13): 1 to 32,768 raw bytes |

  A chunk whose `chunk_count == 1` must have `data.len() == total_bytes`; a multi-chunk frame must satisfy `chunk_count <= total_bytes <= chunk_count * 32,768` and `data.len() <= total_bytes - (chunk_count - 1)`. Any violation makes the frame `invalid` (PR-57).

  **Optional daily services extension (IN-9, IN-15).** With both features in force, send `inventory.daily_services` in place of chunk zero for an eligible unchanged daily reading, including retransmission of that chunk on the same connection. Its body has exactly the fields above and one additional required Unix millisecond integer `cycle_ms` (PR-15), the time of the first live scheduled services reading in the unfinished daily pass. Require `section == services`, `chunk_index == 0`, `time_source == server_estimate` and `0 <= cycle_ms <= collected_at_ms`. Apply the same field bounds and `invalid` handling as for a chunk. Split into consecutive 32,768-byte pieces with only the last possibly shorter. Keep every subsequent chunk as `inventory.chunk`. The frame, rate and assembly limits are unchanged.

- **PR-164.** *`inventory.ack` (IN-9).* The server answers every valid `inventory.chunk` or `inventory.daily_services` with `inventory.ack`, setting `re` to the chunk's `seq`:

  | Member | Value |
  | --- | --- |
  | `section` | the chunk's section |
  | `generation` | the chunk's generation |
  | `section_sha256` | the chunk's section hash |
  | `status` | `chunk_received`, `accepted`, `unchanged`, `stale`, or `rejected` |
  | `missing_chunks` | required (non-empty, sorted ascending, unique, each `< 32`) when `status == chunk_received`; absent otherwise |
  | `accepted_generation` | equal to `generation` on `accepted` and `unchanged`, and optionally present on `stale` (the server's currently stored generation) |
  | `accepted_sha256` | present on `stale` when the server holds a committed section; absent otherwise |
  | `reason` | required on `rejected` (`hash_mismatch`, `size_mismatch`, `invalid_payload`, `inconsistent_chunk`, `assembly_busy`, `archived_tenant`); absent otherwise |

  The agent acts on a reply only when `re` matches the current outstanding chunk sequence on this connection, the section, generation and hash agree, and that upload still names the exact pending snapshot (IN-9). Apply this check to all five statuses, including partial replies and errors. Replacing a snapshot invalidates the old sequence even if the bytes match. A timeout keeps the normal IN-9 retry rules.

- **PR-165.** *Bounded reassembly and idempotency (IN-7, IN-9, TM-10).* The server buffers at most one incomplete multi-chunk section per connection (and at most 64 server-wide), dropping an incomplete buffer 30 seconds after its first chunk arrived (not refreshed by subsequent chunks). Single-chunk sections require no buffer. If a multi-chunk assembly is active for the same section, a lower-generation single chunk replies `stale`, an equal-generation one drops the buffer and replies `inconsistent_chunk`, and a higher-generation one supersedes the buffer. Out-of-order chunks within the same `(section, generation)` reassemble cleanly; identical duplicate chunks are idempotent. Conflicting metadata or differing duplicate chunk bytes discard the buffer and reply `rejected` (`inconsistent_chunk`). Impossible running byte totals fail fast with `size_mismatch`. On completion the server verifies `total_bytes`, `section_sha256` (IN-6), typed schema bounds (IN-14) and canonical round-trip (IN-7) before committing. A section arriving with `generation == stored_generation` and `section_sha256 == stored_sha256` replies `unchanged` without writing inventory. Only the daily exception below permits any write on an exact match. A newer generation whose `section_sha256` equals `stored_sha256` updates `generation` and timestamps without appending a duplicate history entry and replies `unchanged`. An older generation (or equal generation with a different hash) writes nothing and replies `stale`.

  **On `inventory.daily_services`** use the same assembler. Unless the committed pair matches, use ordinary handling, including stale replies and normal assembly when the pair is absent. An exact hit never consumes an assembly slot. For AL-11 evidence, verify the complete committed services section (IN-6, IN-7), generation, digest, total bytes, chunk count and exact first piece against this frame. Use the full stored list, including later chunks. A mismatch supplies no evidence. Apply MT-109 and AL-11 before acknowledging success. If the pair advanced while waiting, answer `stale` with the current pair. On a transient processing or commit error fail the channel without a success acknowledgment.

- **PR-166.** *Time at the source (IN-10, PR-53, PR-146).* The server stores `collected_at_ms` and `time_source` beside its own `received_at_ms` and never trusts `collected_at_ms` to accept, reject or order inventory. Neither timestamp nor `cycle_ms` enters the canonical bytes or `section_sha256`. An exact daily match retains the inventory timestamps. AL-11 judges the new reading by its own collection time.

- **PR-167.** *Compatibility (PR-122, PR-149, IN-15).* Neither peer sends `inventory.chunk` or `inventory.ack` unless both announced `inventory.v1`. A receiver that reads either frame when `inventory.v1` is not in force answers `error` with `not_allowed` and keeps the connection open. `inventory.v1` is independent of `job.start-grant`; base v1 frames (`01.json` to `22.json`) are unchanged byte-for-byte.

  Announce `inventory.daily-services.v1` only alongside `inventory.v1`. Both peers must have listed **both** features for `inventory.daily_services`. Otherwise answer this frame with `error` `not_allowed`, keep the connection open and do no work for it. When only `inventory.v1` is in force, use the original two inventory frames unchanged, including daily refreshes.

### Independent reading · 2026-12-14 (`P1.6a`)

Read together with [inventory.md](inventory.md#independent-reading--2026-12-14-p16a) and [multi-tenancy.md](multi-tenancy.md#inventory-storage-and-routes--2026-12-14-p16a) by the same fresh-context reader (Q-87). Corrections applied here: fixed the single-chunk vs. active multi-chunk generation comparison in PR-165, tightened multi-chunk `data.len()` and running byte-count checks in PR-163/PR-165, tightened `accepted_generation == generation` on `accepted`/`unchanged` in PR-164, and aligned the 30-second timeout wording to "assembly timeout from first chunk".

## Policy documents · 2026-12-16 (`P2.1a`)

Defines the compiled effective policy document carried inside `policy.set.document` (PR-92 to PR-96, MT-53 to MT-63, MT-81, MT-85, MT-96) and the Defender source policy document (`family = "defender"`, schema `1.0`, [defender-baseline.md](defender-baseline.md) sections 4 to 6 and DF-61). No existing frame type of version 1 changes; `policy.report` remains reserved for `P2.4a`.

- **PR-168.** *Compiled policy document envelope (PR-92, PR-93, PR-95, MT-60, MT-61, MT-62).* The decoded bytes of `policy.set.document` (at most 262,144 bytes) are one canonical JSON object under section 3 and MT-60 (members sorted in ascending UTF-8 byte order, no whitespace between tokens, integers only within `±(2^53 − 1)`, nesting depth at most 16, no timestamp and no per-device delivery counter). Every `format_version: 1` structural object refuses unknown members (`deny_unknown_fields`) and refuses explicit `null` for absent optional members. Its top-level members are:

  | Member | Value |
  | --- | --- |
  | `format_version` | integer, currently `1` |
  | `device_id` | the target device's identifier (`Id`, PR-16) |
  | `sources` | array of `PolicySource` objects naming every policy that entered the compile (MT-61), sorted in strict ascending `(family, level_rank, tag_priority)` order |
  | `families` | object mapping each compiled family name (`^[a-z][a-z0-9_]{0,31}$`) to a `CompiledFamily` object `{ "schema_version": "<major>.<minor>", "settings": { ... } }` |

  Each `PolicySource` object has:

  | Member | Value |
  | --- | --- |
  | `family` | family name (`^[a-z][a-z0-9_]{0,31}$`), must be a key in `families` |
  | `level` | one of `builtin`, `global`, `tenant`, `site`, `ring`, `tag`, `device` (ranks `0..=6` of MT-50) |
  | `target` | absent for `builtin` and `global`; `Id` for `tenant`, `site`, `tag` and `device` (for `device`, must equal top-level `device_id`); one of `canary`, `standard`, `critical` for `ring` |
  | `tag_priority` | 32-bit signed integer (`i32`), present if and only if `level == "tag"` |
  | `policy_id` | `Id`, absent for `builtin` and present for every other level |
  | `policy_version` | integer in `1..=(2^53 − 1)` (the built-in defaults version for `builtin`, or the source policy's version) |

  Within each family in `families`: `sources` contains exactly one `builtin` entry and at most one entry per `(level, target_slot)` (at most one `global`, `tenant`, `site`, `ring` or `device` entry, and for `tag` distinct `tag_priority` and distinct `target` identifiers, MT-51, MT-52). Every assigned policy in the device's cascade for a compiled family is included in `sources`, even when its document is `{}` or contributes no winning, locked or refused setting (so a `PolicySource` in `sources` need not be referenced by any `ProvenanceSource`, MT-61). A family that the agent does not list in `hello.policy_schemas` (or lists only below the major version the server writes) is omitted from both `families` and `sources` (PR-95); `families` may be empty `{}` and `sources` empty `[]` when no family is supported. `policy.set.sha256` is the lowercase hexadecimal SHA-256 of these exact canonical bytes; `policy.set.version` stays outside the hashed bytes (MT-62).

- **PR-169.** *Merged settings, provenance and fold tie-breaking (MT-53 to MT-58, MT-85, MT-96, DF-61).* Inside a compiled family's `settings`, every provenance reference is a `ProvenanceSource` object `{ "level", "target"?, "tag_priority"?, "policy_id"?, "policy_version" }` obeying the same level invariants and `deny_unknown_fields` / no-`null` rules as `PolicySource` (without `family`) and matching an entry of top-level `sources` for that family.

  - *Choice or graded scalar setting (`MergedScalar`):* `{ "value": <V>, "source": <ProvenanceSource>, "lock"?: { "value": <V>, "source": <ProvenanceSource> }, "refused"?: [{ "value": <V>, "source": <ProvenanceSource> }, ...] }`. `lock` is omitted when unlocked (never `null`); `refused` is omitted when empty (never `[]`). `source.level == "builtin"` if and only if no narrower level had an accepted override (needed by DF-61 and MT-96).
  - *Set setting (`MergedSet`):* `{ "members": [{ "value": <string>, "sources": [<ProvenanceSource>, ...] }, ...], "lock"?: <ProvenanceSource>, "refused"?: [{ "value": <string>, "source": <ProvenanceSource> }, ...] }`. `members` is sorted by `value` in ascending UTF-8 byte order (MT-60); each member's `sources` is non-empty and in strict ascending cascade order. `lock` is omitted when unlocked (never `null`); `refused` is omitted when empty (never `[]`); `refused` is in strict ascending `(cascade_order, value)` order.
  - *Map setting (MT-57):* a JSON object keyed by key string (sorted in ascending UTF-8 byte order), folded independently per key.
  - *Fold tie-breaking (MT-85):* levels are folded in strict ascending `(level_rank, tag_priority)` order starting from `builtin` (no floor/lock). Duplicate level slots, duplicate `tag_priority`, or duplicate `tag` target identifiers within one family are rejected by the compiler.
    1. For a choice or graded scalar: if a floor is in force and (`choice && v != floor` or `graded && v < floor (weaker than floor)`), `v` is appended to `refused` with its `ProvenanceSource` and its `locked` flag is void. Otherwise `value` becomes `v` and `source` becomes this level; if this level sets `locked: true`, `lock` becomes `(v, this level)` when no floor was in force or when the setting is graded and `v > floor` (strictly stronger). When a narrower level sets `locked: true` at the exact same value as an existing floor (`v == floor`), the existing wider `lock.source` is kept so provenance always names the widest level holding that floor (aligned with MT-85).
    2. For a set: member identity during compilation is exact UTF-8 byte equality (DF-32 case/separator normalization applies only on the agent at enforcement comparison). If `lock` is already in force from a wider level and the set's growth is weaker (`LargerIsWeaker`), every member contributed by this level (in ascending UTF-8 byte order) is appended to `refused` with this level's `ProvenanceSource` — even if a wider level already contributed the same string (MT-85) — and this level's `locked` flag is void. Otherwise every contributed member is added to `members` with this level appended to its `sources`, and if this level sets `locked: true` and `lock` is not yet set, `lock` becomes this level (even when this level contributes zero members; an already-locked set keeps the widest level's `lock`). An unlocked empty set contribution is a no-op.
    3. After folding with locks applied, if any effective set exceeds its family limit (`members.len() > 64` for Defender, DF-30) or the canonical compiled document exceeds 262,144 bytes (PR-92), compilation fails with a typed error; the compiler never truncates a set or document (MT-55). `refused` is not subject to the 64-entry effective set cap (only bounded by the overall 262,144-byte compiled document ceiling).
    4. To support MT-63 and MT-96 weakening checks (`P2.1`, `P2.5a`), the compiler also evaluates the same fold with locks ignored (every level's value or members accepted as if no lock were enforced). Because the locks-ignored fold is used solely for weakening comparison and is never serialized or delivered to an agent, it does not enforce the 64-entry effective set-size or 262,144-byte document-size limits (each source policy is already bounded to 64 entries per set on save by PR-170).

- **PR-170.** *Defender source policy document (`family = "defender"`, schema `1.0`, DF-16 to DF-31, DF-64, MT-49).* Stored in `app.global_policies.document` and `app.policies.document` as a JSON object whose keys are a subset of the 24 Defender settings of [defender-baseline.md](defender-baseline.md) sections 4 to 6. Unknown keys are refused (`deny_unknown_fields`) at both the top level and inside every scalar or set entry object, and explicit `null` is refused for optional fields. Binary `off`/`on` settings are JSON strings `"off"` and `"on"` (never booleans). Each scalar entry is `{ "value": <V>, "locked"?: <bool> }` (`locked` defaults to `false` when omitted); each set entry is `{ "values"?: [<string>, ...], "locked"?: <bool> }` (`values` defaults to `[]`, `locked` defaults to `false`, duplicate strings by exact UTF-8 byte equality within one policy's `values` are refused, `values.len() <= 64`); each map entry maps canonical lowercase ASR rule GUIDs from the 19-rule table in [defender-baseline.md](defender-baseline.md#5-attack-surface-reduction-rules) to a scalar (`asr_rules`) or set (`asr_rule_exclusions`) entry.
  - *Ranges and rule constraints (DF-16, DF-23):* `cloud_extended_timeout_s` is `0..=50` (higher is stronger, built-in `50`); `signature_max_age_hours` is `12..=168` (lower is stronger, built-in `48`); `drift_interval_minutes` is `15..=60` (lower is stronger, built-in `30`); `asr_rules` refuses `warn` on rule 2 (`9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2`) and rule 11 (`75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84`).
  - *Compiled map completeness:* in the compiled `defender` `1.0` document, `asr_rules` always contains all 19 built-in rules; `asr_rule_exclusions` contains every rule GUID whose folded entry is non-trivial (non-empty `members`, a `lock`, or non-empty `refused`), omitting trivial empty rules.
  - *Exclusion validation (DF-30):* every entry of `exclusion_paths`, `exclusion_extensions`, `exclusion_processes`, `exclusion_ip_addresses`, `asr_exclusions` and `asr_rule_exclusions` must be 1 to 512 UTF-8 bytes with no control character (`char::is_control`), no `"` or `'`, and no leading or trailing Unicode whitespace (`entry.trim() == entry`). Additionally:
    - path, process and ASR exclusions (`exclusion_paths`, `exclusion_processes`, `asr_exclusions`, `asr_rule_exclusions`) refuse:
      1. any user environment variable reference (`%USERPROFILE%`, `%APPDATA%`, `%LOCALAPPDATA%`, `%TEMP%`, `%TMP%`, `%HOMEDRIVE%`, `%HOMEPATH%`, `%USERNAME%`, `%USERDOMAIN%`, `%USERDOMAIN_ROAMINGPROFILE%`, `%ONEDRIVE%`, `%ONEDRIVECOMMERCIAL%`, `%ONEDRIVECONSUMER%`, matched ASCII case-insensitively anywhere in the entry);
      2. any wildcard (`*` or `?`) in a drive-letter prefix: if `:` appears before any `\` or `/`, the substring before that `:` must contain neither `*` nor `?`;
      3. any bare wildcard or bare drive root: strip an optional leading `\\?\` or `\\.\`, then strip an optional `<ASCII_ALPHA>:`; the remainder must contain at least one character outside `{'\\', '/', '*', '?', '.'}`.
    - `exclusion_extensions` refuses `*`, `?`, `\`, `/`, `:`, any Unicode whitespace (`char::is_whitespace`), and dot-only strings (`entry.chars().all(|c| c == '.')`).
    - `exclusion_ip_addresses` must parse as an IPv4 or IPv6 address, or a CIDR prefix `<addr>/<prefix>` where `<prefix>` is plain ASCII digits with no sign and no leading zero in `1..=32` (IPv4) or `1..=128` (IPv6) and all host bits after `<prefix>` are zero (`0.0.0.0/0`, `::/0`, and unmasked host-bit prefixes such as `10.0.0.1/24` are refused).
  - *Built-in defaults version:* `DEFENDER_BUILTIN_VERSION` starts at `1` for schema `1.0`.

- **PR-171.** *Agent-side decoding and forward compatibility (PR-92, PR-93, MT-61, TM-19).* When decoding a `PolicySet` frame (or cached bytes) for `expected_device_id` with supported family majors `supported_schemas`:
  1. Verify `document.len() <= 262_144` (else `invalid`), then verify `Sha256Hex::of(&document) == sha256` (else `hash_mismatch`).
  2. Parse `document` with `ownrmm_proto::json::parse(&document, 262_144)` and verify canonical encoding (`json::to_canonical(&value) == document`); on failure, refuse with `invalid`.
  3. Read `format_version`: if missing or not an integer in `1..=(2^53 − 1)`, refuse with `invalid`; if `> 1`, refuse with `unsupported_schema`.
  4. Validate the `format_version: 1` envelope (without inspecting family-specific `settings` layouts, using `deny_unknown_fields` and refusing explicit `null`): verify `device_id == expected_device_id`; verify `sources` is strictly sorted by `(family, level_rank, tag_priority)` with valid `PolicySource` level invariants, `tag_priority` in `i32`, `policy_version` in `1..=(2^53 − 1)`, no duplicate `(family, level, target_slot)` or duplicate `(family, tag_priority)` or duplicate `(family, tag_id)`, exactly one `builtin` entry per family in `families`, and no `sources` entry for a family absent from `families`; verify every `families` key matches `^[a-z][a-z0-9_]{0,31}$`; and verify every family value is an object with exact members `schema_version` (string `<major>.<minor>` where each field uses PR-17 plain-number syntax `"0"` or `[1-9][0-9]*` in `u16`, with `major >= 1`) and `settings` (JSON object). Validate every family's envelope before Step 5 so `invalid` vs `unsupported_schema` never depends on alphabetical family order. Any violation returns `invalid`.
  5. For every `(family, body)` in `families`, verify `supported_schemas.get(family)` is `Some(&max_major)` with `major <= max_major` and the decoder implements `(family, major)`; otherwise refuse with `unsupported_schema`.
  6. For `defender` major `1`, validate `settings` and inner provenance:
     - All 24 schema `1.0` settings must be present and all 19 schema `1.0` ASR rule GUIDs must be present in `asr_rules`.
     - All structural objects (`MergedScalar`, `ScalarLock`, `RefusedValue`, `MergedSet`, `SetMember`, `ProvenanceSource`) refuse unknown members, explicit `null` for optional fields, and explicit empty `refused: []`.
     - Every `ProvenanceSource` must match a `PolicySource` in top-level `sources` for `defender`. `builtin` may never hold `lock` or appear in `refused`; `refused` may never appear when `lock` is absent.
     - For every `MergedScalar`: if `lock` is present, `source >= lock.source` in cascade order; `refused` is strictly sorted by cascade order.
     - For every `MergedSet`: `members.len() <= 64` (no 64-entry cap on `refused`); every string in `members` and `refused` is 1 to 512 UTF-8 bytes with no `char::is_control`; `members` is strictly sorted by UTF-8 bytes with non-empty strictly-cascade-sorted `sources`; `refused` is strictly sorted by `(cascade_order, value)`.
     - Every key of `asr_rules` and `asr_rule_exclusions` is a canonical lowercase UUID (`Id`, PR-16).
     - When `minor == 0`: unknown top-level settings, unknown ASR rule GUIDs, unknown enum values, out-of-`1.0`-range integers, `warn` on rules 2 or 11, trivial empty `asr_rule_exclusions` entries (`members: []`, no `lock`, no `refused`), or lock-violating values (`value` not satisfying `lock.value`, or any `refused` entry not violating `lock.value`) are refused with `invalid`.
     - When `minor > 0` (MT-61, PR-93): unknown top-level settings in `settings` are accepted as raw `json::Value` (skipping inner provenance checks and reported `not_applicable` / `unknown_setting`); unknown canonical UUID keys in `asr_rules` and `asr_rule_exclusions` are accepted; `warn` on rules 2 and 11 is accepted and enforced as `warn`; in known string-enum settings (and `asr_rules`), unknown values must be non-empty JSON strings of at most 64 bytes with no `char::is_control` (non-strings remain `invalid`); in the three integer settings, out-of-`1.0`-range integers within `±(2^53 − 1)` are accepted as unknown (non-integers remain `invalid`). Unknown values in `lock.value` or `refused[i].value` are retained without preventing enforcement of a known effective `value`; only an unknown effective `value` marks the setting `not_applicable` (`unknown_setting`).
  7. For `windows_update` major `1`, validate `settings` and its provenance (PR-194):
     - All 18 settings of WU-53, `ring`, all 13 classifications and all three rings of both ring maps must be present, in every minor version.
     - The structural objects refuse unknown members, explicit `null` and an empty `refused` or `otherwise`, as in item 6. Each merged value is a choice, so with a lock and `minor == 0` the value equals the locked one and every refused value differs from it.
     - When `minor == 0`, a name, a value or a member that WU-53, WU-60, WU-62 and WU-120 do not have is refused with `invalid`.
     - When `minor > 0`, such a value is kept as it came, whatever its form but `null`, and WU-54 says what the agent makes of it. A window with an unknown member makes the whole list unknown, and a decision with one is an unknown decision. Unknown names of a map are kept if they are setting names (PR-192, `is_setting_name`), and unknown keys of `update_decisions` if they have at most 128 bytes and no control character.
     - `update_decisions` has at most 512 keys in every version (WU-97).

- **PR-172.** *Deterministic compilation under input reordering (MT-52, MT-60, MT-61, MT-81).* Supplying the same logical policy cascade with levels in any order, tags in any order (ordered strictly by ascending `tag_priority`), map keys in any order, or set members in any order produces byte-for-byte identical canonical JSON, identical SHA-256, identical locks, identical winning values, identical refusals and identical provenance. Device capabilities are not an input to compilation (MT-59).

### Independent reading · 2026-12-16 (`P2.1a`)

Done inside the authoring session's run by a fresh-context reader (`Q-87`) given `docs/spec/protocol.md`, `docs/spec/multi-tenancy.md`, `docs/spec/defender-baseline.md`, `crates/ownrmm-proto/src/{channel,json,encoding,limits}.rs` and `crates/ownrmm-db/migrations/{0001_platform,0002_tenants}.sql` without the author's reasoning. Every finding was applied to `PR-168` to `PR-172` and `MT-85` before writing code:

- **Aligned `MT-85` with `PR-169` on equal-value scalar locks and already-locked sets:** amended `MT-85` in [multi-tenancy.md](multi-tenancy.md#9-the-policy-cascade) so an equal-value lock (`v == floor`) keeps the wider level's floor source and only a strictly stronger graded lock replaces an earlier floor (matching sets).
- **Fixed `PR-171` Step 4 vs. Step 5 ordering:** kept Step 4 strictly at the `format_version: 1` envelope (validating every family's `schema_version` syntax and `settings` object type across all families before checking `supported_schemas` in Step 5) and moved inner `ProvenanceSource` checks into Step 6 so unknown families or future major versions cleanly answer `unsupported_schema` regardless of alphabetical family order.
- **Exempted the `MT-63` locks-ignored fold from effective set-size and document-size caps (`PR-169` item 4):** prevented valid locked tenants whose refused narrower contributions push the unblocked union above 64 entries from wedging `MT-63` weakening checks.
- **Required all 19 schema `1.0` ASR rule GUIDs in `PR-171` Step 6 and clarified `MergedSet` bounds:** enforced `members.len() <= 64` (without capping `refused` at 64) and `1..=512` UTF-8 bytes with no control chars on every set string.
- **Formalized `PR-170` exclusion predicates and UTF-8 byte equality (`DF-30`):** replaced informal examples with exact drive-letter wildcard, bare-root (`\\?\` / `\\.\` / `<drive>:` + `{\,/,*,?,.}`), extension, Unicode-whitespace, and strict CIDR (no sign, no leading zero, zero host bits) rules, and stated exact UTF-8 byte equality for source duplicate refusal and compiler set union.
- **Closed encoding and `minor > 0` ambiguities (`PR-168` to `PR-171`):** mandated `deny_unknown_fields` and no explicit `null` / empty `refused: []` across all structural and source objects, stated `"off"`/`"on"` string representation, kept empty assigned policies in top-level `sources`, tightened `PR-171` compiled provenance/ordering checks (including size-before-hash in Step 1 and `PR-17` syntax for `schema_version`), and specified exact `minor > 0` unknown-setting and unknown-value handling (separating unknown `lock`/`refused` values from unknown effective `value`).

## Policy reports and delivery · 2026-12-16 (`P2.4a`)

Paired with [multi-tenancy.md](multi-tenancy.md#policy-persistence-delivery-and-compliance-storage--2026-12-16-p24a) (`MT-113` to `MT-115`) and [defender-baseline.md](defender-baseline.md#10-what-the-agent-reports) (`DF-41`, `DF-53`, `DF-55` to `DF-59`, `DF-61`, `DF-62`). No existing frame of version 1 changes: `policy.set` and `policy.ack` remain base v1 frames (`PR-92` to `PR-95`), and compliance reporting is negotiated as an optional v1 feature (`policy.report.v1`, `PR-122`) adding two frame types (`policy.report` and `policy.report_ack`).

- **PR-173.** *Feature `policy.report.v1` and `policy.report` (`DF-56`, `DF-57`, `DF-58`, `DF-59`, `DF-62`, `PR-12`, `PR-121`, `PR-122`, `PR-140`, `PR-146`).* Both peers announce `policy.report.v1` in `hello.features` and `welcome.features` when they support it. On a connection where `policy.report.v1` is in force, the agent sends one `policy.report` frame per completed enforcement cycle, bounded by `effective_limits.frame_bytes_to_server` (at most 256 KiB, `PR-140`). In accordance with `PR-12` and `PR-121`, `policy.report` and `policy.report_ack` ignore unknown object members (so newer minor schemas and future family observation fields remain forward-compatible and `PR-174`'s `unsupported_family` stays reachable), while refusing explicit `null` for known optional members where forbidden below. Its members are:

  | Member | Value |
  | --- | --- |
  | `report_id` | unique identifier for this cycle's report (`Id`, PR-16), kept unchanged across retries and offline replays |
  | `sequence` | strictly monotonic per-device, per-family integer in `1..=(2^53 − 1)` |
  | `family` | family name (`^[a-z][a-z0-9_]{0,31}$`) |
  | `schema_version` | string `"<major>.<minor>"` using PR-17 plain-number syntax in `u16` with `major >= 1` |
  | `policy_sha256` | optional `Sha256Hex` of the compiled policy the cycle evaluated (`DF-57`); absent when the agent holds no verified policy or discarded a corrupt cache (`DF-55`, `PR-108`) |
  | `collected_at_ms` | endpoint collection timestamp in Unix milliseconds (`0..=(2^53 − 1)`, PR-15, PR-53) |
  | `time_source` | `"server_estimate"` (PR-53) or `"device_wall_clock"` |
  | `collected_offline` | optional boolean (`Q-50`, `Q-264`, `DF-50`, `DF-65`); `true` when the cycle began or settled without an uninterrupted active authenticated channel session (including a cycle spanning a disconnect/reconnect across sessions), omitted when `false` (absent or explicit `false` decodes as `false` under `PR-121`; explicit `null` or any non-boolean is `invalid` under `PR-57`). Fixed at collection/settle time and unchanged across retries/replays (`PR-174`); never alters `time_source` or `collected_at_ms` |
  | `settings` | object mapping setting key (`^[a-z0-9][a-z0-9_.-]{0,95}$`, at most 256 entries) to a `PolicySettingReport` object; must be `{}` when `policy_sha256` is absent |
  | `defender` | optional `DefenderReportObservation` object; required when `family == "defender"` and forbidden when `family != "defender"` |

  Each `PolicySettingReport` object has:

  | Member | Value |
  | --- | --- |
  | `state` | one of the nine `DF-56` states: `not_applicable`, `not_enforced`, `defender_off`, `managed_elsewhere`, `not_auditable`, `error`, `compliant`, `repaired`, `drift` |
  | `reason` | optional non-empty string, 1 to 256 UTF-8 bytes with no `char::is_control`; required for `not_applicable`, `not_enforced`, `not_auditable`, and `error`; optional for `defender_off` and `drift`; forbidden for `compliant`, `repaired`, and `managed_elsewhere` |
  | `owner` | optional `PolicyOwner` (`other_antivirus`, `controlled_configuration`, `group_policy`, `tamper_protection`, `mdm`, `unknown`, `DF-39`); required when `state == "managed_elsewhere"` and forbidden for every other state |
  | `desired` | optional JSON value (canonical encoding at most 65,536 bytes, recursively containing no NUL `\u0000` in any string or object key so PostgreSQL `jsonb` storage can never fail with `22P05`) recording the desired setting value evaluated (large enough for a full 64 × 512-byte `DF-30` exclusion set with JSON escaping) |
  | `actual` | optional JSON value (same 65,536-byte canonical ceiling and recursive no-NUL rule) recording the value read from the machine (or the value found before repair for `repaired`, `DF-53`, `DF-56`) |
  | `unmet_dependencies` | optional non-empty, strictly sorted array of unique dependency codes (at most 16 entries, each 1 to 64 ASCII bytes from `[a-z0-9_.:-]`); omitted when empty (never `[]`, `DF-18`, `DF-23`, `DF-27`, `DF-56`). For `defender` `1.0`, the eight canonical codes matching `ownrmm_policy::UnmetDependency` are `defender_not_active`, `realtime_protection_off`, `behavior_monitoring_off`, `cloud_protection_off`, `block_at_first_sight_off`, `sample_submission_never`, `warn_requires_platform`, and `warn_requires_engine` (`defender.product_version` and `defender.engine_version` carry the actual versions in the same report). |

  `DefenderReportObservation` (`DF-12` to `DF-15`, `DF-26`, `DF-46`, `DF-48`, `DF-57`, `DF-59`, `DF-62`) has:

  | Member | Value |
  | --- | --- |
  | `running_mode` | `"active"`, `"passive"`, or `"off"` (`DF-12`) |
  | `raw_running_mode` | optional non-empty string, 1 to 64 UTF-8 bytes with no `char::is_control` (`DF-12`) |
  | `disable_antispyware_gpo` | optional boolean (`DF-46`) |
  | `tamper_protected` | optional boolean (`DF-13`; absent means unknown) |
  | `tamper_protection_source` | optional non-empty string, 1 to 64 UTF-8 bytes with no `char::is_control` (`DF-13`) |
  | `signature_age_hours` | optional integer in `0..=(2^53 − 1)` (`DF-14`; forbidden when `signature_never_updated` is `true`) |
  | `signature_never_updated` | boolean (`DF-14`) |
  | `signature_version` | optional non-empty string, 1 to 64 UTF-8 bytes with no `char::is_control` (`DF-57`) |
  | `product_version` | optional non-empty string, 1 to 64 UTF-8 bytes with no `char::is_control` (`DF-57`) |
  | `engine_version` | optional non-empty string, 1 to 64 UTF-8 bytes with no `char::is_control` (`DF-57`) |
  | `managed_defender_product_type` | optional unsigned 32-bit integer (`DF-57`, section 3) |
  | `controlled_configuration_state` | optional non-empty string, 1 to 64 UTF-8 bytes with no `char::is_control` (`DF-57`) |
  | `security_center_available` | optional boolean (`DF-48`) |
  | `registered_antivirus` | optional non-empty array of at most 32 `RegisteredAntivirus` objects `{ "name": 1..=128 B no control, "state": "on"\|"off"\|"snoozed"\|"expired", "signatures_up_to_date"?: bool }`; omitted when empty (never `[]`, `DF-48`) |
  | `unmanaged_asr_rules` | optional non-empty object mapping canonical lowercase UUID (`Id`, PR-16) of any extra ASR rule observed on the machine outside the managed catalog (`DF-26`, at most 64 entries) to its observed mode string (1 to 64 UTF-8 bytes with no `char::is_control`, e.g. `"off"`, `"audit"`, `"block"`, `"warn"`, or raw unrecognized value); omitted when empty (never `{}`) |
  | `unlisted_exclusions` | optional non-empty object mapping the five `ExclusionKind` keys (`exclusion_paths`, `exclusion_extensions`, `exclusion_processes`, `exclusion_ip_addresses`, `asr_exclusions`, matching `ownrmm_proto::policy::ExclusionKind`) to `{ "total_count": 1..=(2^53 − 1), "entries": [{ "value": 1..=1,024 B no NUL, "owner"?: PolicyOwner }, ...] }`; omitted when empty (never `{}`). Each bucket has `entries.len() <= 64` (`0..=64` allowed when frame budget leaves room for `total_count` only) and `entries.len() <= total_count`, with each `value` cut at a UTF-8 character boundary to at most 1,024 bytes (`DF-59`, `DF-62`). Because the whole `policy.report` frame is bounded by `effective_limits.frame_bytes_to_server` (at most 256 KiB, `PR-140`), when large unlisted entries across several kinds would exceed the frame budget, the agent stops appending `entries` while keeping the true `total_count`. |

  Any structural violation makes the frame `invalid` (PR-57).

- **PR-174.** *`policy.report_ack` and idempotency (`PR-122`, `DF-55`, `DF-56`, `DF-58`).* The server answers every structurally valid `policy.report` with `policy.report_ack` (classified as a reply frame requiring `re`, set to the report frame's `seq`):

  | Member | Value |
  | --- | --- |
  | `report_id` | the report's `report_id` |
  | `family` | the report's `family` |
  | `sequence` | the report's `sequence` |
  | `status` | `"accepted"`, `"duplicate"`, `"stale"`, or `"rejected"` |
  | `accepted_sequence` | required on `accepted`, `duplicate`, and `stale` (equal to `sequence` on `accepted`/`duplicate`, and the server's currently stored sequence on `stale`); absent on `rejected` |
  | `accepted_report_id` | required on `accepted`, `duplicate`, and `stale` (equal to `report_id` on `accepted`/`duplicate`, and the server's currently stored `report_id` on `stale`); absent on `rejected` |
  | `reason` | required on `rejected` (`unsupported_family`, `unsupported_schema`, `invalid_report`, `archived_tenant`); absent otherwise |

  Before writing, the server checks family and schema compatibility (`defender` major `1` is supported; unknown family answers `rejected` with `unsupported_family`; unsupported major version answers `rejected` with `unsupported_schema`; if `schema_version == "1.0"`, every setting key in `settings` must be one of the 22 Defender `1.0` scalar/set setting names — bare `"asr_rules"` and `"asr_rule_exclusions"` map names are rejected — or `asr_rules.<guid>` / `asr_rule_exclusions.<guid>` for one of the 19 `1.0` ASR GUIDs, else `rejected` with `invalid_report`; when `minor > 0`, unknown setting keys matching `^[a-z0-9][a-z0-9_.-]{0,95}$` are accepted). Against the device's stored `device_policy_reports` row `(stored_seq, stored_report_id)` for `(tenant_id, device_id, family)`:
  1. *Archived tenant:* answer `rejected` (`archived_tenant`) and write nothing (`MT-7`).
  2. *Device revoked:* close the channel with `4403` (`PR-110`) and write nothing.
  3. *No stored row, or `sequence > stored_seq`:* upsert `device_policy_reports` (persisting `collected_offline` alongside the report metadata) and atomically replace all `app.compliance` rows for `(tenant_id, device_id, family)` with the report's `settings` (so `policy_sha256: None, settings: {}` clears stale compliant rows rather than leaving false green state, `TM-52`), and answer `accepted`. Offline-collected reports (`collected_offline = true`) are accepted, stored, and acknowledged normally in ascending `sequence` order so offline enforcement evidence remains inspectable; `DF-65.2` classifies them as `stale` (`offline_buffered`) and `AL-14` defers Defender alert evaluation until a fresh connected (`collected_offline = false`, triggered promptly on reconnect per `DF-50`) report arrives.
  4. *`sequence == stored_seq && report_id == stored_report_id`:* write nothing and answer `duplicate` (idempotent offline replay; an online-collected report whose `policy.report_ack` was lost on a subsequent disconnect replays with `collected_offline = false` and remains current unless expired).
  5. *`sequence < stored_seq`, or `sequence == stored_seq && report_id != stored_report_id`:* write nothing and answer `stale` with the stored `(stored_seq, stored_report_id)`. An agent receiving `stale` drops any queued reports already superseded by `accepted_sequence`, advances its next local report sequence to at least `accepted_sequence + 1` (checked below `MAX_INT`), and triggers an immediate fresh cycle if dropping superseded entries leaves the spool empty so the server receives current state without waiting a full drift interval (recovering cleanly after a local cache or counter reset, `DF-55`).
  6. *Agent handling of `rejected` and protocol `error` (`PR-118`, `DF-55`):* On `rejected` with `unsupported_family`, `unsupported_schema`, or `invalid_report` (or an `error` `invalid` referencing the report's `seq`), the agent logs the rejection and drops that report from the spool so a malformed or unsupported report cannot head-of-line block newer reports or trigger `PR-118`'s disconnect threshold. On `rejected` (`archived_tenant`) or transient `error` (`internal`/`not_allowed`), the agent retains the report and backs off retries until the next session.

- **PR-175.** *Policy delivery, refusal suppression, rate limit, and stale `policy.ack` (`PR-92` to `PR-95`, `PR-108`, `PR-149`, `MT-62`, `TM-19`).*
  1. *Hello persistence, fingerprint, and initial compile:* On every valid `hello`, the server persists `devices.policy_schemas`, `devices.reported_policy_sha256` (`hello.policy_sha256`), and `devices.policy_hello_sha256` — the SHA-256 of the canonical JSON object `{"agent_target": <agent.target>, "agent_version": <agent.version>, "policy_schemas": <policy_schemas>}`. This intentionally narrows `PR-95`'s *"the agent's `hello` has changed"* to the fields that affect policy decoding so routine `hostname`, `timezone`, or `boot_time_ms` changes do not re-trigger refused deliveries. If `hello.policy_sha256` equals `devices.policy_refused_sha256` (e.g., an agent accepted a previously refused policy and lost its `policy.ack` on disconnect), the server clears `policy_refused_*`. Whenever `hello.policy_schemas` changed **or** `compiled_policies` is missing (including when `policy_schemas` is `{}`), the server compiles and persists `compiled_policies` before evaluating delivery (`MT-62`), so `unsupported_families` is recorded immediately for every device. If the device is revoked or its tenant is archived, the server writes nothing and closes with `4403`.
  2. *Compiling on assignment and incompatible families (`MT-62`, `PR-95`, `PR-168`):* Compiling a device's policy reads `platform_state` and `global_policies` in one SQL statement (one MVCC snapshot, avoiding split reads under `READ COMMITTED`) and passes `devices.policy_schemas` to `compile_for_device`. Any server-supported family absent from `policy_schemas` or listed below the server's minimum supported major version is omitted from `families` and `sources` and recorded in `compiled_policies.unsupported_families` so the console marks the device as needing an agent update. Recompiling an unchanged `sha256` preserves `compiled_policies.version` and does not wake the channel, while still updating `global_policy_version`, `builtin_policy_version`, `unsupported_families`, and `compiled_at` and clearing `devices.policy_lease_until = NULL` so `app.x_due_recompile` does not loop. A changed `sha256` increments `version` (`version + 1`, starting at `1`), updates the same metadata, clears `devices.policy_lease_until = NULL`, and wakes any connected channel for that device.
  3. *Delivery trigger, incompatible-agent protection, and rate limit (`PR-95`, `PR-108`, `PR-149`):* After `hello`, on `heartbeat` (updating `devices.reported_policy_sha256` first if it changed, clearing `policy_refused_*` if it now matches `policy_refused_sha256`, and closing `4403` if revoked/archived), when woken after a policy compile (gated on `hello_received` only, independent of `job.start-grant` and `policy.report.v1`), and when a per-connection deferred retry timer fires, the server sends `policy.set` if and only if all five conditions hold:
     - a `compiled_policies` row exists for the device;
     - the compiled document has at least one family in `families` (when `families` is empty because `unsupported_families` covers every server family, the server persists `compiled_policies` with `unsupported_families` for the console and sends **no** `policy.set`, preserving any older verified policy cached on the agent until the agent upgrades, `PR-108`, `PR-149`);
     - the device's `reported_policy_sha256` differs from `Some(compiled.sha256)`;
     - `compiled.sha256` is not currently suppressed by a refusal recorded under the same `policy_hello_sha256`;
     - at least `Bounds::policy_set_min_interval` (60 seconds on the server's monotonic clock, tracked per device in a bounded 65,536-entry map across reconnects that prunes expired entries before evicting the oldest `last_sent`) has elapsed since the previous `policy.set` was sent to that device. Whenever delivery is suppressed **solely** by this rate limit, the connection arms a deferred `policy_retry_deadline = last_sent + policy_set_min_interval` in its event loop so a mid-minute policy change is delivered promptly when the minute elapses without waiting for a heartbeat.
  4. *Current vs. stale `policy.ack` (`PR-93`, `PR-94`, `PR-95`):* After `hello`, `policy.ack` is permitted whenever a `compiled_policies` row exists for the device (otherwise `error` `not_allowed`). If the device is revoked or its tenant is archived, close with `4403` and write nothing. Under the device's row lock, compare `ack.sha256` against the current `compiled_policies.sha256`:
     - *Current accepted:* set `devices.reported_policy_sha256 = Some(ack.sha256)` and clear `policy_refused_*`.
     - *Current refused:* require non-null `devices.policy_hello_sha256` (always set by `hello` before `policy.ack` is permitted), record `policy_refused_sha256 = Some(ack.sha256)`, `policy_refused_reason = ack.reason`, and `policy_refused_hello_sha256 = devices.policy_hello_sha256`, and leave `devices.reported_policy_sha256` unchanged so the server remembers what the agent still holds (`PR-93`).
     - *Stale accepted (`ack.sha256 != current.sha256 && ack.accepted`):* update `devices.reported_policy_sha256 = Some(ack.sha256)` (clearing `policy_refused_*` only if `policy_refused_sha256 == Some(ack.sha256)`), never treat `current` as delivered, send no `error`, and evaluate delivery of `current` under item 3.
     - *Stale refused (`ack.sha256 != current.sha256 && !ack.accepted`):* write nothing (never suppress `current` based on a refusal of an older hash and never alter `reported_policy_sha256`), send no `error`, and evaluate delivery of `current` under item 3.

- **PR-176.** *Time and connectivity provenance at the source (`PR-53`, `PR-146`, `PR-166`, `DF-58`, `DF-65`, `Q-50`, `Q-264`).* The server stores `collected_at_ms`, `time_source`, and `collected_offline` beside its own `received_at_ms` and never trusts `collected_at_ms` or `collected_offline` to accept, reject, or order policy reports. Every report value is untrusted endpoint data (`DF-58`); `collected_offline = true` is treated as authoritative to deny current compliance under `DF-65` (`offline_buffered`), while an endpoint that omits it remains bounded by `receipt_expired`, `ambiguous_observation_time`, `observation_expired`, and `policy_superseded`.

- **PR-177.** *Compatibility (`PR-120` to `PR-124`, `PR-149`).* Neither peer sends `policy.report` or `policy.report_ack` unless both announced `policy.report.v1`. A receiver that reads either frame when `policy.report.v1` is not in force answers `error` with `not_allowed` and keeps the connection open. Adding the optional `collected_offline` member to `policy.report` (`PR-173`, `Q-264`) stays compatible within `policy.report.v1` under `PR-12` and `PR-121`: an upgraded agent omits `collected_offline` when `false` and an older server ignores `collected_offline: true` as an unknown member; an older agent omits `collected_offline` and an upgraded server defaults it to `false` (older agents therefore cannot mark short synchronized offline reports as `offline_buffered` until upgraded, while still bounded by `DF-65`'s time and hash checks). `policy.set` and `policy.ack` remain base v1 frames independent of `policy.report.v1`, `inventory.v1`, and `job.start-grant`; base v1 frames (`01.json` to `22.json`) are unchanged byte-for-byte.

### Independent reading · 2026-12-16 (`P2.4a`)

Done inside the authoring session's run by a fresh-context reader (`Q-87`) given `docs/spec/protocol.md`, `docs/spec/multi-tenancy.md`, `docs/spec/defender-baseline.md`, `crates/ownrmm-db/migrations/{0001_platform,0002_tenants,0007_job_transitions}.sql`, `crates/ownrmm-db/src/authority.rs`, `crates/ownrmm-proto/src/{channel,policy}.rs`, `crates/ownrmm-policy/src/{defender,diff,applicability}.rs`, and `crates/ownrmm-server/src/{channel,registry}.rs` without the author's reasoning. Every finding was applied to `PR-173`–`PR-177` and `MT-113`–`MT-115` before writing code:

- **Restored `PR-12`/`PR-121` unknown-member tolerance on `policy.report` and `policy.report_ack` (`PR-173`):** removed `deny_unknown_fields` on wire frames so flat frame envelopes (`t`/`seq`/`re`), future minor schemas, and `PR-174`'s `unsupported_family` for future families work cleanly.
- **Prevented PostgreSQL `jsonb` `22P05` crashes and `DF-30` set truncation (`PR-173`):** forbade `\u0000` recursively in `desired`/`actual` keys and strings, and raised the canonical ceiling on `desired`/`actual` from 8,192 to 65,536 bytes so a full 64 × 512-byte exclusion set fits with JSON escaping.
- **Closed `READ COMMITTED` global-policy snapshot split and `builtin_policy_version = 0` mismatch (`PR-175`, `MT-113`, `MT-114`):** required reading `platform_state` and `global_policies` in one SQL statement (`LEFT JOIN`), bumped `platform_state.builtin_policy_version = GREATEST(builtin_policy_version, 1)` in migration `0010`, and required unchanged-`sha256` upserts to still refresh `global_policy_version`/`builtin_policy_version`/`unsupported_families`/`compiled_at` and clear `devices.policy_lease_until` so `app.x_due_recompile` never loops.
- **Preserved last verified protections on incompatible agents and closed `hello` / rate-limit delivery gaps (`PR-175`, `MT-115`):** stopped sending empty `families: {}` `policy.set` frames (protecting `PR-108`/`PR-149`), triggered initial compile on `hello` whenever `compiled_policies` is missing even for `policy_schemas: {}`, added per-connection deferred `policy_retry_deadline` for the 60-second `policy_set_min_interval` with explicit bounded map eviction, cleared stale `policy_refused_*` whenever `reported_policy_sha256` catches up, required non-null `policy_hello_sha256` for refusal records, and clarified `4403` revocation/archive handling.
- **Completed Defender report parity (`PR-173`, `PR-174`):** added `owner?: PolicyOwner` (`DF-59`) to `unlisted_exclusions` entries, aligned `ExclusionKind` to the five `ownrmm_proto::policy::ExclusionKind` variants, added `unmanaged_asr_rules` (`DF-26`), fixed the eight canonical `UnmetDependency` codes (`DF-18`/`DF-23`), noted bare map-name rejection on `1.0`, clarified `entries` `0..=64` + UTF-8 char-boundary truncation + `effective_limits.frame_bytes_to_server`, added `PR-56` table rows and TOC links, and defined agent sequence fast-forward on `stale`.
- **Fixed `MT-95` place-13 sub-ordering and `0010` schema checks (`MT-113`, `MT-114`):** fixed `Place::Policy < Place::PolicyAssignment < Place::CompiledPolicy < Place::Compliance < Place::Alert` (moving `Alert` last among place-13 variants for `P2.6`), wired all four into `ordered_by_key`, restricted affected-device compilation to `revoked_at IS NULL`, added explicit `owner` / `(collected_at IS NULL) = (time_source IS NULL)` / `device_policy_reports` CHECK constraints, and noted overflow-safe `make_interval` conversion for `collected_at_ms`.

## Event log monitoring · 2026-12-21 (`P2.6c`)

Paired with [alerting.md](alerting.md) (`AL-2`, `AL-4`, `AL-6` to `AL-8`, `AL-12`) and [multi-tenancy.md](multi-tenancy.md#incident-tracking-and-alerts--2026-12-21-p26c) (`MT-130` to `MT-132`). No existing frame of version 1 changes: bounded event-log match observations are negotiated as an optional v1 feature (`event-log.v1`, `PR-122`) adding two frame types (`event_log.report` and `event_log.report_ack`).

- **PR-178.** *Feature `event-log.v1` and `event_log.report` (`AL-2`, `AL-12`, `PR-12`, `PR-121`, `PR-122`, `PR-140`, `PR-146`).* Both peers announce `event-log.v1` in `hello.features` and `welcome.features` when they support it (`PR-122`). While on an authenticated session where `event-log.v1` is in force and a valid `PR-53` `server_estimate` clock is held (never offline and never against an older server lacking `event-log.v1`), the agent periodically evaluates its configured event-log watch rules (default cadence 5 minutes = `300,000` ms, matching `AL-12`'s `stale_after_ms = 660,000` ms; polling immediately on session start if no poll has run or at least one interval has elapsed) and sends one `event_log.report` frame per completed poll cycle, bounded by `effective_limits.frame_bytes_to_server` (at most 256 KiB, `PR-140`). In accordance with `PR-12` and `PR-121`, `event_log.report` and `event_log.report_ack` are decoded via explicit `Value` readers that ignore unknown object members (so future observation fields remain forward-compatible) while refusing explicit `null` for known optional members and refusing empty arrays for omitted-when-empty fields.
  - *Zero raw event message text on the wire (`AL-2`, `TM-26`, `TM-34`):* `event_log.report` carries only structured counts, timestamps, event IDs, record IDs, and bounded provider names read from Windows Event Log system header properties (`EvtRenderContextSystem`). Raw event message text, formatted descriptions, and user-data XML payloads are never read for monitoring and never transmitted.
  - *Built-in watch rules (`Q-110`):* until per-tenant monitor authoring lands, both agent and server share three default zero-noise Windows `System` channel rules (`match_window_ms = 900,000`, `quiet_recovery_ms = 900,000`, `min_matches = 1`): `system_disk_errors` (Event IDs `7`, `55`, providers `disk` / `Ntfs` / `Microsoft-Windows-Ntfs`, `min_level = error`, `severity = high`), `system_bugcheck` (Event ID `1001`, providers `Microsoft-Windows-WER-SystemErrorReporting` / `BugCheck`, `min_level = error`, `severity = high`), and `system_unexpected_shutdown` (Event IDs `41`, `6008`, providers `Microsoft-Windows-Kernel-Power` / `EventLog`, `min_level = error`, `severity = warning`). Level matching handles Windows `Level = 0` (`LogAlways`, used by Security audits) explicitly: `critical` matches `{1}`, `error` matches `{1, 2}`, `warning` matches `{1, 2, 3}`, `information` matches `{0, 1, 2, 3, 4}`, and `verbose` matches `{0, 1, 2, 3, 4, 5}` (XPath filters never use `Level<=N` for `critical`/`error`/`warning`).
  - *Local event-window boundary and Windows property normalization:* for each rule, the agent pushes `EventID`, exact `Level` set, `Provider` (when configured), and a padded `@SystemTime` bound (`window_ms + 60,000` ms) into its Windows `EvtQuery` (`EvtQueryChannelPath | EvtQueryReverseDirection`, bounded to at most `1,000` scanned records per rule per poll with bounded batch reads and RAII `EvtClose` cleanup), reads unqualified 16-bit `EvtSystemEventID` (`EvtVarTypeUInt16`, promoted to `u32` without `Qualifiers`), `EvtSystemLevel` (`EvtVarTypeByte`, defaulting `Null` to `0`), `EvtSystemTimeCreated` (`EvtVarTypeFileTime`), `EvtSystemEventRecordId` (`EvtVarTypeUInt64`), and `EvtSystemProviderName` (`EvtVarTypeString`), and counts records whose `TimeCreated` falls inside `[local_wall_now_ms.saturating_sub(window_ms), local_wall_now_ms]` (inclusive on both boundaries on the endpoint's OS UTC clock so endpoint-to-server wall-clock skew cannot distort the local lookback window). If the agent reaches the 1,000-record scan cap before exhausting the query with `match_count == 0` (cannot prove zero matches), it reports `status = "partial"` (`match_count = 0`, `truncated = false`, failing closed as `NoOpinion` on the server rather than falsely clearing an active incident); if `match_count > 0` when the scan cap is reached, it reports `status = "ok"` with `truncated = true`. Before encoding, `latest_event_ms` (from pre-1970 or `> 2^53 - 1` timestamps) and `latest_record_id` (`> 2^53 - 1`) are omitted (`None`), and raw provider names are trimmed, stripped of `char::is_control`, truncated on a UTF-8 character boundary to at most `128` bytes, and skipped if empty.
  - Top-level members of `event_log.report`:

    | Member | Value |
    | --- | --- |
    | `report_id` | unique identifier for this checkpoint (`Id`, PR-16), kept unchanged across retries and reconnect replays (`AL-4.3`) |
    | `sequence` | strictly monotonic integer per agent process lifetime in `1..=(2^53 − 1)` (correlates retries and acks; server idempotency and ordering rest on `report_id` and `collected_at_ms` per `AL-4.3`/`AL-6.1`) |
    | `collected_at_ms` | endpoint checkpoint timestamp in Unix milliseconds (`0..=(2^53 − 1)`, PR-15, PR-53) |
    | `time_source` | `"server_estimate"` (PR-53) or `"device_wall_clock"` |
    | `observations` | non-empty array of `1..=32` `EventLogRuleObservation` objects with strictly unique `rule_key` values |

  - Each `EventLogRuleObservation` object has:

    | Member | Value |
    | --- | --- |
    | `rule_key` | rule identifier (`^[a-z0-9][a-z0-9_.-]{0,63}$`, 1 to 64 ASCII bytes) |
    | `channel` | Windows Event Log channel name (`1..=128` UTF-8 bytes, `channel.trim() == channel`, no `char::is_control`) |
    | `status` | one of `"ok"`, `"not_applicable"`, `"unavailable"`, `"access_denied"`, `"partial"` (`ObservationStatus`) |
    | `window_ms` | lookback window length in milliseconds (`1..=604,800,000`, matching `AL-6` 7-day ceiling) |
    | `match_count` | non-negative 32-bit integer (`0..=4,294,967,295`); must be `0` when `status` is `not_applicable`, `unavailable`, or `access_denied` |
    | `truncated` | boolean, `true` iff the agent reached its per-rule event scan cap with `match_count > 0` before exhausting the window; must be `false` when `match_count == 0` or `status` is `not_applicable`, `unavailable`, or `access_denied` |
    | `matched_event_ids` | optional non-empty, strictly sorted ascending array of `1..=16` unique 32-bit unsigned Windows Event IDs observed among matches; omitted when empty (never `[]`, never `null`) and forbidden when `match_count == 0` |
    | `latest_event_ms` | optional Unix millisecond timestamp (`0..=(2^53 − 1)`) of the newest matched event (display metadata only); forbidden when `match_count == 0` and omitted (never `null`) when unknown |
    | `latest_record_id` | optional Windows `EventRecordID` (`0..=(2^53 − 1)`) of the newest matched event; forbidden when `match_count == 0` and omitted (never `null`) when unknown |
    | `sample_providers` | optional non-empty, strictly sorted ascending array of `1..=8` unique provider names (each `1..=128` UTF-8 bytes, `p.trim() == p`, no `char::is_control`); omitted when empty (never `[]`, never `null`) and forbidden when `match_count == 0` |

  Any structural violation makes the frame `invalid` (PR-57).

- **PR-179.** *`event_log.report_ack`, server allowlist, and idempotent evaluation (`AL-2`, `AL-4`, `AL-8`, `AL-12`, `MT-131.3`, `PR-122`).* The server answers every structurally valid `event_log.report` with `event_log.report_ack` (a reply frame requiring `re`, set to the report frame's `seq`):

  | Member | Value |
  | --- | --- |
  | `report_id` | the report's `report_id` |
  | `sequence` | the report's `sequence` |
  | `status` | `"accepted"`, `"duplicate"`, or `"rejected"` |
  | `reason` | required on `"rejected"` (`"archived_tenant"`, or `"invalid_report"` reserved for future semantic rejections); absent (never `null`) otherwise |

  On receiving a structurally valid `event_log.report`:
  1. *Archived tenant (`MT-7`) and device revocation (`PR-110`) checked first:* before any `time_source`, `status`, or allowlist short-circuit, the server checks tenant/device status on a lock-free `REPEATABLE READ, READ ONLY` snapshot (fast-pathing `ctx.scope.is_read_only()` to `archived_tenant`). If the tenant is archived, answer `rejected` (`archived_tenant`) and write nothing. If the device is revoked or missing, close the channel with `4403` and write nothing. If a concurrent archive or revocation occurs mid-loop (`SkippedInactive`), re-check tenant vs device status so archived tenants always receive `rejected` (`archived_tenant`) and revoked devices always close with `4403`.
  2. *Authoritative server rule allowlist (`AL-2`, `TM-10`):* the server matches incoming observations strictly against its sanitized configured rules (`Bounds::event_log_rules`, each validated with `rule_key` matching `^[a-z0-9][a-z0-9_.-]{0,63}$`, `channel` 1..=128 B trimmed no control chars, `min_matches` in `1..=1,000`, `match_window_ms` in `1..=604,800,000`, and `quiet_recovery_ms <= 604,800,000`). Observations for unconfigured `rule_key` values are ignored without writing `app.monitor_states` rows, so a compromised endpoint cannot create unbounded monitor state and newer agents remain forward-compatible with older servers. The server's configured `channel`, `min_matches`, `match_window_ms`, `quiet_recovery_ms` (applied as `MonitorPolicyConfig.recovery_ms`), and `severity` are authoritative.
  3. *Fail-closed observation preconditions (`AL-6.1`, `AL-12`, `Q-50`):* reports with `time_source != "server_estimate"`, or observations with `status != "ok"`, `obs.channel` differing from the configured rule's channel (ASCII case-insensitively), `obs.window_ms != rule.match_window_ms`, or (`obs.truncated == true && obs.match_count < rule.min_matches`) yield `MonitorEval::NoOpinion` (zero DB writes, never alerting, never falsely resolving active incidents, and never clearing `observation_stale`). When `status == "ok"`, `truncated == true`, and `match_count >= rule.min_matches`, `match_count` evaluates as failing (fail-closed alerting during event storms).
  4. *Evaluation, canonical alert `detail`, and replay stability (`AL-2`, `AL-4.3`, `AL-12`, `MT-131.3`):* each eligible rule runs sequentially in its own short `MT-131.3` transaction (`Tenant (8, S) -> Device (11, E) -> MonitorState (13, E) -> Alert (13, E)`) via `ownrmm_policy::monitor::evaluate_event_log_matches` and `evaluate_monitor` using observation key `event_log:<report_id>` (`46` bytes) and `observed_at_ms = report.collected_at_ms`. Alert `detail` holds only `{ "rule_key", "channel" (server authoritative), "match_count", "min_matches", "match_window_ms", "truncated", "matched_event_ids"?, "latest_event_ms"?, "latest_record_id"?, "sample_providers"? }`. Healthy and sub-threshold observations with no existing `monitor_states` row allocate zero idle rows. Quiet-window resolution emits `AlertEventKind::Resolved` with `resolved_reason = "stale_quiet_window"` and `notify_eligible = true`. On transient database error, the server logs `event_log_monitor_eval_failed` (error kind only, zero endpoint text) and closes the channel with `1001` before replying so the agent retries idempotently with the same `report_id`.
  5. *Ack status:* answer `duplicate` iff at least one evaluated rule returned `DuplicateOrOutOfOrder` **and** zero rules persisted a state update (`wrote == false`); otherwise answer `accepted` (replaying an all-healthy checkpoint that allocated zero `monitor_states` rows returns `accepted` and remains idempotent).
  6. *Agent queue, correlation, and retry handling:* the agent maintains a bounded in-memory queue of pending `event_log.report` checkpoints (at most 8 entries, evicting the oldest when full and clearing `in_flight` if the evicted entry was in flight; cleared and reset on local device identity reset) keeping each checkpoint's `report_id` and `sequence` unchanged across retries and reconnects. Incoming `event_log.report_ack` correlates by `re == Some(in_flight.frame_seq)` or `(ack.report_id, ack.sequence) == (in_flight.report_id, in_flight.sequence)`, removing the matching `(report_id, sequence)` entry on `accepted`, `duplicate`, `rejected` (`invalid_report`), or `error` (`invalid`) referencing `in_flight.frame_seq` (and dropping any report that fails `Framed::encode(limits)` so it cannot head-of-line block). On `rejected` (`archived_tenant`) or any non-`invalid` `error` referencing `in_flight.frame_seq`, the agent retains the report and pauses event-log uploads for the remainder of the session (resetting on reconnect). On ack timeout (`30 s`), the agent retransmits the same checkpoint with a fresh WebSocket `seq` and unchanged `report_id` / `sequence`.

- **PR-180.** *Time at the source (`PR-53`, `PR-146`, `PR-166`, `PR-176`).* The server never trusts `latest_event_ms` for ordering, acceptance, or freshness, and applies `AL-6.1` clock-skew (`+300,000` ms) and staleness (`stale_after_ms`) bounds to `collected_at_ms` only when `time_source == "server_estimate"`. Endpoint-supplied `sample_providers` strings are untrusted plain-text display data (`AL-2`) and never enter `title`, `dedup_key`, logs, or URLs.

- **PR-181.** *Compatibility (`PR-120` to `PR-124`, `PR-149`).* Neither peer sends `event_log.report` or `event_log.report_ack` unless both announced `event-log.v1`. A receiver that reads either frame when `event-log.v1` is not in force answers `error` with `not_allowed` and keeps the connection open. `event-log.v1` is independent of `job.start-grant`, `inventory.v1`, and `policy.report.v1`; base v1 frames (`01.json` to `22.json`) are unchanged byte-for-byte.

### Independent reading · 2026-12-21 (`P2.6c` Session 11)

Done inside the authoring session's run by a fresh-context reader (`Q-87`) across `PR-178`–`PR-181` and `AL-12` against `multi-tenancy.md`, `ownrmm-proto`, `ownrmm-policy`, `ownrmm-db`, `ownrmm-server`, and `ownrmm-agent-core` without author reasoning. All 8 findings were incorporated before coding:

- **Fixed `SubThreshold` flapping and debounce state-machine bug (`AL-12`, `ownrmm-policy::monitor`):** `MonitorEval::SubThreshold` now resets `Debouncing -> Healthy`, resets `flap_stable_since_ms = Some(now_ms)` when `flapping == true`, and sets `last_sample_failing = None` (with `Failing`/`Healthy` checking `prev != Some(true)` / `prev != Some(false)`) so sub-threshold events can never falsely clear flapping or combine non-consecutive failing samples.
- **Fixed `PR-179` replay ack status and archived/revoked pre-check order:** changed `duplicate` ack rule to `any_duplicate && !any_wrote` (so multi-rule reports with unallocated healthy rules still answer `duplicate` on replay while preserving mid-loop crash recovery), required tenant/device status checks ahead of `DeviceWallClock`/`NoOpinion`/allowlist short-circuits, and required distinguishing `archived_tenant` (`rejected`) vs `device_revoked` (`4403`) on mid-loop `SkippedInactive`.
- **Hardened Windows Event Log query and scan-cap semantics (`PR-178`):** added storage provider allowlist (`disk`, `Ntfs`, `Microsoft-Windows-Ntfs`) to `system_disk_errors` to prevent Kerberos Event ID 7 false positives on domain controllers, mandated `status = "partial"` when hitting the 1,000-record scan cap with `match_count == 0`, pinned unqualified 16-bit `EvtSystemEventID`, padded `@SystemTime` XPath + exact Rust window filtering, explicit non-`0` XPath level predicates, and agent-side timestamp/provider sanitization before encoding.
- **Tightened `EventLogRuleConfig`, wire codecs, and agent queue lifecycle (`PR-178`, `PR-179`, `AL-12`):** enforced `quiet_recovery_ms` -> `config.recovery_ms`, `min_matches <= 1,000`, and strict `rule_key`/`channel`/window bounds; clarified `trim() == s`, forbidden `latest_event_ms`/`latest_record_id` on `match_count == 0`, explicit `Value` codecs, reserved `"invalid_report"`, process-scoped `sequence`, canonical `detail` + `AlertEventKind::Resolved` (`stale_quiet_window`), session-only polling with `ServerEstimate`, immediate first poll, session-pause on `archived_tenant`/non-`invalid` errors, `(report_id, sequence)` removal, head-eviction `in_flight` clearing, encode-failure drop, and identity-reset queue clear.

## Agent uninstall · 2026-12-21 (`P2.6f`)

Paired with [alerting.md](alerting.md#12-agent-removal-alert-al-42-p26f) (`AL-17`, `AL-42`) and [multi-tenancy.md](multi-tenancy.md#agent-uninstall-reporting-and-history--2026-12-21-p26f) (`MT-139` to `MT-142`). No existing frame of version 1 changes: remote uninstall commands and authenticated removal reports (timing in PR-184) are negotiated as an optional v1 feature (`uninstall.v1`, `PR-122`, `PR-149`) adding three frame types (`agent.uninstall`, `agent.uninstall_report`, and `agent.uninstall_ack`).

- **PR-182.** *Feature `uninstall.v1` and authentication boundary (`PR-44` to `PR-48`, `PR-58`, `PR-122`, `PR-149`, `PR-162`, `TM-4`).*
  1. Both peers announce `uninstall.v1` in `hello.features` and `welcome.features` when they support it. `uninstall.v1` is independent of `job.start-grant`, `inventory.v1`, `policy.report.v1`, and `event-log.v1`; base v1 frames (`01.json` to `22.json`) are unchanged byte-for-byte.
  2. Neither peer sends `agent.uninstall`, `agent.uninstall_report`, or `agent.uninstall_ack` unless both peers announced `uninstall.v1`. A receiver that reads any of these frames when `uninstall.v1` is not in force answers `error` with `not_allowed` and keeps the connection open (`PR-122`, `PR-149`).
  3. **No unauthenticated removal reports (`PR-44` to `PR-48`, `PR-162`, `TM-4`):** The agent listener exposes no unauthenticated HTTP endpoint for uninstall reports (its allowlist stays `POST /v1/agent/enroll` and `GET /v1/agent/channel`). `agent.uninstall_report` is accepted **only** over an authenticated WebSocket device channel after `challenge`/`auth`/`welcome` and `hello` (`PR-58`; arriving before `hello` answers `error` with `not_allowed`). Any unauthenticated HTTP request, pre-`welcome` frame, forged or mismatched Ed25519 signature, unknown device, or revoked device is rejected (`404`/`4400`/`4401`/`4403`) and writes zero confirmed removal records or alerts.
  4. **Old/new peer compatibility (`PR-149`):**
     - *Old agent + new server:* If an operator requests remote uninstall for a device connected without `uninstall.v1`, the server does **not** send `agent.uninstall` (preserving the channel and avoiding `unknown_type`), keeps the uninstall request `pending`, and reports `agent_supports_uninstall: Some(false)` to the operator so the console indicates an agent upgrade is required.
     - *New agent + old server:* During a local uninstall against a server that did not announce `uninstall.v1`, the agent skips sending `agent.uninstall_report` and continues local removal without breaking the old server. Any incomplete cleanup still falls under PK-21. The device naturally transitions to `offline` on the old server.

- **PR-183.** *`agent.uninstall` (Server → Agent remote uninstall command, `PR-12`, `PR-15`, `PR-16`, `PR-121`, `TM-34`, `TM-53`).* Sent by the server when an operator with `Action::UninstallAgent` (step-up required) creates a pending uninstall request (`POST /api/v1/tenants/{tenant_id}/devices/{device_id}/uninstall`, triggered via `commit_then` on the live channel), or when a device with any `status = 'pending'` uninstall request (regardless of whether `dispatched_at` was set previously) connects and completes `hello` with `uninstall.v1` negotiated while the server is not in restore quarantine (`!state.scheduler.is_quarantined()`, `TM-53`). It is a non-reply frame (`is_reply() == false`) decoded via an explicit `Value` reader that ignores unknown object members (`PR-12`, `PR-121`) while refusing explicit `null` for known optional members. It carries zero operator PII or internal operator identifiers (`TM-34`):

  | Member | Value |
  | --- | --- |
  | `request_id` | unique identifier of the server's persisted `app.device_uninstall_requests` row (`Id`, PR-16) |
  | `requested_at_ms` | server timestamp when the operator requested removal (`0..=(2^53 − 1)`, PR-15) |

  Any structural violation makes the frame `invalid` (PR-57). Sending `agent.uninstall` never marks the device `agent_removed` by itself: confirmation happens solely upon durable receipt of `agent.uninstall_report` (`PR-184`, `PR-185`). `agent.uninstall` invokes only the agent's own built-in removal path (never executing server-supplied scripts or arbitrary processes; `P4.6` records this path explicitly).

- **PR-184.** *`agent.uninstall_report` (Agent → Server final frame before key erasure, `PR-12`, `PR-15`, `PR-16`, `PR-51`, `PR-53`, `PR-66`, `PR-121`, `AL-2`, `TM-26`, `TM-37`).* Non-reply frame (`re` not required) sent by the agent (or uninstaller acting with the enrolled device's Ed25519 key over `GET /v1/agent/channel`). Local uninstallers (`cli`, `script`, `msi`) stop the `ownrmm-agent` service and close its live channel cleanly before opening the reporting connection to avoid false `PR-51` `duplicate_identity` (`live_pong`) alerts.

  - Except for the local MSI case below, the agent or uninstaller reports before deleting the service, binary and device key. For `service_command` the running service reports over its own live channel before initiating detached local removal, even when a package installed the agent (PK-22).
  - **Local Windows Installer removal only** (`msi`, Q-259, PK-19). The saved copy attempts the report in the first commit action, after Windows' service and program removal step and before key erasure. A file held open can await restart (PK-21). Cancellation runs no commit action, sends no MSI report and never counts as completed removal.

  Decoded via an explicit `Value` reader that ignores unknown object members (`PR-12`, `PR-121`) and refuses explicit `null` for optional members. Bounded strictly by `effective_limits.frame_bytes_to_server` (`AgentFrame::type_limit`, matching `policy.report` and `event_log.report`). Every endpoint-supplied actor string is untrusted display data (`AL-2`, `PR-66`, `TM-26`, `TM-37`):

  | Member | Value |
  | --- | --- |
  | `report_id` | unique identifier for this uninstall attempt (`Id`, PR-16), kept unchanged across retries if `agent.uninstall_ack` is lost (`AL-4.3`) |
  | `source` | `"local"` (initiated on the machine) or `"remote_operator"` (in response to `agent.uninstall`) |
  | `request_id` | `Id`; **required** when `source == "remote_operator"`, **forbidden** (must be absent) when `source == "local"` |
  | `mechanism` | `"cli"` (`ownrmm-agent uninstall`), `"script"` (`uninstall.ps1`), `"msi"` (Windows Installer, `P4.4`), `"service_command"` (running service handling `agent.uninstall`), or `"unknown"` |
  | `actor` | `UninstallActorReport` object describing who initiated removal on the endpoint |
  | `collected_at_ms` | endpoint timestamp when removal began (`0..=(2^53 − 1)`, PR-15) |
  | `time_source` | `"server_estimate"` (PR-53) or `"device_wall_clock"` |

  Each `UninstallActorReport` object has:

  | Member | Value |
  | --- | --- |
  | `kind` | `"windows_account"`, `"unix_user"`, `"system"`, or `"unknown"` |
  | `name` | optional UTF-8 string (`1..=256` bytes, `s.trim() == s`, no `char::is_control()`); **required** for `"windows_account"` and `"unix_user"`, optional for `"system"`, **forbidden** (must be absent) for `"unknown"` |
  | `sid` | optional ASCII string (`1..=128` bytes, strictly `[A-Za-z0-9-]+`); optional for `"windows_account"` and `"system"`, **forbidden** (must be absent) for `"unix_user"` and `"unknown"` |

  Any structural or cross-field violation makes the frame `invalid` (PR-57). When Windows does not record or the uninstaller cannot determine the invoking account (e.g., stripped token, unreadable caller identity, or non-interactive fallback), the agent sends `actor: { "kind": "unknown" }`.

- **PR-185.** *`agent.uninstall_ack` (Server → Agent durable receipt) and missing-receipt / power-loss semantics (`PR-57`, `PR-110`, `PR-122`, `MT-7`, `MT-139`, `MT-140`, `AL-17`, `AL-42`, `TM-50`).* The server answers every structurally valid `agent.uninstall_report` (after `hello` with `uninstall.v1` negotiated) with `agent.uninstall_ack` (a reply frame requiring `re` set to the report frame's `seq`), decoded via an explicit `Value` reader ignoring unknown object members and refusing explicit `null` for optional members:

  | Member | Value |
  | --- | --- |
  | `report_id` | the report's `report_id` |
  | `status` | `"accepted"`, `"duplicate"`, `"already_removed"`, or `"rejected"` |
  | `confirmed_at_ms` | server durable confirmation timestamp (`0..=(2^53 − 1)`); **required** on `"accepted"`, `"duplicate"`, and `"already_removed"`, **forbidden** on `"rejected"` |
  | `reason` | `"archived_tenant"` or `"unknown_request"`; **required** on `"rejected"`, **forbidden** otherwise |

  Server processing order inside one tenant-scoped transaction (`MT-140`):
  1. *Archived tenant (`MT-7`):* answer `rejected` (`archived_tenant`) and write nothing.
  2. *Device revoked or missing (`PR-110`):* close the channel with `4403` and write nothing.
  3. *Already confirmed removed (`app.device_uninstall_history` already holds a row for `(tenant_id, device_id)`):* write nothing (zero duplicate history rows, alerts, or audit entries); answer `duplicate` with the stored `confirmed_at_ms` if `stored.report_id == report.report_id`, else `already_removed` with the stored `confirmed_at_ms`.
  4. *Remote request verification (`source == "remote_operator"`):* require a matching `pending` row in `app.device_uninstall_requests` for `(tenant_id, device_id, id = report.request_id)`. If absent or not `pending`, write nothing and answer `rejected` (`unknown_request`), preventing a compromised endpoint from forging an operator-attributed uninstall. When found, transition the request to `confirmed` (`dispatched_at = coalesce(dispatched_at, now)`, `resolved_at = now`) and attribute the confirmed history authoritatively to `actor_kind = "operator"`, `operator_id = request.requested_by` (ignoring endpoint-supplied actor strings for operator attribution).
  5. *Local removal (`source == "local"`):* supersede any unrelated `pending` `app.device_uninstall_requests` row for that device (`status = 'superseded_local'`, `resolved_at = now`) and persist the endpoint's bounded `actor` (`windows_account` / `unix_user` / `system` / `unknown`).
  6. *Atomic state transition and receipt:* in the same transaction (following `MT-140`'s lock order), set `devices.agent_removed_at = now_ms`, `devices.connected = false`, `devices.policy_lease_until = NULL`; end any unfinished `app.jobs` for this device (`state IN ('queued', 'sent', 'acknowledged', 'granted', 'running')`) as `state = 'interrupted'` (`finished_at = now`, `secret_env_sealed = NULL`, `secret_key_version = NULL`, `lease_until = NULL`, `restore_reconcile_needed = false`, `cancel_resolved_at = coalesce(cancel_resolved_at, now)` when `cancelled_at IS NOT NULL`, `TM-50`, `PR-144`); insert the immutable `app.device_uninstall_history` row with a server-generated UUID `id` (`MT-12`) and `report_id = report.report_id`; clear `sites.site_offline_lease_until = NULL` for every site in `{d.site_id} ∪ {m.site_id WHERE m.device_id = d.id AND m.recovered_at IS NULL}` in ascending UUID order (`AL-17.2`); clear `stale_due_at`/`lease_until` on device-scoped `app.monitor_states` (leaving open security/health alerts untouched so uninstalling the agent never hides open alerts); open the dedicated `agent_removed` alert (`AL-42`); close any active `app.site_offline_members` row for the device (`recovered_at = now_ms`, `AL-17`); and append `device.agent_removed` to `app.audit_events`. On a transient database error, log error kind only (zero endpoint text) and close the channel with `1001` (`Going Away`) without sending a false `agent.uninstall_ack` so the agent may retry safely. After commit, send `agent.uninstall_ack` (`status: "accepted"`, `confirmed_at_ms: now_ms`), wake the site-offline sweeper and alert delivery coordinator, and close the channel cleanly (`1000` Normal Closure) after flushing the receipt frame. On `duplicate` or `already_removed`, flush `agent.uninstall_ack` and close cleanly (`1000`).
  7. *Missing receipt and sudden power loss (`P2.6f`):*
     - If power loss, disconnection or removal leaves the server without a committed removal record, `devices.agent_removed_at` stays `NULL`, zero `device_uninstall_history` rows are written, zero `agent_removed` alerts open, any pending remote uninstall request stays `pending`, and the device transitions naturally to **`offline`** under `AL-17`.
     - After sending `agent.uninstall_report`, the agent waits up to a bounded receipt deadline (`10 seconds` default) for `agent.uninstall_ack` matching `report_id` / `re`. If the connection drops before receipt during a local uninstall, the agent logs the missing receipt without secrets. Local removal continues even if the connection drops or the deadline expires without a receipt. Without a receipt, the caller cannot tell whether the server recorded the removal. If the receipt was lost after commit, the history, audit entry and `agent_removed` alert (AL-42) stand. A retry with the same `report_id` receives `duplicate` idempotently (PR-185.3, PR-186.3).
     - A local removal mark is no receipt. Even a confirming receipt establishes only the server record. Local cleanup can still be incomplete (PK-21, PK-27).

- **PR-186.** *Time at the source and post-removal channel behavior (`PR-53`, `PR-110`, `PR-146`, `MT-40`, `MT-140`, `MT-142`).*
  1. The server stores `collected_at_ms` (converted via overflow-safe day-split timestamp arithmetic for the full `0..=(2^53 − 1)` range, `MT-139.3`) and `time_source` beside its own `confirmed_at_ms` and never trusts `collected_at_ms` to accept, reject, or order uninstall reports.
  2. Once `devices.agent_removed_at` is set, `app.x_presence_flush`, `app.x_insert_metric_samples`, `app.x_due_recompile`, and `app.x_due_offline_sites` all ignore the device so lagging presence/metric batches never flip `connected` back to `true`, insert post-removal samples, trigger recompilation, or group the device into `device_offline`.
  3. **Post-removal channel restriction (lost-ack retry only):** An unrevoked `agent_removed` device may still complete handshake + `hello` solely so a lost-ack retry of `agent.uninstall_report` receives `duplicate`/`already_removed` and closes `1000` (`PR-185.3`). While `devices.agent_removed_at IS NOT NULL`: `hello` records `hello_received` and `negotiated_features` only (skipping policy compilation/delivery, `record_journal_id`, `replay_after_hello`, and `job_wake`), and any non-`hello`, non-`agent.uninstall_report` frame (`heartbeat`, `inventory.chunk`, `policy.report`, `event_log.report`, `remote_access.report`, `policy.ack`, `job.*`, `update.status`) is answered with `error` `not_allowed` without mutating DB, metrics, inventory, or monitor state.
  4. Job creation and dispatch refuse `agent_removed` devices (`device_agent_removed`, `MT-140.3`). Revoking an `agent_removed` device (`PR-110`) preserves `agent_removed_at` and its immutable `device_uninstall_history` row while permanently invalidating its Ed25519 key (`4403`). Re-enrolling the machine with a new enrollment token creates a new device identity (`D-11`) while preserving the prior device's confirmed uninstall history.

### Independent reading · 2026-12-21 (`P2.6f` Session 1)

Done inside the authoring session's run by a fresh-context reader (`Q-87`) across `docs/spec/protocol.md` (`PR-182`–`PR-186`, `PR-56`), `docs/spec/alerting.md` (`AL-17`, `AL-42`), and `docs/spec/multi-tenancy.md` (`MT-9`, `MT-139`–`MT-142`) against `BUILD.md`, `threat-model.md`, migrations `0002`/`0005`/`0014`/`0015`, `ownrmm-proto`, `ownrmm-db`, and `ownrmm-server` without author reasoning. Section 10's permission table was verified unchanged and matching `authz.rs` cell-for-cell. All 11 findings were incorporated before coding:

- **Eliminated cross-tenant PK oracle & `interval` overflow (`PR-185.3`, `PR-186.1`, `MT-139.3`):** separated server-generated `device_uninstall_history.id` (`MT-12`) from untrusted `report_id` (`MT-82`), switched `PR-185.3` duplicate check to `stored.report_id == report.report_id`, and mandated day-split `make_interval` conversion for `collected_at_ms` up to `2^53 - 1`.
- **Closed post-removal channel, job-secret, and `duplicate_identity` gaps (`PR-184`, `PR-185.6`, `PR-186.2`–`PR-186.3`):** required local uninstallers to stop the service before opening the reporting connection (avoiding false `PR-51` `live_pong` alerts); restricted `hello` and answered `not_allowed` to non-uninstall frames on `agent_removed` devices while preserving lost-ack `duplicate` retries; ended unfinished `app.jobs` as `interrupted` and erased `secret_env_sealed` (`TM-50`) at `Place::Job (12)` during `confirm_device_uninstall`; cleared `site_offline_lease_until` across `{d.site_id} ∪ active member sites`; and specified `1001` close on transient DB error.
- **Completed protocol tables & `PR-183` dispatch guards (`PR-118`, `PR-122`, `PR-183`, `PR-184`):** added `1000` (`normal closure`) to `PR-118`/`channel::close`, updated `PR-122` to five features, pinned `agent.uninstall_report` frame size to `effective_limits.frame_bytes_to_server` and non-reply status, and required re-sending `agent.uninstall` on `hello` for any `pending` request while not in restore quarantine (`TM-53`).

## Remote-access observations · 2026-12-22 (`P2.6`)

Paired with [remote-access-catalog.md](remote-access-catalog.md), [alerting.md](alerting.md#13-unapproved-remote-access-product-detection-al-43-al-44-p26) (`AL-43`, `AL-44`), and [multi-tenancy.md](multi-tenancy.md#remote-access-allowlist-rustdesk-relay-settings-and-device-observations--2026-12-22-p26) (`MT-143` to `MT-145`). No existing frame of version 1 changes: bounded running-process executable basenames and structured RustDesk relay identity observations are negotiated as an optional v1 feature (`remote-access.v1`, `PR-122`, `PR-149`) adding two frame types (`remote_access.report` and `remote_access.report_ack`), while existing `inventory.v1` `software` and `services` sections feed the `installed_software` and `services` evidence sources directly.

- **PR-187.** *Feature `remote-access.v1` and compatibility (`PR-58`, `PR-120` to `PR-124`, `PR-149`, `PR-186.3`).*
  1. Both peers announce `remote-access.v1` in `hello.features` and `welcome.features` when they support it. `remote-access.v1` is independent of `job.start-grant`, `inventory.v1`, `policy.report.v1`, `event-log.v1`, and `uninstall.v1`; base v1 frames (`01.json` to `22.json`) are unchanged byte-for-byte.
  2. Neither peer sends `remote_access.report` or `remote_access.report_ack` unless both peers announced `remote-access.v1`. A receiver that reads either frame when `remote-access.v1` is not in force — or before `hello` (`PR-58`), or on a device with `devices.agent_removed_at IS NOT NULL` (`PR-186.3`) — answers `error` with `not_allowed` and keeps the connection open.
  3. **Old/new peer compatibility (`PR-149`):**
     - *Old agent + new server:* An agent that does not announce `remote-access.v1` keeps operating normally; the server still evaluates `unapproved_remote_access` from its `inventory.v1` `software` and `services` sections, while `running_processes` and RustDesk relay state stay unobserved (never falsely granting RustDesk's `D-19` trusted-relay exception).
     - *New agent + old server:* Against a server that did not announce `remote-access.v1`, the agent omits `remote_access.report` cleanly without sending unknown frames.

- **PR-188.** *`remote_access.report` (Agent → Server bounded observation frame, `PR-12`, `PR-15`, `PR-16`, `PR-53`, `PR-66`, `PR-121`, `AL-2`, `TM-26`, `TM-34`, `TM-37`, `IN-12`).* Non-reply frame (`re` not required) sent by the agent after `hello` (on startup, on change, and on a default 5-minute cadence `DEFAULT_REMOTE_ACCESS_POLL_INTERVAL_MS = 300_000` ms). Decoded via an explicit `Value` reader that ignores unknown object members (`PR-12`, `PR-121`) while refusing explicit `null` for known optional members. Bounded strictly by `effective_limits.frame_bytes_to_server` (`AgentFrame::type_limit`, matching `policy.report` and `event_log.report`).

  | Member | Value |
  | --- | --- |
  | `report_id` | unique identifier for this report (`Id`, PR-16), preserved across retries until `remote_access.report_ack` arrives (`AL-4.3`) |
  | `sequence` | strictly positive monotonic per-process sequence number (`1..=(2^53 − 1)`) |
  | `collected_at_ms` | endpoint timestamp when the snapshot was collected (`0..=(2^53 − 1)`, PR-15) |
  | `time_source` | `"server_estimate"` (PR-53) or `"device_wall_clock"` |
  | `processes` | `ObservedProcesses` object carrying strictly executable basenames (never raw command lines or arguments, `TM-34`, `IN-12`) |
  | `rustdesk` | `ObservedRustDeskState` object carrying parsed local RustDesk relay configuration and optional `P4.1` identity fields |

  Each `ObservedProcesses` object has:

  | Member | Value |
  | --- | --- |
  | `status` | `ObservationStatus`: `"ok"`, `"partial"`, `"not_applicable"`, `"access_denied"`, or `"unavailable"` |
  | `executables` | array of at most `512` (`MAX_RUNNING_PROCESS_EXECUTABLES`) unique, sorted ASCII-lowercased executable basenames (each `1..=128` UTF-8 bytes, trimmed, zero control characters, zero `/`, `\`, or `:` characters, never `"."` or `".."`, sorted strictly ascending by byte order with no duplicates). Must be empty (`[]`) when `status` is `"not_applicable"`, `"access_denied"`, or `"unavailable"`. Never carries process command-line arguments or full paths (`TM-34`, `IN-12`, `AL-2`). |

  Each `ObservedRustDeskState` object has (reused directly by `P4.1a`; `P4.1a`/`P4.1b` reads RustDesk service state from `inventory.services` or may extend this object additively under `PR-121`):

  | Member | Value |
  | --- | --- |
  | `status` | `RustDeskObservationStatus`: `"not_installed"`, `"configured"`, `"unconfigured"`, `"ambiguous"`, `"unreadable"`, `"parse_error"`, or `"unavailable"` |
  | `server_host` | canonical lowercased DNS hostname or canonical IPv4/IPv6 literal (`1..=253` ASCII bytes, strictly `normalize_rustdesk_host(s) == Ok(s)`, `PR-190`); **required** when `status == "configured"`, **forbidden** (must be absent) otherwise |
  | `server_port` | integer port (`1..=65535`); **required** when `status == "configured"`, **forbidden** otherwise |
  | `relay_host` | optional canonical lowercased explicit `relay-server` host (`1..=253` ASCII bytes, strictly `normalize_rustdesk_host(s) == Ok(s)`, `PR-190`) present whenever `[options] relay-server` was explicitly set in `RustDesk2.toml`; allowed only when `status == "configured"`, **forbidden** otherwise |
  | `public_key` | non-empty server public key string (`1..=128` ASCII bytes matching `^[A-Za-z0-9+/=_-]+$`, non-secret `id_ed25519.pub`); **required** when `status == "configured"`, **forbidden** otherwise |
  | `config_source` | optional `RustDeskConfigSource`: `"local_service"`, `"system_profile"`, `"user_profile"`, `"multiple_consistent"`, or `"unknown"`; allowed only when `status` is not `"not_installed"` or `"unavailable"`, **forbidden** on `"not_installed"` and `"unavailable"` |
  | `client_id` | optional canonical RustDesk client ID (`6..=16` ASCII digits, `PR-312`); **forbidden** when `status == "not_installed"` |
  | `client_id_problem` | optional; why there is no `client_id` (`PR-312`); **forbidden** beside `client_id` |
  | `service_state` | optional; the state of the service `RustDesk` (`PR-311`) |
  | `service_version` | optional trimmed plain-text version string (`1..=64` UTF-8 bytes, no control chars; an agent sends four numbers, `PR-311`); **forbidden** when `status == "not_installed"` |

  Any structural, normalization, sorting, uniqueness, or cross-field violation makes the frame `invalid` (`PR-57`).

- **PR-189.** *`remote_access.report_ack` (Server → Agent acknowledgment, `PR-57`, `PR-110`, `PR-122`, `MT-7`, `MT-143`, `MT-144`).* The server answers every structurally valid `remote_access.report` (after `hello` with `remote-access.v1` negotiated on an active non-`agent_removed` device) with `remote_access.report_ack` (a reply frame requiring `re` set to the report frame's `seq`), decoded via an explicit `Value` reader ignoring unknown object members and refusing explicit `null` for optional members (matching `PR-179`):

  | Member | Value |
  | --- | --- |
  | `report_id` | the report's `report_id` |
  | `status` | `"accepted"`, `"duplicate"`, or `"rejected"` |
  | `reason` | `"archived_tenant"` or `"invalid_report"` (reserved for future server-side semantic rejection; wire syntax errors return `PR-57` `error` `invalid`); **required** on `"rejected"`, **forbidden** otherwise |

  Server processing order inside **one** atomic tenant-scoped transaction (`MT-144`):
  1. *Archived tenant (`MT-7`):* answer `rejected` (`archived_tenant`) and write nothing.
  2. *Device revoked (`PR-110`):* close the channel with `4403` and write nothing.
  3. *Device confirmed `agent_removed` (`PR-186.3`):* answer `error` `not_allowed` and write nothing.
  4. *Duplicate (`stored.report_id == report.report_id`):* write nothing and answer `duplicate`.
  5. *Persist and evaluate atomically (`MT-144`):* upsert `app.device_remote_access_observations` (with server-generated UUID `id` on insert, `MT-12`, and server wall clock `received_at = now_ms`), then evaluate and commit `AL-43` `unapproved_remote_access` (`Place::MonitorState -> Place::Alert`) inside the **same** transaction (preventing alert loss if a crash occurs before ack and the agent retries `report_id`), and answer `accepted`. On a transient database error, log error kind only (zero endpoint text) and close with `1001` without sending a false ack.

- **PR-190.** *Canonical RustDesk relay host/port/key normalization and `RustDesk2.toml` parser (`D-19`, `P2.6`, `P4.1a`).* Pure, deterministic functions in `ownrmm_proto::remote_access` shared by the server, agent, and `P4.1`:
  1. **Default ports:** `RUSTDESK_DEFAULT_PORT = 21116` (`hbbs` ID/rendezvous server); `RUSTDESK_DEFAULT_RELAY_PORT = 21117` (`hbbr` relay server).
  2. **Canonical host normalization (`normalize_rustdesk_host`):** trims leading/trailing ASCII whitespace, then checks `std::net::IpAddr::from_str` **before** stripping any trailing dot (so `"192.0.2.1."` is rejected as an all-numeric DNS final label rather than accepted as IPv4). Accepts strictly either:
     - a valid IPv4 or IPv6 literal (`IpAddr::from_str`, formatted canonically without brackets), or
     - after stripping at most one trailing DNS dot `.` and ASCII-lowercasing, a valid RFC 1123 DNS hostname (`1..=253` ASCII bytes, `.`-separated labels of `1..=63` ASCII `[a-z0-9-]` neither starting nor ending with `-`, rejecting empty labels, whitespace, schemes `://`, userinfo `@`, paths `/`, queries `?`, fragments `#`, underscores, and all-numeric final labels).
  3. **Endpoint (`host[:port]`) parsing (`parse_rustdesk_endpoint`):** trims leading/trailing ASCII whitespace, then:
     - If it starts with `[`: must contain a matching `]`; interior must parse strictly as `std::net::Ipv6Addr` (rejecting `[192.0.2.1]:21116` and `[relay.example.com]:21116`); suffix after `]` must be empty (using `default_port`) or `:<port>`.
     - Else if it contains `>= 2` `:` characters: must parse strictly as a bare `std::net::Ipv6Addr` with `default_port` (never splitting on the last `:`).
     - Else if it contains one `:`: splits into `(host_part, port_part)`, normalizing `host_part` via `normalize_rustdesk_host` and parsing `port_part`.
     - Else: normalizes whole string via `normalize_rustdesk_host` with `default_port`.
     - Port parsing rejects empty strings, non-ASCII-digits, leading zeros (`021116`), `0`, and `> 65535`.
  4. **Public key validation (`validate_rustdesk_public_key`):** stored/wire `public_key` must be trimmed (`s.trim() == s`), `1..=128` ASCII bytes strictly in `[A-Za-z0-9+/=_-]`. The `RustDesk2.toml` parser trims surrounding ASCII whitespace inside the quoted TOML value before validating.
  5. **`RustDesk2.toml` pure parser (`parse_rustdesk_toml`):** bounded to `64 KiB` (`RUSTDESK_TOML_MAX_BYTES = 65_536`; oversized input fails closed as `ParseError`). Strips optional UTF-8 BOM and parses line-by-line across CRLF/LF:
     - Strips `#` comments strictly **outside** quoted strings; rejects trailing non-whitespace/non-comment tokens after closing quotes.
     - Single-quoted `'...'` strings are raw TOML literal strings (zero backslash escaping). Double-quoted `"..."` strings handle `\\` and `\"` escapes accurately (so `"foo\\"` terminates cleanly after the escaped backslash) and reject unsupported/unterminated escapes as `ParseError`.
     - Tracks `[section]` headers: reads top-level `rendezvous_server` (outside any `[section]`) and `[options]` `custom-rendezvous-server`, `relay-server`, `key`; ignores keys in unrelated `[section]` blocks; rejects duplicate `[options]` headers, duplicate tracked keys, and dotted `options.*` keys as `ParseError`.
     - If `[options] custom-rendezvous-server` is absent or empty, or `[options] key` is absent or empty → `RustDeskObservationStatus::Unconfigured` (never trusts top-level `rendezvous_server` alone, which RustDesk populates with public servers).
     - If `custom-rendezvous-server` fails `parse_rustdesk_endpoint(..., 21116)` or `key` fails `validate_rustdesk_public_key` → `RustDeskObservationStatus::ParseError`.
     - If top-level `rendezvous_server` is present and non-empty: parses via `parse_rustdesk_endpoint(..., 21116)` (`ParseError` if invalid); if its `(host, port)` differs from `custom-rendezvous-server`'s `(host, port)` → `RustDeskObservationStatus::Ambiguous`.
     - If `[options] relay-server` is present and non-empty: parses via `parse_rustdesk_endpoint(..., 21117)` (`ParseError` if invalid); if an explicit port was given and is neither `21117` (`RUSTDESK_DEFAULT_RELAY_PORT`) nor `server_port.checked_add(1)` → `RustDeskObservationStatus::Ambiguous` (checked before host comparison); otherwise always records `relay_host = Some(parsed_relay_host)` on the `Configured` state so `AL-44` checks host consistency cleanly.
     - **Combining multiple config files (`merge_rustdesk_observations`):**
       - Ignores **strictly** absent files (`RustDeskObservationStatus::NotInstalled`, meaning the file does not exist). Any existing file — including a 0-byte or unconfigured file (`Unconfigured`) — participates in the merge.
       - If zero non-`NotInstalled` entries remain → `NotInstalled` (`config_source: None`).
       - If all remaining entries have `status == Configured` and identical `(server_host, server_port, relay_host, public_key)` → `Configured`, with `config_source` preserved when `len == 1` or `Some(MultipleConsistent)` when `len >= 2` (the ID and the service are never merged here: they come from no file, `PR-310`).
       - If any `Configured` entry exists alongside any differing entry (another `Configured` with different host/port/relay_host/key, or `Unconfigured`, `Ambiguous`, `ParseError`, `Unreadable`, or `Unavailable`) → `Ambiguous` (`config_source: Some(Unknown)`).
       - Otherwise (zero `Configured` entries): picks highest-precedence status in strict order `Ambiguous > ParseError > Unreadable > Unconfigured > Unavailable`, preserving the single entry's `config_source` when `len == 1` and status is not `Unavailable`, `Some(Unknown)` when `len >= 2` and status is not `Unavailable`, and `None` when `Unavailable`.

### The program behind a RustDesk ID · 2026-12-26 (`P4.1a`)

What `P2.6` left open: the ID, the service and its version. No frame changes. The object `rustdesk` of `PR-188` gains two optional members, and an older server ignores them (`PR-121`).

- **PR-310.** *Where each value comes from.* RustDesk is integrated and never trusted: whatever a user of the PC could write is no source for it.

  | Value | Source | Never |
  | --- | --- | --- |
  | relay, port, key | `RustDesk2.toml` (`PR-190`) | |
  | state of the service | the service control manager, for the service `RustDesk` | a process name |
  | version | the four numbers in the program that the service names (`PR-311`) | a text of the program, a name in the uninstall list |
  | the ID | the program itself, asked as `PR-312` says | any file of RustDesk, and nothing at all from a user's profile |

  **The agent never opens `RustDesk.toml`.** The file has the PC's private key, the password and its salt. The ID in it is encrypted (`enc_id`, seen in the lab on 2026-12-26 in files of the real product; the specification had assumed a plain `id`). So no secret of RustDesk is ever in the agent's memory, and none can reach a frame, a log or `Debug`.
  **Nothing about the ID comes from a user's profile.** A user could put a foreign ID there, and a technician who presses *Connect* (`P4.1b`) would reach somebody else's computer.

- **PR-311.** *The service and its program.*
  1. `service_state`, optional: `not_registered`, `running`, `stopped`, `start_pending`, `stop_pending`, `paused` or `unknown`. A reader takes a word that it does not know for `unknown`. It may stand beside every `status`. An agent before `P4.1a` leaves it out, which is not `not_registered`.
  2. `service_version`: the file version of the service's program as four numbers with dots (`1.5.5.0`). They are read from the fixed part of its version resource, so no text of the program comes along. It is left out if the program is not trusted (below) or has no such part, and when `status` is `not_installed`, because servers before `P4.1a` refuse it there.
  3. *A trusted program* is a file on a local drive that the registered service names, under a service that runs as `LocalSystem`, where neither the file nor a folder above it can be changed by anybody but `SYSTEM`, Administrators and `TrustedInstaller` (`TM-39`). In its own folder nobody else may add a file either. Whoever can change it is `SYSTEM` already, through the service. A path on the network is not opened: `SYSTEM` would sign in there.

- **PR-312.** *Asking for the ID* (`Q-243`, decided by the owner on 2026-12-26; amended by `Q-265`, decided on 2026-12-27).
  1. *One way.* The maker documents `rustdesk.exe --get-id` for scripts. The agent starts the program that the service names with that one fixed argument, without a shell or a window. One constant in the agent, `ASKS_FOR_THE_ID`, turns all of this off.
  2. *Only a program that others cannot change.* Before each start the agent opens the file so that nobody can write to it, replace it or rename a folder above it, and keeps it open until the program has ended. While it is open, all of this must hold:
     - it is still the file that `PR-311` looked at (volume, number, size and time of the last change);
     - the file, each folder above it, its own folder and **everything in that folder**, up to 4,096 entries and 8 folders deep, can be changed only by `SYSTEM`, Administrators and `TrustedInstaller`, because a program loads libraries from there. In the lists of the file, its folder and what is in it, an entry that is neither a plain grant nor a plain denial counts as a grant to everybody. A link or a junction is refused anywhere;
     - it has a signature that Windows takes for valid. Nobody on the network is asked, also not whether a certificate was revoked. The rule names no signer: the maker also builds clients under other names, and whoever can put a file there is `SYSTEM` through the service already. The signature is a second lock behind the folder. The report does not carry the signer.
     - **the pipe `RustDesk\query` is RustDesk's own.** The program first asks the running RustDesk over this pipe, and reads the service's file only if it gets no answer. The lab showed that it also connects to a stand-in of an ordinary user who took the name first, and such a one could answer with a foreign ID. So the agent looks at the pipe before the program starts and after it has ended: it must belong to `SYSTEM` or Administrators, nobody else may add an instance to it, and the same process must answer on it both times. Without such a pipe the program is not started, and the next look a minute later tries again;
     - the service has written its own file (`RustDesk.toml` of `LocalService`). Only that it is there and not empty is looked at. Without it the program would make an ID up, so it is not started either.
  3. *The weakest rights that work.* The program runs as `LocalService`, without a privilege except the one to pass through folders, and with low integrity. So it can read what `LocalService` can, which includes RustDesk's file, and write only where every program with low integrity can. In the lab this was enough. `NetworkService` answered as well and was refused as a way: it cannot read the service's file, makes an ID up and writes files of its own. `SYSTEM` was not needed.
  4. *A clean start.* It has the fixed environment of `PR-150` and `System32` as its folder. It inherits its output and two handles to `NUL`, and nothing else. It is in a job before its first instruction, which ends it and whatever it started. It has 10 seconds and 1 KiB.
  5. *What counts as an answer.* The program ended with 0 and wrote one line, which is an ID in canonical form: 6 to 16 ASCII digits. RustDesk can also have a name as its ID. Such a one is not reported.
  6. *When, and local cache across restarts (`Q-243`, `Q-265`).*
     - *Running window:* only while the service is `running` with a trusted program identity (`PR-311`, item 3; `PR-312`, item 2: canonical lowercase local executable path matching `PK-9` and 4-part file stamp — volume, file number, size and time of last change) and has been observed `running` with that same program identity across an unbroken monotonic awake span (`QueryUnbiasedInterruptTime`) of **at least 60,000 ms (1 minute)**, with no intervening look where the service was not running or the program differed. One that has just started may have no ID yet. Sub-minute polls (including an immediate poll after reconnecting) neither satisfy the 60,000 ms window early nor reset the start of an unbroken running span for the same program.
     - *6-hour per-program-identity launch cap:* the agent starts `rustdesk.exe --get-id` only when the trusted program identity has never been asked, when that program identity has changed, or at least **6 hours (21,600,000 ms)** after the last launch for that program identity, whether the previous launch answered, failed, or was cut off — enforced **across agent restarts and OS reboots**, with no per-process-start exception and never because the server asks.
     - *`not_ready` retry rate limit and item-2 trust failure:* when item 2's pre-launch readiness checks fail before starting the program (missing or untrusted `RustDesk\query` pipe, or missing or empty `LocalService` `RustDesk.toml`), the program is **not** started and the 6-hour launch cap is **not** consumed; the next attempt for that program waits at least **60,000 ms (1 minute)** of monotonic awake time (`QueryUnbiasedInterruptTime`) while the service remains running with that program. When item 2's trust or signature checks fail before the pre-launch write, the program is **not** started, the outcome becomes `not_trusted` (replacing any prior answer), no 6-hour hold is written to `rustdesk-id.cache`, and re-checking that same program identity in the current process waits at least **6 hours (21,600,000 ms)** of monotonic awake time in memory (until the program changes).
     - *Persistent local non-secret cache (`rustdesk-id.cache`):* stored in the `PK-9`-verified state folder (default `C:\ProgramData\OwnRMM\rustdesk-id.cache`), protected by the state folder's `SYSTEM`-and-Administrators ACL (`TM-39`, `TM-40`; no access for ordinary users), written atomically in the integrity-tagged cache record envelope (`store.rs`, domain-separated SHA-256 tag, bounded size), never logged and never printed in `Debug` (`MT-271`), preserved across `local_reset_identity` (`PR-133`, `Q-55`) so re-enrollment on the same PC does not bypass `Q-243`'s 6-hour launch cap, and erased with the state folder on removal (`PK-21`) and fresh install (`PK-13`). It holds no RustDesk secret, password or key (`PR-310`); any cached ID comes solely from the agent's own prior `PR-312` ask of that trusted program. Each record stores:
       1. `program_identity`: canonical lowercase local executable path (matching `PK-9`) and 4-part file stamp;
       2. `last_asked`: a wall-clock-independent current boot identifier (such as a volatile HKLM boot key per `WU-114` or Windows' kernel boot identifier, never derived from wall clock minus uptime) and monotonic awake milliseconds (`QueryUnbiasedInterruptTime`, for exact same-boot comparison across service restarts) together with UTC wall-clock milliseconds (for cross-reboot comparison);
       3. `cached_outcome`: the canonical `client_id` or `client_id_problem` (`no_answer` or `not_canonical`) returned by `PR-312`, or absent while a first launch is in flight.
     - *Atomic write timing:* the agent writes `rustdesk-id.cache` atomically immediately **before** spawning `rustdesk.exe` (only after item 2's trust, signature, pipe and file readiness checks pass, so `not_ready` and `not_trusted` never write a 6-hour hold), preserving any standing cached outcome for that same program until the new run finishes, and updates the file atomically once `rustdesk.exe` finishes. If the pre-launch write fails, the agent fails closed, does **not** start `rustdesk.exe`, replaces any prior outcome for that program with `no_answer`, and waits at least **60,000 ms (1 minute)** of monotonic awake time while the service remains running with that program before trying again (without consuming the 6-hour launch cap).
     - *Reuse across restarts (`MT-270`) and invalidation:* on agent start, if `rustdesk-id.cache` is valid and its `program_identity` matches the currently registered trusted program within the 6-hour cap, the agent reuses `cached_outcome` directly without re-launching `rustdesk.exe`, so `remote_access.report` keeps supplying `client_id` and `MT-270` does not blank `rustdesk_client_id`. If a valid cache record within the 6-hour cap matches the current trusted program but has no `cached_outcome` (because a prior first launch was cut off after the pre-launch write), the restarted agent treats that interrupted launch as `no_answer` rather than pending, while still honoring the 6-hour launch cap. A cached entry whose 6-hour cap has already elapsed on agent start is treated as expired: its `cached_outcome` is not reused (a stopped service reports `no_answer`; a running service waits its 60,000 ms unbroken running window and asks fresh). Whenever the trusted `program_identity` (canonical lowercase path or file stamp) differs from the cached entry, the cached outcome is invalidated immediately (never reported for the new program) and the old program's 6-hour hold does not carry over; the new program becomes eligible after its 60,000 ms unbroken running window.
     - *Clock jumps and invalid cache (fail closed):* on the same boot (matching wall-clock-independent boot identifier and non-decreasing monotonic awake time), elapsed time is measured strictly by monotonic awake time, unaffected by wall-clock changes. Across a reboot (or when boot identity is unavailable, or monotonic time went backward), elapsed time uses UTC wall clock; if the wall clock jumped backward (`now_utc_ms < last_asked_utc_ms`), the agent fails closed against launching early and waits until either `now_utc_ms >= last_asked_utc_ms + 21,600,000 ms` or 6 hours (`21,600,000 ms`) of monotonic awake time have elapsed since the agent loaded the cache in the current process. If `rustdesk-id.cache` exists on disk but is corrupt, oversized, fails its integrity tag, format or canonical-ID validation, or cannot be read, the agent fails closed: it reports no cached ID from the file and withholds launching `rustdesk.exe` for 6 hours (`21,600,000 ms`) of monotonic awake time in the current process before atomically replacing the file (pre-launch) and asking fresh.
     - *Threading:* it is asked on a thread of its own, so nothing else waits for it.
  7. `client_id_problem`, optional, stands only where `client_id` is missing: `no_service`, `not_trusted`, `no_answer` (also for a service that has not run since the agent started when no valid unexpired cached answer for its current trusted program stands, when a prior first launch was cut off after the pre-launch write, where `rustdesk-id.cache` is invalid or unreadable or the pre-launch cache write fails, and where item 2 finds no pipe or no file) or `not_canonical`. Where no configuration file was found (`not_installed`), an ID is not sent, because servers before `P4.1a` refuse it there: `no_answer` stands for it, and `no_service` is left out, because most PCs have no RustDesk. A reader takes a word that it does not know for `no_answer`. What the program wrote is never said. While the first answer for a program without a valid cached answer is still to come, both members are missing. The answer from before stands until there is a new one, and a failure (or an expired 6-hour refresh that finds RustDesk not ready or fails the pre-launch cache write) replaces it. It is not repeated once the program has changed, is untrusted, or the service is gone.
  8. *The server has no part in it.* No frame asks for the ID, changes how often it is asked, or names the program (`SI-33`).

  **What the lab showed** (2026-12-26, RustDesk 1.5.5 on Windows 10 Pro 19045 and Windows 11 Pro 26300, one of them with the network closed to it):
  - The answer takes 0.1 to 0.9 seconds. No file in any profile changes. RustDesk's own log gets two lines each time, because the agent looks at its pipe. So the agent leaves no trace that could make the relay `ambiguous`.
  - The ID comes from the service's own file: with a made-up ID in that file, the program answered with it.
  - **An installation can miss the tenant's relay.** The maker's program takes the relay from its own file name. Installed at once with `--silent-install`, it left the relay in the profile of the user who installed it, and the service went to the maker's public servers. Opened by that user first and then installed, the service had the relay. The agent reports the first case as `ambiguous`, which is never trusted (`AL-44`). `P4.1b` has to say this where it explains the installation.
  - **A profile in which RustDesk was only opened keeps a file without a relay in its options.** Beside a service with the right relay that makes the merge of `PR-190` `ambiguous` as well, so a PC that is set up correctly is a finding until that file is gone. The rule stays as strict as it is.
  - The clean checkpoint of Windows 11 Pro has such files in one user's profile, from a run on 2026-12-15. A test there begins with them. Nobody copies them: they hold somebody's key.

### Independent reading · 2026-12-26 (`P4.1a`)

By a reader with a fresh context (`Q-87`), of PR-310 to PR-312, AL-46, MT-270 to MT-272, the row of SI-33 and the code. Ten findings, all taken in, and a short second look at the corrections:

- *Major:* the program makes an ID up when the service has none yet, and the agent would have reported it. It now wants the service's file and two looks in a row (PR-312, items 2 and 6).
- *Major:* a constraint forbade a problem beside an ID, so a server of before that is put back in place could not have stored a report (MT-270).
- *Major:* an allowed RustDesk whose relay nobody had seen lately was no finding, and kept other alerts from resolving (AL-46).
- *Minor:* the program's own folder was judged as mildly as a drive's root. Unusual entries in access lists were skipped. An alert said "does not use the tenant's relay" where nobody knew. The answer of the API showed the ID in `Debug`. An ID could vanish without a reason. Two tests did not fail when their rule was broken. Two sentences claimed too much.
- *Asked by the reader, and shown in the lab:* a user who takes the name of RustDesk's pipe first is asked in its place. The check of the pipe came from this. Holding the pipe open, the first idea, did not keep the name once RustDesk had ended, so the agent looks before and after.
- *Second look, all minor:* a RustDesk that is not ready is tried again after a minute and not after 6 hours. A report that waited through a long break is dropped. Two checks got their tests.

What remains: whoever is `SYSTEM` or an administrator on the PC can name any ID. A certificate that was revoked is not noticed, because nobody on the network is asked. The signature is checked on the program only, and the libraries beside it are protected by the rights to their folder.

### Independent reading · 2026-12-22 (`P2.6` Session 1)

Done inside the authoring session's run by a fresh-context reader (`Q-87`) across `docs/spec/remote-access-catalog.md`, `docs/spec/protocol.md` (`PR-56`, `PR-122`, `PR-186.3`, `PR-187`–`PR-190`), `docs/spec/alerting.md` (`AL-42.1`, `AL-43`–`AL-44`), and `docs/spec/multi-tenancy.md` (`MT-9`, `MT-95`, §10, `MT-143`–`MT-145`) against `BUILD.md`, `threat-model.md`, migrations `0002`/`0009`/`0014`/`0016`, `ownrmm-proto`, `ownrmm-policy`, `ownrmm-db`, `ownrmm-server`, and `ownrmm-agent-core` without author reasoning. Section 10's permission table was verified unchanged and matching `authz.rs` cell-for-cell. All findings affecting protocol & parsing were incorporated before coding:

- **Closed fail-open multi-file merge, restart drop, and transaction-split holes (`PR-189`, `PR-190.5`):** restricted `merge_rustdesk_observations` to ignore strictly `NotInstalled` (so a 0-byte/unconfigured user profile `RustDesk2.toml` forces `Ambiguous` against a configured `LocalService` file) with deterministic status precedence; aligned `PR-189.5` + `MT-144.2` to persist `device_remote_access_observations` and evaluate `AL-43` inside one atomic transaction; removed the fragile `stale` sequence branch across restarts (matching `PR-179`); and documented `"invalid_report"` as reserved.
- **Pinned `PR-190` host/IPv6/relay-port/TOML edge cases and wire canonicality (`PR-188`, `PR-190`):** checked `IpAddr::from_str` before trailing-dot stripping, rejected bracketed non-IPv6, always recorded `relay_host` when `relay-server` is set while validating explicit relay ports against `21117` or `server_port + 1`, enforced wire canonicality on `server_host`/`relay_host` and forbade `:` in `ObservedProcesses.executables`, and pinned TOML comment/quote/escape/section/duplicate rules.

---

## Patch reports · 2026-12-22 (`P3.1a`)

Paired with [patching.md](patching.md) (`WU-1` to `WU-118`), which says what every value means and when it is sent. No frame of version 1 changes. The feature `patch.v1` adds one report and its acknowledgment. The types and their readers are in `ownrmm_proto::patch`. The two frames joined `AgentFrame` and `ServerFrame` in `P3.1b`, the step that first sends one.

- **PR-191.** *Feature `patch.v1` (`PR-122`, `PR-149`).*
  1. Both peers announce `patch.v1` when they support it. It depends on no other feature.
  2. Neither sends `patch.report` or `patch.report_ack` unless both announced it. A receiver that reads one when it is not in force, or before `hello` (`PR-58`), answers `error` with `not_allowed` and keeps the connection open.
  3. An old agent never reports, and the server shows its patch state as never scanned (`WU-104`). A new agent beside an old server sends nothing and keeps its latest state for later.
  4. An operator's request to install or restart (`WU-92`, `WU-93`) is not part of this feature. It is a new kind of job and needs a feature of its own, defined by the step that builds it. An agent without that feature is never sent one.

- **PR-192.** *`patch.report` (agent to server, no `re`).* It is read by an explicit reader that ignores unknown members (`PR-12`, `PR-121`) and refuses `null` for a known one. Its size is bounded by `effective_limits.frame_bytes_to_server`. A **moment** is `{"at_ms", "time_source"}`: a time of 0 to 2^53 − 1 and the clock it came from, `server_estimate` (`PR-53`) or `device_wall_clock`. An optional member that has nothing to say is absent.

  | Member | Value |
  | --- | --- |
  | `report_id` | `Id`, kept when the report is sent again |
  | `sequence` | 1 to 2^53 − 1, kept through a restart of the agent and higher for every new report |
  | `collected_at_ms`, `time_source` | when the report was made |
  | `policy_sha256` | optional: the policy it acted on |
  | `control` | `{"state", "held_reason"}`. The state is `observe`, `enforce` or `held`. The reason is present exactly when it is `held`: `managed_elsewhere`, `manager_unknown`, `wua_stuck` or `wua_unavailable` |
  | `manager` | `none`, `source_only`, `elsewhere` or `unknown` (`WU-14`) |
  | `source` | where updates come from now (`WU-98`), in the form below |
  | `automatic_updates` | `held` while the values of `WU-16` are in place, otherwise `left` |
  | `hold` | optional: more about it (PR-290) |
  | `blocked` | optional: the check of `WU-41` or `WU-45` that stops the next eligible update: `rescan_required`, `clock_uncertain`, `no_window`, `busy`, `restart_first`, `metered`, `journal`, `boot_unknown`, `script_running`, `not_downloaded`, `paused` or `on_battery` |
  | `unknown_settings` | at most 32 names of settings that `WU-54` treats as unknown, ascending, none twice, each a lowercase letter and then at most 63 lowercase letters, digits and underscores. The agent leaves out a name that does not fit and keeps the first 32, so that the report is never lost for it |
  | `attempt` | optional: the latest scan attempt |
  | `snapshot` | optional: the snapshot of `WU-21` |
  | `outcomes` | at most 64, sorted by `outcome_id`, none twice. If more are unconfirmed, the 64 oldest |
  | `restart` | the state of `WU-75` |
  | `next_window` | optional: the next slot or the one that is open, `{"start_ms", "end_ms"}`, the start before the end |
  | `missed_window` | optional: the slot of `WU-70`, in the same form |

  *`attempt`:* `started` and `finished` (moments); `trigger`, one of `schedule`, `startup`, `request`, `window`, `verify` and `retry`; `result`, one of `succeeded`, `incomplete`, `failed`, `aborted` and `timed_out`; `source`; and optionally `hresult`, an unsigned 32-bit integer: the error, or for an `incomplete` attempt the warning that made it so (`WU-20`).

  *`source`:* `{"kind", "service_id"}`, the kind as in `WU-13` and the optional identifier an `Id`.

  *`snapshot`:* `observed` (a moment); `source`; `incomplete`, the reasons of `WU-22`, ascending and none twice, and empty for a complete snapshot; `offered`, how many different updates the search returned, 0 to 2^32 − 1 and not less than are listed; `last_complete`, an optional moment, which is required and equal to `observed` when `incomplete` is empty; and `updates`, at most 128, sorted by `update_id` and `revision`, none twice. Each has:

  | Member | Value |
  | --- | --- |
  | `update_id`, `revision` | the identity (`WU-5`) |
  | `kbs` | at most 16 integers from 1 to 2^32 − 1, ascending, none twice |
  | `kb_truncated` | whether numbers were left out |
  | `title` | 0 to 200 bytes with no control character |
  | `classification` | a name of `WU-8`, or `unknown` |
  | `severity` | optional: `critical`, `important`, `moderate` or `low` |
  | `optional`, `beta`, `hidden`, `downloaded` | booleans (`WU-10`, `WU-2`) |
  | `max_download_bytes` | optional: 0 to 2^53 − 1 |
  | `evidence` | optional: `{"kind", "at_ms"}`, the kind `published` or `server_deployed` (`WU-48`) |
  | `evidence_changed` | whether a later scan gave another time |
  | `supersedes` | at most 16 `Id`s, ascending, none twice, and not its own: identifiers it replaces that this machine was offered before |
  | `decision` | a name in the last column of `WU-63` |
  | `eligible_at_ms` | optional, and only with `waiting` |
  | `attention` | optional: a reason of `WU-42` |

  *Each outcome:* `outcome_id` (`Id`); `operation`, one of `download`, `install` and `observed`; `update_id`; `revision`; `state`, a name of `WU-33` or `WU-34`; `started` and `changed` (moments); `licence_accepted`, a boolean (`WU-43`); and optionally `hresult` and `policy_sha256` (`PR-213`).

  *`restart`:* `state`, one of `none`, `unknown` (it could not be read), `pending`, `noticing`, `snoozed` and `restarting`; and, only when it is neither `none` nor `unknown`, a required `cause` (`ownrmm`, `operator` or `other`), a required `since` (a moment), an optional `until_ms` (the end of the notice or the snooze, and only while `noticing` or `snoozed`), `snoozes_used` (0 to 20, absent for 0) and an optional `problem` (`session_away`, `notice_failed`, `restart_not_observed`, `restart_refused` or `still_required`). With the cause `other` the state is `pending`.

  *A new name.* The reader refuses a report with a name it does not know, so a name added to any list of this rule after the first release that reports needs a feature of its own (`PR-149`). The last six of `blocked` were added by `P3.1c` and `P3.2d1`, before any that can say them ships.

  *What is not checked.* No order is required between two moments. A device's wall clock can move back between them, and refusing the report would lose what it says.

  *A snapshot that is sent again* has the same `observed` and `source`. The server then keeps its first receipt (`WU-25`) and takes the newer `decision`, `eligible_at_ms` and `attention` of each update.

- **PR-290.** *`hold` of `patch.report`* (`WU-168`, `P3.2d4`) says where OwnRMM's hold on Windows' own updating is. It is an optional member, so it needs no feature: a server that does not know it reads past it, and one that does takes its absence for an older agent and says nothing about the hold.

  | Member | Value |
  | --- | --- |
  | `state` | `none`, `held` or `gone`. It is `held` exactly when `automatic_updates` is |
  | `ends_at_ms`, `waits_for` | both, exactly while `held`: the day on which it will go if nothing changes, by the clock of `time_source`, and what holds the days up, `update_missing` or `no_complete_scan`. |
  | `reason`, `gone_at` | both exactly when it is `gone`: `limit`, `removed` or `record_lost`, and a moment |

  A report that breaks one of these is refused like any other (PR-192).

- **PR-193.** *`patch.report_ack` (server to agent, `re` required and set to the report's `seq`).* It has the members of `policy.report_ack` (`PR-174`) without `family`: `report_id`, `sequence`, `status`, `accepted_sequence`, `accepted_report_id` and `reason`, present under the same conditions. The reasons are `archived_tenant` and `invalid_report`.
  1. The order of processing, inside one tenant's transaction, is that of `PR-174`: archived tenant, revoked device, new, duplicate, stale. Everything the report changes is stored in that transaction or not at all. `MT-158` says what is stored.
  2. `accepted` or `duplicate` confirms every outcome in the state in which that report carried it, and the agent may then drop those that were final in it. One whose state changed after the report was made stays unconfirmed. An outcome is stored once for each `outcome_id`. A later report may change its state. One that names another operation, update or revision for a stored `outcome_id` changes nothing of that outcome, and the rest of the report is stored (`MT-158`). One that names another state for an outcome already stored as `verified` is still accepted, and that outcome is left as it is.
  3. An agent treats `stale` and `rejected` as `PR-174`, items 5 and 6, say. Neither confirms an outcome, and nor does an `error`. After `invalid_report` for a report with outcomes, the next one carries none. If that is accepted, one of the outcomes was at fault: the following reports carry one outcome each, and one that is refused alone is dropped. If it is refused too, the outcomes were not at fault, and the agent keeps them for its next change. Otherwise one outcome that the database refuses would keep every later report out.
  4. The server never orders reports by their times (`PR-176`).
  5. A device whose agent was removed is answered `error` with `not_allowed`, as `PR-186` says, and nothing is stored. A report that the database refuses for what it holds is `rejected` with `invalid_report`. Only a failure that can pass, such as a lost connection to the database, closes the channel with `1001`: a report that fails every time would otherwise keep a device offline.

- **PR-194.** *The compiled family `windows_update`, schema `1.0` (`PR-168`, `PR-169`, `PR-171`).* The envelope does not change. The family's `settings` holds each setting of `WU-53` in the forms of `PR-169`, and two members that no policy sets:
  1. `ring` is `{"value": "<ring>"}`, the device's ring (`MT-3`). It has no `source`, because it is the device's placement and not a policy's value.
  2. `update_decisions` is a map from a key of `WU-60` to a scalar in the form of `PR-169` whose every source is a **decision source**: `{ "level", "target"?, "tag_priority"?, "decision_id", "decision_version" }`. It obeys the level rules of `PolicySource`, is never `builtin`, and names no entry of the top-level `sources`, because a decision is no policy. The rule of `PR-171`, item 6, that every source matches such an entry holds for every other setting of the family. The value is `{"decision"}`, one of `approve`, `hold` and `decline`, with `through_revision` for an approval of an `update:` key and `released_through_ms` for an approval of a `kb:` key (`WU-62`), and neither otherwise. An approval may have one more member beside those of `MergedScalar`: `otherwise`, a non-empty list of `{ "source", "value" }`, the wider decisions that speak about an update that the approval does not cover (WU-61). Their places in the cascade fall strictly, from below that of the approval on. A `hold` or `decline` is the last. Only one target may be named for each level, and one priority for each tag, over all sources of the family, decisions included. The compiler leaves `refused` out of this map: what a lock voids says nothing to a device, and the bytes would have no bound (`WU-126`). The server shows it from the decisions themselves. A reader accepts the member all the same.
  3. The reason, the author and the time of a decision stay on the server. `released_through_ms` is part of the decision, so equal inputs still compile to equal bytes (`PR-172`).
  4. The types and the reader are in `ownrmm_proto::policy`, and the compiler is in `ownrmm_policy::updates` (`P3.2a1`). Until an agent lists `windows_update` in `hello.policy_schemas`, the server leaves the family out (`PR-95`). No agent lists it before `P3.2d` lets the policy act.

## Waits while a job runs · 2026-12-22 (`P1.11`)

PR-195 is new. PR-104, PR-107 and PR-112 each name it, and nothing else about them changed. The owner chose faster reconnection while a script runs (Q-124). An independent reader read the rule before the code was written (Q-87), and these findings changed it:

- Shortened waits would have doubled the ceiling of PR-104 sooner, so a script that ended in the middle of an outage could have left its result unsent for longer than before. They no longer move it.
- PR-62 and PR-146 also lead to PR-104, and the table of PR-107 does not list them. The rule therefore covers every wait of PR-104, whichever rule calls for it.
- The text did not say what it leaves open. It now names a silent connection, a stalled attempt, a wait the server stated, `4401`, `unsupported_protocol`, and an agent that cannot reach the server.

*Load, for `P6.1` to measure.* A simulation of 2,500 agents that all run a script through an outage gives about 3,300 attempts a minute, against about 230 with the normal waits. When the server is back, its busiest second sees 76 of them; a server restart brings about 107 today. Section 16 allows one address 600 channel attempts a minute, so about 450 such agents behind one address reach it. In the simulation 800 behind one address had 200 refused once and all back within 2 minutes, and 2,500 took about 6.5 minutes. The limit is unchanged.

## The interactive terminal · 2026-12-22 (`P4.3a`)

Paired with [terminal.md](terminal.md) (`RT-1` to `RT-50`), which says what every value means, when it is sent and what ends a terminal. No frame of version 1 changes. The bodies and their readers are in `ownrmm_proto::terminal`. The frames join `AgentFrame` and `ServerFrame` in `P4.3b`, the step that first sends one.

- **PR-196.** *Feature `terminal.v1` (PR-122, PR-149).*
  1. It depends on no other feature. The server announces it only once it enforces the authority of [terminal.md](terminal.md#2-authority), section 2 (RT-45).
  2. Neither side sends a `terminal.*` frame unless both announced it. A receiver that reads one when it is not in force, or before `hello` (PR-58), answers `error` with `not_allowed` and does nothing else with it.
  3. A terminal is bound to the connection its `terminal.open` arrived on (RT-17, RT-18). Nothing about it is sent on any later connection, by either side.
  4. A frame that names a terminal the receiver does not hold on this connection does nothing and is not answered, with the three exceptions of RT-19. This is the one place where PR-116's `not_allowed` is not sent: both sides go on sending for a moment after an end they have not read yet.
  5. No name can be added to a list of these rules later without a feature of its own: a reader refuses a frame with a name it does not know.

- **PR-197.** *Opening.* `terminal.open`, server → agent:

  | Member | Value |
  | --- | --- |
  | `terminal_id` | the terminal, made for it alone (PR-16) |
  | `shell` | `powershell` or `cmd` (RT-31) |
  | `cols`, `rows` | 20 to 500 and 5 to 200 |
  | `lease_until_ms` | the first lease, a time of the server's clock (RT-13) |
  | `idle_s`, `life_s` | the limits of RT-27: 60 to 900, and 60 to 14,400 |

  The agent answers once, with `re` set to its `seq`: `terminal.opened` `{"terminal_id"}` when the shell runs, or `terminal.refused` `{"terminal_id", "reason"}` with a reason of RT-15: `signed_mode`, `unsupported`, `stopping`, `machine_busy`, `busy`, `expired` or `failed_to_start`. The server never sends an opening twice, so nothing can start two shells, and no start grant (PR-147) is needed: an opening is good on one connection, for less than 30 seconds, and is not kept by the agent.

- **PR-198.** *While it is open.* None of these has an `re`, and none is answered but by what it says. The server sends no `terminal.input` and no `terminal.resize` before it has read `terminal.opened` (RT-29).

  | Frame | Members |
  | --- | --- |
  | `terminal.input`, server → agent | `terminal_id`; `offset`, how many input bytes came before; `active`, whether the operator did something (RT-28); `data`, 0 to 4,096 bytes, base64url, and empty only when `active` is `true` |
  | `terminal.resize`, server → agent | `terminal_id`; `cols`, `rows` |
  | `terminal.lease`, server → agent | `terminal_id`; `lease_until_ms`; `output_received`, how many output bytes the browser has confirmed (RT-23); `frames_received`, how many `terminal.output` frames of this terminal the server has read (RT-21) |
  | `terminal.close`, server → agent | `terminal_id`. It gives no reason: why an operator lost their authority is not the machine's to know |
  | `terminal.output`, agent → server | `terminal_id`; `offset`, how many output bytes came before; `data`, 0 to 16,384 bytes, base64url; `input_received`, how many input bytes the pseudo-terminal has taken (RT-22). With no `data` it only confirms input |

- **PR-199.** *`terminal.closed` (agent → server).* The agent sends it once, as the last frame about a terminal it did not refuse, if the connection still stands. A terminal that ends while its shell is starting (RT-29) gets it in place of `terminal.opened`. Its members are `terminal_id`; `reason`, one of `exited`, `closed`, `lease_expired`, `idle`, `life_over`, `failed`, `protocol`, `stopping` and `suspended` (RT-33); `exit_code`, only with `exited` and in the range of PR-79, absent if it could not be read; `tree_ended` and `output_dropped`, booleans (RT-34).

*What it adds to earlier rules.* On `4403` an agent ends its terminals as PR-112 ends its jobs (RT-35), and before the machine sleeps it ends them as well (RT-49). PR-130 counts an open terminal as a running job, and PR-195 does not (RT-35, RT-38). PR-152 stands: an agent in signed-script mode refuses every opening, and no signed opening is planned (RT-4, Q-133).

## Signed intent · 2026-12-23 (`P4.6a`)

[signed-intent.md](signed-intent.md) (`SI-1` to `SI-42`) says what an operator signs, what a PC in signed-script mode checks, and what is refused there. It adds two purposes to PR-22 and **no frame, no feature and no member of a frame**: `P4.6b1` and `P4.6c` add those, each with a feature name (PR-122). The types and the checks are in `ownrmm_proto::intent`.

*What it changed here.* PR-12, PR-22, PR-26, PR-53, PR-143, PR-151, PR-152 and PR-157 each gained a sentence or a row, because a reader found that they said something else (Q-87). PR-143's second requirement is met by SI-15 and SI-16, and its question about secret values by a salted commitment (SI-18). What a statement does not bind is `created_ms`, on which no decision of the mode depends.

## The protection floor · 2026-12-23 (`P4.7a`)

[protection-floor.md](protection-floor.md) (`PF-1` to `PF-27`) says which policy a PC in signed-script mode refuses, and what an operator signs to lower a PC's protection, remove its agent or restart it. It adds one purpose to PR-22 and **no frame, no feature, no member of a frame and no reason of `policy.ack`**: `P4.7b` adds those, with a feature name (PR-122). PR-93 to PR-95 each gained a clause for that mode. `agent.uninstall` (PR-183) and the restart job of WU-93 carry a statement there once `P4.7b` has built it. Outside the mode nothing changes.

## Trust on the PC · 2026-12-23 (`P4.6b1`)

Paired with [signed-intent.md](signed-intent.md) (SI-4 to SI-14, SI-21, SI-38, SI-56 to SI-64), which says what each value means and what a PC checks. No frame of version 1 changes. **Nothing here lets the server put a PC in the mode, take it out, or choose whom it trusts.** The server carries what a key it does not have has signed, and the PC judges it.

- **PR-200.** *Feature `signed-mode.v1` (PR-122, PR-149).*
  1. It depends on no other feature. An agent announces it whether or not its PC is in the mode.
  2. Neither side sends a `trust.*` frame unless both announced it. A receiver that reads one when it is not in force, or before `hello` (PR-58), answers `error` with `not_allowed` and does nothing else with it.
  3. **What a PC enforces does not depend on the feature.** A PC in the mode beside an old server gets no key list, and refuses what it would refuse anyway. An old agent beside a new server reports nothing, and is shown as `unknown` (SI-38).

- **PR-201.** *What the server carries.* Each frame has one member, an envelope (PR-23), and the server reads nothing into it that the PC should believe:

  | Frame, server → agent | Member | Judged by |
  | --- | --- | --- |
  | `trust.keys` | `key_list`: the tenant's key list | SI-13 |
  | `trust.change` | `change`: a `leave` or a `replace_root` | SI-7 |
  | `trust.withdraw` | `withdrawal`: a statement that is taken back | SI-21 |

  The agent answers each with `trust.ack`, whose `re` is the frame's `seq`: `{"accepted", "reason", "detail"}`. `accepted` is a boolean. `reason` is there exactly when it is `false`, and `detail` only beside a reason. Both are 1 to 32 characters from `a-z` and `_`. The reasons are the names of SI-30, `stale_serial`, and three more: `not_in_mode`; `no_record`, for a record that cannot be read; and `not_stored`, when the record could not be written. A reader takes any name of that form, so a later reason needs no feature. The list that the PC holds already is accepted again. A trust change that was carried out cannot be told from a wrong one when it comes again, so the server goes by `change_serial` (PR-202). A refusal carries no byte of what was refused.
  - *When.* The server sends the tenant's newest list right after `hello` and before any `job.offer`, **and looks again at every `trust.report`** and whenever a new list is stored. It sends it unless the PC's last report shows that it holds that list or a newer one, that it is not in the mode, or that it trusts another root key or tenant. One that has ended by the server's clock is not sent. While a list is on its way and not answered, it sends no second one. It tries again 10 minutes later when no answer has come, and after `no_time`, `not_stored`, `no_record`, `signed_in_future` or `expired`, which can pass. After any other refusal it waits for the next report or connection. PR-207 says when it sends a trust change, and PR-208 when it sends a withdrawal.

- **PR-202.** *`trust.report` (agent → server, no `re`).* The agent sends it right after `hello` on each connection, and again when anything in it changes. It is not answered. If the server cannot store it, it closes with `1001`, and the next connection brings it again. Unknown members are ignored (PR-12), and `null` is refused for a known one.

  | Member | Value |
  | --- | --- |
  | `state` | `none` (it holds no anchor), `unreadable` (SI-9, item 2) or `anchor` |
  | `anchor` | with `anchor` only: `{"tenant_id", "root", "list_serial", "list_expires_ms", "mark_ms", "enforces"}`. `root` is the 32 bytes of the root public key. The two about the list are both there or both absent. `mark_ms` is the mark of SI-5, 0 when there is none, so that a clock that was wrong when the PC joined can be seen. `enforces` has at most 8 names, each 1 to 32 characters from `a-z`, `0-9`, `.` and `-`, in ascending order, none twice |
  | `change_serial` | the highest serial of a trust change that the PC has accepted, 0 to 2^53 − 1. Absent with `unreadable` |

  A report is the PC's word about itself, as `hello` is (PR-66). The server uses it to decide what to show and what to send, and never to decide what a PC may be sent to run.

## Signed jobs · 2026-12-23 (`P4.6c`)

Paired with [signed-intent.md](signed-intent.md#19-the-check-as-it-is-built) (SI-15 to SI-34, SI-41, SI-65 to SI-73), which says what is judged and when. There is no new frame. `job.offer`, `job.ack` and `job.result` each gain members, and without them each has the bytes it had.

- **PR-203.** *Feature `signed-job.v1`, and what a signed job carries.* An agent announces it whether or not its PC is in the mode. It means: this agent reads the two members below, and checks them if its PC is in the mode.

  | Member of a full `job.offer` | Value |
  | --- | --- |
  | `statement` | the operator's statement (SI-15), an envelope (PR-23) |
  | `salt` | the salt of its secret parameters (SI-18), base64url: exactly 32 bytes. There is none without a `statement` |

  1. The server sends the two only where both sides announced the feature. To any other agent it sends the job without them, which is the frame that agent has always read. **So an older agent is never given a signature that it would not look at.** It is not counted as contained (SI-38). If its PC is in the mode, it refuses (SI-61).
  2. An agent outside the mode keeps them with the job (SI-66) and judges nothing.
  3. **What a PC in the mode enforces does not depend on the feature** (as PR-200, item 3). It judges the members if they are there, whoever announced what, and an offer without a `statement` is `unsigned`.
  4. A member that is `null` or of the wrong form, a `salt` without a `statement`, and either of them in a reminder make the offer `invalid`. A statement that has the form of an envelope and is no good is for the check to refuse.
  5. An offer with both is still at most 1 MiB. The server counts 49,280 bytes for them, which is a statement of the largest size (SI-15) and its salt, before it stores a script, prepares a signing request or makes a signed job (PR-71). A script that would fit only without a signature is refused there.
  6. `salt` is a secret as the values are (PR-144). `Debug` shows neither its bytes nor the statement's.
- **PR-204.** *Refused by the check, at the offer.* `{"job_id", "accepted": false, "reason", "check", "detail"}`. `reason` is `unauthorized` when the refusal is final, and `not_ready` when it can pass (SI-41, SI-67). `check` is a reason of SI-30 or `no_record` (SI-67), and `detail` the clock or the member it is about, if there is one. Both are names in the form of PR-201, so a later one needs no feature. With any other `reason` neither is there. They name no value.
  1. The agent uses the two reasons only on a connection with the feature. On any other it answers `unsupported` for `unauthorized` and `busy` for `not_ready`, which mean the same to a server for what it does next.
  2. *The server* ends a `sent` job as `refused` on `unauthorized`, and keeps `check` and `detail` with it. On `not_ready` it puts the job back to `queued` as after `busy` (PR-155), erases nothing and keeps no reason, and offers it again after 5 minutes, or as soon as the PC sends a `trust.report` that says something else than its last one on this connection. A wait that `busy` began goes on. Neither acknowledges the job (PR-75).
- **PR-205.** *Ended by the check, later.* A `job.result` of a job that the check ended after it was accepted (SI-41) has the member `check`: `{"reason", "detail"}`, in the same form. Its `state` is that of SI-41, and `started_ms` is `null`. A receiver that does not know the member ignores it (PR-12), so it needs no feature. A `check` beside a `started_ms` makes the frame invalid. If the server has seen the job start by another frame, it stores the result and leaves the `check` out.

## Signed rules · 2026-12-24 (`P4.6d`)

Paired with [signed-intent.md](signed-intent.md#21-a-rule-signed-once) (SI-76 to SI-89). There is no new frame, no new member and no feature.

- **PR-206.** *A rule's job.* A job that a signed rule made carries the rule's statement in `statement` (PR-203), and never a `salt`.
  1. An agent that does not know the `kind` answers `unauthorized` with `unsupported` when its PC is in the mode. Outside the mode it judges nothing and runs the job, as any other. The console says that such an agent is too old.
  2. `check` (PR-204, PR-205) gains the names `superseded`, `no_room` and `outside_times`, which are final, and `clocks_differ`, `not_yet`, `too_often` and `on_probation`, which can pass and so come with `not_ready`. A later name needs no feature (PR-204).
  3. `withdrawal` in `trust.withdraw` (PR-201) has two forms (SI-86). An older agent answers `malformed` to the one about a rule.

## Trust changes from far away · 2026-12-24 (`P4.6b2`)

Paired with [signed-intent.md](signed-intent.md#23-trust-changes-from-far-away) (SI-90 to SI-99) and [multi-tenancy.md](multi-tenancy.md#trust-changes-from-far-away--2026-12-24-p46b2) (MT-173 to MT-175). There is no new frame, no new member and no feature.

- **PR-207.** *When the server sends `trust.change`* (PR-201).
  1. It looks when it has stored a `trust.report` of this connection, and when a change for this PC was stored. It never sends one before the first report of a connection, because only that says whether an earlier sending was carried out.
  2. It sends the stored change if the change waits (MT-175): it has not ended by the server's clock, and the report says that the PC trusts, for this tenant, the root key that signed it, with a `change_serial` below the change's own. For a `replace_root`, **the tenant's stored list has to be one of the new root key at that moment,** not ended, and with a serial of `min_list_serial` or more. Otherwise the change is held back, because the PC would run nothing.
  3. At most one is on its way on a connection, and **while it is, no `trust.keys` is sent**: the PC may be about to drop the list. After an `accepted` the server sends neither, until the PC's next report has come, or for 10 minutes if none comes: what the PC reports decides about both.
  4. *A refusal that can pass:* `no_time`, `not_stored`, `no_record`, `signed_in_future` and `expired`, which are about the PC's clocks or its disk. The change goes on waiting, and is sent again 10 minutes later, as when no answer came. *Any other* ends the matter for this server, which stops sending it and erases it. It binds nobody else: a PC that was renamed and then gets its old name back would take the same statement (`wrong_hostname`).
  5. **Only `change_serial` says that a change was carried out,** and it has to be the change's own serial. `accepted` in a `trust.ack` changes nothing that is stored: the report comes right after it.

## Taking a signature back · 2026-12-24 (`P4.6s2`)

Paired with [signed-intent.md](signed-intent.md#25-taking-a-signature-back) (SI-100 to SI-106) and [multi-tenancy.md](multi-tenancy.md#taking-a-signature-back--2026-12-24-p46s2) (MT-176 to MT-178). There is no new frame, no new member of a frame and no feature. The withdrawal inside `trust.withdraw` has a new form (SI-100).

- **PR-208.** *When the server sends `trust.withdraw`* (PR-201).
  1. It looks when it has stored a `trust.report` of this connection, when a withdrawal of this tenant was stored, and when a key list of this tenant was. Of what root holders and operators signed, at most one frame is on its way on a connection: first the trust change (PR-207), then the key list, then the withdrawals, the one that was stored first before the others. So a PC has the newest list before it judges a withdrawal. A list that the PC has refused is left alone until its next report, a newer list or the 10 minutes of PR-201, and does not hold up the withdrawals.
  2. *Which.* Each stored withdrawal that names this PC or every PC, whose use has not ended (MT-176), and that was signed by a key on the tenant's stored list. The PC's last report has to say that it is in the mode under this tenant. One that the PC has accepted is not sent again, **unless the PC may have forgotten it:** it reports another mark than when it accepted. A new record and a new joining set the mark anew (SI-5). A full ledger raises it as well (SI-27), and the repeat then does nothing.
  3. *Accepted* is the PC's word that the withdrawal is in its ledger. It is enough here, because one that comes again changes nothing (SI-63).
  4. *A refusal ends nothing,* because a withdrawal can only stop something. After the five reasons of PR-207, item 4, and after `no_key_list`, `on_probation` and `no_room`, it is sent again 10 minutes later, as when no answer came. After any other it is sent again when the PC's report says something else than before, a newer list for one, and on the next connection.

## The agent's own update · 2026-12-24 (`P4.5a`)

Paired with [self-update.md](self-update.md) (UP-1 to UP-31), which says what an agent does with a release. PR-97, PR-100, PR-102, PR-122, PR-130 and PR-151 each gained a sentence or a row. No frame is new. The manifest's new member is in `ownrmm-proto`; nothing else here is built yet. The reading is recorded [there](self-update.md#14-independent-reading).

- **PR-209.** *Feature `update.v1` (PR-122, PR-149).*
  1. An agent announces it if it can install a release and go back from it, and only a build that trusts at least one release key (PR-98). The server announces it when it can serve releases (PR-101): it has a release store and holds at least one release key itself (PR-210). It depends on no other feature.
  2. Neither side sends `update.offer` or `update.status` unless both announced it. A receiver that reads one when it is not in force, or before `hello` (PR-58), answers `error` with `not_allowed` and does nothing else with it.
  3. *An older agent* does not announce it and is offered nothing. The console shows that it needs its package installed by hand. *An older server* offers nothing, and the agent keeps its last outcome until a server announces the feature (UP-30).
  4. What an agent enforces does not depend on the feature: retired keys, the bar and the probation hold whatever the server announces.
  5. A program that ships announces it only once the owner's keys are compiled in (`P4.5`). CI looks into each finished agent and asks it for its keys (`scripts/agent-trusts-no-dev-key.sh`), and fails if it trusts that key (PR-98). `ownrmm-cli release sign` refuses such a program too, unless it is signed with the development key itself.

## Serving releases · 2026-12-25 (`P4.5s`)

Paired with [self-update.md](self-update.md#10-what-the-server-does) (UP-27, UP-30) and [multi-tenancy.md](multi-tenancy.md#the-outcome-of-an-update--2026-12-25-p45s) (MT-179, MT-180). There is no new frame and no new member. PR-162, PR-209 and section 16 each gained a sentence or a row. **Nothing here offers a release:** which device gets one, and when, is `P4.5d`'s.

- **PR-210.** *What the server counts as a release* (PR-97, PR-98, PR-103, TM-14).
  1. The **release store** is a folder on the server's disk, named by the setting `OWNRMM_RELEASE_DIR`. The server only reads it, and whoever administers the host writes to it. A release is two files in it, named by the SHA-256 of the program in lowercase hexadecimal: `<sha256>.bin`, the program, and `<sha256>.manifest.json`, the envelope as `ownrmm-cli release sign` wrote it. Any other name in the folder is passed over.
  2. The server counts a release only if both are regular files and no links; the envelope opens with a release key that is compiled into the server (`open_manifest`); the manifest names this SHA-256; `retired_keys` does not name the signer; and the program has the manifest's size and SHA-256. It is no judge for the PC, which asks all of this again: it keeps an honest server from handing out what every PC would refuse. A server that holds no release key counts none.
  3. Two manifests with one version for one target that name different programs, with a program beside each, are a mistake that a PC cannot see. Neither counts, whether or not both programs are good. At most 64 releases count, those with the highest versions.
  4. **A release never changes.** `ownrmm-cli release add <store> <program>` judges it by item 2 and by item 3, writes the program and then the manifest, each whole or not at all, and never writes over anything. The same release a second time changes nothing, also when two people add it at once. What an interrupted or refused one leaves counts for nothing and may be deleted while nobody adds anything: a name that begins with a dot, or a `.bin` without its manifest.
  5. The server looks at its start and then every 60 seconds, and reads a program again if the size or the time of one of its two files has changed. It looks at once when a download has found a file changed (PR-211). A release whose files are gone no longer counts, and if the store is gone or may not be read, none does. If the system can open no file at that moment, the last look still holds, and the next one comes within 5 seconds. Until the first look is over there is none.
- **PR-211.** *`GET /v1/agent/releases/<sha256>`* (PR-7, PR-8, PR-9, PR-101, PR-130, PR-131; TM-10, TM-12).
  1. The last part of the path is 64 lowercase hexadecimal characters and names a release that counts (PR-210), or the answer is `404`. It is looked up among the releases that the server has in memory. **Nothing of the request becomes part of a path on the disk.** The manifest is not served: it comes with the offer.
  2. The answer is `200` with `content-type: application/octet-stream`, the exact `content-length`, and the file from its first byte to its last. A `Range` is passed over. There is no redirect and no content encoding.
  3. The server takes the SHA-256 of what it sends, and **holds the last piece back until the whole file has the right one.** If it has not, or the file has become shorter or longer, the server ends the connection there, and the release no longer counts until a look (PR-210, item 5) has read it again and found it good. A file that is gone or cannot be read is treated in the same way. Only when the system can open no file at that moment is the answer `503`, and the release goes on counting. So no download of a changed file is ever complete.
  4. It needs no authentication (PR-130), so it is bounded: 120 in 10 minutes for one client address (`429`), counted as PR-225 says; 128 at once on the whole server and 50 of them for one address, as many PCs as may update at once (UP-29), where one more is answered `503`; 60 minutes for each, which is all the time that an agent has (UP-7); and 5 minutes in which the client takes nothing, also of the last bytes. Past either time the connection is ended. A server that stops gives a download no more than any other request (10 seconds). A download that runs is never ended to make room for a new one, because that would cost its PC one of three tries.
- **PR-212.** *What the server does with `update.status`* (PR-102, PR-209, UP-27, UP-30). It is not answered.
  1. `installed`, `failed` and `rolled_back` are stored as the device's last outcome (MT-179). One that repeats the last outcome leaves that outcome and its time alone. Even a repeat after a `hello` or on the same connection can be new information for a rollout (UP-34 and UP-36).
  2. `rolled_back`, and `refused` with the reason `previously_failed`, raise the version that the server never offers this device again (UP-27). The second tells a server of a bar that it has not seen or has forgotten, after a restore or after the fifth failed swap (UP-7).
  3. `downloading`, `verified` and every other `refused` are taken and not stored as an outcome. What they say about an offer of a rollout is UP-34's and UP-38's (`P4.5d`).
  4. A `reason` consists of `a-z`, `0-9` and `_`. Any other is answered `error` with `invalid`, and nothing is stored. A reason that this server does not know is stored as it is, because the agent may be newer.
  5. If the server cannot store an outcome, it closes the connection with `1001`. The agent says it again on the next one.

## Offering a release · 2026-12-25 (`P4.5d`)

Paired with [self-update.md](self-update.md#10a-the-rollout--2026-12-25-p45d) (UP-32 to UP-41) and MT-190 to MT-194. No frame and no member is new.

- **PR-225.** *What counts towards the limit of a release download* (PR-211, item 4). Only a request that gets a place counts towards the 120 in 10 minutes for one address, and one that names no release. A request that is answered `503` because the places are taken does not, or an office whose PCs ask again as UP-7 says would shut itself out while places are free. An address that has used up its 120 is answered `429` before anything is opened.
- **PR-226.** *Which answer belongs to which offer.* `update.status` names no offer. A connection carries at most one offer that is not answered, and the frames of a connection have an order. So the first `refused` or `downloading` after an `update.offer`, on the same connection, is its answer, whatever version it names. An outcome that names the version ends the offer without one: an agent that cannot even create the file says `failed` at once. A second offer goes out on a connection only after that answer, or 10 minutes later (UP-38). A `refused` that answers nothing is taken as in PR-212, item 3.
- **PR-227.** *What the server keeps of `hello` for a rollout.* `agent.target`, and whether the agent announced `update.v1` (MT-191), also when this server does not announce it at the moment. Neither is believed for more than the choice of an offer: the agent judges the manifest against what is compiled into it (PR-100).

## Approvals and the policy behind an install · 2026-12-25 (`P3.2b`)

Paired with [patching.md](patching.md) (`WU-100`, `WU-121` to `WU-128`) and [multi-tenancy.md](multi-tenancy.md#decisions-on-windows-updates--2026-12-25-p32b) (`MT-181` to `MT-188`). No frame is new, and no agent that ships lists the family `windows_update` before `P3.2d`.

- **PR-213.** *Which policy allowed it.* An outcome of `PR-192` may have `policy_sha256`, the hash of the compiled policy under which the operation was started.
  1. It is absent for `observed`, which no policy allowed, and a reader refuses an outcome that has both. It is absent from an agent that is older than this rule.
  2. It says what was in force at the start and never changes. The server keeps the first one it was given for an `outcome_id`. A later report can add it to an outcome that had none, and not change it: the rest of that outcome is then stored as always.
  3. A server that is older ignores the member (`PR-12`), so it needs no feature of its own. That an old server confirms such an outcome loses the hash, and nothing else.
  4. It is the device's own word, like the rest of the report. The server keeps a device's current document alone (`MT-62`), so an older hash says that the policy was another one and not what it held. The decisions that were in force then are found by their times (`MT-181`).

## Install by name · 2026-12-25 (`P3.2b5`)

Paired with [patching.md](patching.md#13-what-an-operator-does) (WU-92, WU-140 to WU-147) and MT-195 to MT-198. No agent that ships announces the feature before `P3.2d`.

- **PR-230.** *Feature `install-updates.v1`, and the offer* (PR-70, PR-122, PR-149, PR-191 item 4).
  1. It depends on `job.start-grant`. A server never sends such an offer on a connection without both, and an agent that has not announced it answers one with `job.ack` and the reason `unsupported`, as for any kind it does not know.
  2. A `job.offer` with the kind `install_updates` has `job_id`, `kind`, `created_ms`, `expires_ms` and `updates`, and nothing of a script:

     | Member | Value |
     | --- | --- |
     | `created_ms`, `expires_ms` | server times. `expires_ms` is after `created_ms` and at most 86,400,000 ms (24 hours) after it, and at most 24 hours and 60 seconds after the agent's estimate. Otherwise the offer is `invalid` |
     | `updates` | 1 to 64 objects with `update_id` (canonical lowercase) and `revision`, ascending by both, none twice |

  3. `script`, `statement`, `salt`, `timeout_s` or `output_cap_bytes` beside this kind makes the offer `invalid`. Any other member is passed over (PR-12).
  4. A reminder is the one of PR-136. It does not name the kind. A job of this kind that was `sent` and is not acknowledged gets one in place of the full offer when its device comes back without the feature, as MT-166, item 5, does for a script that may not be sent any more.
  5. *Room for a signature.* `statement` is refused today. A later feature can allow it here, as PR-203 did for a script, without a new frame.
- **PR-231.** *Its life is a job's.* PR-73 to PR-85, PR-136, PR-137, PR-139, PR-145 to PR-149 and PR-153 to PR-158 hold as they stand, read with "takes the request up" for "creates the process":
  1. The agent journals the request before it answers `accepted`, asks for a start when it could take it up at once, and takes it up only as PR-153, item 4, says: the journal says `running` first, durably, and the nonce is used up before anything is done. It then sends `job.status`. There is no `job.output`: the three output members of the result are 0, 0 and the hash of nothing.
  2. *Not now.* If the device has not confirmed the policy that is in force for it (WU-145), the server grants nothing and answers the request with `error` and the code `not_ready`. By PR-154 the agent then asks again after 30 seconds, and starts nothing meanwhile. The attempt keeps its nonce and gives its running place up until then (WU-144). A grant that is recorded already is repeated only after the same check, as long as no start was seen.
  3. *A cancel* after the start ends the request at once: nothing more begins, and names without an answer get `cancelled`. A download that runs is asked to stop. An install that runs is not stopped, because Windows does not say what a cancelled install leaves behind (WU-33). Its `outcome_id` is in the result, and what becomes of it is in the reports.
  4. *An agent that ends* while the request runs reports it as `interrupted` when it comes back (PR-78), without `updates`, and never goes on with it. Installs that had begun are in the journal of WU-38 and in the reports.
  5. An agent that finds a request in its journal and may not carry it out, because it is a build without the feature, ends it as `failed_to_start`. One that cannot read the entry at all makes a new journal, as PR-137 says, and every open job becomes `lost`. No agent that can meet such an entry was ever released without this rule.
  6. A device that leaves the tenant (`4403`) drops the request. An operation that is only prepared is given up.
  7. *An end that the journal cannot take* (`P3.4`; for a script too). How a job ended is decided once and stays so, whatever the disk does. The journal is tried again every 30 seconds, also without a connection. Until it has the end, the job starts nothing more, no other end takes its place, and an offer of it is answered as a duplicate with the state in which it ended. The server is told as always, from the spool or, if the spool has no room either, directly, at most once on a connection and at most once in 30 seconds across rapid reconnects, unless it asks (PR-136, PR-148). When it has acknowledged the result it is not told again, unless it asks (PR-148). What the job used up is in the ledger once (SI-71, SI-86). The spool alone is not enough, because it forgets a result that was acknowledged: a journal that still said `accepted` or `running` would then end the job a second time, as `expired`. *An agent that restarts* before the journal could be written reads the old state, and may tell the server a second end, which is not taken (PR-139).
- **PR-232.** *The result.* `job.result` of this kind has the member `updates` if the agent took the request up and lived to end it: one object for each name of the offer, in its order.

  | Member | Value |
  | --- | --- |
  | `update_id`, `revision` | the name |
  | `outcome_id` | the outcome of WU-38 that this request began. What became of it is in `patch.report` |
  | `reason` | instead of `outcome_id`: why nothing was tried. One of WU-141 and WU-143, or `cancelled`: 1 to 48 characters of `a-z`, `0-9` and `_` |
  | `blocked` | only with `out_of_time`: what was in the way, in the words of `blocked` in PR-192 |

  1. The state is `finished` whenever the agent took the request up and ended it by itself, also if every name was refused. `finished` says that the request is done and never that something is installed: the outcomes say that (WU-35). `exit_code` is `null`.
  2. A result with `updates` for a job of another kind, with another number of names or with other names, is taken without them, and the audit entry says so (`updates_mismatch`). A reason that the server does not know is stored as it is, because the agent may be newer.
  3. An agent sends the member only for a job of this kind. A server that is older than this rule passes over it (PR-12).
  4. With 64 answers the result has less than 16 KiB. The agent keeps room for that when it takes the offer. The answers are in the spool until the result is acknowledged and not in the journal of jobs, whose 4,096 entries have to fit one file. So a result that is sent once more after that (PR-148) comes without them.
- **PR-300.** *Feature `restart.v1`, and the offer of a restart* (WU-93, WU-172). It depends on `job.start-grant`, as PR-230 item 1 says of its feature. A `job.offer` with the kind `restart` has:

  | Member | Value |
  | --- | --- |
  | `job_id`, `kind` | as for any job |
  | `created_ms`, `expires_ms` | as in PR-230: at most 24 hours apart |
  | `away_sessions` | `wait` or `after_notice` (WU-77). Anything else is `invalid` |

  1. `script`, `statement`, `salt`, `timeout_s`, `output_cap_bytes` or `updates` beside this kind makes the offer `invalid`. Any other member is passed over (PR-12). **No member shortens or skips the notice, and none carries a text. A later version may add one only under a feature of another name,** so that an agent never passes over something that somebody relied on.
  2. PR-230, items 4 and 5, hold here too: the reminder, and the room for a signature.
- **PR-301.** *Its life is a job's.* PR-231 holds as it stands but for item 4: an agent that ends while the request runs reports it as `interrupted`, unless the journal's note says that Windows was asked (WU-177, item 2). There is no `job.output`.
- **PR-302.** *The result.* `job.result` of this kind has the member `restart` if the agent took the request up and lived to end it, or judged it and refused.

  | Member | Value |
  | --- | --- |
  | `result` | `restarted`: Windows was asked, and the machine has booted since. `not_observed`: Windows was asked, or was about to be when the agent ended, and for 10 minutes nobody saw the machine boot. It may still do it. `not_restarted`: Windows was not asked, or refused each time |
  | `reason` | only with `not_restarted`, and always there: `observe`, `no_policy` (retained on the wire for older agents; no longer emitted for absent policy under Q-240), `managed_elsewhere`, `unknown_setting`, `too_many`, `cancelled`, `out_of_time` or `notice_too_long`, or a word of that form that a newer agent knows |
  | `blocked` | only with `out_of_time`: what was in the way last: `settling`, `boot_unnamed`, `work_running`, `windows_busy`, `session_away`, `snoozed`, `notice_failed`, `restart_refused`, or `too_little_time` when a whole notice no longer fitted, or a word of that form that a newer agent knows |
  | `error` | only with `not_restarted`: Windows' last refusal of the call, as an unsigned 32-bit number, if there was one |

  1. The state is `finished` whenever the agent ended the request by itself, and `cancelled` for a cancel. `exit_code` is `null`. **`finished` never says that the machine was restarted.** `result` does.
  2. A result with `restart` for a job of another kind is taken without it, and the audit entry says so (`restart_mismatch`).
  3. Another word in `result` makes the frame invalid, because nobody could say what it means for the machine. One that is added later needs a feature of its own.
- **PR-303.** *What the report says while a request runs, and before.* `patch.report` (PR-192) has two optional members more. An older server passes over them.
  1. `restart.people`, `{ "signed_in": n, "away": n }`, each 0 to 256, only with the cause `operator` and only while a notice is due or on the screen. They are numbers. No name, no session and no time is in them.
  2. `restarts_left`, 0 to 4: how many requests the agent would take up now (WU-176). Only an agent with the feature sends it. It can be out of date by the time that has passed since: it only grows until the next request.
- **PR-304.** *Which restart was OwnRMM's.* `patch.report` (PR-192) has the optional member `last_restart`: the last time that this agent had Windows restart the machine, by a policy or by request. One, and no list. It names no person and no job.

  | Member | Value |
  | --- | --- |
  | `kind` | `policy` or `request` |
  | `asked` | when Windows was asked, a time as PR-192 writes it |
  | `result` | `restarted`: the machine has started since, and the agent had not seen 10 minutes go by before that. `not_observed`: it had, or the machine has not started yet. That stays so whenever it starts later |
  | `started_again` | with `restarted`: whether the machine has started once more after the start that this led to. With `not_observed` only `true`: it has started since. OwnRMM did not ask Windows for that start. It is absent while nobody can tell |

  1. `started_again` compares boots by the name that the agent gives each (WU-114) and no times: the start is by the PC's clock, and what the server knows is by its own.
  2. The member is absent if the agent knows of no such restart, and while one is on its way, because `restart` says that. An agent that has not yet found out which boot it is in leaves the member as it was.
  3. An older server passes over it, and an older agent does not send it. Then nobody says anything about it. Another word in `kind` or `result` makes the frame invalid, so one that is added later needs a member of its own.

## Backup results · 2026-12-26 (`P4.2a`; amended 2026-12-27, Q-247)

Paired with [backup-monitoring.md](backup-monitoring.md) (BK-1 to BK-18, with BK-12 withdrawn), which says how the agent reads them and what the words mean, and with MT-220.

- **PR-260.** *Feature `backup.v2`* (PR-58, PR-120 to PR-124, PR-149; amended 2026-12-27 for Q-247). It depends on no other feature.
  1. *No `backup.v1` compatibility (PR-149).* `backup.v1` was a pre-1.0 development feature that never shipped in any released agent (`BUILD.md`, *Now*). Under PR-149 ("Until the first release ships, no enrolled version exists"), `backup.v1` is retired with no server compatibility shim. Neither side announces `backup.v1`.
  2. Neither side sends `backup.report` or `backup.report_ack` unless both announced `backup.v2`. A peer offering only `backup.v1` or no backup feature negotiates no backup feature: a peer that reads a valid `backup.v2` frame without `backup.v2` negotiated answers `error` with `not_allowed` (while a frame carrying removed `backup.v1` members or invalid fields fails frame validation first with `invalid` under PR-57), and in either case the connection stays open.
  3. *An old or pre-repair `backup.v1` agent with a `backup.v2` server* sends nothing. The server has no row for it, and that is `unknown` and never good (BK-18). *A `backup.v2` agent with an old or `backup.v1`-only server* opens no file of Duplicati and sends nothing.
  4. No frame of version 1 changes, and nothing depends on a backup report: without one, jobs, policies and updates go on.
- **PR-261.** *`backup.report`* (amended 2026-12-27 for Q-247), from the agent, after `hello`, when BK-17 says. It answers nothing. One report is on its way at a time, the newest. It is sent again with the same `report_id` after 30 seconds without an answer.

  | Member | Value |
  | --- | --- |
  | `report_id` | an `Id` (PR-16) |
  | `sequence` | 1 and up. It begins again when the agent's process does, so it orders nothing between two processes |
  | `collected_at_ms`, `time_source` | when, and by whose clock, as in PR-188 |
  | `device_now_ms` | the PC's own clock at that moment, which is the beginning of the look |
  | `state` | `found`, `not_found` or `unavailable`. `installations` has something exactly when it is `found` |
  | `program_present` | `true`, or absent |
  | `incomplete` | `true` if a place could not be looked for or did not answer, or if installations were left out. Otherwise absent |
  | `installations` | at most 16, ascending by `place` in the order of BK-2 and then by `source_id`, none twice |

  An installation has `source_id` (16 digits of `0-9a-f`), `place` (BK-2), `unreadable` (one of the first seven words of BK-15, and then no jobs), `database_version`, `jobs` (ascending by `job_id`, at most 64 over all installations) and `jobs_omitted`. A job has `job_id` (Duplicati's stable local integer ID, `Backup.ID`), `last_run`, `last_completed_ms`, and `last_error` with `at_ms` and `category` (one of the 11 closed snake_case values of `BackupErrorCategory`, BK-13). **No job name (`name`, `name_withheld`) and no error text (`text`) are carried on the wire (D-19, Q-247).** `last_run` has `outcome` (BK-9), `reason` (BK-15) exactly when that is `unknown`, and `started_ms`, `ended_ms` and `duration_ms` as far as they are known, and none of them with `never`, which has no `last_completed_ms` either. What is optional and not known is absent. Numbers are from 0 to 2^53 − 1.

  A report that breaks one of these is `invalid` (PR-57). An outcome, a place, a reason or an error `category` that the server does not know makes the report `invalid`: a new word needs a new feature. As an explicit Q-247 safeguard against pre-repair `backup.v1` payloads or free-text leakage, a job object containing the key `name` or `name_withheld`, or a `last_error` object containing the key `text` (regardless of value, including `null`, `false` or `""`), is also `invalid` (PR-57) rather than ignored under PR-12. Any other unknown member is ignored on decode (PR-12) and omitted when the server re-encodes the validated report for storage (MT-220).
- **PR-262.** *`backup.report_ack`* (amended 2026-12-27 for Q-247), from the server, with `re`: `report_id`, `status` and, exactly when that is `rejected`, `reason`. The server judges in this order, in one transaction (MT-220):
  1. the tenant is archived: `rejected` with `archived_tenant`. The agent is silent until its next connection.
  2. the device is revoked: closed with `4403`. Its agent was removed (PR-186): `error` with `not_allowed`.
  3. the stored report has this `report_id`: `duplicate`, and nothing is written.
  4. otherwise it takes the place of the stored one: `accepted`, after the commit. The server re-encodes the validated `backup.v2` report from its typed fields before storing it (MT-220), performing no free-text filtering and storing no unknown or free-text member.
  5. If the database refuses what it holds: `rejected` with `invalid_report`, and the agent drops it. After any other failure the server gives no answer and closes with `1001`.

### Independent reading · R-5 (Q-87)

Both readings kept the first time of a repeated outcome. An unchanged outcome can still require the server to commit a new match under UP-36, including on the same connection. The message is unchanged.

### Independent reading · 2026-12-27 (`P1.6f`, `P2.6c`, Q-87)

The reader confirmed that a bare repeat carries no proof of a new daily reading. PR-163 uses the first live reading in this pass, including a changed one. PR-164 checks every reply against the current upload. PR-165 retains the ordinary path when the server needs the full section.

### Independent reading · 2026-12-27 (`P2.6f`, Q-87)

The reader of Q-259 distinguished local MSI commit from cancellation and from a console request for a packaged agent. PR-184 and the frame table now allow the MSI timing. PR-185 distinguishes a missing server record from a lost receipt after commit and leaves local cleanup to PK-21 and PK-27. Windows verification remains open.

### Independent reading · 2026-12-27 (`P4.2a`, Q-247, Q-87)

The reader confirmed `backup.v2` retirement of `backup.v1` under PR-149 and D-19 structural removal of job names and free-form error text. PR-12 now cross-references the removed backup members in PR-261; PR-260 item 2 clarifies that frame validation precedes feature-negotiation gating (`backup.v1` or malformed frames answer `invalid` under PR-57 while valid unnegotiated `backup.v2` frames answer `not_allowed`); and PR-261 requires rejecting `name`, `name_withheld`, and `last_error.text` by key presence regardless of value (`null`, `false`, `""`) while ignoring other unknown members under PR-12.

### Independent reading · 2026-12-27 (`P4.1a`, Q-265, Q-87)

Fresh-context reading of the Q-265 amendments to PR-310 and PR-312 against `Q-243`, `MT-270`, `MT-271`, `store.rs`, `rustdesk_id.rs`, `rustdesk_ask.rs`, and `driver.rs` found 4 major and 5 minor gaps, all folded into PR-312.6 and PR-312.7 before implementation:

- *Major:* required a wall-clock-independent boot identifier (such as a volatile HKLM boot key per `WU-114`, never wall clock minus uptime) so same-boot wall-clock jumps cannot force UTC fallback; defined a valid cache record within 6 hours whose `cached_outcome` is absent (crash/kill after pre-launch write) as `no_answer` rather than pending while honoring the 6-hour cap; required pre-launch write failure to replace any prior outcome with `no_answer` and wait at least 60,000 ms of monotonic awake time without consuming the 6-hour launch cap; and specified both expired (`>= 6h`) cache startup non-reuse and `not_trusted` item-2 trust/signature failure handling (no disk hold, replacing any prior answer, 6-hour in-memory re-check cadence until the program changes).
- *Minor:* corrected the cross-reference to `PR-311, item 3; PR-312, item 2`; specified monotonic awake time (`QueryUnbiasedInterruptTime`) for both the 60,000 ms running window and 60,000 ms `not_ready` cooldown; defined normalized local executable path as canonical lowercase local path (matching `PK-9`); noted `(default C:\ProgramData\OwnRMM\rustdesk-id.cache)` and preservation across `local_reset_identity` (`PR-133`, `Q-55`); and aligned bullet 7 to pre-launch atomic file replacement. Native Windows verification remains open.

### Independent reading · 2026-12-27 (`H04-02`, `Q-264`, `Q-87`)

Fresh-context reading of the `Q-264` amendments to `PR-173`, `PR-174`, `PR-176`, and `PR-177` (paired with `DF-50`, `DF-51`, `DF-55`, `DF-65`, `AL-14`, `MT-113`, `MT-127`–`MT-128`, and `docs/schema.md`) confirmed that `PolicyReport::from_value` decoding (`opt_bool`, refusing explicit `null` or non-boolean under `PR-57`) and `PR-12` unknown-member tolerance preserve bidirectional `policy.report.v1` compatibility, and added the `AL-14` cross-reference to `PR-174` item 3 so offline-buffered reports are stored for compliance inspection while Defender alert evaluation waits for the connected refresh report.

---

## Protection floor · 2026-12-28 (`P4.7b`)

Paired with [protection-floor.md](protection-floor.md) (`PF-1`–`PF-27`, with `PF-24` withdrawn), [signed-intent.md](signed-intent.md) (`SI-9`, `SI-21`, `SI-56`, `SI-62`, `SI-117`), and `MT-280`–`MT-285` in [multi-tenancy.md](multi-tenancy.md). Note that `PF-24` (signed restart) is withdrawn (`Q-156`) and its unused `restart` kind, check, and vectors are removed from `ownrmm_proto::intent::protection`.

- **PR-270.** *Feature `protection-floor.v1`* (`PR-122`, `PR-149`, `PF-1`–`PF-27`, with `PF-24` withdrawn).
  1. `protection-floor.v1` occupies the 16th and final slot of the `Welcome`/`Hello` `features` cap (`features.len() <= 16`; zero v1 feature slots remain after this). It depends on `signed-mode.v1` (`PR-200`) and `policy.report.v1` (`PR-173`).
  2. Neither peer sends `trust.exceptions`, attaches `statement` to `policy.set` or `agent.uninstall`, nor sends `policy.ack` with `reason = "below_floor"` unless both peers announced `protection-floor.v1`.
  3. A peer that receives `trust.exceptions` before `hello` (`PR-58`) or without `protection-floor.v1` negotiated answers `error` with `not_allowed` and keeps the connection open.
  4. *Degradation when the server does not negotiate `protection-floor.v1`:* an agent in signed-script mode still enforces its protection floor locally (`PF-1`–`PF-7`). If it refuses a `policy.set` because of the floor, it answers `policy.ack` with `accepted = false`, `reason = "invalid"`, and omits `weakened_settings`, `weakened_count`, `check`, and `detail` (while still writing the Windows Application Event Log entry of `PF-3`).
  5. `raised_settings` on `policy.report` and `patch.report` (`PR-275`) is optional and omitted when empty (`PR-12`), so older servers ignore it cleanly.

- **PR-271.** *`trust.exceptions`* (server to agent, with `id`; answered by `trust.ack`, `PR-201`; `PF-13`, `PF-18`, `PF-26`, `UP-19`, `PF-9`, `PF-22`).
  1. Frame body: `{"exceptions_list": <Envelope>}` (purpose `ownrmm.v1.protection`, `kind = "tenant"`, max 128 KiB).
  2. The agent checks it in exact `PF-18` order (`not_in_mode`, `no_record`, `on_probation`, `not_stored`, or the `Refusal` name), with **no replay mark check** (`PF-18`). `detail` holds only the clock or member name (never a policy value).
  3. While an agent update is on probation (`phase.on_probation()`, `UP-19`, `PF-9`, `SI-56` item 2), the agent refuses `trust.exceptions` with `trust.ack { accepted: false, reason: "on_probation" }`, never writes `trust.cache` format 3 or the first floor, and omits `protection` from `trust.report.anchor.enforces` (`PF-22`) until a floor is durably written.
  4. Outside probation, the agent stores the list only when its `signed_ms` is strictly greater than the previously accepted tenant list's `signed_ms` (`stale_serial` otherwise). On acceptance, the agent writes `exceptions_list` and `newest_exceptions` into `trust.cache` format 3 (`SI-56`), sends `trust.ack { accepted: true }`, and immediately re-judges its held policy (`PF-26`). If re-judging refuses the held policy, nothing in the held policy changes.
  5. *Delivery order (`PF-18`, item 2):* when `protection-floor.v1` is negotiated, the server sends `trust.keys` before `trust.exceptions`, and `trust.exceptions` before `policy.set` (with optional per-PC `statement`).

- **PR-272.** *Per-PC protection statement on `policy.set`* (amends `PR-92`; `PF-14`, `PF-7`, `PF-26`).
  1. `PolicySet` adds optional `statement?: Envelope` (purpose `ownrmm.v1.protection`, `kind = "pc"`, max 128 KiB), omitted when absent. `sha256` continues to hash `document` bytes alone (`MT-62`).
  2. Maximum `policy.set` frame fits comfortably within `FRAME_BYTES_TO_AGENT` (1 MiB): ~341 KiB base64 document + ~171 KiB base64 statement ≈ 512 KiB.
  3. The server attaches `statement` only when `protection-floor.v1` is negotiated and the stored statement targets the exact `compiled.sha256` being sent.
  4. `statement` is judged **only** with the `policy.set` it travels with (`PF-26`), never against the previously held policy.
  5. On acceptance, the agent writes the new `floor` and records `Ledger::use_statement` in **one atomic `trust.cache` write first** (`PF-7`), writes the policy cache second, and sends `policy.ack { accepted: true }` last. If the `trust.cache` write fails, neither the floor nor the policy cache changes and the agent answers `below_floor` (with `check = "not_stored"`).

- **PR-273.** *`policy.ack` refusal `below_floor`* (amends `PR-93`; `PF-3`, `PR-57`).
  1. Adds `PolicyRefusal::BelowFloor` (`"below_floor"`). Regenerate `web/src/lib/api/types.ts` (`PolicyRefusal` derives `ts_rs::TS`).
  2. `PolicyAck` adds optional fields, omitted when absent/empty and permitted only when `accepted == false`, `reason == Some("below_floor")`, and `protection-floor.v1` is negotiated:
     - `weakened_settings?: Vec<String>` — at most 32 setting names, ascending, no duplicates, each 1..=128 ASCII chars from `a-z`, `0-9`, `_`, `-`, `.`, **never any value**;
     - `weakened_count?: u32` — total number of weakened settings (`>= weakened_settings.len()`, allowing callers to see truncation above 32; `0` when refused before policy diff, e.g. `no_record`, `not_stored`, or a `statement` `PF-18` check failure);
     - `check?: String` — optional short `Refusal` or `TrustRefusal` name (`^[a-z_]{1,32}$`) when a `statement` failed `PF-18` or `trust.cache` failed (`no_record`, `not_stored`);
     - `detail?: String` — optional clock or member name (`^[a-z0-9_.-]{1,64}$`), never a policy value.
  3. Validation: `PolicyAck::from_value` rejects explicit `null` for any optional member (`PR-57`). `accepted == reason.is_none()`. When `reason != Some(BelowFloor)`, `weakened_settings` is empty and `weakened_count`, `check`, and `detail` are absent.
  4. When a `policy.set` is refused with `below_floor` and the agent holds no cached policy (e.g. a newly enrolled PC), the agent holds Defender to its floor (`PF-3`).

- **PR-274.** *Signed removal on `agent.uninstall`* (amends `PR-183`; `PF-23`, `PF-25`, `SI-62`, `SI-117`).
  1. `AgentUninstall` adds optional `statement?: Envelope` (purpose `ownrmm.v1.protection`, `kind = "remove_agent"`, max 4 KiB), omitted when absent and sent only when `protection-floor.v1` is negotiated.
  2. `statement.statement_id` must equal `AgentUninstall.request_id` (`mismatch` otherwise).
  3. In signed-script mode: without a valid `statement`, the agent refuses `agent.uninstall` **by answering `error` with `not_allowed` (matching `SI-62`, keeping the channel open and minting no `UninstallLeave`) — NEVER `agent.uninstall_report`, which means "removal began" (`PR-184`) and closes the channel.** With a valid `statement`, `TrustKeeper` atomically records `ledger.use_statement` and `removal_in_progress = Some(request_id)` in **one `trust.cache` write**, mints the linear `UninstallLeave` capability solely from that consumed removal guard (`PF-25`, `SI-117` item 3), and proceeds to `agent.uninstall_report` and built-in removal.
  4. On Windows (`PF-23`, item 1), `finish_console_removal` executes a **three-pass** clear (because `fs::read_dir` order is arbitrary): Pass 1 keeps `[REMOVAL_MARK, PROOF_FILE_NAME, "config.json", "trust.cache"]`; Pass 2 deletes `"config.json"` (trust line); Pass 3 deletes `"trust.cache"` (holding `removal_in_progress`), then `REMOVAL_MARK`. A crash at any point leaves the PC either contained with `removal_in_progress` (resuming on next start) or completely removed.
  5. On agent start (`PF-23`, item 2), if `trust.cache` carries `removal_in_progress = Some(request_id)`, the agent immediately finishes built-in removal without another check or signature. Outside signed-script mode, `agent.uninstall` behaves unchanged (`allows_unsigned()`).

- **PR-275.** *`raised_settings` on `policy.report` and `patch.report`* (amends `PR-173`, `PR-192`; `PF-5`, `PR-57`).
  1. Both `PolicyReport` and `PatchReport` add optional top-level `raised_settings?: Vec<String>` (omitted when empty; at most 32 setting names, ascending, no duplicates, each 1..=128 ASCII chars from `a-z`, `0-9`, `_`, `-`, `.`, never any value). Both `from_value` decoders reject explicit `null` (`PR-57`).
  2. When enforcing the floor raises any setting above the held policy (after a timed exception ends under `PF-16`, after a crash under `PF-7`, or after an agent update under `PF-4`), the agent lists the raised setting names here. The reported `desired` value reflects the raised enforced value, never the weaker un-raised policy value. A setting or family simply omitted by an older server (`PF-4`, item 3) is **not** added to `raised_settings` (it keeps its held value and the floor does not move).

### Independent reading · 2026-12-30 (`P6.2b`, `PR-150`, Q-87)

Fresh-context reading of the `PR-150` amendment adding `NODEFAULTCURRENTDIRECTORYINEXEPATH` to `RESERVED_ENV_NAMES` and `CORECLR_` to `RESERVED_ENV_PREFIXES` against `PR-71`, `PR-74`, `PR-135`, `PR-138`, `PR-149`, `RT-32`, `ownrmm-proto`, `ownrmm-agent-core`, and `ownrmm-agent` found zero critical or major rule flaws and confirmed single-source-of-truth delegation to `ownrmm_proto::job`. Three minor points were incorporated: attributed the two new entries explicitly to `P6.2b` rather than retroactively to `P1.6g`, kept the fixed Windows base environment clause scoped to what is built today (deferring `NoDefaultCurrentDirectoryInExePath=1` in script base environments to the agent remediation step), and expanded `ownrmm-proto` tests to cover mixed-case `CoreCLR_Profiler`, bare `CORECLR_`, negative near-miss `MY_CORECLR_SETTING`, and `ScriptParameter::validate`.
