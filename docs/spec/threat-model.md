# Threat model

What OwnRMM protects, who attacks it, where the trust boundaries are, what an attacker holds after each kind of compromise, which control answers each threat and how that control will be proved. It also says, plainly, what OwnRMM does not protect against.

**Status:** written 2026-12-10 for `P0.4`, before any feature exists. Every control here is a requirement on a later step; a control's row says so once it is built, with the tests that prove it. The 2026-12-12 amendments, TM-51 to TM-56 among them, were read independently on 2026-12-13 (`P1.2r`); what that reading changed is in the [last section](#review-amendments--2026-12-12). The original second pass is done and its corrections are listed [after section 7](#second-pass). The security audit (`P6.2`) checks this document line by line against what was built.

**How to read it.** A control has an identifier (`TM-1`, `TM-2`, ...) that never changes and is never reused. Each names the step that builds it and the test or check that proves it. When that test is written it carries the control's identifier in its name or its first comment, so `grep TM-17` finds the proof; a control with no passing proof is an open finding at `P6.2`. Rules in the other specs are cited as `PR-n` ([protocol.md](protocol.md)) and `MT-n` ([multi-tenancy.md](multi-tenancy.md)).

**What it rests on.** The settled decisions D-5 and D-10 to D-17, the risks R-3 to R-7 and R-10, and the answers Q-4, Q-7, Q-9 to Q-11, Q-17 and Q-19 in [BUILD.md](../../BUILD.md#settled-decisions), and the security baseline in [AGENTS.md](../../AGENTS.md#11-security-baseline).

Contents: [1. What is protected](#1-what-is-protected) · [2. Who attacks](#2-who-attacks) · [3. Trust boundaries](#3-trust-boundaries) · [4. Controls](#4-controls) · [5. What each compromise is worth](#5-what-each-compromise-is-worth) · [6. What remains](#6-what-remains) · [7. Assumptions](#7-assumptions) · [Second pass](#second-pass) · [Review amendments](#review-amendments--2026-12-12)

---

## 1. What is protected

In order of what their loss would cost:

1. **The managed machines.** The agent runs as `SYSTEM` or `root` on every one. Whoever can make agents run code owns the fleet: every clinic workstation, every file on it, every credential typed into it. This is the asset every other one is measured against.
2. **What the agent is.** The program installed on each machine. An attacker who can replace it keeps the fleet through every clean-up short of reinstalling each machine.
3. **Each machine's protection.** Defender's settings, its exclusions, and Windows updates. Weakening them quietly is how an attacker prepares a machine for something else.
4. **Each tenant's data.** Inventory (software, local administrators, addresses), compliance gaps, script bodies and their output (which can hold personal or clinical data, Q-11), alerts, and the audit log. To an attacker the inventory and the compliance gaps are a map of where to go next.
5. **The record.** The audit log, as evidence of who did what.
6. **Operators' credentials.** Passkeys, password hashes, TOTP seeds, sessions.
7. **Availability.** An RMM that is down patches nothing and alerts on nothing; an RMM that reboots a workstation mid-appointment has done harm by working.

The keys, and where each lives:

| Key | Lives | Never |
| --- | --- | --- |
| Release signing key (D-12) | offline, with the owner (Q-9) | on any server, in CI, in a repository, in a conversation |
| A device's private key (D-11) | on that machine, readable by `SYSTEM` or `root` alone | leaves the machine |
| A tenant root key and operators' script-signing keys (D-13, Q-10) | offline with the tenant; on each operator's own machine | on the server |
| The server's secrets: database credentials, the key that encrypts TOTP seeds and outbound secrets | root-only files on the host | in the database, a log, a URL or the repository |
| The TLS keys of the two hostnames | the reverse proxy | |

## 2. Who attacks

| Attacker | Starts with | Wants |
| --- | --- | --- |
| **Internet attacker** | the public agent hostname | the fleet, or to knock the service over |
| **Holder of a leaked enrollment token** | a token from an install script, a ticket or a chat | a foothold in one tenant |
| **Controller of one endpoint** | administrator on a managed machine: its user, malware on it, or a thief | another machine, the server, an operator's browser |
| **Unprivileged user of an endpoint** | a standard account on a managed machine | `SYSTEM`, through the agent |
| **Holder of an operator's session or workstation** | a stolen cookie, or malware beside the operator | whatever that role can do, and more |
| **A tenant's own operator** | a legitimate role in one tenant | another tenant, or to hide their own actions |
| **Network attacker** | a position between agents and the server, or a TLS-inspecting middlebox | to read, change or impersonate |
| **Attacker on the shared host** | a flaw in one of the other sites on `ubuntu-vm`, or in a shared service | the control plane |
| **Supply-chain attacker** | a dependency, a GitHub Action, the CI service, or one of the owner's code-hosting accounts | code in the agent or the server |

Not modelled: an attacker with physical access to a machine and unlimited time (they have that machine, as row 3 says, and nothing else); a flaw in Windows, in Ed25519, in TLS 1.3 or in the CPU.

## 3. Trust boundaries

```text
   managed machine                    the internet              the host (ubuntu-vm, shared)                offline
 ┌──────────────────┐                                     ┌───────────────────────────────────────┐   ┌──────────────┐
 │ standard user    │                                     │ reverse proxy (TLS ends here)         │   │ release key  │
 │ ───────(B1)───── │                                     │   agent hostname: /v1/agent/* only    │   │ tenant root  │
 │ ownrmm-agent     │ ──(B2)── TLS 1.3, outbound ───────▶ │   operator hostname: tailnet only     │   │ keys         │
 │ (SYSTEM / root)  │                                     │ ───────────────(B4)────────────────── │   └──────┬───────┘
 └──────────────────┘                                     │ ownrmm-server: agent listener         │          │ (B7)
                                                          │                operator listener      │   signed manifests,
 operator's browser ──(B3)── TLS, session, step-up ─────▶ │ ───────────────(B5)────────────────── │   signed key lists
                                                          │ PostgreSQL: web role, owner role      │
 CI and code hosting ──(B6)── source, builds ───────────▶ │ other sites, shared services          │
                                                          └───────────────────────────────────────┘
```

| Boundary | What crosses it | What is trusted across it |
| --- | --- | --- |
| **B1** user ↔ agent | no local interface in Phase 1. From P3.2, a user-session notice replies to the service (TM-54) | nothing. The agent's files are writable by `SYSTEM` and Administrators alone |
| **B2** agent ↔ server | the protocol | the server, for *what to do*, once TLS has proved the hostname; the agent, only to speak for its own device, once the handshake has proved the key. Content is data in both directions |
| **B3** browser ↔ server | the operator API | the operator, within their role, while the session lives; for high-risk actions only with a fresh proof |
| **B4** proxy ↔ server | plain HTTP on loopback | the proxy, for the client's address and for having ended TLS. The server still serves agent routes and operator routes on separate listeners |
| **B5** server ↔ database | SQL as the web role | the database, for what it returns. The web role is locked to one tenant per transaction as a guard against the server's own mistakes (MT-33) |
| **B6** source ↔ build | commits, dependencies, build output | pinned inputs. What comes out is trusted only after a signature made on the far side of B7 |
| **B7** offline ↔ everything | signatures only | the release key for what an agent becomes; a tenant's root key for whose scripts it runs |

## 4. Controls

"Proof" is what a test or check must do. The step in brackets builds the control and writes the proof.

### Identity and enrollment

| ID | Control | Proof |
| --- | --- | --- |
| TM-1 | A device's key is generated on the device and never leaves it; agents share no secret, and nothing secret is compiled into the agent (D-11, PR-29) | [`P1.5`] A test enrolls two agents and shows their keys differ and that no request carries a private key. [`P1.6`] CI searches the release binary for the development keys and any token-shaped string and finds none |
| TM-2 | An enrollment token is random, shown once, stored as a hash, bound to one tenant and site, expiring and use-limited; creating one needs step-up (PR-27, PR-28) | [`P1.3`] Tests: the stored value is not the token; spent, expired and revoked tokens cannot enroll a new key. Test PR-35 separately with the original active key after each limit, the same ID and no second spend. A revoked device cannot repeat; a token never creates a device outside its own tenant and site; creation without step-up is refused |
| TM-3 | All token/key refusals have one response (PR-39). Syntax, size and rate failures have distinct responses | [`P1.3`] A test compares status, body and headers across PR-33 to PR-37 and checks the three other responses separately |
| TM-4 | A token cannot impersonate an enrolled device: the channel needs a signature by the device's own key over a fresh nonce, the audience and the device (PR-44 to PR-48) | [`P1.3`] Tests: a handshake signed by another key, with a replayed nonce, with another audience or for another device is closed `4401`, the same way as an unknown device |
| TM-5 | A signature is valid for one purpose only and covers the exact bytes sent (PR-21 to PR-26) | [`P0.5`] Tests: each verifier refuses an envelope of every other purpose, a changed byte, a non-canonical encoding and a non-strict signature; RFC 8032's vectors pass |
| TM-6 | Revocation takes effect at once and is permanent for that key; it cannot slip between the steps of a handshake (PR-110, PR-111, PR-134) | [`P1.3`] A test revokes a connected device: the connection closes in the same step, a reconnect ends `4403`, and the key cannot enroll again. A second test commits the revocation at each point of a handshake in progress and finds no connection left open |
| TM-7 | Two machines using one key are noticed (PR-51) | [`P1.3`] A test connects a second holder of a key while the first is live and finds the `duplicate_identity` audit event and alert at once; another replaces a dead connection three times and finds them too |

### The channel

| ID | Control | Proof |
| --- | --- | --- |
| TM-8 | The agent speaks only TLS 1.3, verifies against compiled-in roots and optional pins, and has no switch that skips verification (PR-2 to PR-4, D-10) | [`P1.5`] Tests against servers with a TLS 1.2-only configuration, a certificate from an unknown issuer, the wrong name, and the wrong pin: each fails with its own cause in the log. `scripts/check-workspace.sh` already refuses any operating-system TLS or trust-store crate in the agent's tree |
| TM-9 | The agent never listens (PR-1) | [`P1.6`] A lab test lists the agent's sockets while it runs and finds none listening |
| TM-10 | Everything read from the network is bounded in size, depth and rate before it is parsed, and no decoder panics (PR-18, section 16) | [`P0.5`] A fuzz target on every decoder, and tests at each limit and one past it. [`P1.3`] Tests that an oversized or too-frequent frame closes that connection with its code and leaves every other connection untouched |
| TM-11 | Before the handshake the server holds no per-device state and reads one small frame (PR-43) | [`P1.3`] A test opens many unauthenticated connections and measures the server's memory for each against the 16 KiB of the protocol's limits |
| TM-12 | The agent endpoint serves no operator route, on its own listener (D-16) | [`P1.1`, done] `tm_12_every_operator_route_is_a_404_on_the_agent_listener` asks the agent listener, on a real socket, for every route in the operator's table under every method, and `tm_12_the_two_tables_share_no_route_and_each_keeps_to_its_own_paths` holds the two tables apart |
| TM-13 | Rate limits exist in the proxy and in the server, keyed by a salted hash of the client address, tighter for enrollment and for failed handshakes (PR-114, section 16) | [`P1.1`, done for the limiter and the operator API: the `tm_13_` tests in `ratelimit.rs` hold each address limit of section 16 at its number, and one on a real socket shows the operator API answering `429`. `P1.3` attaches the agent limits to their routes. `P1.9`] `deploy/smoke.sh` shows the proxy's limit answering `429` |
| TM-57 | Every point at which a client can hold a connection without being served has a finite deadline and a bound on how many are held there at once, on each listener: before a request's headers, while its body arrives, and in an upgrade that is not complete. At a bound the one held longest gives way, so a new request is not refused because others hold a stage (Q-62). A password hash keeps its turn until it is computed, whatever becomes of its client. An upgraded connection still counts against its listener, and a shutdown still ends it (PR-127, section 16; `docs/security.md`, section 6). What holds a connection once a request is being answered is not one of these points: the [last section](#request-lifetime--2026-12-13-p12g) says what that is | [`P1.2g`, done] The tests of `crates/ownrmm-server/src/tests/lifetime.rs` hold each stage on real sockets on both listeners, a chunked body included; `tm_25_a_password_hash_keeps_its_turn_until_it_is_computed_though_its_client_has_gone` counts the workers hashing after their clients have gone; and `a_health_request_succeeds_while_every_stage_is_held_to_its_bound_and_every_password_turn_is_taken` answers a health request while all of it is held. [`P6.1`] The reconnect storm measures the sizes (Q-63): a `stage_full` line for the agent listener means real connections gave way |

### What the server may make an agent do

| ID | Control | Proof |
| --- | --- | --- |
| TM-14 | The agent accepts an update only from a manifest signed by a compiled-in release key, for its own target, newer than what is installed; no server-controlled update or configuration path changes the program or trusted keys without independent authorization. See the privileged execution limit in section 6 (PR-97 to PR-103, D-12) | [`P0.5`] Tests refuse a wrong key, a changed byte, another target, an equal or older version and, in the feature-off library test, the development key. `P4.5` must also verify the actual release artifacts. [`P4.5`] A test server that has been made hostile offers every kind of bad update and none installs |
| TM-15 | A job runs at most once, whatever fails: the connection, the agent, the machine, the journal, or the server's own memory of it. Its parameters reach the script as data (PR-72 to PR-81, PR-135 to PR-141, PR-147 and PR-148) | [`P1.4`] A test drops the connection at every stage of a job and counts one execution. [`P1.5`] A test kills the simulated agent between every pair of journal writes and process events, and another gives it an empty or a restored journal including the same ID. Count at most one execution, including a disconnect between grant and launch. After a restart the agent asks again for a job whose grant is spent, is refused, and starts nothing (PR-147). [`P1.6`] Tests pass `env` values, and on other systems arguments, holding quotes, `;`, `&`, a pipe character, `%`, `^`, `$()` and newlines, and find them delivered unchanged and unexecuted; an offer with arguments for `cmd` or `powershell` on Windows is refused |
| TM-16 | A child process is contained: its whole tree ends at the timeout and when the agent stops, its output is capped while still being drained, and it inherits no handle (PR-77, PR-85, PR-141; AGENTS.md, section 8) | [`P1.6`] Lab tests with a script that spawns grandchildren, one that floods output, one that sleeps past its timeout, and one that is running when the agent's process is killed |
| TM-17 | In signed-script mode the agent runs a script only with an operator's signature that chains to the tenant's root key. The agent is in that mode because the root key was installed on it locally; nothing the server sends turns the mode off, changes the root or changes how a signed script is run (D-13, Q-10, PR-143) | [`P4.6`] A test server that has been made hostile sends, to an agent in that mode, unsigned jobs, wrongly signed jobs, a correctly signed job with its arguments, environment, interpreter or target changed, a replay of an old signed job, and every setting that claims the mode is off; none runs |
| TM-18 | In signed-script mode an interactive terminal, and every other way the server could make the agent run code, is refused unless it carries the same kind of signature. Without this, TM-17 is a locked door beside an open one | [`P4.3`, `P4.6`] The hostile-server test of TM-17 also tries a terminal and every other frame type that starts a process |
| TM-19 | When the agent cannot reach, verify or understand the server it keeps its last verified policy and starts nothing new; it never weakens a protection because it is unsure (PR-93, PR-108) | [`P1.5`, `P2.4`] Tests feed the simulated agent a bad hash, an unknown schema and a dead network, and compare the enforced policy before and after |
| TM-20 | Defender policy can be weakened only with step-up, decided by the server from the compiled result, whichever input changed: a policy, an assignment, or a device's site, ring or tags (MT-63, MT-96) | [`P2.1`, `P2.5`] Tests of each weakening kind with and without a fresh proof, including a weak policy assigned to an empty tag and the tag then given to devices |
| TM-21 | A locally added Defender exclusion that policy does not allow raises a high-severity alert, and Tamper Protection is read and reported (D-17) | [`P2.2`, `P2.6`] On Windows 10 and 11 compare authorized and unauthorized additions, one high-severity incident per unlisted addition, delivery after reconnect and accurate Tamper Protection state with no attempted change |

### Operators

| ID | Control | Proof |
| --- | --- | --- |
| TM-22 | A password alone never signs anyone in; sessions are random, expiring, stored as hashes, in an `HttpOnly`, `SameSite=Lax`, `Secure` cookie; there is no default credential and no open sign-up (D-14) | [`P1.2a`, done for a password with a TOTP code; passkeys are `P1.2b`] `tm_22_a_password_and_a_code_together_sign_in_and_neither_does_alone`, `tm_22_the_cookie_is_host_only_secure_http_only_and_same_site_lax` and `tm_22_a_session_ends_when_it_expires_sits_idle_or_its_operator_is_disabled`; `tm_22_the_first_operator_is_created_once_and_a_fresh_database_has_none` and, for the program, `tm_22_bootstrap_creates_the_first_super_admin_once_and_shows_their_secrets_once`; `mt_64_every_route_names_what_it_asks_and_a_tenants_action_names_its_tenant` holds that the only routes with no session are the health check and the sign-in |
| TM-23 | Every high-risk action is refused by the server without a proof made in the last five minutes and bound to the session (D-14, MT-67) | [`P1.2a` tests the entry gate. `P1.2s` must prove freshness after waits. `P1.2b` adds WebAuthn] `mt_80_every_row_is_enforced_for_every_role_and_an_outsider_is_told_nothing` tries every row that asks with no proof, a stale proof and while another session of the same operator holds a fresh one; `mt_72_each_change_leaves_exactly_one_audit_entry_in_the_right_chain_and_a_refusal_leaves_none` does the same on a real route |
| TM-24 | The server enforces the permission table on every route; another tenant's resource is `404` (MT-64, MT-65) | [`P1.2a` gate only, `P1.2b` and every new handler for MT-98] `mt_80_the_servers_table_and_the_documents_table_are_the_same_data` and `mt_80_every_route_is_behind_the_row_it_names`, which exercises protected routes with a tenant substitution and mostly invalid bodies. Prove the open allowlist, other path parameters and conditional decisions separately |
| TM-25 | Sign-in is rate-limited by client and by account and does not reveal whether an account exists | [`P1.2a`, implemented. `P1.2t` made the comparison independent of the clock] `tm_25_sign_in_answers_the_same_for_a_known_and_an_unknown_account_after_the_same_work` sends the six refusals one after another and all at once, on both sides of the end of a second, compares the answers byte for byte with the transport's `Date` checked and then set by the test client, and counts the password hashes computed, one for each; `tm_25_the_comparison_of_two_answers_fails_when_a_header_the_status_or_the_body_is_changed`; `tm_25_the_running_server_still_sends_one_valid_date_and_it_follows_the_clock`; `tm_25_sign_in_is_limited_by_client_address_and_by_account` |
| TM-26 | The console runs under a strict Content-Security-Policy, loads nothing from another origin, and renders everything that came from an endpoint as text (D-8) | [`P0.1`, done] The build fails on inline script or style and on `{@html}`. [`P1.8`] Browser tests show a hostname, a software name and script output containing markup rendered as text, with no console error |
| TM-27 | Unsafe methods, and requests to upgrade the connection, are refused unless `Origin` is the operator hostname | [`P1.1`, done] `tm_27_an_unsafe_method_needs_the_operator_origin` sends each unsafe method, and a request to upgrade, with a foreign, a missing, a doubled and a nearly right `Origin` |
| TM-28 | On the owner's instance the operator hostname answers only on the tailnet (D-16, Q-19) | [`P1.9`] `deploy/smoke.sh` requests it from an address outside the tailnet and is refused |

### Data and the record

| ID | Control | Proof |
| --- | --- | --- |
| TM-29 | The database refuses a link between two tenants' rows (MT-13) | [`P0.6`] The catalog-walking test of MT-73 |
| TM-30 | A statement with no tenant, or the wrong one, sees and changes nothing; tenant context cannot leak through the pool (MT-24 to MT-31) | [`P0.6`] The tests of MT-75 and MT-76 |
| TM-31 | The web role reaches across tenants only through the listed functions (MT-35 to MT-44) | [`P0.6`] The test of MT-77 |
| TM-32 | The audit log is append-only for the server, hash-chained, written in the transaction of the action it records, and cannot fork (D-15, MT-45 to MT-47) | [`P0.6`] The tests of MT-78 and MT-79, and a test that an action whose audit write fails does not happen |
| TM-33 | Each chain's head is anchored daily where the server's credentials cannot change it (Q-17, R-10) | [`P6.3`] The restore drill verifies every chain against its anchor; a test rewrites a whole chain consistently and the anchor check catches it |
| TM-34 | A secret that is only compared is stored as a hash; one that must be read back is encrypted with a key that is not in the database; none is logged or placed in a URL (PR-8), and none is returned by an API except once, in the response to the request that created it (PR-27) | [`P0.6`, and `P1.2a` for operators' secrets; enrollment and jobs are `P1.3` and `P1.4`] `tm_34_a_password_and_a_seed_are_stored_only_as_a_hash_and_a_sealed_value` reads the stored forms; the end of `tm_22_a_password_and_a_code_together_sign_in_and_neither_does_alone` searches the server's log and the audit chain for the password, the session token, the seed and the address that were used |
| TM-35 | Script output is kept to a cap and for a limited time; the audit log keeps only its hash; a terminal session keeps no transcript (Q-11) | [`P1.4`, `P4.3`] Tests of the cap, the retention job and the stored audit entry |
| TM-50 | A parameter that a script declares as secret is written to the audit entry by its name only, with neither its value nor a hash of it. The server holds the value only until the job is delivered or expires, encrypted as a secret that must be read back, and nowhere after that (Q-29, PR-144) | [`P1.4`] A test runs a script with a secret parameter, then searches the audit entry, the job's stored rows after delivery and the server's log for the value and for its SHA-256, and finds neither |
| TM-36 | An export escapes a cell that begins with `=`, `+`, `-` or `@`, so text from an endpoint cannot become a spreadsheet formula | [`P3.3`] A test exports a device whose hostname is a formula |
| TM-37 | A message sent to an alert channel carries endpoint text escaped for that channel, and cannot mention or ping | [`P2.6`] A test per channel with a hostname holding that channel's markup |
| TM-38 | An outbound request made for an operator (a webhook, a storage check, an identity provider's metadata) cannot reach the server's own network; its destination is checked after name resolution | [`P2.6`] Tests with loopback, link-local, private and tailnet addresses, and a name that resolves to one |

### The endpoint itself

| ID | Control | Proof |
| --- | --- | --- |
| TM-39 | The agent's program, configuration, key, cache and working directories are writable only by `SYSTEM` and Administrators (or `root`); the service path is quoted; nothing is loaded from a directory a standard user can write (AGENTS.md, section 8) | [`P1.6`] A lab test, as a standard user, tries to write each path and reads each access-control list; CI checks the service's registered path |
| TM-40 | A file the agent will act on is written atomically inside its own directory, and a script is run from there, so no other account can swap it between check and use | [`P1.5`, `P1.6`] Tests of the write under an injected failure; the lab test of TM-39 covers the directory |
| TM-49 | The agent runs an interpreter only from a fixed absolute path that no ordinary account can write, never one found by searching `PATH`, and gives the child an environment it built itself (PR-138) | [`P1.6`] A lab test puts a fake `powershell.exe` in a directory a standard user can write, first on the service's `PATH`, and runs a job: the real one runs |
| TM-41 | The agent stays inside a measured memory and CPU budget and backs off with jitter (PR-104) | [`P1.5`] The measurement, and the thousand-agent reconnect test |
| TM-42 | A released Windows build is Authenticode-signed, and only a job on `main` can reach the signing credentials (D-22) | [`P4.4c`] Prove every unauthorized job, ref and artifact is refused and verify both signed files. `scripts/check-workflows.sh` forbids all secrets. No exception without explicit owner approval (Q-49) |

### Building and shipping

| ID | Control | Proof |
| --- | --- | --- |
| TM-43 | Every toolchain, crate, package and action is pinned exactly; the workflow's token is read-only and it uses no secret (D-24) | [`P0.2` for the checks, `P1.2p` for remaining pins] `scripts/check-workflows.sh` and negative fixtures. Verify locks in every dependency-consuming job. A PostgreSQL major tag alone cannot identify the image used |
| TM-44 | The agent's dependency tree is kept small, each direct dependency is justified in writing, every version is pinned so a change shows as a reviewed diff of the lockfile, and the walls between crates are checked mechanically | [`P0.1`, done] `scripts/check-workspace.sh` and its test; `licenses/agent-dependencies.md` |
| TM-45 | `unsafe` exists only in the agent's operating-system backends; no input reaches `unwrap`, `expect` or unchecked arithmetic | [`P0.1`, partial] The lint tables and wall script enforce placement and selected lints. [`P6.2`] Review input-dependent arithmetic and indexing, fuzz decoders and run boundary tests. A lint pass alone cannot prove this control |
| TM-46 | The release key signs only a binary the owner has reason to trust: `P4.5` must say how the owner knows that the file whose hash he signs was built from the source he reviewed | [`P4.5`] Follow `docs/release-signing.md` on a reviewed artifact and a substituted one. The owner verifies the first and rejects the second before signing. Use synthetic artifacts and development keys for tests |
| TM-47 | The server runs as its own user in a sandboxed unit with hard memory and CPU limits, on loopback, and can write only its own state (D-21, Q-15) | [`P1.9`] `systemd-analyze security` output recorded; a test in the smoke script |
| TM-48 | Only the reverse proxy can reach the server's two listeners, and the server believes the client address only from it. On a host that other sites share, loopback alone does not say this: any local account can connect to a loopback port (PR-114) | [`P1.1`, done: `tm_48_a_request_without_the_proxys_mark_is_refused_on_both_listeners` and `pr_114_the_client_address_is_believed_only_from_the_proxy_and_only_when_it_is_one_address`; the mark is a secret header, one for each listener (`docs/security.md`, section 2). `P1.9`] `deploy/smoke.sh`, run as another unprivileged user on the host, cannot use either listener, and a forged address header from outside does not reach the rate limiter |

### Recovery and continued authority

| ID | Control | Proof |
| --- | --- | --- |
| TM-51 | Only a current proof and live authority can commit a protected action (MT-95) | [`P1.2s`, `P1.2b`, `P5.4`] Hold a write across expiry or disable. Replay a consumed setup challenge, present a different issuer or sign in through federation without local step-up. No protected change commits. Change the password, replace the second factor or disable the operator while a sign-in with the old ones is held: no session is created |
| TM-52 | Offline state, time and negotiated capabilities cannot silently relax enforcement (PR-146, PR-149) | [`P1.5`, `P2.4`, `P3.2`] Resume after six months with a changed zone, stale schema or corrupt cache. No unverified action, catch-up reboot or false compliant count. Send a server time behind the agent's estimate: no job starts until a new `welcome` (PR-146) |
| TM-53 | A restore cannot replay work or reinstate withdrawn access. A restored instance starts in quarantine, which the [last section](#review-amendments--2026-12-12) defines | [`P1.9`, `P5.3`, `P6.3`] Isolated restore with missing key, missing change record, revoked credentials and previously delivered job. Listeners and dispatch stay closed until reconciled. Old credentials fail and execution count stays one. A session from the backup fails. Every unfinished job in the backup ends `lost`, and none is offered in full (PR-148) |
| TM-54 | Only the service decides whether to reboot | [`P3.2`] Lab session change, unavailable notice, wrong or late reply, conflicting users and malformed input. No premature restart, privileged child or inherited access to service state |
| TM-55 | Only local recovery can restore the verified predecessor during an incomplete update | [`P4.5`] Break power at each durable transition and during recovery, including with the network down. Check running hash, mode, keys, journal and failure record after boot. No retry loop or remote downgrade. A key the candidate retired is still refused by the restored predecessor (PR-151) |
| TM-56 | A candidate or a stalled dependency cannot silently stop service | [`P1.9`, `P6.1`, `P6.3`] Break a migration, fill a bounded queue and stop the server. Verify incumbent health before cutover, bounded failure and an independently delivered alarm |

## 5. What each compromise is worth

What an attacker holds after taking each thing, with nothing else. "Default mode" means a tenant that has not turned on signed-script mode.

| An attacker who takes | Can | Cannot | Because |
| --- | --- | --- | --- |
| **An enrollment token** | Enroll machines of their own into that one site, until the token expires or is used up. A machine enrolled that way then receives what the site's devices receive: the compiled policy, and any script an operator runs against the whole site or tenant, with its parameters. It can report false inventory | Impersonate, read or command any enrolled device; reach another site's tokens, another tenant, or the operator API | TM-2, TM-3, TM-4. Every enrollment is audited and a new device is visible in the console |
| **One endpoint** (administrator on a managed machine, or the machine itself) | Use that device's identity from anywhere; read its policy and every script and parameter sent to it; send any inventory, compliance state, heartbeat and output it likes; try to attack the server's parsers and the operators' browsers with what it sends | Speak for another device; reach another tenant; change a policy; install an update on anyone; reach the operator API. It is cut off the moment it is revoked | TM-1, TM-4, TM-6, TM-10, TM-26, TM-36, TM-37 |
| **An `auditor`'s session** | Read what an auditor may read in that operator's tenants: inventory, compliance gaps, alerts and the audit log, and export it | Change anything; read what a script printed (MT-88) | TM-23, TM-24. The session expires; on the owner's instance it is usable only from the tailnet (TM-28) |
| **A `technician`'s session** | The above, except the audit log, plus: run any technician-approved library script with typed parameters on any device of the tenant, reboot machines, approve or decline updates, start RustDesk sessions, acknowledge alerts | Run an ad-hoc script or change a library script; open a terminal unless the tenant allows it, and then only with a fresh proof; change a policy; create a token | TM-15, TM-23, TM-24. What a technician's session is worth is set by what the tenant approved for technicians |
| **A `tenant_admin`'s session** | Everything in the tenant that needs no fresh proof: read all of it, run library scripts, manage sites, tags and alert routes, strengthen policy. **With a fresh proof** (the cookie was stolen within five minutes of one, or the attacker sits beside the operator): run anything as `SYSTEM` on every machine of the tenant, weaken Defender, create tokens, uninstall agents | Reach another tenant or the platform; erase what they did from the audit log; in a tenant with signed-script mode, run a script without an operator's signing key | TM-17, TM-20, TM-23, TM-24, TM-32 |
| **A `super_admin`'s session** | The same in every tenant, plus the platform: create operators, edit the global library and the global policy, change server settings | Make the updater install anything the owner did not sign; run a script in a tenant with signed-script mode; rewrite the audit log. In default mode a script it runs as `SYSTEM` can still change an agent's files (section 6, item 1) | TM-14, TM-17, TM-32 |
| **The public agent endpoint** (the ability to end TLS for the agent hostname: its certificate key, a mis-issued certificate with control of the name, or the proxy itself) | Stand in for the server towards every agent that connects: relay or answer handshakes, read every frame, and send jobs. In default mode that is code as `SYSTEM` on every machine that connects. It can also push a policy that weakens Defender, and tell any agent it is revoked, which ends that agent's running jobs and keeps it away for about an hour (PR-112) | Make the updater install anything the owner did not sign; run a script on a tenant with signed-script mode; pass an agent configured with a pin, unless it took the pinned key itself. In default mode a job it sends runs as `SYSTEM` and can still change an agent's files (section 6, item 1) | TM-8, TM-14, TM-17, TM-18. An anonymous internet attacker who holds none of those things can only knock: TM-10 to TM-13 |
| **The server process** | Everything the server can do: read and write every tenant's data, mint itself any operator's session with any proof, send any job and any policy to every agent. In default mode that is code as `SYSTEM` on the whole fleet. It can also append false audit entries, show operators a false picture, and choose which of the releases the owner has signed each agent is offered, including an old one known to be bad, as long as it is newer than what the agent runs (PR-142) | Forge a release signature, authorize its own code through signed mode, or edit or remove existing audit entries through the web role. Default privileged execution can compromise local files and secrets (section 6) | TM-14, TM-17, TM-18, TM-32. Row-level security does not hold it (MT-33) |
| **The database** (a stolen backup) | Read every tenant's inventory, scripts, job output and audit log, and operators' password hashes | Sign in with a hash, a session hash or a token hash; read a TOTP seed or an outbound secret without the server's key; find any private key | TM-34. No device key, release key or script-signing key is ever in the database |
| **The database** (write access as the web role) | The same as the server process: the job queue is a table, so a row written there is delivered and run | Edit or remove audit entries; anything the server process cannot | TM-32. Write access as the owner or the cluster's superuser can also rewrite a whole audit chain consistently, which only the anchor shows (TM-33) |
| **An unprivileged account on the host** (a flaw in one of the other sites) | Connect to any loopback port on the host. Without TM-48 that would be the operator API from outside the tailnet, with no proxy rate limit and with any client address it cares to claim | Have a request served on either listener without the corresponding mark; read the server's files, secrets or database, which the host's separation of users and database roles guards | TM-47, TM-48 |
| **The host** (`root` on `ubuntu-vm`) | Everything of the server process, the database's owner and the proxy together, permanently: read the server's secrets, end TLS for both hostnames, replace the server and the console, and rewrite the audit log on the host | Make the updater install anything the owner did not sign; run scripts on a tenant with signed-script mode; change earlier audit anchors that are already off the host. In default mode a job it sends runs as `SYSTEM` and can still change an agent's files (section 6, item 1) | TM-14, TM-17, TM-33 |
| **The CI pipeline** (the CI service, a pinned action, or a dependency fetched at build time) | Today: read the public source and fail or falsify a check. From `P4.4`: sign a Windows build with the owner's publisher identity, so Windows and SmartScreen trust a file the owner never saw | Push to `main`; make an agent accept an update, since agents trust the release manifest and not the publisher's certificate | TM-14, TM-42, TM-43. What the owner signs offline is the last line: TM-46 |
| **A dependency** (a crate or package that OwnRMM is built with, turned hostile in a later version) | Run inside whatever links it: the server, or the agent as `SYSTEM` on every machine, in a release the owner signs in good faith | Arrive unseen: versions are pinned, so it enters only through a lockfile change that is in a commit | TM-43, TM-44, TM-46. The agent's tree is kept small for exactly this reason |
| **A code-hosting account of the owner's** (push access to `main`) | Change the source that the next deploy builds and that the owner next signs: a compromised server at the next deploy, and a compromised agent at the next release if the change is not noticed | Sign anything | TM-46. `origin` pushes to two hosts, so a push to one alone shows as the two diverging |
| **The release signing key** | Sign a manifest for any file. With a way to deliver it (the server process or the public agent endpoint), replace the agent on every machine with a program of the attacker's, which then ignores signed-script mode and everything else in this document. Even without a program of its own, it can sign the highest version number there is, after which an agent that takes it refuses every genuine release | Deliver it alone: a manifest reaches an agent only through the server or a path that stands in for it | The key is offline and the owner's alone (Q-9). This is the one compromise OwnRMM does not survive; section 6 says what the recovery is |

## 6. What remains

These are true after every control above is built. None is hidden behind a control.

1. **Whoever controls the server controls the fleet, in default mode.** Running commands on machines is what an RMM server is for. The updater requires a release signature. This cannot constrain arbitrary code already running as `SYSTEM` or `root`, including its access to local state and keys. Signed mode requires independent authorization for every code path (TM-18). For every other tenant, the server process, the database's write side, the public agent endpoint and the host are each worth `SYSTEM` on every machine (R-6).
2. **The owner's instance shares its host with a dozen public sites, through 1.0** (Q-4). A flaw in any of those sites, in the shared proxy, in the shared PostgreSQL cluster or in the kernel is a path towards `root` on `ubuntu-vm`, and from there to item 1. What stands in the way is the host's own separation (a user and a sandboxed unit for each site, a database role for each application that cannot connect to another's database) and the operator hostname not being on the internet. That is separation between neighbours, not isolation. Tenants whose machines must not depend on it should turn on signed-script mode once `P4.6` exists, and `P6.2` reviews this item again with the real deployment in front of it.
3. **Signed-script mode does not cover policy.** A server that has been taken over can still send a tenant in that mode a policy that turns Defender's protections off or adds exclusions, approve or decline its updates, and reboot its machines, because a policy is *what to do* and is not signed by an operator. It cannot run its own code there. Signing policy is not in the plan for 1.0.
4. **A stolen step-up.** A high-risk action needs a proof from the last five minutes. An attacker who takes a `tenant_admin`'s session inside that window, or who controls the operator's own workstation and waits, has the proof. Passkeys stop phishing; they do not stop malware beside the operator.
5. **A library script is code.** An operator who may write a script into a library and run it has run an ad-hoc script by another name. D-14 asks for step-up on ad-hoc scripts and not on editing a library. The owner decided on 2026-12-10 that creating, editing and approving a library script needs step-up as well (Q-26), and the permission table in [multi-tenancy.md](multi-tenancy.md#10-roles-and-permissions) says so. That closes the side door to a session without the proof; item 4 still applies to one with it.
6. **An endpoint can lie.** The server knows what an agent reports. A machine whose administrator is hostile can report a compliant Defender, a patched system and a clean inventory. OwnRMM manages machines for their owners; it does not attest them against their owners.
7. **A rogue device hears what its site hears.** A machine enrolled with a leaked token receives the site's policy, including Defender exclusions, and any script run against the whole site or tenant, with its parameters. Scripts and parameters should therefore never carry a secret, and the console should say so where a script is written. Parameters are also written to the audit log (D-15), which is kept for good; a parameter that a script declares as secret is recorded there by name only, with no value and no hash (TM-50, Q-29). New devices are visible and audited; holding them for approval before they receive anything is not in the plan for 1.0.
8. **A whole audit chain can be rewritten by the database's owner or the host's `root`,** consistently, back to the last anchor that is out of their reach (R-10). How far out of reach the anchor is depends on the off-site backup's own protection, which `P6.3` records.
9. **Each release key can authorize a release.** Loss of every trusted key ends in-band updates. If it is taken, together with any way to deliver a manifest, the fleet is the attacker's until every machine is reinstalled by other means. The protocol lets an agent carry up to three release keys (PR-98). A second key, kept apart from the first, answers *loss*: the owner goes on signing with it. It answers *theft* only in part: a release signed with the second key can drop the stolen one, but only on agents that take that release before the thief reaches them, and the thief needs a way to deliver. The owner decided on 2026-12-10 to keep two keys, in different places, from the first signed release (Q-27); `P4.5` writes down how each is made and kept.
10. **Availability is best effort.** Rate limits and bounds keep one client from starving the rest; they do not keep a determined flood from the public agent hostname. Agents ride out an outage on their cached policy (TM-19), which is the property that matters: protection does not depend on the server being up.
11. **A network that inspects TLS breaks the agent,** on purpose (R-7). The agent says why in its local log and waits. It never trusts the machine's own certificate store.
12. **A restore turns the clock back.** Restoring the database from a backup undoes everything done since that backup. What matters most is what had been withdrawn: the revocation of a device or a token, the removal of a role, the disabling of an operator, a changed or removed password or second factor, a sign-out, the archiving of a tenant, a withdrawn approval of a script, a cancelled job and, once they exist, a deleted schedule. A device revoked last week can connect again after a restore to the week before. A restore also forgets devices enrolled since, whose agents then get `4401` and stay away until an administrator resets each by hand (PR-133), and it puts policies back as they were, which can be weaker than the ones that were in force. The restore procedure (`P6.3`) must therefore apply the withdrawals made since the backup, from a separately protected change record (a head hash alone cannot reconstruct them), before the agent listener is opened again. Whatever that record cannot give back, the procedure reports to the operator as lost. TM-53 says what else stays closed until then.
13. **An agent that is off for a long time can be stranded.** Its compiled-in roots and any pin are as old as its last update, and it has no other channel to learn new ones. A machine that sleeps through the expiry of the root its server's certificate chains to, or through a change of a pinned key, cannot connect and must be reinstalled or updated by hand. Two pins, the key in use and the next one, and a proxy that keeps its key across renewals, make a pin safe to use (`P1.9`); without both, a pin is a way to lock oneself out.
14. **A cloned machine is a second holder of one identity.** An image taken from an enrolled machine carries its key. The server notices two live holders (TM-7) and cannot tell which is the original; the operator revokes and both enroll again. Images are made before enrollment, and the install guide says so.
15. **Privacy.** Inventory names software, accounts and addresses, and script output can hold anything on the machine, including personal or clinical data (Q-11). Inventory is tenant-scoped. Output follows MT-88 and Q-11. An auditor cannot read it. OwnRMM sends nothing to this project or to anyone else.

16. **A neighbour on the host can still disturb the server's connections.** TM-48 as built is a secret mark that the proxy adds, so a local account that is not the proxy cannot get a request served. It can still open connections to a loopback port. It cannot hold a listener's places, because only so many connections wait for headers and one more arrival closes the one that has waited longest (TM-57). It can arrive fast enough that a real connection is the longest waiting in the instant before its headers are read, and it can close the proxy's idle connections by out-waiting them. It reads and changes nothing. A Unix socket that only the proxy's account may open would close this; `P1.9` chooses between the two when it reads the host's contract (`docs/security.md`, section 10).

## 7. Assumptions

The model holds only while these do. Each is the owner's or the instance administrator's to keep.

- The owner's code-hosting accounts, the DNS account for the business domain and the Tailscale account are protected by a second factor.
- The release key and each tenant root key are created and kept as `docs/release-signing.md` (`P4.5`) and the signed-script guide (`P4.6`) will say, and are never pasted into a conversation with an agent or a person.
- The host is patched, and its other sites are kept under the platform contract.
- Operators use passkeys where they can, and their workstations are themselves managed.
- A managed machine's local administrators are people its tenant trusts with that machine.
- The host's clock is right. Token expiry, session and step-up age, and job expiry are all read from it; an attacker who can set it can stretch every one of them.
- No machine image is captured from an enrolled machine, and no enrolled machine is rolled back to a snapshot that holds the agent's running memory and then reconnected (PR-147).

---

## Second pass

Done on 2026-12-10, with [protocol.md](protocol.md#second-pass)'s, by the author and by one independent reading. Controls TM-1 to TM-47 are the first writing; TM-48 and TM-49 were added by this pass.

- **A neighbour on the host could reach the server's listeners.** Loopback is no boundary on a machine that other sites share: any local account can connect to a loopback port, bypassing the tailnet rule and the proxy's rate limits and claiming any client address. Added TM-48, a row in section 5 for an unprivileged account on the host, and the rule for the client address (PR-114).
- **Interpreters found by `PATH`** would have given a standard user `SYSTEM`. Added TM-49.
- **Signed-script mode** did not say that the server cannot switch it off or alter a signed job (TM-17, PR-143).
- **Defender could be weakened without step-up** by moving devices under a weaker tag, site or ring (TM-20, MT-63).
- **"A job runs at most once"** was proved only against a dropped connection; the proof now kills the agent and loses the journal too (TM-15).
- Section 5 understated three things: the public agent endpoint can tell agents they are revoked; the server chooses which genuine release an agent is offered; a stolen release key can also lock agents out of every genuine release. It also had no row for a hostile dependency.
- Section 6 gained three items (a restore undoes revocations; a long-absent agent can be stranded by its own roots and pins; a cloned machine), and item 9 no longer says a second key can simply retire a stolen first one.
- Section 7 gained the host's clock and the rule about machine images.
- Proofs corrected: TM-2 (a token names no site in the request), TM-6 (the handshake race), TM-7, TM-11 (the bound is now a number), TM-16.

Not adopted: a control for secrets in script parameters. The audit log keeps parameters (D-15) and is kept for good; changing what it keeps is the owner's decision, so it is Q-29 in `BUILD.md` and item 7 of section 6.

## The owner's answers, 2026-12-10

- **Secrets in script parameters (Q-29).** The second pass left this to the owner. The answer: a parameter declared secret is recorded in the audit entry by name only. A hash was considered and refused, because a hash of a short secret in a log that is kept for good can be guessed. Added TM-50, and item 7 of section 6 now states it.
- **Step-up on library scripts (Q-26) and a second release key (Q-27).** Items 5 and 9 of section 6 now state decisions, not proposals.
- **An auditor's session (Q-32).** The row in section 5 listed job output among what an auditor reads. An auditor does not read it (MT-88), and the row is corrected.

## Built

`P1.1` built TM-12, TM-27, TM-48 and the server's half of TM-13 on 2026-12-10. `docs/security.md` states each as the code enforces it. What building them settled:

- **TM-48 is a mark, one for each listener.** The step's own words ask for two loopback ports, so the proxy proves itself with a secret header, not a socket's permissions. Each listener has its own secret, and the server refuses to start if they are equal: a proxy route for the agent hostname that is pointed at the operator listener by mistake is refused there. What a mark does not stop is item 16 of section 6, added with it.
- **TM-27 also covers a request to upgrade.** A WebSocket opens with a `GET`, which a page on any site can make a browser send with the operator's cookie. The guard asks it for the operator origin as it does an unsafe method. The control's text now says so.
- **The health route is the operator listener's alone.** Nothing under the agent origin reports the server's state or its revision, so the public hostname is reserved for PR-7. Its route table is empty until P1.3.
- **A request without the mark is counted, not logged one by one,** so that the account TM-48 is about cannot fill the log.

## Review amendments · 2026-12-12

Read independently on 2026-12-13 (`P1.2r`); what that reading changed is [below](#independent-reading--2026-12-13-p12r). TM-51 to TM-56 add mandatory proofs. For TM-2 distinguish repeat retrieval from consuming a use. TM-15, TM-20, TM-21 and TM-46 require explicit negative or recovery cases. The TM-48 mark proves request authentication. Record socket reachability separately at P1.9 and leave any further isolation requirement open for the owner (Q-42). Section 5 describes protocol authority. In default mode any party with arbitrary privileged execution may also tamper locally, even where a row says it cannot install an update. D-12 protects update acceptance. It cannot isolate a service from equally privileged code. In signed mode the tests must include installers, interpreter fallbacks, repair, uninstall and terminal input, as well as jobs. Reject unverified paths. A release signature alone does not prove provenance.

**Quarantine (TM-53).** PR-144, PR-147 and PR-148 rely on a restored instance being held back, and no rule said what that means. A restored instance starts with both listeners closed to agents and operators, and with dispatch, sweeps, schedules and outbound delivery stopped. Every session in the restored database is void: operators sign in again. The instance leaves this state only by an administrator's explicit command on the host, after three things are done: the withdrawals made since the backup have been applied from the change record (section 6, item 12); every unfinished job has been ended and its sealed value erased (PR-148); and each chain's head has been compared with its anchor (TM-33). The server cannot see by itself that its database was rewound, because everything it remembers is in that database. Until `P1.9b` gives it a mark kept outside the database, the restore procedure is the control, and it must start the server in this state. The mark to try first is the highest position of the platform's audit chain that the server has written, kept in its own state directory: a database whose head is behind that mark was rewound. Whether the health route answers during quarantine is `P1.9b`'s to say.

### Independent reading · 2026-12-13 (`P1.2r`)

Done by a reader who did not write the amendments, together with the readings of [protocol.md](protocol.md#independent-reading--2026-12-13-p12r) and [multi-tenancy.md](multi-tenancy.md#independent-reading--2026-12-13-p12r), which hold most of the corrections. TM-51 to TM-56 keep their numbers and their controls. What changed here:

- **Section 5 still said three attackers "cannot install an agent update"** without the limit the amendment states in words: the public agent endpoint, a `super_admin`'s session and the host. In default mode each can run code as `SYSTEM`, which can change an agent's files. The three rows now say what D-12 protects, which is the updater, and point to section 6, item 1, as the server's row already did.
- **TM-53 named a quarantine that nothing defined.** It is defined above, with the plain statement that a server cannot detect its own rewind and what stands in for that until `P1.9b`.
- **Section 6, item 12, listed three withdrawals that a restore undoes.** A restore undoes all of them: a disabled operator, a changed password or second factor, a sign-out, an archive, a withdrawn approval and a cancelled job among them. It also strands devices enrolled since the backup and can put a weaker policy back. The item now says so, and the change record of Q-48 has to cover them or the procedure has to report them as lost.
- **Proofs added:** a grant spent before a restart (TM-15); a sign-in held across a change of credentials (TM-51); a server time that runs backward (TM-52); sessions and unfinished jobs after a restore (TM-53); a retired key after local recovery (TM-55).
- **Section 7 gained the snapshot with running memory:** one machine rolled back that way can start a job twice, and no software prevents it (PR-147).

Checked and left as written: TM-54 and TM-56, whose own proofs already cover the cases that reach them (a reply from the notice that is lost or late; a restart with a broken candidate); and the statement about the TM-48 mark and Q-42.

## Operator accounts · 2026-12-13 (`P1.2c`)

[operator-accounts.md](operator-accounts.md) specifies how operators are set up and recovered and how passkeys are verified (`OA-n`). Its rules were read independently the same day (`P1.2v`), and nothing is built from them yet. No control here changed, and each keeps its row. What the new rules give each control to prove:

- **TM-22.** A passkey signs in by itself only with user verification, so one factor alone still never signs anyone in (OA-2, OA-52). There is still no default credential and no sign-up: a new operator needs a setup token that a `super_admin` issued (OA-20, OA-25).
- **TM-23.** A WebAuthn proof is bound to the session, the browser and the purpose of the ceremony that asked for it, and is used once (OA-11 to OA-14, OA-43).
- **TM-25.** Beginning a passkey sign-in asks for no account and answers everyone alike; every failure is the one answer after one signature verification (OA-41, OA-42).
- **TM-34.** A setup token is stored as a hash and a pending seed sealed; each is returned once (OA-5, OA-18, OA-25).
- **TM-51.** A consumed challenge and a spent or replaced setup token cannot be used again, and a change that is held across a disabling, a removal or a recovery does not commit (OA-14, OA-27, OA-77, OA-89).
- **Added by the reading (`P1.2v`).** For TM-25: every judged passkey sign-in costs one verification whatever ends it, and a failure names the operator of its user handle before the operator of its credential (OA-42). For TM-51: a setup token ends when its operator is disabled and is refused when it is dated after the clock (OA-22, OA-27); a passkey's limit and its duplicate are judged again as it is stored, so ten is the limit under a race (OA-68); and a ceremony is not spent by a request that the gate, a limit or the recheck of its authority refuses (OA-14).

What it does not protect against is in its own [What remains](operator-accounts.md#what-remains). The item that belongs in section 6 of this document when the routes are built: a `super_admin` who issues a setup token can use it, and only the audit chain shows that they did.

## Request lifetime · 2026-12-13 (`P1.2g`)

Added when the server's bounds on how long a client can hold a request were built. They were read on 2026-12-13 (`P1.2v`) by a reader who did not write them; what that reading changed is [below](#independent-reading--2026-12-13-p12v).

- **TM-57 is new.** Before it, a request's body had no deadline, an upgraded connection would have stopped counting against its listener, and a password hash gave its turn back when its client hung up while its worker ran on. No rule asked for any of the three. `docs/security.md`, section 6, has the numbers.
- **Section 6, item 16, was out of date.** It said a neighbour on the host could hold connections up to the listener's bound. It can no longer hold them; what it can still do is written there.
- **What the rule at a bound costs** is stated in TM-57's row by reference: a flood of arrivals can displace a real connection that is, for an instant, the one held longest. The owner has not been asked whether refusing the arrival would be better; it is Q-62 in `BUILD.md`, with giving way as its default. The sizes are Q-63.
- **An abandoned sign-in.** A sign-in whose client hangs up while its password is being hashed gets no answer and leaves no `operator.sign_in_failed` entry, though both sign-in limits were spent and the hash is computed to its end. TM-25 is not weakened by it, since nothing is answered. Whether MT-45 should be read to ask for the entry all the same is Q-64, with today's behaviour as its default.

### Independent reading · 2026-12-13 (`P1.2v`)

TM-57 and section 6, item 16, were read against `docs/security.md`, sections 6 and 10, and against the server's bounds as built.

- **TM-57 says "every point", and covers a client that is not yet being answered.** Three waits hold a connection after that and have no deadline of their own: a request that waits for the database, a sign-in that waits for a password turn, and a response that its client does not read. The first two end by themselves, at the pool's and the host's timeouts and within the sign-in limits. The third does not: a client that is sent more than the socket's buffers hold, and never reads it, keeps its connection until it lets go or the server stops. Only a request that carried the proxy's mark is sent an answer of any size, so the client in question is the proxy, which reads at once; an instance whose proxy passes a slow reader through is bounded there by the listener's connections alone. `docs/security.md`, section 10, already says this, and TM-57's row now points here. A deadline for writing a response is the control if one is wanted; `P6.2` reviews it with the real proxy in front.
- **Item 16 is right as written.** Something on the host without the mark is answered with a small refusal and is back among the connections that wait for headers. That stage is the only one it can reach: a body is read, and an upgrade made, only for a request that carried the mark.
- **Q-62 to Q-64 are followed as their defaults and were not changed.**
