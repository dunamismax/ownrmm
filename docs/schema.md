# The database schema

Every table, index and function in OwnRMM's PostgreSQL 18 database, and why each is there. The rules they follow are in [spec/multi-tenancy.md](spec/multi-tenancy.md) (`MT-n`); this file says what was built from them. The SQL itself is in `crates/ownrmm-db/migrations/`, and `ownrmm-db` is the only crate that holds SQL.

**Status:** written 2026-12-10 for `P0.6`, with migrations 1 to 3. `P1.2a` added no table: it added the functions that read and write operators, credentials, sessions and tenant roles, and chose how a sealed value is sealed. `P1.2s` added no table and no migration either: it added the row locks a change holds on what its authority rests on, their order, and the transactions that only read ([Row locks and their order](#row-locks-and-their-order)). `P1.2w` changed two of those statements and nothing of the schema: an operator's row and a session's row are locked exclusively by everything that takes them. `P1.2q` added no table and no migration: it added the renewal's lock that waits for nothing, an awaited rollback on both kinds of transaction, and two lookups on the pool. `P1.2d` added migration 4 (`0004_ceremonies.sql`) for ceremonies, setup tokens and passkeys. `P1.3b` added migration 5 (`0005_site_admission.sql`): audit-throttling and negotiated-version columns on `devices`, keyset pagination indexes, updates to four `x_` functions, `REVOKE DELETE` on `enrollment_tokens`, MT-95 lock places 7, 10, 11 and 13, and the storage functions for sites, enrollment tokens, enrollment admission, devices, `duplicate_identity` alerts, tenant archiving and locked `super_admin` views. `P1.4b` added migration 6 (`0006_job_output_partitioning.sql`): partitioned `job_output` by UTC month on `received_at` (MT-84), revoked `DELETE` as well as `UPDATE` on `job_output` from the web role (MT-20), extended `x_roll_partitions()` to create and drop `job_output_YYYYMM` partitions respecting `max(tenant_settings.output_retention_days)`, added `x_purge_expired_job_output(limit)` for exact-boundary retention across active and archived tenants (MT-97, MT-111), and added `TenantTx::job_output` and `maintenance::purge_expired_job_output`. Nothing is deployed. A step that adds a table, an index or a function adds it here in the same commit, and to the lists in `crates/ownrmm-db/src/tests/mod.rs`, which the tests compare with the catalog.

Contents: [1. Roles](#1-roles) · [2. Conventions](#2-conventions) · [3. Platform tables](#3-platform-tables) · [4. Tenant-owned tables](#4-tenant-owned-tables) · [5. Functions](#5-functions) · [6. The audit chains](#6-the-audit-chains) · [7. The job queue](#7-the-job-queue) · [8. Metrics and their size](#8-metrics-and-their-size) · [9. Query plans at 1.0's size](#9-query-plans-at-10s-size) · [10. Migrations](#10-migrations) · [11. Tests and development databases](#11-tests-and-development-databases)

---

## 1. Roles

Three roles for a database named `<db>`, as the owner's host provisions them (its platform contract, section 7, read 2026-12-10) and as MT-18 to MT-23 require. No role name is written in a migration: each is built from `current_database()`.

| Role | Logs in | What it does here |
| --- | --- | --- |
| `<db>_owner` | no | Owns schema `app` and everything in it. Row-level security does not bind it (MT-32) |
| `<db>_web` | yes | The running server (`ownrmm_db::Db`). Reads and writes rows; no DDL, no `TRUNCATE`, no `BYPASSRLS`, a member of nothing |
| `<db>_migration` | yes | `ownrmm_db::migrate` and the maintenance commands of `ownrmm-cli`. A member of the owner with `SET` and without `INHERIT`, so it does nothing until it says `SET ROLE` |

The web role's rights come from the owner's default privileges: `SELECT`, `INSERT`, `UPDATE` and `DELETE` on every table the owner creates in `app`. The migrations take back what a rule forbids:

| Table | Taken from the web role | Why |
| --- | --- | --- |
| `_sqlx_migrations` | everything | The migration tool's own bookkeeping (MT-19) |
| `audit_events`, `platform_audit_events` | `UPDATE`, `DELETE` | The audit log only grows (MT-20, MT-45) |
| `tenants`, `tenant_settings`, `audit_chain_heads` | `DELETE` | A tenant is archived, never deleted through the server (MT-7) |
| `device_keys` | `DELETE` | A key stays taken for good, revoked or not (PR-36, PR-111) |
| `enrollment_tokens` | `DELETE` | Token digests stay so a spent, expired or revoked token keeps answering with its refusal (PR-35, MT-104) |
| `tenant_script_versions`, `global_script_versions` | `DELETE` | A version that ran must stay readable (MT-70) |
| `job_output` | `UPDATE`, `DELETE` | Stored output is never rewritten and is removed only past retention through `x_purge_expired_job_output` and `x_roll_partitions` (MT-20, MT-97, MT-111) |
| `platform_state`, `platform_audit_chain_head` | `INSERT`, `DELETE` | A one-row table keeps its one row |
| `sa_view_uses` | `UPDATE`, `DELETE` | A record of a cross-tenant read is not withdrawn |
| `operator_setup_tokens` | `DELETE` | A setup token that is spent or replaced stays, so that a refusal can say which (OA-28) |
| every partition of a partitioned table (`metric_samples`, `metric_rollups`, `job_output`) | everything | Rows are reached only through the parent (MT-84) |

The owner's default privileges on the host also withhold `EXECUTE` on functions from `PUBLIC`. The migrations grant it to the web role, function by function, and revoke it from `PUBLIC` themselves, so they do not depend on that.

**What the host allows for temporary tables (MT-21):** nothing. The host revokes every privilege on the database from `PUBLIC` and grants the web role `CONNECT` alone, so it cannot create a temporary table. OwnRMM uses none; a test proves the refusal.

**The server reaches PostgreSQL without TLS.** `sqlx` is built with no TLS backend: on the owner's host the cluster is on `127.0.0.1` with SCRAM authentication, and in the Docker Compose kit it is on the kit's private network. A database on another machine is not supported in 1.0 (Q-40 in `BUILD.md`, a default).

## 2. Conventions

- **Schema `app`.** Every object is in it, and every statement in `ownrmm-db` names it.
- **Identifiers.** Every `id` is a UUID that the caller of `ownrmm-db` supplies (MT-12). No column has a default that generates one, so tests are deterministic. `ownrmm-db` reads no clock either: every function takes the time in milliseconds (PR-15) and stores a `timestamptz`, converting with `'epoch'::timestamptz + $n * interval '1 millisecond'`. The sweeps are the exception: they read the database's clock, because a lease is a promise between workers that share one database.
- **Tenant-owned tables** have `tenant_id uuid NOT NULL REFERENCES app.tenants (id)`, `id` as the primary key, and `UNIQUE (tenant_id, id)`, which is what other tables' composite foreign keys point at (MT-13). Constraints are named `<table>_<what>`.
- **No foreign key cascades or sets null** (MT-16). Every one is `NO ACTION`.
- **Row-level security** is enabled on every tenant-owned table, not forced on the owner, with one policy named `tenant_isolation`: for the web role, for every command, `USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())` (for `tenants`, `id`).
- **JSON.** A document OwnRMM only stores and queries is `jsonb`. An audit entry's `detail` is `json`, which keeps the text byte for byte (section 6). JSON crosses to Rust as text and is parsed by `ownrmm_proto::json`, the one parser.
- **Secrets.** A value that is only compared is stored as its hash, in a `bytea` column of exactly 32 bytes: `sessions.token_sha256`, `enrollment_tokens.token_sha256`, `operator_setup_tokens.token_sha256` and `ceremonies.browser_sha256`. A password is an Argon2id hash in PHC form, in `operator_passwords.password_hash` and, while a setup is pending, in `ceremonies.pending_password_hash`. A value that must be read back is stored *sealed*: the bytes an authenticated cipher wrote (nonce, ciphertext and tag), with the version of the key that sealed it beside it, under a key that is never in the database: `operator_totp.seed_sealed`, `ceremonies.pending_seed_sealed`, `jobs.secret_env_sealed`, `alert_routes.secret_sealed`. No column holds a secret in plain text. The cipher is XChaCha20-Poly1305, with each value bound to its column, its row and its key's version, under keys the server reads from `OWNRMM_SEALING_KEYS`; `ownrmm_db::credentials` is the one module that hashes a password or seals a value, and [security.md, section 15](security.md#15-secrets-at-rest) states every parameter.
- **Text from an endpoint** (`devices.hostname` and the rest) has a length limit and no other meaning (PR-66).

## 3. Platform tables

These belong to no tenant (MT-10): no `tenant_id`, no row-level security. Section 10 of the spec says who may touch them; the server enforces that, not the database.

| Table | Holds | Keys and indexes |
| --- | --- | --- |
| `operators` | A person who signs in (MT-5): e-mail in lower case, display name, whether a `super_admin`, when disabled | `UNIQUE (email)` |
| `operator_passkeys` | A WebAuthn credential (OA-6): its id, the COSE public key as it arrived, the signature counter, whether it is backup eligible and was backed up at its last use, a label of 1 to 64 bytes, when it was stored and last used | `UNIQUE (credential_id)` across the instance, which decides between two registrations that race (OA-67); `operator_passkeys_operator (operator_id)` lists an operator's |
| `operator_passwords` | An Argon2id hash, one row for an operator who has a password | primary key `operator_id` |
| `operator_totp` | A sealed TOTP seed, when it was confirmed, and the last time step accepted (a code is used once) | primary key `operator_id` |
| `sessions` | A session: the SHA-256 of its token, its expiry, when it last stepped up, when it was revoked | `UNIQUE (token_sha256)` finds a session; `UNIQUE (id, operator_id)` is what a ceremony's foreign key points at; `sessions_operator (operator_id)` ends an operator's; `sessions_expiry (expires_at)` removes old ones |
| `operator_setup_tokens` | A setup token (OA-25): the SHA-256 of the token, its operator, who issued it (nobody for `ownrmm-cli`), and when it was issued, expires, was spent and was replaced. A `CHECK` holds that it is not both spent and replaced | `UNIQUE (token_sha256)` finds a token; `operator_setup_tokens_one_live`, unique on `operator_id` among tokens that are neither spent nor replaced: one operator has one live token (OA-26); `UNIQUE (id, operator_id)` for a ceremony's foreign key; `operator_setup_tokens_operator (operator_id)` |
| `ceremonies` | What the server remembers between the two requests of a ceremony (OA-10): its purpose; the challenge, as it is, or none; the SHA-256 of the browser's cookie; the session, the operator and the setup token it is bound to; when it began, expires and was consumed; a candidate credential; a pending seed, sealed for this row, and a pending password hash. Nine `CHECK`s and two foreign keys hold what each purpose is bound to and carries (below) | `UNIQUE (challenge)`; the indexes OA-16's bounds are counted by: `ceremonies_session_purpose`, `ceremonies_setup_token_purpose`, `ceremonies_browser_sign_in` and `ceremonies_without_session`, each partial; `ceremonies_expiry (expires_at)` for the cleanup |
| `global_scripts`, `global_script_versions` | The global script library. A version is never changed: an edit makes a new one, which is not approved for technicians until someone approves it (MT-70) | `UNIQUE (name)`; `UNIQUE (script_id, version)` |
| `global_policies` | The `global` level of the cascade: one document for each family (MT-50, MT-51) | `UNIQUE (family)` |
| `server_settings` | Settings of the instance, by key | primary key `key` |
| `platform_state` | One row: `presence_epoch` (MT-40), and the current versions of the global policy and of the built-in defaults (MT-86) | one row, by a `CHECK` |
| `platform_audit_events` | The platform's audit chain (section 6) | `UNIQUE (seq)`, `UNIQUE (prev_hash)` |
| `platform_audit_chain_head` | One row: the chain's length and newest hash, which a writer locks to append | one row, by a `CHECK` |
| `sa_view_uses` | One row for each session, view and hour in which a `super_admin` read across tenants. The primary key is what makes MT-45's "once for each session, view and hour" a fact | primary key `(session_id, view, hour)` |
| `_sqlx_migrations` | sqlx's record of applied migrations and their checksums | the web role has no access |

**How the platform's rows are reached** (`P1.2a`). `ownrmm_db::platform` is the one module that reads or writes operators, their credentials and their sessions.

- A change goes through a `PlatformTx`: a transaction that sets no tenant, so it sees no tenant-owned row (MT-28), and that appends to the platform's audit chain as its last step before it commits, as a `TenantTx` does for a tenant's (MT-45, MT-47). Dropped, it keeps nothing.
- Four lookups are single statements on the pool, which lock nothing. Two are made by every request or sign-in: the operator and password hash a sign-in starts from (`operator_for_sign_in`), and the session a token's SHA-256 names, not revoked and its operator not disabled (`session_by_token`). Two are for routes to come, and exist so that a request can find whose turn to take before it has a transaction (MT-95, "What takes a turn, and whose"; `P1.2q`): `setup_token_by_hash`, the setup token a hash names, for the setup routes of `P1.2o`; and `passkey_of`, the identifier of the passkey stored under a credential's identifier for one operator, for the passkey sign-in of `P1.2i`. The second finds nothing when the credential is another operator's.
- Noting a session's last use is a transaction: `lock_session_at_once`, then `renew_session`, so that the server can read its clock between the two (MT-95). `lock_session_at_once` is `SELECT ... FOR NO KEY UPDATE SKIP LOCKED` on the one row, and says one of three things (`Renewable`): the session's times; that the row is there and revoked; or that no row came, because another transaction holds it or the session is gone. In the last case nothing is held, and `renew_session` is refused. `lock_session`, which waits for the row, is still there for whatever must hold a session's row alone; no request of the server uses it.
- `PlatformTx::rollback` and `TenantTx::rollback` end a transaction and return when the database has answered (`RolledBack::Answered`), when the statement that was in flight failed and its error came back in the rollback's place with no `ROLLBACK` sent yet (`StatementFailed`), or when the connection failed (`Unanswered`). A transaction that is only dropped is rolled back too, later, by the pool, and nothing learns when; the server awaits this for a transaction that holds an operator's turn (MT-95, "A turn is held until its transaction has ended"). It is no statement of this crate's: sqlx sends the `ROLLBACK`.
- The first operator is created by `platform::bootstrap`, which locks `platform_state`'s one row, counts the operators, and writes nothing unless there are none. Two callers at once cannot both succeed.
- A password arrives as a `PasswordHash`, a seed as a `Sealed` value and a token as its SHA-256: the module never sees one in the clear.
- `operator_totp.last_step` is read under `FOR UPDATE` while a code is checked, so one code is never accepted for two requests.
- A tenant role (`operator_tenant_roles`, a tenant-owned table) is given, replaced and removed through `TenantTx`, with the tenant's row held exclusively and the role's row locked. The operator is found by address in the same transaction (MT-87).
- An ended session's row is not deleted yet (`P6.3`).

### Ceremonies, setup tokens and passkeys

`P1.2d` (OA-78; migration `0004_ceremonies.sql`). The functions are methods of `PlatformTx`, in `crates/ownrmm-db/src/platform/`: `ceremonies.rs`, `setup.rs` and `passkeys.rs`. The setup routes and the routes that manage operators call them since `P1.2o` ([security.md](security.md#managing-operators)); an operator's own factors and the passkey sign-in are `P1.2k` and `P1.2i`.

**What a ceremony's row must be.** The purpose is one of OA-11's eight (`ceremonies_purpose`). Each other constraint ties a group of columns to it:

| Constraint | Holds |
| --- | --- |
| `ceremonies_challenge` | 32 bytes for the six purposes that use WebAuthn, and none for `setup_password` and `totp_replace` |
| `ceremonies_binding` | OA-12: a session for `step_up`, `passkey_register`, `passkey_confirm` and `totp_replace`; a setup token for the three setup purposes; an operator for every purpose but `sign_in` |
| `ceremonies_session_fkey`, `ceremonies_setup_token_fkey` | The session, and the setup token, are that operator's: each is a foreign key of two columns, to `UNIQUE (id, operator_id)` |
| `ceremonies_candidate`, `ceremonies_candidate_form` | A candidate for `passkey_confirm` and `setup_confirm`, whole or not at all, within a passkey's own limits |
| `ceremonies_pending`, `ceremonies_pending_form` | A sealed seed with its key's version for `setup_password` and `totp_replace`, and an Argon2id hash for `setup_password` alone |
| `ceremonies_expiry_after_beginning`, `ceremonies_browser_length` | An expiry after the beginning; a browser hash of 32 bytes |

**The statements.**

- *Beginning* (`begin_ceremony`) is four statements in the caller's transaction, at the time the ceremony begins. The first three keep OA-16 and each deletes through a materialized CTE that takes its rows `FOR UPDATE SKIP LOCKED`, so a beginning waits for no other request: up to 64 ceremonies that are consumed or expired, oldest expiry first; the oldest open ceremonies of the same purpose and the same session, setup token or browser beyond three; and, for a ceremony with no session, the oldest of those beyond 4,095. The second and third count first and take only the rows they delete (`LIMIT greatest(count - keep, 0)`), so no ceremony that stays is locked. The fourth inserts the row. The three numbers are the caller's (`CeremonyBounds`), and `CeremonyBounds::OA_16` is the spec's.
- *Consuming* (`consume_ceremony`) is one `UPDATE` that finds the row by its identifier, purpose, browser, session, operator and setup token, not consumed, begun at or before the time given and expiring after it, and sets `consumed_at`. A second transaction that asks for the same row waits for the first; when the first commits the second matches nothing, and when the first is abandoned the second consumes it. It returns the challenge, the two times and what the row carried, and nothing when it matched no row: which condition failed is not said.
- *A setup token* is issued, ended, locked and spent under its operator's row. `setup_token_by_hash` is the lookup by hash on the pool that a setup request starts with, before its turn; `PlatformTx::setup_token` is the same statement inside a transaction, which is not where a request looks first; `lock_setup_token` reads the row again `FOR NO KEY UPDATE` (a ceremony points at it), and `SetupToken::refusal` judges either reading against a time the caller gives, in OA-27's order. `issue_setup_token` marks the operator's live token replaced and inserts the new one; `spend_setup_token` changes a row only if it is still live.
- *A passkey* is stored by `store_passkey` under its operator's row: it counts the operator's passkeys, and inserts with `ON CONFLICT DO NOTHING` on the credential id, so the answer is stored, a duplicate or the limit (OA-68). `record_passkey_use` changes the counter, the backup state and the last use, and only when the new counter is greater than the stored one or both are zero (OA-58). `remove_passkey` returns the row it deleted.
- *The counts.* `sign_in_methods` reads what an operator has, under that operator's row. `usable_super_admins_besides` counts the `super_admin`s who are not disabled and have a passkey, or a password hash with a confirmed seed, leaving one operator out, under `platform_state`'s row (`lock_platform_state`).
- *Recovery* is `revoke_sessions`, `issue_setup_token` and `remove_sign_in_methods`, in that order: MT-95's places 3, 4 and 6. `PlatformTx::recover_operator` (`recovery.rs`, `P1.2o`) is those three in that order and no statement of its own, for a caller that holds the operator's row; it answers what was replaced, removed and ended (`IssuedSetup`), and `setup_issue_record` writes the one entry of an issued token from that, so that the server's route and the tool record it the same way. `recover_from_host` is what `ownrmm-cli operator recover` runs (OA-34). It finds the operator by address with one statement of its own on the pool, which reads `operators` through `operators_email_key` and nothing of their credentials: `operator_for_sign_in` reads the stored hash too and fails on one it cannot read, and a recovery is for exactly that operator. It then takes `platform_state`'s row and the operator's, reads the row again under its lock, refuses nobody and a disabled operator, and records the recovery by `system`. It is given a clock by its caller and reads it once, after both locks: that reading dates the token, the ended sessions and the entry, however long it waited (`tests::platform::oa_34_a_recovery_from_the_host_needs_no_readable_credential_and_is_dated_after_its_locks`). `recover_from_host_blocking` is the same for a caller with no runtime.

**Plans** (PostgreSQL 18.7 on the owner's Mac, 2026-12-13, with 4,096 ceremonies that have no session, which is the most the server holds). Consuming reads `ceremonies_pkey`. The replacement reads `ceremonies_session_purpose`, `ceremonies_setup_token_purpose` or `ceremonies_browser_sign_in`, and the eviction takes its rows from `ceremonies_without_session`. The cleanup, and the count of ceremonies with no session, read the table whole: it is bounded at a few thousand rows of about 150 bytes, and a filter of two columns joined by `OR` has no index that serves it better at that size. A setup token is found through `operator_setup_tokens_token_key` and a passkey through `operator_passkeys_credential_key`.

**Verifying a response** (`P1.2x`; OA-8). No statement judges a WebAuthn response. `ownrmm_db::credentials::verify_assertion` and `verify_registration` do, from plain values, and read no row: the caller consumes the ceremony (`consume_ceremony`, whose `ConsumedCeremony` says the purpose and the binding it was found by, for the verifier to compare), judges the setup token (`judge_setup_token`), looks up the operator and the record (`passkey_by_credential`), counts (`sign_in_methods`) and passes in what it found, with the clock it read after its last lock. A `VerifiedAssertion` says what `record_passkey_use` is then given (`passkey`, `sign_count`, `backup_state`) or, for a confirmation, what `store_passkey` is (`confirmed`); a `VerifiedRegistration` gives the `Candidate` the confirming ceremony carries. The statements judge the counter, the duplicate and the limit again, last (OA-58, OA-68). `crates/ownrmm-db/src/credentials/passkey.rs`; its tests run every fixture of the spec's section 9 and need no database. `RelyingParty::rp_id` gives the RP ID the options a browser is sent must name, from the same value a response is verified against (`P1.2o`). `SoftwareKey`, in the same file, exists only with the `test-support` feature, which no release builds: an ES256 key of a label, which gives a public key's coordinates and a signature's two integers, so that the server's tests can answer a challenge the server drew, through its sockets, as a browser's authenticator does. It is there because that file is the one place `p256` is called.

**What is not here yet.** A session that is deleted (`P6.3a`) must have its ceremonies deleted first: `ceremonies` points at `sessions`. The statement that changes an operator's own row and the ones that list operators, which this paragraph used to name, are below.

### Changing and listing operators

`P1.2e` (OA-22, OA-24; no migration). The functions are methods of `PlatformTx`, in `crates/ownrmm-db/src/platform/operators.rs`. The routes of `P1.2o` call them ([security.md](security.md#managing-operators)).

**Changing an operator's own row** is `change_operator`. It takes all four members a request carries (`OperatorChange`) and a time, and is refused unless the caller holds that operator's row exclusively. It reads the row, which is held, and sends two statements at most:

- one `UPDATE` of `display_name`, `is_super_admin` and `disabled_at`, when one of the three differs. None is a column of a key, so the statement takes no lock the transaction does not hold. Disabling sets `disabled_at` to the time given; an operator who stays disabled keeps the time they have; enabling clears it and touches nothing else, so their factors are as they were and a setup token that was ended stays ended.
- one `UPDATE` of `email`, when it differs, and last. It is the statement that is stronger by itself (MT-95): it waits at `operators_email_key` for another transaction that holds the same address and has not committed, and it takes a lock on the row that a foreign key's check waits for.

It answers which members it altered (`ChangedMembers`), or nothing when the identifier names no operator. A change that altered none sends no statement and writes no version of the row. An address another operator has is `ErrorKind::Unique` (`operators_email_key`), and an address or a name the table refuses is `ErrorKind::Check` (`operators_email_form`, `operators_display_name_length`): the transaction has then failed, and nothing of it is kept, the first statement's change included.

What comes before it is the caller's, in MT-95's order, and each step is a function that existed: `lock_platform_state` when the request says `disabled: true` or `is_super_admin: false` (`OperatorChange::could_leave_no_super_admin`, which reads the request and no row); `lock_actor_and` for both operators' rows and the actor's session; `usable_super_admins_besides`; `revoke_sessions` when `disabled` or `is_super_admin` changes (`ChangedMembers::ends_sessions`); `end_setup_tokens` when the operator is disabled; then `change_operator`; then the head. `OperatorChange::against` says which members a change would alter in the row the caller read under its lock, so that it can decide those steps before it changes anything. `disable_operator` stays as the one statement of a disabling, for a transaction that has no actor and does nothing else: the server's tests use it to show what a disabling does to a request in flight.

**Listing operators** is `operators_page` and `listed_operator`, for a transaction from `begin_read`. Both run one statement, written once, that returns for each operator the row's own five members and three things about what they have: whether a password hash and a confirmed TOTP seed (two `EXISTS`), how many passkeys (a count), and the expiry of the setup token that is neither spent nor replaced (the one row `operator_setup_tokens_one_live` allows). It names no column that holds a hash, a seed, a credential id, a key or a token's hash. A page is at most 100 (`OPERATORS_PAGE`), after the operator a cursor names or from the start. The cursor is an operator's identifier, so that no address is put in a URL: the page starts after the address that operator has now, and an identifier that names nobody gives an empty page. No operator's row is deleted (MT-16), so an identifier a page returned always names one. OA-24 orders by address and then identifier. The address is unique, so the identifier never decides, and the statement orders by the address alone, which is the unique index's own order.

**The page's plan** (PostgreSQL 18.7 on the owner's Mac, 2026-12-13, load average 4.8; 1,003 operators, 503 password hashes, 503 seeds of which 440 confirmed, 750 passkeys and 1,496 setup tokens of which 248 outstanding). `tests::operators::oa_24_a_page_of_1000_operators_is_read_from_the_address_index_at_its_cursor` explains the statement that runs, as the web role, and fails if the page reads `operators` from end to end, sorts, enters the index anywhere but at its cursor, reads an operator it does not return, or finds passkeys or tokens without an index. Run it with `cargo test -p ownrmm-db --locked oa_24_a_page_of_1000 -- --nocapture` to read the plans.

```text
Limit (actual rows=100.00 loops=1)
  InitPlan 7
    ->  Index Scan using operators_pkey on operators c (actual rows=1.00 loops=1)
          Index Cond: (id = '...'::uuid)
  ->  Index Scan using operators_email_key on operators o (actual rows=100.00 loops=1)
        Index Cond: (email > (InitPlan 7).col1)
        SubPlan 2
          ->  Seq Scan on operator_passwords p (actual rows=503.00 loops=1)
        SubPlan 4
          ->  Seq Scan on operator_totp t (actual rows=440.00 loops=1)
                Filter: (confirmed_at IS NOT NULL)
        SubPlan 5
          ->  Aggregate (actual rows=1.00 loops=100)
                ->  Index Only Scan using operator_passkeys_operator on operator_passkeys k (actual rows=0.78 loops=100)
                      Index Cond: (operator_id = o.id)
        SubPlan 6
          ->  Index Scan using operator_setup_tokens_one_live on operator_setup_tokens s (actual rows=0.24 loops=100)
                Index Cond: (operator_id = o.id)
```

| Statement | How it reaches its rows | Buffers read |
| --- | --- | --- |
| The first page of 100 | `operators_email_key` from its start; 100 operators read and 100 returned | 383 |
| A page of 100 after the 501st operator | `operators_pkey` for the cursor, then `operators_email_key` from that address; 100 read and 100 returned | 389 |

The two `EXISTS` are the one place a table is read whole. The planner hashes `operator_passwords` and `operator_totp` once for the page (10 and 9 buffers here), because that is cheaper at this size than a hundred probes of each primary key; each table holds one row for an operator at most, and no column of either leaves the database. The buffer counts are from one run, and the test does not time anything. One operator by identifier reads `operators_pkey` and the same four subqueries once.

### Row locks and their order

`P1.2s`, `P1.2w`, `P1.2d`, `P1.2e`, `P1.2q` and `P1.3b` (MT-95). These are statements of `ownrmm-db`, in `authority.rs` and beside the changes they guard. An operator's turn, which a change takes before any of them, is the server's and no row lock: `Held` knows nothing of it ([security.md](security.md#a-turn-before-a-connection)).

- **What a change locks.** `PlatformTx::lock_actor` and `TenantTx::lock_actor` lock the operator's row and then the session's, and read both under the locks. Both are `FOR NO KEY UPDATE`, always: an operator's row and a session's row have no sharer (Q-79, `P1.2w`), so one operator's changes take them one after the other, in the order they asked. `PlatformTx::lock_operator`, which a sign-in uses, is the same statement on the operator's row alone, and `PlatformTx::lock_session` on the session's. A renewal does not wait for its row (`P1.2q`): it uses `lock_session_at_once`, which is that statement with `SKIP LOCKED`, and notes the session's place only when the row came. `PlatformTx::lock_actor_and` locks a second operator's row as well, for a change the actor makes to that operator: the two operators' rows in ascending order of identifier, and both before the session's row. `TenantTx::lock_tenant` locks the tenant's row and takes a `Hold`: `Shared` is `FOR SHARE`, which every change in the tenant takes, and `Exclusive` is `FOR NO KEY UPDATE`. `TenantTx::lock_role` locks the actor's own role, shared. Nothing takes `FOR UPDATE` on a row of `operators`, `sessions` or `tenants`, and nothing deletes one, so the `FOR KEY SHARE` of a foreign key's check never waits for these locks.
- **What guards what.** `set_password`, `set_totp`, `revoke_other_sessions`, `revoke_sessions` and `lock_other_sessions` take the operator's row if the transaction does not hold it, as a transaction with no actor does. What `P1.2d` added is stricter and takes nothing itself: a setup token, a passkey, the count of an operator's factors, and a ceremony of a session or of a setup token are refused unless the caller already holds that operator's row exclusively, and a setup's ceremony unless it has locked the token as well. `set_operator_role` and `remove_operator_role` take the tenant's row exclusively in the same way. `renew_session` asks that the session's row is held exclusively. What `P1.3b` added follows the same rule: `create_site`, `rename_site`, `delete_site`, `create_enrollment_token` and `archive_tenant` require `Tenant` held exclusively; `revoke_enrollment_token`, `lock_enrollment_token_by_hash`, `complete_enrollment`, `record_protocol_version`, `record_handshake_failure_audit`, `revoke_device` and `record_duplicate_identity` require `Tenant` held at least shared; and `PlatformTx::sa_tenants` and `PlatformTx::sa_devices` require a `SuperAdminView` built from a locked actor and session (`SuperAdminView::from_locked_session`) and take `sa_view_uses` (place 7) before calling `x_sa_*`.
- **The order is data.** Each `PlatformTx` and `TenantTx` carries a `Held`: the places of MT-95's list at which it holds a lock. A function that takes a lock notes it there first, and a lock above one that is held, a lock that would be strengthened and a guarded row without its guard are `ErrorKind::LockOrder` before any statement is sent. The places the code takes so far are a `sign_in` ceremony, `platform_state`, an operator, a session, an operator's setup tokens, a ceremony, an operator's passkey rows, a password row, a TOTP row, `sa_view_uses` (place 7), the tenant (place 8), a role (place 9), an enrollment token (place 10), a device (place 11), a job (place 12), a site or alert (place 13) and the two chain heads (places 14 and 15); a place is added with the first statement that locks its row. Within one place, multiple rows of `Operator`, `SaViewUse` and `Device` are always taken in strictly ascending key order (even under `Tenant(Exclusive)`, because `x_presence_flush` locks devices across tenants in ascending `(tenant_id, id)` order without taking `Tenant`); `EnrollmentToken`, `Job`, `Site` and `Alert` enforce ascending order unless `Tenant` is held exclusively. Batch operations (such as `archive_tenant`, which walks places 8, 10, 11, 12, 13, 14 and 15 in order, and `revoke_device`, which revokes place 12 jobs after place 11) check downstream batch lock eligibility before mutating earlier rows and record the whole-place marker after locking rows in ascending identifier order.
- **Archived tenants and `for_device`.** `TenantScope::for_device` finds a device's tenant even after the tenant is archived and returns a read-only scope (`is_read_only() == true`) so the handshake can read `device_for_handshake` under `begin_read` and close with `4403` (MT-7, MT-39, PR-49); `TenantScope::begin` on a read-only scope sets `SET LOCAL transaction_read_only = 'on'` so PostgreSQL itself refuses any write with SQLSTATE `25006`.
- **A `sign_in` ceremony is first.** It is the one row of MT-95's list that is locked out of the list's order, before its operator. The record keeps that as a place ahead of all others: it is taken when nothing is held, and refused to a transaction that holds any row. Every other ceremony has the list's place 5.
- **Sessions before a ceremony.** A change that will end its operator's other sessions once it has judged a response locks them first with `lock_other_sessions`, consumes its ceremony, and then calls `revoke_other_sessions`, which finds the rows held. Asked for after the ceremony, the sessions are refused.
- **A new operator.** `create_operator` can wait at the unique index on the address for another transaction that holds the same address and has not committed. `Held` notes that wait as a turn of its own, after every row and before the heads, and notes the new row as held by its maker with no turn among operators' rows. So an operator is inserted after the actor's rows are locked, whichever of the two identifiers is the lower, and afterwards the transaction takes the rows it makes for that operator (`set_password`, `set_totp`, `issue_setup_token`, `store_passkey`) and a head, and nothing else: any other lock is `ErrorKind::LockOrder`.
- **A changed address.** `change_operator` waits where `create_operator` does, at the unique index on the address, and its statement takes a stronger lock on the operator's row than this list knows: a foreign key's check of that operator waits for it, and it waits for one that is in flight (`tests::operators::mt_95_a_changed_address_waits_for_a_check_of_its_operator_and_a_changed_name_does_not`). `Held` gives it the turn a new operator's address has, after every row and before the heads, and asks that the operator's row is already held exclusively; nothing is excused afterwards, since no row here is the transaction's own making. The turn is noted whether or not the address changes, so a path that takes a lock after `change_operator` is `ErrorKind::LockOrder` every time it is walked, and not only when an address happens to change. Once a head is held no address is changed, also one whose turn was noted before the head: whoever holds an address asks for the head.
- **The heads last.** `PlatformTx::lock_audit_chain` and `TenantTx::lock_audit_chains` lock the heads the transaction will append to, the tenant's before the platform's, without appending: the server reads its clock after them and then commits. `commit` appends under the same locks.
- **Transactions that only read.** `PlatformTx::begin_read` and `TenantScope::begin_read` begin with `BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY`: one snapshot for everything read, no write, no lock. `read_actor` is `lock_actor` without the locks.
- **A wait the database ends** (SQLSTATE `57014`, `55P03`, `40P01`, `40001`) is `ErrorKind::Unavailable`: nothing was changed, and the same request may succeed when it is made again. The host gives the web role 30 seconds a statement and 30 seconds idle in a transaction, and a test database is provisioned with the same.

## 4. Tenant-owned tables

Each has the keys and the policy of section 2. Only what is particular to a table is listed.

| Table | Holds | Keys and indexes beyond `UNIQUE (tenant_id, id)` |
| --- | --- | --- |
| `tenants` | A tenant: name, when created, when archived (MT-1, MT-7). Its `id` is its tenant | |
| `tenant_settings` | One row for each tenant (`id = tenant_id`): signed-script mode (D-13), whether technicians may open a terminal (MT-68), how many days job output is kept (Q-11) | |
| `sites` | A site of a tenant (MT-2) | `UNIQUE (tenant_id, name)`: names are unique in a tenant, and it orders the list |
| `tags` | A label with a priority that orders it in the cascade (MT-4, MT-52) | `UNIQUE (tenant_id, name)`, `UNIQUE (tenant_id, priority)` |
| `operator_tenant_roles` | An operator's one role in a tenant (MT-5). The operator is a platform row | `UNIQUE (tenant_id, operator_id)`; `operator_tenant_roles_operator (operator_id)` is what `x_operator_tenants` reads on every request |
| `enrollment_tokens` | A token's hash, its site, its uses and limit, its expiry and revocation (D-11), and when a refusal was last audited (PR-125) | `UNIQUE (token_sha256)` across the whole instance (MT-17); `enrollment_tokens_tenant_site` for the site's foreign key; `enrollment_tokens_tenant_created (tenant_id, created_at DESC, id DESC)` pages tokens newest first (MT-103) |
| `devices` | A device: site, ring (MT-3), the token that enrolled it (PR-35), revocation, what its agent reports about itself, its journal (PR-137), presence (MT-40), negotiated `last_protocol_version` (PR-149) and audit-throttling timestamps `last_handshake_failure_audit_at` and `last_duplicate_audit_at` (PR-160, PR-161) | `devices_tenant_site` and `devices_tenant_token` for foreign keys and lists; `devices_tenant_hostname_id (tenant_id, hostname ASC NULLS LAST, id ASC)` (which supersedes `devices_tenant_hostname`) and partial `devices_tenant_null_hostname_id (tenant_id, id) WHERE hostname IS NULL` page devices by hostname with NULLs last and no sort (MT-103) |
| `device_keys` | A device's Ed25519 public key, 32 bytes | `UNIQUE (public_key)` across the whole instance: one key, one device, for good (MT-17, PR-36); `UNIQUE (tenant_id, device_id)`: one key for a device |
| `device_tags` | Which tags a device carries | `UNIQUE (tenant_id, device_id, tag_id)`; `device_tags_tenant_tag` finds a tag's devices |
| `tenant_scripts`, `tenant_script_versions` | A tenant's script library, shaped as the global one | `UNIQUE (tenant_id, name)`; `UNIQUE (tenant_id, script_id, version)` |
| `jobs` | A job: one script on one device, at most once, with its own copy of the script, its state and its result (section 7) | section 7 |
| `job_output` | A job's kept output in the pieces the agent sent (PR-86, PR-87), partitioned by UTC month on `received_at` (MT-84, Q-11, section 8) | `PRIMARY KEY (tenant_id, received_at, id)` (MT-84, also serves retention purges with partition pruning); `job_output_tenant_job_offset (tenant_id, job_id, offset_bytes)` reads a job's output in order (exact-offset monotonicity is enforced under the job row's exclusive lock, PR-87, PR-156); `offset_bytes + octet_length(data) <= 262144` |
| `policies` | A named, versioned document for one family (MT-49) | `UNIQUE (tenant_id, family, name)`; `UNIQUE (tenant_id, id, family)` is what an assignment references, so its family is its policy's |
| `policy_assignments` | A policy given to one target at one level (MT-50). A `CHECK` holds the target to its level | Five partial unique indexes, one for each level, make "a target has at most one assignment for each family" (MT-51) a constraint; `policy_assignments_tenant_policy` finds a policy's assignments |
| `compiled_policies` | A device's current effective policy: the exact bytes sent and their hash, and the global and built-in versions it was compiled from (MT-60 to MT-62, MT-86) | `UNIQUE (tenant_id, device_id)` |
| `compliance` | What a device last reported for one setting (`P2.2` to `P2.5` fill it) | `UNIQUE (tenant_id, device_id, family, setting)`; `compliance_tenant_family_state` for the matrix |
| `patch_status` | What a device last reported for one update, and what was decided (`P3.1` to `P3.3` fill it) | `UNIQUE (tenant_id, device_id, update_id)`; `patch_status_tenant_update` and `patch_status_tenant_state` for the fleet views |
| `metric_samples`, `metric_rollups` | Heartbeat figures and their hourly rollups, partitioned by time (section 8) | section 8 |
| `alerts` | An alert, deduplicated by `dedup_key` (D-20) | `alerts_one_open_per_key`, unique among alerts that are not resolved; `alerts_tenant_state_opened` for the list; `alerts_tenant_device` for a device's; `alerts_notify_due` for the delivery sweep, which reads across tenants |
| `alert_routes` | Where a tenant's alerts go, with any secret sealed | `UNIQUE (tenant_id, name)` |
| `audit_events` | A tenant's audit chain (section 6) | `UNIQUE (tenant_id, seq)`, `UNIQUE (tenant_id, prev_hash)`; `audit_events_tenant_action_seq` and `audit_events_tenant_target_seq` filter the log by action and by target |
| `audit_chain_heads` | One row for each tenant (`id = tenant_id`): the chain's length and newest hash | |

`compliance`, `patch_status`, the metric tables, `alerts` and `alert_routes` are the smallest shapes that their keys and isolation can be proven on. The phases that build on them add columns by new migrations.

`jobs.rule_id` names the schedule or trigger a job came from. It has no foreign key yet: the table of rules arrives with `P2.7`, which adds the key.

## 5. Functions

`app.current_tenant()` returns the transaction's tenant: `nullif(current_setting('app.tenant_id', true), '')::uuid`. It is `STABLE`, never `IMMUTABLE`, and not `SECURITY DEFINER` (MT-30). A value that is not a UUID raises an error.

The functions below are **the complete list of ways the web role reaches across tenants** (MT-35). Each is `SECURITY DEFINER`, has `SET search_path = app, pg_temp`, names every object with its schema, takes only typed parameters, and is called from one Rust module, `ownrmm_db::cross_tenant`. A test reads all of that from the catalog, and fails if schema `app` holds a `SECURITY DEFINER` function that is not on this list.

| Function | Rule | Returns |
| --- | --- | --- |
| `x_operator_tenants(operator_id)` | MT-37 | `(tenant_id, tenant_name, role)` for the operator's roles. Nothing for a disabled operator; an archived tenant is left out |
| `x_enrollment_token_tenant(token_sha256)` | MT-38 | The token's tenant, or null. Skips an archived tenant |
| `x_device_tenant(device_id)` | MT-39 | The device's tenant, or null. Returns the tenant even when archived so the handshake can verify the device's key under a read-only `TenantScope` and close with `4403` (MT-7, PR-49) |
| `x_presence_flush(epoch, tenant_ids, device_ids, seen_at, connected)` | MT-40 | How many devices it updated. Four arrays of one length, at most 5,000; deduplicates by last entry, locks active devices of active tenants at `p_epoch` (`d.presence_epoch <= p_epoch`) in ascending `(tenant_id, id)` order (`FOR NO KEY UPDATE OF d`) so an archive never deadlocks with a flush, and sets `last_seen_at`, `connected` and `presence_epoch` |
| `x_due_job_expiry(limit)` | MT-41, PR-84 | `(tenant_id, id)` of jobs nobody acknowledged by their expiry |
| `x_due_alert_delivery(limit)` | MT-41 | `(tenant_id, id)` of alerts whose `notify_due_at` has passed |
| `x_due_recompile(limit)` | MT-41, MT-86 | `(tenant_id, id)` of devices with no compiled policy, or one older than the global policy or the built-in defaults. Not a revoked device |
| `x_sa_tenants(operator_id, after_name, after_id, limit)` | MT-44 | Every tenant with its counts of sites and active devices, 200 at most, ordered `(name, id)`. When `after_id` is given and `after_name` is null, resolves the cursor tenant's name by id and returns empty if missing. Raises `42501` unless the operator is an active `super_admin` |
| `x_sa_devices(operator_id, include_revoked, after_id, limit)` | MT-44 | One fleet table over the tenants that are not archived, 200 at most, ordered by `device_id`, optionally including revoked devices. Raises `42501` likewise |
| `x_purge_expired_job_output(limit)` | MT-97, MT-111 | How many expired `job_output` rows it deleted (0..=10,000 per call). Covers active and archived tenants alike, using each tenant's `tenant_settings.output_retention_days` as exact 24-hour multiples on the database's clock (`received_at <= now() - output_retention_days * 24h`); preserves `jobs` (`output_sha256`) and both audit chains (section 8) |
| `x_roll_partitions()` | MT-84 | How many partitions it made or dropped for `metric_samples`, `metric_rollups` and `job_output` (section 8). The one function that runs DDL |

Each sweep claims up to `limit` rows (500 at most) with `FOR UPDATE SKIP LOCKED`, gives each a lease of five minutes, and returns, in one statement that commits before any pair is handled. Every sweep skips an archived tenant. The sweep for due schedules arrives with their table (`P2.7`).

The two `x_sa_` functions only read. `PlatformTx::sa_tenants` and `PlatformTx::sa_devices` (implemented inside `ownrmm_db::cross_tenant` to preserve MT-35) require a `SuperAdminView` built from the locked actor and session, take `Place::SaViewUse` (MT-95 place 7), insert into `sa_view_uses`, queue `super_admin.view` on the platform's audit chain when that row is new, and call `x_sa_tenants` or `x_sa_devices` in the same transaction.

## 6. The audit chains

`audit_events` holds one hash chain for each tenant, and `platform_audit_events` one for events that belong to no tenant (MT-45). An entry's members, canonical bytes and hash are fixed by MT-91 and computed by `ownrmm_proto::audit`, nowhere else.

- **Columns.** The members of an entry (`v`, `seq`, `time_ms`, `actor_kind`, `actor_id`, `action`, `target_kind`, `target_id`, `detail`), with the row's tenant as the entry's `chain`; `prev_hash` and `entry_hash`; and `id`, which is the first 16 bytes of `entry_hash`, held to that by a `CHECK`. `CHECK` constraints refuse a row that no entry could be.
- **`detail` is `json`, not `jsonb`.** It holds the canonical text of that member. `json` stores text as it was given, so an escaped U+0000 from an endpoint's hostname survives; `jsonb` and `text` both refuse that character, and a refused entry would refuse the action it records.
- **A chain cannot fork.** `UNIQUE (tenant_id, seq)` and `UNIQUE (tenant_id, prev_hash)` refuse a second entry in one position and a second entry after the same one, whatever a writer does (MT-47).
- **Appending.** `TenantTx::audit` queues a record; `TenantTx::commit` locks the chain's head row, gives each record its position, inserts it, moves the head, and commits. The action and its entry are one transaction: an entry that cannot be written (no canonical form, a refused row) means the action does not happen (MT-46). A tenant's head is locked before the platform's.
- **Verifying.** `ownrmm-cli audit verify` connects as the migration role, becomes the owner, and in one `READ ONLY` snapshot reads every chain in pages of 1,000, from its first entry. It reports, for each chain, how many entries verified and the hash of the last, and the first problem: an edited, removed, added or reordered entry, an entry that cannot be read, or a head row that disagrees with the entries. It exits 0 only if every chain verifies.
- **What this does not prove (R-10).** Someone who holds the owner role can rewrite a whole chain consistently, and it will verify. Anchoring each chain's head where the server's credentials cannot write is `P6.3` (Q-17). The command prints each head's hash for that comparison.

## 7. The job queue

A job's states are those of PR-77 and PR-139: `queued`, `sent`, `acknowledged`, `running`, then one final state. The table is also the queue (D-4, MT-42).

- **Claiming.** `TenantTx::claim_queued_jobs` selects one device's queued, unexpired jobs, oldest first, `FOR UPDATE SKIP LOCKED`, and marks them `sent`, in one statement, four at most (PR-76). Two connections of one device never both take a job: a row one is taking is skipped by the other, not waited for. If the first transaction rolls back, its jobs are queued again.
- **The claim is a materialized CTE.** Written as a subquery in `FROM`, the same `SELECT ... LIMIT ... FOR UPDATE SKIP LOCKED` can be run again for each row of the join; each run skips the rows the statement has already taken, and the `LIMIT` bounds nothing. A test found exactly that: a claim of two took six.
- **Indexes.** `jobs_queue (tenant_id, device_id, created_at, id) WHERE state = 'queued'` is the queue, and stays small however many jobs have finished. `jobs_tenant_device_created` and `jobs_tenant_created` list a device's and a tenant's jobs, newest first. `jobs_unacknowledged_expiry (expires_at) WHERE state IN ('queued', 'sent')` is what the expiry sweep reads across tenants, so it does not lead with the tenant. `jobs_tenant_script_version` serves the foreign key to a library version.
- **A job's script source** is a tenant's version, a global one, or neither for an ad-hoc script; a `CHECK` refuses both (MT-15).
- **Secret parameters (PR-144).** `env` never holds a secret value. `secret_env` lists the names, and `secret_env_sealed` holds their sealed values until the rule says they are erased; `TenantTx::expire_job` already sets it to null in the statement that ends a job. `P1.4` builds the sealing and the other erasures.

## 8. Metrics and their size

`metric_samples` holds one row for each device and minute and is kept 14 days; `metric_rollups` holds one row for each device and hour and is kept 13 months (Q-12). Both are partitioned by time: samples by UTC day, rollups by UTC month. A partitioned table's unique constraints must include the partition key, so their keys are `(tenant_id, sampled_at, id)` and `(tenant_id, hour, id)`, and no table references them (MT-84). `metric_samples_tenant_device_time (tenant_id, device_id, sampled_at DESC)` reads a device's recent samples; `UNIQUE (tenant_id, device_id, hour)` makes a rollup written twice a conflict, not a duplicate.

`app.x_roll_partitions()` makes partitions ahead of time (samples: yesterday to three days ahead; rollups: last month to next month) and drops the ones past retention (a day of samples that ended more than 14 days ago, a month of rollups that ended more than 13 months ago). Dropping a partition is how old data leaves: no `DELETE`, no bloat. The migration calls it once; the server calls it when it starts and once a day (`P2.6`). Each partition is a table of its own, so the function gives each row-level security and the policy, and takes every privilege on it from the web role. It takes no parameter and builds every name from the clock. It looks back 400 days and 60 months for partitions to drop, so a server that was off for longer leaves older ones for its administrator.

**Size, measured.** On PostgreSQL 18.7 (the owner's Mac, 2026-12-10), with 2,500 devices of one tenant and identifiers as random as the server's will be: 360,000 samples took 43 MB of table and 50 MB of indexes, 273 bytes a row; 180,000 rollups took 24 MB and 28 MB, 304 bytes a row. From those:

| | Rows | Size |
| --- | --- | --- |
| Samples, one day, 2,500 devices | 3.6 million | about 0.94 GB |
| Samples, kept (up to 16 daily partitions) | 57.6 million | about 15 GB |
| Rollups, one month | 1.8 million | about 0.55 GB |
| Rollups, kept (up to 15 monthly partitions) | 27 million | about 8.3 GB |
| **Metrics at 1.0's size** | | **about 23 GB** |

That is far more than everything else in the database, and it is on a host that other sites share (R-9). More than half of each row is keys and index entries. `P2.6`, which builds metrics, should decide before it writes a row whether the key can be the natural one, `(tenant_id, device_id, sampled_at)`, with no `id` column and no second index: that roughly halves the size, and needs MT-84 reworded first. Whether Q-12's retention stands at this size is Q-41 in `BUILD.md`.

### Job output and its size

`P1.4b` (`0006_job_output_partitioning.sql`; MT-84, MT-97, MT-111, Q-11, TM-35, TM-53). `job_output` stores script output pieces (1 to 16,384 bytes per wire piece, capped at 262,144 bytes per job, Q-11, PR-70, PR-86) for each tenant's `tenant_settings.output_retention_days` (default 90 days; range 1..=3,650 days).

**Decision: partition `job_output` by UTC month on `received_at`.** Measured on PostgreSQL 18.7 (the owner's Mac, 2026-12-14) before `job_output` held data, comparing the original unpartitioned table (3 indexes: `pkey(id)`, `UNIQUE(tenant_id, id)`, `UNIQUE(tenant_id, job_id, offset_bytes)`) against monthly range partitioning under MT-84 (2 indexes: `PRIMARY KEY (tenant_id, received_at, id)` and `job_output_tenant_job_offset (tenant_id, job_id, offset_bytes)`):

- **Per-row storage measured:**
  - *Compressible structured text* (120,000 rows × 4,213 B average raw PowerShell log lines across 4 months): compressed inline by PostgreSQL TOAST to 248 B/row heap + 119 B/row indexes = **368 B/row** partitioned (42.09 MiB total vs 47.41 MiB unpartitioned — **28.5% smaller indexes**: 13.61 MiB vs 19.03 MiB).
  - *Incompressible 4 KiB chunks* (5,000 rows × 4,096 B raw random bytes): 126 B/row heap + 5,543 B/row TOAST+TOAST-index + 146 B/row indexes = **5,815 B/row** (~1.42× raw payload).
  - *Incompressible 16 KiB full-cap chunks* (2,000 rows × 16,384 B raw random bytes): 127 B/row heap + 17,138 B/row TOAST+TOAST-index + 156 B/row indexes = **17,420 B/row** (~1.06× raw payload, ~272.2 KiB per 256 KiB full-cap job).
- **Retiring one month (31,079 rows of 4.2 KiB text):**
  - *Unpartitioned `DELETE` + `VACUUM ANALYZE`:* **2.44 MiB of WAL** (1,745,616 B `DELETE` + 813,504 B `VACUUM`) and **0 bytes reclaimed to the OS** (`49,709,056 B` → `49,717,248 B`). A noisy month or full-cap fleet burst permanently expands heap, TOAST and index files on the shared host (R-15) unless `VACUUM FULL` takes an `ACCESS EXCLUSIVE` lock with 2× free disk space.
  - *Monthly partitioned `DETACH PARTITION` + `DROP TABLE`:* **7.0 KiB of WAL** (7,176 B measured on `DROP TABLE` — **~357× less WAL**), zero vacuum work, and **10.88 MiB (25.9%) returned to the OS immediately** (`44,130,304 B` → `32,718,848 B`). Detaching from the parent before dropping keeps parent-before-child lock order consistent with queries through `app.job_output`.

**Projected size at 2,500 devices with 90 days kept (Q-11):**

| Workload (2,500 devices, 90 days) | Jobs / 90 d | Rows / 90 d | Compressible text (368 B/row) | Incompressible 4 KiB (5,815 B/row) |
| --- | --- | --- | --- | --- |
| Baseline: 4 jobs/device/day (10,000/day), 8 KiB in 2 × 4 KiB chunks | 900,000 | 1.80 million (600,000/month) | ~632 MiB (~211 MiB/month) | ~9.75 GiB (~3.25 GiB/month) |
| Heavy: 12 jobs/device/day (30,000/day), 8 KiB in 2 × 4 KiB chunks | 2.70 million | 5.40 million (1.80 million/month) | ~1.85 GiB (~632 MiB/month) | ~29.2 GiB (~9.75 GiB/month) |
| Single fleet-wide 256 KiB cap burst (16 × 16 KiB chunks/device) | 2,500 | 40,000 | — | ~665 MiB (17,420 B/row) |

**Two-tier retention design (MT-84, MT-97, MT-111):**

1. *Whole expired months (`app.x_roll_partitions()`):* creates `job_output_YYYYMM` for last month through next month (`-1..1`), each with RLS enabled, `tenant_isolation` policy, and `REVOKE ALL` from the web role. Drops `job_output_YYYYMM` strictly older than that window (`2..180` months back, covering the 3,650-day maximum setting plus 5 years of downtime) whenever the partition's UTC upper bound is `<= now() - (max_retention_days * 24 hours)`, where `max_retention_days` is `greatest(coalesce(max(output_retention_days), 90), 1)` across all rows of `app.tenant_settings` (active and archived tenants alike). Calling `roll_partitions` first ensures whole expired months (including after a restore or outage) drop in O(1) before row-level purging runs.
2. *Exact retention boundary (`app.x_purge_expired_job_output(limit)`):* enforces Q-11's exact cutoff (`received_at <= now() - (ts.output_retention_days * interval '24 hours')`, exact 24-hour multiples independent of session time zone) inside every remaining partition — including the oldest remaining partition straddling the 90-day boundary and tenants with shorter retention than the instance maximum — for **both active and archived tenants**. Deletes up to `limit` rows (clamped to `0..=10,000`, `OUTPUT_PURGE_BATCH`) per call using a `MATERIALIZED` CTE (`ORDER BY received_at, id LIMIT remaining FOR UPDATE OF o SKIP LOCKED`), returning the deleted count and touching no other table (`jobs.output_sha256`, `jobs.output_bytes`, `jobs.output_kept_bytes`, `audit_events` and `platform_audit_events` stay untouched). Both `UPDATE` and `DELETE` on `app.job_output` are revoked from the web role (MT-20); archived tenants remain read-only through `TenantScope` (MT-7, MT-97).
3. *Restored data before reopening access (TM-53):* `ownrmm_db::maintenance::purge_expired_job_output` runs as the migration role (becoming the owner) before listeners reopen: it calls `app.x_roll_partitions()` and drains `app.x_purge_expired_job_output` in bounded batches until `0`.

**Query plans** (`tests::output_retention::mt_84_mt_111_job_output_plans_and_constraints_hold`, 12,000 chunks across 4 populated monthly partitions plus an empty next-month partition, PostgreSQL 18.7 on the owner's Mac, 2026-12-14):

| Statement | Plan | Buffers hit |
| --- | --- | --- |
| `TenantTx::job_output` (`WHERE tenant_id = $1 AND job_id = $2 AND offset_bytes >= $3 ORDER BY offset_bytes LIMIT 1000`) | `Index Scan using job_output_YYYYMM_tenant_id_job_id_offset_bytes_idx` on all 4 populated partitions (RLS reduced to `One-Time Filter`); 0-buffer scan on empty next-month partition | 15 |
| `x_purge_expired_job_output` full `WITH due AS MATERIALIZED (...) DELETE FROM app.job_output ...` (batch of 100) | `Subplans Removed: 4` on **both** `CTE due` (`Index Scan using job_output_YYYYMM_pkey`, no sort) and the outer `DELETE` target (`Delete on job_output_YYYYMM` only; all 4 newer partitions pruned and unlocked) | 126 (`CTE due`) / 725 total |

## 9. Query plans at 1.0's size

MT-34 asks that the policy not hide the tenant-leading indexes. `tests::queue::mt_34_the_policy_does_not_hide_the_tenant_leading_indexes` seeds four tenants of 2,500 devices with 20 jobs each (10,000 devices, 200,000 jobs), connects as the web role, and reads the plan of each kind of tenant-scoped statement `ownrmm-db` runs. It fails on a sequential scan, on a plan with no index, and on one that reads and discards more than a page of rows.

Every statement passes with the policy written as MT-31 writes it; the scalar-subquery form was not needed. PostgreSQL inlines `app.current_tenant()`, and because each statement names its tenant in its own `WHERE` clause (MT-27), the planner reduces the policy to a filter that is evaluated once for the statement, above an index scan on the tenant-leading index:

```text
Result
  One-Time Filter: ((NULLIF(current_setting('app.tenant_id'::text, true), ''::text))::uuid = '...'::uuid)
  ->  Index Scan using devices_tenant_id_id_key on devices
        Index Cond: ((tenant_id = '...'::uuid) AND (id = '...'::uuid))
```

| Statement | Index used | Buffers read |
| --- | --- | --- |
| One device by id | `devices_tenant_id_id_key` | 3 |
| One job by id | `jobs_tenant_id_id_key` | 4 |
| A device's queued jobs, oldest first, `FOR UPDATE SKIP LOCKED` | `jobs_queue` | 6 |
| A device's newest jobs | `jobs_tenant_device_created` | 5 |
| A tenant's newest 50 jobs | `jobs_tenant_created` | 52 |
| A page of a tenant's devices by hostname | `devices_tenant_hostname` | 14 |

Run it with `cargo test -p ownrmm-db --locked mt_34 -- --nocapture` to read the plans. The buffer counts are from one run on the owner's Mac; the load average was 7.4, and the test does not time anything.

### Site, token, device and refusal storage at MT-104's ceiling

`P1.3b` (`tests::admission::mt_104_storage_bounds_query_plans_and_row_sizes_are_measured`) seeds one tenant at MT-104's defaults (`Q-96`: 500 sites, 1,000 enrollment tokens with kept digests, 10,000 devices of which 500 have `NULL` hostnames scattered uniformly, 10,000 device keys, 100 `duplicate_identity` alerts and 1,102 audit rows including 1,000 `device.enroll_refused` entries), verifies that the 501st site, 1,001st token and 10,001st device are refused, explains the full-column production pagination queries as the web role, and measures actual table and index sizes (PostgreSQL 18.7 on the owner's Mac, 2026-12-14, load average 3.8).

| Statement | Index used | Buffers read |
| --- | --- | --- |
| `enrollment_tokens` page of 100 after cursor | `enrollment_tokens_tenant_created` (`Index Scan`, no sort) | 7 |
| `devices_page` of 100 after non-null hostname cursor | `devices_tenant_hostname_id` (`Index Scan` + 1-row `platform_state`, no sort) | 7 |
| `devices_page` of 100 after `NULL` hostname cursor | `devices_tenant_null_hostname_id` (`Index Scan` + 1-row `platform_state`, no sort, 0 rows filtered) | 48 |

| Table | Rows | Table | Indexes | Total | Total / row |
| --- | --- | --- | --- | --- | --- |
| `sites` | 500 | 48 KiB | 112 KiB | 192 KiB | ~393 B |
| `enrollment_tokens` | 1,000 | 176 KiB | 336 KiB | 544 KiB | ~557 B |
| `devices` | 10,000 | 1.66 MiB | 2.22 MiB | 3.91 MiB | ~410 B |
| `device_keys` | 10,000 | 1.20 MiB | 2.04 MiB | 3.27 MiB | ~343 B |
| `alerts` (`duplicate_identity`) | 100 | 56 KiB | 112 KiB | 200 KiB | ~2,048 B |
| `audit_events` (incl. 1,000 refusal rows) | 1,102 | 320 KiB | 600 KiB | 952 KiB | ~885 B |

A tenant at all three MT-104 ceilings occupies **9.03 MiB** across these six tables (including indexes and TOAST). Refusal audit entries add ~885 B each and are throttled to at most 1 per minute per token (`PR-125`: at most 1.2 MiB/day for a continuously hammered token); `duplicate_identity` alerts deduplicate to at most one open row per device and throttle audits to 1 per hour per device (`PR-160`: at most ~21 KiB/day per device), matching `PR-161` for handshake failures. Q-96's defaults (`500` / `1,000` / `10,000`) fit comfortably on a single PostgreSQL 18 instance.

## 10. Migrations

Forward-only, in `crates/ownrmm-db/migrations/`, embedded in the build and applied by `ownrmm_db::migrate`, which connects as the migration role and becomes the owner for the session. **An applied migration is never edited:** sqlx stores each file's checksum and refuses to run when one has changed. A change the running release could not tolerate is split across two deploys (expand, then contract).

| File | What it creates |
| --- | --- |
| `0001_platform.sql` | `app.current_tenant()`, the platform tables, the platform's audit chain |
| `0002_tenants.sql` | The tenant-owned tables, their keys, and row-level security on each |
| `0003_cross_tenant.sql` | The ten `x_` functions, and the first partitions |
| `0004_ceremonies.sql` | `operator_setup_tokens` and `ceremonies`; a passkey's backup flags and tighter limits; `UNIQUE (id, operator_id)` on `sessions` |
| `0005_site_admission.sql` | `devices` audit-throttling and `last_protocol_version` columns; keyset indexes (`enrollment_tokens_tenant_created`, `devices_tenant_hostname_id` superseding `devices_tenant_hostname`, `devices_tenant_null_hostname_id`); updated `x_device_tenant`, `x_presence_flush`, `x_sa_tenants`, `x_sa_devices`; `REVOKE DELETE` on `enrollment_tokens` |
| `0006_job_output_partitioning.sql` | Monthly range-partitioned `job_output` on `received_at` (`PRIMARY KEY (tenant_id, received_at, id)`, `job_output_tenant_job_offset`, `job_output_offset_end_range`); `REVOKE UPDATE, DELETE` on `job_output` from `<db>_web`; updated `x_roll_partitions()` rolling `job_output_YYYYMM` partitions; `x_purge_expired_job_output(integer)` for active and archived tenant retention (MT-84, MT-97, MT-111) |

The query macros in `ownrmm-db` are checked against this schema at build time. The answers are kept in `.sqlx/`, so a build needs no database; `scripts/sqlx-prepare.sh` rewrites them after a query or a migration changes, and CI runs it with `--check`.

## 11. Tests and development databases

`OWNRMM_TEST_DATABASE_URL` names a database whose name contains `test`, on PostgreSQL 18, as a role that may create databases and roles. The tests never write to it. Each test gets a database of its own beside it (`ownrmm_db::testing::TestDatabase`), provisioned from `crates/ownrmm-db/provision/` the way the host's tool does it, with the three roles derived from its name, and migrated by the migration role. A test's tables are therefore in schema `app` with the production grants, and no two tests share a row.

The acceptance criterion for `P0.6` said "each in its own throwaway schema". That cannot be done here: the spec fixes the schema's name (`app` appears in every policy and function), and the roles are derived from the database's name. A throwaway database is the same isolation, and stronger.

A test that passes drops its database and roles. One that panics leaves them, and the next run drops any that are more than an hour old.

Five helpers of `ownrmm_db::testing` are for tests of authority at use (`P1.2s`, `P1.2q`). `waiting_for_a_lock` counts the web role's connections that wait for a lock, from `pg_stat_activity`, so a test that holds a lock sees the request it sent waiting and never guesses with a sleep. `in_a_transaction` counts the web role's other connections that are between a `BEGIN` and its end, which is how a test counts the connections one operator's queue holds. `TestDatabase::limit_web_statements` gives the web role a shorter statement limit, set as the host sets its 30 seconds, for a test that must meet it. `TestDatabase::archive_tenant` and `TestDatabase::demote_super_admin` make, as the test's superuser, the one `UPDATE` that the routes of `P1.3f` and `P1.2o` will make, so that a request can be shown what those changes do to it before the routes exist.
