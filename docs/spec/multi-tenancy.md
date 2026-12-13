# Multi-tenancy, the policy cascade and roles

How OwnRMM keeps one tenant's machines, policies, scripts and records apart from every other tenant's; how the server reaches the few things it must find before it knows the tenant; how policy flows down to a device; and what each of the four roles may do. `ownrmm-db` (`P0.6`) is built from sections 1 to 8, `ownrmm-policy` (`P2.1`) from section 9, and the server's authorisation (`P1.2`) from section 10.

**Status:** written 2026-12-10 for `P0.4`. Sections 1 to 8 have a database foundation. The enrollment transaction, live channels, archive workflow, schedules and workers are still pending. See `ownrmm-db` (`P0.6`, 2026-12-10), with every table and function listed in [../schema.md](../schema.md). Section 10 is built as far as routes exist: the server holds its table as data and enforces it on every route (`P1.2a`, 2026-12-10; [../security.md](../security.md#14-roles-and-the-permission-table)). The second pass is done; its corrections are listed [after section 11](#second-pass), and what building it made precise is in [Built](#built). MT-95 to MT-98 were added on 2026-12-12 and read independently on 2026-12-13 (`P1.2r`): they and that reading's record are in the [last section](#review-amendments--2026-12-12).

**How to read it.** Every rule has an identifier (`MT-1`, `MT-2`, ...) that never changes and is never reused. A test that proves a rule names it.

**What it rests on.** The settled decisions D-4 to D-7, D-14 and D-15 and the answers Q-8, Q-15 and Q-22 in [BUILD.md](../../BUILD.md#settled-decisions); the invariants in [AGENTS.md](../../AGENTS.md#8-conventions-and-invariants); the host's platform contract, section 7 (PostgreSQL), read on the host on 2026-12-10 at `ubuntu-vm-backup` commit `926d79b`; and PostgreSQL 18's documentation for row security policies, `CREATE FUNCTION` (`SECURITY DEFINER`, and writing such functions safely), and `set_config`.

Contents: [1. The model](#1-the-model) · [2. Which tables belong to a tenant](#2-which-tables-belong-to-a-tenant) · [3. Keys](#3-keys) · [4. Database roles](#4-database-roles) · [5. TenantScope](#5-tenantscope) · [6. Row-level security](#6-row-level-security) · [7. Paths that run before or across tenants](#7-paths-that-run-before-or-across-tenants) · [8. The audit chains](#8-the-audit-chains) · [9. The policy cascade](#9-the-policy-cascade) · [10. Roles and permissions](#10-roles-and-permissions) · [11. What the tests prove](#11-what-the-tests-prove) · [Second pass](#second-pass) · [Built](#built) · [Review amendments](#review-amendments--2026-12-12) · [Operator accounts](#operator-accounts--2026-12-13-p12c)

---

## 1. The model

- **MT-1.** A **tenant** is one organisation whose machines are managed. Everything a tenant owns is invisible to every other tenant. The owner's instance has several from the start (Q-22).
- **MT-2.** A **site** belongs to exactly one tenant. A **device** belongs to exactly one tenant and exactly one site of that tenant.
- **MT-3.** A device is in exactly one **ring**: `canary`, `standard` or `critical` (D-18). A new device is `standard`. Rings are the same three names in every tenant; they are a property of a device, not rows a tenant creates.
- **MT-4.** A **tag** is a label a tenant creates. A device has any number of its tenant's tags. Each tag has a **priority**, an integer that is unique among the tenant's tags and orders them for the policy cascade (MT-52).
- **MT-5.** An **operator** is a person who signs in. An operator belongs to the platform, not to a tenant. An operator is a `super_admin` or not, and holds at most one **tenant role** (`tenant_admin`, `technician` or `auditor`) in each tenant (D-7). An operator with roles in several tenants has, in each tenant, that tenant's role and never the highest of them.
- **MT-6.** A device never moves to another tenant. To hand a machine to another tenant it is revoked and enrolled again, which gives it a new identity and leaves the old record and its audit trail where they were. A device may move between sites of its own tenant.
- **MT-7.** A tenant is never deleted through the server. It can be **archived**, which is not reversible: its devices are revoked and its tokens are revoked, and its rows and its audit chain stay. Its role rows stay too and are ignored: only a `super_admin` can open a `TenantScope` for an archived tenant, and only to read. The lookups of MT-37 and MT-38 and every sweep of MT-41 skip an archived tenant. The device lookup of MT-39 does not, and the handshake is the one other thing that opens a scope there, read-only, for that one device's key and its revoked flag: an archived tenant's devices are revoked, and a revoked device is told so (PR-49). Removing an archived tenant's data is a maintenance task for the instance's administrator, outside the server, and is not part of 1.0.

## 2. Which tables belong to a tenant

- **MT-8.** A table is **tenant-owned** if a row in it belongs to one tenant. Every tenant-owned table has a column `tenant_id uuid NOT NULL`, except `tenants` itself, whose `id` plays that part. There is no table in which the column is sometimes null.
- **MT-9.** The tenant-owned tables of the first schema (`P0.6`): `tenants`, sites, tags and device tags, operator tenant roles, enrollment tokens, devices and their keys, tenant scripts and their versions, jobs and their output, policies and their assignments, compiled policies, compliance, patch status, metrics, alerts and their routes, tenant settings, `audit_events`, and `audit_chain_heads` (MT-47).
- **MT-10.** The **platform tables** belong to no tenant: operators and their credentials (passkeys, password hashes, TOTP seeds), sessions, the global script library, the global policy, server settings, and `platform_audit_events`. They carry no `tenant_id` and no tenant policy. Section 10 says who may touch them.
- **MT-11.** A new table is tenant-owned unless it truly belongs to no tenant. The step that adds a table adds it to MT-9 or MT-10 and to `docs/schema.md`, and a tenant-owned table that skips MT-8, MT-13 or MT-24 is a bug whatever it stores (AGENTS.md, section 8).
- **MT-83.** *Views.* PostgreSQL checks the tables under a view as the view's owner, for whom row-level security does not apply (MT-32), so an ordinary view over a tenant-owned table would show the web role every tenant's rows. Schema `app` therefore holds no materialized view, and a view is allowed only with `security_invoker = true`, which makes the tables under it be checked as the caller.
- **MT-84.** *Partitioned tables.* A tenant-owned table that is partitioned by time (metrics, Q-12) cannot keep MT-12 and MT-13 as written, because PostgreSQL requires a unique constraint on a partitioned table to include the partition key. Its key is `(tenant_id, <partition key>, id)`, and no other table references it. Each partition is a table of its own: it has row-level security enabled and the policy of MT-31, and every privilege on it is revoked from the web role, which reaches rows only through the parent. Partitions are made ahead of time and dropped on schedule by `app.x_roll_partitions()`, the one function of section 7 that runs DDL: it takes no parameter and builds each name from the clock with `format('%I')`.

## 3. Keys

- **MT-12.** Every row's `id` is a UUID that the server generates, unique across all tenants, and is the table's primary key.
- **MT-13.** Every tenant-owned table also has `UNIQUE (tenant_id, id)`, and every reference from one tenant-owned table to another is a composite foreign key that includes the tenant: `FOREIGN KEY (tenant_id, site_id) REFERENCES sites (tenant_id, id)`. The database itself therefore refuses to link one tenant's device to another tenant's site, policy, script, tag or job (D-5). No application check stands in for this.
- **MT-14.** A reference from a tenant-owned row to a platform row (an operator who ran a job, a global script) is an ordinary foreign key.
- **MT-15.** Where a row may point at either a tenant's object or a global one (a job's script), it has one nullable column for each, with the tenant's as a composite key, and a `CHECK` that the combination is one the table allows.
- **MT-16.** No foreign key cascades a delete across tables, and none sets a column to null on delete: on a composite key that would null `tenant_id`. Rows are removed only by the statements that mean to remove them.
- **MT-17.** Some values must be unique across the whole instance, not within a tenant: a device's public key, and a token's hash. Each has a plain `UNIQUE` index. A unique index is checked without regard to row-level security, so it holds across tenants while telling the server nothing but "taken". The database's error for such a violation names the value; the server maps it to its own refusal and never passes the database's text to a client or an agent.

## 4. Database roles

The host provisions three roles for each application database, and OwnRMM uses exactly those (D-4; platform contract, section 7). For a database named `<db>`:

| Role | Logs in | What it is for |
| --- | --- | --- |
| `<db>_owner` | no | Owns schema `app` and every object in it. Reached only by `SET ROLE` |
| `<db>_web` | yes | The running server. Reads and writes data in `app`. Cannot run DDL and cannot become the owner |
| `<db>_migration` | yes | Deploy time only. A member of the owner with `SET` and without `INHERIT`, so DDL needs an explicit `SET ROLE <db>_owner` |

- **MT-18.** The role names are derived from the database's name, as the host does it. A migration that must name the web role builds the name from `current_database()`; no role name is written into a migration. The test database and the Docker Compose kit provision the same three roles under the same rule.
- **MT-19.** Every table, function and policy is created by the owner (`ownrmm-server migrate` connects as the migration role and runs `SET ROLE`). The web role's access comes from the owner's default privileges, which on the host grant it `SELECT`, `INSERT`, `UPDATE` and `DELETE` on every table in `app`. The migration tool's own bookkeeping table is created by the owner in the same way, and the first migration revokes every privilege on it from the web role.
- **MT-20.** A migration narrows that grant wherever the rules need less. It revokes `UPDATE` and `DELETE` from the web role on `audit_events` and `platform_audit_events` (MT-45), and on any other table whose rows must never change.
- **MT-21.** The web role has no `BYPASSRLS`, owns nothing, is a member of no role, and cannot `TRUNCATE`, or create, alter or drop anything in schema `app`. A test logs in as the web role and proves each of those. Whether the web role may create a temporary table depends on the host's grants on the database; nothing in OwnRMM uses one, and `P0.6` records what the host allows.
- **MT-22.** `ownrmm-server serve` connects only as the web role, and so does `ownrmm-cli bootstrap`, which creates the first operator in a platform table. `ownrmm-server migrate` connects only as the migration role. The maintenance commands of `ownrmm-cli` that must read across tenants (verifying every audit chain, the restore check) connect as the migration role, say so, and do their reading in a `READ ONLY` transaction; they are run by the instance's administrator on the server, never by the running server.
- **MT-23.** The host limits the web role to 12 connections and 30 seconds a statement (read 2026-12-10). The server's pool, together with the one connection it holds outside the pool to `LISTEN` (D-4), is sized under the role's limit, and no query is written to need longer.

## 5. TenantScope

- **MT-24.** The tenant a statement works in is the transaction-local setting `app.tenant_id`. It is set with `SELECT set_config('app.tenant_id', $1, true)` as the first statement of an explicit transaction, and it ends with that transaction. It is never set with `SET` at session level and never with `set_config(..., false)`, because a pooled connection is handed to the next request with its session settings intact (Q-8).
- **MT-25.** In `ownrmm-db`, a **`TenantScope`** is a value that names one tenant. The only way to read or write a tenant-owned table is a function that takes a transaction opened from a `TenantScope`, which begins the transaction and performs MT-24 before anything else. The connection pool is private to `ownrmm-db`, so no other crate can run a statement any other way.
- **MT-26.** A `TenantScope` is made only from one of these, and each constructor says which:
  1. an authenticated operator and a tenant in which MT-37 found a role for them, or any tenant for a `super_admin`;
  2. an authenticated device (the tenant found by MT-39);
  3. an enrollment token (the tenant found by MT-38);
  4. a key returned by a sweep (MT-41);
  5. a tenant that is being created in this transaction (MT-43).

  Nothing an agent sends is ever used as the tenant. An operator's request names its tenant in the route's path, and that name is used only after MT-37 has confirmed, for this request, that the operator holds a role there; an object's `id` from a request is then looked up only inside that scope, so an `id` of another tenant finds nothing. `app.x_device_tenant` is for the agent listener alone.
- **MT-27.** Every statement on a tenant-owned table also names the tenant in its own `WHERE` clause or join. Row-level security is the second barrier (Q-8), not the first, and the explicit condition is what lets the planner use the tenant-leading indexes.
- **MT-28.** A statement that runs outside a `TenantScope` transaction sees no row of any tenant-owned table and can write none (MT-31). That is the designed failure: a forgotten scope returns nothing; it never returns everything.

## 6. Row-level security

- **MT-29.** Row-level security is enabled, from the first migration, on every tenant-owned table (Q-8).
- **MT-30.** One function reads the setting: `app.current_tenant()` returns `nullif(current_setting('app.tenant_id', true), '')::uuid`. The `nullif` matters: after a transaction that set the value ends, the setting reads as an empty string on that connection, not as null. A value that is not a UUID raises an error, which refuses the statement. The function is declared `STABLE`, never `IMMUTABLE`, and is not `SECURITY DEFINER`: declared `IMMUTABLE`, its result would be fixed into a prepared statement's plan, and the next request to use that statement on the same connection would run under the previous request's tenant.
- **MT-31.** Each tenant-owned table has one policy, for the web role, for every command: `USING (tenant_id = app.current_tenant())` and `WITH CHECK (tenant_id = app.current_tenant())` (for `tenants`, `id` in place of `tenant_id`). With no tenant set the comparison is null, so no row is visible and no row can be written. There is no second policy that widens this, and no setting that switches it off.
- **MT-82.** PostgreSQL checks foreign keys and unique constraints without regard to row-level security, so a constraint can answer a question a policy would refuse. The composite keys of MT-13 close that channel for foreign keys: a row can only be written with the current tenant's `tenant_id` (MT-31), so its references can only be tested against that tenant's rows, and a statement can never learn whether another tenant's `id` exists. The instance-wide unique indexes of MT-17 are the only constraints that span tenants, and the only values they cover are ones a caller must already hold.
- **MT-32.** Row-level security is not forced on the owner. The owner is reached only at deploy time and by the maintenance commands of MT-22, and it needs to see every tenant's rows to migrate them.
- **MT-33.** What this barrier is for, stated plainly: it stops a *mistake* in the server (a query that forgot its tenant predicate inside the correct scope) from crossing tenants. It cannot correct a wrong but valid scope or stop a server process that has been taken over, because that process can open a `TenantScope` for any tenant, as its work requires. [threat-model.md](threat-model.md#5-what-each-compromise-is-worth) counts a compromised server as holding every tenant's data.
- **MT-34.** `P0.6` checks, with the planner's output at realistic sizes, that the policy does not hide the tenant-leading indexes from a query. If the plain call does not pass, the form to try is a scalar subquery around the same `STABLE` function; changing the function's volatility is never the fix (MT-30).

## 7. Paths that run before or across tenants

A few things must be found before the server knows the tenant, or across all tenants. Direct access to tenant-owned tables as the web role stays locked to one tenant (MT-31). Each exception below is one narrow function, created by the owner and marked `SECURITY DEFINER`, so it runs with the owner's rights for the length of one lookup.

- **MT-35.** Every such function: lives in schema `app` with a name that begins `x_` (for "cross-tenant"); has `SET search_path = app, pg_temp` in its definition; names every object it touches with its schema; has `EXECUTE` revoked from `PUBLIC`, in the transaction that creates it, and granted to the web role alone; takes only typed parameters and never builds SQL from text (MT-84's one exception aside); and returns the least that its caller needs, which for most is a tenant's `id` and nothing else. They are the complete list of ways the web role reaches across tenants: no other function in `app` is `SECURITY DEFINER`. They are all in one section of `docs/schema.md`, and they are called from one Rust module, `ownrmm_db::cross_tenant`.
- **MT-36.** A step that needs a new one adds it to this section first. A function that returns whole rows of a tenant-owned table, or takes a table or column name as a parameter, is refused in review.

The paths:

- **MT-37.** *Operator sign-in and session lookup.* Operators, credentials and sessions are platform tables (MT-10), so finding a session by its token hash needs no tenant. To learn which tenants a signed-in operator may open, the server calls `app.x_operator_tenants(operator_id)`, which returns `(tenant_id, tenant name, role)` for that operator's roles in tenants that are not archived. The server resolves access anew on every request that needs a tenant role (super administrators through MT-44 or a direct scope) and never keeps its answer in the session, so removing a role or disabling an operator takes effect on the next request; the same step closes that operator's live streams and terminals.
- **MT-38.** *Enrollment.* `app.x_enrollment_token_tenant(token_sha256)` returns the `tenant_id` of the token with that hash, or null. It is one statement of its own, before any transaction. The server then opens a `TenantScope` for that tenant and, inside that one transaction, locks the token's row and applies [protocol.md](protocol.md#5-enrollment)'s PR-35 to PR-37 in their order; the lock on the row is what makes the earlier lookup safe to act on. The device is inserted with `ON CONFLICT DO NOTHING` on the public key's unique index (MT-17): no row inserted means another device holds the key, and the same transaction, which a raised error would have aborted, goes on to write the refusal's audit entry and to answer as PR-39 says.
- **MT-39.** *The agent handshake.* `app.x_device_tenant(device_id)` returns the `tenant_id` of that device, or null. The server opens a `TenantScope` for it and reads the device's key and whether it is revoked. The agent never names its tenant (PR-66). The function finds a device of an archived tenant too (MT-7), so that its handshake ends in `4403` and not in `4401`: an agent that was offline when its tenant was archived then learns that it is revoked (PR-112) and can be enrolled elsewhere (MT-6, PR-41).
- **MT-40.** *Presence.* The server keeps presence in memory and flushes it in batches. `app.x_presence_flush(epoch, tenant_ids, device_ids, seen_at, connected)` takes four arrays of equal length and updates the last-seen time, the connected flag and the epoch of each device whose `(tenant_id, id)` matches a pair it was given. It touches no other column and creates no row. The pairs come from the server's own record of authenticated connections. The **epoch** is a number the server takes anew, from a platform row, each time it starts: a device counts as connected only if its flag is set and its epoch is the current one, so a server that died leaves no device looking connected.
- **MT-41.** *Sweeps.* Background work that is due across tenants is found by a function per kind, named `app.x_due_<kind>(limit)`: jobs past their expiry, schedules that are due, alerts waiting to be sent, and devices to recompile (MT-86). Each function claims up to `limit` due rows with `FOR UPDATE SKIP LOCKED`, marks each with a lease that expires, and returns `(tenant_id, id)` pairs, in one statement. The worker calls it in a transaction of its own that commits before any pair is handled: the lease, not the row lock, is the claim. The worker then handles each pair inside that tenant's `TenantScope`. Work is written so that handling a pair twice is harmless, because a lease can expire and be claimed again.
- **MT-42.** *Delivering jobs to a device* needs no exception. The device is known, so the claim runs inside its tenant's `TenantScope`: the queued jobs of that one device are selected `FOR UPDATE SKIP LOCKED` and marked sent in one statement, so two connections of one device can never both take a job (`P0.6`). That statement bounds one claim and not the device's total: two claims can each take four. PR-145 therefore serializes the claims of one device and counts the jobs already sent, acknowledged or running against the four.
- **MT-43.** *Creating a tenant.* A `super_admin` creates a tenant by opening a `TenantScope` for an `id` the server has just generated and inserting the `tenants` row inside it, which the policy of MT-31 allows. No exception is needed.
- **MT-44.** *Views across tenants.* A `super_admin` acts inside a tenant through an ordinary `TenantScope` (MT-26). Reading *across* all tenants (the list of tenants with their counts, one fleet table over every tenant) goes through functions named `app.x_sa_<view>(operator_id, ...)`. Each begins by checking that `operator_id` is an active `super_admin` and raises an error if not; each only reads; and each returns the columns of one view, paginated. In Rust they take a `SuperAdminView`, a value made only from an authenticated session whose operator is a `super_admin`. An operator who is not a `super_admin` and holds roles in several tenants gets a view over them with no cross-tenant function at all: the server assembles it from one `TenantScope` for each tenant MT-37 returned, at most 50 at a time.
- **MT-86.** *Recompilation.* Each compiled-policy row stores the version of the global policy and the version of the built-in defaults it was compiled from. `app.x_due_recompile(limit)` is a sweep of MT-41 that returns the devices whose stored versions are behind the current ones, so a change at the `global` level, or a release that changes a family's built-in values, reaches every tenant's devices without any statement that names them all.
- **MT-93.** *How a sweep claims.* Each `app.x_due_<kind>(limit)` reads the database's clock, not its caller's, because a lease is a promise between workers that share one database. It claims at most 500 rows whatever `limit` says, and its lease lasts five minutes. The rows are locked in a common table expression and never in a subquery of `FROM`: PostgreSQL may run such a subquery again for each row of the join, each run skips the rows the statement has already taken, and its `LIMIT` then bounds nothing. The same holds for the claim of MT-42. The sweeps of the first schema are `x_due_job_expiry`, `x_due_alert_delivery` and `x_due_recompile`; the one for schedules arrives with their table (`P2.7`).
- **MT-94.** *One audit entry for an hour of views.* MT-45's "once for each session, view and hour" rests on a platform table, `sa_view_uses`, whose primary key is `(session_id, view, hour)`. The transaction that calls an `x_sa_` function inserts that row with `ON CONFLICT DO NOTHING` and appends `super_admin.view` to the platform's chain only when the row is new. A refused call writes neither.
- **MT-87.** *Naming an operator.* A `tenant_admin` who gives a role names the operator by exact e-mail address. The server's answer is the same whether or not an operator with that address exists, so the list of operators, which belongs to the platform, cannot be probed from inside a tenant.

## 8. The audit chains

- **MT-45.** `audit_events` holds one hash chain for each tenant (D-15). An event that belongs to no tenant goes to `platform_audit_events`, a platform table with the same columns and one chain: an operator's sign-in, failure or step-up; the creation, change or archiving of an operator or a tenant; a change to the global library, the global policy or a server setting; and the use of a function of MT-44, once for each session, view and hour, not once for each call. The web role may `INSERT` and `SELECT` on both tables and has no `UPDATE`, `DELETE` or `TRUNCATE` on either. Because the log only grows, an event that anyone on the internet can cause is audited at a bounded rate or counted instead: refused enrollments and failed handshakes as [protocol.md](protocol.md#5-enrollment) says (PR-125, PR-127), and failed sign-ins within the sign-in rate limits (`P1.2`).
- **MT-46.** An event that concerns a tenant goes to that tenant's chain, inside the `TenantScope` transaction of the action it records, so the action and its record commit or fail together (AGENTS.md, section 8). When a `super_admin` acts inside a tenant, the tenant's chain records it like any other operator's action.
- **MT-47.** Every entry carries `seq`, its position in its chain, and the hash of the entry before it. `audit_events` has `UNIQUE (tenant_id, seq)` and `UNIQUE (tenant_id, prev_hash)`, and the platform table has the same two without the tenant, so the database itself refuses a second entry in one position or a second entry after the same one: a chain cannot fork, whatever a writer does. To append without colliding, the writer locks the chain's row in `audit_chain_heads` (one row for each tenant, made with a first entry in the transaction that creates the tenant; one row of a platform table for the platform chain), reads the head's hash, computes the new entry's hash over the previous hash and the entry's canonical bytes, inserts the entry and moves the head. That lock is taken as the last step before the transaction commits, so it is held for an instant; an action that writes to both chains locks the tenant's head first. The canonical bytes and the hash are computed by a pure function in `ownrmm-proto`, with the same determinism rules as section 9, so the verifier in `ownrmm-cli` recomputes exactly what was written.
- **MT-91.** *An entry's canonical bytes and hash.* An entry is these members and no others: `v` (the format, `1`), `chain` (the tenant's identifier, or the text `platform`), `seq` (from 1), `time_ms` (the server's clock, PR-15), `actor_kind` (`operator`, `device`, `rule` or `system`), `actor_id` (an identifier, or `null` for `system`), `action` (1 to 64 characters from `a-z`, `0-9`, `.`, `_` and `-`), `target_kind` (at most 32 of the same characters, or `null`), `target_id` (an identifier or `null`) and `detail` (a JSON object under the encoding rules of [protocol.md](protocol.md#3-encoding)). Its canonical bytes are that object written as MT-60 writes a policy: members in ascending order of their names' UTF-8 bytes at every depth, no whitespace, integers only, and a string written with `\"` and `\\` escaped, each character below U+0020 as `\u00` and two lowercase hexadecimal digits, and every other character as its own UTF-8 bytes. They are at most 65,536 bytes. The entry's hash is the SHA-256 of the text `ownrmm.v1.audit`, one zero byte, the 32 bytes of the previous entry's hash, and the canonical bytes; the first entry of a chain takes 32 zero bytes as its previous hash. A verifier recomputes each hash from the stored members and requires `seq` to rise by exactly 1 and each `prev_hash` to equal the hash before it, so an edited, removed, added or reordered entry is found. Added 2026-12-10, when `P0.5` wrote the function MT-47 names and found no rule that fixed its bytes.
- **MT-92.** *How an entry is stored.* A row of `audit_events` or `platform_audit_events` has one column for each member of MT-91 (the row's tenant, or the table, is the entry's `chain`), `prev_hash`, `entry_hash`, and an `id` (MT-12) that is the first 16 bytes of `entry_hash`, which a `CHECK` holds it to, so the identifier is verified with the rest. `detail` is stored as the canonical text of that member in a column of type `json`, which keeps text byte for byte. It is not `jsonb` and not `text`: both refuse U+0000, which a string from an endpoint may hold in escaped form, and a refused entry would refuse the action it records (MT-46). `CHECK` constraints refuse a row that no entry could be. The verifier reads the columns back into an entry and recomputes; a row it cannot read back is reported as a break in the chain, as is a head row (MT-47) that disagrees with the entries.
- **MT-48.** A tenant's auditor reads that tenant's chain. The platform chain is read by a `super_admin` only. Sign-ins are platform events, so a tenant's auditor does not see them; showing a tenant the sign-ins of the operators who can open it is left for after 1.0.

## 9. The policy cascade

A device's behaviour is set by policy, at the level where each decision belongs (D-6). The server compiles one **effective policy** for each device and sends it whole ([protocol.md](protocol.md#12-policy-delivery)). `ownrmm-policy` does the compiling; it is pure, so the same inputs always give the same bytes.

### Levels

- **MT-49.** A **policy** is a named, versioned document that sets some of the settings of one **family** (Defender, Windows Update, the agent itself, and others as phases add them). It sets a setting or leaves it unset; it cannot remove what a wider level set.
- **MT-50.** A policy takes effect through an **assignment** to one target. The targets, from widest to narrowest, are the cascade's levels:

  | Order | Level | Target | Who sets it |
  | --- | --- | --- | --- |
  | 0 | `builtin` | every device of every tenant | the family's spec: its hardened defaults |
  | 1 | `global` | every device of every tenant | a `super_admin` |
  | 2 | `tenant` | every device of one tenant | that tenant's `tenant_admin` |
  | 3 | `site` | the devices of one site | the same |
  | 4 | `ring` | the devices of one tenant in one ring | the same |
  | 5 | `tag` | the devices of one tenant that carry one tag | the same |
  | 6 | `device` | one device | the same |

- **MT-51.** A target has at most one assignment for each family. Every setting of every family has a `builtin` value, so an effective policy is always complete.
- **MT-52.** For one device the levels apply in the order of MT-50. Each tag a device carries is a level of its own: a device with several tags takes their `tag` assignments in ascending order of tag priority (MT-4), so the tag with the highest priority number is applied last, and a lock set by one tag's policy binds the tags after it as it binds the `device` level. The order is total, and nothing depends on the order in which rows were created or returned.

### Merge rules

Each setting's family spec declares which kind it is.

- **MT-53.** *Choice.* A value from a fixed list with no order of strictness (a maintenance window, a reboot behaviour). The narrowest level that sets it wins.
- **MT-54.** *Graded.* A value from a list that the family spec orders from weakest to strongest (an attack surface reduction rule's mode, real-time protection off or on, the cloud block level). The narrowest level that sets it wins, subject to MT-56.
- **MT-55.** *Set.* A collection whose members add up (Defender exclusions, approved updates, allowed local administrators). The effective set is the union of what every level contributes. No level can remove a member a wider level added. A family spec says for each set whether a larger set is weaker (exclusions) or stronger, and how large the *effective* set may be. The server refuses, when it is saved, a change after which the effective set of any device it reaches would pass that limit, or its compiled document would pass the size of PR-92; the compiler never cuts a set short. A change at the `global` level cannot be checked against every tenant when it is saved: where the recompile of MT-86 would pass a limit for a device, that device keeps the document it has, and the server raises an alert that names the set.
- **MT-56.** *Locks.* Any level may mark a setting it sets as **locked**. A lock binds every narrower level:
  - a locked *choice* cannot be changed by a narrower level;
  - a locked *graded* value is a floor: a narrower level may set a stronger value and cannot set a weaker one;
  - a locked *set* cannot be made weaker: where a larger set is weaker, narrower levels can add nothing to it; where a larger set is stronger, they still can.

  A narrower level's value that a lock refuses is not an error. It is left out of the effective policy and recorded in its provenance (MT-58), and the console shows it where that level's policy is edited.
- **MT-57.** A *map* (one mode for each attack surface reduction rule) is merged key by key, each key under the rule for its kind. A level can lock one key.
- **MT-58.** *Provenance.* For every setting the effective policy records the level, the target and the policy version that supplied the value; for a set, the same for each member; where a lock is in force, the level that holds it; and each narrower value that a lock refused, with its level. An operator can therefore always answer "why does this machine have this value?" from the document alone.
- **MT-85.** *The fold.* MT-53 to MT-58 describe the result; this rule defines it, so that two implementations produce the same bytes. The levels that apply to a device, with each of its tags as a level of its own (MT-52), are taken in order, and "narrower" means later in that order. For a choice or a graded setting the fold carries four things: the value, its source, the floor, and the floor's source, starting from the `builtin` value with no floor. When a level sets a value `v`: if there is a floor and the setting is a choice and `v` differs from the floor, or the setting is graded and `v` is weaker than the floor, then `v` is **refused**, is recorded as refused with its level, and any lock it carried is void. Otherwise the value becomes `v` with this level as its source, and if this level locked it, the floor becomes `v` with this level as the floor's source; a later, stronger lock replaces an earlier floor. For a set, the fold carries the members, each with the list of levels that contributed it, and whether the set is locked and by which level. A level may lock a set while contributing nothing to it, which is how a level says "nothing narrower may add here". A contribution made after a lock, to a set whose growth is weaker, is refused and recorded as refused, even where a wider level already supplies the same member. A member's provenance lists every level that contributed it, in order. A map is folded key by key.
- **MT-59.** *Not applicable.* The compiled document always carries every setting's merged value and provenance, whatever the device can do. Whether a setting applies to a machine is judged twice, and neither judgement changes the document: by the server, from the device's reported capabilities ([protocol.md](protocol.md#9-capabilities), PR-67), so the console can show it; and by the agent, at each enforcement cycle, from the machine in front of it, which is the judgement that is enforced and reported. A setting that does not apply is marked not applicable with the reason. It is never an error, and it never fails a compile. A machine that gains a capability later (Defender switched back on, an upgrade of Windows) therefore already holds the values it needs.

### The compiled document

- **MT-60.** The effective policy is one JSON document under the encoding rules of [protocol.md](protocol.md#3-encoding), made deterministic: object members in ascending order of their names' UTF-8 bytes; the members of a set in ascending byte order; no whitespace between tokens; integers only. The compiler holds its data in ordered collections and never lets a hash map's iteration order, a float, a locale or the clock reach the output (AGENTS.md, section 8).
- **MT-61.** The document names its own format version, the schema version of each family in it, the device, and the identifier and version of every policy it was compiled from. It contains no timestamp and no counter, so compiling the same inputs again gives the same bytes and the same SHA-256, and the hash identifies the document. A family's schema version is `major.minor`: a minor version only adds settings, map keys or values. An agent enforces every setting it knows in a document whose major version it reads, reports a setting or value it does not know as not applicable with the reason `unknown_setting`, and refuses only a major version it does not read (PR-93). One new setting, or one more rule on Microsoft's list, therefore strands no agent.
- **MT-62.** The server compiles a device's policy again whenever an input changes: a policy or an assignment at any of its levels; its site, ring or tags; a tag's priority or deletion; the global policy's or the built-in defaults' version (MT-86); or the highest schema major the agent says it reads for a family (PR-65). Capabilities are not an input (MT-59). It keeps only the current document for each device, stores a new one if its hash differs, and sends it when the device's reported hash differs (PR-95). The `version` number that travels beside the document is a per-device count of stored documents; it is outside the hashed bytes.
- **MT-63.** A change that weakens a Defender policy needs step-up (D-14). **Weaker** means, for one device's merged values: a graded setting becomes weaker; a set whose growth is weaker gains a member; a lock is removed; or a choice takes a value its family spec names as weaker. Every operator action that can change a compiled Defender policy is judged: editing, assigning, unassigning or deleting a policy; changing a device's site, ring or tags; changing a tag's priority or deleting a tag. The server compiles before and after, inside the transaction that commits the change and holding a lock on the tenant's row, so two changes cannot each pass alone and weaken together. Compare merged values and the enforcement effect of provenance (MT-96, independent of MT-59), once with locks applied and once with locks ignored, so a weak value cannot be parked under a lock and go live when the lock goes; a weakening in either needs step-up. A target that reaches no device is judged for one imagined device of that target, so a weak policy cannot be attached to an empty tag unseen. A change that weakens any one device is a weakening, whatever it does to others. A change to the global policy is judged on the policy's own values, setting by setting, without compiling any tenant, and so errs towards asking. The server makes the comparison; the console's opinion is not asked.

## 10. Roles and permissions

- **MT-64.** The server decides every permission, for every route, from the session's operator and the table below. The console hides what a role cannot use, and that is a courtesy, not a control (AGENTS.md, section 8).
- **MT-65.** An operator with no role in a tenant, who asks for anything of that tenant, gets `404`, exactly as for something that does not exist. They never get `403`, which would confirm it exists (AGENTS.md, section 11).
- **MT-66.** A `super_admin` has every permission of a `tenant_admin` in every tenant, plus the platform's. A tenant role that a `super_admin` also holds is ignored.
- **MT-67.** **Step-up** means a WebAuthn or TOTP proof made in the last five minutes and bound to this session (D-14). Where the table says so, the server refuses the action without one, whatever the role.

| Action | `super_admin` | `tenant_admin` | `technician` | `auditor` | Step-up |
| --- | --- | --- | --- | --- | --- |
| **In a tenant** | | | | | |
| See devices, inventory, metrics, alerts, compliance and patch state | yes | yes | yes | yes | |
| See policies, their assignments and a device's effective policy | yes | yes | yes | yes | |
| See that a job ran: who, what script by its hash, when, and how it ended | yes | yes | yes | yes | |
| Read a job's output | yes | yes | for a job a technician could have started | no (MT-88) | |
| Read a library script's text | yes | yes | where it is approved for technicians | no | |
| Export compliance, patch and inventory reports | yes | yes | yes | yes | |
| Read the tenant's audit log | yes | yes | no | yes | |
| Run a script from the library that is approved for technicians | yes | yes | yes | no | |
| Cancel a job they could have started | yes | yes | yes | no | |
| Run an ad-hoc script | yes | yes | no | no | yes |
| Open an interactive terminal | yes | yes | where the tenant allows it (MT-68) | no | yes |
| Request a reboot | yes | yes | yes (MT-69) | no | |
| Start a RustDesk session | yes | yes | yes | no | |
| Install or repair RustDesk from the verified installer | yes | yes | yes (MT-69) | no | |
| Approve, decline or hold an update | yes | yes | yes | no | |
| Acknowledge an alert | yes | yes | yes | no | |
| Create, edit or approve a script in the tenant's library | yes | yes | no | no | yes (MT-71) |
| Create, edit or assign a policy | yes | yes | no | no | when it weakens Defender (MT-63) |
| Create or revoke an enrollment token | yes | yes | no | no | to create |
| Revoke a device | yes | yes | no | no | yes (MT-71) |
| Move a device between sites, set its ring or tags | yes | yes | no | no | when it weakens Defender (MT-63) |
| Create, edit or delete a schedule or a triggered remediation (`P2.7`) | yes | yes | no | no | yes (MT-71) |
| Uninstall an agent | yes | yes | no | no | yes |
| Manage sites, tags, alert routes and backup monitors | yes | yes | no | no | for a tag, when it weakens Defender (MT-63) |
| Give or remove a tenant role in this tenant | yes | yes | no | no | yes (MT-71) |
| Change the tenant's settings, signed-script mode included | yes | yes | no | no | when it turns signed-script mode off or technician terminals on (MT-71) |
| **On the platform** | | | | | |
| Create a tenant | yes | no | no | no | |
| Archive a tenant | yes | no | no | no | yes (MT-71) |
| Create, disable or change an operator; make a `super_admin` | yes | no | no | no | yes (MT-71) |
| Edit the global script library and the global policy | yes | no | no | no | for a script (MT-71); for a policy when it weakens Defender (MT-63) |
| Change server settings | yes | no | no | no | for how operators sign in (MT-71) |
| Read the platform audit log, and views across tenants (MT-44) | yes | no | no | no | |
| **Their own account** | | | | | |
| Add or remove their own passkey, change their password or TOTP | yes | yes | yes | yes | yes (MT-71) |

- **MT-68.** A technician may open an interactive terminal only in a tenant whose settings allow it, which they do not by default (D-7: "where allowed").
- **MT-69.** D-7 does not name reboots or the RustDesk installer. This spec treats both as built-in actions of the same kind as an approved library script, so a technician may use them. The owner confirmed that reading on 2026-12-10 (Q-25 in `BUILD.md`).
- **MT-70.** A version of a library script is **approved for technicians** or not, by whoever may edit that library. An edit makes a new version, which is not approved until it is approved. A technician can run only an approved version, and only with parameters of the types the script declares (`P1.4`).
- **MT-71.** D-14 lists five high-risk actions. The table asks for step-up on these as well, because D-14's reason applies to each: without it, a stolen session reaches the same end by a side door ([threat-model.md](threat-model.md#6-what-remains), items 4 and 5).
  - Creating, editing or approving a library script, a tenant's or the global one, and creating, editing or deleting a schedule or a triggered remediation. A script written into a library and then run, or set to run later, is an ad-hoc script by another name.
  - Giving a tenant role, creating or changing an operator, and making a `super_admin`. Each can hand an attacker a second way in that outlives the session.
  - Changing how operators sign in (an identity provider's settings, `P5.4`).
  - Turning signed-script mode off, or technician terminals on, for a tenant.
  - Revoking a device, and archiving a tenant. A revoked machine returns only when someone enrolls it again by hand, so a stolen session could otherwise cut a whole tenant off.
  - Changing one's own passkeys, password or TOTP.

  These add checks and remove none. The owner confirmed them on 2026-12-10 (Q-26 in `BUILD.md`).
- **MT-72.** Every action in the table that changes anything writes an audit event (MT-45, MT-46) in the transaction that makes the change. An action that only reads writes one where D-15 names it (a terminal session, a RustDesk launch) or where it crosses tenants (MT-44).
- **MT-88.** D-7 gives an `auditor` compliance, patch state, inventory and the audit log, and does not give them what a script printed. Job output can hold personal or clinical data (Q-11), so the table keeps it from auditors and gives a technician only the output of jobs a technician could have started. The audit log still shows an auditor that a job ran and the hash of its output. The owner confirmed this on 2026-12-10 (Q-32 in `BUILD.md`).
- **MT-89.** A schedule or a triggered remediation names one version of one library script. It runs with its author's authority: it stops, and the server raises an alert, when its author no longer holds a role that could start that script, or when that version loses its approval.

## 11. What the tests prove

The steps that introduce these paths must prove each applicable rule. Use PostgreSQL 18 as the web role for database checks, with the explicit bypass and maintenance checks below. MT-81 belongs to Phase 2. Each test runs in a database of its own, provisioned and migrated as the host does it, so that schema `app` and the three roles are the real ones ([../schema.md](../schema.md#11-tests-and-development-databases)):

- **MT-73.** For every pair of tenant-owned tables that reference each other, an attempt to link a row of one tenant to a row of another is refused by the database (MT-13). The test walks the catalog for foreign keys, so a table added later is covered or the test fails.
- **MT-74.** Every relation in schema `app` is in the test's list of tenant-owned tables or in its list of platform tables, or the test fails; a platform table has no `tenant_id` column. Every tenant-owned table, and every partition of one (MT-84), has `tenant_id` (`tenants` excepted, MT-8), `UNIQUE (tenant_id, id)` or the key of MT-84, row-level security enabled and exactly the policy of MT-31. `app.current_tenant()` is `STABLE` and not `SECURITY DEFINER` (MT-30). No materialized view exists, and every view has `security_invoker` set (MT-83). All of it is found by walking the catalog, so a table, view or partition added later is covered or the test fails.
- **MT-75.** With no tenant set, and with another tenant set, a `SELECT`, `UPDATE` and `DELETE` on each tenant-owned table sees and changes nothing, an `INSERT` is refused, and an `UPDATE` cannot move a row to another tenant (MT-28, MT-31). The isolation tests are also run as a role that bypasses row-level security, with only the statements' own tenant conditions to hold them, and still pass (MT-27).
- **MT-76.** A connection that ran a `TenantScope` transaction, returned to the pool and was taken again carries no tenant: the next statement on it sees nothing (MT-24, MT-30). The test forces reuse with a pool of one connection, and covers a transaction that was dropped half-way, as a cancelled request leaves it. It also runs one prepared statement six times under one tenant and then under another on the same connection, and the last run sees only the second tenant's rows (MT-30).
- **MT-77.** Each function of section 7 does what its rule says and no more, and has the properties of MT-35, read from the catalog; every `SECURITY DEFINER` function in `app` is one that section 7 lists; the `x_sa_` functions refuse an operator who is not a `super_admin` and leave the audit entry of MT-45; an expired lease is claimed again and handling a pair twice changes nothing (MT-41); an archived tenant is skipped everywhere MT-7 says.
- **MT-78.** The web role cannot `UPDATE`, `DELETE` or `TRUNCATE` either audit table, cannot run DDL, and cannot `SET ROLE` to the owner (MT-20, MT-21).
- **MT-79.** Concurrent writers to one audit chain produce one unbroken chain; a writer that skips the head lock is stopped by the unique constraints; the verifier detects an edited, removed or reordered entry (MT-47, R-10); and an action whose audit entry cannot be written does not happen (MT-46).
- **MT-80.** A test walks the permission table of section 10 as each role, and as an operator of a second tenant who must get `404` for everything (MT-65). For each row marked for step-up it tries no proof, a stale proof and another session's proof, and each is refused (MT-67). For each change assert exactly one success event per required chain (MT-45–47, MT-72, MT-98), including both chains for tenant creation. A refusal leaves no success event. Check separately for mandatory refusal auditing. The table in this document and the table the test walks are the same data, or the test fails.
- **MT-81.** The compiler's tests cover the fold of MT-85 case by case: every merge kind, every lock case, refused values and void locks, a set locked with no contribution, two tags that lock the same setting, provenance (MT-58), and byte-for-byte reproducibility (MT-60, MT-61) under shuffled input order. The server's tests cover every weakening of MT-63 with and without step-up, including a weak policy attached to an empty tag and a value parked under a lock, and every recompilation trigger of MT-62.
- **MT-90.** The schema's own constraints are tested from the catalog and by trying them: every `CHECK` of MT-15 refuses each combination it should; no foreign key cascades or sets null on delete (MT-16); the same public key cannot be enrolled in two tenants (MT-17).

---

## Second pass

Done on 2026-12-10, by the author and by one independent reading that checked every claim about PostgreSQL and tried to break the cascade and the permission table. Rules MT-1 to MT-81 are the first writing; MT-82 to MT-90 were added by this pass.

**Holes closed**

- **A view would have bypassed row-level security,** because PostgreSQL checks a view's tables as the view's owner (MT-83), and **each partition of a partitioned table is a table of its own** that the parent's policy does not cover (MT-84).
- **The volatility of `app.current_tenant()` was left open.** Declared `IMMUTABLE` to please the planner, it would have fixed one request's tenant into a prepared statement used by the next (MT-30, MT-34, and the test in MT-76).
- **Defender could be weakened without step-up** by changing what a device belongs to, by attaching a weak policy to an empty tag, by parking a weak value under a lock, or by two changes that each pass alone (MT-63, and the permission table's rows).
- **The catalog tests checked only the tables and functions on a list,** so one left off the list passed unseen (MT-74, MT-77).
- **A policy inside its limits could compile to a document too large to send** (MT-55, DF-30).
- **No path recompiled every tenant's devices** after a change to the global policy or the built-in values (MT-86, MT-41).
- **The enrollment transaction would have been aborted** by the very unique violation it relied on, before it could write the refusal's audit entry (MT-38).
- **After a crash every device stayed "connected"** in the database (MT-40).
- **The audit chain's "cannot fork" rested on every writer taking a lock.** It now rests on unique constraints the database enforces, with the lock only to avoid collisions (MT-47).

**Made precise**

- The merge is now defined as a fold, so two implementations give the same bytes: which lock holds when two are in force, what becomes of a refused value's lock, how a set is locked with no contribution, and how two tags are ordered (MT-85, MT-52).
- "Not applicable" no longer changes the compiled document, so a machine whose Defender is off still holds the policy it will need (MT-59), and a schema version is `major.minor`, so one new setting strands no agent (MT-61, MT-62).
- Archived tenants (MT-7); how a request names its tenant (MT-26); roles checked on every request (MT-37); operators with roles in several tenants (MT-5, MT-44); naming an operator without probing the list (MT-87).
- The permission table: job output and script text separated from device data (MT-88); schedules (MT-89); approval by script version (MT-70).
- PostgreSQL details: no `ON DELETE SET NULL` (MT-16); the migration tool's own table (MT-19); temporary tables (MT-21); the `LISTEN` connection counts against the role's limit (MT-23); `EXECUTE` revoked where a function is created (MT-35); sweeps commit before work begins (MT-41); foreign keys and unique indexes are checked without regard to row-level security, and why the composite keys make that harmless (MT-82, MT-17).
- Section 11 gained the proofs that were missing: step-up for every marked row, one audit event for each change, the isolation tests run again with row-level security bypassed, and the constraints themselves (MT-75 to MT-81, MT-90).

**Proposed, and confirmed by the owner on 2026-12-10**

- Step-up now also covers revoking a device, archiving a tenant and schedules (MT-71). Like the rest of MT-71 this was Q-26 in `BUILD.md`.
- A technician may reboot a machine and run RustDesk's verified installer (MT-69, Q-25), and an auditor does not read script output (MT-88, Q-32).

---

## Built

`P0.6` built the initial schema and database primitives for sections 1 to 8 on 2026-12-10. Rules MT-92 to MT-94 were added then, in their sections, because the code needed an answer the spec did not give. What else building it settled:

- **Identifiers and time come from the caller (MT-12).** No column generates an `id`, and no function of `ownrmm-db` reads the clock: both are passed in, so every test is deterministic. The sweeps are the exception (MT-93).
- **An archived tenant is read-only in the database, not only in the server (MT-7).** A `TenantScope` that a `super_admin` opens for an archived tenant sets `transaction_read_only` for its transactions, so a write is refused by PostgreSQL itself.
- **The policy needs no scalar subquery (MT-34).** With the policy as MT-31 writes it, PostgreSQL inlines `app.current_tenant()` and, because every statement names its tenant (MT-27), evaluates the policy once for the statement above an index scan. Measured at 10,000 devices and 200,000 jobs; the plans are in [../schema.md](../schema.md#9-query-plans-at-10s-size).
- **The host allows the web role no temporary table (MT-21).** Its provisioning grants the role `CONNECT` on the database and nothing else. A test proves the refusal.
- **Function privileges do not rest on the host's defaults (MT-35).** The host already withholds `EXECUTE` from `PUBLIC` for the owner's functions; the migration revokes it again and grants it to the web role by name, so the Docker Compose kit need not match that default.
- **`x_roll_partitions` builds every name from the clock, for dropping as well as for making (MT-84),** looking back 400 days and 60 months. It keeps one more day and one more month than Q-12 asks, so that a partition is dropped only when all of it is past retention.
- **More is taken from the web role than MT-20 names:** `DELETE` on tenants, their settings and chain heads, on device keys and on script versions; `UPDATE` on stored output; `INSERT` and `DELETE` on the one-row tables. Each is a row that a rule already says is never removed or rewritten. The table is in [../schema.md](../schema.md#1-roles).
- **A cancelled request keeps its connection until its statement ends.** Dropping a transaction rolls it back, but a statement that is running on the server runs on, and the connection is not handed out again until it has finished. The web role's 30-second statement timeout (MT-23) is what bounds that; the test of MT-76 covers it.
- **Measured, and larger than expected:** metrics at 2,500 devices under Q-12's retention are about 23 GB ([../schema.md](../schema.md#8-metrics-and-their-size)). MT-84's key, which carries an `id` beside the natural key, is more than half of it. `P2.6` decides whether to reword MT-84 before it stores a sample.

`P1.2a` built section 10 on 2026-12-10, for the routes that exist. What building it settled:

- **The table in section 10 is read by a test.** `crates/ownrmm-server/src/authz.rs` holds the same rows as data, and `mt_80_the_servers_table_and_the_documents_table_are_the_same_data` reads this file and compares them cell for cell (MT-80). A change to a row is made in both, in one commit. A cell that is neither yes nor no is a condition the server knows by its exact words, so a reworded condition fails the test until the server's copy is reworded too.
- **A refusal for a role is `403 permission_denied`, and for a missing proof `403 step_up_required`.** Only a tenant the operator holds no role in is `404` (MT-65): an operator who holds a role there already knows the tenant exists.
- **Outside a tenant, an operator who is not a `super_admin` is judged by any one of the other three columns.** In every row of the platform's part and of the operator's own account those three cells agree, and a test holds the table to that.
- **A cell that depends on the request fails safe (MT-64).** The handler states what it has established. Until it does, a permission under a condition is refused and a step-up under a condition is demanded.
- **Signing in is a proof (MT-67).** The code that signs a session in is a proof of a second factor made then, by that session, so the five minutes run from sign-in. The owner has not been asked whether a sign-in should count: it is Q-44 in `BUILD.md`, with this as its default.
- **MT-87 as built:** `PUT /api/v1/tenants/{tenant_id}/roles` answers `204` for an address nobody signs in with, byte for byte as for one somebody does, and writes no audit entry for a request that changes nothing (MT-72). A request must say `"role": null` to take a role away; leaving the member out is refused.

## Review amendments · 2026-12-12

**Read independently on 2026-12-13 (`P1.2r`).** What that reading changed is [at the end of this section](#independent-reading--2026-12-13-p12r), and its additions are written into the rules below. The permission table above stays in force, and no cell of it changed. These are additional checks to build, not claims about current routes.

- **MT-95.** *Authority at use (MT-7, MT-37, MT-64 to MT-72).* Acquire locks in a documented common order. Recheck live session, operator, role, target, tenant state, conditional facts and proof age in the transaction that commits a protected change, after all waits. Serialize with revocation. Test a body or lock held across sign-out, disable, demotion, archive and the five-minute boundary. The losing action makes no change. End existing streams and terminals on permission loss, sign-out, expiry or disable, including queued output. A later request cannot refresh an expired session.
  - *The order.* The rule asks for a documented order and gave none. Three points of it follow from rules that exist: the platform's rows about the actor (the operator and the session) come before any row of a tenant; the tenant's row (MT-63, MT-97) comes before an enrollment token (PR-34), a device and a job (PR-147, PR-148), in that order; and the audit chain heads come last, the tenant's before the platform's (MT-47). `P1.2s` writes the whole order here before it writes code, with the rows of roles in it and the order among rows of one kind, and proves that no two paths take two locks in opposite orders.
  - *Locks, not reads.* A recheck that only reads proves nothing about a change that commits a moment later. The committing transaction holds, until it commits, a lock on each row it rechecked that conflicts with the change that would withdraw the authority: a sign-out, disabling the operator, removing or lowering a role, an archive, a revocation.
  - *Signing in is a protected change.* The transaction that creates a session rechecks, under the operator's lock, that the operator is not disabled and that the password hash and the second factor it verified are still the stored ones. Credentials verified before a concurrent change create no session.
  - *Limits deny at equality* (Q-44, Q-45). A proof exactly five minutes old is stale, and a session exactly at its idle or absolute limit has ended. A proof, a session or an expiry dated after the server's clock is refused too, so a clock that steps back extends nothing.
  - *The losing action's answer* is the one the gate would give at that moment: `401` for an ended session, `404` for a tenant with no role, `403` for a role that may not or a missing proof ([Built](#built)). It is never an error of its own.
  - *Renewal.* Only a deliberate action of the operator renews a session's idle time. Polling does not (Q-45), and a stream is bound by both of the session's deadlines.
  - *A changed factor.* Changing or removing any of an operator's sign-in factors ends that operator's other sessions, as changing the password already does (`P1.2a`). The owner has not been asked: it is Q-58 in `BUILD.md`, with this as its default, which adds a check and removes none.
- **MT-96.** *Enforcement matters (MT-63, DF-61).* Equal merged values can weaken protection. Moving from a built-in floor to an explicit equal value can lower a stronger local setting. Require step-up for this transition, for a change of declared server antivirus, for relaxing a lock or enforcement scope, and whenever the comparison cannot exclude weakening. Compare provenance and enforcement, including ignored locks and an empty target. Test a device already stricter than the default. The reading of 2026-12-13 checked this against [defender-baseline.md](defender-baseline.md), DF-61: a value from the `builtin` level is a floor that leaves a stronger local value alone, and the same value set at any other level is held exactly, so it lowers one. Only that direction weakens. Giving a setting back to the `builtin` level at an equal value does not. A change of `server_primary_antivirus` asks in either direction, because each changes what is enforced (DF-60). The words in the permission table's cells do not change: "when it weakens Defender (MT-63)" includes these cases.
- **MT-97.** *Archive (MT-7, PR-110, PR-144).* Serialize with enrollment, claims, sweeps and policy edits. In one transaction revoke every token and device, end unfinished jobs and erase their sealed values, stop pending sends and record the archive and its effects. Close live channels and streams at commit. Recheck a lease taken before archive. Test an enrollment with a lookup that predates archive. Preserve audit chains and read-only access. Prove Q-11 expiry even for archived tenants via an explicitly specified maintenance path, without granting the web role an archive write.
  - *What the jobs and channels become.* The jobs end as `revoked` (PR-139), and each live channel closes with `4403` (PR-110). After the archive a device's handshake still ends in `4403`, because the device lookup does not skip an archived tenant (MT-7, MT-39).
  - *The record.* The archive writes one entry in the tenant's chain, which counts the tokens, devices and jobs it ended and does not list them (an entry is at most 65,536 bytes, MT-91), and one in the platform's chain (MT-45), with the tenant's head locked first (MT-47).
  - *The lease.* A `TenantScope` made from a sweep's key (MT-26) for a tenant that has since been archived is refused. That refusal is the recheck.
  - *The maintenance path* is a function of section 7 that deletes expired output and nothing else. The step that builds it adds it to that section first (MT-36, `P1.4b`).
  - *A restore* to before the archive undoes it, as it undoes any revocation ([threat-model.md](threat-model.md#6-what-remains), item 12).
- **MT-98.** *Permission proofs (MT-80).* A route-table walk with an invalid body proves only the gate. Add valid request fixtures for each conditional outcome, named resource, role and applicable proof case. Assert status, changes and exact chain deltas. For tenant creation verify one entry per required chain. A refused change creates no success event. Also check the distinct mandatory failure records in MT-45, PR-125 and PR-127. Hold open routes to an exact method/path allowlist and test each one's own authentication protocol. A request that is allowed and changes nothing leaves no entry (MT-72; MT-87 as built), and the walk asserts that too.

### Independent reading · 2026-12-13 (`P1.2r`)

Done by a reader who did not write the amendments, together with the readings of [protocol.md](protocol.md#independent-reading--2026-12-13-p12r) and [threat-model.md](threat-model.md#independent-reading--2026-12-13-p12r). The cases that reach this document are a race on a credential, cancellation by archive or revocation, a server restart, a clock that changes, and a restore. MT-95 to MT-98 keep their numbers and their first sentences; what the reading added is written into each. The earlier rules it changed are MT-7, MT-39 and MT-42. No cell of the permission table changed.

**Holes closed**

- **An archived tenant's device was told nothing.** MT-7 had the device lookup skip an archived tenant, so the handshake of a revoked device ended in `4401`, as for a device that never existed, although PR-49 and PR-111 promise `4403` for as long as the record exists. An agent that was offline during the archive would have gone on trying at PR-107's 15-minute ceiling for ever and, never having been told it was revoked, could not have enrolled in another tenant (PR-133, MT-6). The lookup no longer skips (MT-7, MT-39, MT-97). `app.x_device_tenant` was built with the skip (`P0.6`); `P1.3f` changes it in a new migration, with `docs/schema.md`.
- **A recheck by reading alone does not serialize.** Under Read Committed, PostgreSQL's default, a `SELECT` without a locking clause sees only what was committed before it began (PostgreSQL 18 documentation, section 13.2.1, read 2026-12-13), so a disabling that commits just after the recheck would not have stopped the action. MT-95 now asks for locks that conflict with the withdrawal.
- **Signing in was outside "authority at use".** A password verified before a concurrent change could have created a session after it (MT-95).
- **The device's four slots were bounded for one claim only** (MT-42, PR-145). `TenantTx::claim_queued_jobs` was built to MT-42 as it stood; `P1.4c` changes it.
- **"A documented common order" was not documented.** The points that existing rules fix are now stated, and `P1.2s` owes the rest before it writes code (MT-95).

**Made precise**

- Limits deny at equality and when a time is ahead of the server's clock; what the losing action answers; what renews a session (MT-95).
- Which direction between a built-in floor and an explicit equal value weakens, checked against DF-61 (MT-96).
- What an archive does to jobs and channels, how many audit entries it writes, how a lease is rechecked, and where the maintenance path is specified (MT-97).
- A request that changes nothing leaves no entry (MT-98).

**Left to the step that builds it**

- `P1.2s`: the whole lock order, and which requests count as a deliberate action for renewal (with `P1.8`).
- `P1.2k`: ending an operator's other sessions when any sign-in factor changes or is removed, if the owner confirms the default (Q-58).
- `P1.4b`: the retention function for archived tenants, in section 7. `P1.4e`: the reconcile of PR-145 as one statement for each tenant, or a function in section 7 if measurement asks for one.

## Operator accounts · 2026-12-13 (`P1.2c`)

How operators are created, changed, set up and recovered, how a passkey is registered and used, and what the server checks in a WebAuthn response are specified in [operator-accounts.md](operator-accounts.md), whose rules are `OA-n`. Those rules await an independent reading, and nothing is built from them yet. No rule and no cell of this document changed. Where the two documents meet:

- **MT-10.** The setup tokens and the ceremonies are two new platform tables. `P1.2d` adds them to MT-10 in the commit that creates them (OA-78).
- **MT-67.** What a WebAuthn proof is, and how it is bound to its session, is OA-43 and section 6 of that document.
- **MT-71.** "Creating or changing an operator" includes issuing a setup token, which is also how an operator who has lost every factor is recovered (OA-26, OA-33). "Changing one's own passkeys, password or TOTP" is its section 4.
- **MT-95.** The order of the locks on the rows it adds is proposed in OA-77, for `P1.2s` to place in the whole order. A changed factor ends the operator's other sessions (OA-40, Q-58).
- **MT-98.** The exact list of open routes, with what authenticates each, is OA-70.
- **Section 10.** One row is proposed and is not in force: "See operators and which sign-in methods each has" (OA-76). It enters the table above and `authz.rs` in one commit, with the routes that need it (`P1.2o`).
