# Build history

> **Agents: do not read this file.** It is the record of finished work, kept so that
> [BUILD.md](../BUILD.md) can stay short. Nothing in it is needed to do the work: what is
> still to do is in `BUILD.md`, and every rule or lesson that still applies is in
> [AGENTS.md](../AGENTS.md) and the other files in `docs/`. Open it only when the owner asks
> about the history, or to follow a link that points here, and then search it (`grep`)
> instead of reading it through.

How it is kept: when a session's entry leaves `BUILD.md`'s handoff log, or a finished step or
phase leaves `BUILD.md`, paste it under the marker below, newest first, under a heading that
says when and what, without reading the rest of this file. Preserve the text verbatim. Commit
the move together with the change to `BUILD.md`.

<!-- Paste below this line, newest first. -->

## Handoff moved from `BUILD.md` on 2026-12-13 (after the plan that followed `P1.2d`)

**2026-12-13 · `P1.2w` done: one operator's changes run one at a time (Q-79).**

- In three stages. The worker rewrote MT-95 and OA-77; a session the coordinator started read the rewrite and wrote its corrections into the rules; the worker then built it. Every change, and a sign-in, now takes its operator's row and its session's row exclusively. A sign-out and a disabling wait for the changes that asked before them, and the later ones are answered `401`. `PlatformTx::lock_actor_and` takes a second operator's row before the session's, for `P1.2o`, and `create_operator` works after the actor's rows, whichever identifier is the lower.
- Two findings changed the plan. PostgreSQL keeps a row's queue only among requests that are already waiting: one that arrives as the row changes hands takes it first, and the one passed keeps its place. And a change that waits holds a connection, so one operator's queue can hold the pool: measured through the server, a read by another operator and a sign-out were each `503` after 10.0 seconds. The step's second and third criteria were reworded to what can be asserted on every run, the order for requests seen waiting, and the second gained the full-pool test. That is a criterion that proved wrong, not a lower bar.
- Three questions are with the owner, each with a default the server is built to: Q-81 (a stricter order), Q-82 (a shorter wait under an operator's row) and Q-83 (a turn inside the server before a change takes a connection), which is decided before `P1.2o` starts. Notes are under `P1.2d`, `P1.2o`, `P1.2i`, `P1.4f`, `P1.6b` and `P2.7`.
- A test database's web role has twelve connections, as the host's has. A test that parks `n` changes needs a server pool of `n + 2` inside that number, or a pool reports no connection after ten seconds (`AGENTS.md`, section 9).
- **Evidence** (owner's Mac, PostgreSQL 18.7, load 2.4 to 3.5): the new socket test failed against `957f66f` with the later changes answered `201` ahead of the sign-out, and passes now; `cargo test --workspace` with the database required (ownrmm-db 58, ownrmm-server 111, none skipped), clippy, `check-workspace.sh`, `sqlx-prepare.sh --check`, the Windows type-check and `pnpm e2e:server` in Chromium passed. CI run `49148643629` for `28f1088`: passed in every job that started. The Rust gate (Linux), with the database required, passed `ownrmm-db` 58 and `ownrmm-server` 104 and 7; the Windows and macOS gates and both agent builds passed; "Console against a real server" passed 70 and skipped 5 in five projects, with 15 lines `ran`. **Next:** `P1.2d`, `P1.3a` and `P1.4a` on Track P, one at a time; Q-83 before `P1.2o`.

## Handoff moved from `BUILD.md` on 2026-12-13 (after `P1.2d`)

**2026-12-13 · `P1.8e` done: CI runs the console's real-server tests, and a skipped one fails the job.**

- A new job, "Console against a real server", starts when the filter says `rust` or `web`. It has the pinned Rust toolchain, Node, pnpm, the Rust gate's PostgreSQL image on the same line, sqlx-cli and the browsers, builds the server and the console from the commit, and runs `pnpm e2e:server` in all five projects. No secret, no new action, no new image.
- A skipped test is a pass to Playwright, so the tests that need a server now carry `@server`, and a small reporter fails a run that sets `OWNRMM_E2E_STACK_REQUIRED=1` unless each ran and passed in each project. A run without a server fails if it skips an untagged test for want of one, so the tag cannot be forgotten.
- The check of the test database's version moved from the workflow into `scripts/ci-postgres-version.sh`, with a test: two jobs name the image now, and it fails if their lines differ. The filter's test learned that a job can start on either of two areas.
- The filter's wrong base of 2026-12-13 was looked into and not reproduced: GitHub's list of passing runs was one run behind, once in 18. A stale answer starts more jobs, never fewer, and a test now says so. One measurement showed the filtered list trailing the unfiltered one by seconds (Q-80, default: no change).
- **Evidence** (owner's Mac, PostgreSQL 18.7, load 3.3 to 3.7): `pnpm e2e:server` passed 70 and skipped 5 in five projects with 15 lines `ran`; three runs that must fail did; 90 filter cases, 51 workflow cases, 12 version-check cases, 75 Vitest tests. CI run `49139783560` (`ubuntu-26.04`) passed in every job: the new one took 3.5 minutes, listed 15 lines `ran`, and both WebKit projects kept the `Secure`, `__Host-` cookie. **Next:** `P1.2w`, `P1.2d`, `P1.3a` and `P1.4a` on Track P, one at a time; `P1.5a` on Tracks A and O.

## 2026-12-13 · `P1.2d` finished (Phase 1 · The core slice)

- [x] **P1.2d · Persist ceremonies** · Track P, D · Depends on: P1.2c (closed), P1.2v (closed)
  - Spec: TM-22 to TM-25; MT-64 to MT-80, MT-95, MT-98; OA-10 to OA-19, OA-25 to OA-28, OA-71, OA-78; [security](docs/security.md). Touches: platform migrations, passkeys, setup.
  - [x] A test makes two consumers race to use the same challenge, which is bounded, and the same setup-token digest. Exactly one of them can commit. An expired or replaced token fails. Each stored ceremony is bound to the browser, the action, the account where it is known and the session where there is one. No secret is stored in cleartext.
  - Note (from `P1.2c`): the wire types of OA-71 are not in `api.rs`. Add them here, for every later step of the family, because those steps hold Track S alone and `api.rs` is Track P's; regenerate `types.ts` and reserve Track W for it. `credential` is a JSON object that the type does not look inside (OA-46). OA-78 lists the two tables, the two columns, the functions and the tests.
  - Note (from `P1.2v`): consuming is one statement that finds the ceremony by its purpose, lifetime and binding (OA-14). The cleanup takes ceremonies that are no longer open, consumed ones included (OA-16). A pending seed is sealed again for the operator's row when its ceremony completes (OA-18). A setup token's issue time is compared (OA-27). Storing a passkey judges OA-67 again under the operator's row lock, with a race test (OA-68). `algorithm` is the text `ES256` or `RS256`, the registration type lets the four `toJSON()` copies hold any JSON value, and `authenticatorAttachment` is optional text (OA-46, OA-61, OA-71). The fixtures are 207 cases.
  - Note (from `P1.2s`): MT-95's list gives a setup token place 4, a ceremony place 5 and the passkey rows place 6, before the password and TOTP rows. Each gets a `Place` in `crates/ownrmm-db/src/authority.rs` with the first statement that locks its row, and that statement notes it in the transaction's `Held` first. A change to a factor holds the operator's row exclusively (`guard_operator`), and sessions are ended before factors are changed. The expiry of a ceremony and of a setup token is judged against the clock read after the last lock (MT-95, "Before the commit").
  - Note (from `P1.2m`): the cleanup of ceremonies, and the removal of the oldest for a bound (OA-16), take their rows with `SKIP LOCKED` and wait for none: nothing above a ceremony serializes them (MT-95, "Rows of one kind"). A setup token and a ceremony are locked `FOR NO KEY UPDATE` if anything points at them. A setup request finds its operator by the token's hash, locks the operator, then the token, and reads the token again. The comments on `authority::Place` still number the places as they were before places 7 and 13 were added: renumber them with the places this step adds.
  - Note (from `P1.2w`): a setup request takes its operator's row exclusively, with or without a factor to store, and a setup token that does not read good before the locks takes no operator's row: it is refused from the first lookup, with the entry OA-28 asks for (MT-95, OA-77; the reading's correction 8). `Held` lets a password row and a seed row for an operator the transaction inserted through without a turn (`authority.rs`, `made`): add the setup token's and the passkey's places there with their `Place`. `Place::OperatorAddress` sits between the last row and the heads: count it when the comments are renumbered.
  - Note (what was built, 2026-12-13): migration `0004_ceremonies.sql` (`operator_setup_tokens`, `ceremonies`, a passkey's two backup flags, and `UNIQUE (id, operator_id)` on `sessions` for a ceremony's foreign key); the functions OA-78 names, in `crates/ownrmm-db/src/platform/`; three new places in `authority::Place` and one for a `sign_in` ceremony, which is taken before everything; `SealedPlace::CeremonyPendingSeed`; and the request and answer types of OA-71 in `api.rs`, with `types.ts` regenerated. OA-16, OA-28 and OA-78 were made more exact first, and MT-10 and three paragraphs of MT-95 say what the database layer now keeps; each change is listed at the end of its spec. No dependency was added.
  - Evidence: `118d508` (owner's Mac, PostgreSQL 18.7, load 2.7 to 4.0): `cargo test --workspace` passed with the database required and none skipped (`ownrmm-db` 71, twelve of them new in `tests/ceremonies.rs`; `ownrmm-proto` 44, 25 and 2; `ownrmm-server` 104 and 7). With `consumed_at IS NULL`, the browser's hash or the expiry taken out of the consuming statement, the race test or the binding test fails. Clippy, `check-workspace.sh`, `sqlx-prepare.sh --check`, the Windows type-check, the three fixture checks (207 cases), `pnpm check`, `lint`, `test` (75) and `build`, and `pnpm e2e` and `pnpm e2e:server` in Chromium passed.
  - CI: run `49155348378` for `118d508` passed in every job that started: the Rust gate (Linux), with the database required, passed `ownrmm-db` 71 and `ownrmm-server` 104 and 7; the Windows and macOS gates and both agent builds passed; the web gate passed; "Console against a real server" passed 70 and skipped 5 in five projects, with 15 lines `ran`.

## Handoff moved from `BUILD.md` on 2026-12-13 (after the owner's answer to Q-83)

**2026-12-13 · `P1.2m` done: MT-95's lock order was read by a session of its own (prose only).**

- A session that neither wrote MT-95 nor was started by its author read the lock order against the code and the schema. Every case of the step holds: a request held past a limit, at a limit, or across a withdrawal is refused or seen, and nothing commits without authority.
- Nine corrections are in MT-95, OA-7 and OA-77, listed at the end of each spec. Those that change code are noted under their steps: a new operator's row goes in after the actor's rows (`create_operator` is refused there today), an address is changed last, issuing a setup token holds the operator's row, ceremonies are cleaned up with `SKIP LOCKED`, an archive takes devices in the flush's order, a change of the global policy takes place 1, and no lock is `FOR UPDATE` on a row that is pointed at.
- The bound behind Q-78 did not hold: the limit is 600 a minute for an address, not ten a second, and counts neither many addresses nor a tenant's devices. A stolen session used from many addresses can hold off its own sign-out and its operator's disabling for up to twelve hours. Q-79 put that to the owner, who decided the same day: every change takes its own operator's row exclusively, so a withdrawal waits only for the changes that came before it. `docs/security.md`, section 10, says what holds until that is built.
- The plan changed for it. `P1.2w` is added (Tracks P, D and S; the letter was free in a family whose IDs are not in order): it rewrites MT-95 and OA-77 first, then the modes in `access.rs`, `signin.rs` and the database layer. `P1.2o` waits for it, and it takes the `create_operator` finding, because it holds Track D and `P1.2o` does not. The answer came after the first commit was pushed, so it is a second commit, and nothing was amended.
- **Evidence** (owner's Mac, PostgreSQL 18.7, load 2.4 to 4.7): four connections showed sharers passing a waiting exclusive request and exclusive requests waiting in order; `cargo test -p ownrmm-server` passed 108 tests, the database required and none skipped. **Next:** `P1.8e` lands in this wave; then `P1.2w`, `P1.2d`, `P1.3a` and `P1.4a`, one at a time on Track P.

## 2026-12-13 · `P1.2w` finished (Phase 1 · The core slice)

- [x] **P1.2w · Queue a withdrawal behind the changes that came before it** · Track P, D, S · Depends on: P1.2m (closed)
  - Spec: [review rule](AGENTS.md#8-conventions-and-invariants); TM-22 to TM-25, TM-51; MT-64 to MT-80, MT-95, MT-98; OA-77; Q-78, Q-79; [security](docs/security.md), [schema](docs/schema.md). Touches: the tenancy and operator-account specs, authority, platform, access, signin, and their tests.
  - [x] MT-95 and OA-77 are rewritten first. Every change, and a sign-in, takes its actor's operator row exclusively, and place 2 of the list has no sharer. The rule says what that means for a sign-out, a step-up, a renewal and the session's row, and that the tenant's row stays shared, with Q-78's answer for an archive and a change of role. Someone who did not write the rewrite reads it before any code, and the corrections are listed in the spec's last section.
  - [x] A test on real sockets fails against the server as it is. A sign-out, and then a disabling, is asked for while a change of that operator is held in its transaction and more changes of that operator arrive, from more than one address, each seen waiting before the next is sent and no more of them than the pool's size less two. Before the change the later changes pass the withdrawal, and it waits for them. After it the withdrawal commits once the changes that came before it have ended, the later ones wait for it and are answered as the gate would answer them then (`401`), and the test counts that none of those that were waiting behind it committed ahead of it. It asserts nothing about a change that arrives while the row changes hands, and no order among those that waited behind the disabling, which changes the operator's row (MT-95). A second test shows what a read by another operator and a sign-out are answered while one operator's changes fill the pool (Q-83).
  - [x] Two changes by one operator run one after the other and both commit. A change, a sign-in and a withdrawal of one operator that are each seen waiting for the row, behind a transaction that only locked it, end in the order in which they asked for it. No test meets `ErrorKind::LockOrder` on a path the server takes. The `P1.2s` tests that assumed the shared mode are reworked to the new one, not removed and not weakened: each still fails against a server without the check it proves.
  - [x] `PlatformTx::create_operator` succeeds after the actor's rows are locked, whichever of the two identifiers is the lower, and a test in `ownrmm-db` proves both orders. The address, not the new row, has its turn in `Held` (MT-95, "An insert that can meet another").
  - [x] `docs/security.md` (sections 10 and 14), `docs/schema.md` ("Row locks and their order") and `AGENTS.md` (sections 8 and 9) say what the code does now, and `./scripts/sqlx-prepare.sh --check` passes.
  - Note (from the owner, 2026-12-13): Q-79, "Yes, exclusive". The bound Q-78 rested on did not hold (`P1.2m`): a session used from many addresses could hold off its own sign-out and its operator's disabling until it expired.
  - Note (from `P1.2m`): measured on PostgreSQL 18.7 with four connections: sharers pass a waiting exclusive request, and exclusive requests for one row wait in the order they came. This step rests on that order, so its test shows it through the server and does not assume it. A failed sign-in holds the row as well, once its password is hashed; the account's limit of ten in fifteen minutes bounds that. `create_operator` notes the new row at place 2 by its identifier today, so it is refused once the actor's session is held, and before that whenever the new identifier is the lower: this step holds Track D, which `P1.2o` does not, so the change is made here. With every operator's row exclusive, a request that begins a ceremony while it holds one must never wait for a `sign_in` ceremony: the cleanup with `SKIP LOCKED` (the note under `P1.2d`) keeps OA-77's exception true, whichever of the two steps lands first. One operator's long change now holds up that operator's other changes: say so in the spec and in `docs/security.md`, section 10.
  - Note (reworded, 2026-12-13): the second and third criteria said that none of the later changes commits ahead of the withdrawal, and that requests which arrive together end in the order they asked. The rewrite measured that PostgreSQL keeps a row's queue only among requests that are already waiting, and the reading found that the queue belongs to one version of the row and that each waiting change holds a connection. Both criteria now say what can be asserted on every run: the order for requests seen waiting behind a holder that only locked the row, at most the pool's size less two of them. The second gained the full-pool test.
  - Evidence: `28f1088` (owner's Mac, PostgreSQL 18.7, load 2.4 to 3.5): against `957f66f` the new socket test failed, with the three later changes answered `201` ahead of the sign-out; built, it passes, and with the shared mode put back three `ownrmm-db` tests fail. `cargo test --workspace` passed with the database required (ownrmm-db 58, ownrmm-server 111, none skipped), with clippy, `check-workspace.sh`, `sqlx-prepare.sh --check`, the Windows type-check and `pnpm e2e:server` in Chromium. With a pool of four held by one operator's changes, another operator's read and that operator's own sign-out were each `503` after 10.0 seconds.
  - CI: run `49148643629` for `28f1088`: passed in every job that started. The Rust gate (Linux), with the database required, passed `ownrmm-db` 58 and `ownrmm-server` 104 and 7; the Windows and macOS gates and both agent builds passed; "Console against a real server" passed 70 and skipped 5 in five projects, with 15 lines `ran`.

## Handoff moved from `BUILD.md` on 2026-12-13 (after `P1.2w` was built)

**2026-12-13 · The owner's decisions on every open question (prose only).**

- The owner was asked about everything still open and answered it all. Q-42 and Q-55 to Q-78 are decided, each as the default it was built on, so no code changes; the rows, the notes under the steps, the three specs, `deploy/README.md` and `AGENTS.md` section 10 now say decided where they said default. Q-54 waits until before `P15.2`.
- Two choices the host preflight left: the sealing keys live in one root-only file outside `/etc` that the unit loads, with the recovery copy off the host (Q-48, `P1.9b` names the path); and the host's Caddy gets `caddy-dns/cloudflare` through its own `caddy-build` (Q-35). The owner approved that one rebuild, and `P1.9d` still shows the command and the tool's check of every site before it runs it.
- The plan changed in two places, both at the owner's word. `P1.2m` is added: a separate session reads MT-95's lock order, because `P1.2s`'s reader was started by the session that wrote the rule, and `P1.2o` waits for it. `P1.8e` (the real-server browser tests in CI) is taken early, and `P1.8b` waits for it (Q-70).
- Also decided: `p256` with `rsa` verifies passkey signatures, over `ring` (pinned by one dependency commit before the first verifier, the note under `P1.2i`); the workflow check keeps refusing a step that runs `docker`, `podman` or `nerdctl` itself (`P1.2p`); and the status colours of `/style` stay as `P1.8a` chose them (Q-72).
- **Next:** `P1.2m`, `P1.2d`, `P1.3a` and `P1.4a` on Track P, one at a time; `P1.8e` on Track O; `P1.5a` on Tracks A and O.

## 2026-12-13 · `P1.8e` finished (Phase 1 · The core slice)

- [x] **P1.8e · Run the console's real-server tests in CI** · Track O · Depends on: P1.8a (closed)
  - Spec: TM-22, TM-27, TM-43, TM-48; [CI](AGENTS.md#ci). Files: `.github/workflows/ci.yml`, `scripts/{ci-filter,test-ci-filter,check-workflows}.sh`.
  - [x] A CI job with the pinned Rust toolchain, the PostgreSQL service pinned as the Rust gate's is, sqlx-cli, Node, pnpm and the browsers runs `pnpm e2e:server` in all five projects whenever the filter says `rust` or `web`. Its log shows every test that needs a server ran in every project, and the job fails if one was skipped.
  - [x] WebKit on the runner keeps the `Secure`, `__Host-` cookie over the run's TLS origin, or what it does instead is recorded and the test says why.
  - [x] The job has a row in `AGENTS.md`, section 7, a rule in `scripts/ci-filter.sh` with its case, and passes `scripts/check-workflows.sh` with no secret.
  - Evidence: `2520d55`. CI run `49139783560` on `ubuntu-26.04`: "Console against a real server" passed in 3.5 minutes with 70 passed and 5 skipped (the test that needs no server, once a project); its log lists 15 lines `ran`, three in each of the five projects, none after a retry; and both WebKit projects (WebKit 27.2, Playwright's build 2388) kept the `Secure`, `__Host-` cookie over the run's TLS origin and sent it back. On the owner's Mac (PostgreSQL 18.7, load 3.3 to 3.7) the same command passed 70, and a run without a server, a run of one project and a skip without the tag each failed; 90 filter cases, 51 workflow cases, 12 cases of the new version check and 75 Vitest tests pass.
  - Note (from the owner, 2026-12-13, Q-70): take this step early, before `P1.8b` builds the sign-in pages. `P1.8b` now waits for it.
  - Note (from `P1.8a`): added because the web job has no Rust toolchain or database, so CI skips the three real-server tests in each project by name (Q-70). `web/scripts/serve-stack.js` needs `OWNRMM_TEST_DATABASE_URL`, `cargo`, `psql` and sqlx-cli (`scripts/ci-install-sqlx-cli.sh`), and builds the server itself.
  - Note (from `P1.8e`, the filter's base on 2026-12-13): looked into, and not reproduced. The push of `5e63bdd` was compared with `96b1677` because `gh run list --status success --limit 1`, one request to GitHub, named that commit 245 seconds after the run for `2c0692c` had passed with every job finished. Of the 18 runs read, the other 17 were handed the right commit, as soon as 28 seconds after it passed. Nothing in the repository decides that answer, so no test here can fail on it; a test now holds that an answer one run behind starts more jobs and never fewer. Measured once, on run `49138762553`: two seconds after it finished the unfiltered list named it and the filtered list did not, and six seconds later both did. The filtered list can trail, there by seconds; four minutes is not explained (Q-80).

## Handoff moved from `BUILD.md` on 2026-12-13 (after `P1.8e` was built)

**2026-12-13 · `P1.2s` done: a request is judged again where it commits, after every wait.**

- MT-95 now holds the order of every row lock (fifteen places, shared and exclusive), when authority is judged (at the gate, under the locks, and against the clock after the last lock), and how a session is renewed. A fresh-context reader that did not write it read it before any code and found eleven things, among them two contradictions; all are in the rule, and the reading is recorded in the spec's last section.
- The server (`access.rs`, `session.rs`) and the database layer (`authority.rs`): a handler asks for its transaction, which locks the operator, the session, the tenant and the role, reads them again and the clock after them, and judges the limits once more before it commits. A sign-in rechecks the operator and the hash it verified. A read runs on one snapshot. `ownrmm-db` refuses a lock out of order before it sends it. No migration, no wire type and no dependency changed.
- Behaviour an operator would see: a session ends at exactly 60 minutes idle and 12 hours; a `GET` never renews one, and `POST /api/v1/session/activity` is the eleventh route, for a console to send when its operator acts (Q-77). A wait the database ends is `503`. A withdrawal can be made to wait by the changes it would stop, within bounds (Q-78).
- Found on the way: sqlx's macros refuse `concat!` (the manual said otherwise); a test database's web role has the host's 30-second limits; PostgreSQL lets a new shared lock pass a waiting exclusive one. All three are in `AGENTS.md`, section 9. Notes are under `P1.2d`, `P1.2o`, `P1.2k`, `P1.3b`, `P1.3c`, `P1.3f`, `P1.4c`, `P1.4f`, `P1.8b` and `P2.5a`.
- **Evidence** (owner's Mac, PostgreSQL 18.7, load 2.3 to 4.7, database required): the ten new socket tests failed against the unchanged server and pass now; the Rust gate passed with 240 tests and none skipped; `pnpm e2e:server --project chromium` passed 14. CI run `49131462487` passed on Linux, Windows and macOS; the database tests run on Linux alone. **Next:** `P1.2d` (Tracks P and D), then `P1.2o`.

## 2026-12-13 · `P1.2m` finished (Phase 1 · The core slice)

- [x] **P1.2m · Read the authority lock order** · Track P · Depends on: P1.2s (closed)
  - Spec: [review rule](AGENTS.md#8-conventions-and-invariants); MT-95, OA-77. Files: [tenancy](docs/spec/multi-tenancy.md), [operator accounts](docs/spec/operator-accounts.md).
  - [x] A reader in a session of its own, who neither wrote MT-95's lock order nor was started by the session that did, reads the rule as `P1.2s` left it and follows its cases through it: a request held past the step-up proof, the idle limit and the session limit while a password rotates, the operator is demoted or disabled, or signs out; a request at exactly a limit; and a clock ahead of the server's. The reader starts with the four parts that no second reader has walked: the paragraph on foreign keys under "The modes", with its exception for the e-mail address, which was rewritten after the first reading; places 7 and 13 of the order, which were added after it; the bound on how long a withdrawal can be made to wait, which rests on reasoning from the rate limit and not on a test; and places 10 to 12 with the presence flush, which no code takes yet. Corrections are written into the rule and listed in the spec's last section. A correction that changes what the code must do is listed there as follow-up for the step that owns the code.
  - Note (from the owner, 2026-12-13): `P1.2s` had MT-95 read before its code by a fresh-context reader that the authoring session itself started. The owner asked for a reading by a separate session as well, as `P1.2r` and `P1.2v` were. `P1.2o` waits for it.
  - Evidence: the commit "Read the authority lock order a second time (P1.2m)", 2026-12-13 (prose in three documents): a session the coordinator started read MT-95 against the code and the schema, found that every listed case holds, and wrote nine corrections into MT-95, OA-7 and OA-77, listed at the end of each spec. On the owner's Mac (PostgreSQL 18.7, load 2.4 to 4.7) four connections showed that sharers pass a waiting exclusive request and that exclusive requests wait in order, and `cargo test -p ownrmm-server` passed 108 tests with the database required and none skipped; Q-79 is open with the owner.

## Handoff moved from `BUILD.md` on 2026-12-13 (after `P1.2m`)

**2026-12-13 · `P1.9a` done: the cluster's limits are read, and the host preflight is closed (prose only).**

- One query as root read what was left: `max_connections` is 100 with 3 reserved, and twelve login roles have limits that add up to 144. OwnRMM takes at most 12 of the 97 in service and never more than 24. The room is there and nothing reserves it, so `P1.9d` counts the real connections ([deploy/README.md](deploy/README.md#database)).
- The owner said on 2026-12-13 that an agent runs a root command on the host over `ssh root@ubuntu-vm`. It changes who types a command and no approval: every owner gate stands, and the deploy lock and the host's own tools are still used (`AGENTS.md`, section 10; Q-7).
- `P1.9a` is in the history and marked closed under `P1.9b`. Q-48 (before `P1.9b`) and Q-35 (before `P1.9d`) still wait for the owner.
- **Evidence** (owner's Mac): shellcheck, actionlint and the workflow check pass, with 83 filter cases and 51 workflow cases. The filter started the ops job alone for `f159c7d`. **Next:** `P1.2s` as a single worker (Tracks P, D and S).

## Handoff moved from `BUILD.md` on 2026-12-13 (after the owner's decisions)

**2026-12-13 · `P1.9a` in part: the host is read, and one fact is left that needs root (one new file and prose only).**

- Nothing on the host changed. [deploy/README.md](deploy/README.md) begins the server's runbook with what its deploy can rely on: the contract's paths, ports 4341 and 4342, 248 GB free, Caddy's build and defaults, the database tool's limits and what the backup takes.
- Two findings stop later steps for the owner. The host's Caddy has no Cloudflare DNS module (Q-35, before `P1.9d`). The contract's configuration directory is backed up beside the database, where the sealing keys may not be (Q-48, before `P1.9b`). The blockers are recorded privately.
- No agent can be given a pin on this instance: Caddy makes a new key at every renewal (Q-75). Caddy keeps an idle connection to an upstream for 2 minutes by default, so the server's fragment sets its own transport. Q-73 to Q-76 are new defaults, and notes are under `P1.9b`, `P1.9c`, `P1.9d` and `P1.9`.
- Left open: the cluster's `max_connections`. `sudo` asks for a password on the host, so that read, and every root step of a deploy, is the owner's to run. A note under `P1.8e` records that the path filter compared a push with an older commit than the last passing run.
- **Evidence** (owner's Mac): shellcheck, actionlint and the workflow check pass, with 83 filter cases and 51 workflow cases. **Next:** `P1.2s` as a single worker (Tracks P, D and S); `P1.2d`, `P1.3a` and `P1.4a` are ready on Track P, one at a time.

## 2026-12-13 · `P1.2s` finished (Phase 1 · The core slice)

- [x] **P1.2s · Close authority races** · Track P, D, S · Depends on: P1.2t (closed), P1.2r (closed)
  - Spec: TM-22 to TM-25, TM-51; MT-64 to MT-80, MT-95, MT-98; [security](docs/security.md). Touches: authz, access, session, account, signin, platform.
  - [x] First write tests that hold a request body, or a transaction lock, past each limit: the five-minute step-up proof, the 60-minute idle limit and the 12-hour session limit. While each is held, another request rotates the password, demotes the operator, disables the operator or signs out. The tests prove that a request at exactly a limit is denied, that a password verified before a concurrent change cannot create a session, and that a late update of the last-activity time cannot revive an expired session. The server rechecks authority after every wait (MT-95). A test shows that polling alone never renews a session (Q-45).
  - Note (from `P1.2r`): MT-95 asked for a documented lock order and gave none. The reading fixed three points of it; write the whole order into MT-95 before any code, with the rows of roles in it. MT-95 now also asks for locks that conflict with the withdrawal (a read alone does not serialize under Read Committed), treats signing in as a protected change, denies at equality and when a time is ahead of the server's clock, and says the losing action answers as the gate would.
  - Note (from `P1.2v`): OA-77's order has one exception that MT-95 must carry: a `sign_in` ceremony is locked before its operator, who is not known until the response is read. No other transaction holds an operator's row and waits for such a ceremony.
  - Evidence: the commit "Judge authority again where a request commits (P1.2s)", 2026-12-13. MT-95 holds the lock order (fifteen places) and the three judgements, and a fresh-context reader that did not write it read it before any code: eleven findings, all written into the rule and listed in the spec's last section. On the owner's Mac (PostgreSQL 18.7, load 2.3 to 4.7): the ten socket tests of `tests/authority.rs` all failed against the unchanged server and pass now, with an eleventh for reads; the Rust gate passed with 240 tests, the database required and none skipped (`ownrmm-db` 54, `ownrmm-server` 108); three copies of the new tests at once, three times, passed; `pnpm e2e:server --project chromium` passed 14 against the changed server.
  - CI: CI run `49131462487` for `cd92cc1` passed: the Rust gate on Linux (240 tests, the database required and none skipped), on Windows and on macOS (where the 24 tests of `ownrmm-server` and the 36 of `ownrmm-db` that need a database skip, as designed), and both Windows agent builds; the filter started no ops or web job.

## Handoff moved from `BUILD.md` on 2026-12-13 (after `P1.2s` landed)

**2026-12-13 · `P1.8a` done: the console has its design kit, and one local origin serves it in front of a real server.**

- `web/src/lib/design/tokens.css` holds 18 colour tokens, one line each with a light and a dark value; a switch holds a page to either theme. `docs/design.md` documents them and `/style` shows them, with the first components. A test holds the document's tables to the stylesheet, so `docs/design.md` now starts CI's web job (one rule in `scripts/ci-filter.sh`, 83 cases).
- The local origin (`web/scripts/lib/console-origin.js`, `forward.js`) serves `build/` and forwards exactly `/api/*` and `/healthz`, replacing whatever the client sent as the proxy's mark or the client address and rewriting nothing else. `pnpm stack` puts a throwaway database and a real `ownrmm-server` behind it; `pnpm e2e:server` runs the browser tests there. No package was added.
- WebKit does not keep the `Secure`, `__Host-` cookie over HTTP; Chromium and Firefox do. The tests therefore run over TLS with a certificate made in memory for the run, which only the test contexts accept (Q-68). Found on the way: WebKit draws no `:focus-visible` ring on a radio button reached by arrow key.
- Added `P1.8e` (Track O): CI cannot start a server, so it skips the three real-server tests in each project (Q-70). Q-68 to Q-72 are new defaults. The first criterion is ticked with the owner's review of `/style` still open (Q-72): the page exists for it, and the review is recorded under **Waiting on the owner**.
- **Evidence** (owner's Mac, PostgreSQL 18.7, load 3.7 to 5.6): 66 unit tests; 60 browser tests passed without a server and 70 with one, 14 in each of five projects; breaking the proxy two ways failed the tests that name each. **Next:** `P1.9a` lands; then `P1.2s`.

## 2026-12-13 · `P1.9a` finished (Phase 1 · The core slice)

- [x] **P1.9a · Read-only host preflight** · Track O · Depends on: P1.1
  - Spec: TM-12, TM-13, TM-28, TM-33, TM-34, TM-47, TM-48, TM-53, TM-56; PR-1 to PR-4, PR-118; MT-23, MT-40; [security](docs/security.md). Touches: deploy runbook.
  - [x] The host's platform contract is re-read first and wins where this step differs. The release path, the configuration directory and the ports come from the contract and from what `ss -ltn` and `/etc/caddy/sites` show free. (The plan guessed `4330` and `4331`; `4330` was already in use on 2026-12-09.)
  - [x] Record: whether the host's Caddy has the module Q-35 asks about, the free ports, the free space, what the contract says, how certificate renewal works and whether old and new pins can overlap across it, the database cluster's limits, and what the backup covers. Record any blocker privately, outside this repository. Make no DNS change, no change to shared configuration and no change to a service.
  - Evidence: the commits "Record the host preflight for the server's deploy (P1.9a)" and "Close the host preflight with the cluster's limits (P1.9a)", 2026-12-13. Read on `ubuntu-vm` that day with reading commands only (the contract at `ubuntu-vm-backup` `030c690`), the last of them one query as root; [deploy/README.md](deploy/README.md) holds the record: ports 4341 and 4342, `/srv/www/<site>/releases/<commit>`, `/etc/web-apps/ownrmm/`, 248 GB free, Caddy 2.11.9 with `rate_limit` and no Cloudflare DNS module, 32 idle connections and a 2-minute idle timeout to an upstream by default, `max_connections` 100 with 3 reserved and role limits of 12 that add up to 144, what the backup takes, and no overlap of pins across a renewal. The blockers are recorded privately.
  - Note (from `P1.2g`): also record how many idle connections the host's Caddy keeps to one upstream. It must be fewer than the listener lets wait for headers, 128 for operators and 1,024 for agents (`docs/security.md`, section 9, item 6). Answered in `deploy/README.md`, Caddy: 32 by default, and the idle timeout is the one to set.

## Handoff moved from `BUILD.md` on 2026-12-13 (after `P1.9a` closed)

**2026-12-13 · `P1.2v` done: the operator accounts spec and `P1.2g`'s amendments are read by a second reader (prose, fixtures and one test file).**

- A reader who did not write them covered OA-1 to OA-92 against WebAuthn Level 3 read whole, CTAP and the cited RFCs, and TM-57, PR-39 and the two rows of the protocol's section 16. Every label that said a reading was not done is resolved, and no rule's number changed.
- Ten holes closed in the rules, among them: two registrations accepted at nine passkeys could both be confirmed (OA-68), a setup token came back to life when its operator was enabled again (OA-22), and a sign-in could not keep OA-77's lock order. `check.mjs` was corrected where it differed from a rule, and the fixtures are 207 cases (189 before).
- Decided inside the spec, each safe and cheap to change before `P1.2k`, for the owner to see: disabling an operator ends their unspent setup token; a TOTP seed is kept only beside a password; a wrong code for a pending seed is no step-up attempt; a failed passkey sign-in names the user handle's operator first; a step-up is judged by the operator's passkeys as they are when it arrives.
- PR-40 now names `408`, and a `408` or `503` is not a refused enrollment. `P1.3e` must order two 10-second handshake deadlines. TM-57 does not bound a response its client does not read: Q-67 is the new default. Notes are under `P1.2d`, `P1.2s`, `P1.2o`, `P1.2k`, `P1.2i`, `P1.2b`, `P1.3d` and `P1.3e`.
- **Evidence** (owner's Mac, PostgreSQL 18.7, database required): the Rust gate passed with 218 tests; the three fixture commands pass at 207 cases and 224 damaged copies; WebAuthn's own vectors gave the same 22 results through the changed checker. **Next:** `P1.8a` and `P1.9a` land; then `P1.2s`, and `P1.2d` is unblocked.

## Handoff moved from `BUILD.md` on 2026-12-13 (after `P1.9a`)

**2026-12-13 · `P1.2p` done: CI names its PostgreSQL image by digest, and the filter starts a job for the scripts and pin files it reads (scripts, the workflow and prose only).**

- CI's database service was `postgres:18`, a tag that moves at every release. It is now the official image's index by digest, with `# 18.7` beside it, read from Docker Hub that day; the Rust gate fails unless the server reports the recorded version. `AGENTS.md`, section 7, says how to review a newer one; nothing announces one (Q-65).
- `scripts/check-workflows.sh` has a sixth rule: an image is `name@sha256:<digest> # version`, a job's `container` is never one word, and no step runs `docker`, `podman` or `nerdctl` itself. The last goes beyond the criterion's words: it fails safe, and the check is where an exception would be written.
- The note's two gaps, both decided as "a job's input starts that job": `scripts/ci-rust-toolchain.sh` and `scripts/pe-machine.sh` start the Rust jobs, and `rust-toolchain.toml`, `web/.node-version` and `web/package.json` start the ops job. `scripts/test-ci-filter.sh` reads which scripts each job runs (13 today), and runs the workflow check in a tree of the ops job's files alone. Runner labels still move (Q-66).
- **Evidence** (owner's Mac): ten image cases and seven filter checks failed first; 51 and 82 cases pass after (30 and 70 before), under bash 5 and 3.2, with shellcheck, actionlint and the other checks' tests (9 and 26 cases). The `linux/amd64` image ran 18.7 locally; the Rust gate (Linux) of this push is its first run on a runner.
- **Next:** wave 2 is complete. `P1.2v`, `P1.3a` or `P1.4a` (Track P, one at a time) are ready; `P1.2s` needs Tracks P, D and S; `P1.8a`, `P1.5a` and `P1.9a` can start early.

## 2026-12-13 · `P1.8a` finished (Phase 1 · The core slice)

- [x] **P1.8a · Serve a same-origin development console** · Track W · Depends on: P1.2a
  - Spec: TM-22 to TM-27, TM-35, TM-50; MT-64 to MT-80, MT-88, MT-95, MT-98. Touches: web/scripts, e2e, design.
  - [x] Dark and light themes from one set of tokens, documented in `docs/design.md` and shown on a `/style` page for the owner to review.
  - [x] A strict Content-Security-Policy with no inline script or style, checked by the build, and no request to any other origin.
  - [x] One local origin serves the built console and forwards the API (`/api/*`) and `/healthz` to the operator listener with both proxy headers, overwriting any the browser sent. Verify in all five browser projects that the `Secure`, `__Host-` session cookie works. If a browser needs it, serve the local origin over TLS with a trusted development certificate. The cookie is never downgraded.
  - Evidence: the commit that moved this step here, "Serve the console and the operator API from one local origin (P1.8a)", 2026-12-13. On the owner's Mac (PostgreSQL 18.7, load average 3.7 to 5.6): `pnpm test` passed 66 tests; `pnpm e2e` passed 60 and skipped 15 by name for want of a server (12 and 3 in each of chromium, chromium-phone, firefox, webkit and webkit-phone); `pnpm e2e:server` passed 70 and skipped 5 (14 and 1 in each), with a real sign-in against `ownrmm-server` in every project. Measured that day with Playwright 1.65.1: Chromium and Firefox keep the `Secure`, `__Host-` cookie from `http://127.0.0.1` and `http://localhost`, WebKit stores it from neither, and all five keep it and send it back over TLS, so the tests serve the origin over TLS with a certificate made in memory for the run, which the test contexts alone accept and no trust store holds (Q-68). Passing the browser's two proxy headers on, and taking `Secure` off the cookie, each failed the test that names it in Chromium and WebKit.
  - Note: the first criterion is ticked because every clause that can be checked is: the themes, the tokens, the document and the page exist and are tested. The owner's review of `/style`, which the page was built for, had not happened when this step closed; it is open under **Waiting on the owner** and Q-72. CI's web job cannot start a server, so the three real-server tests have not run on Linux (Q-70, `P1.8e`). Safari's own warning page for the development certificate was not tried by hand.

## Handoff moved from `BUILD.md` on 2026-12-13 (after `P1.8a`)

**2026-12-13 · `P1.2g` done: a client can no longer hold a request open without a deadline and a bound.**

- Found: a request body had no deadline at all, an upgraded connection would have stopped counting against its listener, and a password turn came back when its client hung up while the worker ran on (4 hashing against a limit of 2, reproduced).
- Headers, a body and an upgrade in progress each have a deadline and a bound on both listeners. At a bound the one held longest gives way, so a new request is never refused for it. `docs/security.md`, section 6, has the numbers; TM-57 is the control.
- A handler upgrades through `listener::Connection::upgrade` only; `P1.3e` builds the channel on it. Notes are under `P1.3d`, `P1.3e`, `P1.9a` and `P6.1`. The spec amendments (TM-57, PR-39, two rows of the protocol's section 16) await `P1.2v`'s reader. Q-62 to Q-64 are new defaults.
- **Evidence** (owner's Mac, PostgreSQL 18.7, database required): the Rust gate passed with 218 tests, 96 of them the server's; removing each bound failed its test; 20 of 20 repeat runs, and 60 of 60 with several copies at once at load averages up to 11.
- **Next:** `P1.2p` lands from its own session; then `P1.2v`, `P1.3a` or `P1.4a` on Track P.

## 2026-12-13 · `P1.2v` finished (Phase 1 · The core slice)

- [x] **P1.2v · Read the operator accounts spec** · Track P · Depends on: P1.2c (closed)
  - Spec: OA-1 to OA-92; [operator accounts](docs/spec/operator-accounts.md#independent-reading); [Spec first](AGENTS.md#8-conventions-and-invariants). Files: `docs/spec/operator-accounts.md`, `crates/ownrmm-proto/fixtures/webauthn/`.
  - [x] A reader who did not write `operator-accounts.md` covers OA-1 to OA-92 against WebAuthn and follows the cases its last section lists. Corrections are written into the rules and listed there, and the label that says the reading is not done is resolved. The fixtures still agree with the rules, or change with the rule in the same commit.
  - Note (from `P1.2c`): the reader also runs the three `node` commands of [AGENTS.md, section 7](AGENTS.md#7-commands) and reads `check.mjs` beside sections 6 and 7 of the spec. WebAuthn must be read whole (`AGENTS.md`, section 9). Q-59 to Q-61 are defaults the owner has not confirmed.
  - Note (from `P1.2g`): the same reader also reads the amendments `P1.2g` made without a second reading: TM-57 and section 6, item 16, of `docs/spec/threat-model.md`, and PR-39's last sentence and two rows of section 16 in `docs/spec/protocol.md`. Each spec's last section, "Request lifetime", lists them and is where the corrections go. Q-62 to Q-64 are defaults the owner has not confirmed.
  - Evidence: the commit that moved this step here, "Read the operator accounts spec independently (P1.2v)", 2026-12-13. OA-1 to OA-92 were read against WebAuthn Level 3 (fetched whole), CTAP 2.2 and the cited RFCs, with `P1.2g`'s amendments (TM-57, section 6 item 16, PR-39, two rows of section 16); the corrections are in the rules and in each spec's last section, and all six labels are resolved. On the owner's Mac (PostgreSQL 18.7, database required) the Rust gate passed with 218 tests, 96 of them the server's, and `make.mjs --check`, `check.mjs` (207 cases, 189 before) and `check.mjs --self-test` (224 damaged copies) pass.

## Handoff moved from `BUILD.md` on 2026-12-13 (after `P1.2v`)

**2026-12-13 · `P1.2c` done: operator setup, recovery and passkeys are specified, with WebAuthn fixtures (prose, fixtures and one test file).**

- `docs/spec/operator-accounts.md` is new: OA-1 to OA-92 cover creating and changing operators, setup tokens, recovery, an operator's own factors, passkey sign-in and step-up, and each check of a WebAuthn response, with the routes, limits, audit entries and what `P1.2d` stores. No cell of the permission table changed; one row is proposed in OA-76.
- 189 fixtures are in `crates/ownrmm-proto/fixtures/webauthn/`, written by `make.mjs` from keys it derives from printed labels (no private key is stored) and decided again by `check.mjs`. **Evidence** (owner's Mac): they agree with OpenSSL, with WebAuthn's own section 16 vectors and with `p256`/`rsa` and `ring`; the Rust gate passed with 218 tests.
- Added `P1.2v`, the independent reading `AGENTS.md` asks for before code is built from a spec; `P1.2d` now waits for it. No wire type was added for that reason: `P1.2d` owes OA-71's types in `api.rs`.
- No dependency was added. `p256` 0.14.0 with `rsa` 0.10.0 is recommended for the signature arithmetic and pinned by one commit before the first verifier. Q-59 to Q-61 are new defaults for the owner.
- **Next:** `P1.2g` and `P1.2p` land from their own sessions; then `P1.2v`, `P1.3a` or `P1.4a` on Track P.

## 2026-12-13 · `P1.2p` finished (Phase 1 · The core slice)

- [x] **P1.2p · Verify reproducible CI inputs** · Track O · Depends on: P1.2f (closed)
  - Spec: TM-43; [CI](AGENTS.md#ci). Files: `.github/workflows/ci.yml`, `scripts/{check-workflows,test-check-workflows}.sh`.
  - [x] First write a test that shows `scripts/check-workflows.sh` accepts a service image named by a tag that can change, such as the current `postgres:18`. Then pin the official PostgreSQL 18 image by a digest that has been reviewed, and record the PostgreSQL server version that was tested. Make the checker fail on any service image that is not pinned. The existing checks of actions and of the token's permissions keep working as they do now.
  - Note (from `P1.2f`): two more inputs the filter misses, found and not changed. The Rust jobs run `scripts/ci-rust-toolchain.sh` and `scripts/pe-machine.sh`, which the filter sends to the ops job alone; and `scripts/check-workflows.sh`, in the ops job, reads `rust-toolchain.toml`, `web/.node-version` and `web/package.json`, which do not start it. Decide each here with a failing test first, in `scripts/{ci-filter,test-ci-filter}.sh`.
  - Built as: rule 6 of `scripts/check-workflows.sh` (an image is `name@sha256:<digest> # version`; a job's `container` is never one word; no step runs `docker`, `podman` or `nerdctl` itself, which goes beyond the criterion's words and fails safe), and a step of the Rust gate that compares the server's version with the one recorded on the image line. The note's two gaps were both decided as "a job's input starts that job": the two scripts select `rust ops`, `rust-toolchain.toml` selects `rust ops`, and `web/.node-version` and `web/package.json` select `web ops`; `scripts/test-ci-filter.sh` reads which scripts each job runs, and runs the workflow check in a tree of the ops job's files alone.
  - Evidence: the commit that moved this step here, "Pin CI's PostgreSQL image by digest and close two filter gaps (P1.2p)", 2026-12-13. Ten new cases failed against the unchanged checker, the first with `postgres:18` accepted, and seven new checks against the unchanged filter. CI names the official image's index `sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328` (Docker Hub, read 2026-12-13, when the tags `18` and `18.7` named it), whose `linux/amd64` image ran PostgreSQL 18.7 on the owner's Mac; `test-check-workflows.sh` passes 51 cases (30 before) and `test-ci-filter.sh` 82 (70 before), under bash 5 and 3.2. The Rust gate (Linux) of that push is the image's first run on a runner.

## Handoff moved from `BUILD.md` on 2026-12-13 (after `P1.2p`)

**2026-12-13 · `P1.2f` done: CI's filter starts the Rust jobs for files Rust code embeds (scripts and prose only).**

- `scripts/ci-filter.sh` called `docs/spec/multi-tenancy.md` prose, and `web/src/lib/api/types.ts` and `web/scripts/lib/security-headers.js` web only, although `authz.rs`, `api.rs` and `headers.rs` embed them. Each now starts the Rust jobs, and the two web files still start the web jobs.
- `scripts/test-ci-filter.sh` reads the Rust sources for `include_str!`, `include_bytes!`, `include!`, `#[path]` and sqlx's `migrate!` and `query_file!` (8 embeddings today), and fails while an embedded file has no rule that names `rust` or an embedding cannot be followed.
- Found on the way and fixed: the filter read `git diff` through a process substitution, so a diff that failed looked like a push that changed nothing and started no job. A failed diff now selects every job; two tests make it fail on purpose. AGENTS.md section 9 has the pitfall.
- **Evidence** (owner's Mac): six new checks failed against the unchanged filter; all 70 cases pass after it (55 before), under bash 5 and 3.2, with shellcheck, actionlint and the other checks' tests (30, 9 and 26 cases). CI's filter job on this push is the test's first Linux run.
- **Next:** wave 1 is complete. `P1.2p` (Track O, with a note on two more inputs the filter misses), `P1.2g` (Track S), and `P1.2c`, `P1.3a` or `P1.4a` (Track P) are ready; `P1.2s` needs Tracks P, D and S.

## 2026-12-13 · `P1.2g` finished (Phase 1 · The core slice)

- [x] **P1.2g · Bound request lifetime** · Track S · Depends on: P1.2t (closed)
  - Spec: TM-22 to TM-25; MT-64 to MT-80, MT-95, MT-98; [security](docs/security.md). Touches: listener, guard, password, security.
  - [x] Tests hold the headers, the body and the upgrade of a request, each one separately, on both listeners. The server sets a finite deadline and a concurrency bound for each, and tests prove them, including for a chunked body. A test disconnects the client while its password is being hashed, and counts the blocking workers that are actually running: each one counts against the permit limit until its hash completes. While all of this is held, a new health request must still succeed.
  - Evidence: the commit that moved this step here, "Bound how long a client can hold a request (P1.2g)", 2026-12-13. On the owner's Mac against PostgreSQL 18.7 with the database required, the Rust gate passed with 218 tests, 96 of them the server's and none skipped, at load averages 3.5 to 4.6; the server's library tests passed 20 of 20 repeat runs, and the eight new tests 60 of 60 with three and five copies running at once (load up to 11.0). Removing each bound in turn failed its test, and the old password turn showed 4 workers hashing against a limit of 2. Clippy passed for the Windows target; CI's Windows job is the first run there.

## Handoff moved from `BUILD.md` on 2026-12-13 (after `P1.2g`)

**2026-12-13 · `P1.2t` done: the sign-in comparison no longer depends on the clock (test code and prose only).**

- hyper writes the HTTP `Date` from the system clock, so TM-25's and MT-87's byte-for-byte comparisons failed whenever a second ended between two answers. The test client now checks each answer's `Date` against its own exchange and then sets it; everything else is compared as sent. No server code changed.
- The TM-25 test sends the six refusals one after another and all at once, each on both sides of a second it waits for, and asserts that the raw answers differ in `Date` alone. New tests show the server still sends one valid `Date`, and that changing any header, the status or the body fails the comparison.
- **Evidence** (owner's Mac, PostgreSQL 18.7, database required): the Rust gate passed with 203 tests, 83 of them the server's; the changed tests passed 30 of 30 repeat runs at load averages 3.4 to 5.3; clippy for the Windows target passed.
- AGENTS.md section 9 has the pitfall: compare answers with `client::same_answer`, never `reply.headers` as sent.
- **Next:** `P1.2f` lands from its own session, then `P1.2s`; `P1.2g` is ready on Track S.

## 2026-12-13 · `P1.2c` finished (Phase 1 · The core slice)

- [x] **P1.2c · Specify operator setup and passkeys** · Track P · Depends on: P1.2r (closed)
  - Spec: TM-22 to TM-25; MT-64 to MT-80, MT-95, MT-98; [security](docs/security.md). Touches: operator API and MT-71,98.
  - [x] Write and publish test fixtures, checked against [WebAuthn](https://www.w3.org/TR/webauthn-3/), for ES256 and RS256, the relying party ID (RP ID), the exact origin, the purpose, user presence and user verification, credential ownership, the challenge's lifetime and recovery. Before choosing how to verify assertions, review the license and the verifier. The server rejects an unsupported algorithm or extension safely.
  - Evidence: the commit that moved this step here, "Specify operator setup, recovery and passkeys (P1.2c)", 2026-12-13. `docs/spec/operator-accounts.md` states setup, recovery and passkeys as OA-1 to OA-92; 189 fixtures (30 accepted, 159 refused, every one of 24 reasons) are written by `make.mjs` and agree with `check.mjs`, with WebAuthn's own section 16 vectors (22 of 22 results) and with both `p256`/`rsa` and `ring` on all 40 signatures. The Rust gate passed with 218 tests on the owner's Mac (PostgreSQL 18.7, database required); the review recommends `p256` 0.14.0 with `rsa` 0.10.0, and no dependency or wire type was added.

## Handoff moved from `BUILD.md` on 2026-12-13 (after `P1.2c`)

**2026-12-13 · `P1.2r` done: the 2026-12-12 spec amendments read independently (prose only, no code).**

- A reader who did not write PR-145 to PR-152, MT-95 to MT-98 and TM-51 to TM-56 followed seven cases through the three specs. The corrections are in the rules, and each spec's last section lists them. No cell of the permission table changed.
- Found and not changed, with notes under the steps: `app.x_device_tenant` skips archived tenants, so their revoked devices get `4401` (`P1.3f`); `claim_queued_jobs` bounds one claim, not a device's four slots (`P1.4c`).
- Owed before code: `P1.2s` writes MT-95's lock order, and `P1.4a` writes the start grant's frames and has them read. TM-53's quarantine is now defined for `P1.9b`.
- Q-55 to Q-58 are new defaults for the owner: a device the server forgot, queued jobs after a restore, a probation that failed on an unreachable server, and sessions after a factor change.
- **Next:** `P1.2t` and `P1.2f` land from their own sessions, then `P1.2s`.

## 2026-12-13 · `P1.2f` finished (Phase 1 · The core slice)

- [x] **P1.2f · Run Rust checks for embedded files** · Track O · Depends on: P0.2
  - Spec: [CI](AGENTS.md#ci), [TM-43](docs/spec/threat-model.md). Files: `scripts/{ci-filter,test-ci-filter}.sh`.
  - [x] First write tests that show three gaps in the CI filter today. A change to `docs/spec/multi-tenancy.md` alone does not start the Rust jobs, although `authz.rs` embeds that file. Changes to `web/src/lib/api/types.ts` and to `web/scripts/lib/security-headers.js` do not start them either, although `api.rs` and `headers.rs` embed those files. Then make a change to any of the three files start the Rust jobs, and keep starting the web jobs for the two web files. A test compares every tracked file that Rust code embeds with what the filter outputs for it. A test makes the diff fail on purpose and requires that the filter then either starts every job or fails itself.
  - Evidence: the commit that moved this step here, "Start the Rust jobs for files Rust code embeds (P1.2f)", 2026-12-13. Against the unchanged filter six of the new checks failed (the three embedded files, two diffs made to fail, and the comparison of every embedded file); after the change `./scripts/test-ci-filter.sh` passed all 70 cases (55 before) on the owner's Mac under bash 5 and bash 3.2, with the rest of the Deploy and CI gate. The new test had not run on Linux before this push: CI's filter job on it is the first Linux run.

## Handoff moved from `BUILD.md` on 2026-12-13 (after `P1.2f`)

**2026-12-12 · BUILD.md rewritten for plain reading (prose only, no requirement changed).**

- Criteria, risks and the track rules are plain sentences again. Spec lines spell rule IDs out (`TM-22 to TM-25`, searchable) and name code areas with `Touches:`; [Reading a step](#parallel-execution-tracks) explains both. Headings, D and Q rows, notes and the 667 checkboxes are unchanged in number and order.
- Each rewritten line was checked by a script (every rule ID, number, path and link kept) and by a second reader against its original; the ten drifts found were put back.
- Fixed six plan faults found on the way: `P3.1a` waits for `P1.10` (only Phase 2 may start early), `P1.5a` proposes its D row rather than recording it, the repeat of `P1.3f`'s tests lives in `P1.4`, `P6.4o` repeats only the `P6.2` checks a change affects, and `P2.4b` states DF-47's deadline itself. D-11's Ed25519 identity does not fit most TPMs: Q-54 holds `P15.2` until the owner decides.
- **Next:** unchanged, `P1.2t`, with `P1.2r` and `P1.2f` beside it.

## 2026-12-13 · `P1.2t` finished (Phase 1 · The core slice)

- [x] **P1.2t · Make the sign-in comparison deterministic** · Track S · Depends on: P1.2a
  - Spec: [sign-in](docs/security.md#11-sign-in), [TM-25](docs/spec/threat-model.md). Files: `crates/ownrmm-server/src/tests/{signin,permissions,client}.rs`.
  - [x] A test sends each of the six sign-in refusals over real HTTP, across the boundary between two seconds of the clock, and also concurrently. Only the test fixture controls the transport time (the HTTP `Date` header); the server's code does not. The comparison keeps byte equality for every header and the body, and still checks that the status is identical, that each attempt computes exactly one password hash, and that the audit reasons match. A test shows that the running server still sends a valid `Date` header. Another test changes a header on purpose and shows that the comparison still fails. Check the MT-87 comparison, which works the same way, for the same problem.
  - Remaining: The first run of the gate failed at `signin.rs:235`. After 60 isolated passes and eight passing reruns of the server's tests, timed trial 24 reproduced it: only the `Date` header differed (16:58:01 against 16:58:02 GMT). Run `cargo test -p ownrmm-server --lib --locked tm_25_sign_in_answers_the_same` with the test database required, and make it run across a second boundary.
  - Evidence: the commit that moved this step here, "Make the sign-in comparison independent of the clock (P1.2t)", 2026-12-13. The Rust gate passed on the owner's Mac against PostgreSQL 18.7 with the database required: 203 tests, 83 of them the server's, and clippy for the Windows target. The TM-25 and MT-87 tests passed 30 of 30 repeat runs at load averages 3.4 to 5.3; every run crosses a second on purpose and asserts that the raw answers differ in `Date` alone. Only test code and prose changed.

## Handoff moved from `BUILD.md` on 2026-12-13 (after `P1.2t`)

**2026-12-12 · The owner's decisions on the plan review, and a check of it (prose only).**

- Checked the review against the code: findings 7 to 10 reproduce (job expiry at equality, Defender's six states against DF-56's nine, CI's filter missing three files Rust embeds, the `Date` header in TM-25's comparison). No D row, owner answer, step or criterion was lost or weakened.
- The owner approved proposals A, B, D, E, H and I: D-12 and D-13 now state what a compromised server can still do, MT-80's walk may grow, the MSI never carries the token, a physical lab machine may be designated per test, and server-side monitors keep TM-38. P2.2c follows Q-28 as decided.
- Decided: Q-46 (a secret is returned once, in the response that creates it; AGENTS section 8 and TM-34 match), Q-49 (CI signing comes back at P4.4c), and the defaults of Q-39 to Q-41, Q-44, Q-45, Q-47, Q-48 and Q-50 to Q-53. Q-42 stays with P1.9. The Phase 2 exception after P1.10b and the reworded audit invariant are confirmed.
- Restored 43 step notes the review had dropped (what earlier steps left in the code), adjusted five to the new decisions, gave R-11 back its meaning (the new risk is R-16), and removed another project's name from **Now**.
- **Next:** P1.2t, with P1.2r and P1.2f beside it.

## 2026-12-13 · `P1.2r` finished (Phase 1 · The core slice)

- [x] **P1.2r · Independent spec reading** · Track P · Depends on: P1.2a
  - Spec: [review rule](AGENTS.md#8-conventions-and-invariants). Files: [protocol](docs/spec/protocol.md), [tenancy](docs/spec/multi-tenancy.md), [threat model](docs/spec/threat-model.md).
  - [x] A reader who is not the author reads the 2026-12-12 changes to the specs and the rules PR-145 to PR-152, MT-95 to MT-98 and TM-51 to TM-56, and checks them against the earlier rules. The reader follows each of these cases through the rules: lost replies, restores with the same ID, cancellation, a server restart, races on credentials, clock changes and the retirement of a key. The reader records corrections in the last section of each spec. Every label that says a reading is pending is resolved before any code that depends on that spec is written. A contract written later still needs an independent reading of its own.
  - Evidence: the commit that moved this step here, "Record the independent reading of the 2026-12-12 spec amendments (P1.2r)", 2026-12-13. A reader who did not write the amendments followed the seven cases through all three specs: 12 holes closed and 7 points made precise in the protocol, 5 and 4 in tenancy, and 5 changes in the threat model, each listed in its spec's last section. All six pending-reading labels are resolved, the permission table is byte-identical, and `mt_80_the_servers_table_and_the_documents_table_are_the_same_data` passed on the owner's Mac.

## Handoff moved from `BUILD.md` on 2026-12-13 (after `P1.2r`)

**2026-12-12 · Plan and spec review against `5d8b880` (prose only).**

- Split implementation from integration and native proof. `42b9ce5` covers 1.0 and `e00ed99` the later phases. No settled decision changed.
- `3855da5` tightened authority, same-journal recovery and restore rules. Test enrollment repeats and disconnect before spawn. P1.2r requires a different reader before implementation.
- **Evidence:** PostgreSQL 18.7 on the Mac, 200 Rust tests passed on repeat, one ignored. Only HTTP Date differed on the reproduced TM-25 failure.
- **Next:** P1.2t, with P1.2r and P1.2f on independent tracks. Keep secret issuance, signing, host and hardware decisions gated.

**2026-12-11 · The public site, the console placeholder and the brand artwork redesigned (`917f96f`, live on ownrmm.com).**

- The homepage separates what is built from the Windows roadmap, and the road to 2.0 opens in a `<details>` element with no JavaScript. The old section links still land, and the console placeholder shows the new wordmark and stays disconnected.
- `docs/brand/draw.mjs` draws the new three-facet mark, the wordmarks and the server illustration in both schemes. Run again in a scratch copy, it reproduced every file except the social card's font-rendered text. No dependency changed.
- Review fixes before commit: the tracker link is a literal (the site's lint refused a computed external `href`), headings are tracked less tightly, the security band is darker and edged in the dark scheme, and the illustration's alt text names all four managed computers.
- **Evidence** (owner's Mac): both web gates passed, with Vitest at 32 site and 22 console tests. Playwright passed in all five projects, with 41 site tests passed, 4 skipped by design, and 20 console tests passed; the axe WCAG 2.2 AA checks ran in both schemes.
- **Next:** unchanged, `P1.2b` or `P1.3`, with `P1.5` beside either.


**2026-12-11 · A design review's five points checked against the specs (docs only).**

- **Already covered:** the server cannot switch signed-script mode off (PR-143, TM-17); one `LISTEN` connection, not one per agent (MT-23); presence in memory with batched flushes (MT-40); metrics partitioned and dropped (Q-12); Authenticode signing (D-22, Q-3); and the name (Q-20).
- **Added:** `P1.3` measures the presence flush's churn on `devices`. `P1.4` stops a lost wakeup from stranding a job and sizes `job_output`'s retention. `P1.6` stores inventory only when it changed, and states that every 1.0 script runs as `SYSTEM`. `P3.2` treats the notice pipe as untrusted. `P4.5` makes the rollback independent of the new program and settles PR-130 after an outage. `P4.6` names the legitimate way out of signed-script mode.
- **Idea, not scheduled:** running a script as the signed-in user.
- **Next:** unchanged. `P1.2b` or `P1.3`, with `P1.5` beside either.


**2026-12-11 · The road to 2.0, decided by the owner one question at a time (docs only; nothing deployed).**

- **1.0 is narrower:** the macOS and Linux agents left 1.0 (`P5.1` and `P5.2` are now `P8.1` and `P8.2`). Windows Server, the kit, OIDC and the docs site stay. D-9 was reworded, and D-27 records the road to 2.0.
- **1.0 gained** (owner-approved): fuller inventory, Windows 11 readiness, ESU licence year and Secure Boot certificates (`P1.6`); agent-removal and unexpected remote-tool alerts (`P2.6`); a reboot notice in the user's session (`P3.2`); patch latency (`P3.3`); and mass deployment (`P4.4`).
- **Road to 2.0:** Phases 7 to 16, each a `1.x` release: software and vulnerabilities first, then macOS and Linux, desired state beyond Defender, technician tools, network and server monitoring, the API and connectors (Zammad first, an MCP server), reports and MSP features, Tauri mobile apps and languages, hardening, and 25,000 agents with HA. 2.0 is feature-complete when Phase 17 is ticked.
- **Research:** three surveys (operator demand, nineteen competing products, compliance and insurance) are summarised with sources in [community priorities](docs/community-priorities.md#beyond-10-the-road-to-20).
- **Next:** unchanged. `P1.2b` or `P1.3`, with `P1.5` beside either.

**2026-12-11 · `P0.7` done: the site is live at https://ownrmm.com, and Phase 0 is closed (`8c9ab31`, CI green).**

- **Deployed** by `deploy/site/` in the host's flow (prepare as `sawyer`, one cutover under the lock): Caddy serves the release's `build/` from disk, with no unit, port or database. `site/scripts/smoke.js` checks every answer against `security-headers.js`, through the host's Caddy on each deploy and from anywhere with `--public`.
- **Added to the site:** a canonical address and a link preview (the social card, now in `site/static/`), and a status paragraph that matches what is built. The build's policy check now lets a `<link>` that only names an address (`rel=canonical`) name another origin.
- **Host changes** (all OwnRMM's own, Q-7): the release tree, the Caddy fragment through `caddy-apply`, the checkout, and the backup inventory's row (`ubuntu-vm-backup` `3c41203`). For the owner: both names are missing from the `cloudflare-ddns` list. Not ours, seen in passing: the host's backup coverage reports `rustfromthegroundup.com` and `0xvane.dev` as uncovered, and port `4331` is now `rustfromthegroundup.com`'s.
- **The host's backup, repaired with the owner's approval:** a cleanup by another session on 2026-12-10 deleted its frozen legacy archives and dropped two databases it still expected, so no snapshot had been published since. The 7 archives were restored from the last off-site snapshot (checked against its manifest), the two rows removed (`ubuntu-vm-backup` `14027d0`), and the next run published and restore-verified snapshot `82de3f0`, `ownrmm.com` included; it ends failed only on the two uncovered sites above.
- **Next:** `P1.2b` or `P1.3`, with `P1.5` beside either.

## Handoff moved from `BUILD.md` on 2026-12-11 (after the design review)

**2026-12-11 · The owner registered `ownrmm.com`, its DNS resolves, and the lab is being built (docs only; nothing deployed yet).**

- **DNS, checked with `dig`:** the zone is delegated to Cloudflare, the apex and `www` each have an `A` record at the host's address, and there is no `AAAA` record. Not confirmed: both names in the host's `cloudflare-ddns` list, which the deploying session checks on the host and reports if missing.
- **Next, at the owner's request:** deploy the site and finish `P0.7` before any other step. Its `Remaining:` line says how.
- **The lab (Q-21):** five VMs on the Hyper-V host that also runs `ubuntu-vm`: Windows 10 22H2, Windows 10 IoT Enterprise LTSC 2021, Windows 11 26H2, Windows 11 IoT Enterprise LTSC 2024 and Windows Server 2019. The owner expects them up by the time the site is live; their SSH host aliases are still to come, and no lab address is committed.
- **After the deploy:** `P1.2b` or `P1.3`, as before, with `P1.5` beside either.

## Handoff moved from `BUILD.md` on 2026-12-11 (after the road to 2.0)

**2026-12-10 · Operator research and Windows acceptance criteria**

- Checked survey figures, practitioner accounts and published alternatives. The [research note](docs/community-priorities.md) identifies which operator tasks could justify a switch and how to learn from an abandoned trial.
- Made the existing Windows milestone explicit at `P1.9`. The `P3.3` reports distinguish edition, servicing channel and ESU coverage so an empty scan cannot certify an unsupported machine.
- At `P6.2`, record the scope and origin of the review. At `P6.4`, rehearse which tool controls policy and reboots before comparing its results with the incumbent.
- Phase 1 continues with `P1.2b` or `P1.3`, with `P1.5` ready alongside either. The Windows lab is needed for `P1.6`.

## Handoff moved from `BUILD.md` on 2026-12-11 (after `P0.7`)

**2026-12-10 · The brand: a mark, a wordmark, icons and artwork, in the site, the console and the README (approved by the owner; nothing to deploy: the site still waits on DNS).**

- **Made:** a ring with an agent's dot in its gap (the server you own, and an agent online), a wordmark whose letters are drawn as paths, favicons and a touch icon, a hero that draws the architecture, a README banner and a 1200 × 630 social card, each light and dark where it shows on a page. `node docs/brand/draw.mjs` draws them all; `docs/brand/README.md` says what each is and where it goes.
- **Within the site's rules:** every SVG is plain shapes, with no font, no `<style>` and no script, and the light or dark file is chosen by `<picture>` and `prefers-color-scheme`. The browser tests now fetch each new file under the security headers and check that the wordmark and hero decode in the reader's scheme. Site and console gates passed in all five browser projects.
- **For the owner, none blocking:** upload `docs/brand/social-card.png` as GitHub's social preview (repository settings; there is no API for it), and add the site's `og:image` when `ownrmm.com` has an address. `P1.8` sets the console's tokens; the brand palette moves to match them.
- **Next:** unchanged. `P1.2b` or `P1.3`, with `P1.5` ready beside either.

## 2026-12-11 · `P0.7` finished, and Phase 0 closed (Phase 0 · Foundations)

Everything later phases stand on: a workspace that builds, checks that run on every push, and the contracts that let server, agent and web work proceed side by side. No feature ships in this phase. `P0.1` (the workspace skeleton), `P0.2` (continuous integration), `P0.4` (the four specs), `P0.5` (the wire types and signatures) and `P0.6` (the tenant schema and the audit log) are finished and in `docs/build-history.md`.

- [x] **P0.7 · The project site placeholder** · Track W and O · Depends on: P0.1 · **Owner gate:** DNS (Q-7)
  - [x] `site/` is a prerendered SvelteKit site that ships no JavaScript: what OwnRMM is, its status, the architecture, and links to the source on GitHub and Codeberg. It passes the accessibility check and the strict policy.
    - Evidence: `0dd3260`. `site/build/` is four files (one page, one stylesheet, the icon, `robots.txt`) and no script; `pnpm build` fails if one appears. On the owner's Mac: 21 Vitest tests, and 30 Playwright tests across the five browser projects (WCAG 2.2 AA with axe in both colour schemes, every link reached by keyboard, a policy of `default-src 'none'` that was seen to refuse an inline script, a same-origin script and an inline style).
    - CI: run `48643485795` on `3af8a87` passed all eight jobs; its web gate ran the site's check, lint, unit tests, build and all five browser projects on Linux, after comparing the site's pins with the console's.
  - [x] Once the owner has pointed `ownrmm.com` at the host, the site is served under the host's platform contract, `www` redirects to the apex, the host's conformance check passes, and every host change is recorded here.
    - Evidence: `8c9ab31`, deployed by `deploy/site/` under the host's lock: `site/scripts/smoke.js --public` passed through the host's Caddy and again from the owner's Mac (every file with the headers of `security-headers.js` on `200`, `304`, `404` and `405`, `www` and `http://` redirecting to the apex with the path kept, Let's Encrypt certificates for both names), and `bin/web-conformance` conforms. On the host the build passed check, lint, 32 unit tests and the 7 Chromium browser tests; the Mac ran all five browser projects.
    - CI: run `48808634133` on `8c9ab31` passed all eight jobs.
    - Deployed: 2026-12-11, `8c9ab31` at https://ownrmm.com. Host changes, all OwnRMM's own (Q-7): the release tree under `/srv/www/ownrmm.com`, `/etc/caddy/sites/ownrmm.com.caddy` through `caddy-apply`, the checkout `~sawyer/github/ownrmm`, and the `ownrmm.com` row of `ubuntu-vm-backup`'s `config/applications.json` (`3c41203`, proved with its own collect and restore code). No DNS, unit, port, database or shared service changed. Decided: no `404.html` (a path with no file is a plain-text `404`, as in the browser tests) and no access log (the site promises no analytics).
  - Note (from `P0.2`): a change under `site/` already starts CI's web gate, but that job builds and tests `web/` only. Add `site/` to it in the commit that creates `site/`.
  - Note (owner, 2026-12-10): the session that builds the site changes no DNS. It reports the exact records for `ownrmm.com` and `www`, the owner adds them, and a later session deploys (Q-33).
  - Note (2026-12-11): both names are missing from the host's `cloudflare-ddns` list (read on the host). The list is the owner's (Q-7): until both are added, the records go stale when the host's address changes.
  - The DNS records the owner adds (read on the host and with `dig`, 2026-12-10; nothing was changed):
    1. `ownrmm.com` must be a zone in the owner's Cloudflare account, with the registrar's nameservers set to the two that Cloudflare assigns it. `dig NS ownrmm.com` returns nothing today, so the domain is not delegated anywhere yet.
    2. An `A` record for `ownrmm.com` (the apex, `@`) and an `A` record for `www`, both holding the host's public IPv4 address, which is the address `dunamismax.com` resolves to. Both **DNS only** (grey cloud, not proxied), TTL automatic, as the host's other sites are (`docs/SERVER.md` on the host: DNS-only `A` records, no proxy).
    3. No `AAAA` record: the host has no public IPv6 address.
    4. Both names added to the list the host's `cloudflare-ddns` job keeps (it rewrites 26 fixed records in eleven zones to the current address every five minutes). The address is not static, so a record outside that list goes stale when it changes. That job is a shared service, and its list is the owner's to change (Q-7).
  - Note (owner, 2026-12-11): the owner registered `ownrmm.com` and set up its DNS in Cloudflare, and asked that the site's deploy be the next thing done. Checked with `dig` the same day, from outside the host: the zone is delegated to two Cloudflare nameservers; the apex and `www` each have an `A` record holding the address that `dunamismax.com` resolves to, which is the host's own and so is not proxied; neither name has an `AAAA` record. Steps 1 to 3 above are done. Step 4 cannot be seen from outside: the deploying session reads the `cloudflare-ddns` list on the host, and if either name is missing it changes nothing there and says so in its report, because the list is the owner's (Q-7).

## Handoff moved from `BUILD.md` on 2026-12-11 (after the owner registered `ownrmm.com`)

**2026-12-10 · `P1.2` split, and `P1.2a` finished: operators sign in with a password and a TOTP code (pushed as `9f556f7`, CI green; nothing to deploy: the server has no host yet, `P1.9`, and the site still waits on DNS).**

- **Built:** `ownrmm-cli bootstrap` creates the first operator and no second. The server signs an operator in with a password and a TOTP code in one request, keeps the session as a hash behind a `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax` cookie, asks for a proof made in the last five minutes by the same session before a high-risk action, and decides every permission from the spec's table, which it holds as data that a test compares with the document. Eleven operator routes; the step is in `docs/build-history.md`.
- **Proven:** 200 tests in the workspace, 49 of them new. The table is walked row by row as each role and as another tenant's operator, and again route by route on real sockets, reading the route table so that later routes are walked too. Twenty-eight controls were broken on purpose and a test failed for each; one break first got past the server's own tests (a proof spreading to an operator's other sessions) and the test was extended. One test found a real fault before it shipped: a role request that left `role` out was read as "remove". The real programs were run end to end with a code computed by another implementation.
- **Split, and why:** `P1.2` asked for passkeys in the same step. WebAuthn needs a crate the license rule allows or a verifier written here from its specification, which is a session's work by itself, and nothing else in Phase 1 waits on it but the console's passkey button. `P1.2b` holds every criterion that was left, and one that was missing: `P1.2` created the first operator and no way to add another.
- **Chosen here, within the plan** (`docs/security.md`, sections 11 to 16): Argon2id at RFC 9106's second recommendation; XChaCha20-Poly1305 for sealed columns, bound to column and row, under `OWNRMM_SEALING_KEYS`; one module in `ownrmm-db` for every credential rule, shared by the server and the tool; the first operator's password and seed are generated and printed once; another tenant is `404` and a role that may not is `403`. GitHub's private vulnerability reporting is on (Q-36).
- **For the owner, none blocking:** Q-44 (a sign-in counts as the proof for its first five minutes; default yes) and Q-45 (a session lasts 12 hours, 60 minutes idle; default as built). **Next:** `P1.2b` or `P1.3`, with `P1.5` ready beside either.

## 2026-12-10 · Handoff for the lab walkthrough

**2026-12-10 · The lab walkthrough became `P1.10`, and outside trials became an owner gate (docs only; nothing to deploy).**

- **Split, with the owner's approval:** the walkthrough criterion that the roadmap review added to `P1.9` is now its own step, `P1.10`. It needed someone who did not write the guide, so `P1.9` and the first usable milestone would have waited on a person.
- **Who follows the guide:** a fresh session first, which a session can finish, and then a person, which keeps `P1.10` open and blocks nothing in Phase 2.
- **Q-43, decided:** inviting anyone outside the owner's own team before 1.0 is an owner gate, because until `P4.4` and `P6.2` the agent is unsigned, unaudited and runs as `SYSTEM`. An evaluator uses an instance of their own.
- **Marked unverified:** `docs/community-priorities.md` now says its figures and links have not been checked a second time against their sources.
- **Next:** unchanged. `P1.2`, with `P1.5` ready beside it.

## 2026-12-10 · Handoff: `P1.1` finished

**2026-12-10 · `P1.1` finished: the server skeleton and its security baseline (pushed; nothing to deploy: the server has no host yet, `P1.9`, and the site still waits on DNS).**

- **Built:** `ownrmm-server serve` and `migrate`. Two loopback listeners, each with a router built from its own table of routes, so the agent listener answers `404` to every operator route. One guard before every handler: the proxy's mark, the client address the proxy wrote, a rate limit keyed by its salted hash, `Origin` on unsafe methods and upgrades, and the body's size. `GET /healthz` from a real query, `503` when the database does not answer. Bounded connections and headers, a graceful shutdown, JSON logs that hold nothing a request sent. The step is in `docs/build-history.md`.
- **Proven on real sockets,** as the proxy and as everything that is not the proxy, and against the built program with signals: 56 tests. Each of nine controls was broken on purpose and a test failed every time. One test found a real fault first: connections outlived a shutdown whose drain time had run out.
- **Chosen here, within the plan** (`docs/security.md` states each; `AGENTS.md`, section 8, "The server"): the proxy proves itself with a secret header, one for each listener; settings come from the environment under `OWNRMM_` names, never `DATABASE_URL`; the server starts whether or not the database is up; `/healthz` is the operator listener's alone; the server drives hyper itself and takes axum without its JSON extractor; no static files are served by the server. The license ledger had thirteen crates filed under tests that sqlx links into the server; they are moved.
- **For the owner, none blocking:** Q-42 (the proxy's proof: the secret header as built, or a Unix socket that also stops a neighbour on the host from holding connections; default: as built, and `P1.9` proposes a socket if the host's contract allows one). Still open: the DNS for `ownrmm.com` (`P0.7`), and Q-39 to Q-41.
- **Next:** `P1.2` (operators, sessions, roles and step-up, Track S), with `P1.5` (the agent core, Track A) ready beside it. `P1.2`, `P1.3`, `P1.4`, `P1.8`, `P1.9` and `P5.3` each have a note "from `P1.1`".

## 2026-12-10 · `P1.2a` finished, split from `P1.2` (Phase 1 · The core slice)

`P1.2` was split on 2026-12-10 into `P1.2a`, below, and `P1.2b`, which is open in `BUILD.md` and holds every criterion that is not ticked here. The step as it stood before the split follows the finished half, word for word.

- [x] **P1.2a · Operators, sessions, roles and step-up, with a password and a TOTP code** · Track S, with D and P for what it added · Depends on: P1.1
  - [x] Password sign-in with Argon2id at recorded parameters and a mandatory TOTP code; opaque session tokens stored only as hashes; a cookie that is `HttpOnly`, `SameSite=Lax` and `Secure`. (Passkey registration and sign-in: `P1.2b`.)
  - [x] The first super-admin is created only by `ownrmm-cli bootstrap` on the server. There is no open sign-up page and no default credential.
  - [x] The four roles are enforced on the server for every route, proven by a test that walks the spec's permission table as each role, including an operator of a second tenant, who must see nothing.
  - [x] Each high-risk action (D-14) is refused without a TOTP proof made in the last five minutes and bound to the session. (A WebAuthn proof: `P1.2b`.)
  - [x] Sign-in is rate-limited per client and per account and does not reveal whether an account exists. Every sign-in, failure and step-up is in the audit log.
  - Evidence: `9f556f7`. On the owner's Mac against PostgreSQL 18.7: 200 tests in the workspace (49 new), with the database tests required to run; 28 controls broken on purpose, each failing a test. The built programs were run end to end: `migrate`, `bootstrap`, `serve`, a sign-in with a code computed by Python's `hmac`, a tenant created, and `audit verify` over both chains. One Argon2id hash at the recorded parameters took about 70 ms (Apple M5, release build, load average 7.5, so not a baseline).
  - CI: run `48672086148` on `9f556f7` passed: the Rust gates on Linux (database tests required, PostgreSQL 18), Windows and macOS, both Windows agent builds, and the web gate. The scripts job was skipped by the path filter: no script or workflow changed.
  - Reworded, with the reason (the handoff log has more): the first and fourth criteria are `P1.2`'s with passkeys and the WebAuthn proof taken out, which are `P1.2b`'s first two criteria. "Every route" is the eleven routes that exist: the walk reads the route table, so a route added later is walked without a change to the test, and every row of the table, with or without a route yet, is walked through the function each route's gate calls.
  - What it chose, each stated in `docs/security.md`, sections 11 to 16: Argon2id with 64 MiB, 3 passes and 4 lanes (RFC 9106's second recommendation); XChaCha20-Poly1305 for the sealed columns, each value bound to its column, row and key version, under `OWNRMM_SEALING_KEYS`; TOTP as RFC 6238 with a code accepted once; sessions of 12 hours, ended after 60 minutes unused (Q-45); a sign-in counts as the proof for its first five minutes (Q-44); `404` for another tenant and `403` for a role that may not or a missing proof; the first operator's password and seed are generated by the tool and printed once. GitHub's private vulnerability reporting was turned on for `dunamismax/ownrmm` (Q-36).

The step as it stood before the split:

- [ ] **P1.2 · Operators, sessions, roles and step-up** · Track S · Depends on: P1.1
  - [ ] Passkey registration and sign-in; password sign-in with Argon2id at recorded parameters and a mandatory TOTP code; opaque session tokens stored only as hashes; a cookie that is `HttpOnly`, `SameSite=Lax` and `Secure`.
  - [ ] The first super-admin is created only by `ownrmm-cli bootstrap` on the server. There is no open sign-up page and no default credential.
  - [ ] The four roles are enforced on the server for every route, proven by a test that walks the spec's permission table as each role, including an operator of a second tenant, who must see nothing.
  - [ ] Each high-risk action (D-14) is refused without a WebAuthn or TOTP proof made in the last five minutes and bound to the session.
  - [ ] Sign-in is rate-limited per client and per account and does not reveal whether an account exists. Every sign-in, failure and step-up is in the audit log.
  - Note (from `P1.1`): a route is a row in `operator_routes` (`crates/ownrmm-server/src/routes.rs`), and the tests that hold the two listeners apart read that table. The guard already refuses an unsafe method without the operator origin, so a cookie session needs no second defence against another site's page; it puts the client's key in the request's extensions for a route's own limit. Sign-in's limits are new `Rule`s and new limiters in `AppState`. A handler reads a body with `guard::read_body` and answers a refusal with a `Refusal`; random bytes for a token or an identifier come from `entropy::random_bytes`. Each number this step adds (Argon2id's parameters, a session's life, the step-up window, the sign-in limits) goes in `docs/security.md`, which also gains how to report a vulnerability. The WebAuthn, Argon2 and TOTP crates are pinned at first use, with their licenses.
  - Note (from `P0.6`): the tables for operators, passkeys, passwords, TOTP seeds and sessions exist, with no function yet that writes them: this step adds those to `ownrmm-db`, and a transaction for platform rows that appends to the platform's chain as `TenantTx::commit` does for a tenant's. It also chooses the cipher and holds the key for every *sealed* column (`docs/schema.md`, section 2). `TenantScope::for_operator` and `SuperAdminView::for_session` take an operator the caller has authenticated, and do not check a session's expiry.
  - Note (from `P0.4`): the permission table is section 10 of `docs/spec/multi-tenancy.md`, and the test that walks it is MT-80. It applies two readings the owner confirmed on 2026-12-10: Q-25 (what a technician may do beyond D-7's words) and Q-26 (step-up on more than D-14's five actions). An auditor does not read script output (Q-32). `docs/security.md` names GitHub's private vulnerability reporting as the way to report a vulnerability, and this step turns that repository setting on (Q-36).

## Handoff moved from `BUILD.md` on 2026-12-10 (after `P1.2a`)

**2026-12-10 · Community research and roadmap review.**

- Ranked seven operator needs in [the research notes](docs/community-priorities.md), with the surveys, field reports and limits of the evidence.
- Added acceptance cases to existing steps for stale compliance, job outcomes, inventory search, quiet alerts, remote support, backup evidence and independent installation and recovery.
- Put third-party Windows application patching first for post-1.0 investigation. The Windows lab walkthrough is the first opportunity to collect evidence from prospective operators.

## Handoff moved from `BUILD.md` on 2026-12-10 (after the walkthrough became `P1.10`)

**2026-12-10 · `P0.6` finished: `ownrmm-db`, the tenant schema and the audit chains (pushed; nothing to deploy: there is no server yet, and the site still waits on DNS).**

- **Built:** three migrations (37 tables, row-level security on the 24 a tenant owns, ten `x_` functions that are the only way across tenants), and in Rust a pool no other crate can reach, `TenantScope` and `TenantTx`, the audit chains with a verifier that reads in pages (`ownrmm-cli audit verify`), and the jobs table as a queue. `docs/schema.md` explains every table, index and function. The step is in `docs/build-history.md`.
- **Proven on PostgreSQL 18 by tests that walk the catalog,** so a table or function added later is covered or fails them: MT-73 to MT-79 and MT-90, each in a database of its own that is provisioned as the host's tool does it. Two deliberate breaks each failed a test. One test found a real mistake before it shipped: a claim written as a subquery in `FROM` ignored its `LIMIT` and took a device's whole queue (now MT-93, and a pitfall in `AGENTS.md`).
- **Different from the plan's words, on purpose:** each test has its own throwaway *database*, not schema, because the spec fixes the schema's name and derives the roles from the database's. `ownrmm-db` is given its identifiers and its time and makes neither. The spec gained MT-92 to MT-94 (how an entry is stored, how a sweep claims, how a view's audit entry is bounded) and a last section on what building it settled. `sqlx` is built with no TLS backend.
- **For the owner, none blocking:** Q-40 (may the database be on another machine? default: no, in 1.0) and Q-41 (metrics measure about 23 GB at 2,500 devices under Q-12's retention; default: keep Q-12 and let `P2.6` halve it by changing the tables' key first). Still open from before: the DNS for `ownrmm.com` (`P0.7`), and Q-39.
- **Next:** `P1.1` (the server skeleton, Track S), with `P1.5` (the agent core, Track A) ready beside it. Each of `P1.1` to `P1.4`, `P2.6`, `P2.7`, `P5.3` and `P6.3` has a note "from `P0.6`" saying what `ownrmm-db` already holds and what it still needs.

## 2026-12-10 · `P1.1` finished (Phase 1 · The core slice)

- [x] **P1.1 · Server skeleton and the security baseline** · Track S · Depends on: P0.5, P0.6
  - [x] `ownrmm-server serve` starts with a bounded database pool, structured logs and a graceful shutdown on `SIGTERM`; `ownrmm-server migrate` applies migrations.
  - [x] The agent API and the operator API listen on separate loopback ports and share no route, so the public hostname cannot reach an operator route even if the proxy in front is misconfigured. A test requests every operator route on the agent listener and gets `404`.
  - [x] `GET /healthz` reports status, revision and database from a real query, with `cache-control: no-store`, and `503` when the database is unreachable.
  - [x] From the first route: `Origin` checks on unsafe methods, request-body caps, rate limits keyed by a salted hash of the client address, and the response headers in [AGENTS.md](AGENTS.md#11-security-baseline).
  - Evidence: `003e416`. 56 tests of `ownrmm-server` pass on the owner's Mac against PostgreSQL 18.7 (load average 5 to 6): 36 of its parts, 13 that start the server on real sockets and ask it as the proxy would and as nothing but the proxy may, and 7 that run the built program, `migrate` on an unmigrated database and `serve` stopped by `SIGTERM` and `SIGINT` with exit code 0. Nine controls were each broken on purpose and a test failed every time; by hand, `curl` saw `200` with the commit in `revision`, `403` without the mark, `404` for `/healthz` on the agent listener and `403` for a `POST` without `Origin`.
  - Built to TM-12, TM-13, TM-27, TM-48 and PR-114, each named by its test. The proxy's mark is a secret header, one for each listener (Q-42). The agent listener has no route yet, so the four agent limits of the protocol's section 16 are defined and tested in the limiter and attached to their routes by `P1.3`; the operator API's own limit, 600 requests a minute for one client address, is enforced now. The health route is on the operator listener alone.
  - CI: run `48663026088` on `003e416` passed. The Rust gates ran the 49 tests inside the crate on Linux, Windows and macOS; the 7 of the built program on Linux and macOS and the 4 of them that need no signal on Windows; and on Linux, where a skipped database test is a failure, the three that use PostgreSQL 18.7, with `scripts/sqlx-prepare.sh --check` and the workspace check. Both Windows agent builds passed. The web and scripts jobs were not started: nothing of theirs changed.
  - Note (from `P0.6`): the server opens its pool with `ownrmm_db::Db::connect` (10 connections at most, `MAX_POOL_CONNECTIONS`) and migrates with `ownrmm_db::migrate`. `ownrmm-db` makes no identifier and reads no clock: the server passes both, so this step chooses the server's random source. `GET /healthz` needs one new function in `ownrmm-db` for its real query. Server tests get a real database from `ownrmm_db::testing::TestDatabase` (feature `test-support`, a dev-dependency), and arrange their fixtures through `ownrmm-db`'s own functions, since no other crate holds SQL.
  - Note (from `P0.5`): every body and frame from an agent is read with `ownrmm_proto` (`enroll::verify_enroll_request`, `channel::decode_agent_frame`), never with axum's JSON extractor or `serde_json` directly: one parser decides what a message says (AGENTS.md, section 8). `api::Health` is `GET /healthz`'s body; add each route's types to `crates/ownrmm-proto/src/api.rs` and regenerate `web/src/lib/api/types.ts`.
  - Note (from `P0.4`): on a host that other sites share, a loopback port is open to every local account. The threat model's TM-48 requires that only the reverse proxy can reach either listener and that the client address is believed only from it (`docs/spec/protocol.md`, PR-114): a Unix socket, or a mark the proxy adds and the server requires. The rate limits and their defaults are the spec's section 16.

## Handoff moved from `BUILD.md` on 2026-12-10 (after `P1.1`)

**2026-12-10 · `P0.5` finished, and the site of `P0.7` built (pushed; nothing deployed: the site waits on DNS).**

- **Built:** every message of protocol v1 as a Rust type, in a pure crate: one strict JSON parser that every decoder goes through, Ed25519 envelopes with a purpose and a key family, enrollment, the handshake, the frames, jobs, release manifests, the audit entry's canonical bytes and chain verifier, and the first operator API types with `web/src/lib/api/types.ts` generated from them. A test caught one real bug before it shipped: a `hello` was held to its own size limit when written, but not to a lower limit the server had stated for every frame. The step is in `docs/build-history.md`.
- **The specs changed first, as the rules require.** PR-144 says how a job marks a secret parameter (`secret_env`), and its independent second reading found thirteen things, among them a job that could be asked for after its secret was erased; PR-75, PR-139 and PR-143 changed with it. MT-91 fixes an audit entry's bytes, which no rule did. Each addition is listed at the end of its spec.
- **Chosen here, within the plan** (each is in `AGENTS.md`, sections 6 to 8): no decode error carries its input and no `Debug` shows a parameter or a key; encoding refuses what decoding would; a build trusts no release key until `P4.5` adds one; the fuzz harness is a package outside the workspace, not an eighth crate; the crates for `P0.5` were pinned in the step's own commit, not a separate one, because one session took the steps in turn.
- **`P0.7`, first half:** `site/` is a prerendered page with no JavaScript under a policy of `default-src 'none'`, with the console's pinned versions and gate, and CI runs it. No DNS was changed and nothing is deployed; the step lists the records for the owner.
- **For the owner, not blocking:** the DNS for `ownrmm.com` (`P0.7`), and Q-39 (may a schedule run a script with a secret parameter? default: no). **Next:** `P0.6`, which pins `sqlx` first; `P1.5` is also ready.

## Handoff moved from `BUILD.md` on 2026-12-10 (community roadmap review)

**2026-12-10 · The owner answered Q-25 to Q-29 and settled nine more decisions (docs only; nothing to deploy).**

- **Answered as the specs proposed:** Q-25 (a technician may reboot a machine and run RustDesk's verified installer), Q-26 (step-up on the further actions of MT-71), Q-27 (two release keys) and Q-28 (the global exclusion list for 1.0, with per-rule entries stored and not applied).
- **Answered differently:** Q-29. A parameter declared secret is recorded in the audit entry by name only, with no value and no hash, because a hash of a short secret in a permanent log can be guessed. The threat model gained TM-50; `P1.4` adds the marking to the protocol spec and builds it.
- **Confirmed from the specs (Q-30 to Q-32):** network protection and PUA protection start in `audit`; a Windows Server is left alone until its primary antivirus is declared; an auditor does not read script output. The threat model's row for an auditor's session said otherwise and is corrected.
- **Operations (Q-15, Q-21, Q-33 to Q-38):** a pool of 10 or fewer; the lab is not built, and the owner builds it before `P1.6`; for `ownrmm.com` the session reports the records and the owner adds them; the hostnames are `rmm-agent` and `rmm` under the business domain; a missing Caddy module stops the session; vulnerability reports go through GitHub's private reporting; the owner already has an Apple Developer ID; a new question gets a safe default and is raised at the next check-in.
- **Next:** unchanged. Pin the crates for `P0.5` and `P0.6` in one small commit, then `P0.5`.

## 2026-12-10 · `P0.6` finished (Phase 0 · Foundations)

- [x] **P0.6 · `ownrmm-db`: the tenant schema and the audit log** · Track D · Depends on: P0.1, P0.4
  - Spec: `docs/spec/multi-tenancy.md`.
  - [x] Forward-only sqlx migrations create tenants, sites, operators and their tenant roles, enrollment tokens, devices and device keys, scripts, jobs and their output, policies and their assignments, compliance, patch status, metrics, alerts and audit events. `docs/schema.md` explains each table and index.
  - [x] Every tenant-owned table carries `tenant_id` and references its parents through composite `(tenant_id, id)` keys. A test tries every cross-tenant link the schema could allow, and the database itself refuses each one.
  - [x] A tenant-scoped query can only be written through a `TenantScope` that sets tenant context with transaction-scoped `SET LOCAL` / `set_config(..., true)` inside an explicit transaction. With row-level security on (Q-8), tests connecting as the server's role prove that: the wrong or unset tenant reads nothing and writes nothing; tenant context never leaks across reused `sqlx` pool connections; and every pre-tenant or cross-tenant path specified in `docs/spec/multi-tenancy.md` works without giving the `web` role unrestricted direct table access.
  - [x] `audit_events` is append-only and hash-chained per tenant. The server's role has no `UPDATE`, `DELETE` or `TRUNCATE` on it, concurrent writers cannot fork the chain, and a verifier command detects any edited, removed or reordered row (R-10).
  - [x] Owner, web and migration roles in schema `app`, as the host provisions them; the server's role cannot run DDL. A secret is stored hashed when it is only ever compared (tokens) and encrypted when it must be read back (TOTP seeds), never in plain text.
  - [x] The jobs table works as a queue with `FOR UPDATE SKIP LOCKED`, and a test with competing workers shows no job taken twice or lost.
  - [x] Tests run against PostgreSQL 18, each in its own throwaway database, and refuse a database whose name lacks `test`. `.sqlx/` is committed and checked in CI.
  - Evidence: `1930569`. Three migrations (37 tables, 10 cross-tenant functions) and 26 database tests that pass on PostgreSQL 18.7 on the owner's Mac (load average 7 to 9), each in a database of its own that is provisioned as the host's tool does it; two deliberate breaks (a session-level tenant setting, a query without its tenant condition) each failed a test. `docs/schema.md` holds the measurements: every tenant-scoped statement uses a tenant-leading index at 10,000 devices and 200,000 jobs, and metrics at 2,500 devices are about 23 GB (Q-41).
  - Reworded, with the reason (the handoff log has more): "users" is *operators* and "jobs and executions" is *jobs and their output*, as MT-5 and MT-9 name them; "throwaway schema" is *throwaway database*, because the spec fixes the schema's name and derives the roles from the database's. For the fifth criterion the schema holds only hashes and sealed values, by `CHECK`; the cipher that seals is `P1.2`'s.
  - CI: run `48655332961` on `1930569` passed all eight jobs. The Linux job ran the 26 database tests on PostgreSQL 18.7, with an unset database URL made a failure, and then `scripts/sqlx-prepare.sh --check` with sqlx-cli 0.9.1; the Windows and macOS jobs build the crate and skip the database tests, having no database.

## Handoff moved from `BUILD.md` on 2026-12-10 (after `P0.6`)

**2026-12-10 · `P0.4` finished: the four specs, read twice (pushed; nothing to deploy).**

- **Written:** `docs/spec/protocol.md`, `multi-tenancy.md`, `threat-model.md` and `defender-baseline.md`, with `defender-baseline-sources.md` recording what Microsoft's documentation said that day. Every rule has a permanent identifier (`PR-n`, `MT-n`, `TM-n`, `DF-n`) that its test will carry. The step is in `docs/build-history.md`.
- **Chosen here, within the plan:** JSON over WebSocket text frames, with signed envelopes whose signature covers the exact payload bytes and a purpose; a journal on the agent that makes a job run at most once; cross-tenant access only through `SECURITY DEFINER` functions named `x_`; the policy merge defined as a fold; a compiled policy that always carries every value. The second pass (two independent readings, 69 findings) changed a good deal: read each spec's last section before building from it.
- **Different from what the plan's words suggest, on purpose:** on Windows, script parameters travel in the environment, never the command line (PR-135). Network protection and PUA protection start in `audit`, not `block`, and a built-in value never loosens a machine (DF-17, DF-61). A Windows Server is not enforced until an operator says which antivirus is primary there (DF-60). Output is capped at 256 KiB, as Q-11 says.
- **For the owner, none blocking:** Q-25 to Q-29, each with a proposed default the specs use meanwhile. Q-26 (step-up on more than D-14's five actions) should be answered before `P1.2`; Q-28 (per-rule exclusions have no documented local interface) before `P2.2`.
- **Next:** pin the crates for `P0.5` and `P0.6` in one small commit, then `P0.5`. `P2.2` must settle the thirteen things Microsoft's documentation leaves open (baseline, section 11) on lab machines before it writes code.

## 2026-12-10 · `P0.5` finished (Phase 0 · Foundations)

- [x] **P0.5 · `ownrmm-proto`: wire types and signatures** · Track P · Depends on: P0.1, P0.4
  - Spec: `docs/spec/protocol.md`.
  - [x] Every message in the spec is a Rust type with a version. Decoding untrusted bytes returns a typed error and never panics, allocates from an unchecked length, or reads past a stated limit.
  - [x] Device identity: Ed25519 key generation, the signed challenge-response, and its verification, checked against the RFC 8032 test vectors. A signature made for one purpose (a handshake, a job, a manifest) is refused for any other.
  - [x] Release manifests: parsing, and verification against a compiled-in public key, refusing a wrong key, a changed byte, a version older than the installed one, and a manifest for another target. Tests use a development key that no release build trusts.
  - [x] The operator API's request and response types generate TypeScript into `web/src/lib/api/` (for example via `ts-rs`, pinned ahead of Wave 3 and gated behind an optional Cargo feature or codegen-only path so it never enters `ownrmm-agent`'s release dependency tree), and a test fails when the generated files are stale.
  - [x] Property tests round-trip every message, and a fuzz target runs against every decoder.
  - [x] The crate has no I/O, no async runtime and no system clock.
  - Note (from `P0.2`): a change under `crates/ownrmm-proto/` already starts both the Rust gate and the web gate in CI, so the stale-types test needs no new job if `cargo test` runs it.
  - Note (from `P0.4`): the encoding, the envelope and its purposes, and every limit are PR-9 to PR-26 and section 16 of the spec. Two more pure functions belong here because the server, the verifier and the tests must agree on their bytes: the audit entry's canonical form and hash (`docs/spec/multi-tenancy.md`, MT-47) and the handshake and enrollment payloads (PR-31, PR-45).
  - Evidence: `6ed7479` (code) and `1e2aa18` (the spec rules it needed: PR-144, MT-91). On the owner's Mac, 38 unit tests and 25 integration tests pass with and without every feature: the five RFC 8032 vectors, copied from the RFC by script; a signature refused for every other purpose and key family; 7 property tests of 300 cases each that round-trip every message and hand arbitrary and damaged bytes to every decoder. The stale-types test was seen to fail on a changed `web/src/lib/api/types.ts`, `cargo tree` shows no `ts-rs` or `proptest` in `ownrmm-agent`'s release tree, and the fuzz target ran 5,361,790 inputs in 181 s with no crash (load average 5).
  - CI: run `48642237953` on `6ed7479`: the path filter, the scripts and workflow checks, the Rust gate on Linux (with `test-check-workspace.sh`, which resolves offline) and on Windows Server 2025, the agent's release build for x64 and ARM64 Windows, the web gate and the Rust gate on macOS all passed (the macOS job waited some minutes for a runner). Run `48643485795` on `3af8a87`, two commits later, passed all eight jobs again.
  - Note: a build trusts no release key yet (`RELEASE_PUBLIC_KEYS` in `crates/ownrmm-proto/src/manifest.rs` is empty), so it accepts no update: `P4.5` adds the owner's public keys. The operator API's types are the few every route shares; each route adds its own from `P1.1`.

## Handoff moved from `BUILD.md` on 2026-12-10 (after `P0.5`)

**2026-12-10 · `P0.2` finished: continuous integration (pushed; nothing to deploy).**

- **Built:** `.github/workflows/ci.yml` runs on every push to `main`: a path filter, then the Rust gate on Linux (with a `postgres:18` service), Windows and macOS, a release build of `ownrmm-agent` for x64 and ARM64 Windows, the web gate with all five browser projects, and shellcheck, actionlint and the workflow checks. All eight jobs passed on the first run (`48620078673`); a prose-only push ran the filter alone (`48621405465`). The step is in `docs/build-history.md`.
- **Chosen here, within the plan** (each is in `AGENTS.md`, section 7): the filter compares a push with the last run that *passed*, so a failure is not forgotten by a prose-only push after it; a path with no rule starts every job, and `scripts/test-ci-filter.sh` fails while a tracked file has none; `scripts/check-workflows.sh` holds the pinned actions, the read-only token, the absence of secrets and the no-repeated-version rule, with a test that proves each check fails when it should.
- **Read on the host (Q-7 covers reading):** the platform contract's PostgreSQL section. Two facts matter later and are noted where they apply: the web role gets `UPDATE` and `DELETE` on every table by default (`P0.6` must revoke them on `audit_events`), and its connection limit is 12 (Q-15's pool of 20 does not fit as provisioned).
- **Notes left on later steps:** `P0.5`, `P0.6`, `P0.7`, `P1.6` and `P4.4` each have a `Note (from P0.2)` saying what CI already does for them and what they must add.
- **Next:** `P0.4`, the four specs.

## Handoff moved from `BUILD.md` on 2026-12-10 (after the owner's answers to Q-25 to Q-38)

**2026-12-10 · `P0.1` finished: the workspace skeleton and pinned toolchains (pushed; nothing to deploy).**

- **Built:** `LICENSE` (MIT), `.gitignore`, `.gitattributes`; a Cargo workspace of seven crates on Rust `1.99.1` that compile with a doc comment and nothing else; `scripts/check-workspace.sh` and its own test; `web/` as a static SvelteKit `3.4.0` placeholder on the host baseline; `CONTRIBUTING.md`; and `licenses/`. `AGENTS.md` sections 4, 6, 7, 8, 13 and 14 now say what was actually run and pinned. The step is in `docs/build-history.md`.
- **Chosen here, within the plan** (each is in `AGENTS.md`): no third-party crate is pinned until first use; `unwrap` and `expect` are clippy errors outside tests; `ownrmm-agent` carries its own lint tables because `forbid` cannot be relaxed; the wall script also refuses an eighth crate, a direct `sqlx` dependency outside `ownrmm-db`, and any operating-system TLS crate in the agent (D-10).
- **The console under the strict policy:** SvelteKit writes an inline start-up script and an inline style on its route announcer. The build moves the first into a file and strips the second, then `scripts/check-csp.js` fails on anything inline or third-party. The security headers are listed once, in `web/scripts/lib/security-headers.js`.
- **Not done, on purpose:** no CI (`P0.2`), no `site/` (`P0.7`), no `docs/spec/` (`P0.4`). The Rust skeleton was built and tested on macOS only; Windows and Linux first build it in `P0.2`'s CI.
- **Next:** `P0.2` and `P0.4`, in either order or side by side. A single session takes `P0.2` first, so that every later push is checked on Linux and Windows.

## 2026-12-10 · `P0.4` finished (Phase 0 · Foundations)

- [x] **P0.4 · The four specs** · Track P · Depends on: none
  - [x] `docs/spec/threat-model.md`: what is protected, who attacks, where the trust boundaries are, and one table that says exactly what an attacker can do after taking each of: an enrollment token, one endpoint, an operator's session in each role, the public agent endpoint, the server process, the database, the host, the CI pipeline, and the release signing key. Every control names the test or check that will prove it, and every remaining risk is stated plainly, including the owner's instance sharing `ubuntu-vm` with public sites through 1.0 (R-6, Q-4).
  - [x] `docs/spec/protocol.md`: agent protocol v1. Enrollment; the challenge-response handshake and exactly what it signs; the frame envelope and its version; heartbeats; capability reporting; jobs and their acknowledgement; output streaming with decoupled backpressure (bounded agent-to-server flow control independent of slow browser viewers); policy delivery; reconnection with jittered backoff; revocation; size and rate limits; error and close codes; and the release manifest. It states the encoding, and that a signature always covers the exact bytes sent and names its purpose.
  - [x] `docs/spec/multi-tenancy.md`: tenants, sites, rings, tags and devices; which tables are tenant-owned and how composite keys bind them; `TenantScope` and the super-admin view; row-level security (Q-8) with transaction-scoped `SET LOCAL` / `set_config(..., true)` (never session-level `SET` across pooled connections) and the exact mechanism—within the host's three-role contract (owner, web, migration), such as tightly scoped `SECURITY DEFINER` functions with fixed `search_path`—for every pre-tenant and cross-tenant server path (operator sign-in/session lookup, `POST /v1/agent/enroll` token-hash lookup, agent handshake device-key lookup and batched presence writes, `FOR UPDATE SKIP LOCKED` job queue and alert workers, `super_admin` cross-tenant views, and platform-level audit events without a tenant); the policy cascade, its merge rule for each kind of setting, and provenance; and the four roles as a permission table.
  - [x] `docs/spec/defender-baseline.md`: every Defender setting OwnRMM manages, with its source in Microsoft's documentation, its allowed values, the hardened default, the Windows versions it applies to, how it is read and written, and what Tamper Protection, Group Policy, Intune or a third-party antivirus changes about what the agent may do (R-4), including Defender's passive mode beside another antivirus and what the agent does when that antivirus is removed and Defender becomes active (Q-22). The list of attack surface reduction rules and their GUIDs is taken from Microsoft's current documentation, never from memory.
  - [x] Each spec is read again in a second pass that looks for a missing case, and its corrections are recorded.
  - Built as: `docs/spec/protocol.md` (143 rules, `PR-n`), `docs/spec/multi-tenancy.md` (90 rules, `MT-n`), `docs/spec/threat-model.md` (49 controls, `TM-n`, each naming the step that builds it and the test that proves it), `docs/spec/defender-baseline.md` (63 rules, `DF-n`) and `docs/spec/defender-baseline-sources.md`, the record of what each page of Microsoft's documentation said on 2026-12-10.
  - Evidence: the `P0.4` commit (2026-12-10). The Defender facts were read that day from the 65 pages of learn.microsoft.com that the sources file lists; the 19 attack surface reduction rule GUIDs were copied by script and compared with the fetched page (19 of 19 equal). The multi-tenancy spec was written against the host's platform contract, section 7, read on `ubuntu-vm` at `ubuntu-vm-backup` commit `926d79b`. The second pass was two independent readings that returned 69 findings between them; each spec's last section lists what was closed (among them four ways a job could have run twice, a Windows Server with another antivirus being enforced as if Defender were primary, and a view bypassing row-level security) and what was not adopted. Every link, anchor and rule reference in the four specs resolves.
  - CI: not applicable beyond the path filter: the step is prose.
  - Deployed: not applicable. Nothing in this step is served anywhere.

## Handoff moved from `BUILD.md` on 2026-12-10 (after `P0.4`)

**2026-12-10 · The owner answered every open question and dropped Windows 7 (docs only; no code yet).**

- **Windows 7 is out (D-26):** no Windows 7 machine moves over from Datto. With the owner's approval `P0.3` (the Windows 7 proof) and `P1.7` (the Windows 7 agent) are deleted, `P2.3` became third-party antivirus and the Defender handover, and R-1 is retired. The floor is Windows 10 1809, Windows 11 and Server 2019, on x64 and ARM64 only. D-1, D-9, D-10 and D-18 were reworded to match; rustls with compiled-in roots stays. The crypto-provider and static-CRT checks moved to `P1.5` and `P1.6`.
- **Answers that change the plan:** standing approval for OwnRMM's own resources on `ubuntu-vm`, with DNS and shared services still gated (Q-7); the control plane stays on `ubuntu-vm` through 1.0 (Q-4); the unit starts at 1G/2G with a pool of 20 (Q-15); Cloudflare DNS-01 for the admin hostname (Q-19); the lab is Hyper-V on the tailnet (Q-5, Q-21).
- **The fleet (Q-22 to Q-24):** several tenants from the start, Active Directory with Group Policy, and Datto's antivirus, which leaves at cutover, so Defender must take over cleanly (`P2.3`, `P6.5`). RustDesk, Duplicati and B2 are in use. There is no deadline.
- **Confirmed as proposed:** Q-2, Q-3, Q-8 to Q-14, Q-16, Q-17 and Q-20. `LICENSE` will name Stephen Sawyer.
- **Next:** `P0.1`.

## 2026-12-10 · `P0.2` finished (Phase 0 · Foundations)

- [x] **P0.2 · Continuous integration** · Track O · Depends on: P0.1
  - [x] GitHub Actions runs on every push to `main`, behind a path filter: the Rust gate on Linux (against `postgres:18`), on `windows-latest` and on `macos-latest`; the web gate; and a build of `ownrmm-agent` for `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc` (D-26).
  - [x] Toolchain versions are read from `rust-toolchain.toml`, `web/.node-version` and `packageManager`, and repeated nowhere in a workflow. Every third-party action is pinned to a commit.
  - [x] `actionlint`, `shellcheck` and the path filter's own tests run in CI. A push that changes only prose runs the filter alone.
  - [x] The workflow's token is read-only and no secret is available to it yet.
  - Note (from `P0.1`): the Rust gate includes `./scripts/check-workspace.sh` (it needs `jq`) and `./scripts/test-check-workspace.sh`; the web gate includes `pnpm e2e`, which needs `pnpm exec playwright install --with-deps` on a Linux runner. The path filter needs rules for the root `clippy.toml`, `rustfmt.toml`, `rust-toolchain.toml` and each crate's `clippy.toml`. The repository is public (`gh repo view`, 2026-12-10), so standard runners cost nothing.
  - Built as: `.github/workflows/ci.yml` (jobs: path filter; scripts and workflows; Rust gate on Linux, Windows and macOS; agent build for both Windows targets; web gate), `scripts/ci-filter.sh` with `scripts/test-ci-filter.sh`, `scripts/check-workflows.sh` with `scripts/test-check-workflows.sh`, `scripts/pe-machine.sh` with `scripts/test-pe-machine.sh`, `scripts/ci-rust-toolchain.sh` and `scripts/ci-install-actionlint.sh`. The filter compares a push with the commit of the last run that passed, not with the push before it, and starts every job for a path no rule names.
  - Evidence: `9be0d37` and `d1b4b1f` (2026-12-10). Run `48620078673` passed all eight jobs: the Rust `1.99.1` gate on `ubuntu-26.04` (with a PostgreSQL 18.7 service), `windows-2025` and `macos-26-arm64`; both agent builds, each executable's own header read back as its target's processor; the web gate on Node `26.13.1` and pnpm `12.18.0` (22 unit and 20 browser tests); and shellcheck `0.11.0`, actionlint `1.7.12` and 30 + 50 + 9 script test cases. Run `48621405465`, a push of `CONTRIBUTING.md` and `README.md` alone, ran the filter and skipped every other job. `scripts/check-workflows.sh` holds the pins, the read-only token and the absence of secrets in CI, and `gh secret list` shows the repository has none.
  - CI: run `48620078673` (all jobs) and run `48621405465` (the filter alone), both green.
  - Deployed: not applicable. Nothing in this step is served anywhere.

## Handoff moved from `BUILD.md` on 2026-12-10 (after `P0.2`)

**2026-12-10 · Pre-build review tightened five traps before `P0.1` (docs only; no code yet).**

- **RLS and cross-tenant paths (`Q-8`, `P0.4`, `P0.6`):** required transaction-scoped `SET LOCAL` / `set_config(..., true)` (never session-level `SET` across pooled connections) and made `docs/spec/multi-tenancy.md` specify the mechanism—within the host's three-role contract—for sign-in, enrollment, agent handshake, batched presence, job/alert workers, `super_admin` views and platform-level audit events before migration 1 is written.
- **Decoupled script backpressure (`P0.4`, `P1.4`, `P1.6`):** reworded `P1.4`'s streaming criterion so backpressure from a slow or backgrounded browser tab never reaches the endpoint's child-process pipe (which would stall `powershell.exe`/`cmd.exe` until timeout), and required `P1.6` to keep draining stdout/stderr past the Q-11 cap.
- **Portable admin origin (`Q-19`) and Windows 7 CRT/import checks (`P0.3`, `R-2`):** shifted `Q-19`'s default from a machine-specific `ubuntu-vm.<tailnet>.ts.net` name (which would break passkeys if `Q-4` moves the control plane) to a host-independent business subdomain over tailnet IP with ACME DNS-01; sharpened `P0.3` to verify `/MT` static CRT consistency and check PE imports for Win8+ symbols such as `ProcessPrng` (`bcryptprimitives.dll`).
- **Shared-checkout git sync and Wave 3 deps (`BUILD.md`, `AGENTS.md`, `P0.5`):** replaced unconditional `git pull --rebase` (which aborts on another active track's dirty files) with fetch-then-push when `origin/main` is an ancestor and clean-tree rebase when diverged, forbade `--autostash`/`git stash` with active peers, added pre-wave dependency-pinning commits before Wave 3, and gated the TypeScript generator behind an optional feature so it stays out of `ownrmm-agent`.

## 2026-12-10 · `P0.1` finished (Phase 0 · Foundations)

- [x] **P0.1 · Workspace skeleton and pinned toolchains** · Track O, alone · Depends on: none
  - [x] `LICENSE` holds the MIT text with the copyright line `Copyright (c) 2026 Stephen Sawyer`, worded as in the owner's other MIT repositories, and `README.md` links to it. `.gitignore` covers build output, `node_modules/`, `artifacts/`, `.env` files and key material. `.gitattributes` keeps LF line endings, with CRLF only where a Windows file type needs it.
  - [x] `rust-toolchain.toml` pins Rust `1.99.1` with `clippy` and `rustfmt`. The root `Cargo.toml` is a workspace of the seven crates in [AGENTS.md](AGENTS.md#6-stack-and-layout), edition 2024, each compiling with a doc comment and nothing else, with `[workspace.lints]` (`unsafe_code` forbidden everywhere except the agent's operating-system backends) and exact-pinned `[workspace.dependencies]`.
  - [x] `scripts/check-workspace.sh` fails when a crate breaks a dependency wall of [AGENTS.md](AGENTS.md#6-stack-and-layout): the agent crates never reach `sqlx` or `ownrmm-db`, the server never depends on an agent crate, and `ownrmm-proto` and `ownrmm-policy` have no I/O or async dependency. It checks normal, build and dev dependencies on every target.
  - [x] `web/` is a SvelteKit 3 project on the host's baseline versions (read from `config/web-platform.json` on the host over SSH, Q-7) with `@sveltejs/adapter-static`: one placeholder page, a strict Content-Security-Policy with a build check that fails on inline script or style, Vitest, and Playwright with `@axe-core/playwright`.
  - [x] `CONTRIBUTING.md` says how to set up a machine and run each gate. `licenses/` records every third-party crate and package with its exact version and license.
  - [x] Every command in [AGENTS.md](AGENTS.md#7-commands) that applies yet has been run, and that section and its toolchain table are corrected to match what was pinned.
  - Evidence: the `P0.1` commit (2026-12-10), on the owner's Mac (macOS arm64, load average 4 to 5.5). Rust `1.99.1`: `cargo fmt --check`, clippy with `-D warnings`, `cargo test --workspace --locked` and the release build pass over seven crates with no third-party crate; `scripts/check-workspace.sh` passes, and `scripts/test-check-workspace.sh` shows it refusing 23 deliberately broken workspaces and passing 3 sound ones. Web on the host baseline (`ubuntu-vm-backup` commit `926d79b`, 22 packages): `pnpm check`, `pnpm lint`, `pnpm test` (22 tests) and `pnpm build` pass from a frozen install; the build was seen to fail on a style attribute, on an inline script and on a third-party stylesheet; and `pnpm e2e` passes 20 of 20 in five browser projects (strict policy on every response, no console error, no request to another origin, WCAG 2.2 AA in light and dark).
  - Deployed: not applicable. Nothing in this step is served anywhere.

## Handoff moved from `BUILD.md` on 2026-12-10

**2026-12-10 · The plan reviewed and the three foundational documents written (no code; nothing deployed).**

- **Written:** `README.md`, `AGENTS.md` and this file, from the owner's plan of the same day, in the form of the owner's other repositories (elchess, Spring Tide, Rust From The Ground Up, C From The Ground Up, RiverMind Poker). `origin` now pushes to both GitHub and Codeberg.
- **Changed from the plan, each for a stated reason:** the Windows 7 proof moved from Phase 1 to `P0.3` (R-1, R-2). Steps were added for things the plan's feature list had and its phases did not: metrics and monitors (`P2.6`), schedules and triggers (`P2.7`), signed-script mode (`P4.6`), OpenID Connect (`P5.4`) and operations (`P6.3`). The agent and operator APIs listen on separate loopback ports (`P1.1`). Everything else the review raised is an open question with a proposed default (Q-5 to Q-20), not a change.
- **Checked today:** Rust `1.99.1`, Node `26.13.1` and pnpm `12.18.0` are installed on the Mac. Both remotes exist and were empty. `ownrmm.com` has no DNS records. Rust's `*-win7-windows-msvc` targets are Tier 3 with no prebuilt standard library, and the standard Windows targets need Windows 10 (rustc book). rustls uses `aws-lc-rs` by default, which needs cmake to build, with `ring` as the alternative (rustls documentation). Azure Trusted Signing is now Artifact Signing, USD 9.99 a month on the Basic plan (Microsoft's pricing page).
- **Not checked:** the host. The plan's release path and ports are unverified against the platform contract, and `4330` is known to be taken. No library version beyond the three toolchains has been looked up; `P0.1` pins them.
- **Next:** `P0.1`. What the owner is asked for first is under **Waiting on the owner** in **Now**.
