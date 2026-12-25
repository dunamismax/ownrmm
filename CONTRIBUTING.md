# Contributing to OwnRMM

How to set up a development machine from nothing and run every check. Read [AGENTS.md](AGENTS.md) for the conventions and invariants, the manual it links for [the area you will edit](AGENTS.md#scoped-manuals-read-before-editing-that-area), and **Now** in [BUILD.md](BUILD.md) for what is being built.

OwnRMM is MIT licensed ([LICENSE](LICENSE)). By contributing you agree that your work is distributed under it. OwnRMM is written clean-room: do not read, copy or translate the source of any other RMM or remote-support product while working on it ([AGENTS.md](AGENTS.md#8-conventions-and-invariants)).

> **This software runs commands as `SYSTEM` on other people's computers.** Development builds talk only to lab machines. Never put a token, a key or a real hostname in this repository, a log or a commit message.

## What you need

Every version is pinned exactly, and a check fails on any other.

| Tool | Version | How it is pinned |
| --- | --- | --- |
| Rust (`cargo`, `clippy`, `rustfmt`) | `1.99.1` | [rust-toolchain.toml](rust-toolchain.toml): `rustup` installs it on the first `cargo` command |
| Node.js | `26.13.1` | [web/.node-version](web/.node-version) and `engines.node`. Build and test only: nothing runs on Node in production |
| pnpm | `12.18.0` | `packageManager` in [web/package.json](web/package.json) |
| A C compiler | any recent | The agent's TLS cryptography (`aws-lc-sys`) is C and assembly that `cargo` compiles: Xcode's command line tools on macOS, `build-essential` on Linux, Microsoft's C++ build tools on Windows. A Windows x86-64 build also needs the [NASM](https://www.nasm.us) assembler on `PATH`, and fails without it ([.cargo/config.toml](.cargo/config.toml)) |
| `jq` | any recent | `scripts/check-workspace.sh` reads `cargo metadata` with it |
| `shellcheck`, `actionlint` | any recent | lint the shell scripts and the GitHub Actions workflows |
| `perl` | any recent | ships with macOS and Linux; one script test edits files with it |
| PostgreSQL | `18` | any local server; the database tests make and drop their own databases beside the one `OWNRMM_TEST_DATABASE_URL` names |
| sqlx-cli | the version of `sqlx` in `Cargo.lock` | `./scripts/ci-install-sqlx-cli.sh`; needed only to change a query or a migration |
| Git | any recent | |

On macOS with Homebrew:

```sh
brew install rustup jq shellcheck actionlint postgresql@18
rustup-init                       # then open a new shell
```

Install Node `26.13.1` and pnpm `12.18.0` with a version manager that reads `.node-version` (`mise`, `fnm`, `nvm`) or from nodejs.org and pnpm.io. Do not use `npm`, `npx`, `yarn` or `bun` in this repository.

## First setup

```sh
git clone https://github.com/dunamismax/ownrmm.git
cd ownrmm
cargo build --workspace --locked
cd web
pnpm install --frozen-lockfile
pnpm exec playwright install      # the browsers the tests drive, once per machine
```

## Rust

From the repository root. Always pass `--locked`.

```sh
export OWNRMM_TEST_DATABASE_URL=postgres://localhost/ownrmm_test OWNRMM_TEST_DATABASE_REQUIRED=1  # create the test database first (below)
unset DATABASE_URL
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test -p ownrmm-policy --locked     # one crate, the inner loop
cargo build --release --workspace --locked
./scripts/check-workspace.sh             # the dependency walls and workspace rules
./scripts/test-check-workspace.sh        # proves that check fails when it should; run it after changing the check
```

For Windows agent changes run `./scripts/check-windows-agent.sh` on macOS or Linux. The [agent manual](crates/ownrmm-agent/AGENTS.md) covers the optional native test loop on the designated development VM.

The workspace is seven crates under [crates/](crates/), and the compiler and `scripts/check-workspace.sh` hold the walls between them ([AGENTS.md](AGENTS.md#6-stack-and-layout)):

- **`unsafe` is forbidden** in every crate except under `crates/ownrmm-agent/src/os/`, where the operating system demands it. `ownrmm-agent` repeats the workspace lint tables in its own manifest with `unsafe_code = "deny"`; change both together.
- **The wire types have three more checks.** `cargo test -p ownrmm-proto --all-features --locked` runs them with the development release key trusted. A test that proves a rule of a spec carries the rule's identifier in its name, so `grep -ri "pr_24" crates/` finds the proof of PR-24. And the decoders have a fuzz target, which needs a nightly toolchain and `cargo install cargo-fuzz`; from `crates/ownrmm-proto/`:

  ```sh
  cargo +nightly fuzz run decode fuzz/corpus/decode fuzz/seeds -- -max_total_time=180 -max_len=8192
  ```

  `fuzz/seeds/` holds one valid example of every message, so the fuzzer starts from real frames. After adding a message type, add it to `print_the_fuzz_seed_corpus` in `crates/ownrmm-proto/tests/protocol.rs`, below the marked line there, and write the files again, from the repository root. Adding below the line keeps the files of earlier messages at their numbers: a test reads the first 22 as the bytes an earlier build wrote.

  ```sh
  set -o pipefail
  cargo test -q -p ownrmm-proto --locked --test protocol print_the_fuzz_seed_corpus -- --ignored --nocapture | grep '^SEED ' | cut -c6- | awk '{ file = sprintf("crates/ownrmm-proto/fuzz/seeds/%02d.json", NR); printf "%s", $0 > file; close(file) }'
  ```

  The readers of a WebAuthn response have seeds of their own, taken from the fixtures: a request's `credential`, client data, authenticator data, an attestation object and a key of each algorithm. After changing a reader, or the cases the seeds are taken from, write them again:

  ```sh
  set -o pipefail
  cargo test -q -p ownrmm-proto --locked --test webauthn_readers print_the_webauthn_fuzz_seeds -- --ignored --nocapture | grep '^WEBAUTHN-SEED ' | while read -r _ name hex; do printf '%s' "$hex" | xxd -r -p > "crates/ownrmm-proto/fuzz/seeds/webauthn-$name.bin"; done
  ```

  A crash the fuzzer finds is a bug: add the input as a test before fixing it.
- **`ownrmm-proto` and `ownrmm-policy` are pure:** no I/O, no async runtime, no clock. Each carries a `clippy.toml` that bans the clock, the file system, the network, processes and threads. Pass time and randomness in.
- **The agent crates never reach `sqlx`, `ownrmm-db` or `ownrmm-server`,** and never an operating system's TLS stack or trust store. Nothing on the server side depends on an agent crate. Only `ownrmm-db` depends on `sqlx`.
- **`unwrap` and `expect` are refused outside tests.** Return an error instead; where a value truly cannot be absent, say why with `#[expect(clippy::expect_used, reason = "...")]`.

### Adding a crate dependency

1. Pin it exactly in `[workspace.dependencies]` in the root [Cargo.toml](Cargo.toml) (`name = "=1.2.3"`), and take it in the crate with `name.workspace = true`.
2. Add its row, and a row for every crate it brings in, to [licenses/rust-crates.md](licenses/rust-crates.md), with versions and licenses read from `cargo metadata --locked`. Confirm each license is compatible with MIT.
3. For a direct dependency of `ownrmm-agent-core` or `ownrmm-agent`, add a row to [licenses/agent-dependencies.md](licenses/agent-dependencies.md) saying why the agent needs it. Every crate there runs as `SYSTEM` on every endpoint, so the bar is high.

### The database

`ownrmm-db` is the only crate that holds SQL. [docs/schema.md](docs/schema.md) explains every table, index and function, and [docs/spec/multi-tenancy.md](docs/spec/multi-tenancy.md) is what they are built from.

```sh
createdb ownrmm_test                                         # once
export OWNRMM_TEST_DATABASE_URL=postgres://localhost/ownrmm_test
cargo test -p ownrmm-db --locked
```

- The tests never write to the database that variable names. Each test makes a database of its own beside it, with the three roles the host would make (`crates/ownrmm-db/provision/`), applies every migration as the migration role, and drops it all when it passes. The role in the URL must therefore be allowed to create databases and roles, and the database's name must contain `test`: any other name is refused.
- With the variable unset, each database test prints `SKIPPED` and passes without having run. Set it. CI's Linux job sets `OWNRMM_TEST_DATABASE_REQUIRED=1` as well, which makes an unset variable a failure.
- A build needs no database: the query macros read `.sqlx/`. After changing a query or a migration, run `./scripts/sqlx-prepare.sh` and commit `.sqlx/`; CI runs it with `--check`. `./scripts/sqlx-prepare.sh --keep` leaves a migrated database in place and prints a `DATABASE_URL` for it, to write queries against.
- **Never edit a migration that has been applied anywhere.** Add a new file. sqlx stores each file's checksum and refuses to run when one has changed.
- **A new table** goes in [MT-9 or MT-10](docs/spec/multi-tenancy.md) first, its migration, [docs/schema.md](docs/schema.md) and the lists in `crates/ownrmm-db/src/tests/mod.rs`. Catalog tests check the database against the lists, but nothing checks the two documents, so read them again yourself. A tenant-owned table also needs a row for each fixture tenant in `seed_tenant` there, so that the isolation tests have something to try.
- **A new query** is a method on `TenantTx` that names `tenant_id` in its `WHERE` clause. Row-level security is the second barrier, not the first.

### The server

`ownrmm-server` has two commands, `serve` and `migrate`, and reads every setting from its environment: several of them are secrets, and a command line is readable by every local account. [docs/security.md](docs/security.md) states what it enforces and every number it holds.

| Variable | What it is |
| --- | --- |
| `OWNRMM_DATABASE_URL` | The web role's connection string. A secret. |
| `OWNRMM_MIGRATION_DATABASE_URL` | The migration role's connection string, for `migrate` alone. A secret. |
| `OWNRMM_DATABASE_POOL` | Optional. The most connections the pool holds, 1 to 10. Default 10. |
| `OWNRMM_AGENT_LISTEN`, `OWNRMM_OPERATOR_LISTEN` | Where each API listens: a loopback address and a port, such as `127.0.0.1:4431`. Anything but loopback is refused. |
| `OWNRMM_AGENT_PROXY_SECRET`, `OWNRMM_OPERATOR_PROXY_SECRET` | The mark the reverse proxy adds to each listener's requests: 32 to 128 visible ASCII characters, and two different values. Secrets. |
| `OWNRMM_OPERATOR_ORIGIN` | The console's origin, exactly as a browser writes it in `Origin`: `https://rmm.example.com`. `http` is accepted for `localhost` and `127.0.0.1` alone. |
| `OWNRMM_AGENT_ORIGIN` | The agent origin's lowercase DNS hostname, matched against signed `audience` claims (PR-31, PR-33, PR-47), such as `rmm-agent.example.com` or `agent.localhost`. Must differ from `OWNRMM_OPERATOR_ORIGIN`'s host (D-16). |
| `OWNRMM_STATE_DIR` | Optional. An absolute directory for the audit watermark and the quarantine latch, which let the server notice at startup that its database was rolled back (TM-53). Unset, neither check runs. |
| `OWNRMM_RELEASE_DIR` | Optional. An absolute path of the folder with the agent's signed releases, which `ownrmm-cli release add` fills (PR-210). The server only reads it. Unset, it serves none and does not announce `update.v1`. |
| `OWNRMM_MIGRATE_LOCK_TIMEOUT_MS` | Optional, for `migrate` alone. How long a migration waits for a lock before it gives up, 100 to 300000. Default 5000. |
| `OWNRMM_SEALING_KEYS` | The keys that seal what the database must give back, such as a TOTP seed: `version:key` entries separated by commas, each key 32 bytes as 64 lower-case hexadecimal characters. A secret. `ownrmm-cli bootstrap` reads it too. Losing it loses every sealed value ([docs/security.md](docs/security.md#15-secrets-at-rest)). |

To run it on your own machine, against a throwaway database that is provisioned and migrated as the host's would be:

```sh
eval "$(./scripts/sqlx-prepare.sh --keep | head -1)"     # needs OWNRMM_TEST_DATABASE_URL; its output says how to drop the database
export OWNRMM_MIGRATION_DATABASE_URL="$DATABASE_URL"
export OWNRMM_DATABASE_URL="$(printf '%s' "$DATABASE_URL" | sed -e 's/_migration:/_web:/' -e 's/?.*//')"
unset DATABASE_URL                                       # or the next build checks every query against that database
export OWNRMM_AGENT_LISTEN=127.0.0.1:4431 OWNRMM_OPERATOR_LISTEN=127.0.0.1:4432
export OWNRMM_AGENT_PROXY_SECRET="$(openssl rand -hex 24)" OWNRMM_OPERATOR_PROXY_SECRET="$(openssl rand -hex 24)"
export OWNRMM_OPERATOR_ORIGIN=http://localhost:4197
export OWNRMM_AGENT_ORIGIN=agent.localhost
export OWNRMM_SEALING_KEYS="1:$(openssl rand -hex 32)"

cargo run -p ownrmm-server --locked -- migrate           # applies pending migrations, as the migration role
cargo run -p ownrmm-cli --locked -- bootstrap you@example.test 'Your Name'   # the first operator; prints a password and a TOTP secret, once
cargo run -p ownrmm-server --locked -- serve             # stops on Ctrl-C or SIGTERM

# In another terminal with the same variables: ask as the reverse proxy would.
curl -i -H "x-ownrmm-proxy: $OWNRMM_OPERATOR_PROXY_SECRET" -H 'x-ownrmm-client-address: 127.0.0.1' http://127.0.0.1:4432/healthz

# Sign in as the console would. A request that changes something carries the operator origin.
# The code is what an authenticator app shows for the TOTP secret that bootstrap printed.
curl -i -H "x-ownrmm-proxy: $OWNRMM_OPERATOR_PROXY_SECRET" -H 'x-ownrmm-client-address: 127.0.0.1' \
  -H "origin: $OWNRMM_OPERATOR_ORIGIN" \
  -d '{"email":"you@example.test","password":"<the password>","totp":"<the six digits>"}' http://127.0.0.1:4432/api/v1/session

# The answer's set-cookie header holds the session. Send it back by hand; do not save it to a file in the checkout.
curl -i -H "x-ownrmm-proxy: $OWNRMM_OPERATOR_PROXY_SECRET" -H 'x-ownrmm-client-address: 127.0.0.1' \
  -H 'cookie: __Host-ownrmm_session=<value>' http://127.0.0.1:4432/api/v1/session
```

- **There is no default operator and no sign-up.** `ownrmm-cli bootstrap` creates the first operator of an instance and refuses to make a second. It reads `OWNRMM_DATABASE_URL` and `OWNRMM_SEALING_KEYS`, as the server does, and prints the generated password and TOTP secret to standard output once. Signing in needs both.
- **An operator who has lost every way to sign in** is given a setup token by a `super_admin`, through the API, and sets new credentials with it. The last `super_admin` has nobody to ask: `cargo run -p ownrmm-cli --locked -- operator recover you@example.test`, with `OWNRMM_DATABASE_URL` set, ends their sessions, removes their factors and prints a setup token once. Never paste what it prints anywhere.
- **The session cookie is always `Secure`.** `curl` sends it back over `http://127.0.0.1` only if you pass it yourself (`-H "cookie: __Host-ownrmm_session=<value>"`); browsers differ over a `Secure` cookie on `http://localhost`, so the browser tests use `https://localhost:4197` ([Web](#web)).
- **Nothing answers without the proxy's mark.** A plain `curl http://127.0.0.1:4432/healthz` is a `403`, by design: on a shared host any local account can reach a loopback port ([docs/security.md](docs/security.md#2-the-proxys-mark-and-the-client-address)). There is no switch that turns the mark off.
- **Do not name the server's database in `DATABASE_URL`.** sqlx's macros read that variable when the workspace is compiled. The server reads `OWNRMM_DATABASE_URL`.
- **`revision` in `/healthz` is `unknown`** unless the build was given the commit: `OWNRMM_REVISION=$(git rev-parse HEAD) cargo build -p ownrmm-server --locked`. A deploy does that.
- **The server's tests** (`cargo test -p ownrmm-server --locked`) start it on real sockets. The tests of the HTTP baseline need no database; the tests of sign-in, sessions and permissions each use a throwaway database from `OWNRMM_TEST_DATABASE_URL` and print `SKIPPED` without it. `crates/ownrmm-server/tests/program.rs` runs the built program and stops it with a signal.
- **A new route** is a row in `agent_routes` or `operator_routes` in `crates/ownrmm-server/src/routes.rs`, and nowhere else. The tests read those tables, so the route is at once among those that must be a `404` on the other listener, and among those walked as each role. Its row says what it asks of its caller: `Open`, `Session`, or an `Action`, which is one row of the permission table in `authz.rs`. A handler behind an `Action` takes `Extension<Granted>` and calls `granted.confirm(facts)` before it does anything: that is where it gets the operator and the tenant. It reads a body with `respond::read_json`; its request and response types go in `crates/ownrmm-proto/src/api.rs`, and a change that it makes is one audit entry, written in the same transaction.
- **A change to the permission table** is made in `docs/spec/multi-tenancy.md`, section 10, and in `authz.rs` together. A test compares the two, cell for cell.
- **A new number** (a limit, a timeout, a size) is a field of `Bounds` in `state.rs` and a row in [docs/security.md](docs/security.md), in the same commit.

## Web

From `web/`.

```sh
pnpm dev                          # the development server, on http://localhost:5173
pnpm check && pnpm lint && pnpm test && pnpm build
pnpm format                       # fixes what the Prettier half of pnpm lint reports
pnpm e2e                          # Chromium, Firefox and WebKit, desktop and phone
pnpm e2e e2e/placeholder.e2e.ts --project chromium
pnpm preview                      # serves build/ with the security headers, to look at by hand; /style is the design kit
pnpm stack                        # a throwaway database, a real ownrmm-server and the built console in front of it
pnpm e2e:server                   # the browser tests with that stack behind them, the ones that sign in included
```

The browser tests run against the production build, so run `pnpm build` first. They start the local console origin (`scripts/serve-build.js`) on `https://localhost:4197` (`E2E_PORT` changes the port), which sends the console's security headers. It is served over TLS with a certificate made in memory for the run, which only the test browsers accept: the session cookie is `Secure`, and WebKit will not keep it from plain `http`. Nothing is added to your keychain. File arguments come before `--project`.

`pnpm stack` and `pnpm e2e:server` need `OWNRMM_TEST_DATABASE_URL` (as [the database tests](#the-database) do), `cargo`, `psql` and sqlx-cli. `pnpm stack` builds the server, makes and migrates a database, creates the first operator and serves the console at `http://localhost:4197`, forwarding `/api/*` and `/healthz` to the server as the reverse proxy would. It prints that operator's password and TOTP secret once; Ctrl-C stops the server and drops the database. Chromium and Firefox keep the session cookie from that address, and WebKit does not, as Playwright's builds of each measured on 2026-12-13. For Safari, start it with `OWNRMM_CONSOLE_TLS=1` and accept the browser's warning for that page; that was verified in Playwright's WebKit with the certificate accepted, and not yet by hand in Safari itself. Without `pnpm e2e:server`, the tests that need a server are skipped and say so. CI runs `pnpm e2e:server` in a job of its own, with `OWNRMM_E2E_STACK_REQUIRED=1`: there a test that needs the server and did not run and pass, in any browser, fails the job. A test that needs the server carries the tag `@server` (`SERVER_TAG` in `e2e/lib/stack.ts`) beside its skip.

Rules the build and the tests enforce:

- **A strict Content-Security-Policy, with no inline script or style.** `pnpm build` ends with `scripts/check-csp.js`, which fails on an inline `<script>` or `<style>`, a `style` attribute or `style:` directive, an inline event handler, an `{@html}` tag, or anything loaded from another origin. Use classes; dynamic sizes and colours are SVG attributes or generated classes.
- **SvelteKit's one inline script is moved to a file** by `scripts/externalize-boot.js` after `vite build`, and its route announcer's inline style is removed by `scripts/announcer-style.ts`. If a SvelteKit upgrade changes either, the build fails there.
- **No request leaves the console's own origin:** no CDN, no third-party font, no analytics. The browser tests fail on any such request and on any console error.
- **WCAG 2.2 AA in both colour schemes,** checked with `@axe-core/playwright`.
- **A colour is a token,** with a light and a dark value on one line of `src/lib/design/tokens.css`. [docs/design.md](docs/design.md) lists the tokens, the pairings that are measured and the components, and the `/style` page shows them.
- **Latest releases, recorded exactly.** Keep packages at their latest release and commit the exact version with the lockfile ([AGENTS.md](AGENTS.md#14-toolchain)). `pnpm outdated` lists what is behind. Record a new package in [licenses/web-packages.md](licenses/web-packages.md).
- **The public site is `site/`,** a second SvelteKit project with the same commands and the same pinned versions as `web/` (CI compares them). It is prerendered and ships no JavaScript: `pnpm build` fails if a script file or a page that refers to one is left in `site/build/`. Its browser tests use port `4198`. Keep what it says true to what is built. It is deployed to https://ownrmm.com by `deploy/site/` ([its runbook](deploy/site/README.md)), and `node scripts/smoke.js https://ownrmm.com --public` checks the live site against the same header list the tests use.
- **`web/src/lib/api/` is generated** from `ownrmm-proto`. Never edit it by hand: change the type in `crates/ownrmm-proto/src/api.rs` and run, from the repository root, `cargo run -p ownrmm-proto --locked --features typescript --example generate-typescript > web/src/lib/api/types.ts`. `cargo test` fails while the file is stale.

SvelteKit 3 keeps its options in [web/vite.config.ts](web/vite.config.ts), not `svelte.config.js`. Components use runes.

## Scripts and CI

From the repository root. Each runs offline in a few seconds.

```sh
shellcheck scripts/*.sh deploy/*.sh deploy/site/*.sh
actionlint                          # the workflows under .github/workflows/
./scripts/check-workflows.sh        # the workflows' own rules
./scripts/test-check-workflows.sh   # proves that check fails when it should
./scripts/test-ci-filter.sh         # the path filter, and that the jobs share out every browser project
./scripts/test-lab-windows.sh       # offline checks with stubbed transports
./scripts/test-ci-postgres-version.sh
./scripts/test-ci-install-browsers.sh   # with stand-ins for apt and Playwright
./scripts/test-pe-machine.sh        # the reader CI checks the Windows builds with
./scripts/test-pe-imports.sh        # the check that a Windows build imports no C runtime DLL
```

Every push to `main` runs [.github/workflows/ci.yml](.github/workflows/ci.yml). Its first job, the path filter ([scripts/ci-filter.sh](scripts/ci-filter.sh)), looks at what changed since the last run that passed and starts only the jobs those files need:

- **Rust** runs on Linux with PostgreSQL 18 and on Windows. Agent builds check x64 and ARM64 Windows releases, run them on compatible runners and inspect imports for C runtime DLLs.
- **The console and the public site** each have a gate, and both run in five browser projects. The console's projects are shared out between runners. Console or backend edits also run the real-server suite. An edit to the public site alone starts only the site's gate.
- **Scripts and workflows:** the commands above.

A push never cancels the run of the push before it. Only a run that passed moves the commit the filter compares with, so the changes of a run that failed, was cancelled or timed out are checked again by the next one.

A push that changes only prose runs the filter and nothing else. To see what a change would start, and what CI made of the last pushes:

```sh
git diff --name-only origin/main | ./scripts/ci-filter.sh
gh run list --limit 3
```

Rules the checks enforce:

- **Every action is pinned to a commit,** with its release in a comment: `uses: owner/name@<40-character commit id> # v1.2.3`.
- **The workflow's token is read-only, and no workflow uses a secret.**
- **A workflow names no toolchain version.** Rust is read from `rust-toolchain.toml`, Node from `web/.node-version` and pnpm from `packageManager`.
- **Every tracked file has a rule in the path filter.** A new directory, or a new file at the repository root, needs one in `scripts/ci-filter.sh`; until then CI runs every job for it and `./scripts/test-ci-filter.sh` fails. A script that a job newly runs needs a rule that names that job's area, and so does a file that `scripts/check-workflows.sh` newly reads.
- **Scripts run on macOS and Linux alike,** so they keep to what BSD and GNU tools share: no GNU-only `sed`.

## Before you commit

1. Run the gate for every area you changed: the Rust block, the web block, the scripts and CI block, or several ([AGENTS.md](AGENTS.md#4-git) has the full list).
2. Run `git status` and stage explicit paths. Nothing under `artifacts/`, `target/` or `node_modules/` is committed, and no secret ever is. `.gitignore` also ignores key files (`*.pem`, `*.key` and similar), so a fixture with such a name is silently left out: check `git status --short --ignored <dir>` after adding fixtures.
3. Write a short imperative summary line and a brief body saying what changed and why, naming the `BUILD.md` step.

Work happens on `main`. The source is mirrored on [GitHub](https://github.com/dunamismax/ownrmm) and [Codeberg](https://codeberg.org/dunamismax/ownrmm); bug reports are welcome on either.

**A vulnerability is not a bug report.** Report one in private, through GitHub's private vulnerability reporting for the repository (**Security**, then **Report a vulnerability**), and not in a public issue. [SECURITY.md](SECURITY.md) says how and what to include.

## Feedback from operators

For a workflow request, describe the last time you did the task, how often it comes up, what you had to check elsewhere, and what result would have let you finish. An anonymised example is enough. For a lab bug, include the OwnRMM revision, OS edition and build, what you expected, what you observed, and the smallest reproduction with synthetic data. Keep customer identifiers, credentials and raw endpoint output out of public issues. The [community priorities](docs/community-priorities.md) explain which questions the first Windows lab trials will test.
