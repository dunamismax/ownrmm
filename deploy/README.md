# Deploying ownrmm-server

**The server is not deployed.** This page is the start of its runbook: what the host gives it, read on `ubuntu-vm` on 2026-12-13 without changing anything there (`P1.9a`). The steps that deploy it (`P1.9b` to `P1.9e`) add the scripts, the unit and the Caddy fragment, and replace each "not yet" below with a command that was run. The public site has its own runbook, [site/README.md](site/README.md).

The host's web platform contract wins where this page differs: `docs/web-platform.md` and `config/web-platform.json` in the owner's `ubuntu-vm-backup` repository, read here at its commit `030c690`. The business domain, its two hostnames, every address and every other site's name stay out of this repository ([AGENTS.md](../AGENTS.md#12-repository-boundaries)); a blocker that needs one of them is recorded privately.

## What the contract assigns

| What | Where | Source |
| --- | --- | --- |
| Releases | `/srv/www/<site>/releases/<commit>`, one immutable directory for each commit, `root:root`, readable by all and writable by nobody else; the live one is the absolute symlink `/srv/www/<site>/current` | Contract, section 4 |
| `<site>` | By the contract, the site's primary domain. The server's is a name this repository never holds, so it is the fixed name `ownrmm-server` (Q-73, decided 2026-12-13) | Contract, section 4; Q-2 |
| A release holds | `REVISION` (the 40-character commit and a newline), the binary, the console's built files, and `deploy/` (the unit and the fragment it was built with) | Contract, section 4 |
| Build work | `~/web-work/<site>-<commit>/` in the owner's account, from `git archive <commit>` of `origin/main`, outside the deploy lock. The host's cleanup removes these after a few days: a deploy never depends on an old one | Contract, sections 4 and 8 |
| Configuration | `/etc/web-apps/ownrmm/`, directory `0700 root:root`, files `0600 root:root`. The name is the database's. Holds everything **except** `OWNRMM_SEALING_KEYS` (Q-48) | Contract, section 6; Q-48 |
| Sealing keys | `/var/lib/ownrmm-keys/sealing.env`, directory `0700 root:root`, file `0600 root:root`, outside `/etc` and `/srv/www` so `ubuntu-vm-backup` never archives it beside the database; loaded by the unit via `EnvironmentFile=` with the recovery copy kept off the host | Q-48 (`P1.9b`) |
| Server state | `/var/lib/ownrmm-server/` (`StateDirectory=ownrmm-server`, `0700 ownrmm-web:ownrmm-web`, passed as `OWNRMM_STATE_DIR`): holds `audit-watermark.json` (TM-53 rewind mark) and `quarantine.json` (TM-53 latch) | TM-53 (`P1.9b`) |
| Database | `ownrmm` on the host cluster at `127.0.0.1:5432`, with `ownrmm_owner` (no login), `ownrmm_web` and `ownrmm_migration`, made only by the host's `bin/provision-app-database` | Contract, section 7; MT-18 |
| Unit | One file under `deploy/`, installed to `/etc/systemd/system/`, with the contract's thirteen sandbox lines, its own account, and limits in a `50-resource-boundaries.conf` drop-in | Contract, section 5; TM-47 |
| Caddy | One fragment under `deploy/`, installed as `/etc/caddy/sites/<name>.caddy` only by `caddy-apply`; `reverse_proxy 127.0.0.1:<port>` to the server's own ports only | Contract, section 9 |
| Lock | `/usr/local/sbin/with-deploy-lock COMMAND...`: one exclusive lock for the whole host, waited for up to 15 minutes. The daily backup and the daily cleanup hold it too | Contract, section 11 |
| Candidate ports | `4400` to `4499`, for a release being checked before it serves | Contract, section 4 |

## Ports

| Listener | Loopback port |
| --- | --- |
| Agent API (`OWNRMM_AGENT_LISTEN`) | `127.0.0.1:4341` |
| Operator API (`OWNRMM_OPERATOR_LISTEN`) | `127.0.0.1:4342` |

Chosen on 2026-12-13 as the next two free ports, as the contract asks: nothing listened on either (`ss -ltn`), no fragment in `/etc/caddy/sites` and no unit in `/etc/systemd/system` named either, and both are above every port those three showed in use and below the candidates' range. The contract's own port table was behind the host by two ports that day, so the three checks are the authority, not the table. Nothing reserves a port until a unit holds it: `P1.9d` runs the three checks again before it installs anything, and adds the two rows to the contract's table.

A candidate needs two ports from `4400` to `4499`, one for each listener, and the same two proxy marks.

## The host

Read on 2026-12-13.

| | |
| --- | --- |
| System | Ubuntu 26.04 LTS, x86-64, glibc 2.43, systemd 259 |
| Rust | `rustup` with toolchain `1.99.1`, the version `rust-toolchain.toml` pins, in the account that builds; `cc`, `ld`, `pkg-config` and `cmake` are present |
| Node and pnpm | The contract's `node-26` wrapper: Node `26.13.1` and pnpm `12.18.0`, the versions `web/` pins |
| Processors, memory | 8 processors; 15 GiB of memory, 12.9 GiB of it available |
| Disk | One file system: 503 GB, 248 GB free (49% used), and nearly all inodes free. `/tmp` is a small memory file system that every build shares: a build's `target/` directory stays on disk, in the work directory |
| PostgreSQL | 18.7, Ubuntu's package: the minor version CI's image is pinned to (`P1.2p`) |
| Caddy | 2.11.9, the host's own build |

Q-15's limits (`MemoryHigh=1G`, `MemoryMax=2G`) fit. The contract's default for a site is `MemoryHigh=256M`, `MemoryMax=512M` and `TasksMax=128` "unless measured otherwise": the unit states Q-15's figures and its own `TasksMax`, which must be above the server's worker threads and the largest blocking pool it can grow (`P1.9d` records the count).

Nobody but root can change shared state, and `sudo` asks the building account for a password. The owner said on 2026-12-13 that an agent runs a root command on the host itself, over `ssh root@ubuntu-vm`. That changes who types a command, not what needs approval: every owner gate of [AGENTS.md](../AGENTS.md#3-autonomy-and-owner-gates), section 3, stands (DNS, a shared service, another site, another host), reading the host and changing OwnRMM's own resources keep their standing approval (Q-7), and a change still goes through the deploy lock and the host's own tools. A root step stays one command, as the site's cutover is, and as root it reads no env file and prints no secret.

## Caddy

- **Modules (Q-35).** The build has one module beyond Caddy's standard set: `http.handlers.rate_limit` (`caddy-ratelimit` v0.1.0). **It has no Cloudflare DNS module** (`dns.providers.cloudflare`), so it cannot answer an ACME DNS-01 challenge, and the operator hostname cannot get its certificate as Q-19 decided. Q-35 applies: nothing on Caddy changes, and `P1.9d` stops for the owner. The host builds Caddy from pins with its own `caddy-build`, which checks the candidate binary against every site's configuration before it is installed. Adding a module is a change to that script's pins and to the binary every site uses.
- **Rate limits.** Present, and other fragments use it with a zone for each limit, keyed by `{remote_host}`. Zone names, like snippet names, are shared by every fragment: the server's begin `ownrmm_`.
- **Secrets.** `caddy-apply` installs a fragment `0644 root:root`, so every account on the host can read it: a proxy mark is never written in one. Caddy's unit loads no environment file, and no fragment on the host uses `{env.*}` or `{file.*}`. `{file./path}` parses on 2.11.9 and puts a file's contents where the secret would be written; `P1.9d` proves that the server receives exactly the secret, with no line ending from the file. That file must be readable by the `caddy` account and by no other unprivileged account. Caddy does not run as root, so "root-only" in [docs/security.md](../docs/security.md#9-what-the-reverse-proxy-must-do), section 9, item 1, can only mean root and Caddy. Where the file lives is Q-74.
- **Connections to the server** (`docs/security.md`, section 9, items 3, 4 and 6). No fragment on the host sets a transport, so each uses Caddy's defaults (documentation read 2026-12-13): an idle connection is kept for 2 minutes, at most 32 idle connections for each upstream, and HTTP/1.1 to an upstream without TLS. 32 is under both of the server's bounds (128 and 1,024). **Two minutes is over the server's 60 seconds**, so the server's fragment sets the transport itself, and states all three so that a changed default cannot break them: `versions 1.1`, `keepalive 30s`, `keepalive_idle_conns_per_host 16`. These parse on 2.11.9.
- **A reload closes every agent's channel.** Caddy closes upgraded connections when its configuration is reloaded, and `caddy-apply` reloads it for any site whose fragment changed. Agents reconnect by themselves with jitter, by design. `stream_close_delay` on the agent route spreads the closing, and `P1.9d` decides its value.
- **The tailnet-only hostname (TM-28).** Caddy listens on every interface, so the operator hostname's site must refuse a client outside the tailnet itself: a `remote_ip` matcher for `100.64.0.0/10` and the tailnet's IPv6 range parses on 2.11.9. No fragment on the host does this today.
- **The client address.** Public DNS for the host's sites is "DNS only", with no `AAAA`, and the network in front of the host keeps the client's address: `{remote_host}` is the agent's own public address, and a tailnet address for an operator.

## Certificates and pins

Caddy gets and renews every certificate itself. ownrmm.com's, read from the live site on 2026-12-13: Let's Encrypt, ECDSA P-256, valid 2026-12-11 to 2027-03-11. Caddy's log shows it asking the issuer when to renew (ACME renewal information); without that it renews when a third of the lifetime is left (Caddy's documentation, read 2026-12-13).

**As the host is, no agent can be given a pin** (PR-4; threat model, section 6, item 13):

1. Caddy makes a new private key for every certificate unless a site's `tls` block says `reuse_private_keys`, and nothing on the host says it. A pin is the hash of the leaf's key, so it would stop matching at the first renewal, about two months after the certificate was issued.
2. With `reuse_private_keys` in the server's own fragment the key would last across renewals. Caddy's documentation calls the option temporary and says it may be removed.
3. Caddy has no way to make the next key ahead of time, so the second pin, for the key that comes next, cannot be made while Caddy holds the keys.
4. The host's backup leaves Caddy's certificates and keys out on purpose: a rebuilt host gets new ones, and every pinned agent would be stranded at once.

Old and new pins therefore cannot overlap across a renewal here. The owner decided on 2026-12-13 that this instance uses no pin and relies on the compiled-in roots (PR-3): Q-75. To watch a renewal change the key: the SHA-256 of the key of ownrmm.com's certificate was `c59f13aa7198a320df071985a2908032e7963c96fca011659933d59d6739955a` on 2026-12-13, and its first renewal is due from about 2027-02-09, or when the issuer says.

```sh
echo | openssl s_client -connect ownrmm.com:443 -servername ownrmm.com 2>/dev/null \
  | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256
```

## Database

- The provisioning tool gives each login role a connection limit of 12 and an idle-in-transaction timeout of 30 seconds, and the web role a statement timeout of 30 seconds (MT-23, read again in the tool's source). The pool stays at 10 or fewer, and the serving process, a candidate and the `LISTEN` connection are counted together under 12 (Q-15).
- It writes `web.env` and `migration.env` with `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER`, `PGPASSWORD` and `DATABASE_URL`. **The server reads `OWNRMM_DATABASE_URL` and `OWNRMM_MIGRATION_DATABASE_URL`, which the tool does not write.** `P1.9d` closes that without a second copy of a password that can drift, and without a secret on a command line.
- The cluster listens on loopback only, with SCRAM. The host logs any statement of 500 ms or longer without its parameter values (the host's own notes): a slow query's text reaches the host's log, and a value never does, so every value stays a bound parameter.
- The database `ownrmm` does not exist yet (the backup's inventory of 2026-12-13 lists none).
- **The cluster's limits**, read as root on 2026-12-13 ([open point 7](#open-points) has the command): `max_connections` is 100 and 3 of those are kept for administrators, which leaves 97 for every site's roles together. Twelve login roles have a limit, and their limits add up to 144. The server's two login roles make it 14 roles and 168.
- **What that means for the pool.** The server in service holds at most 11 connections (a pool of 10 and the `LISTEN` connection), and its web role's limit of 12 holds a candidate inside that too. A deploy adds the migration role's few. So OwnRMM takes at most 12 of the 97 in service, and could never take more than 24. **The room is there, and nothing guarantees it:** the roles' limits together are already over what the cluster allows, so the limit of 12 bounds what OwnRMM takes and does not reserve it. How many connections the other sites hold at a given moment was not read. The server already answers `503` on `GET /healthz` when the database does not answer (`docs/security.md`, section 6). A connection that the cluster refuses must be the same case: `P1.9d` proves that, and counts the real connections before the first deploy.

## Backup

- **Every database in the cluster is dumped daily** and restored into a disposable cluster, where every table is read. A new database needs no entry.
- **The backup fails on anything live that it does not cover:** a database, a unit in `/etc/systemd/system`, a directory under `/srv`, a Caddy site, a directory in `/etc/web-apps`. The server's release tree needs a row in `config/applications.json`, and its unit a line in `config/paths.txt`, before the next run at about 07:30 UTC.
- **The row is kind `site` with no entry point,** like the public site's: its `required` files are `REVISION` and the binary, and its `output` is the directory of the console's files. The backup's drill starts an entry point with Node and nothing else, so it checks the server's files and cannot start the server. Proving that a restored instance starts, and starts in quarantine (TM-53), is OwnRMM's own check (`P1.9b`, `P6.3`).
- **The sealing keys (Q-48).** The backup takes `/etc/web-apps/` whole, every file under `/etc` that no package owns, and the dump of every database, and keeps them together. A sealing key in `/etc/web-apps/ownrmm/`, where the contract puts every setting, is therefore in the same backup as the database it protects, which Q-48 forbids. The owner chose one root-only file outside `/etc` on 2026-12-13, with the recovery copy kept off the host: **`/var/lib/ownrmm-keys/sealing.env`** (directory `0700 root:root`, file `0600 root:root`), loaded by `ownrmm-server.service` via `EnvironmentFile=/var/lib/ownrmm-keys/sealing.env` (read by PID 1 as root before dropping to `ownrmm-web`, outside `/etc`, `/srv/www`, `/var/lib/ownrmm-server` and absent from `ubuntu-vm-backup`'s `config/paths.txt`, `config/secrets.txt` and `config/applications.json`). `deploy/check-backup-separation.sh` verifies path, permissions, backup config/glob exclusion and absence of any synthetic marker from backup archives and database dumps (verified on `ubuntu-vm` on 2026-12-15 against `ubuntu-vm-backup` commit `da7073a` with a disposable synthetic key file, then cleaned up).

## Isolated recovery and TM-53 quarantine

Built and proved on disposable PostgreSQL 18 clusters (`P1.9b`, `deploy/verify-isolated-recovery.sh`; [threat-model.md](../docs/spec/threat-model.md#review-amendments--2026-12-12), TM-53; [security.md](../docs/security.md#15-secrets-at-rest)).

- **Synchronized backup and independent audit anchor (`TM-33`, `Q-17`).** `ownrmm-cli backup snapshot <dump> <anchor>` opens a `REPEATABLE READ READ ONLY` transaction as `<db>_owner`, exports its snapshot via `pg_export_snapshot()`, verifies every audit chain (platform + every tenant) inside that exact snapshot, runs `pg_dump --snapshot=<id> --format=custom --schema=app --role=<db>_owner` with credentials passed solely via `PG*` environment variables (never on argv), and atomically writes the custom dump and independent `<anchor>` JSON (`0600`). External backup scripts that already hold an exported snapshot can call `ownrmm-cli audit verify --snapshot <id> --write-anchor <anchor>`.
- **Out-of-database rewind mark (`TM-53`).** When `OWNRMM_STATE_DIR` is set (`/var/lib/ownrmm-server`), `ownrmm-server` monotonically persists the highest committed platform audit `(seq, head_hash)` in `audit-watermark.json`. At startup, **before** binding either listener, taking a presence epoch, or starting any worker:
  1. If `quarantine.json` exists (or is unreadable), startup exits **`3`** (`quarantine_active`) with **both listeners closed** (`GET /healthz` does **not** answer; systemd `RestartPreventExitStatus=3` holds the unit cleanly in failed state so external monitors alert and no crash loop occurs).
  2. If `audit-watermark.json` exists and the database is behind (`db.seq < watermark.seq`), diverges at `watermark.seq`, or the file is corrupt, the server atomically latches `quarantine.json` (`database_rewind`, `database_diverged` or `state_corrupt`) and exits **`3`** with both listeners closed.
  3. If `audit-watermark.json` exists and PostgreSQL is unreachable, the server exits **`1`** (`database_unavailable_for_watermark_check`) rather than opening listeners before verifying the database.
- **Pre-reopen restore procedure (before starting `ownrmm-server`):**
  1. Arm quarantine on a fresh host: `ownrmm-cli restore arm-quarantine --state-dir /var/lib/ownrmm-server`.
  2. Restore the database dump into the provisioned database (`pg_restore -d ownrmm --role=ownrmm_owner --no-comments --exit-on-error <dump>`).
  3. Verify every audit chain end-to-end against the independent anchor from that exact dump snapshot: `OWNRMM_MIGRATION_DATABASE_URL=... ownrmm-cli audit verify --anchor <anchor.json>`.
  4. Restore `/var/lib/ownrmm-keys/sealing.env` from off-host recovery storage (`0700`/`0600 root:root`) and verify every sealed column opens without printing any secret: `OWNRMM_MIGRATION_DATABASE_URL=... OWNRMM_SEALING_KEYS=... ownrmm-cli sealing verify`.
  5. Sanitize the restored database (voids all sessions, open ceremonies and live setup tokens; marks all unfinished jobs `lost` and erases `jobs.secret_env_sealed` per `PR-148`/`Q-56`; reconciles expired `job_output` retention per `MT-111`): `OWNRMM_MIGRATION_DATABASE_URL=... ownrmm-cli restore quarantine-db`.
  6. Apply post-backup withdrawals from the change record while still offline (`ownrmm-cli restore revoke-device <tenant_id> <device_id>`, `ownrmm-cli restore disable-operator <email>`, `ownrmm-cli operator recover <email>`).
  7. Explicitly release quarantine: `OWNRMM_MIGRATION_DATABASE_URL=... OWNRMM_SEALING_KEYS=... ownrmm-cli restore release --state-dir /var/lib/ownrmm-server --anchor <anchor.json> --confirm-withdrawals-reconciled`. Release refuses (exit `1`, leaving `quarantine.json` armed) if any audit chain is broken or fails prefix-extension against `<anchor.json>`, if any sealed column fails to open, or if any active session, open ceremony, unfinished job, or sealed job secret remains. Only when every check passes does it append `restore.quarantine_released`, advance `audit-watermark.json` to the new platform head, and remove `quarantine.json`.
  8. When steps 1–7 ran as `root`, restore ownership of the state directory before starting `ownrmm-server.service` so `ownrmm-web` can read and monotonically advance `audit-watermark.json`: `chown ownrmm-web:ownrmm-web /var/lib/ownrmm-server /var/lib/ownrmm-server/audit-watermark.json && chmod 0700 /var/lib/ownrmm-server && chmod 0600 /var/lib/ownrmm-server/audit-watermark.json`.
- **Disposable end-to-end proof:** run `./deploy/verify-isolated-recovery.sh` (spins up two isolated disposable PostgreSQL 18 clusters, touches no live server or secret, and verifies Q-48 separation, `pg_dump --snapshot` anchoring, automatic rewind quarantine, armed fresh-host quarantine, wrong-key refusal, release gates, and post-release sign-in/session/job/revocation invariants). On 2026-12-15 (`P1.9b`), `deploy/check-backup-separation.sh` also passed on `ubuntu-vm` against live `ubuntu-vm-backup` (`da7073a`) config, glob expansion, `/etc` and `/root` collectors, `bin/coverage` invariance, live plain/inventory files, a disposable backup archive, and a negative leak check using a disposable synthetic key file at `/var/lib/ownrmm-keys/sealing.env` (removed cleanly afterwards).

## Upgrade, candidate, and fencing flow

Built and rehearsed on disposable PostgreSQL 18 clusters (`P1.9c`, `deploy/rehearse-upgrade.sh`; `TM-56`, `MT-19`, `MT-23`, `MT-40`, `R-15`). Nothing on `ubuntu-vm` is provisioned until `P1.9d`.

- **Unit template & env bridging (`deploy/ownrmm-server.service`, `deploy/50-resource-boundaries.conf`, `deploy/run-server.sh`).** The systemd unit runs as `ownrmm-web`, sets `WorkingDirectory=/srv/www/ownrmm-server/current`, lists both loopback listen addresses (`127.0.0.1:4341` and `127.0.0.1:4342`) plus `OWNRMM_STATE_DIR=/var/lib/ownrmm-server` on its `Environment=` line, loads `/etc/web-apps/ownrmm/web.env`, `/etc/web-apps/ownrmm/server.env`, and `/var/lib/ownrmm-keys/sealing.env` (`Q-48`), carries the contract's sandbox directives (`TM-47`) and `RestartPreventExitStatus=2 3` (`TM-53`), and enforces `Q-15` limits via `50-resource-boundaries.conf`. `deploy/run-server.sh` bridges `web.env`'s `DATABASE_URL` into `OWNRMM_DATABASE_URL` in memory and `exec`s `ownrmm-server` directly with zero duplicate password copies and zero secrets on argv.
- **Release build & fix-forward cutover (`deploy/update.sh`).**
  1. `deploy/update.sh prepare` (checkout owner, outside the deploy lock): checks free disk space, exports `<commit>` via `git archive` into `~/web-work/ownrmm-server-<commit>/src`, builds release `ownrmm-server` + `ownrmm-cli` with `OWNRMM_REVISION=<commit>` (keeping `target/` on disk, never `/tmp`), builds `web/` static assets, assembles `release/` with `REVISION` and `release.sha256`, and prints the locked cutover command.
  2. `/usr/local/sbin/with-deploy-lock CANDIDATE/src/deploy/update.sh cutover CANDIDATE` (root, inside the shared host deploy lock):
     - **Preflight (`R-15`):** verifies lock, checksums, env files, and free disk space (`>= max(2 GiB, 2 * release + 64 MiB)`) **before** staging, dumping, migrating, or touching the incumbent release.
     - **Stage:** copies immutable release to `/srv/www/ownrmm-server/releases/<commit>` with checksum verification.
     - **Dump (`TM-33`):** captures a synchronized pre-migration custom dump and independent audit anchor via `ownrmm-cli backup snapshot` (bridging `migration.env`'s `DATABASE_URL`; skipped cleanly on an empty clean-install database).
     - **Migrate (`MT-19`, `TM-56`):** runs `ownrmm-server migrate` as `<db>_migration` (`SET ROLE <db>_owner`) with explicit session `lock_timeout` (`OWNRMM_MIGRATE_LOCK_TIMEOUT_MS`, default `5000` ms) so a blocked migration fails fast (`SQLSTATE 55P03`) without hanging or leaving half-applied DDL. Problems after a migration are fixed forward; schema rollbacks are never attempted.
     - **Candidate (`P1.9a`, `TM-56`):** launches `ownrmm-server serve --candidate` on two free loopback ports in `4400..=4499` (pool clamped to 1 connection so active `<= 11` + candidate `1` `<= 12`). Verifies DB connectivity, schema readiness (`0001`..`0009`), `operator_totp` sealing-key decryption, `200` on operator `GET /healthz` with exact `revision` (passing proxy marks to `curl` via `--config -` stdin so no secret enters argv), `404` on agent `/healthz` and `/v1/agent/enroll`, and `404` on operator `/api/v1/session`. Candidate never acquires the active fence, takes `presence_epoch`, dispatches jobs, runs sweeps, opens `LISTEN`, or writes `OWNRMM_STATE_DIR`. Any failure stops cutover before switch with the incumbent untouched.
     - **Fence & switch (`TM-56`):** stops the incumbent cleanly so it drains requests, flushes presence disconnects, syncs the TM-53 watermark, closes its pool, and releases its PostgreSQL session advisory lock on `ownrmm-server-listen` last; atomically switches `/srv/www/ownrmm-server/current`; starts the new active release; and verifies live `/healthz` reports `<commit>` and the live agent listener answers `404`.
- **Disposable end-to-end rehearsal:** run `./deploy/rehearse-upgrade.sh` (disposable PostgreSQL 18 cluster, real `REV_V1` -> `REV_V2` binaries, and real `deploy/update.sh cutover` covering clean install, repeated & concurrent migrations, lock timeout + fix-forward retry, insufficient disk space abort, failing candidate abort, candidate isolation beside active incumbent, two-process active fencing, and live cutover) alongside `cargo test -p ownrmm-db --locked upgrade` (migrating from every old schema `0000`..`0008` to `0009`, preserving live data, and verifying `0006`'s non-empty guard) and `cargo test -p ownrmm-server --locked upgrade`.

## What the contract does not say about a Rust server

The contract is written for Node sites. These are the places where the server cannot follow its words, and what it does in their place. None needs a change on the host. The contract is the owner's, so `P1.9d` proposes its wording before the first deploy (Q-76).

| The contract says | The server |
| --- | --- |
| Every web process runs `/opt/node-26/bin/node` | Runs its own binary from `/srv/www/<site>/current`, built on the host from the pinned toolchain |
| `pg` with Drizzle, and a Drizzle migration program checked by its journal | sqlx; migrations run by `ownrmm-server migrate` as the migration role with `SET ROLE` (MT-19), checked by its exit status |
| One `PORT=` in the unit's `Environment=` line, which the candidate step rewrites | Two listen addresses in that line, both rewritten for a candidate |
| `GET /healthz` on the site's port answers `{"status":"ok","revision":"<commit>","database":"ok"}`, or `503` | The same body and the same `503`, on the operator listener only and only with the proxy's two headers (`docs/security.md`, sections 1 and 2) |
| `bin/web-conformance` holds a unit to the sandbox and to `/etc/web-apps/` | The tool checks only a unit that starts a Node tool. The server's unit carries the thirteen lines anyway, and OwnRMM's own smoke check and `systemd-analyze security` hold it (TM-47) |
| `bin/web-live` lists every running Node service | It lists the server only when asked by unit name, and reads the release from the process's working directory: the unit sets `WorkingDirectory=/srv/www/<site>/current` |

## Open points

Each is in [BUILD.md](../BUILD.md) as an open question or under the step that settles it.

1. **Q-35, decided 2026-12-13:** the Caddy build has no Cloudflare DNS module. The owner chose to add `caddy-dns/cloudflare` with the host's own `caddy-build` and approved that one rebuild. `P1.9d` shows the owner the exact command and the tool's check of every site's configuration before it runs it, inside the deploy lock.
2. **Q-48, decided 2026-12-13:** the sealing keys live in `/var/lib/ownrmm-keys/sealing.env` (`0700`/`0600 root:root`), outside `/etc` and `/srv/www`, loaded via `EnvironmentFile=`, with the off-host recovery copy kept separately ([Backup](#backup), `P1.9b`). `deploy/check-backup-separation.sh` proved path, permissions, config/glob exclusion and archive separation on disposable data on `ubuntu-vm` against live `ubuntu-vm-backup` (`da7073a`) on 2026-12-15 before any live key exists (`P1.9b` closed).
3. **Q-73, the release directory's name.** The contract names it for the primary domain, and Q-2 keeps that domain out of this repository. Decided 2026-12-13: `/srv/www/ownrmm-server`, with the unit `ownrmm-server.service` and the account `ownrmm-web`.
4. **Q-74, where Caddy reads the two proxy marks from,** since it cannot read `/etc/web-apps/ownrmm/`. Decided 2026-12-13: two files in a directory of OwnRMM's own that root and the `caddy` account alone can read. `P1.9d` names the directory.
5. **Q-75, pins.** Decided 2026-12-13: none on the owner's instance.
6. **Q-42.** The contract allows a fragment only `reverse_proxy 127.0.0.1:<port>`, and a candidate only a port: a Unix socket does not fit it without changing it. Decided 2026-12-13: two loopback ports and a mark for each.
7. **Answered: the cluster's limits.** Read as root on 2026-12-13:

   ```sh
   runuser -u postgres -- psql -XAt -c "SHOW max_connections" -c "SHOW superuser_reserved_connections" \
     -c "SELECT count(*), sum(rolconnlimit) FROM pg_roles WHERE rolcanlogin AND rolconnlimit > 0"
   ```

   It printed `100`, `3` and `12|144`: the cluster's connection limit, how many of those are kept for administrators, and the count of login roles that have a limit with the sum of their limits. [Database](#database) says what they mean. `reserved_connections` was not read; its default is 0. The command reads settings and role limits only, and prints no name, password or data.
8. **The agent hostname's DNS record** must follow the host's public address, which changes. The host's updater keeps a fixed list of names, and adding one is a change to a shared job and a DNS change: both are the owner's (Q-7, Q-34).
