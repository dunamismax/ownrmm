# Deploying ownrmm-server

**The server is provisioned, bootstrapped (`P1.9d`, closed), and live-cutover/recovery-verified on `ubuntu-vm` (`P1.9e`, 2026-12-16). Lab machines are enrolled against it, and the host's own monitor alerts the owner when it goes down.** **Now** in [BUILD.md](../BUILD.md#now) names the live revision. The public site has its own runbook, [site/README.md](site/README.md).

The host's web platform contract wins where this page differs: `docs/web-platform.md` and `config/web-platform.json` in the owner's `ubuntu-vm-backup` repository (updated at commit `9d4f460` with `ownrmm-server`'s ports, backup entries, and `caddy-dns/cloudflare` pin). The business domain, its two hostnames, every address and every other site's name stay out of this repository ([AGENTS.md](../AGENTS.md#12-repository-boundaries)); live hostnames exist only in host configuration and DNS.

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
| Caddy | Sanitized template [`ownrmm-server.caddy.template`](ownrmm-server.caddy.template), rendered on the host with `<agent-host>` / `<operator-host>` and installed as `/etc/caddy/sites/ownrmm-server.caddy` strictly via `caddy-apply`; `reverse_proxy 127.0.0.1:<port>` to the server's own ports only. Proxy marks and Cloudflare DNS-01 token live in `/etc/caddy/ownrmm/` (`0750`/`0640 root:caddy`, zero trailing newline, `Q-74`) | Contract, section 9; Q-74 |
| Lock | `/usr/local/sbin/with-deploy-lock COMMAND...`: one exclusive lock for the whole host, waited for up to 15 minutes. The daily backup and the daily cleanup hold it too | Contract, section 11 |
| Candidate ports | `4400` to `4499`, for a release being checked before it serves | Contract, section 4 |

## Ports

| Listener | Loopback port |
| --- | --- |
| Agent API (`OWNRMM_AGENT_LISTEN`) | `127.0.0.1:4341` |
| Operator API (`OWNRMM_OPERATOR_LISTEN`) | `127.0.0.1:4342` |

Chosen on 2026-12-13 as the next two free ports, re-verified free across `ss -ltn`, `/etc/caddy/sites`, and `/etc/systemd/system` on 2026-12-16, and added to `ubuntu-vm-backup/docs/web-platform.md` (`9d4f460`). `ownrmm-server.service` binds both strictly on `127.0.0.1`.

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

Q-15's limits (`MemoryHigh=1G`, `MemoryMax=2G`, `CPUQuota=400%`) fit. The contract's default for a site is `MemoryHigh=256M`, `MemoryMax=512M` and `TasksMax=128` "unless measured otherwise": `50-resource-boundaries.conf` sets `Q-15`'s limits and `TasksMax=256`, well above the measured live thread count on `ubuntu-vm` (`6` threads steady-state on 8 vCPUs, `VmRSS` ~10.6 MiB, `VmHWM` ~71.7 MiB after startup Argon2id decoy, `systemd-analyze security` `3.2 OK`).

Nobody but root can change shared state, and `sudo` asks the building account for a password. The owner said on 2026-12-13 that an agent runs a root command on the host itself, over `ssh root@ubuntu-vm`. That changes who types a command, not what needs approval: every owner gate of [AGENTS.md](../AGENTS.md#3-autonomy-and-owner-gates), section 3, stands (DNS, a shared service, another site, another host), reading the host and changing OwnRMM's own resources keep their standing approval (Q-7), and a change still goes through the deploy lock and the host's own tools. A root step stays one command, as the site's cutover is, and as root it reads no env file and prints no secret.

## Caddy

- **Modules (Q-35).** Rebuilt on 2026-12-16 with owner approval using the host's pinned `caddy-build` (`ubuntu-vm-backup` `9d4f460`): Caddy `v2.11.9` with `http.handlers.rate_limit v0.1.0` and `dns.providers.cloudflare v0.2.4` (`github.com/caddy-dns/cloudflare@v0.2.4`), validated by `preflight` against every existing site before swap and confirmed with all existing sites healthy. Both Let's Encrypt certificates (`<agent-host>` via HTTP-01/TLS-ALPN-01 and `<operator-host>` via Cloudflare DNS-01) issued cleanly.
- **Rate limits.** Active on both hostnames using `ownrmm_`-prefixed zones (`ownrmm_agent_enroll` 60/5m, `ownrmm_agent_channel` 720/1m, `ownrmm_agent_other` 30/1m, `ownrmm_operator_signin` 60/5m, `ownrmm_operator_api` 720/1m), keyed by `{remote_host}`. Verified on 2026-12-16: 65 `POST /v1/agent/enroll` requests carrying distinct forged `x-ownrmm-client-address` headers returned 30 server `400`s, 30 server `429`s (`rate_limited`), and 5 Caddy `429`s (`Too Many Requests`), proving both layers and proving spoofed address headers are replaced.
- **Secrets (`Q-74`).** `caddy-apply` installs fragments `0644 root:root`, so no secret ever enters a fragment. OwnRMM's Caddy secrets live in `/etc/caddy/ownrmm/` (`0750 root:caddy`, files `0640 root:caddy`, zero trailing newline): `agent-proxy.mark`, `operator-proxy.mark`, and `cloudflare.token` (explicitly listed in `ubuntu-vm-backup/config/secrets.txt`). Proved on 2026-12-16 that `{file./etc/caddy/ownrmm/*.mark}` delivers the exact 64-hex secret with no newline, that `header_up x-ownrmm-proxy ...` and `header_up x-ownrmm-client-address {remote_host}` replace duplicate client-sent headers (never pair `header_up -Name` with `header_up Name Val` in the same Caddy `reverse_proxy` block because Caddy applies `HeaderOps.Delete` after `HeaderOps.Set`), and that `nobody` cannot read any secret file and receives `403` on both loopback ports (`TM-48`).
- **Connections to the server** (`docs/security.md`, section 9, items 3, 4 and 6). Both `reverse_proxy` blocks explicitly configure `transport http { versions 1.1; keepalive 30s; keepalive_idle_conns_per_host 16 }` (keeping idle upstream connections under the server's 60 s header deadline and 128/1,024 header-wait limits).
- **A reload closes every agent's channel.** Both `reverse_proxy` blocks set `stream_close_delay 5s` to spread closing upgraded WebSocket connections across Caddy reloads; agents reconnect with jitter by design.
- **The tailnet-only hostname (TM-28).** `<operator-host>` uses `@outside_tailnet not remote_ip 100.64.0.0/10 fd7a:115c:a1e0::/48` to return `403` with all seven security headers and `Cache-Control: no-store`. Proved on 2026-12-16 from both loopback (`127.0.0.1`) and an external public-internet client (`--resolve <operator-host>:443:<public-ip>` -> `403`), while tailnet clients receive `200` on `/`, `/healthz`, SPA fallback routes, and `304` on conditional `If-None-Match` requests with all seven security headers present exactly once.
- **The client address.** Public DNS for `<agent-host>` is Cloudflare DNS-only (`A` only, no `AAAA`), tracked by `ubuntu-vm`'s `cloudflare-ddns` updater (`23` managed `A` records). `<operator-host>` resolves strictly to the host's Tailscale addresses (DNS-only, excluded from DDNS and recorded under `dns:<operator-host>` in `ubuntu-vm-backup/config/coverage-exceptions.tsv`).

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
- It writes `web.env` and `migration.env` with `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER`, `PGPASSWORD` and `DATABASE_URL`. `deploy/run-server.sh` bridges `DATABASE_URL` into `OWNRMM_DATABASE_URL` in memory at exec time (`update.sh` does the same for `OWNRMM_MIGRATION_DATABASE_URL`) so there is never a second copy of a password and no secret on argv.
- The cluster listens on loopback only, with SCRAM. The host logs any statement of 500 ms or longer without its parameter values (the host's own notes): a slow query's text reaches the host's log, and a value never does, so every value stays a bound parameter.
- The database `ownrmm` was provisioned on 2026-12-16 via `bin/provision-app-database ownrmm` (`ownrmm_owner`, `ownrmm_web`, `ownrmm_migration`) and migrated through `0009` as `ownrmm_migration`; role separation verified (`ownrmm_web` cannot `SET ROLE ownrmm_owner` or `CREATE TABLE`).
- **The cluster's limits and measured live connections (2026-12-16):** `max_connections` is `100` (`3` reserved for superusers, `97` for site roles). Sixteen login roles now carry positive limits summing to `192` (`ownrmm_web` = `12`, `ownrmm_migration` = `12`). Measured live on `ubuntu-vm`: active `ownrmm-server` holds `3` connections (`2` `ownrmm-server` pool + `1` `ownrmm-server-listen`) with `5` total non-postgres client backends across the entire cluster; with a simultaneous `--candidate` running, `ownrmm_web` holds `4` connections (`3` pool + `1` `LISTEN`, ceiling `10 + 1 + 1 = 12 <= 12` per `Q-15`) and `6` total non-postgres backends out of `97`. If PostgreSQL refuses a connection at startup, active mode refuses to bind listeners while fencing/checking `TM-53`; if the cluster refuses pool connections while serving, `GET /healthz` answers `503` (`docs/security.md`, section 6).

## Backup

- **Every database in the cluster is dumped daily** and restored into a disposable cluster, where every table is read. A new database needs no entry.
- **Registered in `ubuntu-vm-backup` (`9d4f460`, 2026-12-16):** `ownrmm-server` added to `config/applications.json` (`kind: "site"`, `path: "/srv/www/ownrmm-server"`, `output: "build"`, `required: ["REVISION", "ownrmm-server", "ownrmm-cli", "build/index.html", "build/200.html"]`), `/etc/systemd/system/ownrmm-server.service*` added to `config/paths.txt`, `/etc/caddy/ownrmm/*` added to `config/secrets.txt`, and `dns:<operator-host>` added to `config/coverage-exceptions.tsv` (honored by `bin/coverage` and tested in `tests/coverage-dns`). `sudo bin/coverage` exits `0` with zero gaps, and `deploy/check-backup-separation.sh --check-perms --backup-config-dir .../config` confirms `/var/lib/ownrmm-keys/sealing.env` stays strictly excluded (`Q-48`).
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
  5. Sanitize the restored database (voids all sessions, open ceremonies and live setup tokens; marks all unfinished jobs `lost` and erases `jobs.secret_env_sealed` per `PR-148`/`Q-56`; deletes every trust change that still waits for its PC, which the root holder's file can bring back, per `MT-173`; reconciles expired `job_output` retention per `MT-111`): `OWNRMM_MIGRATION_DATABASE_URL=... ownrmm-cli restore quarantine-db`.
  6. Apply post-backup withdrawals from the change record while still offline (`ownrmm-cli restore revoke-device <tenant_id> <device_id>`, `ownrmm-cli restore disable-operator <email>`, `ownrmm-cli operator recover <email>`).
  7. Explicitly release quarantine: `OWNRMM_MIGRATION_DATABASE_URL=... OWNRMM_SEALING_KEYS=... ownrmm-cli restore release --state-dir /var/lib/ownrmm-server --anchor <anchor.json> --confirm-withdrawals-reconciled`. Release refuses (exit `1`, leaving `quarantine.json` armed) if any audit chain is broken or fails prefix-extension against `<anchor.json>`, if any sealed column fails to open, or if any active session, open ceremony, unfinished job, or sealed job secret remains. Only when every check passes does it append `restore.quarantine_released`, advance `audit-watermark.json` to the new platform head, and remove `quarantine.json`.
  8. When steps 1–7 ran as `root`, restore ownership of the state directory before starting `ownrmm-server.service` so `ownrmm-web` can read and monotonically advance `audit-watermark.json`: `chown ownrmm-web:ownrmm-web /var/lib/ownrmm-server /var/lib/ownrmm-server/audit-watermark.json && chmod 0700 /var/lib/ownrmm-server && chmod 0600 /var/lib/ownrmm-server/audit-watermark.json`.
- **Disposable end-to-end proof:** run `./deploy/verify-isolated-recovery.sh` (spins up two isolated disposable PostgreSQL 18 clusters, touches no live server or secret, and verifies Q-48 separation, `pg_dump --snapshot` anchoring, automatic rewind quarantine, armed fresh-host quarantine, wrong-key refusal, release gates, and post-release sign-in/session/job/revocation invariants). On 2026-12-15 (`P1.9b`), `deploy/check-backup-separation.sh` also passed on `ubuntu-vm` against live `ubuntu-vm-backup` (`da7073a`) config, glob expansion, `/etc` and `/root` collectors, `bin/coverage` invariance, live plain/inventory files, a disposable backup archive, and a negative leak check using a disposable synthetic key file at `/var/lib/ownrmm-keys/sealing.env` (removed cleanly afterwards).

## Upgrade, candidate, and fencing flow

Built and rehearsed on disposable PostgreSQL 18 clusters (`P1.9c`, `deploy/rehearse-upgrade.sh`; `TM-56`, `MT-19`, `MT-23`, `MT-40`, `R-15`) and provisioned live on `ubuntu-vm` (`P1.9d`).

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
- **Live host cutover & recovery proof (`P1.9e`, 2026-12-16 on `ubuntu-vm`):**
  - Executed `deploy/update.sh prepare` as the build user outside the lock (`a49c265`, `3m 40s`) and `/usr/local/sbin/with-deploy-lock ... deploy/update.sh cutover` as root (`666b9f9` -> `a49c265`): preflight disk check (`266.0 GB` free >= `2 GiB`), checksummed staging, synchronized `ownrmm-cli backup snapshot` dump (`489,244 B`) + anchor (`platform entries=1`), `ownrmm-server migrate`, isolated candidate on `127.0.0.1:4400`/`4401` reporting `a49c265` on `GET /healthz` and `404` on agent `/healthz` + `/v1/agent/enroll` and operator `/api/v1/session`, incumbent graceful drain (`drained: true`) before atomic `current` swap, and live `200` `/healthz` (`a49c265`) + `404` agent `/healthz` + `400` agent `POST /v1/agent/enroll`.
  - Verified deploy lock serialization (`cutover` without lock exits `1`; `/usr/local/sbin/with-deploy-lock` returns `75` on 1 s conflict timeout and blocks a concurrent waiter cleanly until release over `2,020 ms`) and live in-flight connection draining on `SIGTERM` (idle keep-alive closed in `6 ms`; in-flight request held shutdown at `600 ms`, completed `400` in `758 ms`, and unit exited `0` with `drained: true` in `623 ms`).
  - Verified host backup + off-site restore via `ubuntu-vm-backup.service` (`bin/backup --push`, host commit `e067565`, restic snapshot `8b0e3b51`, `10m 5.9s`, `1.5G` peak): `bin/coverage` `0` gaps, pre-upload and off-site `postgres-verify` (`12/12` DBs incl. `ownrmm`), off-site `bin/restore applications-verify` (`ownrmm-server` `a49c265` archive verified and files recovered, `12/12` artifacts PASS), `deploy/check-backup-separation.sh` + snapshot `8b0e3b51` confirming `/var/lib/ownrmm-keys/sealing.env` absent (`Q-48`), and all `12` neighboring Caddy site configurations confirmed healthy afterwards.
  - Verified isolated scratch-DB PostgreSQL 18 restore (`2.5 s`) of the cutover `ownrmm-cli backup snapshot` dump: `ownrmm-cli audit verify --anchor` matched the retained platform head (`1 chains, 0 broken`) and `ownrmm-cli sealing verify` decrypted `operator_totp.seed_sealed` (`1 rows checked, 0 failures`) without printing any secret.
  - Confirmed `systemctl stop` surfaces down state independently via systemd (`inactive`) and Caddy (`502` on both origins, restored immediately to `200`/`400`), while `ubuntu-vm` had no external off-host alert destination configured that day. The host's own monitor has alerted the owner since then, and `P6.3b` builds on it.

## First-time private owner bootstrap (`P1.9d`)

The first `super_admin` operator is created **privately by the owner** directly on `ubuntu-vm` (never by an agent), so the initial password and TOTP seed never appear in any agent log, transcript, or chat. Run once as root on `ubuntu-vm`:

```sh
(set -a; . /etc/web-apps/ownrmm/web.env; . /var/lib/ownrmm-keys/sealing.env; set +a
 OWNRMM_DATABASE_URL="$DATABASE_URL" /srv/www/ownrmm-server/current/ownrmm-cli bootstrap '<owner-email>' '<owner-name>')
```

Also copy `/var/lib/ownrmm-keys/sealing.env` (`0600 root:root`) to off-host recovery storage kept strictly separate from `ubuntu-vm-backup` (`Q-48`). Completed privately by the owner on 2026-12-16 (`1` `super_admin`, `1` sealed `operator_totp` row, `1` `operator.bootstrap` platform audit event verified by `ownrmm-cli audit verify` and `ownrmm-cli sealing verify`, and off-host recovery copy saved).

## What the contract does not say about a Rust server

The contract is written for Node sites. These are the places where the server cannot follow its words, and what it does in their place. None needs a change on the host. Proposed contract addendum for `docs/web-platform.md` (`Q-76`):

> **Compiled Rust services (such as `ownrmm-server`).** A site that runs a compiled Rust binary instead of Node follows the same immutable `/srv/www/<site>/releases/<commit>` + `current` layout, `with-deploy-lock` fix-forward deploy flow, `bin/provision-app-database` three-role PostgreSQL model, thirteen systemd sandbox directives, `50-resource-boundaries.conf` drop-in, `/etc/web-apps/<name>/` secret isolation, `caddy-apply` fragment workflow, and `config/applications.json` (`kind: "site"`, no Node entry point) backup registration, with six documented differences: (1) `ExecStart` runs the release's compiled binary (via an in-memory env bridge wrapper) built on the host with the pinned Rust toolchain; (2) migrations run via the binary's `migrate` subcommand using `sqlx` as `<name>_migration` (`SET ROLE <name>_owner`) with explicit `lock_timeout`; (3) split-origin services may bind two loopback listen addresses on the unit's `Environment=` line and rewrite both into `4400`–`4499` for candidate verification; (4) `GET /healthz` answers on the operator listener only and requires proxy authentication headers (`x-ownrmm-proxy`, `x-ownrmm-client-address`); (5) unit sandbox conformance is verified by `systemd-analyze security` and the service's own deploy gate rather than `bin/web-conformance`'s Node-only check; and (6) sealing keys excluded from the database backup (`Q-48`) may load from a dedicated root-only `EnvironmentFile=` outside `/etc` and `/srv/www`.

| The contract says | The server |
| --- | --- |
| Every web process runs `/opt/node-26/bin/node` | Runs its own binary from `/srv/www/<site>/current`, built on the host from the pinned toolchain |
| `pg` with Drizzle, and a Drizzle migration program checked by its journal | sqlx; migrations run by `ownrmm-server migrate` as the migration role with `SET ROLE` (MT-19), checked by its exit status |
| One `PORT=` in the unit's `Environment=` line, which the candidate step rewrites | Two listen addresses in that line, both rewritten for a candidate |
| `GET /healthz` on the site's port answers `{"status":"ok","revision":"<commit>","database":"ok"}`, or `503` | The same body and the same `503`, on the operator listener only and only with the proxy's two headers (`docs/security.md`, sections 1 and 2) |
| `bin/web-conformance` holds a unit to the sandbox and to `/etc/web-apps/` | The tool checks only a unit that starts a Node tool. The server's unit carries the thirteen lines anyway, and OwnRMM's own smoke check and `systemd-analyze security` hold it (TM-47) |
| `bin/web-live` lists every running Node service | It lists the server only when asked by unit name, and reads the release from the process's working directory: the unit sets `WorkingDirectory=/srv/www/<site>/current` |

## Settled host points (`P1.9a`–`P1.9d`)

All host provisioning items from `P1.9a` are now resolved (`Q-35` Caddy Cloudflare DNS module rebuilt `v0.2.4`; `Q-48` `/var/lib/ownrmm-keys/sealing.env` separated and verified; `Q-73` `/srv/www/ownrmm-server`, `ownrmm-server.service`, `ownrmm-web`, `ownrmm`; `Q-74` `/etc/caddy/ownrmm/` `0750`/`0640 root:caddy`; `Q-75` no SPKI pin; `Q-42` loopback ports `4341`/`4342` with proxy marks; `Q-76` proposed contract wording above; agent `A` record added to `cloudflare-ddns`, operator tailnet record excluded and registered in `coverage-exceptions.tsv`).
