# Compose package and local proof

For the one-command local installation, native systemd path and recovery instructions, start with [self-hosting](self-hosting.md). This page covers the developer checks for P5.3. Use a disposable local Docker engine and synthetic data. See the [upgrade and recovery measurements](self-hosting.md#upgrade-and-recovery-times) for the separate integration rehearsal. The [kit rules](spec/docker-kit.md) and [license ledger](../licenses/docker/manifest.md) describe the boundaries and inputs.

## Run the proof

From the repository root with Docker Engine, Compose, Bash, jq, OpenSSL 3 or later, Python 3.10 or later with TLS 1.3, and ShellCheck available, run the configuration checks and then the integration test.

```sh
./scripts/test-docker-kit.sh --check
./scripts/test-docker-kit.sh --stack
```

The first check reads the Compose model and rejects five broken variants. It also runs eleven launcher refusal cases against stand-ins, including partial startup, failed live validation and failed shutdown. CI runs it in the ops job. The second builds the local images, creates a random project, binds HTTPS on an ephemeral host loopback port and uses two synthetic names. It requires the Compose `!override` tag. It never loads a local .env file. Its exit trap removes that project's containers, networks, volumes and locally built images. Pulled images and the builder cache are shared. A cold build needs registry access. No project account, external certificate issuance, machine enrollment or Windows VM is involved.

The stack test trusts only the disposable Caddy root for these HTTPS requests. It checks the names and TLS 1.3. A sibling on each bridge connects to Caddy and tries both backend ports on that same address. A separate check inside the namespace proves both listeners are active and require distinct marks. The console headers are compared to the web build's own list. The enrollment test checks server and Caddy throttling separately, including an edge refusal on a different method.

## Service boundaries

The normal [Compose model](../deploy/docker/compose.yaml) publishes only Caddy on IPv4 loopback TCP 443. The [example](../deploy/docker/.env.example) has two local names and no credentials. Public names would require separate authorization, DNS and a public certificate acceptable to a release agent. The test CA never changes agent trust.

| Service | Access |
| --- | --- |
| provision | One offline process. Initializes an empty PostgreSQL 18 cluster with peer authentication on its Unix socket, SCRAM over TCP and the three application roles. Creates independent credentials once. Refuses partial storage. |
| db | PostgreSQL on a private internal bridge. Only the cluster volume. No password file, automatic initialization or published port. |
| migrate | One-shot migration role, sealing key verification and a single-use startup marker in the state volume. No published port. |
| caddy | Owns the shared namespace. Reads the marks and keeps certificates in its own volume. Its entry point waits up to 60 seconds for a marked operator health response before starting HTTPS. No admin socket or request logging. |
| server | Unprivileged, with a read-only root, 2 CPUs, 2 GiB and 256 processes. Writes only its state. Reads the web password, sealing material and marks. Both listeners stay on loopback. |

## Check a first start

Run these commands in `deploy/docker/` on an isolated lab host with a local Docker socket. Use a new project and empty storage for this example. The two example names must resolve to IPv4 loopback on the administrator’s host. Do not expose this lab to the internet. The ordinary Compose file publishes TCP 443 only on IPv4 loopback. The proof uses its own ephemeral loopback override. These are the individual steps behind the local launcher. Use the same local administrator shell throughout. It must be able to bind port 443.

```sh
cp -n .env.example .env
docker compose build
docker compose up -d --wait --wait-timeout 90 db
docker compose run --rm --no-deps -T migrate
./doctor.sh --before
```

Stop at any error. The initial provisioning job creates the sealing file once in the separate `sealing` volume. **Back up the file and every version under separate access before bootstrap.** Retain each version through the last backup that depends on it. Neither doctor mode creates an account, changes the schema, consumes the startup marker or clears quarantine.

The first check runs after the private database is migrated and before the public services start. It tries to bind the host port without listening. It checks the adapted Caddy TLS configuration and certificate storage. A fresh installation has no certificate yet. On subsequent checks it verifies the stored chains, dates and names with OpenSSL. Caddy still has to demonstrate use of the matching private keys over live TLS.

```sh
docker compose up -d
./doctor.sh --after
```

Wait for TLS readiness and retry the second check if startup is still in progress. It checks the published port and requests both origins over TLS 1.3. The operator health route must report database success. An ordinary GET of the agent channel must return the server’s specific refusal of a non-upgrade request. For the exact example names only, doctor reads the public local root from Caddy. It never installs the root. For public names doctor uses the administrator’s trust store. This does not prove internet reachability or the release agent’s independent trust decision.

Both modes resolve both names and compare the configured origins. They check PostgreSQL 18, the successful migration list against this checkout, a new web-role login on the private network and the database clock against the host. Keep the host synchronized independently. The check detects over five seconds of relative skew and cannot detect a shared clock error. A one-shot migration-role CLI check reads the mounted sealing file and verifies all five sealed columns. A missing version calls for recovering the matching version. A value that cannot be opened may mean a wrong key or damaged data. Keep service closed and investigate. Never replace a missing key with a new one. Each failure returns nonzero and a fixed message.

## Create the first operator

Treat the console as public unless a private network restricts it. There is no default credential. After both checks pass, use a private terminal to run the included CLI as the web role. The example uses synthetic values.

```sh
docker compose exec server app.sh bootstrap synthetic@example.test Synthetic
```

Save the one-time password in a password manager and add the seed to an authenticator. Do not log, redirect or share this output. Use the password and current six-digit code together. An operator can also register a passkey that requires user verification. Repeating bootstrap refuses to create or replace an account.

The stack proof pipes the one-time output directly to an HTTP client. The separate [install timings](self-hosting.md#clean-install-times) use a real browser. It checks repeat refusal and unchanged factors, password-only refusal, two-factor sign-in, the session cookie and a protected read. It checks passkey options, then distinguishes the server’s eleventh sign-in attempt from Caddy’s sixty-first request in the shared sign-in zone. No hardware authenticator is involved.

## Stopping and recovery

Stop the old stack before changing images or restoring data. Preserve the volumes. Use a full Compose up through provisioning and migration for a subsequent start. Restarting the server alone cannot reuse a consumed startup marker. Startup refuses a missing watermark after the first active start, an armed quarantine, a failed migration or a sealed row the configured keys cannot open. An interrupted first start without a watermark needs offline review. Never create a replacement watermark by hand.

Keep the sealing volume and each dependent version under independent backup access, outside both the cluster dump and configuration archive. Keep the migration credential, withdrawal history and off-host audit anchors beyond the running service's reach. Never back up the entire Docker storage tree as one recovery set.

For isolated database work start only the db service and keep the application and proxy stopped. Arm quarantine before restoring. A missing database or a recovered dump is never evidence of permission to reopen. Follow TM-53 reconciliation and independent anchor checks before any restart. The integration test restores both an ordinary SQL dump and a dump made with `--no-toast-compression` into separate disposable databases and checks the resulting column methods. This checks dump compatibility on an lz4-capable server. The same stack test also checks custom-archive permissions and failure handling below.

### Recovery regression checks

The stack test sends a pre-bootstrap custom archive to two separate PostgreSQL 18 containers. Each has only loopback, temporary storage, the kit role recipe and a fresh UTF8/C cluster. The old sequence restores into an already provisioned schema. It must fail the audit permissions check. The corrected sequence runs [restore-prepare.sql](../deploy/docker/restore-prepare.sql) as the migration login before loading the archive. Repeating preparation on a populated target must fail. Compare the [catalog inventory](../deploy/docker/restore-grants.sql) to the source and probe real grants on fresh objects in a rolled-back transaction. The inventory includes ownership, schema, tables, columns, routines, types, sequences, PUBLIC and owner defaults. An old backup without independent permission evidence cannot pass this procedure.

On the populated stack, keep only PostgreSQL running and arm the latch. The test changes one stored migration checksum in its disposable database, requires an authenticated migration failure, reverses the fixture change and verifies offline migration and sealing. It requires sanitation and refused release without confirmation to leave the same latch intact and no startup marker. Never change migration checksums on an installation.

### Repeat the integration rehearsal

Use disposable Linux storage with no shared home and a separate test client. Stage the source-built images before isolating both from external networks. Use only local loopback forwarding for the client. Keep the CLI and browser separate from the service and import only the correct test CA in each fresh browser profile. Keep one-time material in private pipes and memory. Collect only fixed outcomes and timings.

1. Start the earlier kit with the same explicit project name, loopback-only TCP 443 and a private PG18 cluster. Follow the bootstrap steps. Create two default signed tenants, a technician in one and peers with distinct software inventory. Record the serving image and entry point, then time [the upgrade](self-hosting.md#upgrade-with-access-blocked) through fresh sign-in and inventory reads. Confirm the technician's own tenant via the session and require 404 on the other tenant's inventory. The global tenant list is restricted to super admins.
2. Use the [first script procedure](self-hosting.md#sign-the-first-script) with throwaway keys. Keep the root offline. Use the [signing walkthrough test](../web/e2e/signing-server.e2e.ts) and [simulated peer](../web/e2e/lib/sim-agent.ts) as fixture references. Exercise both names through verified TLS 1.3 and Caddy. Send a harmless signed job with a sealed parameter to two peers. Acknowledge one, obtain its grant and report one simulated start. Leave the other offer unacknowledged. Preserve the surviving peer's journal ID, its key and an active browser session in memory.
3. Take the synchronized backup and check the source permissions on both sides of it. Retain the anchor, permission inventory, recovery keys and change record independently of the service. Revoke the second peer through the console API, require 4403 and record the withdrawal. Fence the old project. Time a [fresh restore](self-hosting.md#restore-under-quarantine) from empty storage through authenticated checks.
4. Check the two jobs, four sealed values and all three chain heads. Try the earlier anchor, a wrong same-version key, a normal startup and an early release. Repeat the migration failure fixture. After sanitation withhold confirmation for missing history. Then reconcile the independent record, check the wrong key still blocks release and use the correct inputs. Before release require unchanged presence epoch, zero rule occurrences and deliveries, no application or proxy start events, no application listeners and no egress.
5. Require 401 for the old session, fresh two-factor sign-in and the same tenant scope. Reconnect both original peer identities. Require 4403 for the withdrawn one and accept new inventory from the other. A reminder can name a lost job. It cannot carry a script. Retry the surviving peer's start request and require refusal. Check one full offer and one grant total, both jobs lost, both sealed fields erased, and the audit prefix still intact.

## References

- [Compose service network mode](https://docs.docker.com/reference/compose-file/services/#network_mode) and [internal networks](https://docs.docker.com/reference/compose-file/networks/#internal)
- [Caddy upstream headers](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#headers) and [global options](https://caddyserver.com/docs/caddyfile/options)
- [PostgreSQL 18 initialization](https://www.postgresql.org/docs/18/app-initdb.html), [default privileges](https://www.postgresql.org/docs/18/sql-alterdefaultprivileges.html) and [dump options](https://www.postgresql.org/docs/18/app-pgdump.html)
- [Compose one-off commands](https://docs.docker.com/reference/cli/docker/compose/run/), [Caddy configuration adaptation](https://caddyserver.com/docs/command-line#caddy-adapt), [OpenSSL verification](https://docs.openssl.org/3.5/man1/openssl-verify/) and [Python TLS contexts](https://docs.python.org/3/library/ssl.html#ssl.SSLContext)

## Repeat the browser measurement

Use fresh isolated Linux installations. Do not use production credentials. Install the test tools separately from the OwnRMM build caches. In a disposable test directory install Playwright at the version in `web/package.json` and its Chromium headless shell. Install NSS `certutil` and provide writable tmpfs at `/dev/shm`. Copy `deploy/docker/test-browser.mjs` and `web/scripts/lib/totp.js` into that directory as `test-browser.mjs` and `totp.mjs`. Use the same unprivileged test user and Playwright browser cache for each run.

1. Check host load, no competing builds, synchronized clocks, no installed instance and a new browser profile. Confirm there are no engine images, volumes, containers or build cache for cold Compose. Start native cold without application build outputs, dependency caches or installed services. Record the prerequisites.
2. In Bash use `set -euo pipefail`, `umask 077` and `ulimit -c 0`. Unset `DEBUG`, `PWDEBUG`, `NODE_OPTIONS`, `SSLKEYLOGFILE` and any tracing or recording options. Use a wall-time limit on the entire run. Start a monotonic timer **before** copying the example. Follow the applicable [installation](self-hosting.md), including the pulls, build, doctor or native checks and a separate sealing copy. Keep the browser launch inside the timing interval.
3. Instead of showing the synthetic credentials, send the public local root and the bootstrap command's stdout, in that order, through one private pipe to `timeout 60 node /path/to/test-browser.mjs`. Use `exec -T` in Compose. Use exactly the example operator. Do not tee the pipe. The test creates a new browser-only NSS database on tmpfs, imports that public certificate, fills the form, checks Overview and requires the authenticated operator from a fresh same-origin request. Require success from both sides of the pipe. Stop timing when the check returns. On failure discard the sample and the disposable guest.
4. For warm, repeat with new application storage, cluster, keys, account and browser, retaining only the same build and download caches. A restart of an initialized installation cannot count. Record both times, any misses and what was excluded. Dispose of the scratch guest and its private disk. Never clean another engine's caches.
