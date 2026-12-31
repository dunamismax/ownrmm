# Compose package and local proof

This developer package covers P5.3a and P5.3b. Use a disposable local Docker engine and synthetic data. Public installation, timing and isolated recovery are later P5.3 steps. The [kit rules](spec/docker-kit.md) and [license ledger](../licenses/docker/manifest.md) describe the boundaries and inputs.

## Run the proof

From the repository root with Docker Engine, Compose, Bash, jq, OpenSSL 3 or later, Python 3.10 or later with TLS 1.3, and ShellCheck available, run the configuration checks and then the integration test.

```sh
./scripts/test-docker-kit.sh --check
./scripts/test-docker-kit.sh --stack
```

The first check reads the Compose model and rejects four broken variants. CI runs it in the ops job. The second builds the local images, creates a random project, binds HTTPS on an ephemeral host loopback port and uses two synthetic names. It requires the Compose `!override` tag. It never loads a local .env file. Its exit trap removes that project's containers, networks, volumes and locally built images. Pulled images and the builder cache are shared. A cold build needs registry access. No project account, external certificate issuance, machine enrollment or Windows VM is involved.

The test trusts only the disposable Caddy root for these HTTPS requests. It checks the names and TLS 1.3. A sibling on each bridge connects to Caddy and tries both backend ports on that same address. A separate check inside the namespace proves both listeners are active and require distinct marks. The console headers are compared to the web build's own list. The enrollment test checks server and Caddy throttling separately, including an edge refusal on a different method.

## Service boundaries

The normal [Compose model](../deploy/docker/compose.yaml) publishes only Caddy on TCP 443. The [example](../deploy/docker/.env.example) has two local names and no credentials. Public names would require separate authorization, DNS and a public certificate acceptable to a release agent. The test CA never changes agent trust.

| Service | Access |
| --- | --- |
| provision | One offline process. Initializes an empty PostgreSQL 18 cluster with peer authentication on its Unix socket, SCRAM over TCP and the three application roles. Creates independent credentials once. Refuses partial storage. |
| db | PostgreSQL on a private internal bridge. Only the cluster volume. No password file, automatic initialization or published port. |
| migrate | One-shot migration role, sealing key verification and a single-use startup marker in the state volume. No published port. |
| caddy | Owns the shared namespace. Reads the marks and keeps certificates in its own volume. Its entry point waits up to 60 seconds for a marked operator health response before starting HTTPS. No admin socket or request logging. |
| server | Unprivileged, with a read-only root, 2 CPUs, 2 GiB and 256 processes. Writes only its state. Reads the web password, sealing material and marks. Both listeners stay on loopback. |

## Check a first start

Run these commands in `deploy/docker/` on an isolated lab host with a local Docker socket. Use a new project and empty storage for this example. The two example names must resolve to IPv4 loopback on the administrator’s host. Do not expose this lab to the internet. The ordinary Compose file publishes TCP 443 on all interfaces. The test above uses its own loopback override.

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

The stack proof pipes the one-time output directly to a disposable client. It checks repeat refusal and unchanged factors, password-only refusal, two-factor sign-in, the session cookie and a protected read. It checks passkey options, then distinguishes the server’s eleventh sign-in attempt from Caddy’s sixty-first request in the shared sign-in zone. No hardware authenticator is involved.

## Stopping and recovery

Stop the old stack before changing images or restoring data. Preserve the volumes. Use a full Compose up through provisioning and migration for a subsequent start. Restarting the server alone cannot reuse a consumed startup marker. Startup refuses a missing watermark after the first active start, an armed quarantine, a failed migration or a sealed row the configured keys cannot open. An interrupted first start without a watermark needs offline review. Never create a replacement watermark by hand.

Keep the sealing volume and each dependent version under independent backup access, outside both the cluster dump and configuration archive. Keep the migration credential, withdrawal history and off-host audit anchors beyond the running service's reach. Never back up the entire Docker storage tree as one recovery set.

For isolated database work start only the db service and keep the application and proxy stopped. Arm quarantine before restoring. A missing database or a recovered dump is never evidence of permission to reopen. Follow TM-53 reconciliation and independent anchor checks before any restart. The integration test restores both an ordinary SQL dump and a dump made with `--no-toast-compression` into separate disposable databases and checks the resulting column methods. This checks dump compatibility on an lz4-capable server. The full recovery drill remains P5.3.

## References

- [Compose service network mode](https://docs.docker.com/reference/compose-file/services/#network_mode) and [internal networks](https://docs.docker.com/reference/compose-file/networks/#internal)
- [Caddy upstream headers](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#headers) and [global options](https://caddyserver.com/docs/caddyfile/options)
- [PostgreSQL 18 initialization](https://www.postgresql.org/docs/18/app-initdb.html), [default privileges](https://www.postgresql.org/docs/18/sql-alterdefaultprivileges.html) and [dump options](https://www.postgresql.org/docs/18/app-pgdump.html)
- [Compose one-off commands](https://docs.docker.com/reference/cli/docker/compose/run/), [Caddy configuration adaptation](https://caddyserver.com/docs/command-line#caddy-adapt), [OpenSSL verification](https://docs.openssl.org/3.5/man1/openssl-verify/) and [Python TLS contexts](https://docs.python.org/3/library/ssl.html#ssl.SSLContext)
