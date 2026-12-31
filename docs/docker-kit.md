# Compose package and local proof

This is the P5.3a developer package. Use a disposable local Docker engine and synthetic data. Public installation, diagnosis, timing and isolated recovery are later P5.3 steps. The [kit rules](spec/docker-kit.md) and [license ledger](../licenses/docker/manifest.md) describe the boundaries and inputs.

## Run the proof

From the repository root with Docker Engine, Compose, Bash, jq, OpenSSL and ShellCheck available, run the configuration checks and then the integration test.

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

The app image includes the CLI. Inside a running server, `app.sh bootstrap` invokes the existing bootstrap command as the web role. Use a private terminal for the one-time output. No default account exists. The integration test discards that output.

## Stopping and recovery

Stop the old stack before changing images or restoring data. Preserve the volumes. Use a full Compose up through provisioning and migration for a subsequent start. Restarting the server alone cannot reuse a consumed startup marker. Startup refuses a missing watermark after the first active start, an armed quarantine, a failed migration or a sealed row the configured keys cannot open. An interrupted first start without a watermark needs offline review. Never create a replacement watermark by hand.

Keep the sealing volume and each dependent version under independent backup access, outside both the cluster dump and configuration archive. Keep the migration credential, withdrawal history and off-host audit anchors beyond the running service's reach. Never back up the entire Docker storage tree as one recovery set.

For isolated database work start only the db service and keep the application and proxy stopped. Arm quarantine before restoring. A missing database or a recovered dump is never evidence of permission to reopen. Follow TM-53 reconciliation and independent anchor checks before any restart. The integration test restores both an ordinary SQL dump and a dump made with `--no-toast-compression` into separate disposable databases and checks the resulting column methods. This checks dump compatibility on an lz4-capable server. The full recovery drill remains P5.3.

## References

- [Compose service network mode](https://docs.docker.com/reference/compose-file/services/#network_mode) and [internal networks](https://docs.docker.com/reference/compose-file/networks/#internal)
- [Caddy upstream headers](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#headers) and [global options](https://caddyserver.com/docs/caddyfile/options)
- [PostgreSQL 18 initialization](https://www.postgresql.org/docs/18/app-initdb.html), [default privileges](https://www.postgresql.org/docs/18/sql-alterdefaultprivileges.html) and [dump options](https://www.postgresql.org/docs/18/app-pgdump.html)
