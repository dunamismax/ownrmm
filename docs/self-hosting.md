# Self-host OwnRMM

Start on a **dedicated, isolated Linux machine** with synthetic data. Choose one path below. Both build the server, operator CLI, static console and rate-limited Caddy from reviewed source. Neither needs an OwnRMM account. This is a pre-1.0 local installation. The [security review](security-review.md) was internal. No third party has reviewed the project. The kit and subsequent changes still need review before 1.0. See the [architecture](architecture.md) for the trust boundaries. See the [isolated Compose rehearsal](#upgrade-and-recovery-times) for the scope of the recovery checks.

Use two distinct names. The supplied example uses `agent.localhost` and `operator.localhost` on the same machine as the browser. Both must resolve to IPv4 loopback. Keep inbound access blocked, use synchronized time and reserve TCP 443. Caddy serves TLS 1.3. Its local CA is for this example only. Never change a machine's trust settings or disable certificate validation to make a test pass.

Start with a clean source tree and a private terminal. Disable tracing, terminal recording, core dumps and credential logging. Keep data, keys and local settings outside Git. Stop on **any** error. Never rerun initialization to repair a failed installation.

## Docker Compose

Use a dedicated local Linux Docker Engine 28 or later with BuildKit, Docker Compose supporting `--wait`, Bash, jq, OpenSSL 3 and Python 3.10 or later with TLS 1.3. You need registry access and room for the build cache. Check that the engine, project name `ownrmm` and its volume names are yours. Use a clean shell without Compose, Docker endpoint or origin overrides. Use the same local daemon for every command. The preflight must be able to bind TCP 443. On Linux with privileged low ports use the trusted local administrator as shown, leaving the host port policy alone. Do not add Compose override files. Older checkouts may use the directory name `docker` as project name. Identify those volumes before any upgrade. Never start a new empty project in place of an existing instance.

From the repository root, copy the example once. If `.env` exists already, stop and identify the instance first.

```sh
cd deploy/docker
cp -n .env.example .env
sudo ./start.sh
```

That one command builds locally, prepares PostgreSQL 18, migrates, runs `doctor.sh --before`, starts the server and Caddy and requires `doctor.sh --after`. Only Caddy publishes a port, on IPv4 loopback. The server shares its network namespace. PostgreSQL stays on a private bridge. The initializer and migration jobs exit. No operator exists yet. If startup fails, keep access blocked, check `sudo docker compose ps -a` and stop the project with `sudo docker compose stop`. Preserve every volume. See [the two diagnostics](docker-kit.md#check-a-first-start).

**Before bootstrap**, make a separately controlled, encrypted offline copy of the `keys` file in the `sealing` volume. Preserve its bytes exactly, without a trailing newline. Use a trusted volume backup tool with a read-only source and a private destination. Verify the copy without displaying it. Keep every version until the last dependent backup expires. Never put it in a DB dump, configuration archive, source tree or image. Never archive the entire Docker data directory. Keep the migration credential inaccessible to the runtime.

## Native Linux with systemd

Use a clean dedicated machine with systemd, Bash, GNU coreutils, iproute2, jq, OpenSSL 3, Python with TLS 1.3, a C toolchain, CMake, Perl, pkg-config and the pinned [build tools](../licenses/docker/manifest.md). Install Rust 1.99.1 with rustfmt and clippy, Go 1.27.5, Node 26.13.1 and pnpm 12.18.0. No Docker daemon is needed. Reserve loopback ports 4341–4343, leave Caddy's admin port 2019 unused and keep any other web server off this machine.

Prepare an empty PostgreSQL 18 cluster with UTF8 encoding and C locale on port 5432, with peer authentication on the local socket under `/var/run/postgresql` and SCRAM on loopback TCP only. Check that the server listens only on loopback, that no earlier authentication rule permits trusted TCP, that no statement or parameter capture is enabled, and that the administrator can connect locally as the OS user `postgres`. Never use the throwaway passwords in the database test recipe. No remote database is supported.

From a trusted checkout run the build as an ordinary user. The first two commands assume no prior local settings or `target/native-kit` directory.

```sh
cp -n deploy/docker/.env.example deploy/docker/.env
./deploy/docker/native-build.sh
```

Review the build and installation files before giving them to root. Use a trusted builder and keep other writers out of the source and staging directories. On first install only, initialize the roles, defaults, service identities and private files. The initializer refuses an existing installation. Do not enable automatic startup during setup.

```sh
sudo ./deploy/docker/native-init.sh --new-local-instance
base=/srv/www/ownrmm-server
sudo cp -R --no-preserve=ownership target/native-kit "$base/releases/initial"
sudo ln -s releases/initial "$base/current"
sudo "$base/current/deploy/native-start.sh"
sudo ./deploy/docker/test-native.sh
```

The server runs as `ownrmm-web` under the sandboxed unit and resource drop-in. Only its state directory is writable for persistent data. The separate `ownrmm-edge` service reads two different proxy marks. Both routes replace the incoming proxy and address headers. The server refuses unmarked requests even on loopback. Migration and sealing checks precede startup. The last command checks the running services, limits, marks, sockets and file permissions. On a failed check, keep ingress blocked and run `sudo systemctl stop ownrmm-edge ownrmm-server`.

**Before bootstrap**, back up `/var/lib/ownrmm-keys/sealing.env` separately under independent access as above. Keep the directory root-only at mode 0700 and the file root-only at 0600. Keep the release path traversable by both service users. Keep the web and migration settings in separate root-only files under `/etc/web-apps/ownrmm`. Only the offline administrator uses `migration.env`.

## Sign in once

Verify the local CA directly from your own instance. For Compose it is the public `/data/caddy/pki/authorities/local/root.crt` inside Caddy. For systemd it is `/var/lib/ownrmm-edge/caddy/pki/authorities/local/root.crt`. Copy **only the public certificate** to a temporary browser profile dedicated to this test. Trust it only in that profile. Open [the local console](https://operator.localhost/) and require a valid certificate for that name.

Use one private terminal. Substitute your operator email and display name. For Compose, from `deploy/docker` run

```sh
sudo docker compose exec server app.sh bootstrap synthetic@example.test Synthetic
```

For systemd use the web role, in a clean root shell with only the locally generated, root-protected settings. Never source an untrusted backup.

```sh
sudo bash -eu -c '
  set -a
  . /etc/web-apps/ownrmm/web.env
  . /var/lib/ownrmm-keys/sealing.env
  exec /srv/www/ownrmm-server/current/ownrmm-cli bootstrap synthetic@example.test Synthetic'
```

Save the one-time password privately and enroll the TOTP seed in an authenticator. Do not save the terminal output. Submit the email, password and current six-digit code together. Check **Overview** and the operator identity. Running bootstrap again cannot reset the account. Register a passkey with user verification if desired. Discard the test browser profile when finished.

## Before allowing access

The local pair cannot enroll a release agent. A release agent needs a stable agent name on TCP 443 with a valid TLS 1.3 chain to its compiled roots. A configured public-key pin adds a check. It cannot replace chain validation. Use a distinct operator name and restrict operator access at the network boundary. Choose permanent names before registering real passkeys. Do not copy local CA material to managed PCs.

Plan a separate installation with appropriate certificates and authorized DNS. The local launchers intentionally accept only the example. Keep external ingress blocked while staging the real names, Caddy bindings and certificates. Keep both application listeners on loopback, preserve the shared network namespace in Compose, and publish only Caddy. Never publish the database or metrics. Keep both distinct marks, both rate limiters, header replacement, strict SNI and the [proxy requirements](security.md#9-what-the-reverse-proxy-must-do). Require trusted certificates for both names, successful operator health, the expected agent-only route response, authenticated console access and verified independent recovery before admitting traffic. This local exercise does not demonstrate public issuance or reachability.

## Sign the first script

This step needs a separate lab installation reachable by a [Windows lab PC](deploying.md#windows-platforms-and-builds) over verified TLS. Stop here if you only have the loopback example. The [local rehearsal](#upgrade-and-recovery-times) used simulated peers. It did not enroll a Windows agent.

1. Create the tenant with **Signed scripts** enabled. From **Scripts → Signing keys** record the tenant ID. On a separate trusted operator PC run `ownrmm-cli signing new-key`. Take its public line to the root holder independently.
2. On an offline computer without the agent, use `ownrmm-cli signing new-root` with a new directory on removable media. Enter the tenant ID, protect the root with a separate passphrase, add the operator line and verify the list before signing. Transfer only `key-list.json` for upload under **Signing keys**. Keep the root offline.
3. Run `ownrmm-cli signing add-tenant` on the operator PC. Take the trust line directly from the root holder. Use it to provision the lab PC too. See [tenant setup](signing.md#set-up-a-tenant) for the exact prompts and private CA option. Neither private key belongs on the server.
4. In **Scripts**, save a harmless script such as `Write-Output sample`. Choose the lab PC and **Sign and run**. Type the displayed code into `ownrmm-cli sign` on the operator PC. Check the target, body, inputs, limits and expiry. Obtain the verification code from `ownrmm-agent trust show` on the PC itself. Stop on any difference. Enter the passphrase only at the CLI's final prompt. Check the resulting job in the console. [Signing a script](signing.md#sign-a-script) covers new and duplicate PC names.

## Back up before changes and at least daily

Keep these five items independently recoverable.

1. A protected database dump, the exact source revision, service configuration, immutable release files and a record of storage ownership and permissions.
2. The matching off-host audit anchor for the platform and **every** tenant. Make it immutable to the server and its credentials. Preserve earlier anchors.
3. All sealing versions under separate access, outside both the database and configuration archives. Verify exclusions against actual archives. Follow [key rotation](security.md#15-secrets-at-rest) before retiring any live version.
4. A continuously updated, independently held record of withdrawals and changes since the snapshot. Include devices, operator factors, access, approvals, signing lists, policy, rules and update decisions. See the [reconciliation matrix](restore-drill.md#2-threat-modelmd-6-item-12-reconciliation-matrix-mt-322).
5. The protected [source permission inventory](restore-drill.md#capture-source-permissions) for this backup. The snapshot command does not produce it. The audit anchor cannot prove permissions.

**Before the snapshot**, stop the service and exclude other writers. Keep schema changes, partition maintenance and grant changes stopped from the first [inventory](../deploy/docker/restore-grants.sql) through the snapshot and the second inventory.

Use the administrator's CLI and PostgreSQL 18 tools. The web role cannot take this backup. The CLI verifies the chains and exports one database snapshot for both the anchor and the custom-format dump. An anchor taken separately after a live dump can describe a different database.

**Native Linux** — follow the [source capture commands](restore-drill.md#capture-source-permissions) from the checkout root. Use the installed CLI with PostgreSQL 18 `pg_dump` on PATH and the generated `migration.env` in a private administrative subshell. Name the outputs `instance.dump` and `anchor.json` for this guide.

**Compose** — from `deploy/docker` in a private root Bash shell on the initialized source project, capture the first inventory.

```bash
set -euo pipefail
umask 077
evidence=$(mktemp -d /run/kit-evidence.XXXXXXXX)
docker compose exec -T db psql -XqAtw -v ON_ERROR_STOP=1 -d ownrmm < restore-grants.sql > "$evidence/source.grants"
test -s "$evidence/source.grants"
```

In the same shell take one snapshot. The serving image contains no `pg_dump`. Do not install tools or mount the migration password in the server. Keep the staging directory on encrypted storage excluded from configuration backups. The example assumes the dedicated local project names and an unused, reserved UID 10001.

```bash
set -euo pipefail
umask 077
stage=$(mktemp -d /var/lib/ownrmm-snapshot.XXXXXXXX)
install -d -m 0700 -o 10001 -g 10001 "$stage/out"
docker compose run --rm --no-deps -T --entrypoint cat migrate \
  /usr/local/bin/ownrmm-cli > "$stage/ownrmm-cli"
chmod 0555 "$stage/ownrmm-cli"
pg=$(docker compose config --format json | jq -er '.services.db.image')
[[ $pg =~ ^postgres:18[.0-9]*@sha256:[0-9a-f]{64}$ ]]
docker volume inspect ownrmm_migration >/dev/null
docker run --rm --pull never --network ownrmm_database --user 10001:10001 \
  --read-only --cap-drop ALL --security-opt no-new-privileges --ulimit core=0 \
  --mount type=volume,src=ownrmm_migration,dst=/migration,readonly \
  --mount "type=bind,src=$stage/ownrmm-cli,dst=/ownrmm-cli,readonly" \
  --mount "type=bind,src=$stage/out,dst=/backup" \
  --entrypoint bash "$pg" -ec '
    umask 077
    password=$(< /migration/password)
    [[ $password =~ ^[a-f0-9]{64}$ ]]
    export OWNRMM_MIGRATION_DATABASE_URL="postgres://ownrmm_migration:$password@db/ownrmm"
    exec /ownrmm-cli backup snapshot /backup/instance.dump /backup/anchor.json'
```

Immediately after the Compose snapshot, in the same shell, run

```bash
docker compose exec -T db psql -XqAtw -v ON_ERROR_STOP=1 -d ownrmm < restore-grants.sql > "$evidence/after.grants"
cmp -s "$evidence/source.grants" "$evidence/after.grants"
```

For either installation, reject the entire backup on any error or difference. Investigate and repeat in a new directory. Secure the dump and move the anchor to independent custody immediately. Preserve the verified `source.grants` with the digests of the exact dump and anchor outside the server's control. In Compose the dump and anchor are under `$stage/out`. Record the time, revision and required key versions. Verify all transfers before removing the temporary directories. Test recovery in isolation.

Never restore an untrusted archive. Use [PostgreSQL 18 restore options](https://www.postgresql.org/docs/18/app-pgrestore.html) for custom archives. The synchronized CLI backup preserves lz4 where the source uses it. Restore it on PostgreSQL 18 with lz4. For a destination without lz4, compression settings must be omitted **when dumping** with `pg_dump --no-toast-compression`. PostgreSQL 18.7's `pg_restore` rejects that switch. If you have only the original archive, use a compatible isolated lz4 target. Never ignore restore errors or pair a separate SQL export with an earlier anchor. The kit tests restore both plain variants on lz4-capable PostgreSQL.

## Upgrade with access blocked

1. Review the new source, pins, migrations and release notes. Choose a maintenance window. Block ingress and outbound delivery, drain work and stop the proxy and server. Preserve all state, including the audit watermark, any quarantine latch, credentials and certificates. Take the synchronized backup with just PostgreSQL running and verify independent recovery access.
2. **Compose** — first run `sudo docker compose stop caddy server` and confirm `sudo docker compose ps --services --status running` lists only `db`. After the backup, stop the full project with `sudo docker compose stop`. Keep the same engine, project and volumes. Check the previous project's name with `sudo docker compose ls -a` and compare its volumes with the new model. The launcher fixes the project name at `ownrmm`. If the previous name differs, stop here and use the isolated restore procedure. Carry the reviewed local settings into the new checkout and run `sudo ./start.sh`. Never use `down -v` on an installation. A server-only restart cannot reuse a consumed migration marker.
3. **Native** — stop both units with `sudo systemctl stop ownrmm-edge ownrmm-server`. Run `native-build.sh` in a fresh source tree. Stage the result in a new root-owned release directory. Review and install changed units and drop-ins, then run `systemctl daemon-reload`. Switch `current` atomically on the same filesystem using a new symlink and `mv -T`. Run the new `current/deploy/native-start.sh` as root followed by `test-native.sh`. Never run the fresh initializer on an upgrade.
4. Match the running server image ID to the newly built image or the native executable to the staged file. Verify the migration list, sealing checks, both TLS routes, sign-in, tenant visibility and audit continuity against the protected anchor with `audit verify --anchor-prefix`. Require a healthy service and only the intended listeners. On failure stop both services, preserve evidence and fix forward. Do not downgrade the database, remove a latch or substitute fresh keys. If recovery is needed, use a separate isolated target.

## Restore under quarantine

Read the [isolated drill](restore-drill.md) and review your incident procedure first. A database cannot reliably detect its own rollback. Keep the original instance fenced. On the target block all external ingress and egress, automatic restarts, dispatch, delivery and scheduling. Keep both normal launchers stopped until release. An active server starts background work even on a loopback-only installation.

1. Obtain a trusted dump, the matching independently stored anchor, the protected nonempty `source.grants` for that backup, all sealing versions and the complete independent withdrawal history. Verify provenance, revision and freshness. Match the dump and anchor digests to the independent record held with the inventory. **Stop before loading** if this evidence is missing or mismatched. Never reconstruct it from the restore or a later database. Missing history, missing or wrong keys, a stale anchor or uncertainty about what ran means **stay closed**. Preserve the evidence and reconcile under administrator control. Never waive a check, delete a latch or invent a watermark.
2. Prepare a clean, isolated target with the matching binaries and a fresh empty `app` schema and grants. On native Linux use the initial provisioning steps through installing the release symlink only. Create `/var/lib/ownrmm-server` owned by `ownrmm-web` at 0700. For Compose, prepare a clean dedicated engine and build the matching sources in a separate staging step before disconnecting external access. Copy the same local example, check the project has no existing volumes or containers and, with the images available locally, start **only** `sudo docker compose up --no-build -d --wait --wait-timeout 90 db`. Confirm only PostgreSQL is running. The initializer creates storage for a new cluster. The newly generated sealing material belongs only to the empty cluster. Leave the `fresh` marker intact for initial certificate issuance.
3. **Before loading the dump**, run `ownrmm-cli restore arm-quarantine --state-dir "$state"`. On native Linux set `state=/var/lib/ownrmm-server` and use the matching CLI from the staged release. For Compose use `state=/state` inside the maintenance container with the same state volume the server uses. From the kit directory run `sudo docker compose run --rm --no-deps -T --entrypoint ownrmm-cli migrate restore arm-quarantine --state-dir /state`. The normal app wrapper refuses a latched instance. Keep the latch present throughout all offline work.
4. Recover the original sealing material through the independent channel with the original format, owner and permissions. For Compose, replace only `keys` in the new sealing volume as UID and GID 10001, file mode 0600 under a 0700 directory. Compare bytes privately. Do not copy the old state or database credentials. Restore as the **migration login**, setting the role to the non-login owner, with no superuser and no existing application tables. Use PostgreSQL 18 client authentication from a protected credential file or private process environment. Never put passwords in command arguments.

   On native Linux use a fresh Bash shell with `set -euo pipefail`. Export `PGHOST` and `PGPORT` for the new local target and `PGUSER=ownrmm_migration`. **Before loading any objects**, apply [restore-prepare.sql](../deploy/docker/restore-prepare.sql) as the migration login to the empty target. It removes the owner's schema-specific default grants to the web role. Otherwise newly created tables start with extra privileges that the archive's narrower grants do not remove. Leave schema usage and global PUBLIC revocations in place. The trusted archive must include the per-object grants and schema defaults. Never use `--no-acl`. With the same protected PG environment and the kit directory as your working directory, run

   ```sh
   psql -Xqtw -v ON_ERROR_STOP=1 -d ownrmm < restore-prepare.sql
   pg_restore --schema=app --no-owner --role=ownrmm_owner --no-comments \
     --exit-on-error --single-transaction -d ownrmm /backup/instance.dump
   ```

   For Compose use the same one-shot PG image and private network as for backup. Mount the dump read-only, select host `db`, user `ownrmm_migration` and read `PGPASSWORD` from the read-only migration mount inside that process. Use `docker run -i` with the shell's `-e` option and redirect `restore-prepare.sql` into its standard input from the host. Run the inner `psql` command without another redirection. For CLI checks use the matching one-shot CLI with `OWNRMM_MIGRATION_DATABASE_URL`, the independent anchor read-only at `/backup/anchor.json`, the recovered sealing mount read-only and the real state volume at `/state`. Read `OWNRMM_SEALING_KEYS` from the recovered file inside the process. Only the state volume needs write access for arm and release. Never give migration access to the serving process. Use [the offline commands](#compose-offline-commands) for steps 5–8.
5. Immediately after restore, **before any migration, partition maintenance or sanitation**, [compare permissions and test fresh objects](restore-drill.md#load-and-compare-under-quarantine). Work from `deploy/docker`. Set `evidence` to the absolute path of a new private directory containing the verified copy of `source.grants`. Run the block for your installation. Require byte equality, then run [restore-probe.sql](../deploy/restore-probe.sql) on the **target** as `ownrmm_migration`. The script sets `ownrmm_owner` locally, checks the web and PUBLIC privileges on a new table, sequence, type and function, then rolls back. Both inventories can match even when the web role lacks `SELECT` on future sequences.

   **Native** — keep step 4's protected target connection.

   ```bash
   set -euo pipefail
   umask 077
   test "${PGUSER:?}" = ownrmm_migration
   test -s "${evidence:?}/source.grants"
   psql -XqAtw -v ON_ERROR_STOP=1 -d ownrmm < restore-grants.sql > "$evidence/restored.grants"
   test -s "$evidence/restored.grants"
   cmp -s "$evidence/source.grants" "$evidence/restored.grants"
   psql -Xqw -v ON_ERROR_STOP=1 -d ownrmm < ../restore-probe.sql
   ```

   **Compose** — the `db` administrator can read the inventory but the probe rejects that login. Use step 4's private one-shot migration client for the probe. Redirect the SQL from the host.

   ```bash
   set -euo pipefail
   umask 077
   test -s "${evidence:?}/source.grants"
   docker compose exec -T db psql -XqAtw -v ON_ERROR_STOP=1 -d ownrmm < restore-grants.sql > "$evidence/restored.grants"
   test -s "$evidence/restored.grants"
   cmp -s "$evidence/source.grants" "$evidence/restored.grants"
   pg=$(docker compose config --format json | jq -er '.services.db.image')
   [[ $pg =~ ^postgres:18[.0-9]*@sha256:[0-9a-f]{64}$ ]]
   docker volume inspect ownrmm_migration >/dev/null
   docker run --rm -i --pull never --network ownrmm_database --user 10001:10001 \
     --read-only --cap-drop ALL --security-opt no-new-privileges --ulimit core=0 \
     --mount type=volume,src=ownrmm_migration,dst=/migration,readonly \
     --entrypoint bash "$pg" -ec '
       password=$(< /migration/password)
       [[ $password =~ ^[a-f0-9]{64}$ ]]
       export PGPASSWORD="$password"
       exec psql -Xqw -v ON_ERROR_STOP=1 -h db -U ownrmm_migration -d ownrmm' < ../restore-probe.sql
   ```

   **Stop on any error, missing evidence, difference or failed probe.** Keep quarantine armed, preserve the evidence and discard the failed target without opening it. Start over on fresh storage. Changing defaults afterward cannot remove existing grants. Neither `restore quarantine-db` nor `restore release` performs these permission checks.

   Before changing any rows compare **exact** platform and tenant heads and verify sealed values. This example requires a nonempty installation and an anchor less than 36 hours old. Check expected counts and compare tenant visibility after private sign-in.

   ```sh
   ownrmm-cli audit verify --anchor /backup/anchor.json --max-anchor-age-secs 129600
   ownrmm-cli sealing verify --min-rows 1
   ```

6. If a password or factor changed, use the web role alone for `ownrmm-cli operator recover <email>` **before** sanitation. Discard the temporary setup token privately. Switch back to the migration role. Run `ownrmm-cli restore quarantine-db`. It invalidates sessions, ceremonies and setup tokens, ends unfinished jobs as lost, erases sealed job material, pauses rollouts, closes terminals, removes pending trust changes, disables signed rules, quarantines pending uninstall requests, clears device policy statements and applies retention. Never retry a previously dispatched job from the backup.
7. Reapply each withdrawal offline using `ownrmm-cli restore revoke-device <tenant-id> <device-id>` and `ownrmm-cli restore disable-operator <email>`. Run `ownrmm-cli restore checklist`. Review every [change category](restore-drill.md#2-threat-modelmd-6-item-12-reconciliation-matrix-mt-322) against independent records. Resolve outstanding work and delivery risks before starting any active process. Run `ownrmm-server migrate` directly with the migration role offline, verify the migration list and check sealed rows again. The normal migration wrapper and doctor refuse a latch. The CLI cannot detect missing withdrawal history. Withhold confirmation if the record is incomplete, even if every database check passes. Keep the original recovery latch on every failure.
8. Only after the administrator reconciles withdrawals and confirms the remaining console actions can be performed safely in isolation, use the explicit release command with the same anchor and state directory.

   ```sh
   ownrmm-cli restore release --state-dir "$state" --anchor /backup/anchor.json \
     --max-anchor-age-secs 129600 --confirm-withdrawals-reconciled
   ```

   Release checks the anchor as a prefix after the recorded changes, all chains, all sealed columns and eleven database blockers, including pending uninstall requests and device policy statements. It records release and advances the watermark. Verify ownership of the state directory and watermark before service starts. On native Linux restore `ownrmm-web` ownership and modes 0700 and 0600 respectively. On Compose use the server UID and preserve private permissions.
9. Keep external access, agent traffic and outbound delivery blocked. Start only in an isolated environment for administrator checks. If pending changes would make startup unsafe, stay offline. For Compose with only the database running, follow [the individual startup steps](docker-kit.md#check-a-first-start) from the one-shot migration through both doctor checks. The normal launcher requires a fully stopped project. For native Linux run `native-start.sh` followed by `test-native.sh`. Recheck the new public CA before opening a fresh test browser. Confirm old sessions fail, revoked devices remain revoked, unfinished jobs are lost and tenant scope is correct. Reapply console-only withdrawals, approvals, holds, role changes, policy, trust lists and schedule corrections from the record before enabling rules or reconnecting devices. Recheck both origins, database health and audit continuity. Require explicit administrator approval before allowing traffic. Record the recovery time and any data lost since the snapshot.

### Compose offline commands

Complete both permission checks in step 5 first. Use a private root Bash shell in the matching kit directory. Keep the original anchor off-host. Put **only a verified copy** at `/run/kit-heads/anchor.json` in a private directory readable by the container user (10001, directory 0700 and file 0600). Check the project and its mounts before each session. The following helper assumes an armed target with only PostgreSQL running. Use `kit_admin` in place of `ownrmm-cli` for the migration-role commands in steps 5–8. The one exception is `kit_admin migrate`, which runs the server's offline migrator. Use a separate web-role process for operator recovery.

```bash
set -euo pipefail
umask 077
ulimit -c 0
kit_admin() {
  [[ $(docker compose ps --status running --services) == db ]] || return 1
  docker compose run --rm --no-deps --pull never -T \
    -v /run/kit-heads:/backup:ro --entrypoint bash migrate -ec '
      set -eu
      test -s /state/quarantine.json
      test -s /backup/anchor.json
      password=$(< /migration/password)
      [[ $password =~ ^[a-f0-9]{64}$ ]] || exit 1
      export OWNRMM_MIGRATION_DATABASE_URL="postgres://ownrmm_migration:$password@db/ownrmm"
      if [[ $1 == migrate ]]; then exec ownrmm-server migrate; fi
      OWNRMM_SEALING_KEYS=$(< /sealing/keys)
      export OWNRMM_SEALING_KEYS
      exec ownrmm-cli "$@"' kit "$@"
}
kit_admin audit verify --anchor /backup/anchor.json --max-anchor-age-secs 129600
kit_admin sealing verify --min-rows 1
```

Continue at step 6. Run each command deliberately. Never run release as part of an unattended startup sequence. A successful release removes the latch, so the helper then refuses further work. Keep the independent records beyond the reach of the service.

## Upgrade and recovery times

On 2026-12-31 the [isolated rehearsal](docker-kit.md#repeat-the-integration-rehearsal) used two disposable Ubuntu 26.04.1 arm64 guests on one Mac. The server guest had six vCPUs, 10 GiB RAM, Docker 29.1.3, Compose 2.40.3 and PostgreSQL 18.7 with 500 connections. The operator guest had two vCPUs, 4 GiB RAM, Node 26.13.1 and Playwright 1.66.1 with Chromium. Host load averages were 2.70 / 4.20 / 4.84 at the start. Both guests had external networking disconnected for application checks. The local link was closed during root creation. No project account or project service was used.

| Compose interval | Elapsed |
| --- | ---: |
| Stop the old services, take the pre-upgrade snapshot, upgrade and verify both operators and inventory | 13.502 s |
| Empty restore project through exact anchor, grant comparison and sealed data checks | 7.540 s |
| Same restore through reconciliation and explicit release, including refusal cases | 14.330 s |
| Same restore through HTTPS, browser, inventory, revocation, job and audit checks | 23.724 s |

The kit moved from `e7de262` to `1661cef` on the same volumes. The earlier package used an explicit project name and a loopback publication override. The running server image and entry point changed. All 52 migrations were present on both revisions. This measured a kit upgrade with warm build caches and no new schema version. The restore used a separate project, fresh storage and credentials on the same isolated engine, with the original stopped. Recovery inputs were already available. The times exclude building the images from cold, acquiring the backup from remote storage and human review.

The first restore sequence gave the web role excess rights on audit events and the migration ledger. The corrected sequence matched all 1,338 catalog entries, all three audit chains and the four sealed values. The sole post-snapshot withdrawal was reapplied offline. Both unfinished jobs were lost, their secrets erased and the simulated start count stayed at one. Native recovery, a Windows execution, public certificates, a remote storage transfer and a PostgreSQL build without lz4 were outside this rehearsal.

## Clean install times

The [browser test procedure](docker-kit.md#repeat-the-browser-measurement) counts elapsed time from copying the example through source build, startup checks, a private sealing copy, one-time CLI bootstrap, a fresh Chromium login with password and TOTP, visible Overview and a protected read of that operator's session. The 60-second target applies to **cold** installs. A warm install starts with empty application storage too. Only build and download caches are warm.

Measurements on 2026-12-31 used separate Linux guests on the same arm64 Mac. Each had six vCPUs, 10 GiB RAM, a private 32 GiB virtual disk, Ubuntu 26.04.1 and no shared home or forwarded services. The browser ran inside the guest. The tests used Node 26.13.1, Playwright 1.66.1, Chromium 161.0.8219.4 and a temporary NSS database. No system trust change was made.

| Installation | Cold | Warm | Cold target |
| --- | ---: | ---: | --- |
| Compose · Docker 29.1.3, Compose 2.40.3 | 244.187 s | 10.150 s | Miss by 184.187 s |
| Native · systemd 259, PostgreSQL 18.7, no Docker | 247.546 s | 12.003 s | Miss by 187.546 s |

Compose began with no images, containers, volumes or builder cache. The warm run retained five images and 64 build cache entries. Both used a fresh project. Host load averages at start were 2.65 / 3.29 / 3.43 cold and 3.36 / 3.70 / 3.62 warm. An earlier unprivileged attempt stopped at the port check. The pair above used a clean replacement guest with a local administrator. A further warm check after explicitly pinning the same local builder and tightening browser diagnostics took 9.692 s.

Native cold started without Cargo, Go or pnpm caches. The build took 244.218 s. Warm retained the compiler and package caches, including the Cargo target directory, and rebuilt the release directory and static site. Both used a new UTF8/C cluster with 500 connections, new accounts, new state and new certificates. Host load averages at start were 2.89 / 3.37 / 3.50 cold and 6.35 / 5.22 / 4.29 warm. An earlier rehearsal exposed inaccessible release parent directories. After correcting the installer we repeated the measurement on a fresh guest.

These are individual observations from a local test. Both cold times missed the target. No prebuilt bundle was used. The prerequisites are outside the timer, including obtaining the source, setting up the OS, engine or native toolchains, and installing the test browser. The synthetic copy was verified in separate volatile storage. This does not measure an administrator's off-site backup transfer, human input, DNS or public certificate issuance.

## References

- [Docker port publishing and loopback](https://docs.docker.com/engine/network/port-publishing/) and [Compose startup order](https://docs.docker.com/compose/how-tos/startup-order/)
- [Caddy interface binding](https://caddyserver.com/docs/caddyfile/options#default-bind) and [systemd service environments and directories](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [PostgreSQL 18 authentication rules](https://www.postgresql.org/docs/18/auth-pg-hba-conf.html) and [dump options](https://www.postgresql.org/docs/18/app-pgdump.html)
