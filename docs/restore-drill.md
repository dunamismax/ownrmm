# Off-host backup restore drill (`P6.3c`)

This runbook documents OwnRMM's repeatable isolated restore drill (`deploy/restore-drill.sh`, `MT-320`–`MT-323`, `TM-33`, `TM-34`, `TM-53`, `Q-17`, `Q-48`, `Q-55`, `Q-56`), the complete `threat-model.md` §6 item 12 post-backup withdrawal and loss reconciliation matrix, the `Q-17` off-host audit anchor contract for the host's nightly backup system, and the measured drill timings. For a **compromised-server incident** (secret rotation, bulk device revocation, clean OS recovery, and `Q-27` emergency release-key rotation), follow [docs/incident-runbook.md](incident-runbook.md).

> **Never run a restore drill against a live database or live state directory.** `deploy/restore-drill.sh` always allocates a fresh, disposable, **Unix-socket-only** PostgreSQL 18 cluster (`UTF8`/`C`, `listen_addresses = ''`, mode-`0700` socket directory and socket permissions, SCRAM-SHA-256 authentication with zero `trust` entries), mode-`0700` temporary state directories, and ephemeral loopback ports for the candidate server, and verifies post-release readiness in **`ownrmm-server serve --candidate`** mode (zero background workers, zero alert deliveries, zero sweeps, zero agent dispatch).

---

## 1. End-to-end isolated restore procedure

Run from a trusted, matching source checkout. The drill reads the provisioning templates and SQL helpers from that tree. Use the matching binaries or pass both `--server-bin` and `--cli-bin`. Keep all evidence in private directories and verify provenance and digests against independent records before opening an archive. A custom dump can execute SQL during restore. Reject any untrusted dump.

The drill needs the synchronized custom dump and audit anchor, the matching **source permission inventory** and the separately recovered sealing keys. If the inventory is missing, stop. An audit anchor covers audit history. It cannot attest to grants. Never substitute a later database, another backup or an inventory taken from the restore.

```sh
deploy/restore-drill.sh \
  --dump /path/to/ownrmm.dump \
  --source-grants /path/to/source.grants \
  --anchor /path/to/ownrmm-anchor.json \
  --sealing-keys-file /path/to/sealing.env \
  --check-perms \
  --max-anchor-age-secs 129600 \
  --min-sealed-rows 1
```

Optional flags:

- `--check-separation-marker-file <FILE>` — runs `deploy/check-backup-separation.sh` against `--dump` to prove no sealing key path or synthetic marker leaked into the archive (`Q-48`).
- `--synthetic-sealed-check <table.column>:<uuid> --synthetic-expected-sha256-file <FILE>` — proves a specific synthetic sealed row from the backup decrypts under `OWNRMM_SEALING_KEYS` to the exact expected SHA-256 digest in constant time without printing any plaintext, key material, or digest hex (`MT-321`).
- `--reference-anchor <FILE>` — compares the backup's anchor against a current anchor to measure exact `rpo_time_secs`, `rpo_entries_lost` (including entries in tenants created after the backup), and `rpo_tenants_missing_from_backup` (`MT-323.2`).
- `--summary-file <FILE>` — writes machine-parseable `key=value` RPO and RTO measurements.

### Capture source permissions

Use a private, new directory for each backup. Run the following from the trusted source checkout as the backup administrator with the local source connection selected explicitly. Set `PGHOST` to its local socket directory or loopback address, `PGPORT` to its port and `PGUSER=ownrmm_migration`. Use a protected password file. The CLI separately reads the matching migration connection from its private environment. Do not put credentials on command lines or enable shell tracing.

Stop schema changes, partition maintenance and grant changes for the entire interval. For a standalone snapshot, stop the service and exclude all other writers. Use Bash with error-stop. The [inventory reader](../deploy/docker/restore-grants.sql) sets the owner role inside a read-only transaction.

```bash
set -euo pipefail
umask 077
unset PGHOSTADDR PGSERVICE PGSERVICEFILE PGOPTIONS
: "${PGHOST:?local address required}" "${PGPORT:?local port required}"
test "${PGUSER:?}" = ownrmm_migration
: "${backup:?new private backup directory required}"
mkdir -m 700 "$backup"
psql -XqAtw -v ON_ERROR_STOP=1 -d ownrmm < deploy/docker/restore-grants.sql > "$backup/source.grants"
test -s "$backup/source.grants"
ownrmm-cli backup snapshot "$backup/ownrmm.dump" "$backup/ownrmm-anchor.json"
psql -XqAtw -v ON_ERROR_STOP=1 -d ownrmm < deploy/docker/restore-grants.sql > "$backup/after.grants"
cmp -s "$backup/source.grants" "$backup/after.grants"
```

On any failure reject the backup set. Investigate, then repeat in a new directory. Retain the verified inventory with the exact dump and anchor digests under independent protection outside the server's control. Keep sealing keys and withdrawal history separately recoverable. Standalone CLI and pre-migration pairs still need separate permission evidence. For a verified nightly set, pass its checked `ownrmm-source.grants` file as `--source-grants`. For a full custom archive with create metadata, require equivalent source evidence from the same backup interval and a synchronized audit anchor. See [nightly backups](#3-q-17-off-host-audit-anchor-in-nightly-host-backups-wired-2026-12-29-q-7).

### Load and compare under quarantine

This is the database part of a manual recovery. The drill runs these checks itself. Keep the service, automatic restarts, scheduling, outbound delivery and both origins closed. Use new storage and the standard three roles with fresh credentials. Provision an empty `app` owned by `ownrmm_owner`. Arm quarantine on the fresh state directory first. Set `PGHOST`, `PGPORT`, `PGUSER=ownrmm_migration` and the protected password file for the **target** in a fresh shell. Use only a local socket or loopback with SCRAM. Verify the target and state directory independently before running the commands. Set `backup` to the verified private input directory and `state` to the armed directory. Run from the trusted checkout.

```bash
set -euo pipefail
umask 077
unset PGHOSTADDR PGSERVICE PGSERVICEFILE PGOPTIONS
: "${PGHOST:?local address required}" "${PGPORT:?local port required}"
test "${PGUSER:?}" = ownrmm_migration
test -s "${state:?}/quarantine.json"
test -f "${backup:?}/source.grants"
test ! -L "$backup/source.grants"
test -s "$backup/source.grants"
test -f "$backup/ownrmm.dump"
test ! -L "$backup/ownrmm.dump"
pg_restore --format=custom --list -- "$backup/ownrmm.dump" > /dev/null
work=$(mktemp -d)
psql -Xqw -v ON_ERROR_STOP=1 -d ownrmm < deploy/docker/restore-prepare.sql
pg_restore --schema=app --no-owner --role=ownrmm_owner --no-comments --exit-on-error \
  --single-transaction --format=custom --no-password -d ownrmm -- "$backup/ownrmm.dump" \
  > /dev/null 2>&1 || { echo 'Archive restore failed. Keep quarantine armed.' >&2; exit 1; }
psql -XqAtw -v ON_ERROR_STOP=1 -d ownrmm < deploy/docker/restore-grants.sql > "$work/restored.grants"
test -s "$work/restored.grants"
cmp -s "$backup/source.grants" "$work/restored.grants"
psql -Xqw -v ON_ERROR_STOP=1 -d ownrmm < deploy/restore-probe.sql
```

[Preparation](../deploy/docker/restore-prepare.sql) removes only the owner's three app-specific defaults for the web role on empty storage. Leaving them active grants extra rights when objects are created. The archive can then add narrower grants without removing the excess. Preserve the global PUBLIC revocations, schema USAGE and archive ACLs. Do not use restore-time `--create`, `--clean` or `--no-acl`. The [PostgreSQL 18 default privilege rules](https://www.postgresql.org/docs/18/sql-alterdefaultprivileges.html) explain how schema grants combine with global defaults.

Compare immediately, before migration, partition changes or sanitation. Check ownership and grants on the schema, relations, individual columns, sequences, routines, types and owner defaults. Require web SELECT and INSERT on both audit tables without UPDATE on any column, DELETE or TRUNCATE. Require no direct partition or migration ledger rights. The [probe](../deploy/restore-probe.sql) creates a table, sequence, type and function as owner, checks exact web rights and PUBLIC restrictions, then rolls back.

Keep the target quarantined on **any** error or difference. Preserve the evidence and start over on new storage. Never try to fix existing grants by changing defaults afterward. After success remove the temporary comparison copy and directory, then verify the exact anchor and sealed values. Neither `restore quarantine-db` nor `restore release` compares permissions. Continue with the [withdrawal checklist](#2-threat-modelmd-6-item-12-reconciliation-matrix-mt-322) and the applicable recovery runbook before reopening.

### What the drill verifies in order

1. **Archive and secret-file hygiene (`MT-323.2`):** rejects symlinks, non-regular files, oversized (`> 4096` B) or shell-metacharacter key files (parsed strictly without `source`/`eval`), and non-custom dumps (`pg_restore --list` verified, avoiding `psql` client meta-command risks). Supports PostgreSQL custom-format archives produced by both `ownrmm-cli backup snapshot` (`--schema=app`) and the host's nightly `pg_dump --format=custom --create`.
2. **Isolated PostgreSQL 18 and quarantine** (`MT-323.1`, `TM-53`, `SR-038`). Provision the three-role contract on a new private UTF8/C cluster with SCRAM, no TCP listener and mode-`0700` Unix socket and directory. When invoked as root the cluster runs as the unprivileged database account. Arm the fresh state before preparing the schema.
3. **Permission parity** (`MT-323.5`). Follow [load and compare](#load-and-compare-under-quarantine) as the non-superuser migration login. Confirm that a quarantined candidate exits 3 without listening. In synthetic mode also verify active startup refusal and automatic rewind detection using the advanced watermark on separate state.
4. **Exact audit-chain & off-host anchor verification (`MT-320`, `TM-33`, `Q-17`):** runs `ownrmm-cli audit verify --anchor <FILE> --max-anchor-age-secs <N>` (`AnchorCheckMode::Exact`), verifying the platform chain and every tenant chain end to end from the identical backup snapshot and failing closed (exit `1`) on any missing chain, unexpected/unanchored chain, truncated tail, post-capture unanchored entry, rewritten hash, stale anchor (`age >= max_age_secs`), or future-skewed anchor (`>= 300` s ahead of UTC).
5. **Sealing-key & synthetic sealed-value verification (`MT-321`, `TM-34`, `Q-48`, `R-13`):** runs `ownrmm-cli sealing verify --min-rows <N>` (plus optional `--check-row` + `--expected-sha256-file`) across all five columns in `SealedPlace::ALL` (`operator_totp.seed_sealed`, `ceremonies.pending_seed_sealed`, `jobs.secret_env_sealed`, `jobs.statement_salt_sealed`, `alert_routes.secret_sealed`) without printing any plaintext, key material, or digest hex.
6. **Pre-reopen database sanitization (`TM-53`, `PR-148`, `Q-56`, `MT-160`, `MT-173`, `MT-176`, `UP-41`):** runs `ownrmm-cli restore quarantine-db`, voiding all active sessions, open ceremonies, and live setup tokens, marking unfinished jobs `lost` with erased sealed secrets, ending open terminals, pausing running rollouts, dropping pending trust changes, disabling signed rules, quarantining pending uninstall requests, clearing uninstall and per-device policy statements, and reconciling expired retention.
7. **Quarantine release & §6 item 12 checklist (`MT-320`, `MT-322`):** runs `ownrmm-cli restore release --state-dir <DIR> --anchor <FILE> --max-anchor-age-secs <N> --confirm-withdrawals-reconciled`, mechanically verifying all eleven DB blockers, `PrefixExtension` anchor integrity, anchor freshness, and all sealed columns before writing `restore.quarantine_released`, advancing `audit-watermark.json`, removing `quarantine.json`, and emitting the complete §6 item 12 reconciliation checklist.
8. **Zero-outbound recovered readiness (`MT-323.2`, `TM-56`):** starts `ownrmm-server serve --candidate` on ephemeral loopback ports (zero background workers, zero alert deliveries, zero sweeps), verifies operator `GET /healthz` returns HTTP `200` (`status == "ok"`, `database == "ok"`, passing proxy marks via a mode-`0600` temp curl config file so no secret enters argv) and agent `GET /healthz` returns HTTP `404`, and records exact measured RPO and monotonic per-phase/total RTO.

---

## 2. `threat-model.md` §6 item 12 reconciliation matrix (`MT-322`)

Restoring a database backup rewinds every state transition committed after the snapshot. `ownrmm-cli restore checklist` (and `ownrmm-cli restore release`) explicitly accounts for every category named in [threat-model.md](spec/threat-model.md#6-what-remains) §6 item 12 (`P1.2r`, `P3.2b1`, `MT-181`):

| # | Post-backup change undone by restore | Disposition | Mechanism / operator action |
| --- | --- | --- | --- |
| 1 | Operator sign-outs, active sessions, open ceremonies, live setup tokens | **Mechanically reconciled** | `restore quarantine-db` voids all active sessions, ceremonies, and live setup tokens; `restore release` refuses until all three counts are `0` (`MT-322.1`). |
| 2 | Cancelled or in-flight jobs | **Mechanically reconciled** | `restore quarantine-db` ends every unfinished job as `lost` and erases `jobs.secret_env_sealed` and `jobs.statement_salt_sealed` (`PR-148`, `Q-56`); `restore release` refuses while any remain. |
| 3 | Open interactive terminals | **Mechanically reconciled** | `restore quarantine-db` ends all open terminals (`MT-160`); `restore release` refuses while any remain. |
| 4 | Running agent rollouts | **Mechanically reconciled** | `restore quarantine-db` pauses all `running` rollouts (`UP-41`); `restore release` refuses while any remain (`MT-322.1`). |
| 5 | Pending signed-mode trust changes | **Mechanically reconciled** | `restore quarantine-db` deletes waiting `device_trust_changes` (`MT-173`); `restore release` refuses while any remain. Re-upload from root holder's file if still wanted. |
| 6 | Enabled signed rules (schedules / triggers) | **Mechanically reconciled** | `restore quarantine-db` disables every enabled signed rule while keeping its signature (`MT-176`); `restore release` refuses while any remain. Re-upload any post-backup `taken-back-*.json` after reopen before re-enabling rules one by one. |
| 7 | Device revocations | **Reconcile offline before release** (else lost) | Apply from the separate change record via `OWNRMM_MIGRATION_DATABASE_URL=... ownrmm-cli restore revoke-device <tenant_id> <device_id>` before `restore release`. |
| 8 | Disabled operators | **Reconcile offline before release** (else lost) | Apply from the separate change record via `OWNRMM_MIGRATION_DATABASE_URL=... ownrmm-cli restore disable-operator <email>` before `restore release`. |
| 9 | Changed or removed operator password / TOTP / passkey | **Reconcile offline before `quarantine-db`** (else lost) | Run `OWNRMM_DATABASE_URL=... ownrmm-cli operator recover <email>` **before** `restore quarantine-db` to strip all restored old factors offline (so `quarantine-db` voids the temporary setup token cleanly); issue a fresh setup token only after reopen. |
| 10 | Revoked enrollment tokens, removed tenant roles, archived tenants | **Re-enter via console on reopen** (else accepted lost within RPO) | Keep the public **agent** origin blocked at the reverse proxy when first opening the operator listener (`threat-model.md` §6 item 12), re-apply revocations/role removals/archives from the change record, then reopen the agent origin. |
| 11 | Withdrawn script approvals, withdrawn Windows Update approvals, new update holds/declines (`MT-181`, `P3.2b1`) | **Re-enter via console on reopen** (else accepted lost within RPO) | Policies and Windows Update decisions have no automatic cure (`MT-181`); re-enter every post-backup approval withdrawal, hold, or decline with the agent origin blocked before letting PCs reconnect. |
| 12 | Deleted/edited unsigned schedules/rules & policy/Defender exclusion tightenings | **Re-enter via console on reopen** (else accepted lost within RPO) | Re-apply removed exclusions, policy tightenings, and unsigned schedule deletions with the agent origin blocked before letting PCs reconnect. |
| 13 | Rotated operator signing key lists, removed tenant protection exceptions (`PF-n`), per-PC `taken-back-*.json` withdrawals (`MT-284`) | **Re-enter via console on reopen** (else accepted lost within RPO) | Re-upload newer signed operator key lists, updated tenant protection exception lists, and per-PC `taken-back-*.json` files before re-enabling signed rules or opening the agent origin. |
| 14 | Devices enrolled after the backup snapshot (`PR-133`, `Q-55`) | **Lost within backup RPO** | Forgotten by the restored database. Agents receive `4401` and refuse automatic re-enrollment (`PR-133`); an administrator must perform a deliberate local reset and re-enrollment on each affected machine (`Q-55`). |
| 15 | Pending uninstall requests and signed per-device policy statements | **Mechanically reconciled** | Quarantine pending requests and clear uninstall statements and device policy statements, IDs and digests. Review current authorization before issuing anything again. |

---

## 3. `Q-17` off-host audit anchor in nightly host backups (wired 2026-12-29, `Q-7`)

The nightly job has captured a synchronized dump and off-host audit anchor since `088ac63`. The permission capture and retrieval checks were installed on 2026-12-31 at `c8143df` under `Q-313` and `Q-314`. **Automatic off-site retrieval verification is pending.** A live restore drill still requires separate owner approval.

1. Keep schema and grant changes under the deploy lock. Before exporting the snapshot, the migration session sets the owner role and acquires the same advisory lock as partition maintenance. It holds that lock until disconnect.
2. The job exports a `REPEATABLE READ READ ONLY` snapshot. The collector imports it before the [permission query](../deploy/docker/restore-grants.sql) reads the catalog. The full `pg_dump --format=custom --create` and `ownrmm-cli audit verify --snapshot` use the same snapshot. A failed check stops the job.
3. The encrypted off-site set under `data/postgresql/` contains `ownrmm.dump`, `ownrmm-anchor.json`, `ownrmm-source.grants` and `ownrmm-evidence.tsv`. The last file records the names, byte lengths and SHA-256 digests of the other three files. The application cannot change the off-site copy (`Q-17`). Keep sealing keys and withdrawal evidence separately recoverable (`Q-48`).
4. Before replay, the scheduled job checks the four downloaded files against the full snapshot ID, the digest recorded at capture and all four rows in `inventory/offsite.tsv`. Require the retrieval success message for that run, successful ordinary verification and coverage, and the matching inventory commit on both mirrors. Retain that authenticated inventory independently.
5. Before using a retained set, follow `docs/OWNRMM.md` in the matching backup package. Verify the four files against the independent inventory and full snapshot ID. Never take the expected digest from the downloaded set itself. Reject any missing, substituted or mismatched evidence. Keep recovery closed until the [quarantined comparison and fresh-object probes](#load-and-compare-under-quarantine) and all subsequent recovery gates pass.

The historical pull below predates permission capture. Its timings establish neither retrieval of the new evidence nor permission parity. A standalone `ownrmm-cli backup snapshot` still produces only the app-schema dump and anchor. Follow [capture source permissions](#capture-source-permissions) for those backups.

### Synthetic permission regression (P5.3d)

Run `OWNRMM_RESTORE_DRILL_FULL_REQUIRED=1 ./scripts/test-restore-drill.sh` with PostgreSQL 18 tools. The [earlier rewind rehearsal](../deploy/verify-isolated-recovery.sh) now builds both programs and runs the same synthetic checks. The source is stopped while the CLI snapshot, full custom archive with create metadata and portable custom archive are taken. Its inventory must match before and after. In this isolated fixture the source stays unchanged between captures. A live backup still requires snapshot synchronization.

On 2026-12-31, local PostgreSQL 18.7 restored all 1,338 entries in each case. The normal full archive retained lz4 on the compiled policy document. The `pg_dump --no-toast-compression` archive restored the default method on the same lz4-capable build. A build without lz4 was not tested. Both old-order restores reproduced excess audit, partition, migration ledger and terminal UPDATE rights. The corrected path refused one missing column grant, differing artifact evidence, populated preparation and a PUBLIC default change. These checks used synthetic data only. The summary's `permission_entries` and `rto_pg_restore_ms` cover the primary restore including permission verification. Check the entire command's exit status for the additional rehearsals.

---

## 4. Measured timed scratch-DB drill record (`P6.3c`)

The following historical timings predate permission comparison and the current eleven release blockers. They do not establish permission parity.

- **Date:** 2026-12-29
- **Environment:** Apple M5 (`aarch64-apple-darwin`, macOS, PostgreSQL `18.7 (Homebrew)`, Rust `1.99.1`, `UTF8`/`C` disposable clusters)
- **Command:**

  ```sh
  OWNRMM_RESTORE_DRILL_FULL_REQUIRED=1 ./scripts/test-restore-drill.sh
  ```

- **Positive isolated two-cluster timed drill (`--self-contained`, 3 chains: platform + 2 tenants, 3 sealed rows across `operator_totp.seed_sealed`, `jobs.secret_env_sealed`, and disabled synthetic `alert_routes.secret_sealed`):**

| Metric | Measured value | Notes |
| --- | --- | --- |
| PostgreSQL version | `18.7` | Disposable loopback-only `UTF8`/`C` scratch cluster |
| `rpo_anchor_age_secs` | `1 s` | Elapsed UTC seconds from `backup snapshot` capture to drill start |
| `rpo_time_secs` (vs post-backup reference anchor) | `1 s` | Exact interval between backup snapshot and post-backup reference |
| `rpo_entries_lost` | `2` | Post-backup audit entries across platform + newly created 3rd tenant |
| `rpo_tenants_missing_from_backup` | `1` | 3rd tenant created after backup snapshot cleanly detected |
| `rto_cluster_ms` | `581 ms` | Scratch `initdb` + `pg_ctl start` + 3-role `cluster.sql`/`database.sql` provision |
| `rto_pg_restore_ms` | `255 ms` | `pg_restore --schema=app --no-comments --exit-on-error` |
| `rto_audit_verify_ms` | `22 ms` | `audit verify --anchor --max-anchor-age-secs 129600` (`Exact`, 3 chains, 0 broken) |
| `rto_sealing_verify_ms` | `22 ms` | `sealing verify --min-rows 1 --check-row alert_routes.secret_sealed:<uuid> --expected-sha256-file` (`3` rows, `0` failures, synthetic SHA-256 matched) |
| `rto_quarantine_db_ms` | `36 ms` | `restore quarantine-db` (1 session voided, 1 unfinished job ended `lost` with secret erased) |
| `rto_release_ms` | `34 ms` | `restore release` (`PrefixExtension` + freshness + all 9 blockers + §6 item 12 checklist) |
| `rto_server_ready_ms` | `290 ms` | `ownrmm-server serve --candidate` startup to operator `/healthz` `200 OK` (`database: "ok"`) & agent `/healthz` `404` |
| **Total measured RTO (`rto_total_ms`)** | **`1,520 ms` (`1.52 s`)** | End-to-end from scratch cluster start to verified recovered `--candidate` readiness (includes `TM-53` quarantine exit-3 check) |

- **Additional positive proofs verified in the same run:**
  - `deploy/check-backup-separation.sh` confirmed zero sealing-key bytes and zero synthetic alert-route plaintext bytes in `ownrmm.dump` (`Q-48`).
  - `pg_dump --format=custom --create --dbname=ownrmm` (matching `ubuntu-vm-backup`'s exact dump flags) restored cleanly via `pg_restore --schema=app --no-comments --exit-on-error` into a third fresh scratch cluster and passed `audit verify --anchor` and `sealing verify --check-row`.
  - Isolated synthetic-DB active check confirmed pre-backup session cookie rejected (`401`), unfinished job `lost` with `secret_env_sealed IS NULL`, and `0` rows in `app.alert_deliveries`.
  - Offline script safety suite (`19/19` cases): refused missing flags, conflicting flags, non-canonical/out-of-range integers, symlink `--dump` and `--sealing-keys-file`, shell-injection `$(touch ...)` inside `--sealing-keys-file` (zero execution), unknown variables, oversized key files, world-readable permissions (`--check-perms`), plain `.sql` dump containing `\! touch ...` (zero execution), and swapped/regressed `--reference-anchor` RPO comparisons.

- **All four mandatory fail-closed negative checks (`--run-negative-checks`, zero secrets leaked):**

| # | Mandatory failure condition | Sub-cases tested | Exit code | Observed diagnostic |
| --- | --- | --- | --- | --- |
| 1 | **Missing chain** | (1a) Tenant omitted from anchor; (1b) Phantom tenant in anchor absent from DB | `1`, `1` | `unexpected chain: tenant <uuid>`; `missing chain: tenant <uuid>` |
| 2 | **Missing sealing key** (and wrong key / synthetic checks) | (2a) Missing key version `v2` only; (2b) Wrong `v1` key bytes; (2c) Wrong synthetic SHA-256 digest; (2d) `--min-rows 999` underflow | `1`, `1`, `1`, `1` | `reason=missing_key_version` (no false `missing_row`); `reason=decrypt_failed`; `reason=digest_mismatch`; `min_rows_not_met`; zero secret/digest bytes leaked |
| 3 | **Stale anchor** (and future-skewed anchor) | (3a) Anchor aged `> 129600` s on `audit verify` and `restore release`; (3b) Anchor `+600` s in future (`>= 300` s skew limit) | `1`, `1`, `1` | `ANCHOR FRESHNESS`, `ahead of current UTC clock`, `BLOCKED  anchor_freshness:`; `quarantine.json` remained armed and platform audit `seq` unchanged |
| 4 | **Gap since capture** | (4a) Unanchored post-capture entries (`Exact`); (4b) Truncated tail (`PrefixExtension`); (4c) Consistent whole-chain + head-row rewrite (`TM-33`) | `1`, `1`, `1` | `entry count mismatch`; `entry count mismatch`; plain `audit verify` exited `0`, anchored `audit verify --anchor-prefix` exited `1` with `hash mismatch at seq 1` |

---

## 5. Live-host off-site pull restore drill record (`P6.3c`, 2026-12-29)

- **Date:** 2026-12-29 (23:53–23:59 UTC)
- **Environment:** `ubuntu-vm` (Ubuntu 26.04 LTS, `x86_64`, PostgreSQL `18.7 (Ubuntu 18.7-0ubuntu0.26.04.1)`, live `ownrmm-server` & `ownrmm-cli` at `edaad07`)
- **Off-site capture:** `systemctl start ubuntu-vm-backup.service` (`ubuntu-vm-backup` `088ac63` -> snapshot commit `81bc562`, `4m 0.56s`, off-site restic snapshot `f845510c`, `7/7` DBs `postgres-verify` PASS, `14/14` artifacts `applications-verify` PASS, `bin/coverage` `0` gaps). Uploaded `data/postgresql/ownrmm.dump` (`1,373,642` B, SHA-256 `1888d58ce775...`) and `data/postgresql/ownrmm-anchor.json` (`462` B, SHA-256 `1117c54a88f1...`) to off-site storage while keeping `/var/lib/ownrmm-keys/sealing.env` strictly absent (`Q-48`, verified on config, `offsite.tsv`, restic snapshot `f845510c` listing, and pulled dump).
- **Pull & isolated scratch drill:** Pulled `ownrmm.dump` and `ownrmm-anchor.json` from off-site restic snapshot `f845510c` into a mode-`0700` temp directory (SHA-256 verified against `inventory/offsite.tsv`), captured a live reference anchor, and ran `deploy/restore-drill.sh --dump ... --anchor ... --sealing-keys-file /var/lib/ownrmm-keys/sealing.env --check-perms --max-anchor-age-secs 129600 --min-sealed-rows 1 --reference-anchor ... --server-bin /srv/www/ownrmm-server/current/ownrmm-server --cli-bin /srv/www/ownrmm-server/current/ownrmm-cli`.

| Metric | Measured value | Notes |
| --- | --- | --- |
| Off-site pull (`rto_offsite_pull_ms`) | `4,241 ms` (`4.24 s`) | Restic restore of `ownrmm.dump` (`1.31 MiB`) + `ownrmm-anchor.json` (`462 B`) from off-site storage |
| `rpo_anchor_age_secs` / `rpo_time_secs` | `305 s` (`5m 5s`) | Elapsed interval from off-site capture to live reference anchor (scheduled nightly RPO ceiling: `<= 24 h`) |
| `rpo_entries_lost` / `rpo_tenants_missing_from_backup` | `0` / `0` | Exact match across all `3` live audit chains (`platform` `25`, 2 tenants `12` & `14`) |
| `rto_cluster_ms` | `602 ms` | Fresh isolated `UTF8`/`C` PG 18.7 `initdb` + `pg_ctl start` + 3-role provision |
| `rto_pg_restore_ms` | `438 ms` | `pg_restore --schema=app --no-comments --exit-on-error` from off-site `--create` archive |
| `rto_audit_verify_ms` | `21 ms` | `audit verify --anchor --max-anchor-age-secs 129600` (`Exact`, `3` chains, `0` broken, `age_secs=307`) |
| `rto_sealing_verify_ms` | `19 ms` | `sealing verify --min-rows 1` across all `5` columns (`operator_totp.seed_sealed`: `2` rows, `0` failures) |
| `rto_quarantine_db_ms` | `38 ms` | `restore quarantine-db` (`6` sessions voided, `0` unfinished jobs) |
| `rto_release_ms` | `28 ms` | `restore release` (`chains=3`, `sealed_rows=2`, `watermark_seq=27`, full §6 item 12 checklist) |
| `rto_server_ready_ms` | `268 ms` | `ownrmm-server serve --candidate` startup to operator `/healthz` `200 OK` & agent `/healthz` `404` |
| Isolated restore RTO (`rto_total_ms`) | **`1,595 ms` (`1.60 s`)** | Includes `TM-53` quarantine exit-`3` verification (both listeners closed) |
| **Combined live off-site pull + restore RTO** | **`5,836 ms` (`5.84 s`)** | End-to-end from off-site pull start to verified zero-outbound `--candidate` readiness |

- **Post-drill host cleanliness:** Scratch PG 18.7 cluster and pulled temporary files deleted automatically on exit; live `ownrmm-server` untouched (`NRestarts=0`, `0` warnings/errors), Caddy and PostgreSQL untouched, `host-alert.service` passed (`checks=45 down=0 failed_units=0`, `heartbeat=ok sent`), and `systemctl --failed` reported `0` failed units. (Running `deploy/restore-drill.sh` as `root` on `ubuntu-vm` also uncovered and fixed a root-owned `initdb` log-file permission snag before `pg_ctl` started as `postgres`.)
