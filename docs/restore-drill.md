# Off-host backup restore drill (`P6.3c`)

This runbook documents OwnRMM's repeatable isolated restore drill (`deploy/restore-drill.sh`, `MT-320`–`MT-323`, `TM-33`, `TM-34`, `TM-53`, `Q-17`, `Q-48`, `Q-55`, `Q-56`), the complete `threat-model.md` §6 item 12 post-backup withdrawal and loss reconciliation matrix, the `Q-17` off-host audit anchor contract for the host's nightly backup system, and the measured drill timings.

> **Never run a restore drill against a live database or live state directory.** `deploy/restore-drill.sh` always allocates a fresh, disposable, loopback-only PostgreSQL 18 cluster (`UTF8`/`C`), mode-`0700` temporary state directories, and ephemeral loopback ports, and verifies post-release readiness in **`ownrmm-server serve --candidate`** mode (zero background workers, zero alert deliveries, zero sweeps, zero agent dispatch).

---

## 1. End-to-end isolated restore procedure

To verify a real off-host backup dump (`ownrmm.dump`), its synchronized off-host audit anchor (`ownrmm-anchor.json`, `Q-17`), and the separately stored sealing key file (`sealing.env`, `Q-48`):

```sh
deploy/restore-drill.sh \
  --dump /path/to/ownrmm.dump \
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

### What the drill verifies in order

1. **Archive and secret-file hygiene (`MT-323.2`):** rejects symlinks, non-regular files, oversized (`> 4096` B) or shell-metacharacter key files (parsed strictly without `source`/`eval`), and non-custom dumps (`pg_restore --list` verified, avoiding `psql` client meta-command risks). Supports PostgreSQL custom-format archives produced by both `ownrmm-cli backup snapshot` (`--schema=app`) and the host's nightly `pg_dump --format=custom --create`.
2. **Disposable PostgreSQL 18 scratch cluster (`MT-323.1`):** runs `initdb --encoding=UTF8 --locale=C` on an ephemeral loopback port (executing cluster processes under the unprivileged `postgres` account when invoked as `root`, while keeping secret files `0600` readable only by root), provisions the exact three-role layout (`ownrmm_owner`, `ownrmm_web`, `ownrmm_migration`) from `crates/ownrmm-db/provision/{cluster,database}.sql`, and restores strictly schema `app` via `pg_restore --schema=app --no-comments --exit-on-error -d ownrmm` preserving exact ownership and role grants.
3. **`TM-53` quarantine isolation (`MT-323.2`):** arms `quarantine.json` (`ownrmm-cli restore arm-quarantine`) and confirms `ownrmm-server serve --candidate` exits **`3`** with neither listener bound and zero outbound work started.
4. **Exact audit-chain & off-host anchor verification (`MT-320`, `TM-33`, `Q-17`):** runs `ownrmm-cli audit verify --anchor <FILE> --max-anchor-age-secs <N>` (`AnchorCheckMode::Exact`), verifying the platform chain and every tenant chain end to end from the identical backup snapshot and failing closed (exit `1`) on any missing chain, unexpected/unanchored chain, truncated tail, post-capture unanchored entry, rewritten hash, stale anchor (`age >= max_age_secs`), or future-skewed anchor (`>= 300` s ahead of UTC).
5. **Sealing-key & synthetic sealed-value verification (`MT-321`, `TM-34`, `Q-48`, `R-13`):** runs `ownrmm-cli sealing verify --min-rows <N>` (plus optional `--check-row` + `--expected-sha256-file`) across all five columns in `SealedPlace::ALL` (`operator_totp.seed_sealed`, `ceremonies.pending_seed_sealed`, `jobs.secret_env_sealed`, `jobs.statement_salt_sealed`, `alert_routes.secret_sealed`) without printing any plaintext, key material, or digest hex.
6. **Pre-reopen database sanitization (`TM-53`, `PR-148`, `Q-56`, `MT-160`, `MT-173`, `MT-176`, `UP-41`):** runs `ownrmm-cli restore quarantine-db`, voiding all active sessions, open ceremonies, and live setup tokens, marking unfinished jobs `lost` with erased sealed secrets, ending open terminals, pausing running rollouts, dropping pending trust changes, disabling signed rules, and reconciling expired retention.
7. **Quarantine release & §6 item 12 checklist (`MT-320`, `MT-322`):** runs `ownrmm-cli restore release --state-dir <DIR> --anchor <FILE> --max-anchor-age-secs <N> --confirm-withdrawals-reconciled`, mechanically verifying all nine DB blockers, `PrefixExtension` anchor integrity, anchor freshness, and all sealed columns before writing `restore.quarantine_released`, advancing `audit-watermark.json`, removing `quarantine.json`, and emitting the complete §6 item 12 reconciliation checklist.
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

---

## 3. `Q-17` off-host audit anchor contract for nightly host backups (owner gate `Q-7`)

The host's nightly backup system (`ubuntu-vm-backup.timer`, daily at `07:30 UTC ± 15m`) already dumps every PostgreSQL database (`pg_dump --format=custom --create --dbname=ownrmm`), uploads encrypted off-site archives via restic, verifies PostgreSQL restores locally and from off-site storage before publishing, and excludes `/var/lib/ownrmm-keys/sealing.env` (`Q-48`, verified via `deploy/check-backup-separation.sh`).

To close `Q-17` on the live host (an **owner gate** per `Q-7`, because modifying `ubuntu-vm-backup` changes a shared host service):

1. When dumping `ownrmm` inside the backup collector, capture the database archive and its independent audit anchor from the **identical** `REPEATABLE READ READ ONLY` PostgreSQL snapshot using the staged `ownrmm-cli` binary (bridging `/etc/web-apps/ownrmm/migration.env`'s `DATABASE_URL` into `OWNRMM_MIGRATION_DATABASE_URL` in memory):

   ```sh
   OWNRMM_MIGRATION_DATABASE_URL="$MIG_URL" \
     /srv/www/ownrmm-server/current/ownrmm-cli backup snapshot \
       "$data/postgresql/ownrmm.dump" \
       "$data/postgresql/ownrmm-anchor.json"
   ```

2. Archive `ownrmm-anchor.json` inside the off-site backup snapshot where `ownrmm_web`'s credentials cannot alter it (`Q-17`, `R-10`), while keeping `/var/lib/ownrmm-keys/sealing.env` strictly excluded (`Q-48`).
3. Periodically (and once immediately after wiring) pull `ownrmm.dump` + `ownrmm-anchor.json` from off-site storage into a temporary mode-`0700` directory and execute `deploy/restore-drill.sh --dump ... --anchor ... --sealing-keys-file /var/lib/ownrmm-keys/sealing.env --check-perms --max-anchor-age-secs 129600` to measure live-host off-host RPO and RTO.

---

## 4. Measured timed scratch-DB drill record (`P6.3c`)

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
