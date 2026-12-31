# Compromised-server incident runbook (`P6.3`)

Step-by-step response and recovery manual for the worst day: a compromised OwnRMM control plane, database, host, sealing key, or release signing key (`R-6`, `R-10`, `R-13`, `R-14`, `TM-6`, `TM-32`–`TM-35`, `TM-53`, `TM-56`, `MT-45`, `MT-95`, `MT-97`, `MT-173`, `MT-176`, `MT-181`, `MT-310`–`MT-323`, `UP-3`, `UP-4`, `UP-21`, `UP-31`, `UP-42`, `D-11`–`D-13`, `D-29`, `Q-17`, `Q-27`, `Q-48`, `Q-55`, `Q-56`, `Q-156`).

> **Related runbooks:** Routine off-host backup verification and `threat-model.md` §6 item 12 reconciliation live in [docs/restore-drill.md](restore-drill.md); offline release signing lives in [docs/release-signing.md](release-signing.md); host hosting and cutover details live in [deploy/README.md](../deploy/README.md); security bounds live in [docs/security.md](security.md).

---

## 1. Triage, threat boundaries, and minute-0 containment

### 1.1 Freeze dispatch and incoming traffic immediately (Minute 0)

Stop the server from issuing any further jobs, policies, or updates, and sever both agent and operator origins before inspecting or changing state:

1. **Stop `ownrmm-server` immediately:**

   ```sh
   systemctl stop ownrmm-server.service
   systemctl disable ownrmm-server.service
   ```

2. **Block both external origins at the reverse proxy / firewall** (owner action if modifying shared Caddy or host firewall rules per `Q-7`):
   - Return `503` or drop traffic on the public `<agent-host>` and tailnet `<operator-host>` so no agent receives frames and no stolen operator session is used while investigating.
   - Verify nothing listens on the OwnRMM ports (`127.0.0.1:4341`, `127.0.0.1:4342`, `127.0.0.1:4343`):

     ```sh
     ss -ltnp | grep -E ':(4341|4342|4343)\b' || true
     ```

3. **Preserve forensic evidence before touching disk or PostgreSQL (`R-10`):**
   - Capture an offline forensic copy of the current database (`pg_dump --format=custom --schema=app`) and current audit heads (`ownrmm-cli audit verify --write-anchor /root/forensics/post-incident-anchor.json`) to an isolated mode-`0700` directory off the compromised host.
   - Copy `/var/lib/ownrmm-server/` (`audit-watermark.json`, `quarantine.json`), systemd journals (`journalctl -u ownrmm-server -u caddy -u postgresql --since "-7 days"`), `/etc/systemd/system/ownrmm-server.service*`, `/etc/caddy/sites/ownrmm-server.caddy`, and `/srv/www/ownrmm-server/current/REVISION`.
   - **Compare the live audit chains against the independent off-host `Q-17` audit anchor** pulled from off-site backup storage (`ownrmm-anchor.json`):

     ```sh
     OWNRMM_MIGRATION_DATABASE_URL="$MIG_URL" \
       ownrmm-cli audit verify --anchor-prefix /root/forensics/offhost-anchor.json
     ```

     If any chain is broken, truncated, or rewritten (`exit 1`), **keep the server offline**, preserve both copies as evidence (`R-10`), and plan recovery strictly from the latest off-host backup whose anchor verifies intact.

### 1.2 Threat-boundary matrix: what was exposed and what must be rebuilt

Every response decision depends on **(a)** whether a tenant enforced signed-script mode + protection floor (`D-29`) and **(b)** which layer was compromised:

| Compromise scope | Non-signed-script-mode tenants (`R-6`) | Signed-script-mode tenants (`D-29`, `D-13`, `TM-17`, `TM-18`, `TM-60`) | Mandatory recovery boundary |
| --- | --- | --- | --- |
| **Server process / web DB role / reverse proxy (`R-6`)** | **Assume full `SYSTEM` compromise on every reachable PC.** Attacker could execute arbitrary scripts, open terminals, weaken Defender, alter local agent state, and read all data. | **Endpoints resisted arbitrary code, interactive terminals, agent replacement, and floor weakening** (while operator/root signing keys and PCs stayed intact). Attacker could still read inventory/stored output/metadata, withhold alerts/updates/policy, raise protection, deliver already-signed unexpired intents/exceptions late, and issue unsigned restarts (`Q-156`, capped at 4/24h per `WU-176`). | Rebuild server from scratch; revoke **every non-signed-script-mode device** offline and require **clean OS recovery / re-imaging** before re-enrollment. For signed-script-mode PCs: audit signed intents/exceptions, upload `taken-back-*.json` withdrawals (`MT-176`, `MT-284`), and rebuild any PC suspected of local tampering or snapshot rollback (`threat-model.md` §6 item 18). |
| **Host `root` or sealing key exposed (`R-14`)** | Same as above **plus** all 5 sealed columns in DB backups (operator TOTP seeds, pending ceremony seeds, in-flight job secret env/salts, and all external alert integration secrets) are exposed. | Same endpoint boundary as above **plus** exposed TOTP seeds and integration secrets. | All steps above **plus** rotate **every underlying external integration secret** at each provider, rotate `OWNRMM_SEALING_KEYS` (`v1 -> v2`), recover/re-enroll operator credentials (`operator recover`), and rotate DB/proxy/TLS/DNS secrets on a **clean OS host**. |
| **Operator script-signing key or tenant root key exposed** | Not applicable to unsigned mode; follow server compromise steps if server was also affected. | With server or proxy control, attacker can sign scripts/exceptions for that tenant (`SI-14`, `PF-19`). Any PC that ran an unauthorized signed script is compromised. | Rotate operator key list via offline root key (`ownrmm-cli signing keys`) or replace root key (`signing replace-root`); rebuild any PC that executed unauthorized signed work. |
| **One release signing key lost or stolen (`Q-27`, `R-14`)** | If stolen **with** server/proxy control, attacker could replace agents fleet-wide or lock out updates with a max version. Without server control, attacker can still sign fraudulent `SHA256SUMS.sig` downloads. | Same: a compromised release key + delivery path bypasses signed-script mode by replacing the agent binary. | Execute the **separate `Q-27` Emergency Release-Key Rotation** ([§7](#7-emergency-release-key-rotation-q-27)) using the surviving key (Key B) to permanently retire the stolen key (Key A); rebuild any PC reporting an unknown version. |
| **Both release signing keys stolen (`R-14`)** | Complete loss of update trust across the entire fleet. | Complete loss of update trust across the entire fleet. | Freeze rollouts; generate brand-new keys; rebuild Windows from verified media under owner control and install freshly verified MSI packages out of band. |

---

## 2. Rebuild from trusted artifacts

Never reuse binaries, unit files, environment files, or PostgreSQL clusters from a compromised host.

1. **Provision a clean host and fresh PostgreSQL 18 cluster (`UTF8`/`C`):**
   - Install a clean OS and PostgreSQL 18 (`initdb --encoding=UTF8 --locale=C`, loopback SCRAM authentication).
   - Provision the three-role schema contract (`<db>_owner` `NOLOGIN`, `<db>_web` `CONNECTION LIMIT 12`, `<db>_migration` `CONNECTION LIMIT 12`) using **brand-new rotated passwords** through the approved host provisioning tool. The SQL in `crates/ownrmm-db/provision/` is a disposable test reference only. Never reuse pre-incident DB passwords.
2. **Build and verify trusted `ownrmm-server`, `ownrmm-cli`, and console from a reviewed commit:**
   - Verify the commit hash independently on a trusted workstation (`git log`, signed/dual-pushed history on GitHub and Codeberg).
   - Build strictly with `--locked --release` and `OWNRMM_REVISION=<commit>`:

     ```sh
     OWNRMM_REVISION=<reviewed-commit> cargo build --release --locked -p ownrmm-server -p ownrmm-cli
     ```

   - Confirm the server binary embeds **only** production release public keys and zero development key:

     ```sh
     ./scripts/agent-trusts-no-dev-key.sh target/release/ownrmm-server
     shasum -a 256 target/release/ownrmm-server target/release/ownrmm-cli
     ```

   - For Windows agent packages used during fleet re-enrollment, verify `SHA256SUMS.sig` and every file digest locally against the trusted release public keys before touching any endpoint ([docs/release-signing.md](release-signing.md#verify-what-you-signed-and-publish), `UP-42`):

     ```sh
     ssh-keygen -Y verify -f ownrmm-keys.txt -I ownrmm-release -n ownrmm.v1.release-files -s SHA256SUMS.sig < SHA256SUMS
     shasum -a 256 -c SHA256SUMS
     ```

---

## 3. Restore, audit-anchor verification, and `TM-53` quarantine

Keep both origins blocked, automatic restarts disabled and the server stopped through reconciliation. Keep outbound delivery fenced. Only after release perform the isolated candidate checks and controlled reopening in Step 5.

1. **Pull the last clean pre-compromise off-host backup and `Q-17` audit anchor:**
   - Retrieve `ownrmm.dump` (custom-format archive) and `ownrmm-anchor.json` from off-site storage into a mode-`0700` working directory, verifying their SHA-256 digests against the off-site inventory.
   - Require the [independently captured permission inventory](restore-drill.md#capture-source-permissions) for that clean backup. Verify the provenance and association of all three files. An audit anchor alone cannot prove permissions. If the inventory is missing or untrusted, stop. Never reconstruct it from the compromised database or the restored target.
   - Retrieve the pre-rotation sealing key file (`sealing.env`) from its separate off-host recovery store (`Q-48`) and install it at `/var/lib/ownrmm-keys/sealing.env` (`0700` dir / `0600` file, `root:root`). Confirm zero key material leaked into the dump via `deploy/check-backup-separation.sh`.
2. **Arm `TM-53` quarantine before restoring or starting anything:**

   ```sh
   install -d -m 0700 /var/lib/ownrmm-server
   ownrmm-cli restore arm-quarantine --state-dir /var/lib/ownrmm-server
   ```

   While `quarantine.json` is armed, `ownrmm-server` (both active and `--candidate`) exits **`3`** with neither listener bound and zero outbound work started.
3. **Restore and verify permissions before any other database change.**

   Follow [Load and compare under quarantine](restore-drill.md#load-and-compare-under-quarantine) from the reviewed source checkout with `backup=/root/restore`, `state=/var/lib/ownrmm-server` and the new local `ownrmm_migration` login. Confirm the new empty target and keep the pre-provisioned `app` schema. Remove only its three web defaults before loading the archive with ACLs. Require the exact comparison and rolled-back probes before continuing. Verify the old compromised database password is rejected. On any failure retain quarantine, preserve evidence and rebuild on fresh storage.
4. **Verify every audit chain against the `Q-17` off-host anchor (`MT-320`, `TM-33`):**

   ```sh
   OWNRMM_MIGRATION_DATABASE_URL="$NEW_MIG_URL" \
     ownrmm-cli audit verify --anchor /root/restore/ownrmm-anchor.json --max-anchor-age-secs 129600
   ```

   If `audit verify` exits `1` (broken chain, missing/unexpected chain, rewritten hash, stale or future-skewed anchor), **stop immediately** (`R-10`). Note: if restoring an older pre-compromise backup past 36 hours, inspect `captured_at_ms` deliberately and pass an explicit `--max-anchor-age-secs` covering the known incident window rather than omitting `--anchor`.
5. **Verify all five sealed columns open under the restored pre-rotation sealing key (`MT-321`, `R-13`):**

   ```sh
   OWNRMM_MIGRATION_DATABASE_URL="$NEW_MIG_URL" \
   OWNRMM_SEALING_KEYS="$OLD_V1_KEY" \
     ownrmm-cli sealing verify --min-rows 1
   ```

6. **Wipe compromised or post-backup-changed operator credentials offline BEFORE `quarantine-db` (`MT-322` item 9):**
   - If the sealing key was exposed (`R-14`) or any operator changed/removed credentials after the backup, strip their restored password, TOTP seed, and passkeys offline **now** (before `restore quarantine-db`, which will cleanly void the temporary setup token):

     ```sh
     OWNRMM_DATABASE_URL="$NEW_WEB_URL" ownrmm-cli operator recover <operator@email>
     ```

   - Leave at least one reachable recovery path: after `restore release` and operator-only reopen (Step 5.2), issue fresh setup tokens for recovered operators (`ownrmm-cli operator recover <email>` on the host for `super_admin`s, or via the console for others).
7. **Sanitize the restored database (`TM-53`, `PR-148`, `Q-56`, `MT-160`, `MT-173`, `MT-176`, `UP-41`):**

   ```sh
   OWNRMM_MIGRATION_DATABASE_URL="$NEW_MIG_URL" ownrmm-cli restore quarantine-db
   ```

   `restore quarantine-db` applies the following changes. The eleven database blockers on release are separate from permission verification.

   | Table / artifact | Sanitization action | Effect on reopen |
   | --- | --- | --- |
   | `app.sessions` | Sets `revoked_at = now` on all active rows | Every stolen/pre-backup session cookie fails with `401` (`TM-53`). |
   | `app.ceremonies` | Sets `consumed_at = now` on all open rows | Every pending WebAuthn/TOTP/step-up ceremony is void. |
   | `app.operator_setup_tokens` | Sets `replaced_at = now` on all unspent rows | Every live setup token fails with `401` (`SetupRefused`). |
   | `app.jobs` | Ends every `queued`/`sent`/`acknowledged`/`granted`/`running` job as `lost`, sets `restore_lost_at`, erases `secret_env_sealed` & `statement_salt_sealed` | No uncertain job is dispatched; any agent requesting `job.start_request` for a quarantined job is refused (`PR-147`, `PR-148`). |
   | `app.device_trust_changes` | Deletes all waiting signed-mode trust changes (`MT-173`) | No unverified `leave` or root-replacement statement delivers automatically. |
   | `app.rules` | Disables all enabled signed rules while preserving signatures (`MT-176`) | No signed schedule/trigger runs until post-backup `taken-back-*.json` withdrawals are uploaded. |
   | `app.agent_rollouts` | Sets all `running` rollouts to `paused` (`UP-41`) | Zero agent update offers fire automatically on reopen. |
   | `app.terminals` | Ends all open terminals with `terminal.close` audit entries (`MT-160`) | Zero orphaned terminal rows survive. |
   | `app.device_uninstall_requests` | Quarantines pending requests and clears all uninstall statements | No old uninstall authorization remains pending. |
   | `app.devices` | Clears policy statements, IDs and digests | Reassess per-device exceptions before issuing new statements. |
   | Expired retention rows | Purges expired `job_output`, expired patch evidence (`> 400 d`), and stale auth rows (`MT-111`, `MT-292`, `MT-314`) | Cleans `sessions`, `sa_view_uses`, `ceremonies`, and `operator_setup_tokens` past retention. |

   > **Important:** `restore quarantine-db` intentionally leaves `app.enrollment_tokens` intact for non-compromise disaster restores (`MT-322` item 10). In a **compromised-server incident**, revoke **every** active enrollment token in Step 5.2 while the public agent origin is still blocked!

---

## 4. Rotate every rotatable secret (`R-14`)

Perform every rotation below **before** reopening the public agent origin:

| Secret | Rotation procedure | Verification |
| --- | --- | --- |
| **Database role passwords** (`<db>_web`, `<db>_migration`) | Generated fresh when provisioning the clean PostgreSQL 18 cluster in §2 (or rotated via `ALTER ROLE ... PASSWORD` if reusing a verified clean cluster); stored in `/etc/web-apps/ownrmm/{web,migration}.env` (`0600 root:root`). `<db>_owner` has `NOLOGIN`. | Old passwords fail SCRAM auth; new credentials pass `audit verify`. |
| **Reverse-proxy marks** (`OWNRMM_AGENT_PROXY_SECRET`, `OWNRMM_OPERATOR_PROXY_SECRET`) | Generate two distinct fresh 32-byte hex secrets (`openssl rand -hex 32`); update `/etc/web-apps/ownrmm/server.env` (`0600 root:root`) and `/etc/caddy/ownrmm/{agent,operator}-proxy.mark` (`0640 root:caddy`, zero trailing newline, `Q-74`). | `--candidate` and live server return `403 forbidden` to old marks on both listeners (`TM-48`). |
| **Sealing keys (`OWNRMM_SEALING_KEYS`)** (`MT-310`–`MT-312`, `Q-48`) | 1. Generate a new 32-byte key (`v2`): `NEW_V2="$(openssl rand -hex 32)"`.<br>2. Temporarily set `OWNRMM_SEALING_KEYS="1:<old_v1>,2:<new_v2>"` in `/var/lib/ownrmm-keys/sealing.env` (`0700`/`0600 root:root`, outside `/etc` and backup globs).<br>3. Re-seal all five sealed columns to `v2`:<br>`OWNRMM_MIGRATION_DATABASE_URL="$NEW_MIG_URL" OWNRMM_SEALING_KEYS="1:<v1>,2:<v2>" ownrmm-cli sealing reseal`<br>4. Verify zero rows remain on `v1`:<br>`ownrmm-cli sealing check-retire 1`<br>5. Remove `v1` from live `/var/lib/ownrmm-keys/sealing.env` (`OWNRMM_SEALING_KEYS="2:<new_v2>"`) and back up `v2` offline (apart from DB backups, `Q-48`). **Keep `v1` archived offline strictly beside pre-rotation backups** so historical dumps remain verifiable (`R-13`). | `OWNRMM_SEALING_KEYS="2:<new_v2>" ownrmm-cli sealing verify --min-rows 1` exits `0` with `0` failures; `ownrmm-cli sealing status` shows `0` rows on `v1`. |
| **External integration secrets** (SMTP, webhook, Discord, Slack, ntfy, Pushover) | **Rotate the underlying credential, webhook URL, or API token at each external provider first** — merely re-wrapping a leaked secret under `v2` does not revoke it (`R-14`). Then update each route via `PATCH /api/v1/tenants/{tenant_id}/alert-routes/{route_id}` with `secret_update: { "action": "replace", "secret": ... }` (or set `enabled: false` / delete until rotated) during Step 5.2 while outbound delivery is verified. | Old webhook URL / token / SMTP password rejected by provider; `PATCH` seals new secret under `v2`; `POST .../test` succeeds. |
| **Operator credentials (passwords, TOTP seeds, passkeys)** | For any operator whose credentials may have been exposed (mandatory for all operators if `v1` sealing key was compromised): run `ownrmm-cli operator recover <email>` before `quarantine-db`, then issue fresh setup tokens in Step 5.2 so each operator registers fresh passkeys and/or a new password + new TOTP seed (sealed under `v2`). | Old passwords/TOTP codes/sessions rejected (`401`); fresh setup + sign-in succeeds. |
| **Host TLS keys & DNS API token** (if host `root` was compromised) | Fresh host generates fresh ACME TLS keys via Caddy; rotate Cloudflare DNS-01 API token in `/etc/caddy/ownrmm/cloudflare.token` (`0640 root:caddy`) at Cloudflare. | Old DNS token revoked at Cloudflare; fresh certificates issued cleanly. |

---

## 5. Reconcile withdrawals, release quarantine, and reopen operator-only

### 5.1 Offline reconciliation and `restore release` (both listeners still closed)

1. **Re-apply post-backup device revocations from the separate change record (`MT-322` item 7):**

   ```sh
   OWNRMM_MIGRATION_DATABASE_URL="$NEW_MIG_URL" \
     ownrmm-cli restore revoke-device <tenant-uuid> <device-uuid>
   ```

2. **Revoke EVERY untrusted device offline BEFORE release (`R-6`, `TM-6`):**
   - Never run a raw `UPDATE app.devices SET revoked_at = ...` — always drive `ownrmm-cli restore revoke-device` so every revocation locks `(tenant, device, unfinished jobs)`, writes an authenticated `device.revoke` entry to the tenant's hash-chained audit log, and clears `restore_reconcile_needed`.
   - **Revoke every active device in non-signed-script-mode tenants (`R-6`):**

     ```sh
     while IFS=$'\t' read -r tid did; do
       [[ -n "$tid" ]] || continue
       OWNRMM_MIGRATION_DATABASE_URL="$NEW_MIG_URL" \
         ownrmm-cli restore revoke-device "$tid" "$did"
     done < <(psql -h 127.0.0.1 -p 5432 -U postgres -d ownrmm -XAtF $'\t' -c \
       "SELECT d.tenant_id, d.id
        FROM app.devices AS d
        JOIN app.tenant_settings AS ts ON ts.tenant_id = d.tenant_id
        WHERE d.revoked_at IS NULL AND NOT ts.signed_script_mode
        ORDER BY d.tenant_id, d.id")
     ```

   - **Full-fleet revocation (if every tenant's devices must be revoked, e.g., both release keys stolen):** omit `AND NOT ts.signed_script_mode` from the query above.
3. **Re-apply post-backup or compromised operator disables (`MT-322` item 8):**

   ```sh
   OWNRMM_MIGRATION_DATABASE_URL="$NEW_MIG_URL" \
     ownrmm-cli restore disable-operator <operator@email>
   ```

4. **Review the `threat-model.md` §6 item 12 checklist and inspect quarantined jobs:**

   ```sh
   ownrmm-cli restore checklist
   ```

   Inspect any jobs transitioned to `lost` (`SELECT tenant_id, id, device_id, restore_lost_at FROM app.jobs WHERE restore_lost_at IS NOT NULL ORDER BY restore_lost_at`) and decide whether any work must be re-issued after recovery.
5. **Release `TM-53` quarantine under the new `v2` sealing key alone:**

   ```sh
   OWNRMM_MIGRATION_DATABASE_URL="$NEW_MIG_URL" \
   OWNRMM_SEALING_KEYS="2:$NEW_V2" \
     ownrmm-cli restore release \
       --state-dir /var/lib/ownrmm-server \
       --anchor /root/restore/ownrmm-anchor.json \
       --max-anchor-age-secs 129600 \
       --confirm-withdrawals-reconciled
   ```

   Restore state-directory ownership so the service user can advance `audit-watermark.json`:

   ```sh
   chown ownrmm-web:ownrmm-web /var/lib/ownrmm-server /var/lib/ownrmm-server/audit-watermark.json
   chmod 0700 /var/lib/ownrmm-server && chmod 0600 /var/lib/ownrmm-server/audit-watermark.json
   ```

6. **Verify zero-outbound readiness in `--candidate` mode (`TM-56`):**
   Start `ownrmm-server serve --candidate` on ephemeral loopback ports (`4400`/`4401`) using the rotated DB passwords, rotated proxy marks, and `v2`-only sealing key. Confirm:
   - Operator `GET /healthz` with the **new** operator proxy mark returns `200 OK` (`database: "ok"`).
   - Agent `GET /healthz` with the **new** agent proxy mark returns `404`.
   - Requests with the **old** compromised proxy marks return `403 forbidden` on both listeners.
   - Zero background workers, alert deliveries, or agent dispatch ran. Stop `--candidate`.

### 5.2 Operator-only reopen window (public agent origin STILL BLOCKED)

Keep the public `<agent-host>` blocked at Caddy/firewall while enabling the tailnet `<operator-host>` and starting `ownrmm-server.service`. Sign in fresh over the tailnet and complete **every** console-side reconciliation item before letting a single PC reconnect:

1. **Revoke every active pre-compromise enrollment token** (`GET` then `POST /api/v1/tenants/{tenant_id}/enrollment-tokens/{token_id}/revoke`) across every tenant so no leaked token can enroll a rogue machine when the agent origin reopens.
2. **Rotate external integration secrets** on every `alert_routes` entry (`PATCH /api/v1/tenants/{tenant_id}/alert-routes/{route_id}` with rotated provider credentials, sealed under `v2`).
3. **Re-apply removed operator roles and archived tenants** (`MT-322` item 10).
4. **Re-apply withdrawn script approvals, withdrawn Windows Update approvals, new update holds/declines, and policy/Defender exclusion tightenings (`MT-181`, `P3.2b1`, `MT-322` items 11–12):**
   - **Critical `MT-181` warning:** Restoring PostgreSQL brings back pre-backup Windows Update approvals, drops post-backup holds and declines, and restores removed Defender exclusions or weaker policies. Review and re-enter **every** post-backup approval withdrawal (`PUT .../scripts/{id}/versions/{ver}/approval`, `POST .../update-decisions/{id}/withdraw`), hold/decline (`POST .../update-decisions`), Defender exclusion removal, and unsigned schedule deletion **before** opening the agent origin!
5. **Re-upload signed-mode trust & withdrawal artifacts (`MT-173`, `MT-176`, `MT-284`, `MT-322` item 13):**
   - Re-upload any newer root-signed operator key list (`PUT .../signing`), updated tenant protection exceptions (`PUT .../protection-exceptions`), and per-PC `taken-back-*.json` signature withdrawals (`POST .../signature-withdrawals`) **before** re-enabling any signed rules one by one.
6. **Confirm clean sealing and audit state:**

   ```sh
   OWNRMM_MIGRATION_DATABASE_URL="$NEW_MIG_URL" OWNRMM_SEALING_KEYS="2:$NEW_V2" ownrmm-cli sealing status
   OWNRMM_MIGRATION_DATABASE_URL="$NEW_MIG_URL" ownrmm-cli audit verify
   ```

   Confirm `0` rows remain on `v1` and `0` broken audit chains exist.

---

## 6. Clean OS recovery and fleet re-enrollment (`D-11`, `R-6`, `R-14`)

1. **Reopen the public `<agent-host>`** at Caddy / firewall.
2. **Verify revoked devices stay permanently locked out (`TM-6`, `PR-110`, `PR-37`):**
   - Every device revoked in Step 5.1 receives WebSocket close `4403` (`revoked`) on reconnect and is permanently rejected (`403 enrollment_refused`) if it attempts to re-enroll with its old Ed25519 key, even with a valid new token.
   - Any device originally enrolled *after* the backup snapshot receives `4401` and refuses automatic re-enrollment (`PR-133`, `Q-55`); treat it according to its tenant's threat boundary above.
3. **Clean OS recovery for every untrusted device (`R-6`, `R-14`):**
   - Re-image or bare-metal reinstall Windows from verified installation media under administrator control. Never "uninstall and reinstall the agent" on a PC that an attacker controlled as `SYSTEM`.
4. **Issue fresh short-lived single-use enrollment tokens (`D-11`) and re-enroll:**
   - Create fresh single-use (or tightly bounded site-scoped, short-TTL) enrollment tokens via `POST /api/v1/tenants/{tenant_id}/enrollment-tokens` (requires step-up).
   - Verify the downloaded MSI and helper scripts against `SHA256SUMS` + `SHA256SUMS.sig` via `ssh-keygen -Y verify` (`UP-42`).
   - Install the MSI on each clean PC. Each agent generates a brand-new Ed25519 key pair protected by DPAPI (`SYSTEM`-only), enrolls against the rebuilt server, and connects on TLS 1.3.
5. **Post-enrollment verification per PC:**
   - Confirm fresh inventory arrives, Defender policy reports compliant with zero unauthorized exclusions, `verified-pcs.json` pins the new device identity for signed-script-mode tenants, and a verification job completes cleanly with `0` audit chain errors.

---

## 7. Emergency release-key rotation (`Q-27`)

Execute this separate workflow if **Key A** (routine signing key) is lost or stolen (`R-14`, `UP-3`, `UP-4`, `UP-21`, `UP-31`, `UP-42`, `Q-27`). **Only the owner handles production release keys (`D-12`, `Q-9`) — never on any server, in CI, or in git.** Full key-generation and signing prompts are documented in [docs/release-signing.md](release-signing.md).

### 7.1 Key A lost or stolen -> retire with Key B -> introduce Key C

1. **Audit the server and pause every active rollout immediately:**

   ```sh
   # Via console or operator API (super_admin + step-up):
   POST /api/v1/agent-rollouts/{rollout_id}/pause
   ```

   If Key A was **stolen**, check every device's reported `agent_version` in the console. Treat any PC reporting an unknown or unreviewed version as compromised and rebuild Windows from clean media.
2. **Verify Key B opens cleanly** (from off-device recovery storage) without signing anything:

   ```sh
   ./target/release/ownrmm-cli release check-key /path/to/release-b
   ./target/release/ownrmm-cli release show-key /path/to/release-b
   ```

   Note that `ownrmm-cli release sign` enforces `UP-4` and **refuses** to let a key retire itself (`"That is the key you are about to sign with. Only the other key can retire it."`). Only Key B can retire Key A.
3. **Remove Key A from source trust and jump `AGENT_VERSION`:**
   - Remove Key A's public key from `RELEASE_PUBLIC_KEYS` in `crates/ownrmm-proto/src/manifest.rs` and from `docs/deploying.md`, leaving only surviving Key B (for stolen Key A; if Key A was merely lost, you may generate replacement Key C first and embed `[Key B, Key C]`).
   - Jump `AGENT_VERSION` in `crates/ownrmm-agent/src/main.rs` well above any previously signed version (for example, `1.20.0` after `1.4.0`) so any older version signed by a thief is rejected as `not_newer` (`UP-6`).
   - Commit, verify CI passes, and compare independent builds byte-for-byte with Key B's 16-hex identifier:

     ```sh
     ./scripts/compare-release.sh --keys <key-b-16-hex-id> <reviewed-commit> <build-pc>
     ```

4. **Sign the emergency release with Key B, permanently retiring Key A (`UP-4`):**

   ```sh
   ./target/release/ownrmm-cli release sign /path/to/release-b artifacts/release-<commit>/own/ownrmm-agent.exe
   ```

   When prompted `The identifier of a release key that this version retires`, enter Key A's exact 16-hex identifier (e.g., `f70ebc75df3fd617` for production Key A). Also sign `SHA256SUMS` with Key B (`ownrmm-cli release sign-files`) and verify `SHA256SUMS.sig` against a `keys-b-only.txt` containing only Key B (`ssh-keygen -Y verify` must pass with Key B and fail with Key A).
5. **Publish same-day notice and roll out across the fleet:**
   - Publish a same-day notice on GitHub and `ownrmm.com` naming the retired key identifier so administrators immediately remove Key A from `ownrmm-keys.txt`.
   - Deploy the updated `ownrmm-server` (trusting only Key B), add the signed release (`ownrmm-cli release add <OWNRMM_RELEASE_DIR> ownrmm-agent.exe`), and start a canary-first rollout (`POST /api/v1/agent-rollouts`).
   - **Guarantee (`UP-3`, `UP-4`):** Every PC writes Key A's identifier into `update-trust.cache` **before** swapping binaries, so Key A remains permanently refused (`retired_key`) across restarts and even if the emergency candidate rolls back to the predecessor.
6. **Introduce replacement backup Key C once the fleet has moved:**
   - Generate Key C (`ownrmm-cli release new-key /path/to/release-c`), verify with `check-key`, and back it up separately from Key B.
   - Embed `[Key B, Key C]` in `crates/ownrmm-proto/src/manifest.rs` and `docs/deploying.md`, build and compare (`--keys <key-b-id>,<key-c-id>`), and sign the transition release with **Key B** (retiring Key A again so straggler PCs also record it).
   - Once all PCs run the `[Key B, Key C]` release, Key C is live and routine signing can transition to Key C.

### 7.2 Recovery boundary if BOTH release keys are lost or stolen

- **Both keys lost (not stolen):** Existing agents keep running and enforcing policy, but can never self-update again. Generate two fresh release keys, embed their public halves, build a new verified MSI, and deploy it out of band via Group Policy or another management tool ([docs/deploying.md](deploying.md); MSI upgrades do not require an in-band release signature).
- **Both keys stolen:** Self-update trust is completely broken across every reachable PC. Treat the fleet as untrusted, freeze the server, generate two brand-new keys, and recover endpoints from verified clean OS media under owner control (`R-14`).

---

## 8. Recorded isolated lab rehearsal evidence (`P6.3`)

These historical results predate the [permission checks](restore-drill.md#synthetic-permission-regression-p53d). They do not establish grant parity. Both drills below were executed on **2026-12-30** on isolated disposable local PostgreSQL `18.7` (`UTF8`/`C`, Apple M5 `aarch64-apple-darwin`, Rust `1.99.1`) with zero live hosts, zero production resources, and **zero production release keys** (`D-12`, `Q-9`). All disposable clusters, temp directories, and throwaway scratch keys were deleted immediately on completion.

### 8.1 Automated CI regression proofs

| Suite / test | Proves | Result |
| --- | --- | --- |
| `crates/ownrmm-server/src/tests/incident_recovery.rs` :: `p6_3_tm_6_tm_53_r_14_compromised_server_full_recovery_rehearsal` | Real-socket + PostgreSQL 18 full incident recovery: two tenants (signed-script + unsigned), `Q-17` anchor, `TM-53` pre-quarantine release block, `restore_quarantine_db`, offline post-backup + untrusted-device revocation & operator disable, `v1 -> v2` `reseal` + `check-retire 1` + `v2`-only verify, rotated proxy marks (`403` on old marks), stale session/setup/enrollment token refusal, integration secret rotation under `v2`, script approval withdrawal, revoked-device `4403` close + old-key re-enrollment refusal (`403`), quarantined-job `job.start_request` refusal (`PR-147`/`PR-148`), clean new-key re-enrollment + end-to-end job execution, and `3 chains, 0 broken`. | **PASS** (`0.66 s`) |
| `crates/ownrmm-agent-core/src/tests/update.rs` :: `q_27_up_4_emergency_release_key_rotation_key_a_to_b_to_c_survives_restart_and_rollback` | Throwaway Key A -> Key B -> Key C `Q-27` lifecycle: `UP-4` self-retirement refusal (`retires_signer`), Key B retiring Key A in `0.2.0` persisted in `update-trust.cache`, surviving rollback to `0.1.0` + restart (Key A refused as `retired_key` on `0.3.0`), Key B signing `0.3.0` introducing `[Key B, Key C]`, and replacement Key C signing `0.4.0` accepted while Key A stays refused. | **PASS** (`0.03 s`) |

### 8.2 Live two-cluster real-binary compromised-server rehearsal (`ownrmm-server` + `ownrmm-cli`)

- **Binary verification:** `./scripts/agent-trusts-no-dev-key.sh target/debug/ownrmm-server` passed (`does not trust the development release key`); `deploy/check-backup-separation.sh` confirmed zero `v1` key path or bytes in `ownrmm.dump` (`Q-48`).
- **Two-cluster isolation:** Compromised Cluster 1 (PG `18.7`, SCRAM auth, `OLD_WEB_PASS`/`OLD_MIG_PASS`, `v1` sealing key, old proxy marks) -> Clean Rebuilt Cluster 2 (PG `18.7`, SCRAM auth, rotated `NEW_WEB_PASS`/`NEW_MIG_PASS`, `v2`-only sealing key, rotated proxy marks).

| Phase | Measured time | Positive & negative assertions verified |
| --- | --- | --- |
| Freeze compromised server (`SIGTERM`) | `14 ms` | Clean drain; synchronized `ownrmm-cli backup snapshot` captured (`3 chains, 0 broken`). |
| Provision clean PG `18.7` + rotate DB passwords + `pg_restore` + `arm-quarantine` | `900 ms` | Old `ownrmm_web` password rejected by SCRAM on Cluster 2; `ownrmm-server serve --candidate` exited **`3`** while quarantined. |
| `audit verify --anchor` + `sealing verify` + `restore quarantine-db` | `182 ms` | Anchor `Exact` + freshness (`age_secs=1`) passed (`3 chains, 0 broken`); `sealing verify --min-rows 1` passed (`3` rows, `0` failures); `restore release` refused (exit `1`) before `quarantine-db`; `quarantine-db` voided `1` session, `1` setup token, and marked `1` secret-bearing job `lost`. |
| Offline post-backup + untrusted-fleet `restore revoke-device` + `restore checklist` | `90 ms` | Revoked post-backup device in signed tenant and untrusted device in non-signed-script tenant via audited `restore revoke-device` loop. |
| Sealing-key rotation (`v1 -> v2`) | `132 ms` | `sealing check-retire 1` refused (exit `1`) before `reseal`; `sealing reseal` re-sealed `2` rows (`alert_routes.secret_sealed`, `operator_totp.seed_sealed`) to `v2`; `sealing check-retire 1` passed (exit `0`); `sealing verify --min-rows 1` passed under **`v2` alone** (`2` rows, `0` failures). |
| `restore release` under `v2` alone | `55 ms` | Verified all 9 blockers, anchor prefix + freshness, and `v2`-only sealing; wrote `restore.quarantine_released` and cleared `quarantine.json`. |
| Zero-outbound `--candidate` readiness + proxy mark rotation | `181 ms` | Operator `/healthz` returned `200` and agent `/healthz` returned `404` with new marks; **old proxy marks rejected `403`/`403`** on both listeners. |
| **Total freeze-to-candidate RTO** | **`1,554 ms` (`1.55 s`)** | End-to-end across two separate PostgreSQL `18.7` clusters. |
| Active rebuilt server verification | Verified | Old session cookie (`401`) and old setup token (`401`) rejected; fresh TOTP sign-in succeeded decrypting `v2`-resealed seed; pre-compromise enrollment token revoked (`200`); alert-route secret rotated onto new external credential under `v2`; `sealing status` reported `0` `v1` rows / `2` `v2` rows across `5` columns; `audit verify` reported `3 chains, 0 broken`. |

### 8.3 Live separate `Q-27` emergency release-key rotation rehearsal (throwaway scratch keys ONLY)

- **Scope:** Real `ownrmm-cli` binary driven over a real PTY + real `ssh-keygen -Y verify`, using throwaway scratch keys (`key-a`, `key-b`, `key-c`) created in a mode-`0700` temporary directory and deleted immediately on exit (zero production keys touched).
- **Total elapsed time:** **`11,659 ms` (`11.66 s`)**.
- **Assertions verified:**
  1. `ownrmm-cli release new-key`, `check-key`, and `show-key` generated and validated throwaway Key A (`84fc84c5c8ad6bb3`), Key B (`a31749f104534759`), and Key C (`5379c44794466cf5`).
  2. Signed `0.1.0` PE stub and `SHA256SUMS` with Key A; `ssh-keygen -Y verify` passed against `[Key A, Key B]`.
  3. Attempted to sign `0.2.0` with Key A retiring itself -> `ownrmm-cli release sign` printed `"That is the key you are about to sign with. Only the other key can retire it."` (`UP-4`) and wrote zero manifest.
  4. Signed `0.2.0` PE stub with **Key B** naming Key A (`84fc84c5c8ad6bb3`) in `retired_keys`; verified decoded manifest envelope `key_id == a31749f104534759`, `version == "0.2.0"`, `retired_keys == ["84fc84c5c8ad6bb3"]`.
  5. Signed `0.2.0` `SHA256SUMS` with Key B; `ssh-keygen -Y verify` **passed** with Key B alone and **failed** with Key A alone.
