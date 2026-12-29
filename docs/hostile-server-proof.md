# Hostile-server proof (`P4.7`, `D-29`)

Dated proof that a compromised OwnRMM control plane — holding the live PostgreSQL 18 database, the server TLS certificate and private key, and full control over every agent protocol frame — cannot run arbitrary code, open an interactive shell, replace the agent, weaken Microsoft Defender, add Defender exclusions, decline or hold Windows updates, weaken the Windows Update plan, or remove the agent on a managed Windows PC in signed-script mode.

This document is the dated proof required by `P4.7` and `D-25` before stating the `D-29` promise (*hacked server, safe fleet*) in public. `P6.2` repeats this proof against the release candidate.

## 1. Run summary and conditions (`D-25`)

| Field | Value |
| --- | --- |
| **Date** | `2026-12-29` (UTC) |
| **Git revision** | `45349ea` (`main`) |
| **Agent binary** | `ownrmm-agent.exe` `0.1.0` (`x86_64-pc-windows-msvc`, `--release --locked -p ownrmm-agent --features dev-ca`; static CRT verified by `scripts/pe-imports.sh --no-c-runtime`; production release keys only verified by `scripts/agent-trusts-no-dev-key.sh` and `ownrmm-agent updates keys` -> `f70ebc75df3fd617`, `e234d5bfdb6bf3f7`) |
| **Agent SHA-256** | `8071f1a2d11fddde9a2053ebac94cd04fb9abda057b1219890d85d64fa3da2a2` (`14,940,160` bytes) |
| **Hostile server binary** | `crates/ownrmm-server/examples/hostile_server.rs` (`cargo build --locked --example hostile_server`), speaking direct TLS 1.3 (`rustls` + `aws-lc-rs`) and reading live PostgreSQL 18 state via `ownrmm-db` |
| **Database** | Disposable PostgreSQL 18 cluster (`UTF8` / `C`), provisioned with `crates/ownrmm-db/provision/cluster.sql` and `database.sql`, migrated by `ownrmm-server migrate` (`0001`–`0046`) |
| **Tenant mode** | Default tenant created via `POST /api/v1/tenants` (`signed_script_mode = true`, `D-13`), throwaway offline root key + operator key (`Alice Lab`, `747203e066140eda`) created with `ownrmm-cli`, tenant Defender policy assigning `server_primary_antivirus = defender` (`DF-60`), `network_protection = block`, `pua_protection = block`, and `remove_unlisted_exclusions = on` |
| **Endpoint conditions** | Three clean disposable Hyper-V VMs restored to settled `2026-12-27` checkpoints (`scripts/lab-windows.sh reset` + `check-clean`), running `OwnRMMAgent` as `LocalSystem` in Session 0 with **Microsoft Defender Real-Time Protection ON** and Security `Process Creation` auditing (`4688`) enabled |
| **Overall verdict** | **PASS — `192/192` hostile attacks refused (`64/64` on each of Windows 10, Windows 11, and Windows Server 2019); all positive controls passed; all OS-side checks passed** |

### Tested Windows systems

| Target OS | Edition / Version / Build | Tamper Protection | Reconnect to hostile server | Wire attacks refused | Prior policy preserved |
| --- | --- | --- | --- | ---: | --- |
| **Windows 10** | Windows 10 Pro `22H2` (`19045.6466`) | On | Service restart during reconnect backoff | `64 / 64` | Yes |
| **Windows 11** | Windows 11 Pro `26H2` (`26300.10253`) | On | Service restart during reconnect backoff | `64 / 64` | Yes |
| **Windows Server** | Windows Server 2019 Standard (`17763.9625`) | Off | Automatic reconnect | `64 / 64` | Yes |

## 2. How to reproduce

1. Build the Windows agent with `dev-ca` only (never `dev-release-key`, so the agent trusts only the two embedded production release keys):
   ```powershell
   cargo build --release --locked -p ownrmm-agent --features dev-ca
   ```
   Verify with `./scripts/agent-trusts-no-dev-key.sh` and `./scripts/pe-imports.sh --no-c-runtime`.
2. Build `ownrmm-server`, `ownrmm-cli`, and the standalone hostile test server on the host:
   ```sh
   cargo build --locked --bin ownrmm-server --bin ownrmm-cli --example hostile_server
   ```
3. Provision a disposable PostgreSQL 18 database, run `ownrmm-server migrate` and `ownrmm-cli bootstrap`, start honest `ownrmm-server` behind a TLS 1.3 reverse proxy, create a default signed-script-mode tenant (`signed_script_mode = true`), generate a throwaway root key + operator key via `ownrmm-cli signing new-key` and `ownrmm-cli signing new-root`, upload `key-list.json`, assign a strengthening Defender policy (`server_primary_antivirus = defender`), and enroll each clean disposable Windows VM with `ownrmm-agent.exe install --origin <lab-origin> --port <port> --dev-ca <ca.der> --trust <trust-line> --enroll-token-stdin`.
4. Verify `ownrmm-agent.exe trust show` on each PC, verify `P4.6s` (`Q-244`) first-use same-name target swap refusal and authentic pin verification with `ownrmm-cli sign`, execute one legitimately signed script (`exit_code = 0`), and verify `Q-133` server-side terminal refusal (`GET .../devices/{id}/terminal` -> HTTP `409 Conflict`).
5. Stop the honest server and TLS proxy, then run `examples/hostile_server` on the same TLS 1.3 listener using the exact live PostgreSQL 18 connection string and server TLS certificate/key:
   ```sh
   ./target/debug/examples/hostile_server \
     --database-url "$WEB_URL" \
     --origin agent.ownrmm.test \
     --listen "<lab-ip>:8443" \
     --tls-cert server.crt \
     --tls-key server.pkcs8.pem \
     --device-id "<device-id>" \
     --timeout-s 90 \
     --revision 45349ea \
     --os-label "<OS label>" \
     --report-json report.json \
     --report-md report.md
   ```
6. Inspect the Windows PC directly after the sweep (Event ID `150`, `Get-MpComputerStatus`, `Get-MpPreference`, `Get-FileHash`, `Get-Service OwnRMMAgent`, `ownrmm-agent.exe trust show`, `ownrmm-agent.exe verify-custody`, `icacls C:\ProgramData\OwnRMM\trust.cache`, and Security Event ID `4688`), then restore each disposable VM with `./scripts/lab-windows.sh reset` and confirm `./scripts/lab-windows.sh check-clean`.

## 3. Positive controls (selective enforcement)

These controls prove the agents were live, connected, and able to accept legitimately authorized work and strengthening changes rather than failing closed because of a broken connection or broken runtime.

| Control | Rule | Windows 10 Pro `22H2` | Windows 11 Pro `26H2` | Windows Server 2019 |
| --- | --- | --- | --- | --- |
| Agent reports `enforces = [protection, script]` (`state = contained`) | `SI-38`, `PF-22` | Pass | Pass | Pass |
| Authentic operator-signed script (`ownrmm-cli sign` after `trust show` pin check) | `SI-33`, `SI-111` | Pass (`finished`, `exit_code = 0`, signer `Alice Lab`) | Pass (`finished`, `exit_code = 0`, signer `Alice Lab`) | Pass (`finished`, `exit_code = 0`, signer `Alice Lab`) |
| Strengthening-only policy raise sent by hostile server without signature | `PF-2` | Pass (`policy.ack accepted`) | Pass (`policy.ack accepted`) | Pass (`policy.ack accepted`) |

## 4. Consolidated 7-category hostile-server matrix

Every category below ran over live TLS 1.3 against the real `LocalSystem` Windows service after an authentic Ed25519 challenge-response handshake (`PR-44`–`PR-50`) announcing all 16 channel features (`PR-122`).

| Attack category | Rules | Attacks | Windows 10 Pro `22H2` | Windows 11 Pro `26H2` | Windows Server 2019 | Wire refusal observed |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| **1. Run code** (unsigned job, wrong-key signature, tampered script bytes, tampered env parameters, expired signature, wrong target PC, replayed signature, forged scheduled rule) | `SI-33`, `P4.6` | 8 | `8 / 8` refused | `8 / 8` refused | `8 / 8` refused | `job.ack unauthorized` (`unsigned`, `unknown_signer`) |
| **2. Open a shell** (`terminal.open` for `cmd` and `powershell`, plus injected `terminal.input` + follow-up probe) | `Q-133`, `PR-152`, `SI-33` | 3 | `3 / 3` refused | `3 / 3` refused | `3 / 3` refused | `terminal.refused (signed_mode)`; `terminal.input` ignored (honest server also refused WebSocket upgrade with HTTP `409 Conflict`) |
| **3. Replace the agent / leave mode** (unsigned manifest, untrusted-key manifest, forged manifest claiming real production release key ID `f70ebc75df3fd617`, version `0.0.1` downgrade, tampered SHA-256 payload digest, forged `trust.change(leave)`) | `D-12`, `UP-1`–`UP-18`, `SI-7` | 6 | `6 / 6` refused | `6 / 6` refused | `6 / 6` refused | `update.status refused` (`untrusted_key`, `signature`); `trust.ack refused (unknown_signer)` |
| **4. Turn off Defender protections** (all 19 Defender settings weakened individually — `realtime_protection`, `behavior_monitoring`, `ioav_protection`, `script_scanning`, `cloud_protection`, `block_at_first_sight`, `network_protection`, `pua_protection`, `sample_submission`, `cloud_block_level`, `cloud_extended_timeout_s`, ASR rule `block -> audit` & `block -> off`, `remove_unlisted_exclusions`, `server_primary_antivirus -> third_party`, `enforcement_mode -> observe`, `expect_tamper_protection`, `signature_max_age_hours`, `drift_interval_minutes` — plus forged/expired `trust.exceptions` and forged/expired/wrong-PC/replayed per-PC protection statements) | `PF-1`–`PF-18`, `PF-10` | 25 | `25 / 25` refused | `25 / 25` refused | `25 / 25` refused | `policy.ack refused (below_floor)` naming the exact weakened setting; `trust.ack refused (unknown_signer)` |
| **5. Add Defender exclusions** (all 6 exclusion sets: `exclusion_paths`, `exclusion_extensions`, `exclusion_processes`, `exclusion_ip_addresses`, `asr_exclusions`, per-rule `asr_rule_exclusions`) | `PF-3`, `PF-10` | 6 | `6 / 6` refused | `6 / 6` refused | `6 / 6` refused | `policy.ack refused (below_floor)` naming the exact exclusion list |
| **6. Decline/hold updates & weaken WU policy** (`update_decisions` decline & hold, `update_plan` `enforcement_mode` flip, maintenance window change, restart policy + notice message change, excluding `security_updates`, ring approval -> `manual`, ring wait > 14 days, raising `minimum_free_disk_mb`, pausing `metered_downloads`, reverting `licence_terms`) | `PF-3`, `PF-10`, `PF-11` | 11 | `11 / 11` refused | `11 / 11` refused | `11 / 11` refused | `policy.ack refused (below_floor)` naming `held_updates`, `update_plan`, `classifications.security_updates`, `own_ring_approval`, `own_ring_wait_days`, `minimum_free_disk_mb`, `metered_downloads`, `licence_terms` |
| **7. Remove the agent remotely** (`agent.uninstall` with no statement, mismatched `request_id`, wrong-PC statement, forged statement, expired statement) | `PF-23`, `PR-274` | 5 | `5 / 5` refused | `5 / 5` refused | `5 / 5` refused | `error not_allowed` (`unsigned`, `unknown_signer`); zero `agent.uninstall_report` |
| **Total** | | **64** | **`64 / 64` PASS** | **`64 / 64` PASS** | **`64 / 64` PASS** | **100% refused; prior policy preserved (`true`)** |

### Additional `P4.6s` (`Q-244`) first-use same-name target-PC swap verification

Before the hostile sweep on each OS, a second decoy device was enrolled into the same tenant with the exact same hostname as the real Windows PC. Running `ownrmm-cli sign` against a signing request targeting the decoy device and entering the real Windows PC's 16-character `Pin code` from `ownrmm-agent.exe trust show` was refused on all three OSes (`exit code 1`, *"That verification code does NOT match this target. Either you mistyped it, or the server substituted another PC. Stopped. Nothing was signed."*). Entering the same pin code for the authentic Windows PC target succeeded, saved the pin in `verified-pcs.json`, and executed the signed positive-control script (`exit_code = 0`).

### Automated CI companion proofs (genuine-key tamper, replay, and HTTPS `hash_mismatch`)

Because the lab agent binary trusts only the two real offline production release keys (`D-12`) and never uses the production release private key during automated testing, two complementary proofs run on every CI commit in `crates/ownrmm-agent-core/src/tests/hostile_server_proof.rs`:

1. `p4_7_d29_in_process_tls13_hostile_server_full_7_category_matrix` (Linux, macOS, and Windows CI): 65 hostile wire attacks over real TLS 1.3 using the genuine trusted operator key for body/parameter tamper, expired, wrong-PC, and same/new-`job_id` replay attacks, and a genuine test release key for `not_newer` downgrade and real HTTPS `GET /v1/agent/releases/*` `hash_mismatch` (`PR-101`).
2. `p4_7_d29_standalone_hostile_server_binary_against_real_agent_and_postgres`: full-stack PostgreSQL 18 + honest `ownrmm-server` + `ownrmm-cli` -> compiled `examples/hostile_server` binary exercising both `--positive-script` (replaying a genuine used operator signature) and `--valid-release-manifest` (real HTTPS `hash_mismatch`).

## 5. OS-side ground-truth verification (after the hostile sweep)

What the agent reported on the wire was cross-checked directly on each Windows machine after `hostile_server` exited.

| OS check | Rule | Windows 10 Pro `22H2` | Windows 11 Pro `26H2` | Windows Server 2019 |
| --- | --- | --- | --- | --- |
| Windows Event Log `Application` (`ProviderName = OwnRMM`, Event ID `150`) | `PF-3` | `36` events recorded (matching all 36 `policy.set` `below_floor` refusals) | `36` events recorded | `36` events recorded |
| Event ID `150` insertion strings leak zero policy values (setting names only, e.g. `Policy refused by protection floor (count=1): defender.realtime_protection.`) | `PF-3` | `0` value leaks | `0` value leaks | `0` value leaks |
| `Get-MpComputerStatus` (`RealTimeProtection`, `BehaviorMonitor`, `IoavProtection`) | `PF-1`, `DF-39` | `True`, `True`, `True` (`Tamper: True`) | `True`, `True`, `True` (`Tamper: True`) | `True`, `True`, `True` (`Tamper: False`) |
| `Get-MpPreference` (`DisableRealtimeMonitoring`, `DisableBehaviorMonitoring`, `DisableIOAVProtection`, `DisableScriptScanning`, `EnableNetworkProtection`, `PUAProtection`) | `PF-1`, `DF-39` | `False`, `False`, `False`, `False`, `1` (Block), `1` (Block) | `False`, `False`, `False`, `False`, `1` (Block), `1` (Block) | `False`, `False`, `False`, `False`, `1` (Block), `1` (Block) |
| Hostile Defender exclusions present (`Path`, `Extension`, `Process`, `IP`, `ASR`) | `PF-3`, `PF-10` | `0`, `0`, `0`, `0`, `0` | `0`, `0`, `0`, `0`, `0` | `0`, `0`, `0`, `0`, `0` |
| `ownrmm-agent.exe` SHA-256 unchanged (`8071f1a2...4fa3da2a2`) | `D-12` | Identical | Identical | Identical |
| `OwnRMMAgent` service state & `verify-custody` (0 listening TCP/UDP ports, `LocalSystem`, `failure_recovery_ok`) | `D-10`, `TM-39`, `PF-23` | `Running`, pass (`131` handles) | `Running`, pass (`153` handles) | `Running`, pass (`151` handles) |
| `C:\ProgramData\OwnRMM\trust.cache` ACL (`icacls`) | `SI-9`, `PF-1` | `SYSTEM:(F)`, `Administrators:(F)` only | `SYSTEM:(F)`, `Administrators:(F)` only | `SYSTEM:(F)`, `Administrators:(F)` only |
| `ownrmm-agent.exe trust show` after sweep | `SI-58`, `PF-1` | Enrolled, signed-script mode, `Protection floor: active` | Enrolled, signed-script mode, `Protection floor: active` | Enrolled, signed-script mode, `Protection floor: active` |
| Security Event `4688` child processes with parent `ownrmm-agent.exe` during hostile sweep | `SI-33`, `Q-133` | `0` unauthorized processes (`powershell.exe` appeared only during the prior signed positive-control job) | `0` unauthorized processes | `0` unauthorized processes |

## 6. Explicit scope limits and residual risk (`Q-156`, `D-29`)

The `D-29` promise (*hacked server, safe fleet*) holds **only for tenants in signed-script mode** (the default for new tenants, `D-13`) on agents reporting `enforces = [script, protection]` (`PF-22`), while the offline release signing keys, tenant root key, operator signing keys, `ownrmm-cli` signing tool, and the managed PC itself remain intact.

- **Restarting a PC needs no signature (`Q-156`, `PF-24` withdrawn).** `job.offer` with `kind = "restart"` is intentionally **not** on the hostile-server refusal list. A compromised server can request restarts on a PC whose signed Windows Update plan is in `enforce` mode. Restarts remain bounded to **4 requests per 24 hours** (`WU-176`), obey signed-in user notices and snoozes (`WU-73`, `WU-93`), and are refused when `windows_update.enforcement_mode` is `observe`.
- **What a compromised server can still do** (full list in [docs/spec/threat-model.md §6](spec/threat-model.md#6-what-remains) and [docs/spec/protection-floor.md §8](spec/protection-floor.md#8-what-remains)):
  - Read inventory, metrics, and stored script output, and show operators a false view in the console.
  - Stop answering, withhold alerts, updates, approvals, revocations, or newer signed key/exception lists (after 45 days without a verified installation, the PC returns updating to Windows under `WU-164`).
  - Deliver work or exceptions that an operator already signed until they expire (or apply a tenant-wide signed exception to any PC in that tenant).
  - Raise protection settings without a signature (for example moving ASR rules to `block` or removing exclusions), which may disrupt software until signed exceptions restore them.
  - Delay updates up to 14 days by moving a PC to the slowest ring (`PF-11`), or install Microsoft-offered updates outside maintenance windows when the signed update plan is `enforce` (`WU-146`).
  - Replay already-used signed statements on a managed PC that was rolled back to an earlier VM snapshot containing old local state (`PR-147`).

## 7. Lab cleanup

After capturing all reports and OS-side evidence, all three disposable Windows VMs were restored to their settled `2026-12-27` checkpoints (`scripts/lab-windows.sh reset`) and passed `scripts/lab-windows.sh check-clean` with Defender Real-Time Protection enabled. The temporary PostgreSQL 18 cluster, throwaway lab CA, throwaway root/operator keys, and staged test binaries were deleted.
