# Windows Agent Verification Matrix (`P1.6`)

Dated end-to-end verification record for `ownrmm-agent` on clean Windows lab virtual machines and GitHub Actions Windows runners (`P1.6`, `D-25`, `D-26`, `R-2`, `R-3`).

- **Date:** 2026-12-15 (lab runs completed 2026-12-16 00:10–00:19 UTC)
- **Tested revision:** `17cf475f9ae4c5c01ad0db62b9593f535b8ead09` (agent code unchanged since `4a99341`; CI run [`49665353855`](https://github.com/dunamismax/ownrmm/actions/runs/49665353855))
- **Server stack:** Real local `ownrmm-server` (`revision=17cf475f9ae4c5c01ad0db62b9593f535b8ead09`) + disposable PostgreSQL 18 cluster + TLS 1.3 reverse proxy (`agent.localhost`) + `ownrmm-cli audit verify`, using synthetic tenant `Lab Matrix Tenant` and synthetic site `Lab Matrix Site`.
- **Two binaries verified on every clean lab VM:**
  1. **CI release build (no extra features, `+crt-static`):** `ownrmm-agent.exe` from CI run `49665353855` (`x86_64-pc-windows-msvc`), `6,251,520` B, `sha256=eabc43db0ed1436761b7f73124c1a3ea8dd2d0cb6cb616406aa99aa7f7b0ddb8`. Used to verify `R-2` static CRT execution (`probe`), `R-3` Microsoft Defender scanning, release refusal of `--dev-ca` (`PR-1`, `PR-3`), protected `-TokenStdin` install (`-NoStart`), `enroll.token` DACL, service registration/recovery, and clean uninstall.
  2. **Lab `dev-ca` build (`--features dev-ca`, `+crt-static`):** `ownrmm-agent.exe` built from `4a99341` (`x86_64-pc-windows-msvc`), `6,285,312` B, `sha256=956a5224d1bd097d845b13fe65475caeebe2b8bb3671a4bdc0768d00d2105339`. Used for live TLS 1.3 enrollment, 7-section inventory delivery, live Session 0 script execution, audit verification, service-restart and real OS reboot recovery, and clean uninstall before `P1.9`'s deployed server exists.
- **Lab hygiene:** Every clean lab VM started from a compiler-free clean checkpoint (`defender_rtp=True`, no pre-existing OwnRMM service or directories) and was restored to its clean checkpoint immediately after testing and re-verified via `./scripts/lab-windows.sh check-clean`. The dedicated Windows 11 Enterprise build VM (`Q-21`) was left untouched.

---

## 1. Static C Runtime & PE Import Verification (`R-2`)

`.cargo/config.toml` pins `rustflags = ["-C", "target-feature=+crt-static"]` for both `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`, with `AWS_LC_SYS_USE_SYSTEM = "0"` and `AWS_LC_SYS_PREBUILT_NASM = "0"`.

In CI run `49665353855` (`4a99341`), all three `Agent build` matrix jobs passed `scripts/pe-machine.sh`, `scripts/pe-imports.sh --no-c-runtime`, and the `--dynamic-crt` negative fixture check:

| CI Job (Run `49665353855`) | Runner OS Image | Target Triple | Size (bytes) | `probe` (TLS 1.3) | PE Imports (`--no-c-runtime`) | `--dynamic-crt` Negative Test |
| --- | --- | --- | --- | --- | --- | --- |
| `Agent build (x86_64-pc-windows-msvc, on windows-latest)` (job `152974970620`) | Windows Server 2025 (`windows-2025-vs2026`, `20261207.335.1`) | `x86_64-pc-windows-msvc` | `6,251,520` | `ok` (native) | 13 OS DLLs, **0 CRT DLLs** | **Refused** (`vcruntime140.dll` + 9 `api-ms-win-crt-*.dll`) |
| `Agent build (aarch64-pc-windows-msvc, on windows-latest)` (job `152974970561`) | Windows Server 2025 (`windows-2025-vs2026`, `20261207.335.1`) | `aarch64-pc-windows-msvc` | `5,504,000` | `not-run` (cross-compile) | 13 OS DLLs, **0 CRT DLLs** | **Refused** (`vcruntime140.dll` + 8 `api-ms-win-crt-*.dll`) |
| `Agent build (aarch64-pc-windows-msvc, on windows-11-arm)` (job `152974970679`) | Windows 11 ARM64 (`windows-11-vs2026-arm64`, `20261207.238.1`) | `aarch64-pc-windows-msvc` | `5,552,128` | `ok` (native) | 13 OS DLLs, **0 CRT DLLs** | **Refused** (`vcruntime140.dll` + 8 `api-ms-win-crt-*.dll`) |

Exact OS DLL import set verified locally on both the CI release binary (`eabc43db...`) and the lab `dev-ca` binary (`956a5224...`) via `./scripts/pe-imports.sh --no-c-runtime`:

`advapi32.dll`, `api-ms-win-core-synch-l1-2-0.dll`, `bcryptprimitives.dll`, `crypt32.dll`, `iphlpapi.dll`, `kernel32.dll`, `netapi32.dll`, `ntdll.dll`, `ole32.dll`, `oleaut32.dll`, `tbs.dll`, `ws2_32.dll`, `wtsapi32.dll` (zero `vcruntime*.dll`, `ucrtbase.dll`, `msvcr*.dll`, `msvcp*.dll`, `concrt*.dll`, or `api-ms-win-crt-*.dll`).

CI `Rust gate (Windows)` (job `152974970538`, `windows-2025-vs2026`) also passed `cargo clippy --workspace --all-targets --locked -- -D warnings` and `cargo test --workspace --locked` (`66/66` `ownrmm-agent` tests passing).

---

## 2. Microsoft Defender Record (`R-3`)

No Defender exclusion was added on any machine (`DF-4`). Both the unsigned CI no-feature `+crt-static` release binary and the unsigned lab `dev-ca` binary were explicitly scanned with `Start-MpScan -ScanType CustomScan`, executed live as `OwnRMMAgent` (`LocalSystem`, Session 0), and checked with `Get-MpThreatDetection` before scanning, after scanning each binary, and after live script execution, reboot, and uninstall.

| Clean Lab OS | Defender RTP / AV | Engine Version | Signature Version (Updated UTC) | CI Unsigned Release Binary (`eabc43db...`) | Lab Unsigned `dev-ca` Binary (`956a5224...`) | Threats Before / After Full Run |
| --- | --- | --- | --- | --- | --- | --- |
| Windows 10 Pro `22H2` (`10.0.19045.6456`, x64) | Enabled / Enabled | `1.1.26110.10` | `1.467.9.0` (`2026-12-15T08:08:30Z`) | Intact, **0 detections** (`probe` exit 0) | Intact, **0 detections** (live service + Session 0 job) | `0` / `0` |
| Windows 10 IoT Enterprise LTSC `21H2` (`10.0.19044.7943`, x64) | Enabled / Enabled | `1.1.26110.10` | `1.467.9.0` (`2026-12-15T08:08:30Z`) | Intact, **0 detections** (`probe` exit 0) | Intact, **0 detections** (live service + Session 0 job) | `0` / `0` |
| Windows 11 Pro `26H2` (`10.0.26300.10253`, x64) | Enabled / Enabled | `1.1.26110.10` | `1.467.16.0` (`2026-12-15T19:25:16Z`) | Intact, **0 detections** (`probe` exit 0) | Intact, **0 detections** (live service + Session 0 job) | `0` / `0` |
| Windows Server 2019 Standard `1809` (`10.0.17763.9625`, x64) | Enabled / Enabled | `1.1.26110.10` | `1.467.9.0` (`2026-12-15T08:08:30Z`) | Intact, **0 detections** (`probe` exit 0) | Intact, **0 detections** (live service + Session 0 job) | `0` / `0` |

**Verdict (`R-3`):** Microsoft Defender raised **zero detections, blocks, or quarantines** against either unsigned binary on all four tested clean Windows OS images. Code-signing remains required before broad deployment (`D-22`, `P4.4`).

---

## 3. Supported OS End-to-End Matrix

All four clean lab VMs executed the same approved tenant library PowerShell script (`P1.6 Harmless Windows Diagnostic`, `interpreter=powershell`, `body_sha256=2cc06c68c498cad3f81327d7d6d1fe2ff3350a64b2c234fa915f712da3c9d481`), which reads only process identity, Session ID, PowerShell version, and `Win32_OperatingSystem` caption/version/build/architecture.

| OS Edition / Build / Arch | Build | Install & Custody | Inventory (`7/7` via Server API) | Harmless Script (Live Session 0) | Audit Record (API + `ownrmm-cli audit verify`) | Recovery (Service + Real Reboot) | Uninstall & Reset |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Windows 10 Pro `22H2`**<br>`10.0.19045.6456` x64<br>PS `5.1.19041.6456` | Pass: CI `49665353855` (`eabc43db...`, `6,251,520` B) `probe=0`, 0 CRT DLLs, `--dev-ca` refused; lab `dev-ca` (`956a5224...`, `6,285,312` B) 0 CRT DLLs | Pass: `install.ps1 -TokenStdin`, protected `enroll.token` DACL (`S-1-5-18`, `S-1-5-32-544`), wiped post-`welcome`; `keys\` protected `S-1-5-18` only; quoted `LocalSystem` `Auto` service; 0 leaks (argv/files/reg/events/server); 0 listening ports | Pass (`7/7`, all `section_sha256` matched): `4` vCPU, `8 GiB` RAM, `3` NICs, `7` pkgs, `262` svcs, `2` local admins, Win11=`no`, ESU=`absent`, SB2023=`yes`/`not_started` | Pass: `exit=0`, `144` B (`1,605` ms), `output_mismatch=false`, `sha256=419a2cd0990d...`; stdout proved `NT AUTHORITY\SYSTEM`, `session=0`, `ps=5.1.19041.6456` | Pass: tenant audit `device.enroll` (`#22`), `job.create` (`#23`, matching `body_sha256`), `job.result` (`#24`, `exit_code=0`, matching `output_sha256`); `ownrmm-cli audit verify`: `2 chains, 0 broken` (`platform=6`, `tenant=24`) | Pass: `qfailure` `RESET_PERIOD=86400` / `RESTART` 5s, 30s, 120s; `Restart-Service` reconnected; real reboot (`LastBootUpTime` advanced `2026-12-15T12:51Z` → `2026-12-16T00:11Z`) reconnected + post-reboot job `exit=0` (`tenant=26`, `0 broken`) | Pass: `uninstall.ps1` removed service, program & state dirs (incl. `keys\`), 0 procs, 0 new Defender threats; checkpoint restored & `check-clean` passed |
| **Windows 10 IoT Enterprise LTSC `21H2`**<br>`10.0.19044.7943` x64<br>PS `5.1.19041.7940` | Pass: CI `49665353855` (`eabc43db...`, `6,251,520` B) `probe=0`, 0 CRT DLLs, `--dev-ca` refused; lab `dev-ca` (`956a5224...`, `6,285,312` B) 0 CRT DLLs | Pass: `install.ps1 -TokenStdin`, protected `enroll.token` DACL (`S-1-5-18`, `S-1-5-32-544`), wiped post-`welcome`; `keys\` protected `S-1-5-18` only; quoted `LocalSystem` `Auto` service; 0 leaks; 0 listening ports | Pass (`7/7`, all `section_sha256` matched): `4` vCPU, `8 GiB` RAM, `3` NICs, `2` pkgs, `259` svcs, `2` local admins, Win11=`no`, ESU=`not_applicable`, SB2023=`yes`/`updated` | Pass: `exit=0`, `160` B (`2,552` ms), `output_mismatch=false`, `sha256=ba301ac4e997...`; stdout proved `NT AUTHORITY\SYSTEM`, `session=0`, `ps=5.1.19041.7940` | Pass: tenant audit `device.enroll` (`#28`), `job.create` (`#29`, matching `body_sha256`), `job.result` (`#30`, `exit_code=0`, matching `output_sha256`); `ownrmm-cli audit verify`: `2 chains, 0 broken` (`platform=7`, `tenant=30`) | Pass: `qfailure` `RESET_PERIOD=86400` / `RESTART` 5s, 30s, 120s; `Restart-Service` reconnected; real reboot (`LastBootUpTime` advanced `2026-12-15T20:15Z` → `2026-12-16T00:13Z`) reconnected + post-reboot job `exit=0` (`tenant=32`, `0 broken`) | Pass: `uninstall.ps1` removed service, program & state dirs (incl. `keys\`), 0 procs, 0 new Defender threats; checkpoint restored & `check-clean` passed |
| **Windows 11 Pro `26H2`**<br>`10.0.26300.10253` x64<br>PS `5.1.26100.10248` | Pass: CI `49665353855` (`eabc43db...`, `6,251,520` B) `probe=0`, 0 CRT DLLs, `--dev-ca` refused; lab `dev-ca` (`956a5224...`, `6,285,312` B) 0 CRT DLLs | Pass: `install.ps1 -TokenStdin`, protected `enroll.token` DACL (`S-1-5-18`, `S-1-5-32-544`), wiped post-`welcome`; `keys\` protected `S-1-5-18` only; quoted `LocalSystem` `Auto` service; 0 leaks; 0 listening ports | Pass (`7/7`, all `section_sha256` matched): `4` vCPU, `8 GiB` RAM, TPM `2.0`, `3` NICs, `5` pkgs, `274` svcs, `2` local admins, Win11=`not_applicable`, ESU=`not_applicable`, SB2023=`yes`/`updated` | Pass: `exit=0`, `145` B (`1,884` ms), `output_mismatch=false`, `sha256=5f7cf537a0b4...`; stdout proved `NT AUTHORITY\SYSTEM`, `session=0`, `ps=5.1.26100.10248` | Pass: tenant audit `device.enroll` (`#34`), `job.create` (`#35`, matching `body_sha256`), `job.result` (`#36`, `exit_code=0`, matching `output_sha256`); `ownrmm-cli audit verify`: `2 chains, 0 broken` (`platform=7`, `tenant=36`) | Pass: `qfailure` `RESET_PERIOD=86400` / `RESTART` 5s, 30s, 120s; `Restart-Service` reconnected; real reboot (`LastBootUpTime` advanced `2026-12-15T23:37Z` → `2026-12-16T00:15Z`) reconnected + post-reboot job `exit=0` (`tenant=38`, `0 broken`) | Pass: `uninstall.ps1` removed service, program & state dirs (incl. `keys\`), 0 procs, 0 new Defender threats; checkpoint restored & `check-clean` passed |
| **Windows Server 2019 Standard `1809`**<br>`10.0.17763.9625` x64<br>PS `5.1.17763.9623` | Pass: CI `49665353855` (`eabc43db...`, `6,251,520` B) `probe=0`, 0 CRT DLLs, `--dev-ca` refused; lab `dev-ca` (`956a5224...`, `6,285,312` B) 0 CRT DLLs | Pass: `install.ps1 -TokenStdin`, protected `enroll.token` DACL (`S-1-5-18`, `S-1-5-32-544`), wiped post-`welcome`; `keys\` protected `S-1-5-18` only; quoted `LocalSystem` `Auto` service; 0 leaks; 0 listening ports | Pass (`7/7`, all `section_sha256` matched): `4` vCPU, `2.3 GiB` RAM, `3` NICs, `2` pkgs, `209` svcs, `1` local admin, Win11=`not_applicable`, ESU=`not_applicable`, SB2023=`yes`/`not_started` | Pass: `exit=0`, `158` B (`885` ms), `output_mismatch=false`, `sha256=7297776d92b8...`; stdout proved `NT AUTHORITY\SYSTEM`, `session=0`, `ps=5.1.17763.9623` | Pass: tenant audit `device.enroll` (`#40`), `job.create` (`#41`, matching `body_sha256`), `job.result` (`#42`, `exit_code=0`, matching `output_sha256`); `ownrmm-cli audit verify`: `2 chains, 0 broken` (`platform=8`, `tenant=42`) | Pass: `qfailure` `RESET_PERIOD=86400` / `RESTART` 5s, 30s, 120s; `Restart-Service` reconnected; real reboot (`LastBootUpTime` advanced `2026-12-15T23:15Z` → `2026-12-16T00:18Z`) reconnected + post-reboot job `exit=0` (`tenant=44`, `0 broken`) | Pass: `uninstall.ps1` removed service, program & state dirs (incl. `keys\`), 0 procs, 0 new Defender threats; checkpoint restored & `check-clean` passed |
| **Windows Server 2025 (CI `windows-latest`)**<br>`windows-2025-vs2026` x64 | Pass: CI `49665353855` job `152974970620` (`6,251,520` B, `probe=ok`, 0 CRT DLLs, `--dynamic-crt` refused) | Automated suite: `Rust gate (Windows)` job `152974970538` (`66/66` `ownrmm-agent` tests incl. SCM/custody, script runner, DPAPI, inventory) | Automated suite: 7-section Windows collector + delivery tests pass | Automated suite: Session/Job Object/timeout/env-param runner tests pass | Automated suite: `ownrmm-db`/`ownrmm-server` audit hash-chain tests pass | Automated suite: wake-ping & reconnect tests pass (no reboot on CI runner) | Ephemeral CI runner; full lab VM lifecycle not yet run (see §4) |
| **Windows 11 ARM64 (CI `windows-11-arm`)**<br>`windows-11-vs2026-arm64` aarch64 | Pass: CI `49665353855` job `152974970679` (`5,552,128` B, `probe=ok`, 0 CRT DLLs, `--dynamic-crt` refused) | Not run on CI `windows-11-arm` (build + `probe` + PE check only) | Not run on ARM64 hardware | Not run on ARM64 hardware | Not run on ARM64 hardware | Not run on ARM64 hardware | ARM64 stays unsupported until verified on real hardware (`D-26`; see §4) |

Final `ownrmm-cli audit verify` after all four clean lab VMs completed (including post-reboot jobs):

- `platform`: `8` entries, head `2e90a291791c9d678bd01351cde5607eda2bc31448d6cc40d9799714d9b62a70` (`ok`)
- `tenant` (`Lab Matrix Tenant`): `44` entries, head `a79c109a4508488fc9a37bd59eb7d56e4c76d17d8a75b5239b624c7af0c7f74c` (`ok`)
- Summary: `2 chains, 0 broken`

---

## 4. Untested Variants & Remaining Items

Per `D-25`, `D-26`, and `BUILD.md` (`P1.6` / `P1.6h`), the following variants and hardware checks were **not** tested in this matrix and remain explicitly open:

1. **Native-hardware Windows ACPI sleep and hibernate reconnect (`P1.6h` criterion 2):** Hyper-V guest firmware on the four clean lab VMs reports S0/S1/S2/S3/Hibernate/Hybrid Sleep/Fast Startup unsupported via `powercfg /a` (Hyper-V `Save-VM`/`Start-VM` suspend-resume and automated `PR-64`/`PR-146` wake-ping reconnect tests passed under `P1.6h`). Requires a physical Windows machine.
2. **Windows 10 version 1809 client:** Oldest supported client floor under `D-26`. Windows Server 2019 (`1809`, build `17763`) is a separate operating system and does not stand in for a Windows 10 `1809` client (`BUILD.md`).
3. **Windows Server 2022 and Windows Server 2025 clean lab VMs:** CI exercises Windows Server 2025 (`windows-latest`), but full disposable lab VM lifecycle runs (install/enroll/inventory/script/audit/reboot/uninstall) have so far run on Windows Server 2019 Standard only.
4. **Windows ARM64 real hardware (`aarch64-pc-windows-msvc`):** CI builds, runs `probe`, and passes PE/CRT import checks on `windows-11-arm`, but ARM64 remains unsupported until full lifecycle testing runs on real ARM64 hardware (`D-26`).

---

## 5. Defender Alert & Notification Delivery Lab Record (`P2.6e`)

Dated end-to-end verification of `DF-41` ownership/authority-change notifications and high-severity Defender exclusion alerts (`P2.6e` Session 8, `DF-34`, `DF-39`–`DF-41`, `DF-56`, `DF-62`, `AL-14`, `AL-22`–`AL-41`, `R-3`).

- **Date:** 2026-12-21
- **Tested agent binary:** CI no-feature `+crt-static` release `ownrmm-agent.exe` from passing CI run [`50915580816`](https://github.com/dunamismax/ownrmm/actions/runs/50915580816) (`f505ac5`, `x86_64-pc-windows-msvc`, `8,592,384` B, `sha256=1c7729db6ea381455dd18e92bb42184c6741fea8489af11be3f00f8347ec421b`). Zero Defender exclusions added for the agent (`DF-4`); explicitly scanned with `Start-MpScan -ScanType CustomScan` with `0` detections before, after scan, and after all cycles (`R-3`).
- **Server, channels, and console:** Real `ownrmm-server` + disposable PostgreSQL 18 + real WebSocket `policy.report` ingestion (`p2_6e_verify_verbatim_windows_defender_alerts_and_deliveries_against_real_server`) + three configured tenant routes routed strictly to test-controlled local TLS 1.3 / STARTTLS receivers (HMAC-SHA256 signed `v: 1` JSON webhook at `min_severity=warning`, bearer-authenticated `ntfy` at `min_severity=high`, and `AUTH PLAIN` STARTTLS `smtp` on port `587` at `min_severity=warning`) + live headless Chromium console check against `web/build` under strict CSP (`page_errors=0`, `console_errors=0`, `external_requests=0`).

| Clean Lab OS / Build / Arch | Defender RTP / TP / Signatures | Session 0 `SYSTEM` Cycles (`verify-defender-integration`) | `DF-41` (`defender_managed_elsewhere`, `warning`) | Exclusions (`defender_unauthorized_exclusion`, `high`) | TLS Deliveries Verified (API + Receivers) | Checkpoint Reset (`check-clean`) |
| --- | --- | --- | --- | --- | --- | --- |
| **Windows 11 Pro `26H2`**<br>`10.0.26300.10253` x64 | RTP `True`, TP `True` (`Signatures`), eng `1.1.26110.10`, sig `1.467.113.0`, threats `0/0/0` | `6/6` cycles (`running_as_system=true`, `session_id=0`, `0` write errors) | Opened (`network_protection=group_policy`, `0` writes), repeat (`occurrences=2`, `0` dup events/sends), `AuthorityChanged` #1 (`+pua_protection=group_policy`), `AuthorityChanged` #2 (`behavior_monitoring=tamper_protection`), `Recovered` (`4` events) | Allowlisted `C:\OwnRMM-Lab-Allowed-Path` clean (`0` alerts); unlisted path + process opened `2` independent `high` alerts and recovered cleanly (`0` dup sends on repeat) | `8` webhook (tickets opened/updated/closed), `4` `ntfy` (`high` exclusions only, `0` `warning`), `8` STARTTLS SMTP (threaded `In-Reply-To`/`References`) | Restored clean checkpoint; `check-clean` passed (`defender_rtp=True`, `svc/prog/state=False`) |
| **Windows 10 IoT Enterprise LTSC `21H2`**<br>`10.0.19044.7943` x64 | RTP `True`, TP `True` (`Signatures`), eng `1.1.26110.10`, sig `1.467.102.0`, threats `0/0/0` | `6/6` cycles (`running_as_system=true`, `session_id=0`, `0` write errors) | Opened (`network_protection=group_policy`, `0` writes), repeat (`occurrences=2`, `0` dup events/sends), `AuthorityChanged` #1 (`+pua_protection=group_policy`), `AuthorityChanged` #2 (`behavior_monitoring=tamper_protection`), `Recovered` (`4` events) | Allowlisted `C:\OwnRMM-Lab-Allowed-Path` clean (`0` alerts); unlisted path + process opened `2` independent `high` alerts and recovered cleanly | `8` webhook, `4` `ntfy` (`high` only), `8` STARTTLS SMTP (threaded) | Restored clean checkpoint; `check-clean` passed (`defender_rtp=True`, `svc/prog/state=False`) |
| **Windows Server 2019 Standard `1809`**<br>`10.0.17763.9625` x64 | RTP `True`, TP `False` (`N/A`), eng `1.1.26110.10`, sig `1.467.110.0`, threats `0/0/0` | `5/5` cycles (`running_as_system=true`, `session_id=0`, `0` write errors; `server_primary_antivirus=defender`) | Opened (`pua_protection=group_policy`, `0` writes), repeat (`occurrences=2`, `0` dup events/sends), `AuthorityChanged` (`+cloud_protection=group_policy`), `Recovered` (`3` events) | Allowlisted `C:\OwnRMM-Lab-Allowed-Path` clean (`0` alerts); unlisted path + process opened `2` independent `high` alerts and recovered cleanly | `7` webhook, `4` `ntfy` (`high` only), `7` STARTTLS SMTP (threaded) | Restored clean checkpoint; `check-clean` passed (`defender_rtp=True`, `svc/prog/state=False`) |

**Totals:** `3` clean Windows OS families, `9` Defender incidents (`3` `defender_managed_elsewhere` `warning`, `6` `defender_unauthorized_exclusion` `high`), `58` delivered TLS notifications (`23` signed `v: 1` webhooks, `12` `high`-only `ntfy` pushes, `23` STARTTLS SMTP emails), `0` failed deliveries, `0` secret leaks across API/UI/logs, and all `9` incidents + `Authority changed` timelines + `Delivered` delivery records + `3` healthy notification routes verified in live Chromium `/alerts`.

---

## 6. Agent Uninstall Reporting & Remote Removal Lab Record (`P2.6f`)

Dated end-to-end verification of local authenticated uninstall reporting, remote step-up uninstall with detached Session 0 cleanup, missing-receipt and sudden-power-loss `Offline` separation, unauthenticated rejection, confirmed uninstall history, and `agent_removed` alerting (`P2.6f` Session 5, `PR-182`–`PR-186`, `MT-139`–`MT-142`, `AL-17`, `AL-42`, `R-2`, `R-3`).

- **Date:** 2026-12-21 (completed 2026-12-22 02:33 UTC)
- **Two `+crt-static` x64 binaries verified (`0` CRT DLLs via `scripts/pe-imports.sh --no-c-runtime`, exact 14 OS DLLs):**
  1. **CI no-feature `+crt-static` release binary:** from passing CI run [`50947068749`](https://github.com/dunamismax/ownrmm/actions/runs/50947068749) (`ce9f8e3`, `8,741,376` B, `sha256=7ed4ef712d73350fe0bf332a6f53df0906ac9a63b0ba08c5b80190e94478eacb`). Verified on all three clean lab VMs with zero Defender exclusions (`DF-4`): `Start-MpScan -ScanType CustomScan` (`0` detections before/after/post-run, `R-3`), `probe` exit `0` (`R-2`), `--dev-ca` refused (`PR-3`), and `-NoStart` install + `uninstall.ps1` clean removal (`report={"status":"not_enrolled"}`, `svc=False`, `prog=False`, `state=False`, `procs=0`).
  2. **Lab `+crt-static` `--features dev-ca` binary:** `8,950,784` B (`sha256=4dc7fa9d7082134646ff8f7f26ad05b1f398ee638b7aaf311bee1f15aaae24e1`, containing the `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_UNICODE_ENVIRONMENT` detached Session 0 cleanup fix discovered during the first Windows 10 run, where `CREATE_NO_WINDOW | DETACHED_PROCESS` caused Windows PowerShell 5.1's ConsoleHost to exit `0` without running `cleanup.ps1`). Verified with `Start-MpScan` (`0` detections on all three VMs) against real local `ownrmm-server` + disposable PostgreSQL 18 + TLS 1.3 reverse proxy (`agent.localhost`) + `web/build` console.
- **Unauthenticated rejection (`PR-182.3`):** `POST /v1/agent/uninstall` returned `404`; pre-auth WebSocket `agent.uninstall_report` closed with `4400`; `0` history rows and `0` `agent_removed` alerts written.

| Clean Lab OS / Build / Arch | Defender RTP / Signatures (`R-3`) | Local Uninstall (`installer/windows/uninstall.ps1`) | Remote Step-Up Uninstall (`POST .../uninstall`) | Missing Receipt / Sudden Power Loss (`AL-17`) | Checkpoint Reset (`check-clean`) |
| --- | --- | --- | --- | --- | --- |
| **Windows 10 IoT Enterprise LTSC `21H2`**<br>`10.0.19044.7943` x64, PS `5.1.19041.7940` | RTP `True`, AV `True`, eng `1.1.26110.10`, sig `1.467.113.0`, threats `0/0/0` (both binaries) | Pass: `ack_status=accepted`, `status=confirmed`, `actor=windows_account` + real `S-1-5-21-*` SID, `high` `"Agent removed locally"` alert, `409 device_agent_removed` on job create & `409 device_already_removed` on repeat; `svc/prog/state=False`, `0` procs, `0` token leaks | Pass: `dispatched=true`, `agent_supports_uninstall=true`, `source=remote_operator`, `mechanism=service_command`, operator attribution, `warning` `"Agent removed by operator"` alert; detached Session 0 cleanup removed service, `Program Files\OwnRMM`, `ProgramData\OwnRMM`, `keys\`, and `cleanup.ps1` (`0` procs, `0` leaks) | Pass (sudden power loss via Hyper-V hard turn-off): `connected=false`, `agent_removed_ms=null`, `0` history rows, `0` `agent_removed` alerts (stayed `Offline`) | Restored clean checkpoint; `check-clean` passed (`defender_rtp=True`, `svc/prog/state=False`) |
| **Windows 11 Pro `26H2`**<br>`10.0.26300.10253` x64, PS `5.1.26100.10248` | RTP `True`, AV `True`, eng `1.1.26110.10`, sig `1.467.113.0`, threats `0/0/0` (both binaries) | Pass: `ack_status=accepted`, `status=confirmed`, `actor=windows_account` + real SID, `high` alert, `409` guards; `svc/prog/state=False`, `0` procs, `0` leaks | Pass: `dispatched=true`, `remote_operator` / `service_command`, operator attribution, `warning` alert; detached Session 0 cleanup removed service/program/state/keys cleanly (`0` procs, `0` leaks) | Pass (offline local uninstall, server unreachable): `uninstall.ps1 -ReceiptTimeoutMs 3000` exited `0` in `3,870` ms (`status=missing_receipt`), clean local removal; server kept `agent_removed_ms=null`, `0` history, `0` `agent_removed` alerts (stayed `Offline`) | Restored clean checkpoint; `check-clean` passed (`defender_rtp=True`, `svc/prog/state=False`) |
| **Windows Server 2019 Standard `1809`**<br>`10.0.17763.9625` x64, PS `5.1.17763.9623` | RTP `True`, AV `True`, eng `1.1.26110.10`, sig `1.467.113.0`, threats `0/0/0` (both binaries) | Pass: `ack_status=accepted`, `status=confirmed`, `actor=windows_account` + real SID, `high` alert, `409` guards; `svc/prog/state=False`, `0` procs, `0` leaks | Pass: `dispatched=true`, `remote_operator` / `service_command`, operator attribution, `warning` alert; detached Session 0 cleanup removed service/program/state/keys cleanly (`0` procs, `0` leaks) | Pass (offline local uninstall, server unreachable): `uninstall.ps1 -ReceiptTimeoutMs 3000` exited `0` in `2,961` ms (`status=missing_receipt`), clean local removal; server kept `agent_removed_ms=null`, `0` history, `0` `agent_removed` alerts (stayed `Offline`) | Restored clean checkpoint; `check-clean` passed (`defender_rtp=True`, `svc/prog/state=False`) |

**Totals & console/audit verification:** `3` clean Windows OS families, `9` real enrollments (`6` confirmed `Agent removed` = `3` local + `3` remote_operator; `3` unconfirmed `Offline` = `2` missing receipt + `1` hard power-off), `6` confirmed uninstall history records, `6` `agent_removed` alerts (`3` `high` local + `3` `warning` remote), `0` Defender detections (`R-3`), `0` secret/token leaks, `ownrmm-cli audit verify` `2 chains, 0 broken` (`platform=3`, `tenant=21`), and live headless Chromium verification against `web/build` under strict CSP confirming `6` `Agent removed` vs `3` `Offline` badges on `/devices`, `6` confirmed rows in the `Uninstall history` tab, and `6` `agent_removed` incidents on `/alerts` (`page_errors=0`, `console_errors=0`, `external_requests=0`).

## 7. Unapproved Remote-Access Detection Lab Record (`P2.6`)

Dated end-to-end verification of the `unapproved_remote_access` monitor: each evidence source on its own, and RustDesk on the tenant's own relay against a mismatched or unknown one (`P2.6` Session 5, `PR-187`–`PR-190`, `MT-143`–`MT-145`, `AL-43`, `AL-44`, `D-19`).

- **Date:** 2026-12-22 (05:10–05:51 UTC)
- **Evidence was stand-ins, not the products.** Installed software was an uninstall registry key with the product's display name, a service was a registered service that was never started, and a process was Windows' own `PING.EXE` copied under the product's file name. The agent read them through the same Windows interfaces as the real thing. RustDesk's configuration was a `RustDesk2.toml` written by hand in the `LocalService` profile. **No RustDesk service was installed or run.** One file did come from the real product: the Windows 11 checkpoint holds a user profile's `RustDesk2.toml` left by a portable RustDesk run on 2026-12-15.
- **Two `+crt-static` x64 binaries** (`0` CRT DLLs, `scripts/pe-imports.sh --no-c-runtime`), scanned on all three machines with no Defender exclusion: `0` detections.
  1. **CI no-feature build** from run [`50979620805`](https://github.com/dunamismax/ownrmm/actions/runs/50979620805) (`ebbc365`), `8,850,944` B, `sha256=b11a72f57058c1e2fc0646ac205b3615ba4868b19f0efd11bde79aa40245873a`: `probe` exit `0`, `--dev-ca` refused as an unknown option (the lab build accepts it).
  2. **Lab `--features dev-ca` build** of the same agent code, `9,059,840` B, `sha256=fd8687b608f8f07cadc383790b02dee6558e375408adb7da1e2a88778d2af4ed`: used for every scenario below, against a real local `ownrmm-server`, PostgreSQL 18 and a TLS 1.3 proxy, with one tenant per machine.
- **When the agent looks:** running processes and RustDesk's configuration at start and every 60 s; installed software and services at enrollment and then every 15 minutes.

| Check | Windows 10 IoT Enterprise LTSC `21H2` (`10.0.19044.7943`) | Windows 11 Pro `26H2` (`10.0.26300.10253`) | Windows Server 2019 Standard `1809` (`10.0.17763.9625`) |
| --- | --- | --- | --- |
| Clean device | No alert | No alert | No alert |
| **Running process only** (`anydesk.exe`) | `high` alert after 55 s; resolved 55 s after removal | `high` alert after 52 s; resolved after 55 s | `high` alert after 57 s; resolved after 54 s |
| **Installed software only** (TeamViewer, present at enrollment) | `high` alert at enrollment; resolved by the next collection (14.9 min) | `high` alert at enrollment; resolved by the next collection | `high` alert at enrollment; resolved by the next collection (14.9 min) |
| **Service only** (`ScreenConnect Client (lab)`, added while running) | `high` alert at the next collection (15.0 min) | `high` alert at the next collection (15.0 min) | `high` alert at the next collection (15.0 min) |
| RustDesk in all three sources, on the tenant's relay, not on the allowlist | `trusted_match`, no alert | `trusted_match`, no alert | `trusted_match`, no alert |
| Relay host changed | `host_mismatch`, `high` alert after 53 s | `host_mismatch`, `high` alert after 54 s | `host_mismatch`, `high` alert after 53 s |
| Relay key, then port changed (agent restarted) | `key_mismatch`, `port_mismatch`; alert stays open | The same | The same |
| No configuration file | `relay_unknown`; alert stays open | The same | The same |
| Tenant's host without a key | `relay_unknown` (`unconfigured`), `high` alert at enrollment | `relay_unknown` (`unconfigured`); alert stays open | `relay_unknown` (`unconfigured`), `high` alert at enrollment |
| Back on the tenant's relay | Resolved | Resolved | Resolved |

In each single-source check the machine's own state was read first (`software=1 services=0 processes=0`, and so on), and the alert named that one source and product and nothing else.

**A leftover profile blocks trust, as `PR-190.5` intends (Windows 11).** The real product's file, on RustDesk's public servers, read as `unconfigured`. With the service's file on the tenant's relay beside it, the two disagreed: `ambiguous`, `relay_unknown`, and a `high` alert after 54 s. With the leftover file renamed, the relay was trusted and the alert resolved after 59 s. Expect this on machines where someone once ran the portable RustDesk.

**Console and audit:** headless Chromium on `/alerts` and the device pages showed each product, its evidence source and the relay verdict, with no console errors. It also showed `RustDesk: Not installed` on a machine that had RustDesk but no configuration file; the label now reads `No configuration file`. `ownrmm-cli audit verify`: `4 chains, 0 broken`. All three machines were restored to their clean checkpoints and passed `check-clean` with Defender real-time protection on.

---

## 5. Reachable after a reboot with nobody signed in (`P1.15`, `Q-117`)

Recorded 2026-12-22. Tailscale's unattended mode was turned on with `tailscale set --unattended=true` and read back with `tailscale get unattended` (`true`) on all five lab VMs. Each was then restarted from inside Windows. The time runs from the restart command to the first SSH answer on the VM's tailnet address. After every restart the boot time was new, `quser` listed no user and no `explorer.exe` ran.

| VM | Build | Tailscale | SSH back after the first restart | SSH back after a restart from the new checkpoint | New clean checkpoint |
| --- | --- | --- | --- | --- | --- |
| Windows 10 Pro `22H2` | `19045.6456` | `1.106.4` | 55 s | 41 s | Restored, `check-clean` passed |
| Windows 10 IoT Enterprise LTSC `21H2` | `19044.7943` | `1.106.4` | 25 s | 39 s | Restored, `check-clean` passed |
| Windows Server 2019 Standard `1809` | `17763.9625` | `1.106.5` | 26 s | 25 s | Restored, `check-clean` passed |
| Windows 11 Pro `26H2` | `26300.10253` | `1.106.5` | 34 s | 32 s | Restored, `check-clean` passed |
| Windows 11 IoT Enterprise LTSC `24H2` (build VM) | `26100.10253` | `1.106.4` | 26 s | Not applicable | None: it keeps its tools, cache and recovery checkpoint |

- **The fault, seen before the change:** the Windows 10 Pro VM had restarted on 21 December and stood at its sign-in screen. Its Tailscale service was running, but in the state `NoState`, and the VM was off the tailnet. Turning the setting on through the Hyper-V host brought it back with no sign-in.
- **Tailscale's state in a restored checkpoint:** every restore of a checkpoint from 15 December, and of the new ones, came back on the tailnet with the same address and no new sign-in. Key expiry is off for all five machines, so the restored key had not expired. A key that is replaced or revoked after a checkpoint was taken was not tested.
- **Not tested:** a restart of the Hyper-V host, and whether the setting survives an update of Tailscale (automatic updates are on).

---

## 8. Scanning for updates and reporting them (`P3.1b`)

Recorded 2026-12-22. What the machines answered about Windows Update itself is in [patching.md, section 16](spec/patching.md#16-what-microsofts-documentation-does-not-settle). This is what the agent did.

- **Builds.** Two `x86_64-pc-windows-msvc` release builds with `--features dev-ca`, made on the build VM from the sources of this step. The second differs in four numbers of `PatchTiming::default` only, so that a run takes minutes and not a day: a scan every 3 minutes, a look every 20 seconds, a first wait of at most 15 seconds and a report every 5 seconds at most. No such build is in the repository.
- **One scan with `ownrmm-agent observe-updates`, as `SYSTEM`,** on all five VMs, with the settings of Windows Update read before and after each scan. They were identical every time.

| Case | Machine | Attempt | Source, manager | Snapshot |
| --- | --- | --- | --- | --- |
| Nothing special | Windows 10 LTSC `21H2`, Windows 11 LTSC `24H2` | `succeeded` in 4.6 and 6.6 s | `windows_update`, `none` | Complete, 1 update |
| Opted in to Microsoft Update (by hand) | Windows 11 Pro `26H2` | `succeeded` | `microsoft_update`, `none` | Complete, 1 update |
| Unmanaged server | Windows Server 2019 | `succeeded` | `windows_update`, `source_only` (`AUOptions` 3, as installed) | Complete, 1 update |
| A restart is pending | Windows 10 Pro `22H2` | `incomplete`, `0x00240005` | `windows_update`, `none` | `restart`; 2 updates, one of them `KB5071959`, downloaded |
| WSUS policy written, not yet read by Windows | Windows 10 LTSC | `succeeded` | `unknown`, `elsewhere` | Complete, no release evidence |
| WSUS server unreachable | Windows 10 LTSC | `failed`, `0x80240438` | `wsus`, `elsewhere` | None |
| One dead source of two | Windows 11 Pro | `failed`, `0x80240438` | `other`, `elsewhere` | None |
| A deferral policy | Windows 11 Pro | `succeeded` | `microsoft_update`, `elsewhere` | Complete |
| Paused in Settings, then not | Windows 10 Pro | `incomplete` | `windows_update`, `none` | `paused` and `restart`, then `restart` |
| Update service disabled | Windows Server 2019 | `failed`, `0x80070422` | `unknown`, `source_only` | None; `control` is `held`, `wua_unavailable` |

- **The service against a real server.** The second build was installed with `install.ps1` on the four disposable VMs and reported to an `ownrmm-server` with PostgreSQL 18 behind a TLS 1.3 proxy. Each row of `device_patch_reports` was read from the database.

| Machine | What was done to it | What the server held afterwards |
| --- | --- | --- |
| Windows 10 LTSC | After a good scan, a policy that names a WSUS server which does not exist | `source` was `wsus` after the next look. The next scan `failed` with `0x80240438`. The good list and its first receipt stayed, through three more reports |
| Windows 11 Pro | After a good scan, its network adapter was disconnected at the Hyper-V host for four minutes | Nothing while it was offline. After it came back, the attempt that had `failed` meanwhile, with its own time, and the old list with its first receipt. The next scan succeeded and replaced both |
| Windows 10 Pro | It waited for a restart and was restarted by hand | Before: `restart` `pending`, list incomplete. Afterwards: `none`, a complete list, and `KB5071959` no longer offered, because Windows had installed it |
| Windows Server 2019 | WSUS was installed on it, with nothing approved, and it was made its own client | `succeeded`, source `wsus`, a complete list with no update: an empty scan |

- **Footprint** while scanning every 3 minutes: 15.4 and 18.9 MB of working set, 0.3 and 0.4 s of processor time after about four minutes.
- **Cancelling** a running search on the build VM ended it with result code 5, and the next search worked.
- **The native test suite** was run as `SYSTEM`: 94 passed and 2 failed, because both make a "standard user" from their own token, which cannot be done from `SYSTEM`. Over SSH seven others fail instead, because nobody is signed in and DPAPI has no key for the logon. CI's runner has neither limit.
- **Not seen:** a feature update on offer, one update in two revisions, a real MDM enrolment, and the Configuration Manager client.
- The four disposable VMs were restored to their newest clean checkpoint and passed `check-clean`.

---

## 9. Downloading and installing updates (`P3.1c`)

Recorded 2026-12-22. What the machines answered about Windows itself is in [patching.md, section 16](spec/patching.md#16-what-microsofts-documentation-does-not-settle). This is what the agent did.

- **Builds.** `x86_64-pc-windows-msvc` release builds made on the build VM. The *plain* one, without a feature, is what ships: `scripts/agent-cannot-install.sh` found none of the calls that download or install in it, and refused the lab build, which has all of them. The *lab* one has `--features dev-ca,lab-install` and, in the sources sent to the VM only, a scan every 3 minutes, a look every 20 seconds, a report every 5 seconds at most and 1 minute in place of the 15 minutes of `WU-36` and `WU-45`.
- **How an update came to be on offer.** The machines were up to date. The .NET cumulative update (`KB5139772`, `KB5139806`), and on Windows 11 the cumulative update of Windows (`KB5143899`), were removed by hand and the VM restarted. The agent was then told what to install by `lab-install.json`. Every restart was made by hand.
- **The service against a real server.** The lab build was installed with `install.ps1` and reported to an `ownrmm-server` with PostgreSQL 18 behind a TLS 1.3 proxy. Each outcome was read from `device_patch_outcomes`.

| Case | Machine | What happened |
| --- | --- | --- |
| No permission | All three | It scanned and reported `observe`. With an update on offer and downloaded, it did nothing. An order file without the agent's own protected ACL was refused |
| A good install | Windows Server 2019 | Started, `installed_unverified` 17 s later, `verified` by the agent's own search 5 s after that. Windows' package list and update history agreed, with `OwnRMM` as the client |
| Download, then install | Windows 10 LTSC | `downloaded` after 4 s, then `installed_unverified`, then `verified` |
| The service killed 6 s into an install | Windows Server 2019 | The next process found `IsBusy` true and reported `unknown`. Windows finished 2 s later. The next search, with the restart warning, made it `restart_pending` with the cause `ownrmm`. After a restart: `verified` |
| Power cut 3 s into an install | Windows Server 2019 | After the boot: `not_installed`, which Windows' package list confirmed. Not tried again in that window. The boot key was gone |
| A failed install | Windows 10 LTSC | Its content had been deleted, and Windows still called it downloaded. `failed` with `0x80246010`. This changed the rule (`WU-118`) |
| Windows busy with somebody else's install | Windows Server 2019 | `blocked` was `busy`, nothing started. Afterwards it found that the update waited for a restart, scanned, and left it alone |
| A restart due, not ours | Windows 10 LTSC | Reported as `pending` with the cause `other`. The update was not installed again |
| Content deleted by hand, on each version | All three | Windows called it downloaded, and the install failed with `0x80246010` within 2 s on Windows 10, Windows 11 and Server 2019 alike |
| A metered connection | Windows 10 LTSC | `blocked` was `metered` and nothing was downloaded. After the mark was removed the download started |
| Too little room | Windows Server 2019 | With a minimum above the 55 GB that were free: attention `low_disk`, nothing started |
| Too little of the window left | Windows Server 2019 | With 20 minutes left: `no_window` |
| The update service stopped during a scan | Windows 11 Pro | `failed`, `0x8024001e` |

| The cumulative update of Windows itself | Windows 11 Pro `26H2` | Its content had been deleted, so the first install failed with `0x80246010`, and the agent downloaded it again by itself. The connection was marked as metered during that download: it was cancelled (`5`, `0x8024000b`), recorded as `not_started`, and followed by a scan. With the mark gone: downloaded in 94 s, installed in 2 minutes, `restart_pending`, and after a restart `verified`, with the build at `26300.10253` |
| A success that was none | Windows 11 Pro | Three times Windows returned 2 with a restart required after 0.5 to 3 s. After the restart the agent recorded `not_installed`, and the package list and the build number agreed |
| The service killed 30 s into the cumulative update | Windows 11 Pro | `IsBusy` said false for other processes throughout, so the next process of the agent could only search. It reported `unknown`, then `restart_pending` once its search had found the update, then `verified` after a restart, with the build at `26300.10253`. An earlier version of the agent had trusted `IsBusy` (`WU-31`). Done twice, the second time with the final program: `restart_pending` 2 minutes after the kill, while the machine was cut off from the server |
| No permission taken from anywhere else | Windows 10 LTSC, Windows 11 Pro | After `lab-install.json` was removed, `control` was `observe` again with the next report |

- **Item 1, watched:** no restart was planned by Windows after any install through this interface, with `AUOptions` 2 and without ([patching.md, section 16, item 1](spec/patching.md#16-what-microsofts-documentation-does-not-settle)).
- **Seen on real Windows:** an HRESULT for an update, a busy Windows, a pending restart (ours and not ours), low disk space, a metered pause, a cancelled download, content that was gone, a late end after the agent had been killed.
- **Only with the simulated driver:** several updates in one download of which some fail, licence terms, an update that asks the user, a completion after the limit of 3 or 6 hours, a journal that cannot be written, and an outcome that the server refuses. No update on offer had open licence terms or could ask for input.
- **Found by the lab and changed in the rules or the code:** `WU-20`, `WU-31`, `WU-33`, `WU-36`, `WU-45`, `WU-118`. On Windows Server 2019 the agent first took "class not registered" for an unknown cost and downloaded nothing. A verified install had counted as one of three failures, and an install that the agent did not live to see had not used up its window.
- **Native tests** on the build VM: as `SYSTEM`, `wu_117_work_is_prepared_and_given_up_without_starting_anything` passed. The whole suite over SSH had the same seven failures as in section 8, for the same reason.
- The four disposable VMs were restored to their newest clean checkpoint and passed `check-clean`. No update was installed on the build VM.

---

## 10. Restarts in the middle, rollbacks, and what somebody else installed (`P3.1`)

Recorded 2026-12-22 and 2026-12-23 (UTC). What the machines answered about Windows itself is in [patching.md, section 16](spec/patching.md#16-what-microsofts-documentation-does-not-settle). This is what the agent did.

- **Builds.** Three `x86_64-pc-windows-msvc` release builds made on the build VM. The *plain* one is what ships. The *lab* one has `--features dev-ca,lab-install`. The *observing* one has `--features dev-ca` alone, so it can reach a test server and has no way to install. `scripts/agent-cannot-install.sh` passed the plain and the observing one and refused the lab one. The last two had the short intervals of section 9 and, in place of the 30 minutes of `WU-34`, 2 minutes. No such build is in the repository.
- **Set-up** as in section 9: the updates were removed by hand so that they were on offer again, Windows' own installing was held by policy (`AUOptions` 2) while the agent installed, every restart and power cut was made by hand, and each outcome was read from `device_patch_outcomes` of a real `ownrmm-server` with PostgreSQL 18 behind a TLS 1.3 proxy.
- **How a rollback was brought about.** After the agent's install, one file that Windows' own list for the next boot (`pending.xml`) names was deleted by hand. At the boot Windows could not finish the update, took it back and restarted once more, all by itself.

| Case | Machine | What happened |
| --- | --- | --- |
| An ordinary restart in the middle of a long install | Windows 11 Pro `26H2` | 45 s into the cumulative update of Windows (`KB5143899`), which the restart broke off. The next process reported `unknown`, and `not_installed` once the scan after the waiting time had looked. The build was still 26300.10251. It was not tried again in that window |
| The same in a short install | Windows 10 LTSC `21H2` | 5 s into the .NET update (`KB5139806`). Windows held the restart until the install had ended, and the agent still heard its result. After the boot: `installed_unverified`, then `verified` |
| Power cut in the middle of an install | Windows 10 Pro `22H2`, 45 s into the cumulative update (`KB5071959`); Windows 11 Pro, 60 s into its cumulative update; Windows 10 LTSC, 5 s into the .NET update | On each `unknown`, then `not_installed`. Builds and package lists agreed |
| An install that Windows took back by itself | Windows 10 Pro (twice) and Windows 11 Pro, the cumulative update | The agent's install had ended with 2 and `restart_pending`. After the boot Windows' log had `failed to be changed to the Installed state`, `0x80070002`, and TrustedInstaller restarted the machine once more. The outcome was `installed_unverified` through both boots, then `not_installed`. It was never called installed |
| A success that was none | Windows 10 Pro | After Windows had taken an update back, the next install returned 2 with a restart required within 5 s. After the restart: `not_installed` |
| The same update, installed whole | Windows 11 Pro | `restart_pending`, `installed_unverified` after the boot, then `verified`, with the build at 26300.10253 |
| Somebody else installs an update, and an agent that cannot install watches | Windows Server 2019 (twice), Windows 10 LTSC | Another client installed the .NET update. While the restart was due, the cause was `other` and there was no outcome. After the boot the update was gone from the offer: one outcome `observed`, `verified`, without a licence or an error |
| Defender updates itself | Windows 10 LTSC | A definition update (`KB2267602`) that a scan had offered: `observed`, `verified` |

- **What Windows says just after a boot.** On Windows 10 Pro its own marks for a restart that is due were gone 15 s after the boot, and one second later it restarted by itself to take the update back. A search in that time ended with an error. After the last boot of each case the first searches ended with code 2 and no warning while the servicing processes were still at work ([patching.md, section 16, item 17](spec/patching.md#16-what-microsofts-documentation-does-not-settle)). The code of `P3.1c` would have made the first such answer final. This is why `WU-34` waits. That a search calls an update settled and Windows then takes it back was not seen: on these machines the time between the two boots was too short for a search.
- **Batch and update.** Four installs that Windows had called a success ended as `not_installed` after the boot, and none of them was ever `verified`. The result of the operation was 2 each time.
- **Which build ran what.** The final code ran the last rollback on Windows 10 Pro, the whole install on Windows 11 Pro, the power cut on Windows 10 LTSC and the second watch on Windows Server 2019. The other rows are from two builds before the second reading, whose findings changed when the next install may start and what a second restart does.
- **Only with the simulated driver:** `observed` with `superseded` and with `restart_pending`, a second restart that an update needs, a change of source while an update is watched, the full 30 minutes, and everything that section 9 lists as such.
- **Native tests** on the build VM, with and without `lab-install`: as `SYSTEM`, 94 passed and 2 failed, because both make a "standard user" from their own token. Over SSH 89 passed and 7 failed, because nobody is signed in and DPAPI has no key for the logon (section 8). Both real online searches passed. One test had failed now and then because two of them used the update interface at once in one process, which the agent never does. They now take turns.
- The four disposable VMs were restored to their newest clean checkpoint and passed `check-clean`. No update was installed on the build VM.

---

## 11. What Windows Installer writes down (`P4.4a`)

Recorded 2026-12-23. The question of `Q-49`: can a Windows Installer package be given an enrollment input without exposing it? Random markers stood in for the token. No token was used and nothing was enrolled. The proof is [installer/windows/provisioning-proof/](../installer/windows/provisioning-proof/README.md): how it searches, and what it cannot see, is described there.

**Answer.** An installer property cannot carry the token, whatever is done to hide it. A protected file can, when the installer is given its name or nothing at all.

- **How it was run.** Each VM started from its clean checkpoint. `prove.ps1` built each package with Windows' own `msi.dll`, so no installer toolset was used. It searched while the installation was held open, after its end, after a repair and after removal. Each time it read every file that Windows' change journal said had been touched, and the registry keys written since. At the end it read the whole registry and every event log. On Windows 11 it then read every other file on the volume too (`-WholeVolume`), to check that the journal had missed nothing. Command-line auditing, PowerShell logging and transcripts, and the installer's own logging policy were on.
- **Result:** every control was caught in every place it names, and no reference case left the marker anywhere but in the two protected files.

| Windows | Build | Windows Installer | Cases as expected | Controls caught | Files read | Registry values read | Events read | Not readable |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Windows 10 Pro `22H2` | `19045.6456` | `5.0.19041.6328` | 25 of 25 | 8 of 8 | 4,390 | 519,616 | 2,172 | none |
| Windows 10 IoT Enterprise LTSC `21H2` | `19044.7943` | `5.0.19041.7940` | 25 of 25 | 8 of 8 | 7,300 | 767,287 | 981 | none |
| Windows 11 Pro `26H2` | `26300.10253` | `5.0.26100.10248` | 25 of 25 | 8 of 8 | 232,362 | 922,409 | 9,088 | none |
| Windows Server 2019 Standard `1809` | `17763.9625` | `5.0.17763.9623` | 25 of 25 | 8 of 8 | 2,422 | 613,961 | 1,531 | none |

The whole-volume check on Windows 11 read 199,165 files and found the marker nowhere that the journal had not already named. On the two versions of Windows 10 and on Server 2019 only the files the journal named were read. The runs on Windows 10 Pro and Windows 11 used a slightly later version of the search, which no longer counts a file that Windows deleted in the meantime as unreadable. The other two had no such file.

### Where each way of handing over the input shows

The same on all four versions, with one addition: on Windows 10 Pro a power trace that Windows happened to record (`energy-trace.etl` under `C:\ProgramData\Microsoft\Windows\Power Efficiency Diagnostics`) held the command line of the killed installation too.

| Way | Where the marker was found |
| --- | --- |
| **Controls, which leak on purpose** | |
| A plain property on the command line, also in a failed installation | Arguments of `msiexec.exe`, the Security log (event 4688), the installer log, the registry (a value the package wrote, and the uninstall entry), and in the failed one the Application log (event 1013) |
| A property in a transform | The transform's cached copies in `C:\Windows\Installer` |
| A value inside the package | The cached package in `C:\Windows\Installer`, and for a program in the package its temporary copy there |
| A property given to a program as an argument | The Security log (event 4688) and the install script |
| The package's own `RemoveFile` table deletes the input | `C:\Config.Msi`: Windows Installer keeps a copy for a rollback |
| A PowerShell script that has the value in its text or output | The transcript, and events 800, 4103 and 4104 of PowerShell's logs |
| **A hidden property** (`MsiHiddenProperties`, a hidden action target, read by code inside the installer) | |
| On the command line | Arguments of `msiexec.exe`, event 4688, and the install script and its copies (next row). With the `Debug` policy at 7 also the installer log, as [Microsoft documents](https://learn.microsoft.com/en-us/windows/win32/msi/preventing-confidential-information-from-being-written-into-the-log-file) |
| Through the API, so on no command line, also in a failed installation | The install script `C:\Windows\Installer\inprogressinstallinfo.ipi`, and temporary copies in `C:\Windows\Installer` and the system's temporary directory. Every user can read the script while the installation runs. The copies are for administrators only |
| Typed into the package's own password field | The same install script and copies |
| The installation is killed | The same install script stays on the disk until the next installation. A temporary copy in `C:\Windows\Installer` was still there after the product had been removed |
| **A reference** | |
| The protected file's name as a property: silent, with a window, with the `Debug` policy, repaired, removed | Only in the input file, and after it had been read only in the service's protected copy |
| Failed, cancelled | Only in the input file, ready for another try. The protected copy was gone |
| Killed, then installed again | Only in the two protected files. The second try used the input and erased it |
| A file that standard users may read | Refused. The installation failed and nothing was copied |
| No property at all, a fixed place: started by an administrator, by `LocalSystem` as another management tool does, and with the file written by a PowerShell script from its standard input | As with a name. Nothing in the transcript or in PowerShell's logs |

**Tried as a standard user** on Windows Server 2019, with a local account made for it. During an installation through the API, with a hidden property and nothing on a command line, the account opened the install script 57 times over two installations and read the marker in 35 of them. It was refused each time it tried to open the input file (14 times) and the service's protected copies (461 times). On the other versions this is read from the access lists, which are the same.

### What this decides for `P4.4b`

- **The property path stops here,** as `Q-49` decides. The rule that fails is "no raw token reaches the command line, an MSI property or a log". Leaving out the command line does not repair it, because Windows Installer writes the properties of an elevated installation into its script on the disk.
- **Build the reference.** A deferred action that runs as `LocalSystem` opens the file, checks through the open handle that only `SYSTEM` and Administrators can read it, and writes the service's protected copy. A commit action erases the input. A rollback action erases the copy.
- **Never let the package's own tables touch the input.** `RemoveFile` makes a rollback copy in `C:\Config.Msi`. Whether a killed installation leaves that copy behind was not tried.
- **What writes the file matters as much.** A PowerShell script has to take the value from standard input and use no cmdlet for it ([write-input.ps1](../installer/windows/provisioning-proof/write-input.ps1)).

### Limits

- **Not tested:** a Group Policy installation, a Datto RMM job and the one-line install, which belong to `P4.4`; a package that is signed; ARM64; a restart or a power cut in the middle; more than one user signed in.
- **Not visible to the search:** compressed data, free space on the disk, the page file, memory, and a file made and deleted between two searches.
- The four disposable VMs were restored to their newest clean checkpoint and passed `check-clean`. The build VM was not used.

---

## 12. The installer package (`P4.4b1`)

Recorded 2026-12-23. The agent's own Windows Installer package ([installer/windows/msi/](../installer/windows/msi/README.md)), written with Windows' own `msi.dll`, taken through its life on lab VMs.

**Answer.** One generic package for x64 installs, repairs, upgrades and removes the agent, and refuses what it must. An interrupted install or upgrade is finished by the same command. The enrollment token was found nowhere but in the two protected files.

- **How it was run.** Release builds of the agent, versions `0.1.0` and `0.2.0`, each in its package. Every VM started from its clean checkpoint. [lifecycle.ps1](../installer/windows/msi/lifecycle.ps1) needs no server. The runs with a server used a lab build (`dev-ca`), two servers with different names on the development machine, and throwaway databases. Those servers and databases are deleted. The lifecycle, the whole proof, the console's removals and one power cut ran with the last build. The other three power cuts, the signing and the second server ran with builds from the same day, before the last corrections.

### Without a server

| Windows | Build | Windows Installer | Cases passed | Time |
| --- | --- | --- | --- | --- |
| Windows 10 IoT Enterprise LTSC `21H2` | `19044.7943` | `5.0.19041.7940` | 55 of 55 | 435 s |
| Windows 11 Pro `26H2` | `26300.10253` | `5.0.26100.10248` | 55 of 55 | 496 s |
| Windows Server 2019 Standard `1809` | `17763.9625` | `5.0.17763.9623` | 55 of 55 | 422 s |

The agent has 9,649,664 bytes, its package 3,141,632. Two builds of the package were the same byte for byte. `check.ps1` found nothing wrong in it and all 21 faults in broken copies, and Microsoft's 104 consistency rules gave five findings, each one meant and named in the script.

The cases: 18 refusals (no server, no token, a bad server name, added or swallowed options, an input in six wrong places, a state folder made by a user, owned by a user, behind a link, or moved there from a user's profile so that it looks like ours to the letter, an input others can read or sitting in an open folder, a trust line, something that is not a token, no rollback, one user only, a made-up older product, removing and reinstalling at once); 12 installs (plain, without a server's name on a PC that still has its settings, announced, with another input path and a proxy, another host, with a restart pending, as a `LocalSystem` job, with a transform, over the unsigned scripts, by a script during a removal, killed, cancelled); 6 repairs (plain, of a damaged program, by a user, by a user who asks to remove a feature that there is not, refused with an old undo record, during a console's removal); 9 upgrades (plain, with the same version, over another program, cancelled, failed at the end, with an agent that does not start, killed in the middle and at the end, with the file held open); 10 removals and starts (plain, by feature, with the program gone, with a planted program, with the file held open, cancelled, without a mark, by `uninstall.ps1`, by the clean-up after the scripts, and a service whose folder a user has made).

### With a server

On Windows Server 2019 and Windows 11.

| Case | Result |
| --- | --- |
| Install | Enrolled in under 8 seconds, input erased, event 100 |
| Upgrade | The same device, connected again, event 101 |
| The same package with a second server | Enrolled there as a new device |
| Upgrade that names another server | Refused with event 119, the agent kept running |
| Removal, online | The server records it with the Windows account that asked, mechanism `msi`. Nothing left |
| Removal, offline | 4 seconds, event 103, nothing left. The server shows the PC as offline |
| Removal from the console | The service, both folders and the entry in the list of programs were gone after a second |
| The same, while a standard user's program waits to make the state folder again, with a mark and 200 files | Before the correction `LocalSystem` deleted all 200. Now they are untouched, and so is what a link names |
| The same, while a job runs the package again and again without a token | Every run was refused, and the removal finished. Nothing left |
| The same, with a job that brings a new token right after the click | Refused once because the removal took the input along (event 113), then installed and enrolled |
| Removal of a script-installed agent from the console, while `install.ps1` runs again and again and a file is held open | The script was refused until the removal had finished, then installed. The new agent was still there and connected after 40 seconds |
| Signed with a throwaway certificate (Server 2019) | The program, the package and Windows' cached copy have valid signatures. A changed package shows as broken. Windows 11 did not let the test certificate into its root store, also not as `SYSTEM`, and that was left alone |

**Power cuts.** The VM was turned off at its host while the installation was held at one place.

| Held | After the restart | The same command again |
| --- | --- | --- |
| In a first install, before the service starts | Program and settings there, no service. The input's bytes were lost, because the lab script had not forced them to the disk | Refused with event 115. Installed with a new input |
| In an upgrade, before the service starts | New program and all settings there | Upgraded, the same device |
| In an upgrade, while the program is missing | Service registered and stopped, no program, all settings there | Upgraded, the same device |
| The same, on Windows 10 with the last build | As before. Windows had also lost its own copies (error 1712) and forgotten the product | Upgraded, the same device. A build before that had asked for the server's name first, which the upgrade command does not have. It no longer does when the settings are there |
| In a removal, after the program is gone | Service registered and stopped, all settings there | Removed, and the server was told |

So a PC may be without a running agent after a power cut, until the command runs again.

### Where the token goes

The proof of section 11 with the package itself, and a marker inside a well-formed token.

| Windows | Build | Cases as expected | Controls caught | Cases with the package | Not readable |
| --- | --- | --- | --- | --- | --- |
| Windows 10 IoT Enterprise LTSC `21H2` | `19044.7943` | 35 of 35 | 8 of 8 | 10 of 10 | none |
| Windows 11 Pro `26H2` | `26300.10253` | 35 of 35 | 8 of 8 | 10 of 10 | none |
| Windows Server 2019 Standard `1809` | `17763.9625` | 35 of 35 | 8 of 8 | 10 of 10 | none |

The package was installed with a named input, with the fixed place, with the installer's `Debug` policy at 7, as a `LocalSystem` job, with a window, and with the input written by `write-input.ps1` from its standard input with PowerShell's transcripts on. It was also failed, cancelled, killed and tried again, and given an input that others may read. The marker was only in the input and in the service's protected copy (`enroll.token`, and its copy in `setup-undo` while an installation runs).

### What the lab found that reading had not

- **A program that another process holds open would have come back.** Windows Installer left the exchange for the next restart and ran the old program. The package's check of the program's SHA-256 stopped that. But the scheduled renames stayed, also after a later upgrade had succeeded, and a restart then put the old program in place, which did not start. The agent now takes entries about its own folder out of that list (`PK-18`).
- **An agent that ends at once kept Windows Installer busy for minutes,** because the service's restart rules brought it back each time. The package starts the service itself and gives up as soon as it has stopped (`PK-16`).
- **Windows undoes an interrupted install at `InstallInitialize`.** Looked for before that, the old version is not found, and both versions ended up in the list of programs (`PK-17`).
- **Setting the clock back makes Windows skip every commit action,** and `msiexec` still answers 0. A lab VM's clock jumped in the middle of a removal and left the state folder. On purpose it happened in 11 of 12 tries: each time with 3 seconds or more, and not with 1 second. The agent now erases an input that an install left behind (`PK-14`). A removal that this happens to leaves its protected folders (section 7 of the rules).
- **`MSIRESTARTMANAGERCONTROL` works only from the Property table.** Set by an action it came too late, and Windows closed the program that held the file, and with it its own installer service.
- **Windows refuses a silent repair by a standard user by itself** (error 1730, Windows 10 LTSC). Whether an older Windows 10 or Server does so was not tried. The package's repair takes nothing from the command line either way.

- **Owner and access list do not say who made a folder.** On Windows 10, Windows 11 and Server 2019 a standard user moved `AppData\LocalLow` from their own profile to `C:\ProgramData\OwnRMM` and set our own list on it. The folder belongs to Administrators or `SYSTEM` and is protected, and the user can keep a handle to change that later. So the agent now looks for a proof that only an administrator can have written (`PK-9`).
- **The same package run again did nothing for the service.** Windows found it installed. During a console's removal that left a PC without a service, and every later run failed. The package now asks for all of it again (`PK-13`).
- **`REMOVE=ALL REINSTALL=ALL` in one command** installed again and ran the actions of a removal as well, which erased the identity. The package refuses it (`PK-19`).
- **A virus scanner that has the new program open while a refused install rolls back** leaves a temporary file in the program's folder until the next restart or the next install. It was seen once, on a VM that had just been restored and was busy with updates.

### Limits

- **Group Policy is open.** What it does to a package was tried by itself: announcing it, a transform that holds the server, an installation as `LocalSystem` and one that a user starts (cases `install-announced`, `install-with-transform`, `install-as-a-job`). A whole domain was tried once, in two VMs that were restored afterwards. The client joined, read the policy and ran its software extension without an error, but it did not take up the package entry, which had been written into the directory by hand from [MS-GPSI]. Nothing was installed. `P4.4b2` tries it with Microsoft's policy editor.
- **ARM64:** no lab machine. CI builds the package on GitHub's Windows 11 ARM64 runner and runs the lifecycle there. Until that has passed, nothing is known.
- **Signing** used a throwaway certificate. The real one and SmartScreen are `P4.4c` and `P4.4`.
- **Windows 10 22H2** was not used: another session had that VM.
- The three disposable VMs were restored to their clean checkpoint and passed `check-clean`. The build VM kept its tools and cache.

---

## 13. Settled checkpoints, and the wait after a restore

Recorded 2026-12-23. Right after a restore, Edge, Defender and Windows' own maintenance made installer tests fail. The four disposable VMs have a new clean checkpoint, taken when they had nothing left to do, and `scripts/lab-windows.sh reset` now waits until a VM is quiet. How both work is in the [agent manual](../crates/ownrmm-agent/AGENTS.md#settle-a-lab-vm-before-its-clean-checkpoint).

Time from the first look over SSH until the VM went quiet and stayed so for 120 seconds. The restore itself and the 120 seconds come on top. The four VMs ran side by side.

| Windows | Build before | Build after | Old checkpoint, 33 hours old | New checkpoint, just taken | New checkpoint, 75 minutes old | Whole `reset` with the new one |
| --- | --- | --- | --- | --- | --- | --- |
| Windows 10 Pro `22H2` | `19045.6456` | `19045.6466` | 628 s | 0 s | 0 s | 146 s |
| Windows 10 IoT Enterprise LTSC `21H2` | `19044.7943` | `19044.7943` | 2,172 s | 0 s | 0 s | 140 s |
| Windows 11 Pro `26H2` | `26300.10253` | `26300.10253` | 1,301 s | 0 s | 0 s | 148 s |
| Windows Server 2019 Standard `1809` | `17763.9625` | `17763.9625` | 1,638 s | 0 s | 0 s | 137 s |

- **What was done.** Windows Update offered one update, `KB5071959` on Windows 10 Pro, and no feature update on any VM. After two rounds of updates, maintenance and a restart, no update was on offer and no restart pending. Edge is `159.0.4402.78` on the three VMs that have it. Defender's platform is `4.18.26110.10` and its definitions `1.467.143.0`.
- **Watched afterwards.** For 25 minutes after its restore no VM ran servicing, an updater, a Defender scan or a maintenance task.
- **Proved.** Each new checkpoint was restored and passed `check-clean`. The VM was then restarted, answered over the tailnet after 16 to 30 seconds with nobody signed in, and passed `check-clean` again. Defender was on at every check. All four are restored to it, and the older checkpoints are kept.
- **An update can still be put on offer.** On all four the .NET cumulative update was removed, the VM restarted, and Windows Update offered it again. `KB5071959` is no longer on offer on Windows 10 Pro. A test that needs it restores the older checkpoint.
- **The wait sees Windows Installer.** While a product was removed with `msiexec`, the installer's mutex existed. Before and after, it did not.
- **Tamper Protection** is on for the Windows 10 and 11 VMs and off on Server 2019, as in [defender-baseline.md](spec/defender-baseline.md#11-what-microsofts-documentation-does-not-settle), item 2, which records what it does to a script. Defender was not turned off for this record.

**Limits.** The new checkpoints were at most 75 minutes old when measured. They will take longer as they age, and how much longer was not measured. Half an hour after they were taken Defender already had newer definitions on offer. Nobody is signed in to Windows in them. The build VM was not changed.

---

## 14. Trust on the PC (`P4.6b1`)

Recorded 2026-12-23. A PC is told which root key to trust, by the installer and by an administrator on the PC, and gets the tenant's list of signing keys from the server.

**Answer.** It works on Windows 10, Windows 11 and Server 2019, as `SYSTEM` and in an ordinary administrator's prompt. A PC in the mode refused every script and the console's removal, and nothing an installation, a repair or an upgrade did took it out. **No PC checks a signature yet,** so a PC in the mode runs no script at all.

- **How it was run.** Two builds of the agent from the same source, `0.1.0` and `0.2.0`, each in its package, with Defender on. The release builds went through [lifecycle.ps1](../installer/windows/msi/lifecycle.ps1), which now has 62 cases. The lab builds (`dev-ca`) went against an `ownrmm-server` with PostgreSQL 18 behind a TLS 1.3 proxy, all on the development machine, with throwaway root and operator keys. The server and the database are deleted.
- **An ordinary administrator's prompt** was made by turning off every privilege that SSH turns on, and by letting new files belong to the user and not to Administrators.

### Without a server

| Windows | Build | Cases passed | Time |
| --- | --- | --- | --- |
| Windows 10 IoT Enterprise LTSC `21H2` | `19044.7943` | 62 of 62 | 392 s |
| Windows 11 Pro `26H2` | `26300.10253` | 62 of 62 | 516 s |
| Windows Server 2019 Standard `1809` | `17763.9625` | 62 of 62 | 390 s |

All three ran with an ordinary administrator's rights. As `SYSTEM` the whole script does not run, because `verify-custody` cannot make a token without administrator rights out of `SYSTEM`'s own. An installation by `SYSTEM` is one of the cases (`install-as-a-job`).

Seven cases are new, and one says something else than before: an input with a damaged trust line, with both choices, with neither, and with a trust line but no token on a PC that is not enrolled; a first install in the mode, which then meets the choice to go without, another root key (refused, event 124), an upgrade and a removal; an upgrade that brings the trust line and is cancelled, which takes the PC out again; an install in the mode that is killed and done again; and the unsigned scripts.

**The token's proof** of section 11 ran with the package on Windows 10 LTSC: 32 of its 35 cases passed, and three were not run, because nobody was signed in to Windows. Its inputs had to learn the new line.

### With a server

On Windows 10 Pro `19045.6466`, Windows 11 Pro `26300.10253` and Server 2019 `17763.9625`, with the same result on each:

| Step | Result |
| --- | --- |
| `write-input.ps1` without a choice | It says that one of the two is needed, and writes nothing |
| Install with `-AllowUnsignedScripts` | Enrolled. The event and the console say that the PC is not in the mode. A script ran |
| Upgrade with the trust line and no token | The same device, in the mode, with the mark. It had the list a few seconds after it connected |
| `trust show` | The tenant, the trust line, the list with the operator's name and its end, the mark, and that this version runs no script |
| A script from the console | Refused by the PC. The file that it would have written was not there |
| A new list is stored | On the PC within 3 seconds |
| `trust join` with the same line, and with another root key | Nothing changed, and refused |
| `trust leave` | Out of the mode, and a script ran again |
| `trust join`, as `SYSTEM` | In the mode, with a new mark. The next script was refused |
| `trust new-record` with the clock 20 minutes ahead | Stopped. It names both times, and nothing changed |
| `trust new-record` under another root key | In force. The console showed "trusts another root key" until the tenant had a list under that key, which then arrived by itself |
| Restart of the service | As before |
| The console removes the agent | Refused by the PC. The agent went on. The console shows the request as pending |
| Removal on the PC | Nothing left |

**Native tests** of the agent on Windows 11 Enterprise: 145 of 147 passed as `SYSTEM`. The other two ask what a restricted token may do, which means something else for `SYSTEM`. One of them passed as an administrator. The other needs a logon with a password for its second half (DPAPI), and CI has one.

### What the lab found that reading had not

- **An agent without a configuration runs no script.** It cannot tell whether it should be in the mode, so it says "unreadable" (SI-9). A native test that had never written a configuration showed it.

### Limits

- Group Policy as the way to bring the trust line was not tried (`P4.4b2`).
- ARM64 has no lab machine. CI runs the cases there.
- Nobody but the author has followed the guide.

---

## 15. The check before a script starts (`P4.6c1`)

Recorded 2026-12-23. A PC in signed-script mode judges each script by the operator's signature right before it starts it.

**Answer.** On Windows 10, Windows 11 and Server 2019 a server that lied about everything it could got no script to run that an operator had not signed for that PC, and none twice. **Windows itself recorded eleven processes that the agent created on each PC, and all eleven should have run:** nine signed scripts, and two unsigned ones while the PC had been taken out of the mode on purpose. This is not yet the proof that a PC withstands a server that was taken over. A server can still weaken a PC's protection with a policy (`P4.7b`), and the proof with every kind of frame is `P4.7`'s.

- **How it was run.** The lab builds (`dev-ca`, `0.1.0` and `0.2.0`) were installed from their packages with the trust line, with Defender on. The first half went against the real `ownrmm-server` with PostgreSQL 18 behind a TLS 1.3 proxy. Then the PC's connection was turned over to a server made for this, which speaks the agent's channel, sends whatever it wants and believes nothing. Root and operator keys were throwaway ones.
- **How it was counted.** Windows writes an event (4688) for every process that is created. Those whose parent is `ownrmm-agent.exe` were counted, without the console windows (`conhost.exe`) that Windows adds. Each script also wrote its name to a file. Both agreed each time.

| Windows | Build | Processes: real server | After the lying server | At the end |
| --- | --- | --- | --- | --- |
| Windows 10 Pro `22H2` | `19045.6466` | 1 of 1 | 9 of 9 | 11 of 11 |
| Windows 10 IoT Enterprise LTSC `21H2` | `19044.7943` | 1 of 1 | 9 of 9 | 11 of 11 |
| Windows 11 Pro `26H2` | `26300.10253` | 1 of 1 | 9 of 9 | 11 of 11 |
| Windows Server 2019 Standard `1809` | `17763.9625` | 1 of 1 | 9 of 9 | 11 of 11 |

### With the real server

| Step | Result |
| --- | --- |
| Installed with the trust line | Shown as "Runs only signed scripts" within a few seconds. A new key list arrived within 3 seconds |
| A library script with a secret parameter, prepared, signed and run | It ran once. Its output came back |
| A script that nobody signed | Refused, `unsigned` |
| Jobs made by an enrollment, by an alert and by a schedule | Refused, `unsigned` |
| The tenant requires signatures | The server makes no unsigned job: `409 signature_required` |
| An agent of the version before this one, in the mode | Shown as too old to check signatures. It refused a signed script, and was sent it without the signature. After its upgrade it was shown as checking, and ran signed scripts (Windows 10 LTSC) |

### With a server that lies

| What it tried | What the PC did |
| --- | --- |
| An unsigned script, also with false times | Refused |
| A signed script with one thing changed: the job's number, its end, the time limit, the output limit, the interpreter, the text, a parameter's value, one parameter more or less, a secret that is called public, a secret's value, the salt, the input | Refused each time, and the reason names what was changed |
| One more argument | Refused as `invalid`: PowerShell and CMD take none. The simulated agent covers it as `mismatch` |
| A script signed for another PC, another PC's key, another name or another tenant | Refused |
| A stranger's signature, also under a known key's number; a signature under another statement or of another purpose | Refused |
| A script signed two days ahead | Refused |
| The same script again: at once, after the server claimed next month's time so that the PC forgot the job, after a restart of the agent, on a new connection to a server that knows nothing, and after a restart of Windows | It never ran again |
| A script that had ended, on a server whose clock is 50 minutes or a month back | Refused |
| A script that waited while its signer was taken off the list | It ended without a process, `unknown_signer` |
| A script that waited while the list ended | It did not start, also not on a new connection. It ran once when a new list came |
| A script that was cancelled while it waited, and offered again later | Refused, `withdrawn` |
| No answer to the PC's request for a start, then a restart of the agent | It ran once |
| Two signed scripts at once | Each ran once |

### Out of the mode and in again

As an ordinary administrator and as `SYSTEM`, with the same result: `trust leave`, after which an unsigned script ran; an unsigned script that then waited; and `trust join`, which ended the waiting one, refused the next, and refused for 20 minutes what was signed before.

### The installer and the native tests

The release builds went through [lifecycle.ps1](../installer/windows/msi/lifecycle.ps1) in an ordinary administrator's prompt with Defender on: 62 of 62 cases on Windows 10 Pro, on Windows 11 Pro and on Server 2019.

The native tests of the agent ran on Server 2019, with real-time protection off there: 145 of 147 passed as `SYSTEM`. The other two ask what a restricted token may do, as in section 14. As an administrator over SSH 139 passed. The other eight need a logon with a password for the user's DPAPI keys, which SSH with a key does not give, and CI has one.

### What the lab found that reading had not

- **A script that waits is judged again only when it asks for its start again,** up to 30 seconds after the list has changed. Nothing starts in between: without a new judgement there is no start.
- **Defender quarantined the native test program** on the build machine when `SYSTEM` ran it (`Behavior:Win32/DefenseEvasion.A!ml`). Those tests change Defender's settings on purpose. The agent itself ran on all four PCs with Defender on, and Defender reported nothing.

### Limits

- The lying server was written for this proof. It does not have the honest server's database or its keys, and it did not try every kind of frame (`P4.6`, `P4.7`).
- A cut of the power between the ledger and the process was tried on the simulated agent alone, at every write.
- ARM64 has no lab machine.

---

## 16. Signing on a PC that OwnRMM manages (`P4.6c2`)

Recorded 2026-12-24. The signing tool may use an operator's key on a PC with the agent only if the agent there says that it runs only signed scripts.

**Answer.** On Windows 10, Windows 11 and Server 2019 the tool went on only beside a running agent that enforces, for a tenant that the operator had entered. A standard user could neither write nor delete the agent's word, nor answer in its place. In every doubtful state the tool refused.

- **How it was run.** The lab builds of the agent from their packages, with Defender on, against an `ownrmm-server` behind a TLS 1.3 proxy. The tool ran as a standard user who was signed in like somebody at the PC, in a console window of their own. It was asked to make a key: it either refused, or asked for a passphrase.
- **The same 24 steps** gave the same result on Windows 10 Pro `19045.6466`, Windows 10 IoT Enterprise LTSC `19044.7943`, Windows 11 Pro `26300.10253` and Server 2019 `17763.9625`.

| State of the PC | The tool |
| --- | --- |
| No agent | Goes on |
| An older agent in the mode, which says nothing | Refuses. After its upgrade: goes on |
| The agent enforces, and the tenant is entered | Goes on. A command of the root key refuses |
| The operator has entered another root key, or none | Refuses, and says to enter the tenant |
| The service is stopped | Refuses. The value and its key are gone |
| Stopped, and somebody put the last value back | Refuses: no process goes with it |
| The process was killed | Refuses, though its value is still there. After the next start: goes on |
| The agent runs as a service of another name | Refuses |
| The PC leaves the mode after the passphrase was typed once | Refuses, and no key was made |
| The PC has left the mode, or was given another root key | Refuses |
| After a restart of Windows, before the agent runs | Refuses. The key is gone |

**What a standard user tried, beside a running agent and before the tool was asked again:**

| Attempt | Result |
| --- | --- |
| Write or delete the value, in either view of the registry; delete its key; open the key to change its protection | Access denied |
| Stop the service, change it, or make another one | Access denied |
| A value of the same name in the account's own virtual store | It could be made. The tool does not see it |
| Programs `reg.exe` and `sc.exe` of their own that say what the agent would say, first in the path, in the current folder and in a folder that `SystemRoot` names | They could be made. The tool did not start them, and refused while `SystemRoot` was changed |

### A script signed on the PC that runs it

On all four PCs, as an administrator in a terminal: the tool made a key beside the agent, and the list with that key reached the PC. A one-off script with a parameter and a secret was prepared through the console's route. The tool showed it whole and signed it, and that same PC ran it once and returned its output. Nothing was saved in the library. The same script without a signature got `409 signature_required`.

The release builds went through [lifecycle.ps1](../installer/windows/msi/lifecycle.ps1) again, in an ordinary administrator's prompt with Defender on: 62 of 62 cases on Windows 10 Pro, on Windows 11 Pro and on Server 2019. On Windows 11 Pro the new native test of the agent passed as an administrator and as `SYSTEM`, and so did the tool's own 52 tests of signing.

### Limits

- A PC whose Windows is not on `C:` was not at hand. The tool refuses there before it starts anything, which only a test of the code shows.
- Two agents on one PC are not told apart in every case (SI-74, item 7).

---

## 17. A rule signed once (`P4.6d1`)

Recorded 2026-12-24. A PC in signed-script mode judges each run of a schedule, an onboarding script or an alert's script by one signature that covers the rule: its times, how often it may run, and its end date.

**Answer.** On Windows 10, Windows 11 and Server 2019 a server that lied got no run outside the signed times, none after the end date, and none more often than was signed. **Windows itself recorded ten processes that the agent created on each PC, and all ten were allowed by a signature.** Three of them ran at a time that was not real, because the PC's own clock had been moved and the server agreed with it: that is stated in [signed-intent.md](spec/signed-intent.md#13-what-remains), section 13, item 14. This is the PC's half. [Section 18](#18-a-rule-from-the-console-to-the-pc-p46d2) has the operator's.

- **How it was run.** The lab build (`dev-ca`, `0.1.0`) was installed from its package with the trust line, with Defender on, and enrolled at the real `ownrmm-server`. Then its connection was turned over to the lying server of section 15. The statements were signed with a throwaway operator key.
- **How it was counted.** As in section 15: Windows' event 4688 for every process whose parent is `ownrmm-agent.exe`, without `conhost.exe`, and a file that each script wrote its name to. Both agreed each time. The whole run was made twice, the second time on freshly reset machines with the code as it was committed.

| Windows | Build | After the lying server | At the end |
| --- | --- | --- | --- |
| Windows 10 Pro `22H2` | `19045.6466` | 7 of 7 | 10 of 10 |
| Windows 11 Pro `26H2` | `26300.10253` | 7 of 7 | 10 of 10 |
| Windows Server 2019 Standard `1809` | `17763.9625` | 7 of 7 | 10 of 10 |

| What it tried | What the PC did |
| --- | --- |
| A schedule in its window, and the same slot again: as another job, twice at once, after a restart of the agent, after a restart of Windows | It ran once |
| A schedule whose slot is in three hours or two minutes, or whose window ended an hour ago; a slot from before the signature | Refused, `outside_times` |
| A rule after its end date | Refused, `expired` |
| A rule signed for another PC, another PC's key, another name or another tenant, or by a key that is not on the list | Refused |
| Another script, a parameter more, an input, a longer time limit, another interpreter, a salt, no signature | Refused each time. What was signed still ran |
| A slot under an offset from UTC that changed ten hours ago, as daylight saving changes it | It ran by the new offset, and was refused by the old one |
| An alert that never happened, twenty more at once, and more after each restart | It ran once, then `too_often` |
| An enrollment that never happened, again, and with a renewed signature | It ran once |
| The old signature of a rule that was signed again and had run | Refused, `superseded` |
| A run that was cancelled while it waited, offered again as another job | Refused: the slot is used |
| A rule that was taken back while its script ran | The script was ended, and the rule ran no more |
| A server whose clock is 11 minutes or 3 hours ahead, or a day back | Nothing ran, `clocks_differ` |
| A server whose clock is nine and a half minutes ahead before a slot, or back after a window | Nothing ran |
| The PC's own clock three hours ahead, with an honest time from the server | Nothing ran |
| Both clocks three hours ahead | The slot of that hour ran, once, and the alert a second time |
| Both right again; both three hours back; both ahead again | Nothing ran. What was used stayed used |
| Both a day ahead, and back | The next day's slot ran, once. Back again, nothing |

### Limits

- A PC that was off over several slots was tried on the simulated agent alone, as was a full disk at every write.
- The times of schedules in seven time zones over 400 days were compared with Node's list of time zones in a test, not on Windows. The PC does no more than add an offset that was signed.
- ARM64 has no lab machine.

## 18. A rule from the console to the PC (`P4.6d2`)

Recorded 2026-12-24. An operator signs a rule once with the real tool, the real server keeps the signature with the rule, and a PC in signed-script mode runs it.

**Answer.** On Windows 10, Windows 11 and Server 2019 an onboarding script, an alert's script and two schedules ran as signed, each as often as it should, without anybody signing again. A rule that nobody had signed stayed off. **Windows itself recorded five processes that the agent created on each PC, and all five were signed.** The audit log has five entries `rule.sign` and five `rule.stop` for each tenant. The server here was honest: what a lying one gets is [section 17](#17-a-rule-signed-once-p46d1).

- **How it was run.** The lab build (`dev-ca`, `0.2.0`) was installed from its package with the trust line, with Defender on, on freshly reset machines. The server, its migration `0024` and the tool were the code as it was committed. `ownrmm-cli.exe` ran on the PC itself, in a real console, first without the agent there and then beside it. The calls of the console were made as the console makes them; `web/e2e/signing-server.e2e.ts` drives the console itself.
- **How it was counted.** As in section 15: Windows' event 4688 for every process whose parent is `ownrmm-agent.exe`, without `conhost.exe`, and a file that each script wrote its name to. Both agreed.

| Windows | Build | Processes, and signed runs |
| --- | --- | --- |
| Windows 10 Pro `22H2` | `19045.6466` | 5 of 5 |
| Windows 11 Pro `26H2` | `26300.10253` | 5 of 5 |
| Windows Server 2019 Standard `1809` | `17763.9625` | 5 of 5 |

| What was done | What happened |
| --- | --- |
| The tenant requires signatures, and has an unsigned rule that is on | The rule stopped within about a minute, `not_signed`, with an alert. It could not be switched on, nor could another be made on |
| The tool, on the PC before the agent was there, signs an onboarding script, an alert's script and a daily schedule for every PC of the tenant | It showed each with its trigger, its limits and `EVERY PC OF`, and the server switched each on |
| The PC enrolls with the trust line, and a remote-access program runs on it | The onboarding script ran once. The alert opened, and its script ran once |
| The schedule's time comes | It ran once |
| The tool, beside the agent in the mode, signs a schedule for this PC alone | It ran once at its time |
| Its script is changed | The rule could not stay on. Saved switched off, it had no signature. Signed again, the tool said what it replaces |
| The PC's clock is 20 minutes ahead when the time comes | Nothing ran. The job waited in the console with the reason `clocks_differ`. Five minutes later, with the clock right, it ran once |
| The end of the signature comes (moved there in the database) | The rule stopped with `signature_ended` and an alert |
| A new list of keys without the signer | The other three rules stopped with `signature_refused` and an alert each |

### Limits

- Nobody waited for a real signature's end: the shortest that the console gives is seven days. The PC's own refusal after the end is in section 17.
- A PC whose agent is older than `P4.6d1` does not know the `kind` of a rule's statement and refuses the job as `unsupported`. That rests on the test vectors: no older agent was tried.
- ARM64 has no lab machine.

## 19. Another root key, and leaving, from far away (`P4.6b2`)

Recorded 2026-12-24. A root holder signs with the real tool on a Windows PC of their own that another PC trusts a new root key, and later that it leaves signed-script mode. The real server carries both. In between, the PC is in the hands of a server that lies and has everything that was signed.

**Answer.** On Windows 10, Windows 11 and Server 2019 the PC changed its root key and got the new list, and then left the mode, each as signed and each once. **Nothing that the lying server made of the signed statements changed anything on the PC.** Windows recorded three processes that the agent created on each PC, and all three should have run.

- **How it was run.** The lab build (`dev-ca`, `0.2.0`) was installed from its package with the trust line that the tool had made, with Defender on, on clean machines. The holder's PC was a fourth machine, Windows 10 LTSC without an agent, where `ownrmm-cli.exe` ran in a real console and never touched a network. Its files went to the server and back by hand. The server, its migration `0025`, the tool and the agent were the code as it was committed.
- **How it was counted.** As in section 15: Windows' event 4688 for every process whose parent is `ownrmm-agent.exe`, without `conhost.exe`, and a file that each script wrote its name to. Both agreed.

| Windows | Build | Checks | Processes, and those that should have run |
| --- | --- | --- | --- |
| Windows 10 Pro `22H2` | `19045.6466` | 43 of 43 | 3 of 3 |
| Windows 11 Pro `26H2` | `26300.10253` | 43 of 43 | 3 of 3 |
| Windows Server 2019 Standard `1809` | `17763.9625` | 43 of 43 | 3 of 3 |

| What was done | What happened |
| --- | --- |
| The tool makes a root key and its list. The PC joins with that trust line and runs a script that an operator signed | It ran |
| The agent is stopped. The tool makes a second root key with another operator on its list | |
| The server's file of PCs is falsified: this PC under another name, its name beside another identifier and key, and a name with a hidden character. The tool signs a `leave` for all three | It showed `3 PCS LEAVE SIGNED-SCRIPT MODE`, each name as it is, and what comes of it |
| The tool signs `replace-root` for this PC, named by hand | It asked for the new key's passphrase, showed both keys, the new list and the PC, and signed with the old key |
| The changes are uploaded before the new list, and then after it | `trust_changes_root_first`, and then stored for one PC that is off |
| The PC comes back to the lying server, which sends the change with one bit altered at five places, the same bytes as a key list, and the two `leave` statements from the falsified file | `bad_signature` five times, `malformed`, `wrong_hostname`, `wrong_device`. The PC went on trusting the old key |
| The PC gets the honest server | It carried the change out, said so, and had the new list within the same minute. `trust show` on the PC printed the new trust line and the PC's identifier |
| An operator on the new list signs a script | It ran |
| The lying server sends the change twice more, a `leave` by the old key, the old key's list, and a script by an operator who is on the old list alone | `unknown_signer` each time |
| Windows restarts | The PC still trusts the new key |
| An unsigned script; then a signed `leave`; then an unsigned script | Refused; carried out about one second after the upload; ran |
| The PC joins again on the PC itself. The lying server sends the used `leave` and an unsigned script | `too_old`, and `unsigned` |

**After the mark.** The Server 2019 machine was then given another name in Windows and restarted. More than 20 minutes after joining again, six more checks ran on each of the three PCs, and all passed:

- The lying server sent the used `leave` once more. Windows 10 and Windows 11 refused it as `too_old`, because it was signed before the PC joined again and waiting does not change that. The renamed PC refused it as `wrong_hostname`.
- The server's file of PCs had the new name after the restart. A `leave` that was signed for a name the PC does not have was left out by the honest server (`wrong_hostname`).
- A `leave` that was signed for the PC's present name was stored and carried out, and the PC left the mode.

### Limits

- The PC was "off" with its agent stopped, for less than a minute. That a change waits for weeks rests on the tests.
- `stale_serial` was not seen on a PC and rests on the tests. A used `replace_root` no longer has a trusted signer, and a used `leave` is older than the mark of the PC that joins again, so another check always refused first.
- The tool's own refusals (a wrong clock, a file from another key, an agent beside it) rest on its tests, not on this run.
- ARM64 has no lab machine.

## 20. A signature taken back, from the tool to the PC (`P4.6s2`)

Recorded 2026-12-24. An operator takes back scripts and a rule with the real tool on a Windows PC, against the real server and against one that lies and has a copy of everything that was signed.

**Answer.** On Windows 10, Windows 11 and Server 2019 the PC refused what was taken back from the moment it had the withdrawal, also after a restart, and again after its record was lost. **Until then what was taken back still ran:** the lying server held two withdrawals back, and ran a script and a rule that the operator had already taken back. The tool, the console and the guide say so.

- **How it was run.** Clean machines with Defender on. The tool ran first, before anything else was put on the machine: no agent, no Visual C++ package and no `vcruntime140.dll`. Then the lab build (`dev-ca`, `0.2.0`) was installed from its package with the trust line, and the tool went on beside the agent (section 16), in a real console. The server, its migration `0026`, the tool and the agent were the code as it was committed.
- **How it was counted.** As in section 15: Windows' event 4688 for every process whose parent is `ownrmm-agent.exe`, without `conhost.exe`, and a file that each script wrote its name to. Both agreed.

| Windows | Build | Checks | Processes, and those that should have run |
| --- | --- | --- | --- |
| Windows 10 Pro `22H2` | `19045.6466` | 54 of 54 | 5 of 5 |
| Windows 11 Pro `26H2` | `26300.10253` | 54 of 54 | 5 of 5 |
| Windows Server 2019 Standard `1809` | `17763.9625` | 54 of 54, one on a second look | 5 of 5 |

The second look: a rule whose signer leaves the list is stopped at the server's next pass, within a minute. On Server 2019 the count of the audit entries came 3 seconds after the new list, and the pass 10 seconds after it.

| What was done | What happened |
| --- | --- |
| The tool on the clean machine makes a key, and is asked to take something back | It said that nothing it signed is still good |
| The operator signs three scripts and a rule for every PC while the PC is away. The server's statements are copied | |
| The tool takes back the rule and two scripts from its own record, and the third from the console's file, which was falsified: one entry with a changed signature, one with a name full of control characters | It left out the entry that nobody on the list had signed, and showed the characters as `<U+202E>` and `<U+001B>` |
| The four files are uploaded | The server stopped the rule with an alert, cancelled the three jobs, and said that no PC has any of it yet |
| The lying server sends a withdrawal with one bit changed at four places, the same bytes as a trust change and as a key list, and withdrawals for another PC, by nobody on the list and for another tenant | `bad_signature` four times, `malformed` twice, `wrong_device`, `unknown_signer`, `wrong_tenant`. The PC had taken nothing back |
| It keeps the withdrawals of one script and of the rule to itself, and offers both | **Both ran** |
| It passes on the withdrawal of another script, twice, and offers that script twice | Accepted twice; `withdrawn` twice |
| It passes on the withdrawal of the rule, and offers the rule as another job | `withdrawn`. `trust show` on the PC named the rule |
| The PC gets the honest server | It had all four withdrawals at once, and the console said so |
| A script is taken back while it runs | It ended within 1.5 seconds of the upload, and its process was gone |
| The operator signs the rule again. The lying server repeats the old withdrawal, then the old signature, then the new one | Accepted; `withdrawn`; it ran |
| Windows restarts. The lying server offers what was taken back | `withdrawn`, and for the rule `superseded`, because a newer signature had run |
| The PC's record is damaged, and an administrator starts a new one | The honest server sent all five withdrawals again, and `trust show` had them |
| The signer leaves the list | The console named nobody as the signer of the withdrawals, and the rule stopped |

### Limits

- A PC that a withdrawal reaches after weeks, a PC that joins later, a full record and the limit of 10,000 rest on the tests.
- The tool asked the agent for its place a few seconds after the PC had joined the mode. In one trial it asked sooner and refused to sign, because the agent had not said yet that it runs only signed scripts. That is the safe side; the next try worked.
- Nobody but the person who built it has followed the guide for this. `P1.10` has that test.
- ARM64 has no lab machine.

## 21. A removal on a busy PC (`P4.4b3`)

Recorded 2026-12-24. The package's life while a scanner opens every file of the agent again and again and no processor time is left.

**Answer.** On Windows 10, Windows 11 and Server 2019 a removal now leaves nothing behind, and an install, a repair, a failed upgrade and an upgrade leave no `setup-undo`. That holds with a scanner that lets others delete what it reads, and with one that does not, as long as it reads other files too (see the load below). The agent before this step fails the same case on all three.

- **How it was run.** Release builds `0.1.0` and `0.2.0`, each in its package, from the clean checkpoints, in an ordinary administrator's prompt, with Defender on. 63 cases ran on the three VMs at the same time, and `busy-pc` alone on one VM after the other.
- **The load** ([lifecycle.ps1](../installer/windows/msi/lifecycle.ps1), `busy-pc`): four threads open one file after the other, each for 200 ms, with a backup program's right to read everything. They look at both folders of the agent again before each file. Two threads for each processor compute, with 1 ms of sleep every 40 ms. The scanner met the program, its copy, the settings, the token, the keys, the undo record, the mark and the agent's own temporary files.

| Windows | Build | The 63 other cases | `busy-pc` | The agent before this step in `busy-pc` |
| --- | --- | --- | --- | --- |
| Windows 10 IoT Enterprise LTSC `21H2` | `19044.7943` | 63 of 63 | passed, 121 s | failed: after a refused install the empty state folder stayed, after a failed upgrade `setup-undo`, after the removal the state folder with event 131 |
| Windows 11 Pro `26H2` | `26300.10253` | 63 of 63 | passed, 95 s | failed: `setup-undo` after a failed upgrade; after the removal the state folder with event 131, and the program folder |
| Windows Server 2019 Standard `1809` | `17763.9625` | 63 of 63 | passed, 227 s | failed: the same, also with the scanner that lets others delete |

- **`busy-refused-while-held` passes without this step too,** on all three. What Windows had scheduled was already forgotten (PK-18). With that turned off in a test build the case fails: the next restart would have deleted the installed agent.
- **A failed upgrade under a scanner that lets nobody delete,** again and again, because there Windows itself has to put the old program back: 15 of 15 on Windows 11 and 15 of 15 on Server 2019 ended with the old agent running and no `setup-undo`. That was too few to see what CI found a day later (below).
- **The agent's process after its service has stopped,** 12 stops without processor time on Windows 11: the process was there for up to 150 ms more, and its program could not be opened for writing in 4 of them. The repairs, upgrades and removals of `busy-pc` all begin with such a stop, and none was harmed.
- **The load is not the one that the step had described** (Q-169). There the scanner read only the agent's files. Once one file is left, four threads practically always have it open, and Windows deletes no such file. With earlier builds of this correction and that load, the state folder with identity, keys and token was gone on Windows 10 and 11, and the copy of the program in `C:\Program Files\OwnRMM\removal` stayed, when the scanner let nobody delete. So the scanner of the case reads seven files of others as well.
- **Native tests** of the installer's rules (`pk_`): 49 of 49 as `SYSTEM` on Windows 10 Pro, with Defender on.

### A failed upgrade that kept its own program (2026-12-25)

In CI run `51718425527`, on Windows Server 2025, `busy-pc` found the new program in place after an upgrade that had failed. The rules are PK-18, items 2 to 5.

**Answer.** It was a fault of the package, and it is corrected. Where something has the new program open and lets nobody delete it, Windows Installer leaves the old one beside it and plans the exchange for the next restart. The package's own last rollback action then deleted the old program and the plan. An agent ran, but the failed upgrade's, under the old version in Windows' list, and no restart changed that.

- **With the program held open from the end of the upgrade until the rollback was over,** it happened every time, on Windows 10, 11 and Server 2019. After a real restart the PCs still had the new program. An upgrade that was stopped before the agent was configured left a service that refused to start, on Windows 10 Pro.
- **With the load of `busy-pc`,** a failed upgrade again and again, each from a clean installation:

| Windows | Scanner | Wrong program before | Wrong program after |
| --- | --- | --- | --- |
| Windows 11 Pro `26300.10253` | also reads other files | 1 of 30 | 0 of 30 |
| | reads only the agent's files | 6 of 15 | 0 of 15 |
| Windows 10 IoT Enterprise LTSC `19044.7943` | also reads other files | 0 of 30 | 0 of 30 |
| | reads only the agent's files | 0 of 15 | 0 of 15 |
| Windows Server 2019 `17763.9625` | also reads other files | 0 of 16 | 0 of 16 |
| | reads only the agent's files | 1 of 8 | 0 of 8 |

- **When nothing helps:** held for more than the 20 seconds that setup tries, the new program stays and event 104 says so. After a real restart the old one was back and running, with its protection, on Windows 10 LTSC, Windows 11 and Server 2019, although a second try had been refused in between.
- **Four new cases** hold the files at set moments: `busy-taken-back-while-held`, `busy-repair-taken-back-while-held`, `busy-over-the-scripts-taken-back` and `busy-old-program-held-for-a-while`. All 69 cases pass on the three VMs with Defender on, `busy-pc` in 136 s on Windows 10, 107 s on Windows 11 and 239 s on Server 2019. The loop and the restarts ran with one more build, which differs only in the program's self-check. The agent before it fails the first two on Windows 10 Pro; the third was not tried with it, and of the fourth only the repair fails, over a file that is left.
- **Native tests** (`pk_`) on Windows 10 Pro: 52 of 52 as `SYSTEM`.
- **A loop on a VM that has just been restored measures something else.** The clock jumped by 29 hours during an installation, and Windows went on with both products on its list. Those rounds were thrown away.

### Limits

- ARM64 runs in CI only.
- The old load was not tried on Server 2019 with the correction.
- The scanner is a program of the test. No real virus scanner other than Defender was there.

## 22. Group Policy (`P4.4b2`)

Recorded 2026-12-24. The agent's package, installed by a Group Policy software installation in a real domain. The rules are PK-29 to PK-32 in [installer.md](spec/installer.md), and the steps for an administrator are in [the package's guide](../installer/windows/msi/README.md#group-policy).

**Answer.** It works. A PC has the agent, in signed-script mode, after two restarts. The package gets the server's address and the name of the protected input in a transform, and a startup script brings the token from a share. The token was found in the token file on the server, in the protected input and in the service's protected copy, and nowhere else on either machine.

- **The domain.** Windows Server 2019 Standard (`17763.9625`) as the only domain controller and Windows 10 Pro `22H2` (`19045.6466`) as the client, both from their clean checkpoints, on a private network. The server answered DNS only to the client, and there was no DHCP server. Defender was on in both.
- **The policy** was made in Microsoft's Group Policy Management Editor (`gpme.msc`) on the server: the package as **Assigned** through **Advanced**, with its transform, and the startup script with the trust line as its parameter. The settings for hardened paths and for waiting for the network were made with Microsoft's `GroupPolicy` module.
- **The package** is the unsigned one of CI run `51696866664`, on `b1c03d3`, with `P4.4b3`. It names a server that does not exist, so nothing was enrolled. Enrolling was shown in section 12.
- **The marker** was inside a token that is well formed and unknown to every server. The search is `across-restarts.ps1`, on both machines, with PowerShell logging and transcripts, command-line auditing, installer logging and Group Policy's own debug logs turned on.

### What happened

| Start of the PC | Result | Where the token was on the PC |
| --- | --- | --- |
| The first with the policy, on a PC that had been in the domain | The package waits (event 1112), the script brings the input | `enroll.input` |
| The first after joining the domain | The package is tried without an input and refused (113), nothing stays, the script brings the input | `enroll.input` |
| The second | Installed in 3 seconds, before anybody could sign in. Running, in signed-script mode, input erased | `enroll.token` |
| A package that fails at the end | 1603, everything taken back | During: both files. After: `enroll.input` |
| The power is cut in the middle of the installation | The next start installs | During: both files. After: `enroll.token` |
| The PC is not in the group | The script is refused (1130, with the reason in 140) and brings no input. In a first round with the package of `fa88b6a`, the package was refused as well (113) | nowhere |
| Token file deleted, PC without the agent | The script deletes the input that it had written and says so (141) | nowhere |
| Token file deleted, then removed in the policy, "Immediately uninstall" | Removed at the next start: service, program, state folder and its record are gone. The script writes nothing | nowhere |

- **Planted leaks.** A marker in a second transform and one in a second script's parameter were found, among other places, in the domain's shared folder, the client's copy of the policy, its registry, the cached transform, installer logs, Group Policy's debug log, transcripts, the PowerShell logs and the Security log. Standard users may read most of these.
- **Who can read it.** A user of the domain and a computer account outside the group were refused the token file. The user was refused the files on the PC as well. Both can read the package, and neither can change it.
- **Every file of both system volumes,** from shadow copies, with the agent installed: 236,592 files on the PC and 375,205 on the server, the whole registry and every event log. The token was in `enroll.token` on the PC and in its file on the server.
- **The tests.** `install-with-transform` and `install-by-startup-script` of `lifecycle.ps1` passed on this Windows 10. The second package there was not a newer version but one of the same version with other contents. CI has a newer one.

### What we learned

- **The order is the wrong way round for us.** Windows applies software before it runs startup scripts, so one start is never enough.
- **With the token file still on the share, a removal is followed by the token.** The script runs right after the removal, finds no agent and writes the input again. The guide says to delete the file first.
- **Group Policy does not bring back an agent that was removed on the PC.** Four restarts, `gpupdate /force` and "Redeploy application" did not install it.
- A server that does not answer costs 31 seconds for each try. The script stops after about a minute.
- A refused first install leaves no event source behind, and `Get-WinEvent -FilterHashtable` with the name `OwnRMM` then fails. The guide has a command that works.

### Not tried

- More than one domain controller, a read-only one, other versions of Windows as the client, and ARM64.
- A newer package through the policy's **Upgrades** list.
- Fast startup, and a policy that lets only signed scripts run.

## 23. A release that the agent checks and fetches (`P4.5b`)

Recorded 2026-12-24. What an agent does with the offer of a new version when the server lies. The rules are in [self-update.md](spec/self-update.md).

**Answer.** An agent took a release that the real signing tool had signed, and refused every other. It stops before it replaces itself, which is `P4.5c`'s.

- **How it was run.** A lying server over TLS 1.3 offered manifests and files to each PC. Defender was on. Both PCs were restored to the clean checkpoint before and after. The agents were lab builds that trust the public development key, because an agent that ships trusts no release key yet.

| Windows | Checks passed |
| --- | --- |
| Windows 11 Pro (`26300`) | 35 of 35 |
| Windows 10 LTSC (`19044`) | 35 of 35 |

- **Each refusal came back with its reason.** Nothing was fetched for an offer that was refused, and Windows' own event 4688 shows that no program was started.
- **Native tests** of the update code: 13 of 14 passed as an administrator over SSH. The other one, `up_9_the_running_agent_can_store_a_policy...`, needs DPAPI, which has no key in such a logon. As `SYSTEM` all 5 of the Windows part passed, that one included. On the build VM the 355 tests of `ownrmm-agent-core` that need no database passed.

### Limits

- The swap, the probation of a new agent and the way back were not run on Windows. `P4.5c1` built and proved them (section 24).
- Windows Server 2019 and ARM64 were not in this round.

## 24. An update from the offer to its end (`P4.5c1`)

Recorded 2026-12-25. An agent replaces its own program, and goes back if the new one does not prove itself. The rules are in [self-update.md](spec/self-update.md).

**Answer.** On four versions of Windows every update ended with exactly one agent running, whose program was the right one and whose identity, settings, journal and retired keys were untouched. That held for a new agent that works, one that ends at its start, one that never connects and one whose heartbeat is never acknowledged. It held for a power cut and for a crash of the recovery service at each step of the swap and of the way back, and for the faults below.

- **How it was run.** A server on the Mac offered signed releases to each VM over TLS 1.3. The agents were release builds that trust the public development key and that can be held at a named step, so that a cut or a crash meets exactly that step. A cut switches the VM off at the host. Defender was on, without an exclusion. All results are from one build, where nothing else is said.
- **What was checked after each case:** the service runs and starts with Windows, one process, the hash of its program, its connection to the server, the reported outcome, no recovery service, an empty update folder, no file beside the program, nothing scheduled for the next restart, the same identity, settings and journal, and the program's access list.

| Windows | Build | A whole update, 4 endings | Every step | Faults |
| --- | --- | --- | --- | --- |
| Windows 11 Pro `26H2` | `26300.10253` | 4 of 4 | 16 power cuts of 16 | a dead recovery service, 2 of 2 |
| Windows 10 IoT Enterprise LTSC `21H2` | `19044.7943` | 4 of 4 | 15 crashes of 15 | restarts, a full disk, a dead recovery service, 7 of 7 |
| Windows 10 Pro `22H2` | `19045.6466` | | | the program held open, an agent that does not stop, damaged records, quarantine, programs that Windows does not start, 14 of 14 |
| Windows Server 2019 Standard `1809` | `17763.9625` | 4 of 4 | 16 power cuts of 16 | damaged records, quarantine, 5 of 5 |

A good release was installed after 51 to 66 seconds. One that ends at its start was taken back after 24 to 37 seconds, and one that never connects after 120 to 138.

**The steps** at which the power was cut and the service was ended: before and after each write of the transaction record, before and after each rename, after the outcome, and after the registration is gone. After a cut on the way in the old agent runs. After a crash the update goes on if it had not yet told the agent to stop, or if the new agent was already on probation; in between the old one goes back. After `committed` both keep the new one.

**The faults:**

| What happens | How it ends |
| --- | --- |
| The program is held open before the swap, by a reader that shares nothing or only reading | `failed`, `swap_denied`. The agent has never stopped |
| The same with a scanner that lets others delete | The update goes on |
| The same scanner on the way back | The old agent is back at once |
| A reader that does not let others delete, for 200 seconds on the way back | The old agent is back once the reader has let go |
| The old agent answers the stop and does not end | `failed`, `stop_timeout`. The old agent runs again |
| The old agent's process is frozen | Windows ends it after 60 seconds, and the update goes on |
| No byte is free on the disk from the beginning of the swap on | A good release is installed, thanks to the spare file |
| The same on probation, and the spare file is gone too | The old agent runs again at once. The outcome follows when there is room |
| The transaction record is damaged | The old agent, `record_unreadable` |
| The update record is damaged, or gone | It comes back from the copy |
| An ordinary restart of the PC on probation | The old agent, `restarted` |
| A restart after the update | The new agent stays |
| No good program is left | The agent's service is disabled, and event 140 and `updates show` say so. A good copy ends that by itself |
| The recovery service is dead for good | After 10 minutes the agent that runs takes over. A new one that had proved itself stays, and one that never connects is taken back |
| Windows does not start the new program for its self-check | `failed`, `self_check`. The agent has never stopped |
| Windows does not start the recovery service's program | `failed`, `not_prepared`. The agent has never stopped |

- **The rename under power cuts.** On Server 2019 a loop replaced a program with the rename of W-13 until the host cut the power. After each of 17 cuts the file was one of the two whole programs.
- **Defender's rule against rare programs** (`01443614-cd74-433a-b44e-2ecdc07bfc25`) was on in one update on each of the four, on Windows 11 and LTSC with an earlier build, and blocked nothing. That proves little: on Windows 10 Pro it did not block a program either that was compiled a moment before, although Defender's cloud was reachable. So the last two rows of the table stand in for it: there Windows itself refused to start the program.
- **A server that is full** (UP-7). A later build got `503` or `429` four times in a row, which is more than the three tries of a day. It asked again after 37, 32, 38 and 40 seconds, got the release the fifth time, installed it, and had said `downloading` once. With that build Windows 10 Pro passed 11 cases again: the 4 endings, the damaged records, the agent that does not stop, and the program held open before the swap.
- **In CI and with the real package:** the four `update-*` cases of [lifecycle.ps1](../installer/windows/msi/lifecycle.ps1) passed on all four with release builds, which have no lab switch. On Windows 10 Pro and Server 2019 so did the 69 older cases, `busy-pc` included.
- **Native tests** with "recovery" or "update" in their names: 20 of 20 as `SYSTEM` on all four. As an administrator over SSH 18 of 20: the other two need DPAPI, which has no key in such a logon.

### What we learned

- `MoveFileExW` replaces no file that anybody has open. A rename with POSIX semantics does, if the reader lets others delete (W-2, W-13).
- After several cuts in a row Windows starts its repair screen instead of itself. On a VM that is cut again and again it has to be turned off first.
- A frozen process is no service that refuses to stop: Windows ends it after 60 seconds (W-15).

### Limits

- The packages of the 73 cases were built before that last change.
- The first rounds ran with earlier builds and found four faults, which are named in section 14 of the rules. The numbers above are from the last of those builds alone. After it one thing changed: what the agent does when the server is full (above).

### Not tried

- Sleep, hibernation and fast startup: the VMs know none of them (Q-181).
- ARM64 in the lab. CI runs the four `update-*` cases there.
- A package beside an update. That is section 25.
- A power cut on a physical disk with a cache of its own.

## 25. A package, a removal and the scripts beside an update (`P4.5c2`)

Recorded 2026-12-25. What Windows Installer, a removal and the unsigned scripts do while the agent replaces its own program, and afterwards. The rules are PK-25 to PK-27 in [installer.md](spec/installer.md).

**Answer.** A package that is older than the agent is refused, and the newer agent runs on. In the middle of an update a package wins if it succeeds, and changes nothing if it is refused, cancelled or cut off. A removal takes the update with it. The scripts wait.

- **How it was run.** 14 new cases of [lifecycle.ps1](../installer/windows/msi/lifecycle.ps1) with release builds, which have no lab switch, in an ordinary administrator's prompt with Defender on. A server and power cuts at the host were used on Windows 10 LTSC, with lab builds.

| Windows | Build | All cases of `lifecycle.ps1` | Native tests as `SYSTEM` |
| --- | --- | --- | --- |
| Windows 11 Pro `26H2` | `26300.10253` | 87 of 87 | 74 of 74 |
| Windows 10 Pro `22H2` | `19045.6466` | 87 of 87 | 74 of 74 |
| Windows Server 2019 Standard `1809` | `17763.9625` | 87 of 87 | 74 of 74 |
| Windows 10 IoT Enterprise LTSC `21H2` | `19044.7943` | 87 of 87 | 74 of 74 |

| What happens | How it ends |
| --- | --- |
| An older package, as an upgrade or a repair, after the agent has replaced itself | Refused with event 125, which names the version that is needed. The newer agent runs |
| The same over an agent of the scripts | The same |
| A package of the same version | It is taken |
| The update record is damaged | Refused with event 126. With a new record it is taken |
| A package on probation of another program | The package's agent stays: `failed`, `superseded` |
| An older package on probation | Refused, and the agent from before the update is back |
| A package that is cancelled after its agent has run | The same |
| A package that is killed in the middle, and then a refused one | The same, twice: Windows takes the killed one back only then |
| Another program is moved over the package's before it starts | The package fails with event 111 |
| A second package is refused and a third cancelled before the recovery service has seen the first | The first one stays |
| Quarantine, and a package that is cancelled | Quarantine again |
| Quarantine, and the package of the old version | Cured |
| Quarantine with both records damaged | Event 126. After `updates new-record` the package cures it |
| `install.ps1`, `uninstall.ps1` or `ownrmm-agent uninstall` | Refused. The agent runs on |
| A removal, and a removal that is cancelled | Nothing is left; the update ends by itself |

- **With a server:** a package that was installed on probation connected as the same PC, and the server got `failed` with `superseded`.
- **Real power cuts,** 1.5 to 6 seconds after the package had begun on probation: 5 of 5 ended with the old agent and nothing else, and the same command installed the package afterwards.

### What we learned

- **Windows takes an installation that was cut off back when the next one of anything runs,** and brings back the program that it had saved. Before our correction that was the program that had failed meanwhile (PK-18, item 6).
- Windows Installer puts back the program that was on the disk, and not the one that it had installed.
- Server 2019 refused a repair that a standard user had started, before any action of ours ran.
- The recovery service rests after five starts in ten minutes (UP-11). A test that starts it often has to delete its count.

### Limits

- The runs with a server and the power cuts used a build from right before the last change. That change is in one rollback action: it does nothing if Windows has brought the same program back. Everything else in this section is from the last build.
- After the 87 cases the script got another way to read the agent's program while an update runs (`5a351c7`). The 14 new cases and the four `update-*` cases passed again with it on all four machines, 72 of 72.
- The native tests are those with `pk_`, "recovery" or "update" in their names. As an administrator over SSH three of them fail on every machine, because that logon has no key for DPAPI.

### Not tried

- A cut-off first install over an agent of the scripts in the middle of an update (installer.md, section 7).
- A program that holds the recovery service's entry open during a removal. It is in the simulated tests.
- ARM64 in the lab. CI runs the cases there.

---

## 26. Mass deployment (`P4.4`)

Recorded 2026-12-25. The agent's package brought to PCs in the three ways of [the guide](deploying.md), each with a token that had run out, a new token and a real enrollment, and as a download on a fresh Windows 10 and 11. The rules are PK-29 to PK-37 in [installer.md](spec/installer.md).

**Answer.** All three ways install the agent, and the server accepted each PC within seconds. A token that has run out leaves an agent that is not enrolled, and the same line with a new token cures it. The token was found only where it belongs. Windows warns about the downloaded file, because nobody has signed it, and lets it be installed. Defender said nothing.

- **The program** in the first three parts is the shipping build of `02beb91`, versions `0.1.0` and `0.2.0`, without a feature. For a server of the lab one thing was changed in the finished file: the place of one public root certificate (57 and 89 bytes) holds the lab's own. So no option, no script and no other code differed from what ships. Where it says "unchanged", the file was not touched.
- **The server** ran on the development machine with a throwaway database. Each PC reached it as `agent.ownrmm.test` on port 443 through a tunnel on its own loopback.
- **The token** had a marker in it and was one that the server knew. So the search and the enrollment are of the same run. The search is `across-restarts.ps1`, with PowerShell logging and transcripts, command-line auditing and installer logging turned on.
- Defender was on in every run.

### Group Policy

Windows Server 2019 (`17763`) as the domain controller, Windows 10 Pro `22H2` (`19045.6466`) as the client. The policy was made in Microsoft's editor.

| Start of the PC | Result |
| --- | --- |
| First | The package is refused without an input (113), and the script brings it |
| Second | Installed, in signed-script mode, and enrolled |
| After a newer package was added to the policy | Upgraded at this one restart: the same device, now `0.2.0`. The editor had entered the old package under **Upgrades** by itself |
| After the token file was deleted and both packages were withdrawn with "Immediately uninstall" | Removed. The server was told nothing, because the tunnel was not up yet when the PC started |
| Again from the beginning, and the token runs out between the first and the second start | Installed. The server refuses the token, and the agent erases it (Q-175) |
| Then a new token on the PC | **`msiexec /fomus` with a copy of the package failed** (1603, error 1706): Windows looked for the package on the share. `install-agent.ps1` repaired it, and so does `/fvomus`. A copy under another file name is refused either way |

The token was in its file on the server, in `enroll.input`, and nowhere on the PC once it was enrolled: 236,845 files of the volume, the whole registry and 1,171 event logs. On the server it was also in three transcripts of our own remote sessions, which had handed it over; the search before those found only the file. Both planted leaks were found.

### The job of another management tool

A stand-in on Windows 11 Pro `26H2` (`26300.10253`): a program of its own, 32-bit and 64-bit, that runs as `SYSTEM` in session 0, puts the files into a folder of its own, gives the token to a batch file as an environment variable, has no console, and keeps the output. **No real product was tried.**

| Job | Exit code |
| --- | --- |
| A token that has run out | 2, and it says so |
| The same job with a new token | 0, enrolled |
| A newer package | 0, the same device |
| An older package | 1, with the reason. The input is deleted again |
| Another SHA-256 than the one named | 1. Nothing was written |
| The same package again, from a 64-bit tool | 0, the same device |

The token was nowhere: 200,981 files of the volume, the registry and 1,210 event logs. Two planted leaks, a token on a command line and one in the output, were found.

### One line of PowerShell

Typed into an administrator's window on Windows 10 Pro and Windows 11 Pro, with all three files marked as downloaded from the internet and Windows' own execution policy. The token was typed at the prompt. First one that had run out (exit code 2), then a new one (0, enrolled). The token was nowhere, and a marker typed at the prompt of PowerShell itself was in its history, its transcript and its logs.

### What Windows says about the download (`R-3`)

The unchanged package, on a new account of a freshly restored VM, with Defender, SmartScreen and, on Windows 11, Smart App Control as Windows sets them up. Edge `159.0.4402.78` downloaded it from the development machine, and marked it as coming from the internet. Its SHA-256 is `43d4d13fe55c0f3108cd607cd6d6adf76fbbb1debcdab9ed98404825dd1d52fd`, and the program's `28564813d6c22524d8fdc6800d5481601cd0d63b1edf39350d819941aa349b73`.

| Who | Windows 10 Pro | Windows 11 Pro |
| --- | --- | --- |
| Edge | "isn't commonly downloaded. Make sure you trust ownrmm-agent-x64.msi before you open it" | The same. Then "Microsoft Defender SmartScreen couldn't verify if this file is safe because it isn't commonly downloaded", "Publisher: Unknown", with **Delete** as the button and **Keep anyway** behind its arrow |
| SmartScreen, at a double-click | "Windows protected your PC" | "Windows protected your PC", "Publisher: Unknown publisher", with **Run anyway** after **More info**. A file that Edge was told to keep went on to Windows' question for administrator rights without it |
| Defender (engine `1.1.26110.10`, signatures `1.467.166.0` to `1.467.168.0`) | No detection | No detection |
| Smart App Control | Not in Windows 10 | In evaluation, as Windows sets it up. It let everything run |

SmartScreen does not ask when `msiexec`, a job or the script starts the installation.

**Smart App Control turned on** (`VerifiedAndReputableDesktop` enforced, on the same VM). The agent that was there went on running. An upgrade, a first installation from a package marked as downloaded, and the bare program all ran. In the same hour it blocked an unsigned test program of ours (event 3077). So it was at work, and Microsoft's service had judged this build harmless. **That says nothing about the next build.**

### A planted package (`PK-38`)

Found while this step was read again, on Windows 11 Pro, with the package as it was before. A package with the same product code and package code and another program was put in place of the real one.

| Repair | Windows took the package from | The planted program |
| --- | --- | --- |
| `msiexec /i` with the real package in another folder | The folder that was named | Did not get in |
| `msiexec /fomus` with the product code, by an administrator | The folder of the installation, where the planted one lay | **Ran as `LocalSystem` and stayed** |
| The same after the agent had taken that folder off the record | A mounted disc image without a name, made on another PC | **Ran as `LocalSystem` and stayed** |
| The same after it had taken the discs off as well | Nowhere: "Failed to resolve source" | Did not get in. The agent ran on |

### The cases of the package

With the agent that has PK-38, on `02beb91` with this step's files, Defender on, from the clean checkpoint:

| Windows | Build | Cases passed |
| --- | --- | --- |
| Windows 10 Pro `22H2` | `19045.6466` | 92 of 92 |
| Windows 11 Pro `26H2` | `26300.10253` | 92 of 92 |
| Windows Server 2019 Standard `1809` | `17763.9625` | 92 of 92 |

In the full runs `install-script-during-a-removal` failed on all three, because the case had been changed to look for a text that the old script does not have. The case was put right and passed on all three by itself. A repair that a standard user started ended with 1603 on all three, and changed nothing.

Afterwards the stand-in's job ran again on Windows 10 and 11 with this agent and the final scripts: a token that had run out (2), a new one (0) and a newer package (0, the same device).

### Not tried

- Installation through a real management tool. The later [Datto diagnostic](#48-datto-rmm-policy-check) stopped before MSI (`P4.4d`).
- Group Policy with the agent that has PK-38. The package's part of it is in the cases (`install-announced`, `repair-sources-after-other-events`).
- A product entry that a user makes for themselves under the code of the package.
- The words of Windows' question for administrator rights: it is on a desktop that no program can read.
- A policy that lets only signed scripts run, and an App Control policy of an organisation.
- A download from a public address, which may have a reputation of its own.
- ARM64. CI runs the cases there.

---

## 27. The notice before a restart (`P3.2c`, 2026-12-25)

A build with `lab-install`, installed as the service, showed the notice that a file asked for. It restarts nothing (`WU-136`). Two people were signed in: the VM's own user, and a throwaway standard user. The attacks ran as that standard user, from a program that opened the notice's process with every right. Defender was on. After each case the log said what the service made of it, no process of a notice was left, and the service ran on with the same number of handles (Windows 10: 233 to 245 while a notice was open and 231 to 237 after it; Server 2019: 187 to 192 and 179 to 184; Windows 11: 246 to 259 and 244 to 251).

| Case | Rule | Windows 10 LTSC 21H2 (19044.7943) | Server 2019 (17763.9625) | Windows 11 Pro 26H2 (26300.10253) |
| --- | --- | --- | --- | --- |
| Two people, each with a notice in their own session; nobody has the keyboard taken away | `WU-84`, `WU-85`, `WU-132` | yes | yes, both active at once | yes |
| The process has one pipe handle, with access `0x2`; no standard handles, no handle of the service, no child process | `WU-85`, `WU-130` | yes | the same | as on Windows 10 |
| The process has one privilege, `SeChangeNotifyPrivilege`, also for the built-in Administrator, and runs in a job | `WU-85` | not looked at | yes | yes, for a standard user and an administrator |
| What the handle allows | `WU-130` | write only. Read, look, change of mode, more rights and a new access list each refused, error 5 (a probe that hands over a pipe in the same way; the native test asks the agent's own pipe the same on Windows 11) | access `0x2`; more rights refused, error 5 | access `0x2`; more rights refused, error 5 |
| A message of an unknown kind; one byte; the wrong identifier | `WU-88` | `malformed`, both notices withdrawn | the same | as on Windows 10 |
| 50 MB in one write; good messages without end | `WU-88` | `malformed`; the write ended with error 109, the flood with its 12th message and error 232 | the same | as on Windows 10 |
| Killed, while another program keeps a copy of the handle | `WU-88`, `WU-90` | `ended`; the copy was dead afterwards (error 232) | the same | as on Windows 10 |
| The handle taken out of the process and closed | `WU-90` | `ended` | the same | as on Windows 10 |
| Frozen from its first moment | `WU-87` | `not_shown` after 32 s | `not_shown` after 31 s | `not_shown` after 31 s |
| Frozen after it was shown | `WU-135` | counts as shown | the same | as on Windows 10 |
| `WM_CLOSE` and the close command | `WU-132` | nothing happens | the same | as on Windows 10 |
| A click in the first 1.5 s | `WU-132` | the button is off | the same | as on Windows 10 |
| One agrees; then both; then an answer after the end | `WU-76`, `WU-89` | goes on; over; error 232 | the same | as on Windows 10 |
| One agrees, the other snoozes | `WU-76` | snoozed for both | the same | as on Windows 10 |
| No snooze left, and one is forged | `WU-89` | no button; dropped | the same | as on Windows 10 |
| The time runs out | `WU-76` | after 20 of 20 s | the same | as on Windows 10 |
| Somebody disconnected, `away_sessions` at `wait` | `WU-77` | nobody has a notice | one locked during the notice: everybody's is withdrawn | as on Windows 10 |
| One disconnected and one locked, `after_notice` | `WU-77` | both have one | one active and one locked: both have one | as on Windows 10 |
| Nobody signed in, the sign-in screen up | `WU-131` | nothing is started | the same | as on Windows 10 |
| Somebody signs in during a notice | `WU-78` | everybody has a new one after 6 s | everybody has a new one | everybody has a new one |
| Somebody signs out during a notice | `WU-90` | no failure, the other's goes on | the same | as on Windows 10 |
| The service is killed | `WU-85` | no notice is left after 0.4 s | the same | as on Windows 10 |
| Notice mode as `SYSTEM`; as the user, without the service | `WU-84` | ends at once; ends after 10 s, no window | not tried | ends at once; ends after 11 s, no window |
| A text that imitates a security alert, with reversed letters, stacked marks and a link | `WU-132` | plain text in its frame, nothing else moved | not tried | plain text in its frame, nothing else moved |

A notice that was made small came back when a minute was left, without taking the keyboard (all three). On Windows 10 and Windows 11 a snooze of 15 minutes ended after 15 minutes, and the next notice offered none (`WU-74`).

**What Windows says of a session.** `WTSINFOEX` said *unlocked* for an active session, *locked* after `LockWorkStation`, *locked* for a disconnected one, and *unlocked* again once it was back at the console. That was so on Windows 10 and Windows 11; on Server 2019 only the active and the locked session were looked at. At the sign-in screen `WTSQueryUserToken` answered `ERROR_NO_TOKEN` with no user name. Asked every few milliseconds during a sign-in, the name and the token came together.

**Seen and not solved.** Windows' first sign-in page (*Choose privacy settings*) covers every window, and the notice too. So does the Start menu while it is open, which Windows 11 opens by itself at a user's first sign-in (Q-195).

**Beside it,** the four native tests of the notice passed on Windows 11 Enterprise LTSC (26100.10253), among them a user who takes a half-finished write back while the service reads (`WU-88`).

**State of the machines.** Each run began from the older checkpoint that has somebody signed in to Windows, because a notice needs a person. Afterwards each of the three went back to the newest clean checkpoint and passed `check-clean`.

## 28. The agent's loop beside a policy cycle (`P4.3b1`, 2026-12-25)

One policy cycle of the real engine, with writes to Defender, on Windows 11 Pro 26H2 (26300.10253) as `SYSTEM` in Session 0, with Defender on. A lab build timed each turn of the loop. For the second row, the service `winmgmt` and every `WmiPrvSE` were frozen for 40 seconds, 6 seconds before the cycle began.

| Case | Rule | Turns of the loop | The longest | What came of it |
| --- | --- | --- | --- | --- |
| As usual | `RT-51` | 6 in 0.32 s | 39 ms | the cycle was finished |
| Windows' management service answers nothing | `RT-51` | 681 in 34.3 s | 34 ms | the cycle was finished once the service answered |

In both rows the loop asked for the machine's capabilities after each turn, and an answer counted as old after 5 seconds. The longest of these looks took 0.1 ms. The same question asked on the loop itself, as `hello` did before, took 37.5 seconds in an earlier run with the service frozen.

**Beside it,** the native tests on Windows 11. As an administrator over SSH 174 passed and 9 failed, all of which need the data protection key of a real logon. As `SYSTEM` 181 passed and 2 failed, which make their ordinary user out of an administrator's token. One test, `p1_6h`, stopped early both ways, so its later checks were not seen here.

**Not tried:** Windows 10 and Windows Server 2019; an event log service that does not answer (a test on the Mac stands in for it); a real connection to a server during the freeze.

## 29. Terminals inside the agent (`P4.3b2`, 2026-12-25)

Real terminals through ConPTY, as `SYSTEM` in Session 0, with Defender on where the table says *service*. No server took part: the tests, and in the last two rows a lab build of the service, opened the terminals. Each flood was a loop of `cmd` that prints without an end, with nobody reading, and a `ping` for minutes beside it.

| Case | Rule | Windows 10 (Pro 22H2, 19045, and LTSC 21H2, 19044) | Server 2019 (17763) | Windows 11 (Pro 26H2, 26300.10253, and Enterprise LTSC, 26100.10253) |
| --- | --- | --- | --- | --- |
| Two terminals at once, 20 marked lines each: each shell heard only its own | `RT-18` | yes | yes | yes |
| Ended in a flood, by a close, a stop after 20 resizes and an announced sleep: until everything was gone | `RT-34`, `RT-36`, `RT-49` | 4 to 7 ms | 8 to 25 ms | 8 to 28 ms |
| Ended in a flood by the limit of time | `RT-27` | yes | yes | yes |
| Handles of the agent after that | `RT-34` | one more for each terminal, which Windows itself keeps | the same | as before |
| The shell exits: its code, its last words, and the `ping` it started is gone | `RT-33`, `RT-34` | yes | yes | yes |
| Own folder for `TEMP` and the profile, no history, folder deleted | `RT-32`, `RT-41` | yes | yes | yes |
| A program planted in the current directory | `RT-32` | does not run by its name | the same | the same |
| A link in place of the terminal's folder | `RT-32` | the link goes, what it names stays | the same | the same |
| Text that no program reads | `RT-52` | the console host stops at 118 MB and drops the rest | the same at 121 MB | the console host ends after 1.5 MB of text, and its terminal with it |
| A process with an open terminal is killed | `RT-36` | nothing is left | nothing is left | nothing is left |
| *Service*, two terminals in a flood, `Stop-Service` | `RT-36` | stopped after 504 and 771 ms, nothing left | 520 ms, nothing left | 505 ms (Pro), nothing left |
| *Service*, two terminals in a flood, killed | `RT-36` | nothing left after 50 and 61 ms; the next start deleted the folders | 42 ms, the same | 44 ms (Pro), the same |

**The handle that Windows keeps.** A pseudoconsole that is made and closed with nothing else around it leaves one handle to its ended console host in the process, on Windows 10 and Server 2019. The agent does not search for it (`Q-205`). A hundred pseudoconsoles left 100 handles, and less than 50 KB of memory on the whole PC, which is the noise of that measurement.

**A check of the check.** With the look for a link taken out, the test for it failed: the file behind the link was gone.

**Not tried:** a real sleep (`RT-49`), which no lab VM can do; the handler was called with Windows' numbers instead. Windows 10 1809 as a client. A terminal that a server opened, which is `P4.3b`.

**State of the machines.** All but the build VM went back to their clean checkpoint and passed `check-clean`.

## 30. A rollout ring by ring (`P4.5d2`, 2026-12-25)

A real `ownrmm-server` with its own PostgreSQL, a release store and TLS 1.3 in front, and real agents as the installed service, enrolled over the network. The operator used the API with a fresh proof. All programs were lab builds that trust the development release key, and the manifests were signed with that key. Defender was on, and found nothing. The waiting time was 0 hours, so this says nothing about a wait of days.

**A release that cannot connect (0.2.2), then a good one (0.3.0)**

| Case | Rule | Windows 10 LTSC 21H2 (19044.7943) | Windows 10 Pro 22H2 (19045.6466) | Server 2019 (17763.9625) |
| --- | --- | --- | --- | --- |
| First rollout of 0.2.2: who is offered it | `UP-33`, `UP-36` | canary: offered at once after the server's 5 quiet minutes | standard: never offered | critical: never offered |
| Back on 0.1.0 by itself, from the offer | `UP-17` to `UP-23` | 133 s, `timeout_connect` | not in this rollout | not in this rollout |
| Second rollout of 0.2.2, all three as canaries | `UP-32`, `UP-41` | `rolled_back` from the start, never offered again. It stopped the rollout until a person set it aside | back after 107 s, `timeout_connect` | back after 105 s, `timeout_connect` |
| Afterwards | `UP-24` | the old program, no recovery service left | the same | the same |
| Rollout of 0.3.0 | `UP-33` | canary: installed 42 s after the offer | standard: offered only after the canary had passed; 65 s | critical: offered 8 s after the standard PC had passed; 46 s |

The server was restarted twice in the middle: while the canary ran the release that cannot connect, and after the canary had 0.3.0 and before the next ring opened. Both times the rollout went on from what was stored, after the 5 quiet minutes (`UP-41`). No PC was offered a version that it had gone back from.

**A program that Windows does not allow (`UP-9`, `UP-12`)**

| What stands in the way | PC | What came of it |
| --- | --- | --- |
| An App Control policy that denies the candidate's hash | Windows 10 LTSC | The self-check did not start (event 3077). `failed` with `not_allowed` 22 s after the offer. The old agent had never stopped, and no other PC was offered the version |
| Smart App Control on, first build | Windows 11 Pro 26H2 (26300.10253) | The installed agent ran on after a restart and the candidate's self-check ran, but Windows did not start the recovery service, a copy of the installed program (events 7000 and 3077). Nothing was swapped. The reason was still `not_prepared`, which was corrected |
| Smart App Control on, second build, after the correction | Windows 11 Pro, freshly restored | It let everything run: installed 50 s after the offer. Its verdict differs from build to build |
| An App Control policy that denies only the path of the recovery program, after the correction | Windows 10 LTSC, freshly restored | `failed` with `not_allowed` 54 s after the offer (events 7000 and 3077). The old agent ran on, and no recovery service was left |

**Not tried:** a waiting time of hours or days on real PCs, more PCs than places (both are tested with simulated PCs), AppLocker, a virus scanner that blocks the program, and Windows on ARM.

**State of the machines.** All four disposable VMs are back on their clean checkpoint, and each passed `check-clean`.

## 31. Installing by name (`P3.2b5`, 2026-12-25)

- **How it was run.** The .NET cumulative update of December was removed by hand on three machines that came from their clean checkpoint, and Windows offered it again after a restart. The agent was a lab build (`dev-ca,lab-install`), installed as a service with Defender on, and enrolled at a real `ownrmm-server` with PostgreSQL 18 behind a TLS 1.3 proxy. The operator used the API. For the last two rows the PC's connection was turned over to a server made for this, which sends what it wants. The scan was the agent's own, with its real waiting times. Windows 11 ran the program as it was committed; the other two ran one from an hour before, without the corrections of the re-check.

| Case | Rule | Windows 10 LTSC 21H2 (19044.7943) | Windows 11 Pro 26H2 (26300.10253) | Server 2019 (17763.9625) |
| --- | --- | --- | --- | --- |
| Asked for while the PC is offline, then held | `WU-145` | nothing tried, `held`, 6 s after it came back | the same, 16 s after, with a scan of its own first | not tried |
| Asked for again while it is held | `MT-197` | `409`, no job | not tried | not tried |
| Installed by name, outside any window, with an approval still missing | `WU-92` | began 61 s after the request, when the PC had confirmed the policy without the hold; downloaded and installed in 27 s; `verified` by its own scan | 58 s; 56 s for 203 MB; `verified` | through the server that lies: 34 s; Windows' own history has it, and it is no longer offered |
| The same request sent twice by the operator | `PR-158` | one job | not tried | not tried |
| The same job eight times: twice at once, before its start, three times while it runs, after its end, after a restart of the agent | `TM-15`, `PR-231` | not tried | not tried | accepted once, seven duplicates; one download and one install in Windows' own history |
| A server that lies asks for what the PC's policy holds | `WU-146` | not tried | `held`, nothing downloaded | not tried |

No PC restarted: the boot times are those from before. **Not tried on real Windows:** a feature update, a beta or an unknown kind by name, a decline and `observe` (simulated PCs have them), a cancel during a real install, an install that needs a restart, and signed-script mode.

**State of the machines.** The three are back on their clean checkpoint and passed `check-clean`.

## 32. Terminals that a server opens (`P4.3b`, 2026-12-25)

A lab build of the agent as the installed service, enrolled at a real `ownrmm-server` with PostgreSQL 18 behind TLS, whose lab build announces the feature and has a desk that opens terminals. Defender was on. "Flood" is a loop of `cmd` that prints without an end, with a `ping` for ten minutes beside it. After each case but the killed agent, where only the `ping` was looked for (section 29 has the rest), no process of the tree, no console host and no folder was left; a look takes 0.7 to 1.0 s, so "at once" means within that.

| Case | Rule | Windows 10 Pro 22H2 (19045) | Windows 10 LTSC 21H2 (19044) | Server 2019 (17763) | Windows 11 Pro 26H2 (26300) |
| --- | --- | --- | --- | --- | --- |
| Two terminals at once, ten marked lines each: only its own text in each | `RT-18` | yes | yes | yes | yes |
| A typed line until its answer is back on the server | `RT-54` | 53 to 216 ms | 48 to 201 ms | 48 to 146 ms | 63 to 202 ms |
| Flood, 60 sizes in 2 seconds: goes on; then closed until `terminal.closed` | `RT-24`, `RT-34` | 60 ms | 40 ms | 80 ms | 40 ms |
| Flood, nobody reads for 40 seconds: stays connected, stays open, goes on | `RT-23` | yes | yes | yes | yes |
| Flood, the server is frozen and its connection stands: gone after | `RT-13` | 31 s | 31 s | 31 s | 31 s |
| Awake again: that terminal is lost, a new one has nothing of the old | `RT-35` | yes | yes | yes | yes |
| Flood, no act for a limit of 60 seconds; a life of 60 seconds | `RT-27` | 60.0 s, 60.0 s | 60.0 s, 60.0 s | 60.0 s, 60.0 s | 60.0 s, 60.0 s |
| Flood, the connection is cut; connected again, a new one has nothing of the old | `RT-35` | at once | at once | at once | at once |
| Flood, the service is stopped: it says `stopping`, and has stopped after | `RT-36` | 295 ms | 552 ms | 810 ms | 1,309 ms |
| Flood, the agent is killed: the `ping` that the shell had started | `RT-36` | gone after 1 s | the same | the same | the same |
| Flood, the server is killed | `RT-35` | at once | at once | at once | at once |
| Flood, the server asks for the agent's removal: `stopping`, then the report, then removed | `RT-38` | 3 s | 3 s | 3 s | 1 s after the request |
| Handles of the agent after all terminals | `RT-34` | about one more for each terminal, which Windows keeps (Q-205) | the same | the same | as before |

No typed and no printed text was in the agent's log or in the server's (`RT-40`). The lines about a terminal hold its name and a word.
**Not tried:** a real sleep (`RT-49`), Windows 10 1809 as a client, ARM64, a slow or lossy network, and a terminal beside a real installation of updates (`RT-38`, only with stand-ins).
All four went back to their clean checkpoint and passed `check-clean`.

## 33. The local clock (`P3.2d1`, 2026-12-25)

A test program of the agent ran as `SYSTEM`. The time zone was set with `tzutil`, and put back. What the agent's `LocalClock` said was compared with .NET on both sides of four changes of clock, 2026-03-29 and 2026-10-25 in Berlin and 2026-04-05 and 2026-10-04 in Sydney, and with the clock on the wall at that moment.

| Zone | Rule | Windows 10 LTSC 21H2 | Windows 11 24H2 | Server 2019 |
| --- | --- | --- | --- | --- |
| Berlin, Sydney, India, Newfoundland, UTC | `WU-68` | 25 of 25 the same | 25 of 25 | 25 of 25 |
| Berlin and Sydney with the automatic summer time turned off | `WU-68` | 10 of 10 the same | 10 of 10 | 10 of 10 |
| `GetSystemPowerStatus` on a machine without a battery | `WU-151` | `1`, `128` | the same | the same |

**With the automatic summer time turned off, `SystemTimeToTzSpecificLocalTimeEx` still adds the summer hour,** on all three. The first build relied on it and would have opened a window an hour off. With the flag `DynamicDaylightTimeDisabled` the agent now asks `SystemTimeToTzSpecificLocalTime`, which goes by the dates and biases of the zone itself, as Microsoft's page says of the system (S-61). A test on each of the three pins what Windows makes of fixed dates, of no dates and of a standard time with a bias of its own. No machine has a battery, so the other half of `WU-151` was tested with made-up values only.

## 34. Backup results of a real Duplicati (`P4.2a`, 2026-12-26)

Duplicati 2.4.1.2 (stable, x64 with its window), the maker's own installer: size and SHA-256 as its release names them, and a valid signature of Duplicati Inc. as Windows sees it. One disposable VM with Windows 11 Pro and Defender on. The files were made up, the destination was a folder on the same VM, the passphrases were random. Usage reports and the update check were off before the first start. It ran as the service (`SYSTEM`), and a second time under an account without rights. "Reported" is what the agent said in the same look.

| Job | Rule | What Duplicati left | Reported |
| --- | --- | --- | --- |
| Works, and once more without a change | `BK-8` 7 | result `Success`; its begin and end are `S` and `F` without the fraction of a second | `success` |
| An option that this version does not know | `BK-9` | result `Warning` | `warning` |
| The source is missing; the server of the destination does not answer | `BK-8` 4 | an error and its text, no operation, no result | `failed` |
| Dry run | `BK-9` | an operation, no result; `S` and `F` are its own | `unknown`, `result_missing` |
| Never run | `BK-8` 9 | nothing | `never` |
| A backup runs, after a good one | `BK-8` 6 | a new operation; **`S` and `F` still name the good one** | `not_finished`, before the change `success` |
| The same, and the service was killed | `BK-8` 6 | the same | `not_finished`, before the change `success` |
| A script of the job hangs before the backup; the job waits behind another | `BK-8` (a) | nothing | **the word of the run before, `success`.** Only "late" finds it (`BK-18`, item 5) |
| Stopped gently by hand | `BK-8` 3 | result `Success` with `Interrupted`; `S` and `F` name the run before | `interrupted` |
| Aborted by hand | `BK-8` 3 | result `Error` with `PartialBackup` and `Interrupted`, and an error | `interrupted` |
| Afterwards a check and a compaction | `BK-9` | more operations and results, none of them a backup | the backup before them |
| The job of an ordinary user in their own folder | `BK-2` | the same as the service | `success`, in `user_local` |

Before the run the reader called every job of this version `elsewhere`, because it writes the bare name of a job's database and no path (`BK-6`).

A look took 4 to 44 ms with 11 jobs. None failed while a backup ran, with the server's database in a rollback journal and the job's in a write-ahead log.

| What the ordinary user tried | Rule | Result |
| --- | --- | --- |
| Open, list or rename the machine's folder; give the server's or a job's database a second name; write a file there | `BK-3` | refused by Windows: the folder is open to `SYSTEM` and Administrators alone |
| Hold the own database with no sharing; hold it with an oplock that is never answered | `BK-3`, `BK-4` | `busy` after 0.6 s |
| Put a junction to the machine's folder in place of the own | `BK-3` | `untrusted_place` |
| Junk in the own job's database of 200 MB; junk in the own server's database | `BK-5` | `damaged` |

In each of them the machine's own jobs were reported as before.

The real agent, enrolled at a real server through a TLS proxy, sent two reports. The made-up passphrase, the password and the account in an address, the folders, the names of the files and Duplicati's encrypted fields were searched in the raw frames, in a dump of the whole server database, in the logs and in every file that the agent keeps. None was there (`BK-11`, `BK-13`).

**Not tried:** another version, Windows 10 and Server 2019, a cloud destination, a partial backup by `--max-backup-runtime` (this version does not know the option), and a user with the right to change the machine's folder. The VM went back to its clean checkpoint and passed `check-clean`, and the installer was deleted.

## 35. A restart by policy (`P3.2d2`, 2026-12-26)

- **How it was run.** The agent was a lab build (`dev-ca,lab-install`), installed as a service with Defender on, and enrolled at a real `ownrmm-server` with PostgreSQL 18 behind a TLS 1.3 proxy. Each PC had a policy of its own: `enforce`, `notify`, a notice of 5 minutes, two snoozes of 15 minutes, a window that is always open, and one update approved by name. A newest cumulative update was taken off by hand and offered again: Windows' own on Windows 11, and .NET's on the other two, where a program kept .NET in use. A throwaway user was signed in at the console.
- **Builds.** Windows 10 ran the program as it is, with its half hour after the start. The other two ran one in which that half hour is a minute, and nothing else is changed. The first two cases ran an agent from before the corrections of the first reading, the others one from after it, and the third notice was seen again in the final one. No case rests on what changed after it.

| Case | Rule | Machine | Result |
| --- | --- | --- | --- |
| Download, install, notice, restart, with nobody touching anything | `WU-73`, `WU-158` | Windows 11 Pro 26H2 | the notice stood 5 min 0 s; the server had the report `restarting` before the call; Windows accepted 1.0 s after the end and was back 14 s later |
| Windows' own cumulative update after that plain restart, without `Commit` | `WU-82` | Windows 11 | complete: build 26300.10253, the package `Installed`, code 2 in Windows' own history |
| The first notice after the agent's start | `WU-79` | Windows 10 LTSC 21H2 | 30 min after it, to the second |
| The person goes away 13 s before the end, and is back 90 s later | `WU-77` | Windows 10 | the notice went within a second, `session_away`; after the return a new one with its 5 minutes |
| Another program has scheduled a shutdown | `WU-82` | Windows 10 | Windows refused with 1190; `restart_refused`; the next notice came 15 min later |
| *Snooze* pressed in the window | `WU-76` | Windows 10 | the notice went; the next one came after 15 min 0 s and offered one snooze less |
| A second person signs in 30 s before the end | `WU-78` | Server 2019 | both got a new notice with 5 minutes, both at once |
| The agent killed during the notice | `WU-80`, `WU-85` | Server 2019 | no window was left; the next agent began the promise anew |
| Both people sign out during the notice | `WU-74`, section 16 item 15 | Server 2019 | the restart came 4 s later; Windows accepted the call without force |
| After the snooze: the end of the last notice | `WU-73` | Windows 10 | 5 min 0 s; Windows accepted 1.6 s later and was back 15 s after that; the .NET update is `Installed`, code 2 in the history |
| Windows says "installed" after 3.5 s, and after the restart the update is not there | `WU-153` 1 | Windows 11 | it was offered again and installed again in the next window, again in 3.6 s. **No notice and no restart followed** in 8 min of watching; the server heard `pending` with `still_required` |
| Windows accepts and does not restart (a build whose call does nothing) | `WU-157` | Server 2019 | after 10 min the state was `pending`, and the third notice opened, **behind the window in which somebody worked**. Corrected: it stays above the others until it is clicked, does not take the keyboard, and does not come back once it is closed. An agent that starts anew shows it at once |

**Seen beside it.** When Windows' own cumulative update was taken off Windows 10 and Server 2019 by hand, their SSH service did not come back after the boot. The two were put back to their checkpoint, and nothing here depends on it.

**Not tried on real Windows:** a machine on its battery, a shutdown with Fast Startup, sleep during a notice, fast user switching, and a server that lies (the simulated PCs have all of them).

**State of the machines.** The three are back on their clean checkpoint and passed `check-clean`.

## 36. The hold on Windows' own updating (`P3.2d4`, 2026-12-26)

A lab build of the agent, enrolled at a real server through a TLS proxy, with Defender on and its real policy. No detection on any machine.

### Windows 10 Pro 22H2 (19045)

| What was done | Rule | Result |
| --- | --- | --- |
| The agent starts under a policy that enforces, with a window | `WU-161`, `WU-171` | held within 1 s of the start of its service; the values `NoAutoUpdate` 0 and `AUOptions` 2, and the task 45 days ahead. A look takes 3 to 8 ms, taking the hold about 30 ms |
| The policy says `leave`, or loses its last window | `WU-16` | given back within a minute, which is what the policy takes to be in force, and the same for the way back |
| `AUOptions` changed to 3 by hand | `WU-167` | the 3 stays, and what was the agent's goes |
| The same two values from a real local Group Policy, seen in both files, and in `ntuser.pol` alone | `WU-166` | recognised as the policy's, never taken or removed |
| The agent killed 40 times at a random moment while it took the hold | `WU-162` | 35 times the whole hold and its task, once one value and the task, 4 times nothing. **Never a value without the task** |
| The agent's service is disabled, and the task's time passed 2 s before a start of the PC | `WU-163` | Windows ran the task 243 s after the start; both values and the task are gone |
| The same with a living agent | `WU-163` | the agent had moved the time 25 s after the start |
| Day 44, and day 45, by a count written into the record | `WU-164`, `PR-290`, `MT-250` | the server says `ending`, the next day and `no_complete_scan`; then `gone`, `limit`. A complete scan with nothing missing brings no hold back |
| A build that ships finds the hold of a lab build | `WU-4`, `WU-16` | it gives it back 1 s after its start, and under a policy that enforces it writes nothing |
| The package is removed; the console removes the agent; the old script removes it | `PK-19`, `PK-21` | values, task, its folder, record, service, state and program are gone |
| The device is revoked | `WU-167`, 22 | the first build gave the hold back only at its next look, up to a quarter of an hour later. The corrected one on Server 2019, below |
| The task's time in eight time zones, from UTC-12 to UTC+14, and around the change to and from summer time in three | `WU-163` | read back to the second |

*What an ordinary, signed-in user could do to the way back* (`WU-163`):

| What the user did | Before the correction | After it |
| --- | --- | --- |
| Made the folder `OwnRMM` and a task with the net's name in the scheduler | Windows allowed both, and refused a task that runs as `SYSTEM` | the same. The agent does not take them for its own, clears them away and makes its own |
| Then switched the task off, deleted it, renamed the folder | possible, although `SYSTEM` had written its own task over the user's: Windows had kept the user as the owner. **The hold was then without a way back** | *Access is denied*, each time, and so is making them again |
| Held the folder open while the agent took a hold | not tried | no value is written, and no hold is there. It is taken once the folder is let go |

**Found here and in no test before:** the task scheduler gives a time back in the zone of the PC, so the first build could not read its own task and took no hold at all. The linker dropped the text by which `agent-cannot-install.sh` knows a build that can take the hold. A revoked agent waited too long. A task that had removed itself left its empty folder.

### Windows Server 2019 (17763)

| What was done | Rule | Result |
| --- | --- | --- |
| The policy enforces, and the `AUOptions` 3 that this server ships with is there | `WU-14`, `WU-161` | no hold, and the 3 stays, also through restarts of the agent |
| An administrator deletes the 3 | `WU-161` | held within a second of the agent's start |
| An administrator writes the 3 again | `WU-167` | the hold is given back within a second, and the 3 stays |
| `gone` after 45 days; OwnRMM installs a .NET update that needs a restart | `WU-165` | `restart_pending`: still `gone`. After the restart the scan says `verified`, and the hold is back 0.7 s after it |
| The device is revoked, and the agent waits an hour for its next try | `WU-167`, 22 | values and task are gone within 1 s |
| The build that is fitted onto `P3.2d2`: held, `leave`, held again, replaced by the build that ships, back, removed from the console | all of these | as above; no detection |

### Does Windows obey it?

Each run from the clean checkpoint, with one .NET update taken off so that Windows offers it, the clock set 25 hours ahead, and `IAutomaticUpdates::DetectNow` once a minute. Nobody was signed in. "Level" is what Windows says that it read.

| Windows | Value | Level | What Windows did by itself |
| --- | --- | --- | --- |
| 10 Enterprise LTSC 21H2 | none | 4 | downloaded after 14 s, installed after 188 s. An earlier run of only 3 minutes downloaded and had not installed yet. Before that, without a new checkpoint: installed after 43 s |
| 10 Enterprise LTSC 21H2 | the hold, there before the start of the PC | 2 | searched; no download and no install in 7 minutes |
| 10 Enterprise LTSC 21H2 | the hold, written while the PC ran | 2 | searched; no download and no install in 3 and in 15 minutes |
| 10 Enterprise LTSC 21H2 | `NoAutoUpdate` 1 | 1 | no download and no install in 11 minutes |
| 11 Pro 26H2 | none | 4 | installed after 570 s. Before that, without a new checkpoint: after 32 s |
| 11 Pro 26H2 | the hold, written while the PC ran | 2 | searched after about 10 minutes; no download and no install in 15 minutes, in each of two runs |
| Server 2019 | none (its own 3 deleted) | 4 | downloaded after 8 s, installed after 422 s |
| Server 2019 | the hold, written while the PC ran | 2 | searched; no download and no install of the update in 15 minutes. **Defender fetched a new definition of its own meanwhile** and installed it |

Not counted: three runs of 3 and 7 minutes on Windows 11, with the hold and without it, in which Windows had not searched yet.

### "Check for updates"

The button itself, pressed in Settings by UI automation, with the hold in place. Settings said that some settings are managed by the organization, and that it asks before it downloads.

| Windows | Who | Result |
| --- | --- | --- |
| 10 Pro 22H2 | an administrator | installed after 9 s; *Restart required*; a restart planned for 04:04, moved to 04:19. **Windows restarted the PC at 04:19,** 25 minutes after the click, with that person signed in (event 1074, `SYSTEM`, planned) |
| 10 Pro 22H2 | an ordinary user | installed after 8 s; a restart planned for 10 minutes later, not waited for |
| 11 Pro 26H2 | an ordinary user | the update is shown as *pending download*, with the button *Download & install all*. Pressed as well, it downloaded and installed the update after 21 s, and Settings then asked for a restart |

**Not tried:** Windows Home, a battery, a real 45th day (the count was written into the record), and a PC in a domain or under MDM. The machines went back to their clean checkpoint and passed `check-clean`.

## 37. A restart that an operator asks for (`P3.2d3`, 2026-12-26)

- **How it was run.** As in section 35: a lab build (`dev-ca,lab-install`) as a service with Defender on, at a real `ownrmm-server` with PostgreSQL 18 behind a TLS 1.3 proxy. Each PC had a policy of its own with `enforce` and **`suppress`**, so the agent restarts nothing by itself, with a notice of 5 minutes and two snoozes of 15. No PC needed a restart.
- **Builds.** The program is the one of the step, but for one case that says so. The build without the lab's features passed `agent-cannot-install.sh`.

| Case | Rule | Machine | Result |
| --- | --- | --- | --- |
| Nobody is signed in | `WU-93`, `WU-172` | Windows 10 LTSC 21H2 | Windows accepted 1.9 s after the request and was back 13 s later; the job says `restarted` |
| Somebody is signed in and presses *Snooze* | `WU-172` | Windows 10 | the notice says that their administrator has asked; the next one came after 15 min 0 s, stood 5 min 0 s, and Windows accepted 1.6 s later |
| Somebody is away, `wait` | `WU-77` | Windows 10 | no notice and no restart; the operator saw `session_away`, 1 signed in and 1 away. A notice with its whole time came 3 s after the return |
| The operator cancels during the notice | `WU-177` 5 | Windows 10 | the window was gone at the next look, 3 s later; the job says `cancelled`, and the PC stayed on |
| Somebody is away, `after_notice` | `WU-77` | Windows 10 | the restart came after 5 min 0 s |
| A fifth request in 24 hours, across three boots | `WU-176` | Windows 10 | the server refused it, because the PC had said that none is left. The cancelled one had counted |
| **Windows Update hangs** (the process of its service was frozen, and the agent started anew) | `WU-29`, `WU-172` | Windows 10 | the agent said so after 10 min. A request then gave the notice its 5 min 0 s and restarted the PC, once |
| A script runs when the operator asks | `WU-79` | Server 2019 | nobody saw a notice before it had ended |
| The agent is killed during the notice | `WU-177` 1 | Server 2019 | the window went with it; the next agent said `interrupted` and restarted nothing |
| Somebody presses *Restart now*, and Windows accepts and does nothing (a build whose call does nothing) | `WU-177` 2, `WU-157` | Server 2019 | after 10 min the third notice stood, and the job says `not_observed` |
| Nobody is signed in; then one person, who does nothing | `WU-93`, `WU-172` | Windows 11 Pro 26H2 | Windows accepted 1.5 s after the PC had confirmed its policy; with the person after 5 min 0 s, and was back 12 s later |
| Asked again in the same boot | `WU-82`, `WU-172` | Server 2019 | a new notice, *Restart now*, the restart, `restarted` |

**Seen beside it.** The connection of both PCs to the server was gone for some minutes in the middle. The two results of that time arrived when it was back.

**Not tried on real Windows:** a lying server, a second person (the attempt on Windows 11 failed, because no second one could sign in there; section 35 has one for a restart by policy), a restart that Windows itself has planned, and what section 35 names.

**State of the machines.** They are back on their clean checkpoint and passed `check-clean`.

## 38. An installed RustDesk (`P4.1a`, 2026-12-26)

- **What ran.** RustDesk 1.5.5 for x64, byte for byte the maker's own file (SHA-256 `24102101…353888cd9`), served by the owner's site under a name that carries the owner's relay and its public key. The agent ran as a service with Defender on, a release build with `dev-ca`, at a real `ownrmm-server` with PostgreSQL 18 behind a TLS 1.3 proxy. The firewall first kept RustDesk from any network, and then let it reach the owner's relay and nothing else. No session was opened. The relay's name and key are in no file of this repository.
- **Machines.** Windows 10 Pro 22H2, Windows 11 Pro 26H2 and Windows Server 2019, from their clean checkpoints.

| Case | Rule | Machine | Result |
| --- | --- | --- | --- |
| The signature | `PR-312` | all | valid with a time stamp, by `Purslane` over DigiCert; nobody on the network is asked |
| Opened by the signed-in user, then installed | `PR-310`, `AL-46` | 10, Server 2019 | `configured`, `trusted_match`, version `1.5.5.73`, an ID of nine digits; no alert |
| Installed at once with `--silent-install` | `PR-312` | 10 | the service had no relay and tried the maker's public servers; `ambiguous`, never trusted |
| A file without a relay in another user's profile | `PR-190` | 11 | `ambiguous`, although the service had the right relay; one alert, "could not be confirmed" |
| The tenant names another key | `AL-46` | 10, Server 2019 | an alert, "does not use the tenant's relay", with RustDesk on the list of allowed products; resolved when the right key was back |
| The service is stopped | `PR-311` | 10 | `stopped` at the next look; the ID stays |
| The service is gone | `PR-312` | Server 2019 | `not_registered`, no ID, `no_service` |
| `--get-id` as `LocalService`, `NetworkService`, `SYSTEM` | `PR-312` | 10, 11 | the same ID from all three; `NetworkService` wrote files of its own |
| `--get-id` with the agent's rights: no privileges, low integrity | `PR-312` | all | the ID in 0.1 to 1.1 s; no file changed; the service's log got two lines |
| A made-up ID in the service's file | `PR-312` | 11 | the answer was the made-up one, so it comes from that file |
| An ordinary user has taken the name of the pipe | `PR-312` | 11 | without the check the program connected to them; with it nobody was asked |
| The pipe is held open and RustDesk ends | `PR-312` | 11 | an ordinary user could take the name all the same, so the agent looks before and after |
| Somebody else's program: too slow, too much, a child left behind, exit code 3 | `PR-312` | all | ended after 10 s, refused, ended with it, reported as 3 |
| The agent's 13 files and the server's log | `PR-310`, `MT-271` | 10, 11 | neither the ID, nor the relay's name, nor its key in the agent's files; neither name nor key in the server's log |

**How to repeat it.** The two tests that need `SYSTEM` are ignored by default: run the test program of the crate as `SYSTEM` with `OWNRMM_PROOF=1` and `os::windows::rustdesk_ask --include-ignored --test-threads=1`, on a PC with RustDesk installed.

**Seen beside it.** The clean checkpoint of Windows 11 Pro has files of an earlier RustDesk in one user's profile. A test there begins with them.

**Not tried:** ARM64, a RustDesk with a name as its ID, the maker's MSI, a PC that has never fetched the root of the signature's chain, and six hours of waiting.

**State of the machines.** They are back on their clean checkpoint and passed `check-clean`.

## 39. Hostile-server proof, protection floor, and target verification (`P4.7`, `P4.7b`, `P4.6`, 2026-12-29)

- **How it was run.** Revision `45349ea`. `ownrmm-agent.exe` (`0.1.0`, `x86_64-pc-windows-msvc`, SHA-256 `8071f1a2d11fddde9a2053ebac94cd04fb9abda057b1219890d85d64fa3da2a2`, `14,940,160` bytes) was compiled on the Windows 11 Enterprise build VM with `--release --locked -p ownrmm-agent --features dev-ca` (never `dev-release-key`), verified by `scripts/agent-trusts-no-dev-key.sh`, `scripts/pe-imports.sh --no-c-runtime`, and `ownrmm-agent updates keys` (`f70ebc75df3fd617`, `e234d5bfdb6bf3f7`). Each disposable VM started from its settled `2026-12-27` checkpoint with **Defender Real-Time Protection ON** and Security `Process Creation` (`4688`) auditing enabled, running `OwnRMMAgent` as `LocalSystem` in Session 0 against a disposable PostgreSQL 18 cluster and honest `ownrmm-server` behind a TLS 1.3 reverse proxy, in a default `signed_script_mode = true` tenant (`D-13`) with a throwaway root key, operator key (`Alice Lab`), and tenant Defender policy (`server_primary_antivirus = defender`, `network_protection = block`, `pua_protection = block`, `remove_unlisted_exclusions = on`). After honest-server controls, honest `ownrmm-server` and the proxy were stopped and `crates/ownrmm-server/examples/hostile_server.rs` took over the exact same TLS 1.3 port and live PostgreSQL 18 database. Full per-attack proof table: [docs/hostile-server-proof.md](hostile-server-proof.md).

| Check | Rules | Windows 10 Pro `22H2` (`19045.6466`) | Windows 11 Pro `26H2` (`26300.10253`) | Windows Server 2019 Standard (`17763.9625`) |
| --- | --- | --- | --- | --- |
| `ownrmm-agent trust show` on the PC (`Identifier`, 16-char `Pin code`, signed-script mode, `Protection floor: active`) | `SI-111`, `PF-1`, `Q-244` | pass | pass | pass |
| First-use same-name target-PC swap refusal (`ownrmm-cli sign` given real PC pin against same-name decoy device) | `SI-111`–`SI-116`, `Q-244` | refused (`exit 1`, nothing signed) | refused (`exit 1`, nothing signed) | refused (`exit 1`, nothing signed) |
| Authentic `ownrmm-cli sign` with real PC pin + positive-control signed script on honest server | `SI-33`, `SI-111` | `finished`, `exit_code = 0` (`Alice Lab`) | `finished`, `exit_code = 0` (`Alice Lab`) | `finished`, `exit_code = 0` (`Alice Lab`) |
| Interactive shell refused by honest server (`GET .../devices/{id}/terminal` with fresh step-up) | `Q-133`, `RT-57` | HTTP `409 Conflict` | HTTP `409 Conflict` | HTTP `409 Conflict` |
| Hostile server `PF-2` strengthening-only policy raise positive control | `PF-2` | accepted | accepted | accepted |
| Hostile server 7-category attack sweep (8 code, 3 shell, 6 update/leave, 25 Defender, 6 exclusions, 11 Windows Update, 5 remote uninstall) | `D-12`, `D-13`, `D-29`, `SI-33`, `PF-1`–`PF-27` | **`64 / 64` refused**; prior policy preserved | **`64 / 64` refused**; prior policy preserved | **`64 / 64` refused**; prior policy preserved |
| Windows Event Log `Application` Event ID `150` (`OwnRMM`) count / hostile values leaked | `PF-3` | `36` / `0` leaks | `36` / `0` leaks | `36` / `0` leaks |
| Post-sweep `Get-MpComputerStatus` & `Get-MpPreference` (RTP/BM/IOAV/Script/NetProt=Block/PUA=Block; hostile exclusions) | `PF-1`, `DF-39` | all hardened (`Tamper: True`); `0` exclusions | all hardened (`Tamper: True`); `0` exclusions | all hardened (`Tamper: False`); `0` exclusions |
| Post-sweep `ownrmm-agent.exe` SHA-256, `OwnRMMAgent` service, `verify-custody`, `trust.cache` ACL | `D-12`, `TM-39`, `SI-9`, `PF-1` | SHA-256 unchanged, `Running`, 0 open ports, `SYSTEM`+`Administrators` only | SHA-256 unchanged, `Running`, 0 open ports, `SYSTEM`+`Administrators` only | SHA-256 unchanged, `Running`, 0 open ports, `SYSTEM`+`Administrators` only |
| Security Event `4688` child processes with parent `ownrmm-agent.exe` during hostile sweep | `SI-33`, `Q-133` | `0` unauthorized processes | `0` unauthorized processes | `0` unauthorized processes |

**Scope limit (`Q-156`):** Restarting a PC (`job.offer` `kind = "restart"`) needs no operator signature and is intentionally outside the refusal list (bounded by `WU-176` to 4 per 24 hours, obeying notices/snoozes, and refused in `observe`).

**Not tried here:** Windows on ARM64; live HTTPS release `hash_mismatch` on a production-keyed binary (covered with a test release key in CI's `p4_7_d29_in_process_tls13_hostile_server_full_7_category_matrix` and `p4_7_d29_standalone_hostile_server_binary_against_real_agent_and_postgres`, never using the production release private key per `D-12`); `OwnRMMAgent` installed via MSI (bare `ownrmm-agent.exe install` did not register the optional `EventMessageFile` registry key, so Event `150` text was verified directly in each record's `<EventData>` insertion string).

**State of the machines.** All three disposable VMs went back to their clean checkpoint (`Settled 2026-12-27`) and passed `check-clean`; the temporary PostgreSQL 18 cluster and throwaway keys/certs were deleted.

## 40. Terminal handles (`P4.3b`, Q-205) and immediate MSI rollback (`P4.4b3`, Q-246) (2026-12-29)

Both pre-1.0 Windows proofs ran against revision `e4a6e39` / `332ffbe` (`CI run 52433710090`, all jobs green) from clean disposable checkpoints (`Settled 2026-12-27`) with **Microsoft Defender Real-Time Protection ON (`True`)** before and after every run.

- **Artifacts built on the Windows 11 Enterprise build VM (`UP-43` parity with CI run `52433710090`):**
  - `ownrmm-agent.exe` (`0.1.0`, `x86_64-pc-windows-msvc`, `scripts/agent-build.ps1`, `14,892,032` bytes): SHA-256 `05c8befb10353a022fc172717ec06103d47ff69d188552f599d74880c0f9b1bc` — byte-for-byte identical to CI `Agent build (x86_64-pc-windows-msvc, on windows-latest)`. Verified `probe` (`1515` bytes), `scripts/pe-machine.sh` (`x86_64`), `scripts/pe-imports.sh --no-c-runtime` (0 C runtime DLLs), `scripts/agent-trusts-no-dev-key.sh`, and `ownrmm-agent updates keys` (`f70ebc75df3fd617`, `e234d5bfdb6bf3f7`).
  - `ownrmm-agent-x64.msi` (`0.1.0`, `4,571,136` bytes): built twice locally and compared — SHA-256 `a9e7b1726205480ac2abf48a855f1037610b77bf614833c9c13f1304810871b8`, byte-for-byte identical across both local builds and CI (`UP-43`). `installer/windows/msi/check.ps1 -SelfTest -Microsoft`: `Self-test: 26 faults tried`, `Microsoft's rules: 104 ran, 0 findings`.
  - `newer.exe` (`200.0.0`, SHA-256 `52ddfc24047a39e34d7f07f546634b3268e6d1b10ca5e2c81ee9e3174009fa73`, byte-for-byte identical to CI) and `newer.msi` (`200.0.0`, `4,571,136` bytes, SHA-256 `d20dcb7218c25ade935da532c37f16048e4342b0fbb7bdbf0bda08f0ef517d82`).
  - Native unit-test binary (`cargo test --locked -p ownrmm-agent --bin ownrmm-agent --no-run`, `28,153,344` bytes): SHA-256 `c8a9c5ea28ee32c24bcf21419a78b7e63fbc74e06cc02ea857f4878ee7ead9b8`.
- **CI run `52433710090` (`e4a6e39`):** `Rust gate (Windows)` passed (`19m52s`, including all `rt_34`/`rt_52`/`rt_64` and `msi_tests` suites); `Agent build (x86_64-pc-windows-msvc, on windows-latest)` passed (`44m15s`, `Microsoft Windows Server 2025 Datacenter 26100.34034, AMD64`, `check.ps1` `104/104`, `lifecycle.ps1` **`92 cases, 0 failed`** including `busy-taken-back-while-held` `173 s`, `busy-repair-taken-back-while-held` `181 s`, `package-cut-off-in-the-middle-of-an-update` `33 s`, `prove.ps1` `5/5`); `Agent build (aarch64-pc-windows-msvc, on windows-11-arm)` passed (`46m25s`, `Microsoft Windows 11 Enterprise 26200.10251, ARM64`, `lifecycle.ps1` **`92 cases, 0 failed`** including `180 s`, `188 s`, `37 s`).

### Part A — Terminal handles (`P4.3b`, Q-205, `RT-64`, `RT-34`, `RT-52`)

Ran `os::windows::terminal::tests:: --test-threads=1 --nocapture` as `NT AUTHORITY\SYSTEM` in Session 0 with the real `ownrmm-agent.exe` staged beside `deps\` (exercising the real `ownrmm-agent.exe terminal-host` entry point in `rt_64_direct_helper_refuses_extra_args_and_invalid_invocation`). Every OS passed **17 / 17** (`0` failed, `1` ignored trampoline), left `0` surviving shell / `conhost.exe` / helper processes, and kept Defender RTP `True`.

| Check | Rules | Windows 10 Pro `22H2` (`19045.6466`) | Windows 10 IoT Enterprise LTSC 2021 `21H2` (`19044.7943`) | Windows 11 Pro `26H2` (`26300.10253`) | Windows Server 2019 Standard (`17763.9625`) |
| --- | --- | --- | --- | --- | --- |
| Full terminal suite as `SYSTEM` in Session 0 | `RT-18`–`RT-64` | `17 / 17` passed (`92.15 s`) | `17 / 17` passed (`93.15 s`) | `17 / 17` passed (`88.69 s`) | `17 / 17` passed (`53.27 s`) |
| `rt_34` raw Windows control (`kept_by_windows`) | `RT-34`, `Q-205` | `1` / console | `1` / console | `0` / console | `1` / console |
| `rt_34` all 7 section-12 end cases in a flood (9 terminals/pass) | `RT-34`, `RT-64` | pass 1 `140 -> 141` (1-time 30 s `ntdll` timer); pass 2 **`141 -> 141`** (`0` leaked) | pass 1 `140 -> 141` (1-time 30 s `ntdll` timer); pass 2 **`141 -> 141`** (`0` leaked) | pass 1 `139 -> 140` (1-time 30 s `ntdll` timer); pass 2 **`140 -> 140`** (`0` leaked) | pass 1 **`144 -> 144`** (`0` leaked) |
| `rt_52_two` 12 concurrent terminals (`kept_by_windows` control) | `RT-52`, `RT-64` | **`146 -> 146`** (`0` leaked; control `1`/console) | **`146 -> 146`** (`0` leaked; control `1`/console) | **`140 -> 140`** (`0` leaked; control `0`/console) | **`149 -> 149`** (`0` leaked; control `1`/console) |
| `rt_52_input` unread input bound | `RT-52` | runs on after `4,194,304` B; host peak `117,960,704` B | runs on after `4,194,304` B; host peak `117,985,280` B | host ended after `1,478,656` B | runs on after `4,194,304` B; host peak `121,098,240` B |
| `rt_64` direct real-binary helper refusals + live session, fast-exiting shell, helper kill with full buffer | `RT-64` | pass; `0` surviving processes | pass; `0` surviving processes | pass; `0` surviving processes | pass; `0` surviving processes |

### Part B — Immediate MSI rollback (`P4.4b3`, Q-246, `PK-12`, `PK-17`, `PK-18`, `PK-28`)

Ran the 5 targeted rollback and intervening-update cases of `installer/windows/msi/lifecycle.ps1` (`busy-taken-back-while-held`, `busy-repair-taken-back-while-held`, `busy-over-the-scripts-taken-back`, `busy-old-program-held-for-a-while`, and `package-cut-off-in-the-middle-of-an-update`) plus a standalone real-OS-reboot reconciliation proof (cancelling a `0.1.0 -> 200.0.0` upgrade at sequence `6505` while holding `ownrmm-agent.exe` open with `FileShare.Read` beyond `PK-28`'s 20 s, verifying immediate running state before releasing the lock, rebooting the VM with `shutdown /r`, running `wait-quiet`, and verifying Windows' boot-time `PendingFileRenameOperations` apply, automatic SCM retargeting back to `"C:\Program Files\OwnRMM\ownrmm-agent.exe" service`, and `ownrmm-agent.rollback.exe` cleanup on canonical service restart).

| Check | Rules | Windows 10 Pro `22H2` (`19045.6466`) | Windows 11 Pro `26H2` (`26300.10253`) | Windows Server 2019 Standard (`17763.9625`) |
| --- | --- | --- | --- | --- |
| `busy-taken-back-while-held` (brief hold, > 20 s held at seq `6505`/`4002`, held follow-up retries, unlocked in-place heal with zero `.undone`, final upgrade) | `PK-12`, `PK-17`, `PK-18`, `PK-28` | pass (`196 s`) | pass (`210 s`) | pass (`179 s`) |
| `busy-repair-taken-back-while-held` (brief & > 20 s held at seq `6450`/`4002`, live mid-`InstallFiles` repair cancellation, removal from rollback copy) | `PK-17`, `PK-18`, `PK-21`, `PK-28` | pass (`204 s`) | pass (`219 s`) | pass (`201 s`) |
| `package-cut-off-in-the-middle-of-an-update` (intervening `.kept` update precedence) | `PK-18` item 6 | pass (`36 s`) | pass (`45 s`) | pass (`36 s`) |
| `busy-over-the-scripts-taken-back` & `busy-old-program-held-for-a-while` | `PK-18` | pass (`20 s`, `171 s`) | pass (`25 s`, `197 s`) | pass (`17 s`, `124 s`) |
| Standalone > 20 s held upgrade rollback — **immediately on rollback end, while replacement is still held open (before restart or retry)** | `PK-17`, `PK-18`, `PK-28` | `OwnRMMAgent` `Running` from `ownrmm-agent.rollback.exe` (`05c8befb...`), ACL + `verify-custody` (`0`) + restart rules (`5s/30s/120s`) intact, Event `104`, `3` `PendingFileRenameOperations` entries | same (`05c8befb...`, Event `104`, `3` PFRO entries) | same (`05c8befb...`, Event `104`, `3` PFRO entries) |
| **After real OS reboot** (`wait-quiet`): boot time advanced, `PendingFileRenameOperations` applied (`0` left), `ownrmm-agent.exe` restored to `05c8befb...`, automatic SCM retarget to `"C:\Program Files\OwnRMM\ownrmm-agent.exe" service` | `PK-18` item 3 | pass (`01:53:27Z -> 03:37:40Z`) | pass (`01:52:07Z -> 03:38:23Z`) | pass (`01:53:49Z -> 03:38:53Z`) |
| **After canonical service restart:** running process is `C:\Program Files\OwnRMM\ownrmm-agent.exe`, `ownrmm-agent.rollback.exe` removed (only `ownrmm-agent.exe` in folder), `verify-custody` (`0`), ACL, restart rules, `config.json` intact, Defender RTP `True` | `PK-18` item 3 | pass | pass | pass |

**Not tried here:** Windows on ARM64 in the local lab (proven in CI run `52433710090` `Agent build (aarch64-pc-windows-msvc, on windows-11-arm)`, `92/92` passed); third-party antivirus file locks (simulated with `FileShare.Read` handles while Defender RTP remained ON).

**State of the machines.** All four disposable VMs went back to their clean checkpoint (`Settled 2026-12-27`), settled with `wait-quiet`, and passed `check-clean` (`defender_rtp=True`, `svc=False`, `prog=False`, `state=False`); temporary build directories on the Windows 11 Enterprise build VM and local `artifacts/` were removed.

## 41. Opening Windows Update (`P3.2d5`) and rings, approvals, windows, reboots, and maintenance silencing (`P3.2`) (2026-12-29)

- **How it was run.** Revision `7f0b964` (Rust code identical to deployed `e4a6e39`, migrations `0001`–`0046`), tested natively on clean disposable **Windows 10 Pro `22H2` (`19045.6466`)**, **Windows 11 Pro `26H2` (`26300.10253`)**, and **Windows Server 2019 Standard (`17763.9625`)** VMs started from their `Settled 2026-12-27` checkpoints with **Microsoft Defender Real-Time Protection ON (`True`)** throughout (Engine `1.1.26110.12`, Antivirus signature `1.469.15.0`, **0** detections across `Start-MpScan -ScanType CustomScan` and all runs). Each VM ran `OwnRMMAgent` as `LocalSystem` in Session 0 against a disposable PostgreSQL `18.7` (`UTF8`/`C`) cluster and real `ownrmm-server` behind a TLS 1.3 reverse proxy. For the `WU-99` / `AL-21` alert-silencing proof, a disposable scratch copy of `ownrmm-server` routed `https://tickets.example.com/wu99` through `AL-23`/`AL-24` IP and TLS 1.3 SAN validation to a local TLS 1.3 HMAC-SHA256 webhook receiver (repository sources were untouched).
- **Lab executables built on the Windows 11 Enterprise build VM (`x86_64-pc-windows-msvc`, `+crt-static`, never `dev-release-key`):**
  1. **Unmodified open-door lab binary (`--release --locked -p ownrmm-agent --features dev-ca`):** `14,944,768` bytes, SHA-256 `3708dd5c37ab281885b5ce448beb4dd4dba0eff0d16041ce6fc42277f75e4353`. Differs from the shipped binary by `dev-ca` only. Passed `scripts/pe-machine.sh` (`x86_64`), `scripts/pe-imports.sh --no-c-runtime` (`17` OS DLLs, `0` C runtime DLLs), `scripts/agent-trusts-no-dev-key.sh`, `ownrmm-agent updates keys` (`f70ebc75df3fd617`, `e234d5bfdb6bf3f7`), `scripts/agent-cannot-install.sh --expect-open`, `probe` (`exit 0`), and Defender `CustomScan` (`0` detections).
  2. **Unmodified closed-door control binary (`--release --locked -p ownrmm-agent --no-default-features --features dev-ca`):** `14,880,256` bytes, SHA-256 `b48734fc9f7eadd9592b434e85120a831bfd2525693e8f018fb187568e4a4a3c`. Passed `scripts/pe-machine.sh`, `scripts/pe-imports.sh --no-c-runtime` (`17` OS DLLs, `0` C runtime DLLs), `scripts/agent-trusts-no-dev-key.sh`, `scripts/agent-cannot-install.sh --expect-closed`, and Defender `CustomScan` (`0` detections).
  3. **Shortened-interval lab copy (scratch copy on build VM only; repo untouched):** `14,944,768` bytes, SHA-256 `bcc9a6b5c07157a51b0fc88de9af6cbd6dbb65740f916c891fdb5fd902163860`. Differs from the unmodified open-door binary only by shortening the initial 30-minute wait / poll / rest timers in `patch.rs`, `restart.rs`, and `patch/work.rs` (`SETTLE_MS = 20_000`, `scan_interval_ms = 10 min`, `start_spread_ms = 10 s`, `look_interval_ms = 10 s`, `report_interval_ms = 5 s`, `REST_MS = 15_000`). Passed `pe-machine`, `pe-imports --no-c-runtime`, `agent-trusts-no-dev-key.sh`, `agent-cannot-install.sh --expect-open`, and Defender `CustomScan` (`0` detections).
- **How real Windows updates were offered (`D-25`):** On each disposable VM, the installed `.NET Framework` cumulative rollup was removed with `dism /online /remove-package /norestart` and the VM rebooted (never removing the Windows OS cumulative update on Windows 10 or Server 2019, per `crates/ownrmm-agent/AGENTS.md`):
  - Windows 10 Pro `22H2`: removed `Package_for_DotNetRollup_481~31bf3856ad364e35~amd64~~10.0.9320.2` -> WUA offered `update_id = d9d879de-9ad5-4846-83f7-5a29fa59b8b7`, revision `200`.
  - Windows 11 Pro `26H2`: removed `Package_for_DotNetRollup_481~31bf3856ad364e35~amd64~~10.0.10011.1` -> WUA offered `2026-12 .NET Framework Security Update (KB5137299)` (`update_id = 6751ed31-85c4-40b0-bdc4-117cdb21d3af`, revision `1`, published `2026-12-08T00:00:00Z`, `213,103,150` B).
  - Windows Server 2019 Standard: removed `Package_for_DotNetRollup~31bf3856ad364e35~amd64~~10.0.4152.1` -> WUA offered `KB5139772` (`update_id = b583461d-6581-404c-a58d-bc240f5727c8`, revision `200`).

### Part A — Unmodified open vs closed binaries (`P3.2d5`, Wave 1)

All checks in Part A ran on the **unmodified** `closed` (`b48734fc...`) and `open` (`3708dd5c...`) binaries (no timer modifications).

| Check | Rules | OS | Observed result |
| --- | --- | --- | --- |
| Closed-door control vs open-door binary on the same PC under the same `enforce` + `hold` policy and open window | `P3.2d5`, `WU-147` | Windows 10 Pro `22H2` | Closed binary reported `can_install = false`, performed `0` installs, and wrote no `WU-16` hold (`NoAutoUpdate = None`, `AUOptions = None`, `0` tasks). Swapping to the unmodified open binary under the identical policy/window switched `can_install = true` and took the `WU-16` hold (`NoAutoUpdate = 0`, `AUOptions = 2`, scheduled task `'Give Windows Updates back'` set 45 days ahead: `2027-02-11T23:16:40-05:00`). |
| Old closed agent beside open agent on the same server | `MT-265` | Windows Server 2019 (closed) + Windows 10 Pro (open) | Both stayed connected simultaneously; Server 2019 kept its default `AUOptions = 3` untouched (`0` OwnRMM tasks); `GET .../updates/agents` returned `{"pcs": 2, "acting": 1}`. |
| `P6.4` `observe`-only policy on unmodified open binary | `P6.4`, `Q-240`, `WU-16` | Windows 10 Pro `22H2` | Switching to `observe` released the `WU-16` hold (`NoAutoUpdate = None`, `AUOptions = None`, `0` tasks), started `0` installs and `0` reboots, and refused `POST .../restart` with HTTP `409 restart_refused`. |
| 4 operator restarts + 5th restart request refused by server AND independently by unmodified open binary | `WU-176`, `Q-238`, `WU-180` | Windows 10 Pro `22H2` | Re-enforcing re-took the `WU-16` hold. Four real reboots decremented `restarts_left` `3 -> 2 -> 1 -> 0` with `last_restart = {"kind": "request", "result": "restarted", "started_again": null}`. On the 5th request: (1) honest server refused with HTTP `409 restart_refused`; (2) after overriding `device_patch_reports.report.restarts_left = 4` in disposable PostgreSQL so the server sent a real 5th `job.offer(kind="restart")`, the unmodified open agent refused it (`restart = {"result": "not_restarted", "reason": "too_many"}`, boot time unchanged). |
| Non-OwnRMM reboot attribution | `WU-180`, `PR-304` | Windows 10 Pro `22H2` | Manual `shutdown /r /t 2` updated `last_restart.started_again` to `true`. |
| Uninstall releases `WU-16` hold before key erasure | `WU-16`, `WU-162`, `Q-263` | Windows 10 Pro `22H2` | `ownrmm-agent.exe uninstall --state-dir C:\ProgramData\OwnRMM` exited `0`, removed `OwnRMMAgent` (`svc = False`), removed `NoAutoUpdate`/`AUOptions` and `\OwnRMM\` scheduled tasks (`0` tasks), and left key erasure to the wrapper (`keys_exists = True`). |

### Part B — Planned patch maintenance alert silencing (`P3.2` criterion 1, `WU-99`, `AL-21`)

Ran on the shortened-interval open binary (`bcc9a6b5...`) with a real TLS 1.3 HMAC-SHA256 webhook alert route on the disposable `ownrmm-server`.

| Stage | Rules | OS | Observed result |
| --- | --- | --- | --- |
| Valid maintenance window & pending reboot | `WU-99`, `AL-21.1` | Windows 11 Pro `26H2` | Installed `KB5137299` to `operation = "install"`, `state = "restart_pending"` inside a valid 60-minute `enforce` + `window_only` window (`start = 1798515960000`, `end = 1798519560000`, locked desktop user with `away_sessions = wait`). |
| Device drops offline inside maintenance window | `WU-99`, `AL-21.2` | Windows 11 Pro `26H2` | Stopped `OwnRMMAgent` and disconnected the VM NIC with `389.0 s` left in the window. `181.7 s` later PostgreSQL recorded `device_offline` incident (`seq = 1`, `maintenance_silenced_until = 1798519560000`, `notify_due_at = 1798519560000`, `delivery_watermark_seq = 0`) and `app.alert_events` held the verbatim `opened` event (`occurred_ms = 1798519355637`). `75 s` later (strictly past the 60 s `AL-17.2` coalesce floor, still inside the window): `0` rows in `app.alert_deliveries` and `0` `device_offline` webhook deliveries. |
| Unrelated security alert during the exact same silenced window | `AL-21`, `DF-48` | Windows Server 2019 (Site B, same tenant) | Added an unlisted Defender path exclusion (`C:\OwnRMM-Run13-SecAlert`) with `123.2 s` remaining in the silenced window. `defender_unauthorized_exclusion` (`severity = high`, `event_kind = opened`, `occurred_ms = 1798519436793`) delivered **immediately** to the local TLS 1.3 webhook receiver (`received_ms = 1798519436813`, `20 ms`, `sig_ok = true`, HTTP `200 OK`) while `device_offline` remained silenced. |
| Still offline past maintenance window end, then recovery | `WU-99`, `AL-21.3` | Windows 11 Pro `26H2` | Keeping the VM offline past `end = 1798519560000` delivered the `device_offline` `opened` webhook **`1.92 s`** after window end (`received_ms = 1798519561922`, `sig_ok = true`, HTTP `200 OK`, `app.alert_deliveries.status = "delivered"`, `maintenance_silenced_until = NULL`). Reconnecting the NIC and starting `OwnRMMAgent` delivered `device_offline` `recovered` (`received_ms = 1798519679635`, `sig_ok = true`). |

### Part C — All three rings (online & offline), `suppress`, notice edge cases, uncertain time, Settings check, and global brake (`P3.2d5`, `P3.2` criterion 2)

Ran on the shortened-interval open binary (`bcc9a6b5...`) with a real signed-in standard desktop session (Win32 interactive notice triggered and clicked via `BM_CLICK` on `ID 101` `Restart now` / `ID 102` `Snooze for 15 minutes`).

| Check | Rules | OS | Observed result |
| --- | --- | --- | --- |
| `suppress` policy never reboots | `P3.2` c2, `WU-70` | Windows 11 Pro `26H2` | In ring `standard` (+7d), `KB5137299` downloaded (`21.4 s`) and installed (`32.8 s`) to `restart_pending` and sat `> 4 min` under `suppress` with `0` notices and `0` reboots (boot time `2026-12-29T04:12:17Z` unchanged). |
| Ring `canary` (+0d) — online & 100% offline install through notice to verified post-reboot state | `P3.2` c2, `WU-34` | Windows 10 Pro `22H2` | **Online:** installed `.NET` rollup -> Win32 notice -> clicked `Restart now` -> rebooted (`04:24:13Z -> 04:33:57Z`) -> `WU-34` **`verified`**. **Offline:** after cutting server network via firewall rule inside an anchored window, downloaded, installed, showed offline Win32 notice, clicked `Restart now`, rebooted offline (`04:36:24Z -> 04:48:44Z`), and on reconnect reported `WU-34` **`verified`**. |
| Ring `standard` (+7d) — online & 100% offline install through notice to verified post-reboot state | `P3.2` c2, `WU-34` | Windows 11 Pro `26H2` | **Online:** `KB5137299` installed -> Win32 notice -> clicked `Restart now` -> rebooted (`04:12:17Z -> 04:48:45Z`) -> `WU-34` **`verified`**, `last_restart = {"kind": "policy", "result": "restarted", "started_again": false}`. **Offline:** first attempt without clearing `SoftwareDistribution\Download` hit a real Windows 11 silent WUA no-op that `WU-34` truthfully caught as `not_installed` (`10.0.10011.1` absent in DISM); after clearing WUA's download cache, 100% offline install + offline Win32 notice + offline reboot (`04:57:32Z -> 05:00:50Z`) -> on reconnect `WU-34` **`verified`** (confirmed in DISM). |
| Ring `critical` (+14d, `manual` approval) — online & 100% offline install through notice to verified post-reboot state | `P3.2` c2, `WU-34`, `WU-16` | Windows Server 2019 Standard | Cleared Server 2019's default `AUOptions = 3` so `WU-16` took hold (`NoAutoUpdate = 0`, `AUOptions = 2`, 45-day restore task). Unapproved `KB5139772` stayed at `decision = "awaiting_approval"` with `0` outcomes for `30 s` until operator preview + `POST /update-decisions` approved it. **Online:** installed -> Win32 notice -> clicked `Restart now` -> rebooted (`04:51:38Z -> 05:01:03Z`) -> `WU-34` **`verified`**. **Offline:** 100% offline install + offline Win32 notice + offline reboot (`05:03:28Z -> 05:06:05Z`) -> on reconnect `WU-34` **`verified`**. |
| Disconnected reboot with uncertain server time starts no newly approved work | `P3.2d5` c1, `P2.4` | Windows 10 Pro `22H2` | Delivered a future window, cut network to the server, rebooted while disconnected, and waited `60 s` inside the cached window with server time uncertain: `0` installs (`10.0.9320.2` absent) and `0` notices. Briefly re-anchoring `Welcome` (with no policy change) and immediately cutting network again allowed the cached offline install and reboot to run and verify. |
| Notice edge cases: locked user (`away_sessions = wait`), lost notice, missed reboot, live snooze | `P3.2d5` c2, `WU-76`, `WU-77`, `WU-81`, `WU-90` | Windows 10 Pro & Windows Server 2019 | **Locked user (Win10):** locking the desktop session withdrew the open Win32 notice within `2 s` (`session_away`, `0` reboots); unlocking via `tsdiscon`/`tscon` re-showed the notice in `0.5 s`. **Lost notice (Win10):** killing the notice child logged `notice_failed` (`fault = "ended"`), triggered `0` premature reboots, and engaged `WU-90` backoff. **Missed reboot (Server 2019):** locking the user, closing the `window_only` window, and unlocking produced `0` notices and `0` reboots over `45 s`. **Live snooze (Server 2019):** clicking `Snooze for 15 minutes` closed the notice and logged `state = "snoozed"`. |
| Settings "Check for updates" + non-OwnRMM reboot attribution | `P3.2d5`, `WU-180`, `PR-304` | Windows 10 Pro `22H2` | With `WU-16` hold active (`AUOptions = 2`) and OwnRMM's window closed, interactive Settings "Check for updates" (`ms-settings:windowsupdate` + `UsoClient StartInteractiveScan`) installed the `.NET` rollup (`installed_by_win = True`); after a manual reboot (`04:51:06Z -> 04:52:27Z`), `last_restart.started_again` reported `true`. |
| Emergency brake (`global` `observe`, `locked = true`) during an active notice AND during an in-flight WUA install | `P3.2d5`, `WU-47`, `WU-16` | Windows 10 Pro `22H2` | **During active notice:** saving `global` `windows_update` `observe` (`locked = true`, `changes_patching = true`) withdrew the open Win32 notice (`1 -> 0` processes), released the `WU-16` hold (`AUOptions = None`, `0` tasks), and prevented reboot. **During in-flight WUA install:** triggered an `install-now` job, observed WUA install in flight, and immediately saved `global` `observe` (`locked = true`): WUA finished **uninterrupted** (`code = 2`, `10.9 s`), the `WU-16` hold released (`NoAutoUpdate = None`, `AUOptions = None`, `0` tasks), Defender RTP stayed `True` (`0` threats), and `0` notice processes opened. |
| Audit hash-chain integrity across the entire lab run | `D-15`, `TM-31` | Disposable PostgreSQL `18.7` | `ownrmm-cli audit verify` reported **`15 chains, 0 broken`** (`platform`: `62` entries + `14` tenant chains). |

**Not tried here:**
- **Physical-PC laptop cases (`Q-116`):** battery deferral (`WU-151`/`WU-155`), Fast Startup (`WU-153` item 4), and ACPI sleep/closed lid during a notice require physical Windows hardware (Hyper-V guest firmware reports them unsupported; covered by automated simulated suites).
- **Windows OS cumulative update on Windows 10 and Server 2019:** scheduled for 12 January 2027 (Windows 11 was already proved in §35; removing an OS cumulative update via DISM breaks OpenSSH on Windows 10 and Server 2019).
- **8-hour wall-clock overnight soak & full 15-minute snooze timer across a real OS reboot / two concurrent desktop users' conflicting replies in this run:** Wave 1 ran on unmodified `open` and `closed` binaries, while Waves 2–4 used the shortened-interval copy (`bcc9a6b5...`) so all three OSes, all three rings (online and offline), and `WU-99` maintenance silencing completed in one lab run. Two concurrent desktop users, conflicting replies (`RestartNow` + `Snooze`), stale replies, snooze survival across a reboot, and window-close mid-install are additionally verified by the real-server automated suite (`p3_2d5_c2_observe_blocks_all_work_rechecks_snooze_survives_reboot_and_notice_edge_cases` in CI on Linux and Windows) and earlier real Windows 10/11/Server 2019 lab proofs (§27 `P3.2c` and §35 `P3.2d2`).
- **Plain build against a public origin (`P4.5`, `P1.10`)** and **Windows on ARM64 in the local lab** (`Agent build` ARM64 passes in CI).
- **Metered-connection reconciliation (`P1.5b`, `P3.1c`, `Q-262`):** remains tracked separately at the top of Phase 3 in `BUILD.md`.

**State of the machines.** All three disposable VMs (Windows 10 Pro `22H2`, Windows 11 Pro `26H2`, and Windows Server 2019 Standard) went back to their clean checkpoint (`Settled 2026-12-27`), settled with `wait-quiet`, and passed `check-clean` (`defender_rtp=True`, `svc=False`, `prog=False`, `state=False`). The Windows 11 Enterprise build VM (`Q-21`) was not reset; its temporary `OwnRMMDev\run13` directory, the disposable PostgreSQL `18.7` cluster, the scratch lab server, and local `artifacts/run13` were deleted.

## 42. Backup secrecy (`P4.2a`, `Q-247`), RustDesk bridge & ID cache (`P4.1b`, `P4.1`, `P4.1a` `Q-265`), and inventory/services proofs (`P1.6d`, `P1.6f`, `Q-250`, `Q-251`, `Q-253`) (2026-12-29)

- **How it was run.** Revision `8d473f0` (migrations `0001`–`0048`), tested natively on clean disposable **Windows 10 Pro `22H2` (`19045.6466`)**, **Windows 11 Pro `26H2` (`26300.10253`)**, and **Windows Server 2019 Standard (`17763.9625`)** VMs started from their `Settled 2026-12-27` checkpoints with **Microsoft Defender Real-Time Protection ON (`True`)** throughout (Engine `1.1.26110.12`, Antivirus signature `1.469.15.0`, **0** detections across `Start-MpScan -ScanType CustomScan` and every run). Each enrolled VM ran `OwnRMMAgent` as `LocalSystem` in Session 0 against a disposable PostgreSQL `18.7` (`UTF8`/`C`) cluster and real `ownrmm-server` behind a TLS 1.3 reverse proxy that captured every decrypted WebSocket wire frame in both directions, plus a static console build served to headless Chromium for pre-connect dialog verification.
- **Lab executables built on the Windows 11 Enterprise build VM (`x86_64-pc-windows-msvc`, `+crt-static`, never `dev-release-key`):**
  1. **Unmodified release lab binary (`--release --locked -p ownrmm-agent --features dev-ca`):** `14,945,280` bytes, SHA-256 `955e30d98f770be573b8a3f5edb95ea86aafd53749acff26bc0986632cb5d4a9`. Passed `scripts/pe-machine.sh` (`x86_64`), `scripts/pe-imports.sh --no-c-runtime` (`17` OS DLLs, `0` C runtime DLLs), `scripts/agent-trusts-no-dev-key.sh`, `ownrmm-agent probe` (`1,515`-byte TLS 1.3 ClientHello), `ownrmm-agent updates keys` (`f70ebc75df3fd617`, `e234d5bfdb6bf3f7`), and Defender `CustomScan` (`0` detections on all three OSes). Used for all `P4.2a`, `P4.1a`/`P4.1b`/`P4.1`, `P1.6d`, and `P1.6f` proofs.
  2. **Unmodified native unit-test binary (`cargo test --no-run --locked -p ownrmm-agent`):** `28,152,832` bytes, SHA-256 `a402a06538e0bbd48490b213cb1a6dc56f42593cf055aea625808233d5d2bc6a`.
  3. **Shortened-interval daily-services lab copy (scratch copy on build VM only; repo untouched):** `14,945,280` bytes, SHA-256 `1d3d715784a68db75ceb8555682614f6ecf1b333eda79383cf5e7c71b885011b`. Differs from the unmodified binary only by shortening `DEFAULT_INVENTORY_COLLECT_INTERVAL_MS` (`15 min -> 10 s`) and `DEFAULT_INVENTORY_FULL_REFRESH_INTERVAL_MS` (`24 h -> 45 s`) in `inventory.rs` for the live `Q-250`/`Q-253` unchanged daily services alert proof on Windows 10 Pro. Passed `pe-machine`, `pe-imports --no-c-runtime` (`0` CRT DLLs), and `agent-trusts-no-dev-key.sh`.

### Part A — Repaired `backup.v2` secrecy against real Duplicati 2.4.1.2 (`P4.2a`, `D-19`, `Q-247`)

Official **Duplicati 2.4.1.2** (`duplicati-2.4.1.2_stable_2026-11-30-win-x64-gui.msi`, `110,197,248` bytes, SHA-256 `37a2d505470d21eb288e77b71a2c48187db728955c7a43074f75191e1296cbc3`, Windows Authenticode `Valid`, `CN=Duplicati Inc.`) installed cleanly on Windows 11 Pro `26H2` (`Defender RTP = True`), configured as the `Duplicati` Windows service (`C:\ProgramData\Duplicati` restricted to `SYSTEM` and `Administrators`, usage reporting and auto-update disabled). Three real backup jobs were created and executed with **synthetic** ordinary-word secrets confirmed present in `Duplicati-server.sqlite` on disk:

- Job 1 (`Backup.Name`: `ClinicVaultPassphraseAlpha9 Daily Backup`, passphrase `SynthPassphraseDelta4NotForServer`): real local backup succeeded (`1.752 s`).
- Job 2 (`Backup.Name`: `BackblazeKeyBravo7 Offsite Sync`, passphrase `SynthKeyCharlie8NotForServer`, missing source folder): failed (`Metadata.LastErrorMessage`: `No valid source folders found, aborting backup as it would be empty`).
- Job 3 (`Backup.Name`: `StorageKeyFoxtrot3 Archive`, passphrase `SynthPassphraseGolf6NotForServer`, destination `file://Z:\ClinicVaultPassphraseAlpha9\BackblazeKeyBravo7_TokenEcho5`): failed (`Metadata.LastErrorMessage`: `The folder Z:\ClinicVaultPassphraseAlpha9\BackblazeKeyBravo7_TokenEcho5 does not exist`).

| Verification surface | Rules | OS | Observed result |
| --- | --- | --- | --- |
| Wire frame `backup.report` (`backup.v2`) & server `backup.report_ack` | `PR-260`–`PR-262`, `BK-11`, `BK-13`, `Q-247` | Windows 11 Pro `26H2` | Unmodified agent delivered a `749`-byte `backup.report` (`state = found`, `database_version = 12`, `place = program_data`, `source_id = bef390132c0c9eb0`) accepted with `backup.report_ack` `status = accepted`. Reported accurate structured metadata: `job_id = 1` (`outcome = success`, `duration_ms = 1752`, `started_ms`/`ended_ms`/`last_completed_ms`), `job_id = 2` (`outcome = failed`, `last_error.category = source_or_permission`), `job_id = 3` (`outcome = failed`, `last_error.category = other`). **0 leaks** across all `68` captured TLS-decrypted wire frames (`0` occurrences of any synthetic job name, passphrase, web password, folder path, database name, free-form error text, or removed `backup.v1` keys `name`/`name_withheld`/`text`). |
| Agent log & state directory (`C:\ProgramData\OwnRMM\`) | `BK-11`, `BK-13`, `TM-39` | Windows 11 Pro `26H2` | Scanned `14` files in `C:\ProgramData\OwnRMM\` including `logs\agent.log` (with `keys\*.dpapi` verified `SYSTEM`-only denied to Administrators): **0 leaks**. |
| Server stdout/stderr log | `BK-11`, `MT-220` | Disposable `ownrmm-server` | Scanned `4,056` bytes of server JSON logs: **0 leaks**. |
| Stored PostgreSQL `18.7` rows & full `pg_dump` | `MT-220`, `Q-247` | Disposable PostgreSQL `18.7` | Confirmed `app.device_backup_reports` stored only the `backup.v2` structured JSON with active `device_backup_reports_v2_no_free_text` `CHECK` constraint; scanned `app.device_backup_reports`, `app.audit_events`, and a complete `1,034,953`-byte `pg_dump`: **0 leaks**. |

### Part B — RustDesk bridge, audited connect, and `Q-265` 6-hour local ID cache (`P4.1b`, `P4.1`, `P4.1a`)

Official **RustDesk 1.5.5** (`rustdesk-1.5.5-x86_64.exe`, `26,389,016` bytes, SHA-256 `24102101febd3cecd44a31b015c36221bb21bd5369a580435252b43353888cd9`, Windows Authenticode `Valid`, `CN=Purslane`, installed version `1.5.5.73`) installed on **Windows 10 Pro `22H2`**, **Windows 11 Pro `26H2`** (after moving aside the checkpoint's known leftover user-profile `RustDesk2.toml` from §38), and **Windows Server 2019 Standard** with an outbound Windows Firewall block on `C:\Program Files\RustDesk\rustdesk.exe` so it never contacted RustDesk's public servers, configured with a synthetic tenant relay (`test-relay.example:21116`, synthetic key), Security `Process Creation` (`4688`) command-line auditing enabled, and unmodified `ownrmm-agent.exe` (`955e30d9...`) running as `OwnRMMAgent`.

| Case | Rules | OS | Observed result |
| --- | --- | --- | --- |
| Healthy device -> Console pre-connect dialog -> audited `rustdesk://<id>` launch | `P4.1b` c1–c3, `MT-273`–`MT-275` | Win 10, Win 11, Server 2019 | All 3 OSes reported `configured`, `service_state = running`, `version = 1.5.5.73`, `relay_verdict = trusted_match`, and a 9-digit `client_id`. Real headless Chromium on `/devices/{tenant}/{device}` opened `RustDeskConnectDialog` showing `"Config: Configured · Trusted tenant relay · Fresh · RustDesk service Running · Observed server test-relay.example:21116 · OwnRMM stores no RustDesk password and no permanent credential"` (`0` console errors). Clicking **Open in RustDesk** returned HTTP `200 OK` with canonical `launch_uri = rustdesk://<9-digits>` and wrote `app.audit_events` (`seq 8–10`) with `action = device.rustdesk_launch_request`, `detail.outcome = launch_requested` (never claiming session completion, no ID or password stored). |
| Real Windows `rustdesk://` protocol handler & `SYSTEM` `rustdesk_ask` proof | `P4.1`, `PR-312` | Win 10, Win 11, Server 2019 | Verified `HKCR\rustdesk\shell\open\command` = `"C:\Program Files\RustDesk\RustDesk.exe" "%1"` on all 3 OSes; Windows `ShellExecute` on synthetic `rustdesk://123456789` launched `rustdesk.exe` with the URI confirmed via Security Event `4688` (`URI_SHELL_LAUNCH_4688 = True`) on all 3 OSes. Native `os::windows::rustdesk_ask --include-ignored --test-threads=1` as `SYSTEM` (`OWNRMM_PROOF=1`) passed `6/6` on all 3 OSes (`11.71 s` Win10, `11.85 s` Win11, `10.60 s` Server 2019). |
| Stopped RustDesk service pre-connect state | `P4.1b` c2, `PR-311` | Win 10, Win 11, Server 2019 | Stopping `RustDesk` reported `service_state = stopped` while preserving `client_id`. Real Chromium `RustDeskConnectDialog` displayed `"RustDesk service Stopped · The RustDesk Windows service was last reported stopped. Start the RustDesk service on this PC or verify it is running before expecting a connection."` (`0` console errors on all 3 OSes). |
| Relay mismatch, `AL-46` alert, pre-connect explanation, and recovery | `P4.1b` c2, `P4.1` c1, `AL-46` | Win 10, Win 11, Server 2019 | Switching tenant relay to synthetic `other-relay.example:21116` opened `3/3` high-severity `unapproved_remote_access` alerts (`"RustDesk does not use the tenant's relay"`). Real Chromium `RustDeskConnectDialog` displayed `"Relay host mismatch"` with remediation including the `--silent-install` warning (`0` console errors on all 3 OSes). Restoring `test-relay.example:21116` auto-resolved `3/3` alerts; `0` relay host/key leaks in `server.log`. |
| `Q-265` 6-hour local ID cache across agent restart | `P4.1a`, `PR-312.6`, `MT-270`, `MT-271`, `Q-265` | Win 10, Win 11, Server 2019 | Native `pr_312_6_q_265_` unit tests passed `12/12` on all 3 OSes. Live service verification: initial ID ask produced exactly `rd4688_before = 1` Event `4688` (`parent = ownrmm-agent.exe`, `child = rustdesk.exe`) and wrote `516`-byte `C:\ProgramData\OwnRMM\rustdesk-id.cache` (`SDDL = O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)`, `id_plaintext_in_cache = False`) on all 3 OSes. After `Restart-Service OwnRMMAgent` and `99.8–108.5 s` uptime (strictly past `MIN_RUNNING_MS = 60 s`), all 3 OSes recorded **`rd4688_after_restart = 0`**, `id_in_agent_log = False`, and `5/5` post-restart `remote_access.report` wire frames carried the non-null 9-digit `client_id` (`0` nulls; `MT-270` never blanked `rustdesk_client_id`). |
| Zero RustDesk source or redistributed binary in repository | `P4.1` c2, `AGENTS.md` §12 | Repository (`8d473f0`) | Verified `0` tracked `.exe`/`.msi`/`.dll`/`.zip` files, `0` RustDesk dependencies in `Cargo.toml`/`Cargo.lock`/`package.json`/`licenses/`, and only clean-room bridge code (`rustdesk_id.rs`, `rustdesk_service.rs`, `windows/rustdesk*.rs`, `0036_rustdesk_service.sql`, `RustDeskConnectDialog.svelte`). |

### Part C — Software/service inventory & daily services proofs (`P1.6d`, `P1.6f`, `IN-3`, `Q-250`, `Q-251`, `Q-253`)

| Case | Rules | OS | Observed result |
| --- | --- | --- | --- |
| Native `IN-3`, `Q-251`, software/services, and unloaded-hive unit tests | `P1.6d`, `IN-3`, `IN-12`, `Q-251` | Win 10, Win 11, Server 2019 | On all 3 OSes (Defender ON, `0` threats): `in_3_` `19/19`, `p1_6d_in_12_service_executable_path` `11/11`, `p1_6d_software_and_services_collectors` `1/1`, `p1_6d_unloaded_profile_ntuser_hive_inspection` `1/1` (`32/32` per OS). |
| Live Windows SCM ambiguous vs quoted service `ImagePath` | `P1.6d`, `Q-251`, `IN-12` | Win 10, Win 11, Server 2019 | Created temporary services `Run16bAmbigSvc` (unquoted path with spaces + `--secret-flag=DoNotSendArg`) and `Run16bQuotedSvc` (quoted `svchost.exe` + `-k netsvcs --arg-secret=NeverSentArg`), ran `ownrmm-agent.exe collect-inventory --section services` as `SYSTEM`, and removed both services: on all 3 OSes `Run16bAmbigSvc` kept its record with `executable_path` omitted, `Run16bQuotedSvc` kept `"executable_path":"C:\\Windows\\System32\\svchost.exe"`, and `0` arguments appeared. |
| Live Windows `IN-3` denied uninstall subkey | `P1.6d`, `IN-3` | Win 10, Win 11, Server 2019 | Clean `collect-inventory --section software` as `SYSTEM` reported `status = ok` (`7` Win10, `5` Win11, `2` Server 2019 entries). Adding a temporary `HKLM\...\Uninstall\Run16bDeniedApp` subkey with `DENY NT AUTHORITY\SYSTEM ReadKey` switched the section to `status = partial` while preserving all `7`/`5`/`2` readable entries on all 3 OSes. |
| `P1.6f` fresh-directory `verify-inventory-delivery` custody & delivery check | `P1.6f`, `PK-9`, `TM-9`, `TM-39` | Win 10, Win 11, Server 2019 | Executed `ownrmm-agent.exe verify-inventory-delivery` as `SYSTEM` (Session `0`) on all 3 OSes: (1) pre-existing directory refused (`rc = 1`), leaving sentinel file and exact SDDL unchanged; (2) fresh directory #1 succeeded (`rc = 0`, `sections_delivered = 7`, `multi_chunk_sections = 1`, `unchanged_routine_skipped = 7`, `daily_refresh_unchanged = 7`, `daily_refresh_history_duplicates = 0`, `multi_chunk_stopped_at_chunk_0 = true`, `lost_ack_recovered = true`, `offline_double_change_duplicates = 0`, `listening_tcp_ports = 0`, `bound_udp_ports = 0`); (3) repeat in same directory refused (`rc = 1`, SDDL unchanged); (4) fresh directory #2 succeeded (`rc = 0`). |
| Live `Q-250`/`Q-253` unchanged daily services alert open & clear | `P1.6f`, `P2.6c`, `AL-11`, `IN-9`, `PR-165`, `MT-109`, `Q-250`, `Q-253` | Windows 10 Pro `22H2` | Enrolled `ownrmm-agent-daily-short.exe` (`1d3d7157...`, `DEFAULT_INVENTORY_FULL_REFRESH_INTERVAL_MS = 45 s`) and stopped default watched auto-start service `CryptSvc`. After routine `services` gen `8` (`sha = 1e5aed4e9af26018`, `hist_count = 8`, `xmin = 1059`, `ctid = (2,9)`), an unchanged `inventory.daily_services` wire frame (`gen = 8`, `cycle_ms = 1798532378621`, identical `sha`) arrived `26.5 s` later and opened `service_state` alert (`last_observation_key = sd:8:1e5aed4e...:1798532378621`) with **0 writes** to `app.device_inventory_current` (`xmin = 1059` unchanged) or `app.device_inventory_history` (`hist_count = 8` unchanged). Starting `CryptSvc` resolved the alert (`state = resolved`, `resolved_reason = recovered`). |
| Audit hash-chain integrity across the entire lab run | `D-15`, `TM-31` | Disposable PostgreSQL `18.7` | `ownrmm-cli audit verify` reported **`2 chains, 0 broken`** (`platform`: `12` entries; lab tenant: `12` entries). |

**Not tried here:**
- **Live end-to-end RustDesk interactive remote desktop media session across a real relay (`P4.1` criterion 1):** The three disposable lab VMs were intentionally firewall-blocked from external RustDesk relays (`test-relay.example` is synthetic); audited `POST .../rustdesk/connect` -> `rustdesk://<id>`, real Windows `HKCR\rustdesk` protocol handler launch (Event `4688`), healthy/stopped/mismatch pre-connect dialog states, `AL-46` alerts, and `Q-265` restart caching were verified natively.
- **24-hour wall-clock wait for `Q-250`/`Q-253` (and repeating the shortened-interval live `service_state` alert open/clear on Windows 11 and Server 2019):** Windows 10 Pro verified live `inventory.daily_services` opening/clearing with the `45 s` interval lab copy; unmodified `inventory.daily-services.v1` negotiation and `verify-inventory-delivery` (`daily_refresh_unchanged = 7`, `daily_refresh_history_duplicates = 0`) passed on all three OSes.
- **6-hour wall-clock expiry of `rustdesk-id.cache` on live VMs (`Q-265`):** Covered by the `12/12` native Windows `pr_312_6_q_265_` unit tests on all three OSes; live VMs proved post-restart cache reuse past `MIN_RUNNING_MS = 60 s` (`99.8–108.5 s`, `0` Event `4688` relaunches).
- **Live server `AL-43` item 3 incident outcome for incomplete software inventory (`P1.6d`, `IN-3`):** Native Windows `IN-3` denied-subkey `status = partial` preservation was verified on all three OSes; `AL-43` item 3 alert evaluation on partial software inventory remains covered by the server automated suite.

**State of the machines.** All three disposable VMs (Windows 10 Pro `22H2`, Windows 11 Pro `26H2`, and Windows Server 2019 Standard) were restored to their clean checkpoint (`Settled 2026-12-27`), settled with `wait-quiet`, and passed `check-clean` (`defender_rtp=True`, `svc=False`, `prog=False`, `state=False`). The Windows 11 Enterprise build VM (`Q-21`) was not reset; its temporary `OwnRMMDev\run16b` directory, the disposable PostgreSQL `18.7` cluster, the local TLS 1.3 proxies, and `artifacts/run16b` were stopped and deleted.

## 43. MSI/console removal hardening (`Q-259`, `Q-261`, `Q-263`, `Q-266`) and interrupted self-update (`P4.5c1`) (2026-12-29)

- **How it was run.** Revision `2f37177` (compiled from a clean source archive on the Windows 11 Enterprise build VM, `Q-21`), tested natively on clean disposable **Windows 10 Pro `22H2` (`19045.6466`)**, **Windows 11 Pro `26H2` (`26300.10253`)**, and **Windows Server 2019 Standard (`17763.9625`)** VMs started from their `Settled 2026-12-27` checkpoints with **Microsoft Defender Real-Time Protection ON (`True`)** throughout (Engine `1.1.26110.12`, Antivirus signature `1.469.17.0`, **`0` detections** across `Start-MpScan -ScanType CustomScan` and every wave). Live-server waves ran real `OwnRMMAgent` Windows services (`LocalSystem`, Session 0) against real disposable local `ownrmm-server` instances backed by a disposable PostgreSQL `18.7` (`UTF8`/`C`) cluster behind a TLS 1.3 intercepting proxy capturing and, where required, selectively interrupting decrypted WebSocket wire frames.
- **Lab executables and MSIs built on the Windows 11 Enterprise build VM (`x86_64-pc-windows-msvc`, `+crt-static`):**
  1. **Production-keyed lab binary & MSI (`--release --locked -p ownrmm-agent --features dev-ca`, `0.1.0`, `windows-updates` enabled by default, never `dev-release-key`):** `ownrmm-agent.exe` `14,945,280` bytes (SHA-256 `955e30d98f770be573b8a3f5edb95ea86aafd53749acff26bc0986632cb5d4a9`); MSI `4,599,808` bytes (SHA-256 `8c8af196cb1b1edefca95d62d39cf85484389c5ab9ee5cfa88b9b0b5ecc8ad6c`). Passed `scripts/pe-machine.sh` (`x86_64`), `scripts/pe-imports.sh --no-c-runtime` (`17` OS DLLs, `0` C runtime DLLs), `scripts/agent-trusts-no-dev-key.sh`, `scripts/agent-cannot-install.sh --expect-open`, `probe` (`rc = 0`), `updates keys` (`f70ebc75df3fd617`, `e234d5bfdb6bf3f7`), and Defender `CustomScan` (`0` detections on all three OSes). Used for all Wave 1 live MSI and console removal tests (`Q-259`, `Q-261`, `Q-263`, `Q-266`).
  2. **Production-keyed shipped binaries & MSIs (`--release --locked -p ownrmm-agent`, no `dev-ca`, no `dev-release-key`):** `0.1.0` exe `14,913,024` bytes (SHA-256 `fb180a1d68ce7a16657b8cb8f2b9228b5580e1127124d13ba12e87ab0bfed077`) / MSI `4,575,232` bytes (SHA-256 `b0f666680f78ca1b0a5f110f64051db0c1d8f068599ff803856451ab678b4200`, `check.ps1 -SelfTest`: `26` faults tried, `0` failures); `200.0.0` exe `14,913,024` bytes (SHA-256 `961031cea36da9b2523e1506a7786fbdc6b8f0228edd852e760bc82d2f161e7f`) / MSI `4,575,232` bytes (SHA-256 `6869d0f83ad6d8b1b5693ea8280ec148a67e69569fbc6646f668bdfa04dc7f03`). Passed `pe-machine`, `pe-imports --no-c-runtime`, `agent-trusts-no-dev-key.sh`, and `agent-cannot-install.sh --expect-open`. Used for Wave 2 `lifecycle.ps1`.
  3. **Native Windows unit-test binary (`cargo test --no-run --locked -p ownrmm-agent --bin ownrmm-agent`):** `28,152,832` bytes, SHA-256 `c21112326f601cf979d71fd97208d49cae7d31279b479b4ff447c1d656c68cf5`. Used for Wave 2 `NT AUTHORITY\SYSTEM` unit tests.
  4. **Scratch lab-only `P4.5c1` `dev-ca,dev-release-key` binaries (signed solely with the public development release key `ec63470793c577b0`, tested strictly against a disposable local `ownrmm-server` on the disposable VMs, never `ubuntu-vm`, and deleted immediately afterward):** `0.1.0` exe `e645a9c69c18eec0b09fbda8a364e74f0f7983d820bb5b981c0207d1ef54152b` (`14,947,840` B) / MSI `675c94d84e770934de71bf2dac6d743210f9e1e0ed889c255ffc00840de248e0` (`4,599,808` B); `0.2.0` exe `6a116f4d476f9f7bcd9ec6056fa9fe0dd2177e0a6c9f27eff6010e7083b4ee38`; `0.2.1` exe `1f8b012ea7ad74e596353f677235c7732e76af181c6627581a6722e0a8aa5652`; `0.2.2` exe `b7433bc955df666e0c62b7e77eb9bfb5e78d301c664a6024608597f409641204`; `0.2.3` exe `71d4e391ff59c4109b4ad896b6ee8e1141be9291dd0a957592c3ca47f5d0752a` (each `14,947,840` B). **No release distribution is authorized by these checks.**

### Part A — Live MSI & console removal hardening (`Q-259`, `Q-261`, `Q-263`, `Q-266`)

All `9` live cases passed identically on **Windows 10 Pro `22H2`**, **Windows 11 Pro `26H2`**, and **Windows Server 2019 Standard** (`27/27` passed, `0` failed) using the production-keyed lab MSI (`8c8af196...`) against real `ownrmm-server` + PostgreSQL `18.7`.

| Case | Rules | OS | Observed result |
| --- | --- | --- | --- |
| Cancelled MSI removal mid-transaction (seq `4000`, after `ownrmm-agent.exe` removed, before commit) | `Q-259`, `Q-263`, `PK-19`, `WU-162` | Win 10, Win 11, Server 2019 | `msiexec` returned `1602` (`ERROR_INSTALL_USEREXIT`) on all 3 OSes. Captured **`0`** `agent.uninstall_report` wire frames and **`0`** server `uninstall-history` rows; `OwnRMMAgent` restored to `Running` with identical `device_id`; `WU-16` hold preserved (`NoAutoUpdate = 0`, `AUOptions = 2`, `HKLM\SOFTWARE\OwnRMMUpdateHold` present, `\OwnRMM\Give Windows Updates back` task present). |
| Local MSI removal commit online | `Q-259`, `Q-263`, `PR-184`, `PR-185`, `PK-19`, `PK-21`, `WU-162` | Win 10, Win 11, Server 2019 | `msiexec /x` returned `0` (`3,067 ms` Win10, `3,118 ms` Win11, `3,056 ms` Server 2019). Saved copy sent `agent.uninstall_report` (`mechanism = "msi"`, `actor.kind = "windows_account"`) after service/program removal and before key erasure, received `agent.uninstall_ack` (`status = "accepted"`), recorded `1` server `uninstall-history` row + `1` `agent_removed` (`AL-42`) alert, logged Event **`102`** (`"The agent was removed and the server confirmed it."`), released `WU-16` hold (`NoAutoUpdate`/`AUOptions`, `HKLM\SOFTWARE\OwnRMMUpdateHold`, and `\OwnRMM\Give Windows Updates back` all removed), and erased keys, `C:\ProgramData\OwnRMM`, service, and program (`HKLM\SOFTWARE\OwnRMM Removal` absent). |
| Local MSI removal with unconfirmed receipt (proxy drops `agent.uninstall_ack`) | `Q-259`, `PR-185`, `PK-19`, `WU-162` | Win 10, Win 11, Server 2019 | With `proxy_dropped_ack = 1`, `msiexec /x` returned `0` (`4,060 ms` Win10, `3,072 ms` Win11, `2,052 ms` Server 2019), logged Warning Event **`103`** only (never `102`, keeping unconfirmed receipt uncertain), released `WU-16` hold, and erased keys and state locally. |
| Console removal releases `WU-16` hold before key erasure | `Q-263`, `PK-22`, `WU-162` | Win 10, Win 11, Server 2019 | Step-up `POST .../devices/{id}/uninstall` (`HTTP 200`) sent `agent.uninstall_report` (`source = "remote_operator"`, `mechanism = "service_command"`) -> `agent.uninstall_ack` (`accepted`), released `WU-16` hold (`NoAutoUpdate`, `AUOptions`, `HKLM\SOFTWARE\OwnRMMUpdateHold`, and `\OwnRMM\Give Windows Updates back` all gone) before erasing keys, detached worker ran `msiexec /x`, `0` MSI products left, state erased. |
| `WU-162` hold-release failure within 30 s bound + `WU-163` fallback | `Q-263`, `PK-21`, `WU-162`, `WU-163` | Win 10, Win 11, Server 2019 | Blocking `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU` with `DENY NT AUTHORITY\SYSTEM SetValue,Delete` during `msiexec /x` completed with `rc = 0` in **`4,073 ms`** (Win10), **`3,081 ms`** (Win11), and **`3,052 ms`** (Server 2019) — well inside the 30-second bound — erased keys/state, and preserved `HKLM\SOFTWARE\OwnRMMUpdateHold` and `\OwnRMM\Give Windows Updates back` (`WU-163`). After lifting the temporary DENY ACE and running `\OwnRMM\Give Windows Updates back`, the fallback task deleted `NoAutoUpdate`/`AUOptions` and self-deleted cleanly. |
| `Q-261` unconfirmed recovery + `Q-263` hold release + `Q-266` `HKLM\SOFTWARE\OwnRMM Removal` fallback + fail-closed refusal + independent fresh install | `Q-261`, `Q-263`, `Q-266`, `PK-13`, `PK-19`, `PK-21`, `PK-22`, `PK-25` item 6, `PK-27` | Win 10, Win 11, Server 2019 | Staged `OwnRMMRecovery` with `DENY SY` service DACL and obstructed `C:\ProgramData\OwnRMM\removal.pending` (protected subdirectory) while enrolled with active `WU-16` hold. `msiexec /x` released `WU-16` hold (`Q-263`), retained `identity.cache` & DPAPI keys under protected SDDL `O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`, logged Warning Event **`131`** only (never `102`/`103`), and wrote 64-bit `HKLM\SOFTWARE\OwnRMM Removal` (`c:\programdata\ownrmm` = `REG_SZ "pending"`) with protected DACL **`O:BAG:SYD:P(A;;KA;;;SY)(A;;KA;;;BA)`**. Removing the disk obstruction (leaving ONLY the HKLM marker, zero `removal.pending` file): `ownrmm-agent.exe install` refused (`rc = 1`), starting `OwnRMMAgent` failed closed (`Stopped`, `0` wire frames sent), and a refused fresh MSI install without token (`rc = 1603`) left both `HKLM\SOFTWARE\OwnRMM Removal` and retained identity intact. After restoring `OwnRMMRecovery` DACL and planting an unreadable `update-trust.cache` (`PK-25` item 6), a fresh MSI install with a fresh token succeeded (`rc = 0`), ignored the previous update record, wiped old recovery/update/identity state, enrolled a brand-new `device_id != old_device_id`, and cleared `HKLM\SOFTWARE\OwnRMM Removal` (deleting the empty key) only after state wipe completed. |
| Held `OwnRMMRecovery` handle marked for deletion counts as deregistered | `Q-261`, `PK-27` | Win 10, Win 11, Server 2019 | Holding an open `OpenServiceW` handle to stopped `OwnRMMRecovery` across `msiexec /x` (`rc = 0`; `sc delete` confirmed `rc = 1072` `ERROR_SERVICE_MARKED_FOR_DELETE`) completed ordinary key and state erasure **immediately while the handle remained open** (`state_dir_exists = False`, `identity_exists = False`, `0` DPAPI keys, Event **`102`**); `OwnRMMRecovery` disappeared when the handle closed. |
| Busy file in `C:\Program Files\OwnRMM Update` after recovery deregistration | `Q-261`, `PK-27`, `PK-28` | Win 10, Win 11, Server 2019 | Holding `C:\Program Files\OwnRMM Update\candidate.exe` open with `FileShare.Read` (no delete) while `OwnRMMRecovery` stopped and deregistered cleanly: `msiexec /x` (`rc = 0`) completed **ordinary key and identity erasure immediately** (`state_dir_exists = False`, `identity_exists = False`, `0` DPAPI keys), while leaving `C:\Program Files\OwnRMM Update` in place while held and logging Warning Event **`131`** (not `102`). |
| Console removal with obstructed `removal.pending` writes `HKLM\SOFTWARE\OwnRMM Removal` fallback & releases hold | `Q-263`, `Q-266`, `PK-22` | Win 10, Win 11, Server 2019 | Obstructing `removal.pending` before `POST .../uninstall` (`HTTP 200`) caused the agent to delete `OwnRMMAgent`, write `HKLM\SOFTWARE\OwnRMM Removal` (`"pending"`), release `WU-16` hold, erase DPAPI keys & `identity.cache`, and retain the HKLM marker; after removing the obstruction and running `msiexec /x`, cleanup removed leftovers and deleted `HKLM\SOFTWARE\OwnRMM Removal`. |
| Wave 1 audit hash-chain integrity | `D-15`, `TM-31` | Disposable PostgreSQL `18.7` | `ownrmm-cli audit verify` reported **`4 chains, 0 broken`** (`platform`: `59` entries; primary lab tenant: `162` entries). |

### Part B — Native `NT AUTHORITY\SYSTEM` unit tests & production-keyed `lifecycle.ps1` (`Q-259`, `Q-261`, `Q-263`, `Q-266`)

- **Native `SYSTEM` unit tests** (`ownrmm-agent-tests.exe`, `c2111232...`, run in Session 0 as `NT AUTHORITY\SYSTEM`, Defender RTP `True`, `0` threats): **`75/75` passed per OS (`225/225` total, `0` failed)**:
  - `q266_`: `2/2` passed (`0.01 s` Win10, `0.01 s` Win11, `0.01 s` Server 2019).
  - `pk_`: `67/67` passed (`32.66 s` Win10, `32.75 s` Win11, `32.52 s` Server 2019).
  - `wu_163`: `5/5` passed (`1.02 s` Win10, `1.09 s` Win11, `1.03 s` Server 2019).
  - `wu_171`: `1/1` passed (`0.01 s` Win10, `0.01 s` Win11, `0.01 s` Server 2019).
- **Production-keyed `lifecycle.ps1` (`0.1.0` `b0f66668...` + `200.0.0` `6869d0f8...`, `7` removal & update-removal cases):** **`7 cases, 0 failed`** on all three OSes:

| Case | Windows 10 Pro `22H2` | Windows 11 Pro `26H2` | Windows Server 2019 Standard |
| --- | --- | --- | --- |
| `remove-in-the-middle-of-an-update` | PASS (`32 s`) | PASS (`35 s`) | PASS (`22 s`) |
| `remove-taken-back-in-the-middle-of-an-update` | PASS (`46 s`) | PASS (`42 s`) | PASS (`50 s`) |
| `remove` | PASS (`16 s`) | PASS (`17 s`) | PASS (`13 s`) |
| `remove-one-feature` | PASS (`7 s`) | PASS (`7 s`) | PASS (`6 s`) |
| `refuse-remove-and-reinstall` | PASS (`8 s`) | PASS (`8 s`) | PASS (`7 s`) |
| `remove-damaged` | PASS (`6 s`) | PASS (`6 s`) | PASS (`5 s`) |
| `remove-planted-program` | PASS (`7 s`) | PASS (`6 s`) | PASS (`5 s`) |

### Part C — Interrupted self-update through the real `OwnRMMAgent` Windows service (`P4.5c1`, `UP-18`, `UP-36`, `Q-180`, `Q-248`, `Q-254`)

Enrolled scratch lab-only `0.1.0` (`675c94d8...`) across **two tenants** (**Tenant A:** Windows 10 Pro `canary` + Windows Server 2019 `canary`; **Tenant B:** Windows 11 Pro `canary`) against a real local `ownrmm-server` (dev-key build for lab-only use) + PostgreSQL `18.7` + TLS 1.3 intercepting proxy with automatic 0 ms interruption arming immediately after release download. All `3` OSes completed every step (`0` Defender detections). **No release distribution is authorized by these checks.**

| Case | Candidate & interruption point | Rules | Observed result (Win 10 Pro, Win 11 Pro, Server 2019) | Server stop & DB proof |
| --- | --- | --- | --- | --- |
| `timeout_welcome` | `0.2.0` (`6a116f4d...`): proxy completes TLS 1.3 + WebSocket upgrade, then holds before forwarding `welcome` | `P4.5c1`, `UP-18`, `UP-36` | All 3 OSes swapped to `0.2.0`, timed out probation, and rolled back to `0.1.0` via `OwnRMMRecovery` (Win10 swap `9.4 s` / rollback `90.6 s`; Win11 `21.9 s` / `90.8 s`; Server 2019 `42.4 s` / `91.6 s`). | Real server recorded `rolled_back` / `timeout_welcome` and `barred_version = 0.2.0` on all 3 PCs, **`0`** `connection_rollback` rows in PostgreSQL; setting aside all 3 rolled-back targets cleared `is_stopped` (`True -> False`), proving **no version stop**. |
| `timeout_ack` | `0.2.1` (`1f8b012e...`): proxy allows TLS 1.3, `welcome`, `hello`, and `heartbeat`, then swallows `heartbeat.ack` | `P4.5c1`, `UP-18`, `UP-36` | All 3 OSes swapped to `0.2.1`, timed out probation, and rolled back to `0.1.0` (Win10 `18.8 s` / `92.4 s`; Win11 `57.5 s` / `90.5 s`; Server 2019 `72.2 s` / `91.3 s`). | Real server recorded `rolled_back` / `timeout_ack` and `barred_version = 0.2.1` on all 3 PCs, **`0`** `connection_rollback` rows in PostgreSQL; setting aside all 3 cleared `is_stopped` (`True -> False`), proving **no version stop**. |
| Unmatched `timeout_connect` | `0.2.2` (`b7433bc9...`): signed offer injected via proxy with **no rollout targeting `0.2.2`**; proxy closes TCP before TLS handshake completes | `P4.5c1`, `UP-18`, `UP-36`, `Q-180` | All 3 OSes swapped to `0.2.2`, timed out before TLS, and rolled back to `0.1.0` (Win10 `46.0 s` / `90.5 s`; Win11 `47.1 s` / `90.4 s`; Server 2019 `42.2 s` / `91.6 s`). | Real server accepted `update.status` (`rolled_back` / `timeout_connect`) and individually barred `0.2.2` on all 3 PCs (`barred_version = 0.2.2`), with **`0`** `connection_rollback` rows in PostgreSQL — **no server-side version stop**. |
| Matched `timeout_connect` | `0.2.3` (`71d4e391...`): real server rollout across Tenant A & Tenant B; proxy closes TCP before TLS handshake completes | `P4.5c1`, `UP-18`, `UP-36`, `Q-180`, `Q-248` | All 3 OSes swapped to `0.2.3`, timed out before TLS, and rolled back to `0.1.0` (Win10 `61.4 s` / `92.4 s`; Win11 `60.7 s` / `90.2 s`; Server 2019 `16.9 s` / `91.5 s`). | Real server recorded `rolled_back` / `timeout_connect`, `barred_version = 0.2.3`, **`3` `connection_rollback = true` (`was_target = true`) rows**, `is_stopped = True` before set-aside, AND **`is_stopped = True` after setting aside all 3 targets**. |
| Cross-ring & cross-tenant stop persistence + lower-version hold | Ended `0.2.3` rollout; enrolled fresh unbarred Win10 (`canary`, Tenant A) and Win11 (`standard`, Tenant B); created fresh rollouts of `0.2.3` and lower `0.2.1` | `UP-32`, `UP-36`, `Q-180`, `Q-248`, `Q-254` | Fresh unbarred PCs received **`0` offers** across both tenants and rings. | Fresh rollout of `0.2.3` started immediately with **`is_stopped = True`** (`0` offers); fresh rollout of lower `0.2.1` also started immediately with **`is_stopped = True`** (`0` offers, held by higher stopped `0.2.3`). |
| Wave 3 audit hash-chain integrity | `D-15`, `TM-31` | Disposable PostgreSQL `18.7` | `ownrmm-cli audit verify` reported **`5 chains, 0 broken`** (`platform`: `41` entries + `4` tenant chains). |

**Not tried here:**
- **Windows on ARM64 in the local lab:** `Agent build` ARM64 passes in CI (`windows-11-arm`); ARM64 remains unsupported until tested on real hardware (`D-26`).
- **Live signed production-keyed `0.1.0 -> 0.2.0` self-update & broken-build rollback (`P4.5`):** remains an Owner gate awaiting an owner-signed `0.2.0` release (`Q-9`, `Q-27`); Part C exercised the exact Windows service rollback and server stop machinery strictly with scratch local dev-keyed builds that were deleted afterward.
- **Simultaneous full-disk and HKLM registry write double-fault:** documented as an explicit residual limit in `docs/spec/installer.md` §7 (`Q-266`).

**State of the machines.** All three disposable VMs (Windows 10 Pro `22H2`, Windows 11 Pro `26H2`, and Windows Server 2019 Standard) were restored to their clean checkpoint (`Settled 2026-12-27`), settled with `wait-quiet`, and passed `check-clean` (`defender_rtp=True`, `svc=False`, `prog=False`, `state=False`). The Windows 11 Enterprise build VM (`Q-21`) was not reset; its temporary `OwnRMMDev\run17b` directory (including all scratch dev-keyed binaries), the disposable PostgreSQL `18.7` cluster, the local scratch servers and TLS 1.3 proxies, and `artifacts/run17b` were stopped and deleted.

## 44. Native Windows metered-connection reconciliation (`Q-262`, `P1.5b`, `P3.1c`, `WU-45`, `WU-117`, `WU-118`, `Q-47`, `Q-170`, 2026-12-29)

- **How it was run.** Revision `481ea57` (compiled from a clean `git archive HEAD` on the Windows 11 Enterprise build VM, `Q-21`), tested natively on clean disposable **Windows 10 Pro `22H2` (`19045.6466`)**, **Windows 11 Pro `26H2` (`26300.10253`)**, and **Windows Server 2019 Standard (`17763.9625`)** VMs started from their `Settled 2026-12-27` checkpoints with **Microsoft Defender Real-Time Protection ON (`True`)** throughout (Win10/Win11 Engine `1.1.26110.12`, Antivirus signature `1.469.20.0`, `Tamper = True`; Server 2019 Engine `1.1.26110.10`, Antivirus signature `1.467.206.0`, `Tamper = False`; **`0` threat detections** across `Start-MpScan -ScanType CustomScan` and every wave). Live service waves ran `OwnRMMAgent` as `NT AUTHORITY\SYSTEM` in Session 0 against a disposable PostgreSQL `18.7` (`UTF8`/`C`) cluster and real `ownrmm-server` behind a TLS 1.3 intercepting proxy (`644` decrypted wire frames captured).
- **Lab executables built on the Windows 11 Enterprise build VM (`x86_64-pc-windows-msvc`, `+crt-static`):**
  1. **Unmodified production-keyed lab binary (`--release --locked -p ownrmm-agent --features dev-ca`, `0.1.0`, `windows-updates` enabled by default, never `dev-release-key`):** `14,945,280` bytes, SHA-256 `edf5ddde3654a3937acde926a700869f9a389ea27e1f3f0b5062675d026fafdf`. Passed `scripts/pe-machine.sh` (`x86_64`), `scripts/pe-imports.sh --no-c-runtime` (`17` OS DLLs, `0` C runtime DLLs), `scripts/agent-trusts-no-dev-key.sh`, `scripts/agent-cannot-install.sh --expect-open`, `probe` (`rc = 0`), `updates keys` (`f70ebc75df3fd617`, `e234d5bfdb6bf3f7`), and Defender `CustomScan` (`0` detections on all three OSes). Used for all `collect-inventory --section network` and baseline checks.
  2. **Unmodified native Windows test binaries:** `ownrmm-agent-core` test binary `37,839,872` bytes (SHA-256 `fc8e53272e09d8d5fbf7536eaa92f1fc31504c8c332b884f690c6b18e16383ac`) and `ownrmm-agent` test binary `28,161,536` bytes (SHA-256 `69a1011ec0eb56a15c2b0809eca76efd39497ee0ffc76c788a111fbd53c3cd24`).
  3. **Shortened-interval production-keyed lab binary (scratch copy on build VM only; repo untouched):** `14,945,280` bytes, SHA-256 `7c502593531569a92905ff4ca5cb398c7980c066b6ea834c0e123aad0feb247a`. Differs from the unmodified binary only by shortening `PatchTiming::default` (`scan_interval_ms = 10 min`, `start_spread_ms = 10 s`, `look_interval_ms = 10 s`, `report_interval_ms = 5 s`), `SETTLE_MS = 20 s` (`patch.rs`, `restart.rs`), `REST_MS = 15 s` (`patch/work.rs`), and `COST_INTERVAL = 5 s` (`wua_work.rs`). Passed `pe-machine.sh`, `pe-imports.sh --no-c-runtime` (`0` CRT DLLs), `agent-trusts-no-dev-key.sh`, and `agent-cannot-install.sh --expect-open`.
  4. **Scratch lab-only `Q-170` self-update pair (`dev-ca,dev-release-key`, public dev key `ec63470793c577b0`, tested strictly against the disposable local proxy on disposable Windows 11 Pro and deleted immediately afterward):** `0.1.0` (`14,947,840` B, SHA-256 `2390f82a591dbe5077a270f59d5de7d7d877574ffd50fe9fbd9eebb736cd8bee`) and `0.2.0` (`14,947,840` B, SHA-256 `7b41866ecab1264579adbaa2b4131c0ba741f92dc05e3f2c993350e8dd1d69de`). **No release distribution is authorized by these checks.**
- **How real Windows updates and OS metered state were triggered (`D-25`):**
  - Removed the installed `.NET Framework` cumulative rollup via `dism /online /remove-package /norestart` + reboot on each disposable VM so Windows Update offered a real eligible update:
    - Windows 10 Pro `22H2`: removed `Package_for_DotNetRollup_481~...10.0.9320.2` -> WUA offered `KB5066747` (`update_id = d9d879de-9ad5-4846-83f7-5a29fa59b8b7`, rev `200`, `79,240,605` B, `downloaded: false`).
    - Windows 11 Pro `26H2`: removed `Package_for_DotNetRollup_481~...10.0.10011.1` -> WUA offered `KB5137299` (`update_id = 6751ed31-85c4-40b0-bdc4-117cdb21d3af`, rev `1`, `213,103,150` B, `downloaded: false`).
    - Windows Server 2019 Standard: removed `Package_for_DotNetRollup~...10.0.4152.1` -> WUA offered `KB5139772` (`update_id = b583461d-6581-404c-a58d-bc240f5727c8`, rev `200`, `91,576,130` B, `downloaded: false`).
  - Toggled real Windows Ethernet metering on Windows 10 Pro and Windows 11 Pro by writing `UserCost = 2` (`REG_DWORD`) as `SYSTEM` under `HKLM\SOFTWARE\Microsoft\DusmSvc\Profiles\{adapter-guid}\*` + reboot (and removing `UserCost` + reboot to return to unmetered).

### Part A — Native `NT AUTHORITY\SYSTEM` unit tests & live OS metered-detection round-trip

| Check | Rules | Windows 10 Pro `22H2` (`19045.6466`) | Windows 11 Pro `26H2` (`26300.10253`) | Windows Server 2019 Standard (`17763.9625`) |
| --- | --- | --- | --- | --- |
| Native `SYSTEM` `ownrmm-agent-core` suites (`wu_45`, `q_262`, `q_47`, `q_170`, `patch_work`, `patch_request`) | `Q-262`, `WU-45`, `Q-47`, `Q-170` | `6/6`, `5/5`, `3/3`, `1/1`, `89/89`, `29/29` passed | `6/6`, `5/5`, `3/3`, `1/1`, `89/89`, `29/29` passed | `6/6`, `5/5`, `3/3`, `1/1`, `89/89`, `29/29` passed |
| Unmetered baseline: `collect-inventory --section network` (`INetworkConnectionCost::GetCost`) & `wu_117` (`INetworkCostManager::GetCost`) as `SYSTEM` | `WU-45`, `WU-117`, `P1.6d` | `Ethernet` `metered: false`; `wu_117` `1/1` (`Download`: `metered: Some(false)`, `Install`: `metered: None`) | `Ethernet` `metered: false`; `wu_117` `1/1` (`Download`: `metered: Some(false)`, `Install`: `metered: None`) | `metered` omitted (`None`, no NLM cost interface); `wu_117` `1/1` (`Download`: `metered: Some(false)` via `E_NOINTERFACE`, `Install`: `metered: None`) |
| Metered toggle (`DusmSvc\Profiles\{guid}\*` `UserCost = 2` + reboot): live `collect-inventory --section network` & `wu_117` as `SYSTEM` | `WU-45`, `Q-262` | `Ethernet` flipped to **`metered: true`**; `wu_117` `1/1` (`Download`: **`metered: Some(true)`**, `Install`: `metered: None`) | `Ethernet` flipped to **`metered: true`**; `wu_117` `1/1` (`Download`: **`metered: Some(true)`**, `Install`: `metered: None`) | N/A (Server 2019 has no `INetworkCostManager`; `E_NOINTERFACE` -> `Some(false)`) |
| Unmetered recovery (remove `UserCost` + reboot): live `collect-inventory --section network` & `wu_117` as `SYSTEM` | `WU-45`, `Q-262` | `Ethernet` flipped back to **`metered: false`**; `wu_117` `1/1` (`Download`: **`metered: Some(false)`**, `Install`: `metered: None`) | `Ethernet` flipped back to **`metered: false`**; `wu_117` `1/1` (`Download`: **`metered: Some(false)`**, `Install`: `metered: None`) | N/A |

### Part B — Live `OwnRMMAgent` (`LocalSystem`, Session 0) metered patching & `Q-170` matrix

| Phase & policy | Rules | Windows 10 Pro `22H2` (real metered Ethernet) | Windows 11 Pro `26H2` (real metered Ethernet) | Windows Server 2019 Standard (`E_NOINTERFACE`) |
| --- | --- | --- | --- | --- |
| **Phase A:** `enforce`, `metered_downloads = pause`, `window = open` (uncached `.NET` update) | `WU-45`, `Q-47` | `eth_metered = true` in PG `device_inventory_current`; `patch_report.blocked = "metered"`; **`0` downloads, `0` installs** | `eth_metered = true` in PG `device_inventory_current`; `patch_report.blocked = "metered"`; **`0` downloads, `0` installs** | `eth_metered = NULL`; downloaded `KB5139772` (`3.66 s`) and installed (`47.49 s`) to `WU-34` **`verified`** (DISM `10.0.4152.1` `Installed`) under `metered_downloads = pause` |
| **Phase B:** `enforce`, `metered_downloads = allow`, `window = closed` (explicit override on metered link) | `WU-45` | Downloaded `KB5066747` over metered link (`3.55 s`, `operation = download`, `state = downloaded`); stopped at `blocked = "no_window"`, **`0` installs** | Downloaded `KB5137299` over metered link (`21.70 s`, `operation = download`, `state = downloaded`); stopped at `blocked = "no_window"`, **`0` installs** | Already verified |
| **Phase C:** `enforce`, `metered_downloads = pause`, `window = closed` (cached update negative control) | `WU-41`, `Q-262` | Cached `KB5066747` stayed at `blocked = "no_window"` for `25 s` (> `REST_MS = 15 s`), **`0` installs** | Cached `KB5137299` stayed at `blocked = "no_window"` for `25 s` (> `REST_MS = 15 s`), **`0` installs** | Already verified |
| **Phase D (core `Q-262` proof):** `enforce`, **`metered_downloads = pause`**, `window = open` (cached update on **real metered link**) | **`Q-262`**, `WU-45`, `WU-117`, `WU-118` | **Installed cached `KB5066747` (`24.08 s`) to `WU-34` `verified`** while Ethernet remained metered (`UserCost = 2`, `eth_metered = true`); DISM confirmed `10.0.9320.2` `Installed` | **Installed cached `KB5137299` (`35.38 s` install / `79.11 s` to `verified`) to `WU-34` `verified`** while Ethernet remained metered (`UserCost = 2`, `eth_metered = true`); DISM confirmed `10.0.10011.1` `Installed` | Already verified |
| **Phase E (`WU-118` missing content on metered link):** removed `10.0.9320.2`, re-cached metadata, wiped `SoftwareDistribution\Download\*`, opened fresh slot under `metered_downloads = pause` | `WU-118`, `WU-45`, `Q-262` | Live WUA reported `IsDownloaded = true`; install failed **`0x80246010`** (`0.52 s`), and replacement download immediately **paused with `blocked = "metered"`** (`0` downloads over metered link) | Covered by Win10 live proof + native `wu_118_q_262_a_metered_link_pauses_replacing_missing_content` | N/A |
| **Phase F (`Q-170` agent release on real metered link):** scratch `0.1.0` (`dev-ca,dev-release-key`) offered dev-key-signed `0.2.0` via local TLS 1.3 proxy while Ethernet remained metered (`eth_metered = true`) | `Q-170` | Native `SYSTEM` `q_170_a_release_goes_over_a_metered_connection_too` (`1/1`) | Accepted `update.offer` without metered deferral (`update.status = downloading`), fetched full `14,947,840`-byte `0.2.0` binary over TLS 1.3 HTTPS (`GET /v1/agent/releases/7b41866e...`) in `1.29 s`, verified Ed25519 signature + SHA-256 (`agent_update: verified`), and handed off to `OwnRMMRecovery` | Native `SYSTEM` `q_170_a_release_goes_over_a_metered_connection_too` (`1/1`) |
| **Phase G (unmetered recovery):** removed `UserCost` + rebooted under `metered_downloads = pause`, `window = open-fresh` | `WU-45`, `Q-262` | Cleared `blocked = "metered"`, automatically downloaded `KB5066747` (`3.06 s`) and installed (`20.33 s`) to `WU-34` **`verified`** (DISM `10.0.9320.2` `Installed`) | Flipped cleanly back to `metered: false` (`network` inventory & `wu_117`) | N/A |
| **Audit hash-chain integrity & Defender state** | `D-15`, `TM-31`, `R-3` | `ownrmm-cli audit verify`: **`2 chains, 0 broken`** (`platform`: `4`, lab tenant: `17`); Defender RTP `True`, `0` threat detections across all 3 OSes | same (`0` detections) | same (`0` detections) |

**Architectural note:** On Windows, `PatchEngine` reads network metering through `wua_work::read_metered()` (`INetworkListManager` -> `INetworkCostManager::GetCost`, returning `Some(false)` on `E_NOINTERFACE` for Server 2019), and `network` inventory reads per-adapter metering through `wmi::query_network_adapter_metered_map()` (`INetworkConnectionCost::GetCost`). `WindowsDriver::metered_state()` in `crates/ownrmm-agent/src/os/windows/driver.rs` is not called by `PatchEngine` or `UpdateEngine` (`Q-170` permits agent releases on metered links) and currently returns `MeteredState::Unmetered`; future post-1.0 bulk-transfer consumers that gate on `AgentDriver::metered_state()` should wire it to `INetworkCostManager`.

**Not tried here:**
- **Windows on ARM64 in the local lab** (`Agent build` ARM64 passes in CI; ARM64 remains unsupported until tested on real hardware per `D-26`).
- **Mid-download metered transition during a multi-minute OS cumulative update in this run:** already proved live on Windows 11 Pro `26H2` in §9 (`KB5143899` cancelled mid-download with `5` / `0x8024000b`, recorded as `not_started`, and resumed once unmetered) and covered by native Windows `wu_45_a_connection_that_costs_money_stops_downloads_and_nothing_else`.
- **Signed production-keyed `0.1.0 -> 0.2.0` self-update completion (`P4.5`):** remains an Owner gate awaiting an owner-signed `0.2.0` release (`Q-9`, `Q-27`); Phase F proved `Q-170` metered release download and cryptographic verification strictly with a scratch dev-keyed pair deleted immediately afterward.

**State of the machines.** All three disposable VMs (Windows 10 Pro `22H2`, Windows 11 Pro `26H2`, and Windows Server 2019 Standard) were restored to their clean checkpoint (`Settled 2026-12-27`), settled with `wait-quiet`, and passed `check-clean` (`defender_rtp=True`, `svc=False`, `prog=False`, `state=False`). The Windows 11 Enterprise build VM (`Q-21`) was not reset; its temporary `OwnRMMDev\run22b` directory (including all scratch dev-keyed binaries), the disposable PostgreSQL `18.7` cluster, the local scratch server and TLS 1.3 proxy, and `artifacts/run22b` were stopped and deleted.

## 45. Live owner-signed `0.1.0 -> 0.2.0` self-update & `0.2.0 -> 0.1.0` `timeout_connect` rollback (`P4.5`, `R-5`, `UP-17`, `UP-18`, `UP-20`, `UP-21`, 2026-12-30)

- **How it was run.** Executed against the live `ubuntu-vm` server (`ownrmm-server` `edaad07`, migrations `0001`–`0051`, `Lab Verification` tenant / `Default` site, indexing `2` owner-signed production releases with `0` active rollouts at start) from three clean disposable Windows lab VMs restored to `Settled 2026-12-27` and settled via `scripts/lab-windows.sh wait-quiet`: **Windows 10 Pro `22H2`** (`10.0.19045`, `DESKTOP-14J5424`), **Windows 11 Pro `26H2`** (`10.0.26300`, `DESKTOP-39IL21A`), and **Windows Server 2019 Standard** (`10.0.17763`, `WIN-3RAK6QRNLCH`). **Microsoft Defender Real-Time Protection remained ON (`True`)** on every VM throughout installation, live self-update, and rollback, with **`0` threat detections** (`Get-MpThreatDetection`). No development signing key or `dev-ca` build was used.
- **Verified owner-signed production artifacts (both signed offline by the owner with Key A `f70ebc75df3fd617`, trusting ONLY production release keys `f70ebc75df3fd617` and `e234d5bfdb6bf3f7`):**
  1. **`0.1.0` (`41febee`):** `ownrmm-agent-x64.msi` (`4,345,856` B, SHA-256 `f938f9c8deb70182a910d1f68fc79bd2ddfb95b39b69de63e327b5ddfcacf1a3`) installing `ownrmm-agent.exe` (`14,041,088` B, SHA-256 `fad3bf4a2501ad8d15ab269da534b80a56f2015861dbd061395b6b293da83643`). Installed silently via `install-agent.ps1` + `write-input.ps1` with the short-lived `4`-use enrollment token delivered strictly on standard input (zero token in argv, logs, or staging files; `enroll.input` and temporary staging folders verified removed immediately after enrollment).
  2. **`0.2.0` (`c1a9eb1`):** `ownrmm-agent.exe` (`14,894,592` B, SHA-256 `adcdd06462f94750b276753a4bbab175cf5dc4808a5b9f7025926dfb33d51c70`), compared reproducibly via `scripts/compare-release.sh` on `lab-win11-ent`, signed offline by the owner with Key A (`f70ebc75df3fd617`), and indexed on live `ubuntu-vm` (`event: "releases", count: 2`).

### Part A — Live `0.1.0 -> 0.2.0` canary-to-standard self-update across all three Windows OSes

The owner moved `DESKTOP-39IL21A` (Windows 11 Pro `26H2`) to `canary` and started live rollout `f7b12f3b-bce3-4481-9093-6eadc4365857` (`0.2.0`, `wait_ms = 0`, `started_at = 2026-12-30T13:44:26Z`). After `canary` completed swap, `30 s` probation, and cleanup, `ubuntu-vm` automatically opened `standard` (`standard_opened_at = 2026-12-30T13:46:05Z`) and upgraded both `standard`-ring machines.

| Clean Lab OS (Computer Name) | Ring | Offered -> Installed (UTC) | End-to-End Duration | Verified `0.2.0` Binary SHA-256 & Service State | `updates show` & `updates keys` | Defender RTP / Threats |
| --- | --- | --- | --- | --- | --- | --- |
| **Windows 11 Pro `26H2`** (`10.0.26300`, `DESKTOP-39IL21A`) | `canary` | `13:44:35Z` -> `13:45:31Z` | **`56 s`** | `adcdd06462f94750b276753a4bbab175cf5dc4808a5b9f7025926dfb33d51c70`; `OwnRMMAgent = Running`, `OwnRMMRecovery` gone, `C:\Program Files\OwnRMM Update` removed | `This program 0.2.0`, `Proven 0.2.0`, `Barred up to none`, `Last update 0.2.0: installed`; keys: `f70ebc75df3fd617`, `e234d5bfdb6bf3f7` only | `True` / `0` |
| **Windows Server 2019 Standard** (`10.0.17763`, `WIN-3RAK6QRNLCH`) | `standard` | `13:46:05Z` -> `13:46:57Z` | **`52 s`** | `adcdd06462f94750b276753a4bbab175cf5dc4808a5b9f7025926dfb33d51c70`; `OwnRMMAgent = Running`, `OwnRMMRecovery` gone, `C:\Program Files\OwnRMM Update` removed | `This program 0.2.0`, `Proven 0.2.0`, `Barred up to none`, `Last update 0.2.0: installed`; keys: `f70ebc75df3fd617`, `e234d5bfdb6bf3f7` only | `True` / `0` |
| **Windows 10 Pro `22H2`** (`10.0.19045`, `DESKTOP-14J5424`) | `standard` | `13:46:05Z` -> `13:47:09Z` | **`64 s`** | `adcdd06462f94750b276753a4bbab175cf5dc4808a5b9f7025926dfb33d51c70`; `OwnRMMAgent = Running`, `OwnRMMRecovery` gone, `C:\Program Files\OwnRMM Update` removed | `This program 0.2.0`, `Proven 0.2.0`, `Barred up to none`, `Last update 0.2.0: installed`; keys: `f70ebc75df3fd617`, `e234d5bfdb6bf3f7` only | `True` / `0` |

Live `ubuntu-vm` PostgreSQL confirmed all three devices online (`connected = true`, `agent_version = '0.2.0'`, `7/7` inventory sections populated, `0` `connection_rollback` rows) and `ownrmm-cli audit verify` passed (`3 chains, 0 broken`).

### Part B — Live owner-signed `0.2.0 -> 0.1.0` automatic `90 s` `timeout_connect` rollback & permanent `bar = 0.2.0` (`R-5`, `UP-17`, `UP-20`, `UP-21`)

- **Setup:** Restored **Windows 11 Pro `26H2`** (`DESKTOP-39IL21A`) to `Settled 2026-12-27`, installed genuine `0.1.0` (`41febee`) via protected stdin input using the 4th (final) token use (and immediately deleted the local token file and VM staging folder), moved the fresh device (`ccc1ab25-fb69-4752-94e2-01f12468be1c`) to `canary`, ended rollout `f7b12f3b...`, and started fresh rollout `fecd83c1-7638-4edf-bbda-34dbbb4f6cab` (`0.2.0`, `started_at = 2026-12-30T14:10:32Z`).
- **Observed sequence (real signed `0.2.0` offer from live `ubuntu-vm`):**
  1. `14:10:35.689Z` -> `14:10:37.224Z` (`1.54 s`): `0.1.0` downloaded `0.2.0` (`adcdd064...`) over TLS 1.3 and verified its Key A signature and SHA-256 (`agent_update: downloading -> verified`), completed `update-check`, staged `C:\Program Files\OwnRMM Update`, and handed over to `OwnRMMRecovery`.
  2. `14:11:14.128Z`: The instant `OwnRMMRecovery` appeared (while `ownrmm-agent.exe` was still `0.1.0` `fad3bf4a...`), Windows Firewall blocked outbound TCP `443` (`OwnRMM-P45-RollbackTest`, `Action = Block`, kept active until clean snapshot restore so `timeout_connect` did not reach live `ubuntu-vm` and `0.2.0` remained un-stopped in live DB; matched server-side `Q-180` stop persistence was already proved in §43 Part C).
  3. `14:11:14.387Z` (`saw_020_in_place_utc = 14:11:15.182Z`): `OwnRMMRecovery` swapped `C:\Program Files\OwnRMM\ownrmm-agent.exe` to `0.2.0` (`adcdd064...`) and started `OwnRMMAgent`. `0.2.0` failed every outbound TCP `443` attempt (`channel_ended: NetworkError`) while continuing offline cached policy enforcement (`policy_enforced: online=false`).
  4. `14:12:46.052Z` (`91.67 s` after `0.2.0` start; `94.14 s` from `saw_020_in_place_utc` to full cleanup at `14:12:49.317Z`): `OwnRMMRecovery` automatically stopped `0.2.0`, restored `C:\Program Files\OwnRMM\ownrmm-agent.exe` to `0.1.0` (`fad3bf4a2501ad8d15ab269da534b80a56f2015861dbd061395b6b293da83643`), started `OwnRMMAgent` (`Running`), removed `OwnRMMRecovery`, and cleaned up `C:\Program Files\OwnRMM Update`.
  5. **Post-rollback local verification (firewall still `Block`):** `ownrmm-agent.exe` SHA-256 = `fad3bf4a2501ad8d15ab269da534b80a56f2015861dbd061395b6b293da83643` (`0.1.0`), `OwnRMMAgent = Running`, `OwnRMMRecovery` absent, `C:\Program Files\OwnRMM Update` absent, `agent.log` recorded `{"event":"agent_update","state":"rolled_back","version":"0.2.0","reason":"timeout_connect"}`, `ownrmm-agent.exe updates show` reported `This program 0.1.0`, `Proven 0.1.0`, **`Barred up to 0.2.0`**, `Failed swaps 0 in a row`, **`Last update 0.2.0: rolled back (timeout_connect)`**, `updates keys` reported `f70ebc75df3fd617` and `e234d5bfdb6bf3f7` only, and Defender reported RTP `True` with **`0` threat detections**.

**State of the machines and live `ubuntu-vm`.** All three disposable VMs (Windows 10 Pro `22H2`, Windows 11 Pro `26H2`, and Windows Server 2019 Standard) were restored to `Settled 2026-12-27`, passed `scripts/lab-windows.sh check-clean` (`defender_rtp=True`, `svc=False`, `prog=False`, `state=False`), and were powered off (`State = Off`). Live `ubuntu-vm` verified `ownrmm-server.service` active, `2` signed releases indexed (`0.1.0` and `0.2.0`), `0` `connection_rollback` rows, `0` stopped rollouts (`is_stopped = false`), `ownrmm-cli audit verify` **`3 chains, 0 broken`** (`platform`: `39`, tenants: `12` and `21`), and `host-alert` **`checks=45 down=0 failed_units=0`**.

## 46. Observation-only operation, `564b584` pre-policy zero-write proof, and authority transfer (`P6.4o`, `DF-45`–`DF-50`, `DF-64`, `PF-3`, `PF-4`, `MT-95`, `MT-96`, `Q-240`, 2026-12-31)

- **Full record:** [docs/shadow-run.md](shadow-run.md) (§1–§5) and [docs/security-review.md §8](security-review.md#8-post-p62-change-re-verification-d8e8bfb564b584-p64o).
- **Revision & binary:** `564b584` (CI run [`52903916195`](https://github.com/dunamismax/ownrmm/actions/runs/52903916195), `9/9` executed jobs passed). Unmodified `+crt-static` x64 `ownrmm-agent.exe` (`--release --locked -p ownrmm-agent --features dev-ca`, `15,044,096` B, SHA-256 `c84e8245b965f1e0107c9f14c88153a16a63a5b05c93f8aa0b9fd1699b40f9ab`), verified by `pe-machine.sh` (`x86_64`), `pe-imports.sh --no-c-runtime` (`17` OS DLLs, `0` CRT DLLs), `agent-trusts-no-dev-key.sh`, `check-binary-hygiene.sh --program agent --allow-dev-ca`, `agent-cannot-install.sh --expect-open --windows`, `updates keys` (`f70ebc75df3fd617`, `e234d5bfdb6bf3f7`), `probe` (`1515` B), and Defender `CustomScan` (`0` threats on all three OSes).
- **Summary of verified proofs across clean disposable Windows 10 Pro `22H2` (`19045.6466`), Windows 11 Pro `26H2` (`26300.10253`), and Windows Server 2019 Standard (`17763.9625`) VMs (Defender RTP ON, `0` threats, default `signed_script_mode = true` tenant against disposable PG `18.7` + `ownrmm-server` + TLS 1.3 proxy):**
  - **Pre-policy / awaiting-signature (`564b584` `PF-3`/`PR-93` live proof on Win10 Pro):** Enrolled with deliberate non-default Defender state (`CloudExtendedTimeout = 15`, `EnableNetworkProtection = 0`, GPO `MpCloudBlockLevel = 0`, unlisted `C:\OwnRMM-P64o-Unlisted`) before signing the `observe` exception (`MT-287` `awaiting_signature`). After `25 s`: `0` Defender `5007`/`5013` writes, `floor_engaged.cache = False`, `policy.cache.dpapi` absent, all Defender settings untouched, `0` `4688` children, `0` open ports; unsigned ad-hoc job (`D-13`) and terminal (`Q-133`) refused `HTTP 409`.
  - **Authorized signed `observe` across all 3 OSes:** Signed via `ownrmm-cli signing exceptions` + `apply`; all 3 OSes reported `not_enforced (observation_only)` (`not_applicable` rollup), `0` Defender/WU writes, `POST .../restart` & `.../updates/install` refused `HTTP 409` (`Q-240`); Win10 Pro opened read-only `high` `defender_unauthorized_exclusion` alert without removing the exclusion and reported `IWSCProductList` (`Microsoft Defender Antivirus` `on`); Win11 Pro left genuine WUA-offered `KB5137299` (`10.0.10011.1` removed via DISM) un-downloaded/uninstalled; Server 2019 reported `managed_elsewhere (other_antivirus)` under `server_primary_antivirus = third_party` with `0` writes and `AUOptions = 3` untouched.
  - **Disconnect, real OS reboot while disconnected, reconnect flush, & offline `policy.cache.dpapi` corruption:** On both Win10 Pro and Win11 Pro, firewall-cut offline cycles (`online = false`) and real OS reboots (`shutdown /r` + `wait-quiet`) produced **`0` Defender `5007`/`5013` writes**, `0` WU hold/download/install/reboot writes (`10.0.10011.1` stayed absent on Win11 Pro), ascending `PR-174` spool flush (`seq 2..9`, `duplicate = false`), and immediate `DF-50`/`Q-264` online refresh (`seq = 10`, `online = true`). On Win10 Pro, corrupting `keys\policy.cache.dpapi` offline reloaded `floor_engaged.cache` + `Floor::now` (`observe`) with **`0` Defender writes**, flushed `seq = 11`, and recovered cleanly on reconnect (`seq = 12`).
  - **Transfer of authority & reverse rollback (Win10 Pro):** Expired step-up (`HTTP 403 step_up_required`) and `technician`/`auditor` (`HTTP 403 permission_denied`) caused `0` version bumps and `0` writes; unsigned `update_plan (enforce)` and unsigned `defender: observe` rollback were refused live on the wire (`policy_refused: BelowFloor` + Application Event ID `150`, zero values leaked). Authorized `observe -> enforce` (fresh step-up + signed `update_plan`) repaired `CloudExtendedTimeout` (`15 -> 50`), `EnableNetworkProtection` (`0 -> 2` Audit), and `18` ASR rules, respected GPO `MpCloudBlockLevel = 0` (`managed_elsewhere(group_policy)`), and took `WU-16` hold (`NoAutoUpdate = 0`, `AUOptions = 2`, `\OwnRMM\Give Windows Updates back` task, `0` notices/reboots). Authorized reverse rollback (`enforce -> observe`, fresh step-up + signed exceptions) released the `WU-16` hold (`NoAutoUpdate`/`AUOptions` removed, `0` `\OwnRMM\` tasks), restored `HTTP 409` on restart/install, and returned Defender to `observation_only` (`0` further writes after lowering `CloudExtendedTimeout` to `15` and restarting). `ownrmm-cli audit verify`: **`2 chains, 0 broken`** (`platform`: `84`, `tenant`: `25`).
- **State of the machines:** All three disposable VMs restored to `Settled 2026-12-27`, verified via `scripts/lab-windows.sh check-clean` (`defender_rtp=True`, `svc=False`, `prog=False`, `state=False`), and powered off (`State = Off`); temporary build subdir on the Windows 11 Enterprise build VM (`Q-21`), disposable PG `18.7`, and scratch files deleted.

---

## 47. Ring-by-ring ownership-transfer, `DF-60` server handover, rollback, and emergency-brake rehearsal (`P6.4a`, `TM-19`–`TM-21`, `TM-52`, `TM-54`, `PR-95`, `PR-149`, `MT-95`, `MT-96`, `DF-45`, `DF-60`, `WU-16`, `Q-240`, `Q-263`, 2026-12-31)

- **Full record & operational runbook:** [docs/shadow-run.md §6](shadow-run.md#6-ownership-transfer-rehearsal-p64a-fee73b6).
- **Revision & binary:** `fee73b6` (Rust code `564b584`, CI run [`52903916195`](https://github.com/dunamismax/ownrmm/actions/runs/52903916195) `9/9` passed). Unmodified `+crt-static` x64 `ownrmm-agent.exe` (`--release --locked -p ownrmm-agent --features dev-ca`, `15,044,096` B, SHA-256 `c84e8245b965f1e0107c9f14c88153a16a63a5b05c93f8aa0b9fd1699b40f9ab`), `0` CRT DLLs, `agent-trusts-no-dev-key.sh` + `check-binary-hygiene.sh --program agent --allow-dev-ca` + `agent-cannot-install.sh --expect-open --windows` passed, Defender `CustomScan` **`0` threats** on all three OSes.
- **Rehearsed 3-ring lab fleet (clean `Settled 2026-12-27`, Defender RTP `True`, default `signed_script_mode = true` tenant against disposable PG `18.7` + `ownrmm-server` + TLS 1.3 proxy):**
  - **Stage 0 & pre-canary disconnect/reconnect across all 3 rings:** Enrolled Windows 10 Pro `22H2` (`canary`, pre-seeded `CloudExtendedTimeout = 15`, `EnableNetworkProtection = 0`, GPO `MpCloudBlockLevel = 0`, unlisted `C:\OwnRMM-P64a-Unlisted`), Windows 11 Pro `26H2` (`standard`, DISM-removed `10.0.10011.1` with WUA genuinely offering `KB5137299`, `CloudExtendedTimeout = 15`), and Windows Server 2019 Standard (`critical`, default `AUOptions = 3`, `server_primary_antivirus = third_party`, `CloudExtendedTimeout = 15`). Moving Server 2019 to `critical` (`manual` approval) was refused live by `PF-4` until `windows_update.own_ring_approval = manual` was signed (`ac343007...`). All 3 rings ran connected `observe` (`0` Defender/WU writes, `HTTP 409` on restart/install), survived outbound TCP firewall block + `OwnRMMAgent` offline cycles (`online = false`), and reconnected with ascending spool flush (`duplicate = false`) and online refresh (`stale_reason = null`, **`0` competing writes**).
  - **Stage 1 (`canary -> enforce`, zero bleed):** With step-up + signed `update_plan` (`22bc0547...`), `canary` (`de9388e2...`) repaired `CloudExtendedTimeout` (`15 -> 50`), `EnableNetworkProtection` (`0 -> 2`), and `18` ASR rules, respected GPO `MpCloudBlockLevel = 0` (`managed_elsewhere(group_policy)`), took `WU-16` hold (`NoAutoUpdate = 0`, `AUOptions = 2`, `\OwnRMM\Give Windows Updates back:Ready`), and accepted `POST .../restart` (`HTTP 201`, job `fe381685...`, live Win32 notice `people=1, shown=1, fault=none`). **`standard` and `critical` had zero bleed** (hashes unchanged, `timeout = 15`, `10.0.10011.1` absent, `AUOptions = 3`, `0` writes, `HTTP 409`).
  - **Stages 2 & 3 (`standard` cutover & `critical` Server `DF-60` safety/handover):** `standard` (`3e1c5ff4...`) repaired `timeout` (`15 -> 50`), applied `18` ASR rules, and took `WU-16` hold (`10.0.10011.1` untouched outside window) while `critical` stayed untouched (`db817e18...`, `HTTP 409`). Moving `critical` to `enforce` while `third_party` (`15c1c4ee...`) made **`0` Defender writes** (`managed_elsewhere = 33 (other_antivirus)`, `timeout = 15`, `WU-166` preserved Server 2019 `AUOptions = 3`). Switching `critical` `server_primary_antivirus: third_party -> defender` (`needs_signature = false` per `PF-10`, fresh step-up, `57b675ac...`) took Defender ownership within 1 cycle (`timeout 15 -> 50`, `cbl 0 -> 2`, `16` server ASR rules, `not_enforced = 1 (server_opt_in)`).
  - **Stage 4 (Individual per-ring rollbacks, fleet-wide emergency brake, clean reset, & audit verify):** Individually rolled back `canary` (`d64e44ee...`, `standard` & `critical` untouched), `critical` (`b2323952...`, `standard` untouched), and `standard` (`8b1705fd...`) with signed exceptions (`f071acef...`), proving hold release, `HTTP 409`, and `0` writes on deliberate `timeout = 15` post-rollback drift. Re-enforced all 3 rings, signed 6-item emergency-brake exceptions (`c44004c9...`), and pulled `PUT /api/v1/policies/global/{windows_update,defender}` (`enforcement_mode = observe`, `locked = true`): all 3 rings simultaneously (`4f9d5332...`, `35b53613...`, `8bfa7a47...`) released holds, restored `HTTP 409`, and made `0` writes on post-brake drift. Local `ownrmm-agent.exe uninstall` on Windows 10 Pro exited `0`, confirmed removal (`685688b2...`), removed service & `OwnRMMUpdateHold`, left `0` `\OwnRMM\` tasks and Defender RTP `True` (`0` threats); `POST .../revoke` returned `HTTP 200`. `ownrmm-cli audit verify`: **`2 chains, 0 broken`** (`platform`: `25`, `tenant`: `52`).
- **State of the machines:** All three disposable VMs restored to `Settled 2026-12-27`, verified via `scripts/lab-windows.sh wait-quiet` and `check-clean` (`defender_rtp=True`, `svc=False`, `prog=False`, `state=False`), and powered off (`State = Off`); temporary build subdir on the Windows 11 Enterprise build VM (`Q-21`), disposable PG `18.7`, and scratch files deleted.

## 48. Datto RMM policy check

**2026-12-31 · P4.4d open.** The lab operator reported one Datto Quick Job on a disposable x64 Windows 11 Pro VM. Windows PowerShell 5.1 refused the file before parameter validation. No installation or enrollment was attempted. [Section 26](#26-mass-deployment-p44) tested a stand-in. Neither result proves deployment through Datto. Production observation (`P6.4b`) is blocked.

### What ran

The site listed one online workstation. The device, SSH check and job result agreed. The two displayed policies were disabled. This does not establish exclusion from all other automation. The only job used a separate Scripts component in Batch as LocalSystem with a 900-second timeout, no credentials, no selected variables and only the verified `install-agent.ps1` attached.

The diagnostic checked the account, reported the effective policy and compared the script's SHA-256 before invoking the file without arguments in the [Datto attachment directory](https://rmm.datto.com/help/en/Content/3NEWUI/Automation/Components/Scripting.htm).

```bat
powershell.exe -NoProfile -NonInteractive -File install-agent.ps1
exit %ERRORLEVEL%
```

| Observation | Result |
| --- | --- |
| Job | Datto reported failure. StdOut confirmed LocalSystem, `Restricted` and a matching hash. StdErr showed a file load refusal with `SecurityError` and `UnauthorizedAccess`. No numeric exit was established. |
| Endpoint | The Datto agent log referenced the job and script. The cache contained two files and zero MSIs. The Batch text matched after normalizing line endings and the script matched the release. |
| Afterward | Zero matching OwnRMM or related MsiInstaller Application events in the 15-minute check. No service, upgrade registration, program or state directory, or enrollment input. Defender real-time protection stayed on. |
| Limits | Two logging configurations showed normal levels. No temporary logging, real token, secret-bearing job, disclosure search or reset. The dummy variable, diagnostic component and managed evidence were left in place. |

[Restricted](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies?view=powershell-5.1) permits individual commands and refuses script files. On an independently approved configuration that permits the scripts, the [parameterless probe](deploying.md#datto-rmm) should reach the missing `-ServerHost` check before writing input. That case is unverified. A new token cannot change the loader result. [PK-35](spec/installer.md) exit 2 requires installation and an explicit enrollment refusal.

### Release and trust evidence

The operator checked x64 agent `0.3.0` at [58dac86](https://github.com/dunamismax/ownrmm/actions/runs/52961550690). The public signer lines agreed on both mirrors. The OpenSSH checksum signature and Ed25519 agent manifest verified. All nine files passed their checksums and matched the local CI copies byte for byte. The first three digests below also matched the owner's independent values. No rebuild or signing took place in this test. Windows Authenticode trust is separate.

| File | SHA-256 |
| --- | --- |
| `ownrmm-agent.exe` | `34eb1664c6c07f62813d1f8a7fd5cee0ab09b9dabc46ab902ffd9a866c9f7e1d` |
| `ownrmm-agent-x64.msi` | `e63971b84ef2d272a44eacf89ab94e5bf832c2018d5362be09efc2705cc5d22e` |
| `SHA256SUMS` | `8fd91ff66aefabb2f14e0d1ae31ab2ce32a1e52608511515161f7800b55e2ae8` |
| `install-agent.ps1` | `03eba7a2b429698ac6c1b52b601fa636b3e73adcf163f269123d4620094b7a03` |

Both installer scripts were unchanged between `58dac86` and `ef8e7b9`. The operator verified the independent trust line against the signed list, including signature, tenant, serial, checksum and validity. The console tenant matched. The dedicated site listed no tokens. Signed scripts were required with zero authorized signers. Local agent trust and connectivity remain untested.

### Evidence still required

1. Retain the refusal evidence and test the allowed-policy case separately. For any approved packaging change, verify all changed distribution files by release comparison and signature. Test native Windows with Restricted, Defender and application control unchanged, including 32-bit and 64-bit jobs. Require safe refusal for blocked executables, changed files, wrong hashes, inaccessible input, unsafe directories and stale repair sources.
2. Check package locking, token removal from the child environment before MSI, bounded busy retries, interruption, protected input cleanup, same-version repair and identity preservation. Verify exits 0 through 3 using only the latest agent start for enrollment status. Preserve [PK-7–9, PK-13–14 and PK-33–38](spec/installer.md) and [TM-2, TM-39, TM-40 and TM-42](security-review.md).
3. Before an approved installation, reconfirm one target, recovery checkpoint, automation exclusions, destination, trust, staging permissions and normal [Datto logging](https://rmm.datto.com/help/en/Content/Troubleshooting/Agent/KB360021830471.htm). Check site masking and absence of a global collision. Establish logging baselines and positive controls first. Only the owner handles short-lived, one-use site tokens. The observed console minimum was one hour.
4. Use an expired or revoked token first. Require MSI success, explicit refusal, no identity and exit 2. Repeat the same job with a fresh token. Require exit 0, the expected tenant and site, exactly one identity, authenticated contact and confirmed local trust.
5. For both runs apply [P4.4a's searches, controls and limits](../installer/windows/provisioning-proof/README.md#what-it-searches). Include the Datto package, agent logs, job output and both streams, changed files, installer artifacts and logs, transcripts, readable event channels including process creation, process arguments, registry and OwnRMM state. Report only counts and coverage gaps. Stop and preserve evidence on disclosure. Confirm exhaustion or revocation, remove the temporary secret, restore logging, check Defender and obtain approval before any reset.
