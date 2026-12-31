# OwnRMM Windows Lab Walkthrough

> [!CAUTION]
> **Strictly lab-only — pre-1.0, unsigned, and unaudited (`Q-43`, `D-22`).**
> Run this walkthrough **only** on disposable Windows virtual machines with clean Hyper-V checkpoints and **only** with synthetic tenants, sites, and data. **Never** enroll a production computer, run commands against a non-lab machine, or invite anyone outside the owner's team before 1.0 without the owner's explicit approval (`Q-43`). Do not paste enrollment tokens, operator passwords, TOTP codes, real hostnames, IPs, or SSH aliases into logs, command lines, Git, or chat.

This guide walks a fresh evaluator (`P1.10`) or fresh cold session (`P1.10b`) from clean disposable Windows lab VMs to:

1. Fetching and verifying the CI static-CRT Windows agent binary (`+crt-static`, `R-2`).
2. Creating a synthetic tenant, site, and short-lived enrollment token in the console.
3. Reproducing and diagnosing a deliberately mismatched TLS 1.3 hostname (`TM-8`, `PR-3`, `PR-109`).
4. Installing and enrolling the Windows agent from its installer package (`install-agent.ps1`) and verifying all 7 inventory sections plus capabilities in the console.
5. Running a harmless, read-only PowerShell diagnostic script in Session 0 as `NT AUTHORITY\SYSTEM`, watching live output stream in the browser, and verifying the result after reopening the console.
6. Verifying the hash-chained audit records in the console and (optionally) with `ownrmm-cli audit verify`.
7. Cleanly removing the agent (`msiexec /x`), checking for zero leftovers and zero Microsoft Defender detections (`R-3`), and resetting every lab VM back to its clean checkpoint.
8. **Optional for 1.0.** For somebody who did not build the signing tool: making a tenant's keys, signing a script and seeing its result with the [signing guide](signing.md), with a clock (`R-17`).

Every command, flag, console route, UI label, and error code below matches the current repository sources (`scripts/lab-windows.sh`, `scripts/pe-imports.sh`, `installer/windows/msi/`, `crates/ownrmm-agent/`, `crates/ownrmm-agent-core/src/tls.rs`, `crates/ownrmm-cli/src/main.rs`, and `web/src/routes/`).

---

## Prerequisites & Private Inputs

Before starting, confirm you have:

- **Operator workstation** (macOS or Linux) with `git`, `gh` (authenticated to GitHub for downloading CI artifacts), `ssh`, `scp`, `perl`, and `shasum` or `sha256sum`, running from the root of the OwnRMM repository checkout.
- **Browser** on the operator network (Tailscale / private network if `<operator-host>` is tailnet-only) with a valid operator account (passkey, or email + password + TOTP authenticator app; or a one-time setup token from a `super_admin` to activate your account at `https://<operator-host>/setup`).
- **At least one clean disposable Windows lab VM** (Windows 10 `1809`+, Windows 11, or Windows Server 2019+, x64 per `D-26`) with:
  - Win32-OpenSSH configured for non-interactive key auth (`ssh -o BatchMode=yes`) as a member of `BUILTIN\Administrators`.
  - A known-clean Hyper-V checkpoint taken with Microsoft Defender Real-Time Protection enabled and no prior OwnRMM installation.
  - Outbound HTTPS (TCP `443`) access to `<agent-host>` and public DNS.
- **Privately supplied inputs** (kept out of Git and shell history; substitute your private values for every `<placeholder>` below):

| Placeholder | Meaning | Notes |
| --- | --- | --- |
| `<operator-host>` | Operator console HTTPS hostname (without scheme) | Serves `/` and `/api/v1/*` (tailnet-only on the owner's instance, `D-16`) |
| `<agent-host>` | Public agent endpoint lowercase DNS hostname (without scheme) | Serves `/v1/agent/*` on TCP `443` only (`D-16`, `PR-1`) |
| `<hyperv-host>` | SSH alias of the Hyper-V host managing the lab VMs | Used by `scripts/lab-windows.sh reset` |
| `<vm-name>` | Exact Hyper-V VM name on `<hyperv-host>` | Case-sensitive exact match in `Get-VM` |
| `<checkpoint>` | Exact clean Hyper-V checkpoint name | Case-sensitive exact match in `Get-VMSnapshot` |
| `<vm-ssh-alias>` | SSH alias of the disposable Windows lab VM | Must connect non-interactively as an Administrator |
| `<server-host>` | *(Optional, Step 6)* SSH alias of the `ownrmm-server` host | Needed only for the optional host-side `ownrmm-cli audit verify` check |

> [!NOTE]
> If you are testing two VMs (for example, one Windows 10 and one Windows 11), repeat the VM steps for each VM using a `Max uses` value of `2` in Step 2, and reset **every** VM in Step 7.

---

## Step 1 — Prepare Clean Disposable VM & Verify Agent Binary

### 1.1 Reset the disposable VM to its clean checkpoint

If you need to confirm the exact case-sensitive Hyper-V `<vm-name>` and `<checkpoint>` values on `<hyperv-host>` first:

```sh
PS_SCRIPT='$ProgressPreference="SilentlyContinue"; Get-VM | ForEach-Object { $n=$_.Name; $s=$_.State; $snaps=@(Get-VMSnapshot -VMName $n | Select-Object -ExpandProperty Name) -join ", "; Write-Output ("{0} | {1} | {2}" -f $n, $s, $snaps) }'
ENCODED="$(printf '%s' "$PS_SCRIPT" | iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n')"
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -- <hyperv-host> \
  "powershell.exe -NoProfile -NonInteractive -EncodedCommand $ENCODED"
```

From the repository root on your operator workstation:

```sh
./scripts/lab-windows.sh reset <hyperv-host> "<vm-name>" "<checkpoint>" <vm-ssh-alias>
```

`reset` restores the Hyper-V checkpoint (`Restore-VMSnapshot`), starts the VM if stopped, waits for non-interactive SSH (`BatchMode=yes`), and runs `check-clean`. Confirm the final line reports:

```text
os=<version> defender_rtp=True svc=False prog=False state=False
```

If you need to re-verify cleanliness independently at any time:

```sh
./scripts/lab-windows.sh check-clean <vm-ssh-alias>
```

### 1.2 Fetch the CI `+crt-static` release Windows agent binary

Download the latest passing CI `x86_64-pc-windows-msvc` artifact into `artifacts/lab-builds/` (gitignored):

```sh
./scripts/lab-windows.sh fetch
```

Pass `--run <workflow-run-id>` if you want a specific CI run. Note the printed `path=`, `run_id=`, `size_bytes=`, and `sha256=` values, and export `AGENT_EXE` in your current shell:

```sh
AGENT_EXE="artifacts/lab-builds/run-<run-id>/ownrmm-agent.exe"
```

### 1.3 Verify SHA-256 and zero C-runtime DLL imports (`R-2`)

Confirm the executable's digest and verify it links the C runtime statically (`0` `vcruntime*.dll`, `ucrtbase.dll`, `msvcr*.dll`, `msvcp*.dll`, `concrt*.dll`, or `api-ms-win-crt-*.dll` imports):

```sh
shasum -a 256 "$AGENT_EXE"
./scripts/pe-imports.sh --no-c-runtime "$AGENT_EXE"
```

`pe-imports.sh --no-c-runtime` must exit `0` and print only Windows OS DLLs (such as `advapi32.dll`, `api-ms-win-core-synch-l1-2-0.dll`, `bcryptprimitives.dll`, `crypt32.dll`, `iphlpapi.dll`, `kernel32.dll`, `netapi32.dll`, `ntdll.dll`, `ole32.dll`, `oleaut32.dll`, `tbs.dll`, `ws2_32.dll`, `wtsapi32.dll`; non-CRT Windows core API sets `api-ms-win-core-*.dll` are allowed, while `api-ms-win-crt-*.dll` is rejected).

### 1.4 Fetch the installer package, and stage everything on the clean VM

The package comes from the same CI run, with the two scripts it needs:

```sh
./scripts/lab-windows.sh fetch --run <run-id> --artifact ownrmm-agent-msi-x86_64-pc-windows-msvc
PACKAGE_DIR="artifacts/lab-builds/run-<run-id>/ownrmm-agent-msi-x86_64-pc-windows-msvc"
PACKAGE_SHA256="$(shasum -a 256 "$PACKAGE_DIR/ownrmm-agent-x64.msi" | cut -c1-64)"
```

Compare the printed sums with the lines `SHA-256 …` in the log of that CI run, step **Build the installer package and check it** ([why](deploying.md#check-the-package-first)).

Create a clean staging directory on the VM and copy `ownrmm-agent.exe` (for Step 3), the package and its scripts using `./scripts/lab-windows.sh push` (which uses legacy `scp -O` for Windows 10/11/Server 2019 Win32-OpenSSH compatibility and requires forward slashes with no spaces in `<remote-path>`):

```sh
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -- <vm-ssh-alias> \
  'powershell.exe -NoProfile -NonInteractive -Command "New-Item -ItemType Directory -Force -Path C:\Temp\ownrmm-lab | Out-Null"'

./scripts/lab-windows.sh push <vm-ssh-alias> "$AGENT_EXE" C:/Temp/ownrmm-lab/ownrmm-agent.exe
for FILE in ownrmm-agent-x64.msi install-agent.ps1 write-input.ps1; do
  ./scripts/lab-windows.sh push <vm-ssh-alias> "$PACKAGE_DIR/$FILE" "C:/Temp/ownrmm-lab/$FILE"
done
```

Confirm the binary runs on the clean VM without any VC++ redistributable installed (`probe` builds a TLS 1.3 ClientHello in memory and sends no network traffic):

```sh
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -- <vm-ssh-alias> \
  'powershell.exe -NoProfile -NonInteractive -Command "& C:\Temp\ownrmm-lab\ownrmm-agent.exe probe"'
```

Expected output (exit `0`):

```text
aws-lc-rs: made a TLS 1.3 ClientHello of <bytes> bytes
```

---

## Step 2 — Console Setup (Synthetic Tenant, Site & Protected Enrollment Token)

> [!IMPORTANT]
> **Step-up verification (`D-14`):** Creating an enrollment token requires a fresh second-factor proof (`<= 5 minutes` old). Signing in with a passkey or password + TOTP sets an initial 5-minute window (`Q-44`). If more than 5 minutes have passed, the console opens the **Confirm your identity** dialog automatically. When using TOTP, remember each 6-digit code is accepted once—wait for the next 30-second code if you just signed in with the current one.

1. **First-time operator account setup (skip if your account is already active):**
   - If a `super_admin` issued you a one-time 43-character setup token, open `https://<operator-host>/setup` (or click **Set up your account** on the sign-in page).
   - Paste the setup token, choose **Passkey (recommended)** or **Password and authenticator app (TOTP)**, and complete confirmation.
   - Completing `/setup` does **not** sign you in automatically. Click **Continue to sign in**; if you chose TOTP, wait for the next 30-second authenticator code before signing in because each 6-digit code is accepted once.
2. Open `https://<operator-host>/` in your browser and sign in:
   - Click **Sign in with passkey**, or enter **Email address**, **Password**, and **Authenticator code** and click **Sign in with password**.
3. On **Overview** (`/`), select or create your synthetic tenant:
   - **If you are `super_admin`:** under **Create tenant**, enter a synthetic tenant name (for example, `Lab Walkthrough`) in **Tenant name** and click **Create tenant**. Confirm the new tenant is selected in the top-bar **Active tenant** selector (or click **Select** in the **All tenants** table).
   - **If you are a scoped `tenant_admin` on a pre-provisioned synthetic tenant:** **Create tenant** and **All tenants** are not shown; simply confirm your synthetic tenant appears selected in the top-bar **Active tenant** selector.
4. Navigate to **Sites & tokens** (`/sites`):
   - Under **Sites**, enter a synthetic site name (for example, `Lab Site`) in **New site name** and click **Create site**.
   - Under **Enrollment tokens**:
     - **Site**: select `Lab Site`.
     - **Lifetime**: select `1 hour` (shortest built-in lifetime; options are `1 hour`, `24 hours (default)`, `7 days`, `30 days`).
     - **Max uses**: enter `1` for one lab VM (or `2` if testing two lab VMs).
     - Click **Create enrollment token** (complete **Confirm your identity** if prompted).
5. **Handle the one-time token securely (`PR-8`, `PR-27`, `TM-39`):**
   - The **Enrollment token (shown once — never stored in plaintext by OwnRMM)** panel (with banner `Enrollment token issued. Copy it now — it will not be shown again.`) displays the 60-character token (`ownrmm-enroll-v1.<43 base64url chars>`) **once**.
   - Click **Copy token** directly in the browser. (Automated in-app browser sessions cannot read the host clipboard; when running headless/automated verification, stage the token directly from the browser session into a `0600` file without printing it, or have the owner click **Copy token** and stage the file directly.)
   - **If installing over SSH (Step 4A):** stage the token into a private `0600` local file without ever echoing it to terminal output or shell history:
     ```sh
     TOKEN_FILE="$(mktemp "${TMPDIR:-/tmp}/ownrmm-lab-token.XXXXXX")"
     chmod 0600 "$TOKEN_FILE"
     # On macOS, write directly from the clipboard without printing or adding a trailing newline:
     pbpaste | tr -d '\r\n' > "$TOKEN_FILE"
     # On Linux (Wayland/X11), use wl-paste -n > "$TOKEN_FILE" or xclip -o -selection clipboard | tr -d '\r\n' > "$TOKEN_FILE".
     # Verify length is exactly 60 bytes without printing contents:
     wc -c < "$TOKEN_FILE"
     ```
   - **If installing directly on the VM in an interactive elevated PowerShell window (Step 4B):** skip creating `$TOKEN_FILE` and paste the token at `install-agent.ps1`'s masked prompt.
   - Click **Dismiss** on the one-time token box in the console once staged.

---

## Step 3 — Deliberately Mismatched TLS Hostname Diagnosis (`TM-8`, `PR-3`, `PR-109`)

Before enrolling against the real `<agent-host>`, verify that the unmodified release build of `ownrmm-agent.exe` enforces strict TLS 1.3 hostname verification against its compiled-in Mozilla roots (`D-10`, no skip-verify fallback, no OS trust store) and emits an honest local diagnostic without sending any enrollment request bytes.

### 3.1 Reproduce a TLS hostname mismatch safely on the disposable VM

Why this setup is specific:
- An unenrolled agent only dials TLS when it has a syntactically valid enrollment token (`AgentLoop::step_enrollment`). Use a **synthetic dummy token** (`ownrmm-enroll-v1.` followed by 43 `A`s—never your real token!) so zero real credentials are ever in scope.
- OwnRMM's own Caddy reverse proxy rejects unknown SNI hostnames with a TLS `internal_error` alert (`tls_handshake_failed`). To exercise X.509 certificate hostname verification (`CertificateError::NotValidForName` -> `TlsFailureCause::NameMismatch`), temporarily map an RFC 6761 `.test` hostname (`wrong-host.example.test`) in the disposable VM's `hosts` file to a public TLS 1.3 server that returns a valid Mozilla-rooted certificate for a *different* name (here `cloudflare-dns.com`), then restore the `hosts` file immediately in a `finally` block.

Run this self-cleaning check on the disposable VM over SSH (uses `-EncodedCommand` so Windows `cmd.exe` and PowerShell never mangle newlines or quotes):

```sh
PS_SCRIPT=$(cat <<'PS1'
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'
$hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$origBytes = [System.IO.File]::ReadAllBytes($hostsPath)
$ip = [System.Net.Dns]::GetHostAddresses('cloudflare-dns.com') |
  Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork } |
  Select-Object -First 1 -ExpandProperty IPAddressToString
if (-not $ip) { throw 'Failed to resolve cloudflare-dns.com IPv4 address' }
try {
  Add-Content -LiteralPath $hostsPath -Value ("`r`n{0} wrong-host.example.test" -f $ip) -Encoding Ascii
  ipconfig /flushdns | Out-Null
  $env:OWNRMM_ENROLL_TOKEN = 'ownrmm-enroll-v1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
  $ErrorActionPreference = 'Continue'
  & C:\Temp\ownrmm-lab\ownrmm-agent.exe simulated --origin wrong-host.example.test --duration-s 5 2>&1 |
    ForEach-Object { "$_" }
} finally {
  $ErrorActionPreference = 'Stop'
  Remove-Item Env:OWNRMM_ENROLL_TOKEN -ErrorAction SilentlyContinue
  [System.IO.File]::WriteAllBytes($hostsPath, $origBytes)
  ipconfig /flushdns | Out-Null
}
PS1
)
ENCODED="$(printf '%s' "$PS_SCRIPT" | iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n')"
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -- <vm-ssh-alias> \
  "powershell.exe -NoProfile -NonInteractive -EncodedCommand $ENCODED"
```

### 3.2 Expected diagnostic output

Within ~1 second (and exiting cleanly after `--duration-s 5`), `ownrmm-agent.exe` writes secret-free JSON lines to stderr:

```json
{"event":"store_loaded","has_policy":false,"spooled_results":0,"journal_entries":0,"stale_temps_removed":0,"policy_corrupt":false,"spool_corrupt":false,"journal_corrupt":false,"inventory_corrupt":false}
{"event":"tls_failure","cause":"tls_name_mismatch"}
```

### 3.3 Diagnosis & remediation

- **What `tls_name_mismatch` proves (`TM-8`, `PR-3`, `PR-109`, `D-10`):**
  - `rustls` negotiated TLS 1.3 using `aws-lc-rs` and verified the server's chain against compiled-in Mozilla roots (`webpki-roots`), then rejected the handshake with `CertificateError::NotValidForName` because the leaf certificate's Subject Alternative Names (`cloudflare-dns.com`) did not match the configured `--origin` (`wrong-host.example.test`).
  - `crates/ownrmm-agent-core/src/tls.rs` maps this to `TlsFailureCause::NameMismatch`:
    - **Log code:** `tls_name_mismatch`
    - **Diagnostic meaning:** `"TLS certificate name check failed (certificate does not match configured agent origin)"`
  - The TLS handshake aborted **before** any HTTP request (`POST /v1/agent/enroll`) or token byte left the machine. No skip-verify flag or OS-trust fallback exists in release builds (`PR-3`).
- **When running as the installed Windows service (`OwnRMMAgent`):** the identical event is appended to `C:\ProgramData\OwnRMM\logs\agent.log` with a UTC millisecond timestamp:
  ```json
  {"ts_ms":<unix_ms>,"event":"tls_failure","cause":"tls_name_mismatch"}
  ```
- **Related `PR-109` TLS failure codes** you may encounter in real networks (all defined in `crates/ownrmm-agent-core/src/tls.rs`):
  - `tls_handshake_failed` — Peer reset, non-TLS response, or TLS alert (for example, pointing an unconfigured hostname at OwnRMM's Caddy proxy, which aborts when no certificate matches SNI).
  - `tls_unknown_issuer` — Certificate chain does not terminate in any compiled-in Mozilla root (possible TLS-inspecting proxy or untrusted CA; `R-7`).
  - `tls_certificate_expired` / `tls_certificate_not_yet_valid` — Certificate validity dates failed for the current clock; verify both local system time and the server certificate.
  - `tls_pin_mismatch` — Leaf SPKI SHA-256 did not match any configured `--pin` (`PR-4`).
  - `tls_protocol_version` — Peer does not support TLS 1.3 (`PR-2`).
- **Exact remediation for `tls_name_mismatch`:**
  1. Verify the exact lowercase agent hostname in `C:\ProgramData\OwnRMM\config.json` (`origin`) matches the server's public DNS name and certificate SAN (`<agent-host>`).
  2. Check DNS resolution and `C:\Windows\System32\drivers\etc\hosts` on the endpoint to confirm `<agent-host>` resolves to the OwnRMM reverse proxy, not a different host or captive portal.
  3. Never disable certificate verification or add local root CAs to bypass a mismatch (`D-10`, `R-7`). Remove the agent (Step 7.1), then install it again with the right `-ServerHost <agent-host>` and a new token.

---

## Step 4 — Install the Package, Enrollment & First Inventory

> [!TIP]
> **Record start time now** (UTC timestamp or stopwatch) so you can measure **elapsed time to first inventory** for the walkthrough findings template below.

### 4A. Automated install over SSH (recommended for `P1.10b`)

Pipe the `0600` local token file over SSH into `install-agent.ps1`, which takes one line from standard input. The token never appears in any command-line argument, environment variable, registry key, or log file (`PR-8`, `PR-133`, `TM-39`, `PK-33`):

```sh
date -u +"install_start=%Y-%m-%dT%H:%M:%SZ"
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -- <vm-ssh-alias> \
  "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\\Temp\\ownrmm-lab\\install-agent.ps1 -Package C:\\Temp\\ownrmm-lab\\ownrmm-agent-x64.msi -Sha256 $PACKAGE_SHA256 -ServerHost <agent-host> -AllowUnsignedScripts" \
  < "$TOKEN_FILE"
```

### 4B. Interactive install directly on the VM (optional alternative for `P1.10`)

In an elevated Windows PowerShell 5.1 prompt on the lab VM, with the sum from Step 1.4:

```powershell
Set-Location C:\Temp\ownrmm-lab
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\install-agent.ps1 -Package .\ownrmm-agent-x64.msi -Sha256 <the package's SHA-256> -ServerHost <agent-host> -AllowUnsignedScripts
```

Paste the enrollment token at the masked `Enrollment token:` prompt.

### 4.1 Verify install output, custody, token erasure, and zero leaks

The script checks the package's SHA-256, writes the protected input and runs Windows Installer. The package installs `ownrmm-agent.exe` into `C:\Program Files\OwnRMM`, writes the protected state folder, and registers and starts the `OwnRMMAgent` `LocalSystem` service. Expected output, with exit code `0`:

```text
The package has the SHA-256 that was named.
The enrollment token is in its protected place. This PC will run whatever its server sends.
Windows Installer answered 0.
  OwnRMM, event 100: Setup has configured the agent. It enrolls when it starts. This PC is not in signed-script mode: it runs whatever its server sends.
INSTALLED: the server has accepted this PC.
```

Any other ending says what is wrong ([the guide](deploying.md#what-the-script-answers)).

Wait ~5–10 seconds for initial enrollment and inventory upload, then inspect the VM's service log and verify that `enroll.token` has been overwritten and deleted (`False`) and `agent.log` shows `enrolled`, `channel_authenticated`, and `inventory_delivered` events:

```sh
PS_SCRIPT=$(cat <<'PS1'
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'
Write-Output ("enroll_token_exists=" + (Test-Path -LiteralPath 'C:\ProgramData\OwnRMM\enroll.token'))
Write-Output ("service_status=" + (Get-Service -Name OwnRMMAgent).Status)
Get-Content -LiteralPath 'C:\ProgramData\OwnRMM\logs\agent.log' -Tail 20
PS1
)
ENCODED="$(printf '%s' "$PS_SCRIPT" | iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n')"
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -- <vm-ssh-alias> \
  "powershell.exe -NoProfile -NonInteractive -EncodedCommand $ENCODED"
```

Verify **zero** leaks of the enrollment token's secret suffix across `C:\ProgramData\OwnRMM`, live process command lines, and Windows Event Logs (passes the last 16 characters of `$TOKEN_FILE` via stdin so the token never touches argv or terminal output):

```sh
PS_SCRIPT=$(cat <<'PS1'
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'
$needle = [Console]::In.ReadLine().Trim()
if ($needle.Length -lt 8) { throw 'Expected token suffix on stdin' }
$fileHits = @(Get-ChildItem -LiteralPath 'C:\ProgramData\OwnRMM' -Recurse -File -Force -ErrorAction SilentlyContinue |
  Where-Object { $_.FullName -notlike '*\keys\*' } |
  Select-String -SimpleMatch -Pattern $needle -ErrorAction SilentlyContinue).Count
$procHits = @(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($needle) }).Count
$evtHits = @(Get-WinEvent -ListLog Application,System,Security -ErrorAction SilentlyContinue | ForEach-Object {
  Get-WinEvent -FilterHashtable @{ LogName = $_.LogName; StartTime = (Get-Date).AddMinutes(-15) } -ErrorAction SilentlyContinue
} | Where-Object { $_.Message -and $_.Message.Contains($needle) }).Count
Write-Output ("file_hits=$fileHits proc_hits=$procHits event_hits=$evtHits")
PS1
)
ENCODED="$(printf '%s' "$PS_SCRIPT" | iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n')"
tail -c 16 "$TOKEN_FILE" | ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -- <vm-ssh-alias> \
  "powershell.exe -NoProfile -NonInteractive -EncodedCommand $ENCODED"
```

Expected output:

```text
file_hits=0 proc_hits=0 event_hits=0
```

> [!NOTE]
> `ownrmm-agent.exe` itself contains the constant prefix `ownrmm-enroll-v1.` for format validation; searching for the random suffix verifies that the issued secret never persisted anywhere.

### 4.2 Verify all 7 inventory sections & capabilities in the console

1. In the console, navigate to **Devices** (`/devices`) under your synthetic tenant (`Selected tenant` tab).
2. Confirm the lab VM appears with status **Online**, OS version, and agent version. Click its hostname to open `/devices/<tenantId>/<deviceId>`.
3. Check each of the 7 tabs on the device detail page (the 7 inventory sections plus capabilities):
   - **Hardware** (`hardware`) — manufacturer, model, serial number, BIOS/UEFI, CPU, memory, disks.
   - **OS & readiness** (`os` and `readiness`) — OS edition/build, boot time, pending reboot, BitLocker/join state, Windows 11 readiness, Windows 10 ESU status, Secure Boot 2023 certificate status.
   - **Network** (`network`) — network adapters, addresses, DNS, link state.
   - **Software** (`software`) — installed packages table (with unloaded-profile scan summary and filter).
   - **Services** (`services`, default open tab) — observed Windows services (confirm `OwnRMMAgent` appears as `Running`).
   - **Accounts** (`accounts`) — local administrators and signed-in users.
   - **Capabilities** — reported endpoint capabilities (`conpty`, `defender_modern`, `security_center2`, `wua_com`, `ps_version`, `bitlocker`, `tpm`).
4. **Stop the timer** once all 7 inventory sections are populated and record the elapsed time from `install-agent.ps1` start to full first inventory.
5. *(Optional verification)* On **Sites & tokens** (`/sites`), confirm the token's **Uses** column incremented (`1 / 1` **Exhausted**, or `2 / 2` **Exhausted** if testing two VMs).

---

## Step 5 — Run a Harmless Read-Only Diagnostic & Inspect Live Output

### 5.1 Create and approve a read-only PowerShell diagnostic script

1. In the console, navigate to **Scripts** (`/scripts`) and ensure the **Tenant library** tab is selected.
2. Click **New script** and fill in:
   - **Script name**: `Lab Read-Only Diagnostic`
   - **Description**: `Harmless read-only identity, OS, and live streaming check`
   - **Interpreter**: `PowerShell` (`powershell`)
   - **Default timeout (seconds)**: `60`
   - **Default output cap (bytes)**: `65536`
   - **Allowed operating systems**: `Windows`
   - **Script body**:
     ```powershell
     $ErrorActionPreference = 'Stop'
     $os = Get-CimInstance -ClassName Win32_OperatingSystem
     $sid = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
     Write-Output ("whoami={0}" -f (whoami.exe))
     Write-Output ("session={0}" -f $sid)
     Write-Output ("ps={0}" -f $PSVersionTable.PSVersion.ToString())
     Write-Output ("os={0} ({1})" -f $os.Caption.Trim(), $os.Version)
     for ($i = 1; $i -le 3; $i++) {
       Write-Output ("tick={0} utc={1}" -f $i, [DateTime]::UtcNow.ToString('o'))
       Start-Sleep -Seconds 2
     }
     ```
3. Click **Save script** (complete **Confirm your identity** step-up if prompted).
4. In the **Script versions** table for `Lab Read-Only Diagnostic`, click **Approve for technicians** on `v1` (complete step-up if prompted). Confirm the **Technician approval** badge changes from **Admin only** to **Approved**.

### 5.2 Run the diagnostic and watch live streaming output

1. Under **Run version v1**, check your enrolled lab VM(s) under **Target devices** and click **Run script**.
   - If you selected **one** device, the console navigates directly to `/jobs/<tenantId>/<jobId>`.
   - If you selected **multiple** devices, click each job link in the **Queued N job(s)** banner to open `/jobs/<tenantId>/<jobId>`.
2. Watch the **Script output** panel stream live over the `ownrmm.operator.v1` WebSocket:
   - Stream badge transitions `Connecting…` -> **Live stream** -> **Stream complete**.
   - Lines `tick=1`, `tick=2`, and `tick=3` arrive ~2 seconds apart while the job status is **Running**.
3. Once complete, verify all fields on the job detail page:
   - Status badge: **Finished** (subtitle: `Completed on the target device.`)
   - **Exit code**: `0`
   - Output lines prove execution as `whoami=nt authority\system` in `session=0`
   - **Output kept / produced**: non-zero matching byte count, and **no** `Output integrity mismatch (PR-129)` banner (`output_mismatch=false`)
   - Copy or note the short **Job** ID (`<job-short-id>`), **Script body SHA-256**, **Full ID**, and **Server output SHA-256** for Step 5.3 and Step 6.

### 5.3 Reopen-console persistence check (`P1.10`, `docs/community-priorities.md` #2)

1. Close the browser tab (or hard-reload and navigate back to `https://<operator-host>/`).
2. Open **Jobs** (`/jobs`), locate your completed diagnostic job row by its short **Job** ID, **Device**, and **Source** (`Tenant script (<version-short-id>)`), and click it.
3. Confirm the job detail page still displays **Finished**, **Exit code** `0`, the full stored output, and the identical **Server output SHA-256**.

---

## Step 6 — Verify Audit Records

### 6.1 Inspect the tenant audit chain in the console

1. From the job detail page, click **View audit log** (or click **Audit** in the top navigation bar to open `/audit`).
2. **If you are `super_admin`:** click **Tenant chain** to switch from the default **Platform chain** to your synthetic tenant's hash-chained log. **If you are a scoped `tenant_admin`:** `/audit` opens directly to **Tenant audit entries** with no chain switcher.
3. Confirm the following actions appear in order with populated `Seq`, `Time`, `Actor`, `Target`, `Detail`, and `Entry hash` columns (use **Filter loaded entries** to search by action name, job ID, or SHA-256):

| Action | What to verify in `Actor` / `Target` / `Detail` |
| --- | --- |
| `tenant.create` | `Target` names the synthetic tenant; `Detail` shows `name` |
| `site.create` | `Target` names the new site; `Detail` shows `{"name":"Lab Site"}` |
| `enrollment_token.create` | `Target` names the token (`enrollment_token · <uuid>`); `Detail` shows `expires_ms`, `max_uses`, and `site_id` (never the token plaintext) |
| `device.enroll` | `Detail` shows `enrollment_token_id` matching the created token, `site_id`, `os_family: "windows"`, `arch`, `agent_version` |
| `tenant_script.create` | `Target` names the script; `Detail` shows `name`, `interpreter`, `os_families`, and `body_sha256` |
| `tenant_script_version.approve` | Present if you clicked **Approve for technicians** in Step 5.1 (`approved_for_technicians: true` and matching `body_sha256`) |
| `job.create` | `Actor` names the operator, `Target` names the job (`job · <uuid>`), and `Detail` shows `device_id` and matching `body_sha256` |
| `job.result` | `Target` names the job (`job · <uuid>`); `Detail` shows `exit_code: 0`, `state: "finished"`, `output_mismatch: false`, and `output_sha256` matching **Server output SHA-256** on `/jobs/<tenantId>/<jobId>` |

### 6.2 Optional host-side cryptographic chain verification (`D-15`)

If you have root SSH access to `<server-host>`, verify every platform and tenant hash chain end-to-end inside a `READ ONLY` transaction without printing any connection string:

```sh
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -- root@<server-host> \
  'bash -c '\''set -euo pipefail; set -a; . /etc/web-apps/ownrmm/migration.env; set +a; OWNRMM_MIGRATION_DATABASE_URL="$DATABASE_URL" /srv/www/ownrmm-server/current/ownrmm-cli audit verify'\'''
```

Expected output (exit `0`): one `ok` line for `platform` and one `ok` line for every `tenant <uuid>`, ending with:

```text
<N> chains, 0 broken
```

---

## Step 7 — Clean Uninstall, Defender Check & Checkpoint Restore

### 7.1 Remove the package and verify zero leftovers & zero Defender detections (`R-3`)

Remove the agent on each lab VM and verify zero remaining `ownrmm-agent` processes, zero `OwnRMMAgent` service, zero program/state directories (including `SYSTEM`-only `keys\`), zero listening sockets, and zero Microsoft Defender detections:

```sh
PS_SCRIPT=$(cat <<'PS1'
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'
$code = (Start-Process msiexec.exe '/x C:\Temp\ownrmm-lab\ownrmm-agent-x64.msi /qn' -Wait -PassThru).ExitCode
Write-Output "msiexec=$code"
Remove-Item -LiteralPath C:\Temp\ownrmm-lab -Recurse -Force -ErrorAction SilentlyContinue
$svc = (Get-Service -Name OwnRMMAgent -ErrorAction SilentlyContinue) -ne $null
$procs = @(Get-Process -Name ownrmm-agent -ErrorAction SilentlyContinue).Count
$prog = Test-Path -LiteralPath 'C:\Program Files\OwnRMM'
$state = Test-Path -LiteralPath 'C:\ProgramData\OwnRMM'
$threats = @(Get-MpThreatDetection -ErrorAction SilentlyContinue).Count
$rtp = (Get-MpComputerStatus).RealTimeProtectionEnabled
Write-Output ("svc=$svc procs=$procs prog=$prog state=$state defender_rtp=$rtp defender_threats=$threats")
PS1
)
ENCODED="$(printf '%s' "$PS_SCRIPT" | iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n')"
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -- <vm-ssh-alias> \
  "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $ENCODED"
```

Expected output:

```text
msiexec=0
svc=False procs=0 prog=False state=False defender_rtp=True defender_threats=0
```

> [!WARNING]
> If `defender_threats` is non-zero or Defender blocked/quarantined the unsigned binary (`R-3`), stop distributing that build, record its SHA-256 and the exact Defender detection name, and do **not** add any Defender exclusion (`DF-4`).

### 7.2 Reset every disposable lab VM to its clean checkpoint

Restore every VM touched during the walkthrough and confirm `check-clean` passes:

```sh
./scripts/lab-windows.sh reset <hyperv-host> "<vm-name>" "<checkpoint>" <vm-ssh-alias>
./scripts/lab-windows.sh check-clean <vm-ssh-alias>
```

### 7.3 Remove local temporary token file & downloaded scratch artifacts

On your operator workstation, delete the local `0600` token file (if you created one in Step 2):

```sh
rm -f "${TOKEN_FILE:-}"
```

*(Optional)* In the console **Sites & tokens** (`/sites`), revoke the enrollment token if any unused uses remain; if you want to retire the synthetic walkthrough tenant completely, `super_admin` can click **Archive tenant** on **Overview** (`/`).

---

## Step 8 — Sign a Script and Time It (`R-17`)

**Optional for 1.0** (Q-115). The fresh-session walkthrough is still required. Record Step 8 as untested if skipped.

**Who:** a person who did not build OwnRMM (`P1.10`). A cold session or a script says nothing about how long a person needs. **When:** before Step 7 removes the agent, or on any lab PC that has it.

**What they get:** [the guide](signing.md), the signing tool `ownrmm-cli.exe` for their own PC (for the lab, the artifact `ownrmm-cli-x86_64-pc-windows-msvc` of the CI run of the server's revision; whoever has real keys builds it: `cargo build -p ownrmm-cli --release --locked`), a console account that is `tenant_admin` of a synthetic tenant, and a lab PC they may be an administrator on. Their own PC has Windows 10 or 11 and no OwnRMM agent. Nobody explains anything. Whoever watches writes down the times, every question, and every place where they stop or go back.

| | From | To | Time |
| --- | --- | --- | --- |
| **A. Set up** ([steps 1 to 4](signing.md#set-up-a-tenant)) | They open the guide | The tool says `Entered`, and the console lists their key | `<mm:ss>` |
| **B. The PC joins** ([the guide](signing.md#bring-pcs-that-are-enrolled-already-into-signed-script-mode)) | They open the prompt on the PC | `trust show` has the trust line and the list | `<mm:ss>` |
| *Wait* | | About 20 minutes, in which the PC refuses what is signed. It does not count | |
| **C. The first signed script** ([sign a script](signing.md#sign-a-script)) | They press **New script** | They see its result in the console | `<mm:ss>` |
| **D. The second one** (the same script again) | They press **Sign and run** | They see its result | `<mm:ss>` |
| **E. Take one back** ([the guide](signing.md#take-back-a-signature)) | They run `signing take-back`, for a script that waits for a PC that is off | The console lists it under **Take back a signature** | `<mm:ss>` |

`R-17` is about C and D: that is the daily part. Ask afterwards: what did the tool show that they did not read, what would make them turn the mode off, and what does taking back a signature not do?

---

## Walkthrough Timing & Findings Template (`P1.10b` / `P1.10`)

Record the following after completing (or stopping during) a walkthrough. For `P1.10`, keep incomplete attempts as well as completions in [docs/community-priorities.md](community-priorities.md#what-could-change-the-ranking) using aggregate counts and synthetic names only.

```markdown
- **Date / Revision:** YYYY-MM-DD / `<server-commit>` / agent CI run `<run-id>` (`sha256=<first-12>...`)
- **Evaluator type:** Cold session (`P1.10b`) | Fresh session working through the screen (`P1.10`, `Q-115`) | Owner (`P1.10`) | Approved outside evaluator (`P1.10`, `Q-43`)
- **Lab VM OS(es) tested:** e.g. Windows 10 Pro 22H2 (x64), Windows 11 Pro 26H2 (x64)
- **Completed end-to-end?** Yes / No (if No, exact step where stopped)
- **Elapsed time to first inventory:** `<mm:ss>` (from `install-agent.ps1` start to all 7 sections visible in console)
- **TLS hostname mismatch check (`Step 3`):** Observed `{"event":"tls_failure","cause":"tls_name_mismatch"}`? Yes / No
- **Post-reopen job visibility (`Step 5.3`):** Found completed diagnostic output & `output_sha256` after reopening console? Yes / No
- **Audit verification (`Step 6`):** Console tenant chain matched? Yes / No · `ownrmm-cli audit verify`: `<N> chains, 0 broken` (or N/A)
- **Clean uninstall & Defender (`Step 7`):** `0` leftovers, `0` Defender detections, checkpoint reset `check-clean` passed? Yes / No
- **Signing (`Step 8`, `R-17`):** person who did not build it? Yes / No / Untested · A `<mm:ss>` · B `<mm:ss>` · C `<mm:ss>` · D `<mm:ss>` · E `<mm:ss>` · stopped or helped at: `<where>`
- **Every place the guide was ambiguous or required guessing (`P1.10b`):**
  1. *(list each gap and the doc fix made)*
- **Evaluator feedback (`P1.10`):**
  - Existing tool / task they wanted to replace:
  - Where they needed help or stopped:
  - One missing capability that would keep them from returning:
```

### Completed Cold-Test Record (`P1.10b` · 2026-12-16)

- **Date / Revision:** 2026-12-16 / live server `a49c265` / CI agent run `49665353855` (`6,251,520` B, `sha256=eabc43db0ed1...`, `0` C-runtime imports)
- **Evaluator type:** Cold session (`P1.10b`) with a scoped `tenant_admin` account on a pre-provisioned synthetic tenant
- **Lab VM OS(es) tested:** Windows 10 Pro `22H2` (`10.0.19045.6456`, x64) and Windows 11 Pro `26H2` (`10.0.26300.10253`, x64), both reset from clean Hyper-V checkpoints (`defender_rtp=True`)
- **Completed end-to-end?** Yes (Steps 1 through 7 on both VMs)
- **Elapsed time to first inventory:**
  - Windows 10 Pro `22H2`: **9.2 s** from `install.ps1 -TokenStdin` start to all 7 `inventory_delivered` sections on the server (**17.5 s** wall-clock including console verification of all 7 tabs + capabilities)
  - Windows 11 Pro `26H2`: **5.3 s** from `install.ps1 -TokenStdin` start to all 7 `inventory_delivered` sections on the server (**16.6 s** wall-clock including console verification of all 7 tabs + capabilities)
  - Token erasure & leak check on both VMs: `enroll_token_exists=False`, `file_hits=0 proc_hits=0 event_hits=0`; token ended `Exhausted 2 / 2` on `/sites`
- **TLS hostname mismatch check (`Step 3`):** Yes — both VMs emitted `{"event":"tls_failure","cause":"tls_name_mismatch"}` cleanly and restored `hosts`
- **Post-reopen job visibility (`Step 5.3`):** Yes — both jobs streamed live (`Running` / `Live stream` with `tick=1`, `tick=2`, `tick=3` ~2 s apart -> `Finished` / `Stream complete`, `exit_code=0`, `whoami=nt authority\system`, `session=0`, `223 B` and `224 B`, `output_mismatch=false`), and a fresh browser session opening `/jobs` confirmed `Finished`, `Exit code 0`, full stored output, and identical **Server output SHA-256**
- **Audit verification (`Step 6`):** Console tenant chain matched all expected entries (`12` entries, matching `body_sha256` and `output_sha256` values) · `ownrmm-cli audit verify`: `3 chains, 0 broken` (tenant head hash matched console entry `12` byte-for-byte)
- **Clean uninstall & Defender (`Step 7`):** Yes — both VMs reported `svc=False procs=0 prog=False state=False defender_rtp=True defender_threats=0`, followed by Hyper-V checkpoint reset and `./scripts/lab-windows.sh check-clean` passing on both
- **Every place the guide was ambiguous or required guessing (`P1.10b`, all 9 corrected above):**
  1. **Step 1.1 (Hyper-V VM/checkpoint discovery):** Prerequisites required exact case-sensitive `<vm-name>` and `<checkpoint>` strings without a discovery snippet; added a safe `-EncodedCommand` `Get-VM` / `Get-VMSnapshot` command.
  2. **Step 1.3 (`pe-imports.sh` output):** Allowed non-CRT Windows API-set DLLs (`api-ms-win-core-synch-l1-2-0.dll`) were not mentioned alongside OS DLLs; documented the distinction from banned `api-ms-win-crt-*.dll`.
  3. **Step 2.1 (First-time `/setup` onboarding):** Guide assumed an already active operator account; documented `/setup` one-time token onboarding, that `/setup` does not auto-sign-in, and waiting for the next 30-second TOTP window before signing in.
  4. **Step 2.2 (`super_admin` vs `tenant_admin` Overview UI):** Guide assumed `super_admin` (`Create tenant` / `All tenants`), which a scoped `tenant_admin` does not see; documented both roles.
  5. **Step 2.4 (Enrollment token panel heading):** Corrected **Newly issued enrollment token** to the actual **Enrollment token (shown once — never stored in plaintext by OwnRMM)** heading and banner text, and clarified headless/automated staging alongside owner clipboard staging.
  6. **Steps 3.1, 4.1, 7.1 (PowerShell `#< CLIXML` stderr noise):** Added `$ProgressPreference = 'SilentlyContinue'` to the `-EncodedCommand` blocks so SSH output prints clean JSON and key/value lines.
  7. **Step 5.1 (Console `/scripts` numeric-input bug discovered cold):** Guide instructed changing **Default timeout (seconds)** from `300` to `60`, which triggered a Svelte 5 bug in `web/src/routes/scripts/+page.svelte` (editing `<input type="number">` bound a JS `number`, so `.trim()` threw `TypeError` and prevented **Save script** from submitting on `a49c265`). Initially worked around by keeping defaults untouched during `P1.10b`, then fixed across all console numeric inputs in Track `W` and restored to `60` s / `65536` B above.
  8. **Steps 5.2 & 5.3 (Job badge and `/jobs` table columns):** Corrected **Succeeded** to **Finished** (with subtitle `Completed on the target device.`), and noted `/jobs` identifies rows by short **Job** ID, **Device**, and **Source** (`Tenant script (<version-short-id>)`) rather than script name.
  9. **Step 6.1 (`/audit` switcher and `Detail` fields):** Clarified that `tenant_admin` opens directly to **Tenant audit entries** with no **Platform chain** / **Tenant chain** switcher, corrected `state: "succeeded"` to `state: "finished"`, and clarified which IDs appear in `Actor` / `Target` vs `Detail`.
