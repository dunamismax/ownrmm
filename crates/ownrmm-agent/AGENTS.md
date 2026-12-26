# Working on `ownrmm-agent` (and `ownrmm-agent-core`)

Scoped manual for `crates/ownrmm-agent/` and `crates/ownrmm-agent-core/` (TLS 1.3 transport, agent loop, job engine, Windows `LocalSystem` backend, local Windows pre-push checks and lab VM workflow). Read the root [AGENTS.md](../../AGENTS.md) first.

## Commands

On a developer's machine the agent runs without privilege, against a local server, with the simulated driver, and never enforces anything on the machine you are sitting at (`P1.5`). The agent has no plaintext mode in any build, so a local run uses a development CA certificate with the `dev-ca` feature (never enabled in release builds, `PR-3`):

```sh
cargo run -p ownrmm-agent --locked -- probe             # default: TLS 1.3 ClientHello self-check (CI)
cargo run -p ownrmm-agent --locked -- self-check        # offline core loop, store and simulated driver check

# Unprivileged simulated agent against a local TLS 1.3 reverse proxy in front of ownrmm-server (dev-ca only):
OWNRMM_ENROLL_TOKEN=ownrmm-enroll-v1.<token> \
  cargo run -p ownrmm-agent --locked --features dev-ca -- simulated \
    --origin agent.localhost --port 8443 --connect 127.0.0.1:8443 \
    --dev-ca /path/to/dev-ca.der --state-dir artifacts/sim-agent

# Deliberate local identity reset after a server restore forgot the device (Q-55, PR-133):
cargo run -p ownrmm-agent --locked --features dev-ca -- simulated \
  --origin agent.localhost --port 8443 --connect 127.0.0.1:8443 \
  --dev-ca /path/to/dev-ca.der --state-dir artifacts/sim-agent --reset-identity

# Reproducible 120-second release idle CPU and memory baseline against real ownrmm-server (TM-41, docs/security.md §17):
cargo build --release --locked -p ownrmm-agent --features dev-ca
OWNRMM_TEST_DATABASE_URL=postgres://localhost/ownrmm_test OWNRMM_TEST_DATABASE_REQUIRED=1 \
  OWNRMM_MEASURE_AGENT_IDLE=1 OWNRMM_IDLE_DURATION_S=120 \
  cargo test -p ownrmm-agent-core --locked p1_5_tm_41_measure_simulated_agent_idle_baseline -- --ignored --nocapture
```

### Local Windows compile/clippy check (on macOS or Linux, before pushing)

Run `./scripts/check-windows-agent.sh` before pushing any change to `crates/ownrmm-agent/` or `crates/ownrmm-agent-core/`:

```sh
./scripts/check-windows-agent.sh
```

- Requires the `x86_64-pc-windows-msvc` rustup target (`rustup target add x86_64-pc-windows-msvc`) and `jq`.
- Runs `SQLX_OFFLINE=true cargo clippy --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings` over `ownrmm-proto`, `ownrmm-policy`, `ownrmm-agent-core` and `ownrmm-agent` (default features and `--features dev-ca`), using Cargo's `[target.<triple>.<links>]` build-script override to skip only `aws-lc-sys`'s C/assembly build while keeping full Windows Rust/Win32 checking intact.
- Catches `#[cfg(windows)]` syntax, type, trait, borrow-checker, dead-code and clippy errors in `src/os/windows/` and `tests.rs` locally in seconds before pushing to Windows CI.
- **What it does not replace:** compiling `aws-lc-sys` C/assembly, linking `.exe`, and executing Windows runtime tests still require native Windows (CI's `Rust gate (Windows)` / `Agent build` and lab VMs).

### Native Windows tests

Reserve **Windows 11 Enterprise** under **In progress** before using the dedicated build VM (Q-21). Use its privately confirmed SSH alias. Keep the other four guests compiler-free. Reserve those separately for clean Windows 10/11/Server proofs and restore their clean checkpoints afterwards.

```sh
./scripts/check-windows-agent.sh
./scripts/lab-windows.sh test <dev-vm-ssh-alias>
```

The second command runs `cargo test --locked -p ownrmm-agent` on Windows. Review local edits first, including other sessions' changes. Only send trusted sources. Stage new Rust modules and file removals explicitly. The helper copies tracked Rust files, Cargo manifests, the lockfile, toolchain and Cargo config from the working tree. It checks the archive digest, extracts into a new directory, removes that directory after testing and keeps Cargo's target cache. File timestamps are reused only for matching hashes after a successful run. A failed test fails the command. If an interrupted run leaves `OwnRMMDev/testing`, confirm that no worker or build is active before moving that scratch directory aside. Never use this guest for clean installation or resource baselines.

The owner designated the Windows 11 Enterprise LTSC 2024 x64 VM on 2026-12-15. If it needs rebuilding, confirm its identity and recovery checkpoint first. Install Microsoft Build Tools 2022 with MSVC x64/x86 (14.44.35207), Windows SDK 10.0.26100.0 and C++ CMake tools (3.31.6-msvc6). Install the MSVC toolchain in `rust-toolchain.toml` via rustup and NASM 2.16.01. Verify `rustc`, `cargo`, `nasm` and `cmake` on the SSH user's PATH. Create the opt-in file `OwnRMMDev/native-test-box` under that user's home only on this VM. Keep Defender enabled and use the repository's static CRT and source assembly settings.

### Windows lab VM workflow (`scripts/lab-windows.sh`)

`scripts/lab-windows.sh` automates fetching CI-built `+crt-static` Windows executables, pushing them via `scp -O` (compatible with Windows 10 Win32-OpenSSH as well as Windows 11 and Server 2019), resetting Hyper-V checkpoints, and checking clean VM state. It accepts every host alias, VM name and checkpoint via arguments or reset environment variables — **never hardcode lab aliases, hostnames, IPs or usernames anywhere in the repository**.

```sh
./scripts/lab-windows.sh fetch [--run <id>] [--out artifacts/lab-builds]
./scripts/lab-windows.sh push <vm-ssh-alias> <local-exe> <remote-path>  # e.g. C:/Windows/Temp/ownrmm-agent.exe
./scripts/lab-windows.sh reset [--no-wait] <hyperv-alias> <vm-name> <checkpoint> <vm-ssh-alias>
./scripts/lab-windows.sh wait-quiet <vm-ssh-alias>                      # after a restart, or before a measurement
./scripts/lab-windows.sh check-clean <vm-ssh-alias>
```

**`reset` waits until the VM is quiet.** After a restore the clock jumps and Windows catches up: Edge, Defender, servicing and maintenance were busy for up to 36 minutes on a checkpoint that was 33 hours old, and that made installer tests fail (2026-12-23). The wait ends when 120 seconds in a row show no Windows Installer run (its mutex), no servicing, updater, or Defender scan or update, no maintenance task, the right time, and a processor at 15% or less. It prints what is busy, and fails after an hour (`OWNRMM_LAB_QUIET_TIMEOUT_S`) with the names of what still is. Use `--no-wait` for a test that wants a busy PC, and say so in its results. Quiet means quiet now: on the old checkpoints Edge's installer started 7 and 23 minutes after a VM had first gone quiet. Run `wait-quiet` again right before a measurement.

#### Settle a lab VM before its clean checkpoint

A clean checkpoint is taken from a VM that has nothing left to do. Make a new one for each disposable VM **after each month's Windows updates**, because it ages: at every restore Windows catches up on everything since it was taken.

1. Read free disk space on the host. A checkpoint of a running VM stores its memory too. Stop below 60 GB and ask the owner. Never delete a checkpoint to make room.
2. `reset` to the newest clean checkpoint and note the build number.
3. Install what Windows Update offers, through its COM interface as `SYSTEM` (a one-shot scheduled task). **Never take a feature update:** the versions in the [lab matrix](../../docs/windows-lab-matrix.md) stay what they are. Leave out previews, drivers and anything that asks for a licence.
4. Run `Update-MpSignature`, and start the scheduled tasks of Edge's updater (and Google's, where there is one).
5. Restart, then run `MSchedExe.exe Start`, which starts Windows' own maintenance, and `wait-quiet`.
6. Repeat steps 3 to 5 until a round finds no update and no pending restart (`RebootPending`, `RebootRequired`, `PendingFileRenameOperations`). Restart once more and watch the VM for 15 minutes. Remove your own scripts and tasks.
7. With Defender on and `check-clean` passing, take the checkpoint under a new name with the date in it. Restore it with `reset`, restart it with nobody signed in, run `check-clean` again, and restore it once more. Keep the older checkpoints.
8. Check that a removed .NET update is offered again (see the pitfalls below), and restore. Record the builds and the times in the lab matrix.

**Nobody is signed in to Windows in a settled checkpoint,** because it is taken after a restart. The checkpoints before 2026-12-23 hold a signed-in session. A test that needs one, such as an installer's dialog, restores one of those, or asks the owner to sign in.

#### Defender on a disposable lab VM

The owner's rule (2026-12-23): on a disposable lab VM an agent may turn Defender off whenever that helps a test, and says so in its results. Restoring the checkpoint turns it on again. The final proof of an installer or of the agent runs with Defender on. The build VM is not a disposable VM.

**On Windows 10 and 11 a script cannot do it.** Tamper Protection is on there (Windows 10 Pro, Windows 10 LTSC and Windows 11 Pro), and Windows ignores `DisableRealtimeMonitoring` without an error, also from `SYSTEM` ([defender-baseline.md](../../docs/spec/defender-baseline.md#11-what-microsofts-documentation-does-not-settle), item 2). Only a person in the VM can turn it off, in the Windows Security app, so ask the owner. On Server 2019 it is off, and the policy value `DisableRealtimeMonitoring` = 1 took effect at once. Read `RealTimeProtectionEnabled` afterwards on every version, never the command's result.

#### Keep a lab VM reachable after a reboot (Q-117)

On Windows, Tailscale runs in the user's session by default, so a VM that restarts to its sign-in screen leaves the tailnet until somebody signs in. Every lab VM therefore runs in [unattended mode](https://tailscale.com/docs/how-to/run-unattended). Never turn on automatic Windows sign-in instead: it stores a password.

To set up a new lab VM, over SSH as the Windows account that signed Tailscale in (that account then owns the configuration):

1. Call `C:\Program Files\Tailscale\tailscale.exe` by its full path and run `set --unattended=true`, then `get unattended`, which must print `true`.
2. Ask the owner to check that key expiry is off for the VM in the Tailscale admin console. An expired key needs a person to sign in again, whatever this setting says.
3. Prove it: restart the VM, let nobody sign in, connect by SSH to its tailnet address, and check that `quser` lists no user and that the boot time is new.
4. For a disposable VM, make a new clean checkpoint as described above.

Older checkpoints do not have the setting, and neither does the build VM's recovery checkpoint. Reset a disposable VM to its newest clean checkpoint. After restoring any older one, repeat step 1 before the next restart.

If a VM is off the tailnet but running, look for its address on the host's virtual switch (`Get-VMNetworkAdapter`) and connect with `ssh -J <hyperv-alias>`, checking the host key under the VM's known name (`HostKeyAlias`). Running step 1 there brings a stranded VM back without a Windows sign-in. This works only where the VM's firewall accepts SSH on that network. Otherwise restore a disposable VM's checkpoint, and ask the owner to sign in on the build VM. After a restore the guest's clock can show the checkpoint's date for a few seconds, so wait for it before trusting a timestamp or a TLS check.

#### Install updates on a lab VM (`WU-4`)

No agent that ships can download or install an update, or restart the machine, before `P3.2d5` opens the door: the calls are not in the program, and `scripts/agent-cannot-install.sh` proves it for each build in CI. A lab build has them:

```sh
cargo build --release --locked -p ownrmm-agent --features dev-ca,lab-install
```

It does nothing by itself either. It installs what `C:\ProgramData\OwnRMM\lab-install.json` names, by identity, under every check of `WU-41`, as long as no policy enforces. Get the identities from `ownrmm-agent observe-updates`:

```json
{"updates": [["<UpdateID>", 200]], "slot": 1, "window_minutes": 240, "accept_licences": false, "minimum_free_mb": 10240}
```

Without `window_minutes` it only downloads. A revision is tried once in each `slot`, so a new number means a new window. The file needs the same protected DACL as the agent's own files, or the agent refuses to read it: copy the ACL of `patch_state.cache` with `Set-Acl`. Never use such a build on a machine that is not a disposable lab VM, and never on the build VM.

The same build also takes requests from an operator (`P3.2b5`): it announces `install-updates.v1` and reads the policy of the updates, so *Install now* works on the PC's Updates tab, or `POST .../devices/{id}/updates/install`. The policy has to say `enforce`, and a hold counts. An agent scans for the first time up to 30 minutes after its start, and the console offers nothing before that. After a change of the policy the PC gets it within a minute, and the job waits for that.

#### Restart a lab VM by policy (`WU-72` to `WU-83`, `WU-152` to `WU-160`)

The same build follows the policy of the updates from a server, restarts included: a `restart_policy` of `notify` or `window_only`, with `enforce`. **It restarts the machine it runs on.** It needs an update of its own that waits for a restart, and it does nothing in its first 30 minutes. `logs\agent.log` has an event `notice` for each change of a round and `restart` for the answer of Windows, and the PC's Updates tab shows the state. A policy with `suppress` stops it at once.

It also restarts because an operator asks (`P3.2d3`, `WU-172` to `WU-179`): it announces `restart.v1`, and *Restart this PC* stands on the PC's Updates tab, or `POST .../devices/{id}/restart`. The policy has to say `enforce`, and may say `suppress`. **With nobody signed in, and that counts a person at the console or over Remote Desktop and not one over SSH, it restarts at once.** It takes up 4 requests in 24 hours, and a new enrollment does not change that: restore the snapshot for more.

#### Try the agent's own update in the lab (`P4.5b`, `P4.5c1`)

```sh
cargo build --release --locked -p ownrmm-agent --features dev-ca,dev-release-key
```

It trusts the development release key, whose seed is public, so never use such a build outside the lab. An update runs there to its end. What every CI run tries is in `installer/windows/msi/lifecycle.ps1`, the four `update-*` cases. They lay the programs and the sealed records ready as the agent does and register the recovery service, so no program that ships needs a back door. `ownrmm-agent updates keys` says which release keys a program trusts.

## Agent invariants

- **One codebase.** No fork per Windows version and no `cfg` for one: the agent finds out what the machine can do at run time and reports it (D-9).
- **Capabilities, not errors.** A feature the machine lacks is reported as not applicable with the reason. An error means something that should have worked did not.
- **Fail safe.** When the agent cannot reach the server, cannot verify something or does not understand a message, it keeps its last verified policy and does nothing new. It never weakens a protection because it is unsure.
- **TLS or nothing.** The agent has no plaintext mode and no switch that skips certificate checks, in any build. Tests use a development certificate.
- **Small and quiet.** The agent has a memory and CPU budget set by measurement (`P1.5`), does not poll in a tight loop, and backs off with jitter.
- **Child processes are contained.** A timeout ends the whole process tree (a Job Object on Windows), output is capped, and handles are not inherited.
- **Files are written atomically** (a temporary file, a sync, a rename) into a directory only the service account can write.
- **Never run an enforcing agent on a machine you are not prepared to rebuild.** On a developer's machine the agent runs without privilege with the simulated driver. Real backends run on CI runners and lab machines.
- **Higher dependency bar.** Every crate in the agent's dependency tree runs as `SYSTEM` on every endpoint: each direct dependency of `ownrmm-agent-core` or `ownrmm-agent` gets a justification line in `licenses/agent-dependencies.md`, the tree is kept as small as the work allows, and `scripts/check-workspace.sh` forbids OS TLS stacks (`native-tls`, `openssl`, `schannel`, `security-framework`, `rustls-native-certs`, `rustls-platform-verifier`), `ownrmm-db`, `sqlx`, `ownrmm-server`, `p256` and `rsa`.
- **`unsafe` and OS `cfg` live only under `crates/ownrmm-agent/src/os/`.** Every `unsafe` block has a `// SAFETY:` comment and wraps each foreign call in a safe function. `ownrmm-agent/Cargo.toml` repeats `[workspace.lints]` with `unsafe_code = "deny"` as the only difference; keep both tables in step.

## Windows invariants

- **The C runtime is linked statically,** so the agent needs no redistributable installed (R-2). `.cargo/config.toml` sets `+crt-static` for both Windows targets, for every build, and CI reads each agent executable's import table and fails on a runtime DLL (`scripts/pe-imports.sh --no-c-runtime`; `P1.5a`). An environment that sets `RUSTFLAGS` replaces those flags: never set it for a build that ships. `scripts/ci-agent-build.sh --dynamic-crt` does it once, on purpose, to build the executable the check must refuse. `P1.6` repeats the proof on lab machines.
- **Prefer the operating system's own interface to starting PowerShell.** Where Windows offers COM or WMI for a task, use it: it is typed, faster, and does not depend on the PowerShell version. Starting a PowerShell process for the agent's own work is the fallback, and the spec says why.
- **A script's parameters reach PowerShell and `cmd` through the environment, never the command line.** Windows hands a child one command-line string, and no quoting is safe for every interpreter (`docs/spec/protocol.md`, PR-135). The agent starts an interpreter from a fixed absolute path and never searches `PATH` for one (PR-138).
- **Anything the agent itself runs through PowerShell must work on Windows PowerShell 5.1,** which every supported Windows ships with. PowerShell 7 may be absent from an endpoint.
- **COM runs on its own thread** with an explicit apartment, timeouts and cancellation.
- **The service's files are a security boundary.** The program, its configuration and its key are writable only by `SYSTEM` and Administrators. The service path is quoted. Nothing is loaded from a directory a standard user can write.
- **Time is stored in UTC with the device's zone beside it.** Maintenance windows are computed in the device's local time by a pure function with the clock passed in.
- **Nothing is ever copied out of a user's process into the service** (`WU-130`). By then the user can have put any object in its place. Hand a handle in, with exactly the rights it needs, and let its use prove that it arrived.
- **A process for a user is made in its job** (`PROC_THREAD_ATTRIBUTE_JOB_LIST`), with `DETACHED_PROCESS`: a console would bring `conhost.exe`, and the job allows one process (`WU-85`).
- **Nothing on the agent's loop waits for another program of Windows** (`RT-51`, `P4.3b1`). WMI, the security center, Defender and the event log are asked on a thread, and only the loop writes the agent's files. A new question goes into `PolicyMachine` or gets a thread of its own.
- **A pseudoconsole's host is a child of the agent and not of the shell** (`RT-52`, `P4.3b2`). It gets a job of its own with a memory limit. Without one, 1 MB of typed text that nobody reads costs 88 MB, without an end.
- **A shell in a pseudoconsole is started with `STARTF_USESTDHANDLES` and three null handles** (`P4.3b2`). Otherwise it takes the agent's own handles when those are redirected, as they are in a test, and prints past the pseudoconsole.
- **Whatever counts frames or time for a connection counts on every turn of the loop** (`P4.3b`), also while it has nothing to do. The terminals' count of frames once stood still without a terminal, and the first output then waited for over a second.

## Testing pitfalls

- **A Windows test that counts handles takes `handle_measurement_exclusive()`, and every other test in `os/windows/tests.rs` that opens any takes `handle_activity_shared()`.** The count covers the whole process, so a test without its guard fails when a neighbour opens handles (`P2.6`: 242 before, 248 after, limit 4). Fix the guard, not the limit.
- **CI's Windows runners are Windows Server, run as an administrator, and have Defender and Windows Update set up by the image.** A Defender or update test that passes there proves the code path, not the behaviour of a Windows 10 or 11 workstation. Lab machines prove that.
- **A test never changes the security posture of the machine it runs on** unless that machine is a lab machine and the test says so by an environment variable. A test that turns off real-time protection on a developer's laptop is a bug in the test.
- **Windows PowerShell 5.1 is not PowerShell 7.** A script the agent runs that has only been tried under `pwsh` has not been tested.
- **Line endings, path separators and command-line length differ on Windows.** Trim input with `trim()`, build paths with `Path::join`, and remember the 32,767-character command-line limit.
- **A build of the whole workspace gives a shared crate the features every member asks of it.** After `P1.2n`, `cargo build --workspace` compiles `signature` and `crypto-common` with `rand_core`, and `digest`, `sha2`, `block-buffer` and `hybrid-array` with `zeroize`, because the server's crates ask for them, and links those copies into the agent too (`cargo tree --workspace -e no-dev,features`). `scripts/check-workspace.sh` reads each crate's own tree. Build an agent that is measured or shipped with `-p ownrmm-agent`, as CI's agent job does: that tree was the same line for line before and after the pin.
- **Code that only a `#[cfg(unix)]` test uses is dead code on Windows,** and `-D warnings` fails CI's Windows job on it. Put the helpers and their imports in a `#[cfg(unix)]` module. Check before pushing with `./scripts/check-windows-agent.sh` (or `SQLX_OFFLINE=true cargo clippy -p <crate> --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings` for pure/non-`aws-lc-sys` crates).
- **A Windows program built against the C runtime's DLLs imports the Universal CRT as `api-ms-win-crt-*.dll`, and never names `ucrtbase.dll`.** `api-ms-win-core-*.dll` is Windows itself. A check for runtime imports that looks for `ucrtbase.dll` and `vcruntime*.dll` alone misses most of them (`P1.5a`).
- **On macOS/BSD, a `TcpStream` accepted from a nonblocking `TcpListener` inherits `O_NONBLOCK`.** Explicitly call `set_nonblocking(false)` before running a synchronous TLS handshake on an accepted socket (`P1.5`).
- **`aws-lc-sys` on Windows x86-64 needs NASM** because `.cargo/config.toml` sets `AWS_LC_SYS_PREBUILT_NASM=0` (Q-92).
- **Never combine `CREATE_NO_WINDOW` with `DETACHED_PROCESS` when launching `powershell.exe`:** Windows ignores `CREATE_NO_WINDOW` when `DETACHED_PROCESS` is set, and Windows PowerShell 5.1's ConsoleHost exits `0` immediately without executing `-File`. Use `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_UNICODE_ENVIRONMENT` (`P2.6f`).
- **Windows Update keeps the policy it last read.** A registry value written under `Policies\Microsoft\Windows\WindowsUpdate` changes nothing for the next search until Windows reads it again. A lab test that sets a WSUS policy restarts `wuauserv` first, or it tests the old source. The agent never does that (`P3.1b`, `WU-13`).
- **`Microsoft.Update.SystemInfo` answers `E_ACCESSDENIED` over SSH,** whose logon is a network logon, also for an administrator. Run update probes as `SYSTEM` through a one-shot scheduled task, which is how the agent runs too (`P3.1b`).
- **To have an update offered again in the lab, remove the .NET cumulative update and restart:** `dism /online /remove-package /packagename:Package_for_DotNetRollup~...` (`Package_for_DotNetRollup_481~...` on Windows 10 22H2 and Windows 11 Pro). It takes seconds and is installed again in under 20. Removing the cumulative update of Windows itself on Windows 10 21H2 and Server 2019 also left the OpenSSH server not running, and only a restored checkpoint brought the VM back. On Windows 11 it worked (`P3.1c`).
- **To make Windows take an update back by itself:** install the cumulative update of Windows, so that it waits for its restart, and delete one file that a `HardlinkFile` line of `C:\Windows\WinSxS\pending.xml` names as its `source` (`takeown` and `icacls` first). At the boot Windows fails with `0x80070002`, undoes the update and restarts once more. The .NET cumulative update writes no such list. The component store is damaged afterwards, so restore the checkpoint (`P3.1`).
- **Just after a boot Windows can look settled when it is not** (`WU-34`; `patching.md`, section 16, item 17). A lab test that reads an outcome waits for the scan after `SETTLE_MS`, or shortens that number in its lab copy like the others (`P3.1`).
- **An ordinary restart is not a power cut.** `shutdown /r` in the middle of a short install waits for its end. To interrupt one for certain, turn the VM off at the host (`P3.1`).
- **The journal has one form for each build.** When a lab build with another form replaces one, stop the service and delete `patch_journal.cache` while nothing installs. The agent would set it aside as damaged and leave one attempt for each update (`P3.1`).
- **A connection is made metered by hand** with `UserCost` = 2 (`REG_DWORD`) under `HKLM\SOFTWARE\Microsoft\DusmSvc\Profiles\{adapter}\*`, and it counts only after a restart (`P3.1c`).
- **Windows' own `IsDownloaded`, result and warning can each mislead** (`WU-20`, `WU-33`, `WU-118`). Test what happens after them, not what they say (`P3.1c`).
- **A lab copy with short intervals** is built by changing `PatchTiming::default` (and `SETTLE_MS` in `patch.rs`, `REST_MS` in `patch/work.rs`) in the sources sent to the build VM, never in the repository. `ownrmm-agent observe-updates` scans once and prints the report, without a server (`P3.1b`).
- **Windows Installer shows no window in session 0.** Over SSH, `msiexec /qf` skips the package's own dialogs without an error and installs. Test a dialog in a signed-in user's session, through a scheduled task with an interactive token (`P4.4a`).
- **A policy that turns on PowerShell transcripts also catches the PowerShell that SSH starts.** It holds its own transcript open, so a clean-up over SSH cannot delete that directory until the policy is gone (`P4.4a`).
- **Windows Installer runs what is on the disk, not what is in the package.** When another program holds a file open, Windows Installer schedules the exchange for the next restart, goes on with the old file and answers success. An action that runs an installed program has to check which one it is (`PK-12`, `PK-18`).
- **`PendingFileRenameOperations` outlives the installation that wrote it.** A test of a file that is held open also restarts the machine, and looks again (`PK-18`, `P4.4b1`).
- **Windows Installer looks at the process that asks, not at the thread.** To test what a standard user can do, start a process as that user (`AsUser` in `installer/windows/msi/lifecycle.ps1`). Impersonation inside an administrator's process proves nothing (`P4.4b1`).
- **A property that an action sets can come too late.** `MSIRESTARTMANAGERCONTROL` works only from the Property table (`P4.4b1`).
- **The first PowerShell on a CI runner can take more than 75 seconds** (`P1.16`). A test that times a real PowerShell calls `wait_for_first_powershell` first, with its guards held: that starts one, once for the test program, and allows it 300 seconds (`P4.5b`). To see a cold start in a lab, freeze the first `powershell.exe` with `NtSuspendProcess`. A test that needs a process tree starts `cmd.exe` and reads the tree from Windows. A test that kills a tree watches the kill from another thread: the end of a script reads its output to the end, and so also comes back from a tree that nothing killed and that ended by itself.
- **Tests that use DPAPI for the current user fail over SSH with a key,** because that logon has no password to unlock the user's keys (`store active: PermissionDenied`). It is not the code: run them as `SYSTEM` through a one-shot scheduled task, or let CI run them (`P4.4b1`).
- **A VM that is turned off less than about a minute after an installation can lose it from the registry,** which Windows writes to the disk with a delay. Wait two minutes before a test cuts the power (`P4.4b1`).
- **Owner and access list do not prove who made a folder.** A standard user can move a folder that Administrators own from their profile into `C:\ProgramData` and set any list on it. Open the state folder with `WindowsStorage::for_service` or `existing`, which look for its proof, and never delete below `C:\ProgramData` by path in a script (`PK-9`, `PK-22`, `P4.4b1`).
- **Only `icacls /setowner` gives a folder another owner in a test.** `LocalSystem` has the privilege turned off, and a test that skips the case for that shows nothing (`P4.4b1`).
- **`ErrorActionPreference = 'SilentlyContinue'` also skips an `if` whose condition fails.** A script that deletes as `LocalSystem` uses `Stop`, and stops in doubt (`P4.4b1`).
- **`verify-custody` and the restricted-token tests refuse when `SYSTEM` runs them.** They make a token with fewer rights out of the caller's own, and one made from `SYSTEM` can still write. So `lifecycle.ps1` as a whole and the native tests `p1_6c_tm_39…` and `p1_6h…` run as an administrator. What `SYSTEM` does is covered by the case `install-as-a-job` and by the commands themselves (`P4.6b1`).
- **SSH has privileges on that an administrator's prompt has not** (restore, take ownership). Before a proof, turn them off in the process that runs it, and let new files belong to the user: that hid a fault once (`P4.4b1`).
- **A test that opens the agent loop writes a `config.json` first.** Without one the agent cannot tell whether it is in signed-script mode, and refuses every script (`SI-9`, `P4.6b1`).
- **Only `JobEngine::create_process` starts a script, and it uses up a `Leave`** (`SI-70`, `P4.6c1`). `TrustKeeper::leave` is the only way to one. A new way to run something takes a leave too, and gets it right before the process, after everything that can wait.
- **What a script's process is made of is the value that was judged** (`SI-65`, `P4.6c1`). Never read a job's files again after `read_and_verify_job_inputs`. `ProcessSpec.body` carries the text.
- **A job that ends without a process goes through `record_unstarted_final`,** which writes the ledger first (`SI-71`, `P4.6c1`). An end that goes around it can let a server run later what the operator was told is over.
- **A lying server for the lab has to keep to the frames' own rules,** or the PC answers `invalid` before it looks at the signature: PowerShell and CMD take no arguments, and `expires_ms` lies after `created_ms` (`P4.6c1`).
- **Count created processes with Windows' own event 4688** and the parent `ownrmm-agent.exe`, beside a file that each script writes. What the agent answers proves nothing about what ran (`P4.6c1`).
- **What the agent says to the signing tool is one registry value** (`SI-74`, `P4.6c2`; `state_value.rs`). Only the service writes it, and `TrustKeeper::keep` takes it back before the anchor changes. Whatever takes a PC out of the mode, or lets it run something unsigned, has to go through there.
- **To try something as a standard user at the PC, sign them in with `CreateProcessWithLogonW`** and a window of their own. Their token is interactive and not elevated, as in real life. SSH and scheduled tasks give other tokens, and `sc.exe` answers those differently (`P4.6c2`).
- **A stopped service can still have its process for a moment,** and Windows deletes no program that runs. `Stop-Service` returns too early for a test that touches the program or the state folder next. Hold the process open, stop the service and wait for the process, as `Stop-Agent` in `lifecycle.ps1` does. `HasExited` says yes too soon; `WaitForExit` does not (`P4.6c2`).
- **Windows starts a service again up to a minute after it was killed, also when it was stopped meanwhile.** Disable it for a test that needs it gone (`P4.6c2`).
- **After a cut the agent waits up to minutes before it connects again.** A lab script waits that long, or restarts the service and says so (`P4.6c1`).
- **Defender quarantined the native test program once when `SYSTEM` ran it from a scheduled task** (`Behavior:Win32/DefenseEvasion.A!ml`, 2026-12-23). The tests change Defender's settings on purpose. Run them on a disposable VM with real-time protection off, never by an exclusion on the build VM (`P4.6c1`).
- **OpenSSH on Server 2019 stops accepting logons once the machine is a domain controller.** PowerShell Direct from the Hyper-V host (`Invoke-Command -VMName`) still works, so give the VM a throwaway password first and send it on standard input only. If SYSVOL is not shared after the restart, restart the service `DFSR`: it asked too early and waits an hour. The policy editor can be driven without a person by a scheduled task in a signed-in session (`P4.4b1`, `P4.4b2`).
- **Defender quarantines the whole native test program on a lab VM** when all of it runs, as `SYSTEM` or not. Run it by area (`pk_`, `p1_6`), and restore the checkpoint after that has happened (`P4.4b3`).
- **Four threads that open one file over and over leave next to no gap in which it can be deleted.** A scanner in a test reads files of others too, or it asks for something that Windows does for nobody (`Q-169`). Its threads begin at different files, or they act as one (`P4.4b3`).
- **A command line that tries again cannot look at the clock.** 6,000 tries took 5 seconds on an idle PC and more than 100 on one without processor time (`P4.4b3`).
- **What Windows Installer has scheduled for a restart can be the way back.** In a rollback it schedules the old program, if something has the new one open. Our clean-up once deleted that file with everything else beside the program. `make_room` runs before Windows puts it back, and `way_back` finds and spares it. And in a rollback Windows puts back only what it has replaced: move no program aside that is not the package's (`PK-18`, `P4.4b3`).
- **"Access denied" also means that a file waits for its deletion or runs.** Use `deleting::why`, which looks, and `deleting::remove`, which takes the name away at once. A loop that tries again works only inside `own_folder::inside` (`PK-28`, `P4.4b3`).
- **What a feature of a deeper crate turns on, the program's own feature does not know.** So a check of a finished program looks for something that the deeper feature itself puts there, as `scripts/agent-trusts-no-dev-key.sh` does (`P4.5b`).
- **`MoveFileExW` replaces no file that somebody has open, whatever the reader shares.** Whatever writes a file that a scanner or another program can read tries again for a moment, as `WindowsStorage::replace_file` does (`UP-9`, `P4.5b`).
- **A script that starts commands of the agent leaves `conhost.exe` in event 4688** with the agent as its parent. The service did not start it (`P4.5b`).
- **On CI's Windows runners a plain new folder belongs to the account that runs the test,** not to Administrators, and nothing protected can be made below it (`WritableNonAdminAncestor`). In a lab over SSH it belongs to Administrators, so the same test passes there. Make a test's folder with `create_protected_dir` or `ensure_protected_dir`. To try it in a lab, set the owner of the process's own token (`TokenOwner`) to the user before `cargo test`: every program that it starts inherits that (`P4.5b`).
- **On Windows a reset destroys what has arrived and was not read yet.** A stand-in server that drops a socket with unread bytes waits first until the agent has read what the test is about (`PR-112`, `P4.5b`).
- **Only `ownrmm_agent_core::update::recovery` decides what the recovery service does next, and everything it does to the PC goes through `Place`** (`P4.5c1`). A new call there needs a line in the simulated PC of `tests/update_recovery.rs`, which cuts the power at every one.
- **What the recovery service's memory knows, a crash forgets.** After each step ask what the disk says at that moment (UP-25), and add the state to the cut test (`P4.5c1`).
- **After a few power cuts in a row Windows starts its repair screen, and the VM never comes back by itself** (`P4.5c1`). Before the first cut: `bcdedit /set {default} recoveryenabled no`, `bcdedit /set {default} bootstatuspolicy ignoreallfailures`, and one ordinary restart. A checkpoint undoes it.
- **A frozen process is no service that refuses to stop** (`P4.5c1`). Windows ends it by itself 60 seconds after the request. For the time-out a service has to answer the request and then not end.
- **A file with another program's handle on it can be replaced only by a rename with POSIX semantics,** and only if that handle shares deletion (`P4.5c1`, W-2 and W-13 in the update spec). `MoveFileExW` never does it. Neither replaces a program that runs.
- **A simulated PC that waits until everything is quiet hides a delay** (`P4.5c1`). A damaged record kept the outcome back for 10 minutes, and only the lab showed it. Assert how long an end took.
- **Windows takes an installation that was cut off back when the next one of anything runs, which can be days later** (`PK-18`, item 6, `P4.5c2`). Whatever our rollback actions do has to be right for a PC on which something else has happened since.
- **A rollback action runs from the program that is in place at that moment,** which can be the old one, the package's or the candidate (`P4.5c2`). It asks what is there and assumes nothing.
- **Between `StopServices` and our configure action nothing says whose installation it is.** So the recovery service gives an installation 30 seconds before it starts or moves anything (`UP-25`, `P4.5c2`).
- **A test that kills Windows Installer kills `msiexec` first.** If the process of an action ends first, Windows takes the installation back instead (`P4.5c2`).
- **`Get-FileHash` and `ReadAllBytes` let others only read a file meanwhile** (`P4.5c1`). So Windows refuses them for a file that something has open for writing or deleting, also if that one shares everything, and they are themselves in the way of a rename. The agent has its program open like that for a moment before and after an exchange, longer on a slow disk: CI failed on ARM64 and the lab did not. While an update runs a script reads the program with `Get-Image` of `lifecycle.ps1`, which shares everything.
- **The recovery service rests after five starts in ten minutes** (`UP-11`). A test that ends it by force deletes `HKLM\SOFTWARE\OwnRMM Update Life OwnRMMAgent` too, or a later one waits for nothing (`P4.5c1`).
- **Windows keeps where a package came from, and a repair by code runs what it finds there** (`PK-38`, `P4.4`). It compares the product and the package code only. After the last folder come the network list, every disc in the PC and web addresses. An unsigned package has to take all of them off the record.
- **A repair without `v` looks for the package on that record** (`P4.4`), and fails with 1706. Use `/fvomus`, and keep the file's name. The lines `SOURCEMGMT` and `SOURCEDIR` in a `/l*v` log say which package Windows takes.
- **A lab agent for a server of the lab needs no other build** (`P4.4`). Put the lab's CA in the place of one public root in the finished program, with the same length. Then the program, its options and the scripts are the ones that ship.
- **Nobody can click on the desktop that asks for administrator rights,** and the lock screen hides a signed-in session (`P4.4`). A test of dialogs makes a throwaway administrator with a random password that signs in by itself, on a VM that is restored afterwards.
- **`PeekNamedPipe` also counts the bytes of a write that still waits for room.** Whoever made that write can take it back (`CancelSynchronousIo`), and a read that follows waits. Seen once in 7 million tries on Windows 10. Read with `PIPE_NOWAIT` (`WU-88`, `P3.2c`).
- **Two threads that write to a full pipe and cancel that write can wait for each other for good** (Windows 11, `P3.2c`). Break the pipe before a test joins them.
- **Two users on one lab VM without a password in a file or a chat:** a throwaway user with a random password that stays on the VM, and `mstsc /v:127.0.0.2` from the other user's session. On Windows 10 and 11 that session has to be disconnected first (`tsdiscon`), because only one can be active. `tscon <id> /dest:console` as `SYSTEM` brings a session to the console, unlocked. Turn off Windows' first sign-in page first (`DisablePrivacyExperience`), because it covers every window (`P3.2c`).
- **An idle agent looks at a lab file only when something wakes it.** A build with `lab-install` wakes twice a second for that (`P3.2c`).
- **A tick that starts a policy cycle has not finished it** (`P4.3b1`). With the Windows driver, tick until `policy_engine().is_asking()` is false. A simulated driver without a `machine` still answers at once.
- **To see what the agent does when Windows hangs,** freeze the process of the service `winmgmt` and every `WmiPrvSE` with `NtSuspendProcess`, and thaw them later (`P4.3b1`).
- **To fill a console host with input, change the key each time** (`P4.3b2`). The host counts the same key twice as one that is held down, and 260 MB of one letter cost it nothing.
- **`PBT_APMRESUMESUSPEND` can come hours after the PC woke** (`P4.3b2`), when somebody first touches it. Every resume brings `PBT_APMRESUMEAUTOMATIC`.
- **What ships is built with `scripts/agent-build.ps1` on Windows, not with a bare `cargo build --release`** (UP-43). The bare one works and gives other bytes, because its messages hold the folder of your crates. `RUSTFLAGS` in the environment replaces the flags of `.cargo/config.toml`, so the script refuses it. CI compiles what ships from nothing: a cache could hold objects of an older compiler.
- **`aws-lc-sys` hands its files to the C compiler under short (8.3) names,** such as `AWS-LC~2.0`, whose number depends on which crate was unpacked first (`P4.5a1`). The script takes the whole folder out of the names, with `/d1trimfile`, which Microsoft does not document, and `-fmacro-prefix-map` for clang-cl. If a compiler stops knowing the flag, builds differ and nothing else breaks.
- **A busy runner keeps a thread from running for seconds** (`wu_88`, 2026-12-25). In the lab it was up to 12 seconds, in which Windows called the thread *ready* and never *waiting*. So a test that something does not wait measures no time. It holds back what would be waited for, and asks whether the call comes back. And a test that waits for output gives up when nothing more has come for a minute, not after a minute in all.
- **SQLite writes a frame of its log in two steps, the header first** (`BK-4`, `P4.2a`). A reader without a lock has to compare the whole frame at the end. A live writer found this and no reasoning did: test such a reader against a real SQLite that writes as fast as it can, in all four journal modes.
- **What a reader compares at the end is what it saw during its pass,** never a second read. What is read again can already be the new state.
- **Open what a user can change relative to an open folder** (`open_in` in `os/windows/backup.rs`), one bare name at a time. `FILE_COMPLETE_IF_OPLOCKED` keeps a user from holding `SYSTEM` up at the open.
- **An error text of another program goes through `ownrmm_proto::backup::error_text`.** A new word in `WORDS` is a decision that it may leave every PC.
- **What an agent repeats has to carry the clock of its making.** A result that is said again with an old clock never gets late (`P4.2a`, found by the reading).
- **What a file format means is seen only while the program works.** Every name in Duplicati's databases was known from its forum, and still a backup that hung was called a success: the times move only when a run ends (`P4.2a`). Try a run that goes on, one that is killed and one that waits, not only finished ones.
- **The reader of Duplicati's databases has a fuzzer of its own** (`crates/ownrmm-agent-core/fuzz/`; its `Cargo.toml` says how to run it). After a change of `backup/sqlite.rs` or `backup/duplicati.rs` run it for some minutes.
- **`cargo fuzz` needs `fuzz/corpus/decode` to exist,** and a clean copy has none.
- `fixtures/duplicati/make.mjs` makes the databases of the tests again (Node 26, nothing to install).
- **The task scheduler gives a time back in the PC's own zone** (`P3.2d4`), whatever it was given: `…Z` in, `…-05:00` out. Compare moments and never the text.
- **`#[used]` does not keep a text in a Windows program** (`P3.2d4`): the linker drops what no code uses. A text that a check looks for has to be used by the code that it stands for, and a build that has to fail the check shows that it does (`agent-cannot-install.sh --can`).
- **A PC on which Windows installs nothing for a while proves nothing** (`P3.2d4`). Windows installs by itself only once a search is due, 22 hours after the last. Set the clock 25 hours ahead (with `vmictimesync` and `w32time` off), call `IAutomaticUpdates::DetectNow` once a minute, wait 15 minutes, and see it happen without your change first.
- **`UsoClient StartInteractiveScan` stands for a person, not for Windows** (`P3.2d4`). It installs whatever `AUOptions` says.
- **Any user can make a folder and a task in the task scheduler, and stays the owner when `SYSTEM` writes over them** (`P3.2d4`). The access list given to `RegisterTask` then does nothing. Check owner and rights (`is_the_systems` in `os/hold_net.rs`), delete what is not ours, and make it anew.
- **A missed scheduled task ran 4 minutes after the start on Windows 10** (`WU-163`), not after the 10 that Microsoft's page names.
- **PowerShell's names have no case.** `$k` is `$K`, and `H` is `Get-History` before it is a function of yours. Three lab scripts of `P3.2d4` tested nothing because of it.
- **A service that crashed three times within five minutes starts late** (`os/throttle.rs`). A test that kills it in a loop deletes `restart.state` first.
- **A program that we start may ask somebody else first** (`P4.1a`). RustDesk's connects to a named pipe, and whoever takes the name first is asked. Look at who owns the pipe and who may add an instance, before and after. An open handle to a pipe does not keep its name once its server has ended.
- **`LocalService` cannot use our desktop** (`P4.1a`): `CreateProcessAsUserW` needs `lpDesktop` to point at an empty text, or the program ends while it loads.
- **A test run as `SYSTEM` may write everywhere** (`P4.1a`). Give a file that should be refused an explicit grant to `Users`, and show that the same file without it is accepted.
- **The old `uninstall.ps1` does nothing without `OWNRMM_PROOF_MACHINE=1`** (`P4.1a`). Look at what is left, and not only at the script's last line.
