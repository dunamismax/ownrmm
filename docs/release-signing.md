# Signing a release of the agent

How the owner makes the two release keys and signs a new version of the agent with one of them. The rules behind this are in [protocol.md](spec/protocol.md#13-updates-and-the-release-manifest) (PR-97 to PR-103) and [self-update.md](spec/self-update.md) (UP-4, UP-21, UP-31, UP-42).

> **Where this stands (2026-12-28).** The owner created both release keys on 2026-12-28 (Key A `f70ebc75df3fd617` and Key B `e234d5bfdb6bf3f7`) and embedded their public halves in `crates/ownrmm-proto/src/manifest.rs` and [deploying.md](deploying.md#check-the-package-first). **Only the owner makes and uses the real keys** (D-12, Q-9, Q-206). Nobody else, and no coding tool, ever generates, sees, stores or asks for a private key or passphrase.

**What a release key can do.** An agent replaces its own program only if a release key signed the new one. Whoever has a release key **and** a way to reach the agents owns every PC. Whoever takes over only the server, the database or CI cannot replace an agent through an update. If all release keys are lost, no agent ever updates itself again.

**Threat model and honest boundary (Q-9, Q-206).** The owner keeps the release keys off every server (`ubuntu-vm`), out of CI and out of git: Key A lives encrypted (Argon2id + XChaCha20-Poly1305) on the owner's FileVault-encrypted MacBook (`~/.ownrmm-keys/release-a`) with its passphrase in Bitwarden, and Key B is stored as a recovery backup in Bitwarden (with its own passphrase). No separate air-gapped machine is used.
- *What this protects against:* a compromised `ubuntu-vm`, database, backup or CI runner cannot forge a release manifest or replace agents on managed PCs. Losing the MacBook does not lose the ability to update the fleet because Key B can sign updates and retire Key A.
- *What this does not protect against:* a compromise of the owner's own MacBook while unlocking a key (or a simultaneous compromise of both the MacBook and Bitwarden) could steal a signing key and passphrase. If that happens, follow [A key is stolen](#a-key-is-stolen) immediately.

| What you do | How often | How long |
| --- | --- | --- |
| [Make the two keys on your Mac](#1-make-the-two-keys) | Once (done 2026-12-28) | 5 minutes |
| [Put the public halves into the agent](#2-put-the-public-halves-into-the-agent) | Once (done 2026-12-28) | 5 minutes |
| [Compare and sign a release](#3-sign-a-release) | Each release | 15 minutes, most of it building |
| [Check both keys](#4-check-both-keys-twice-a-year) | Twice a year | 2 minutes |

## 1. Make the two keys

You keep two keys from the first release on (Q-27): **Key A** for routine signing and **Key B** for recovery if Key A is lost or stolen. Neither key ever enters a repository, server or CI workflow.

1. Build `ownrmm-cli` on your MacBook:

   ```sh
   cargo build -p ownrmm-cli --release --locked
   ```

2. Generate Key A and Key B outside the repository, using two different passphrases stored in Bitwarden:

   ```sh
   ./target/release/ownrmm-cli release new-key ~/.ownrmm-keys/release-a
   ./target/release/ownrmm-cli release new-key ~/.ownrmm-keys/release-b
   ```

3. Verify both keys open with the passphrases saved in Bitwarden:

   ```sh
   ./target/release/ownrmm-cli release check-key ~/.ownrmm-keys/release-a
   ./target/release/ownrmm-cli release check-key ~/.ownrmm-keys/release-b
   ```

4. Back up `~/.ownrmm-keys/release-b/release-key.json` into your Bitwarden vault (and keep a backup copy of Key A's file off the Mac or rely on Key B to retire Key A if the Mac is lost). Record both public identifiers (`f70ebc75df3fd617` and `e234d5bfdb6bf3f7`) in your notes alongside each released version, commit SHA, program SHA-256 and any retired key identifiers ([UP-3](spec/self-update.md#4-what-outlives-a-rollback)).

## 2. Put the public halves into the agent

Only the public halves enter the repository — in [`crates/ownrmm-proto/src/manifest.rs`](../crates/ownrmm-proto/src/manifest.rs) (`A` first) and in [the guide for administrators](deploying.md#check-the-package-first):

```rust
const RELEASE_PUBLIC_KEYS: [&str; 2] = [
    "P08Df0I7-QkMbwHPV3V_vGjxpqWTfqBD_7tf6iF6dnQ",
    "aNICJUoEUycrP79XTiz-JmDtl14UqONpTGXMGh7Hs6Q",
];
```

A test in `crates/ownrmm-proto/src/manifest.rs` (`pr_98_every_release_key_can_be_read_and_the_guide_for_administrators_has_its_line`) fails if the two files disagree, if any key cannot be decoded or if the development key is present. Compare the committed public lines against the output of `ownrmm-cli release show-key` before shipping.

## 3. Sign a release

### Before you sign

- **Review what changed since the last release,** including `Cargo.lock`: every agent dependency runs as `SYSTEM`. Write down the exact full commit SHA you reviewed:

  ```sh
  git diff <commit of the last release>..<reviewed commit>
  ```

- Ensure `AGENT_VERSION` in `crates/ownrmm-agent/src/main.rs` is higher than every previously signed version (leave room in the patch digit, e.g., `1.4.0` -> `1.5.0`, so `1.4.1` is free if [a release has to be repeated](#repeat-a-release)).
- **Before `P6.4`, signed releases (such as `0.2.0` for `P4.5` self-update and rollback verification) go to lab machines only** (`P4.7b` protection-floor enforcement has landed).
- Confirm CI passed on that exact commit and produced its Windows x64 artifacts (if CI skipped agent builds for a docs-only commit, trigger `gh workflow run ci.yml --ref main`).
- Your Windows build PC (`lab-win11-ent`) has MSVC toolset 14.44.35207 (x64), Windows SDK 10.0.26100.0, CMake, NASM 2.16.01 and pinned Rust on `PATH`, reachable by SSH with no OwnRMM agent installed.

### Compare the build

On your MacBook, pass the reviewed commit SHA and both key identifiers (`f70ebc75df3fd617,e234d5bfdb6bf3f7`) to `compare-release.sh`:

```sh
./scripts/compare-release.sh --keys f70ebc75df3fd617,e234d5bfdb6bf3f7 <reviewed commit> <build-pc>
```

The script builds the reviewed source independently on your Windows build PC, downloads CI's build artifacts for that same commit, compares all nine files byte-for-byte, and verifies that `ownrmm-agent.exe` trusts only your two release keys and never the development key.

- **`ALL THE SAME`: go on.** Note the version, program SHA-256 and list SHA-256 printed at the bottom.
- **`SIGN NOTHING`: stop.** See [When the two builds differ](#when-the-two-builds-differ). Move `artifacts/release-<commit>` aside before trying again.
- **ARM64 note (Q-207):** `compare-release.sh` covers x64 only. Do not sign an ARM64 agent release until ARM64 builds are compared reproducibly.

### Sign on your MacBook

Using the verified files in `artifacts/release-<commit>/own`:

1. **Sign the agent program** (creates `ownrmm-agent.exe.manifest.json`):

   ```sh
   ./target/release/ownrmm-cli release sign ~/.ownrmm-keys/release-a artifacts/release-<commit>/own/ownrmm-agent.exe
   ```

   Compare the displayed SHA-256 and version against `compare-release.sh`'s output before typing Key A's passphrase.

2. **Sign the download checksum list** (creates `SHA256SUMS` and `SHA256SUMS.sig` for `ssh-keygen` verification, Q-177):

   ```sh
   ./target/release/ownrmm-cli release sign-files ~/.ownrmm-keys/release-a \
     artifacts/release-<commit>/own/install-agent.ps1 \
     artifacts/release-<commit>/own/make-transform.ps1 \
     artifacts/release-<commit>/own/Msi.cs \
     artifacts/release-<commit>/own/ownrmm-agent-x64.msi \
     artifacts/release-<commit>/own/ownrmm-agent.exe \
     artifacts/release-<commit>/own/ownrmm-agent.THIRD-PARTY-NOTICES.txt \
     artifacts/release-<commit>/own/ownrmm-cli.exe \
     artifacts/release-<commit>/own/ownrmm-cli.THIRD-PARTY-NOTICES.txt \
     artifacts/release-<commit>/own/write-input.ps1
   ```

   Compare the displayed list SHA-256 against `compare-release.sh`'s output before typing Key A's passphrase.

### Verify what you signed and publish

Verify `SHA256SUMS.sig` and all file digests locally using the two lines from [deploying.md](deploying.md#check-the-package-first) in `ownrmm-keys.txt`:

```sh
(cd artifacts/release-<commit>/own && ssh-keygen -Y verify -f /path/to/ownrmm-keys.txt -I ownrmm-release -n ownrmm.v1.release-files -s SHA256SUMS.sig < SHA256SUMS && shasum -a 256 -c SHA256SUMS)
```

Then publish the signed artifacts (neither step needs a private key):

- **To GitHub** (owner gate for tagging/publishing): the MSI, scripts, `ownrmm-cli.exe`, `ownrmm-agent.THIRD-PARTY-NOTICES.txt`, `ownrmm-cli.THIRD-PARTY-NOTICES.txt`, `SHA256SUMS` and `SHA256SUMS.sig`.
- **To `ubuntu-vm`** (for enrolled agents, Q-176): copy `ownrmm-agent.exe` and `ownrmm-agent.exe.manifest.json` side by side and run:

  ```sh
  ownrmm-cli release add <OWNRMM_RELEASE_DIR> ownrmm-agent.exe
  ```

  The server and `ownrmm-cli` accept the release only once deployed with the commit containing your public keys. Adding a release offers it to **no PC** until a `super_admin` starts a rollout (starting in the `canary` ring, [UP-32](spec/self-update.md#10-what-the-server-does)).

**A signature cannot be called back.** Whoever holds a signed manifest can offer that version to any older agent forever; the cure for a bad release is signing a higher version.

### When the two builds differ

1. **Sign nothing** and keep `artifacts/release-<commit>` for inspection.
2. Compare the `tool` lines in `build.log` with CI's **Agent build (x86_64-pc-windows-msvc, on windows-latest)** log. If Microsoft updated the MSVC toolset or Windows SDK on one side, align the toolset and re-compare.
3. **If the tool hashes match and the binaries still differ, treat it as a compromise** until the cause is found across CI, repository accounts and the build PC.

## 4. Check both keys, twice a year

Verify both Key A and your Key B backup still decrypt cleanly with the passphrases in Bitwarden:

```sh
./target/release/ownrmm-cli release check-key ~/.ownrmm-keys/release-a
./target/release/ownrmm-cli release check-key /path/to/release-b-backup
```

If either fails, replace that key immediately while the other still works.

## A key is lost

1. **Switch to the surviving key** (for example Key B if Key A is lost). Every agent already trusts it.
2. Generate a replacement key `C` (`ownrmm-cli release new-key`), verify it with `check-key` and back it up.
3. Update `RELEASE_PUBLIC_KEYS` in `crates/ownrmm-proto/src/manifest.rs` and `docs/deploying.md` to list `B` and `C` (removing `A`).
4. **Sign the next release with `B`**, entering `A`'s identifier (`f70ebc75df3fd617`) when prompted for retired keys. Every PC that installs it permanently retires `A` ([UP-4](spec/self-update.md#4-what-outlives-a-rollback)).
5. Keep signing with `B` until every PC has installed that release, then switch routine signing to `C`.

The tool refuses to let a key retire itself, so a PC always retains at least one working release key.

## A key is stolen

Treat a compromised MacBook, exposed key file + passphrase, or lost unencrypted copy as a stolen key. An attacker needs both the key + passphrase **and** control of the server (or DNS/TLS) to push an unauthorized update, or can independently sign a fraudulent `SHA256SUMS.sig` for new downloads ([threat model](spec/threat-model.md#6-what-remains), item 9). For the full end-to-end incident workflow and rehearsed `Q-27` rotation drill, see [docs/incident-runbook.md §7](incident-runbook.md#7-emergency-release-key-rotation-q-27).

1. **Audit the server first** and pause every active rollout.
2. Remove the stolen key from `RELEASE_PUBLIC_KEYS` and `docs/deploying.md`, leaving only the uncompromised key. Sign and ship a release **with the uncompromised key** that retires the stolen key's identifier, jumping `AGENT_VERSION` well above the previous release (e.g., `1.20.0` after `1.4.0`). Pass `--keys <good-id>` to `compare-release.sh`.
3. Verify every device's reported version in the console; treat any PC running an unsigned or unknown version as compromised and rebuild Windows.
4. **Publish a notice the same day** on GitHub and `ownrmm.com` naming the retired key identifier so administrators remove it from `ownrmm-keys.txt`.
5. Once the fleet has moved, generate a fresh backup key `C` as in [A key is lost](#a-key-is-lost).

## Both keys are gone

- **Lost:** existing agents keep running but cannot self-update. Generate two new keys, embed their public halves, build a new MSI, and deploy it via [another management tool or Group Policy](deploying.md) (an MSI upgrade does not require a release signature).
- **Stolen:** treat the fleet as untrusted and recover from verified media under your control.

## Repeat a release

A PC that rolled back from a version bars that version and every lower one permanently ([UP-21](spec/self-update.md#8-going-back)). To retry after fixing the cause:

1. Bump `AGENT_VERSION` by one patch digit (e.g., `1.4.0` -> `1.4.1`), or above the highest version ever signed if a newer release already exists.
2. Compare and sign as in [step 3](#3-sign-a-release) using a key that the barred PCs already trust.

## What `release sign` asks

| Prompt | Answer |
| --- | --- |
| The version of this program | The exact version printed by `compare-release.sh` (agents refuse a mismatch) |
| The oldest version that may update straight to it | Enter for any, or a specific minimum version if needed |
| The identifier of a release key that this version retires | Enter for none, or the 16-hex identifier of a lost/stolen key |
