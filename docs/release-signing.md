# Signing a release of the agent

How the owner makes the two release keys, and signs a new version of the agent with one of them. The rules behind this are in [protocol.md](spec/protocol.md#13-updates-and-the-release-manifest) (PR-97 to PR-103) and [self-update.md](spec/self-update.md) (UP-4, UP-21, UP-31, UP-42).

> **Where this stands (2026-12-25).** No release key exists and nothing has been released. Every command here was run with throwaway keys, on a Windows PC and a Mac, and the boxes show what it answered. The numbers in them mean nothing now: those keys are deleted. **Only the owner makes and uses the real ones** (D-12, Q-9). Nobody else, and no tool that writes code, ever makes, sees or asks for one.

**What a release key can do.** An agent replaces its own program only if a release key signed the new one. So whoever has a release key **and** a way to reach the agents owns every PC. Whoever has only the server cannot replace an agent through an update. If all your keys are lost, no agent ever updates itself again.

| What you do | How often | How long |
| --- | --- | --- |
| [Set up the offline computer](#1-the-offline-computer) | Once | An hour or two, most of it waiting for Windows |
| [Make the two keys](#2-make-the-two-keys) | Once | 30 minutes, and a trip to the second place |
| [Put the public halves into the agent](#3-put-the-public-halves-into-the-agent) | Once | 10 minutes, some of it on the phone |
| [Sign a release](#4-sign-a-release) | Each release | 40 minutes, 10 of them waiting, after the reading |
| [Try the keys and their copies](#5-try-the-keys-twice-a-year) | Twice a year | 10 minutes at each place |

## 1. The offline computer

**Take an old laptop, install Windows on it again, and never connect it to a network.** The keys are used on this computer and on no other.

| | What speaks for it | What speaks against it | Cost |
| --- | --- | --- | --- |
| **An old Windows laptop, installed again** (recommended) | It runs `ownrmm-cli.exe`, the file that [step 4](#4-sign-a-release) compares with your own build. You know Windows | One more thing to lock away | Nothing, if you have one |
| A live Linux system from a USB stick, on any PC with its network cable out | Nothing stays on the PC after you turn it off | There is no Linux build of the tool that anybody compares. You would build it yourself, and look after another stick | About $10 |
| Your Mac with Wi-Fi off | Nothing to buy | **Not this one.** It is online every day. A program that waits there for the key file and the passphrase sends both later | |

It needs no particular speed. **Take Windows 10:** it installs without a network, and the setup of Windows 11 usually wants one, with a Microsoft account. That Windows 10 gets no more updates does not matter here, because this computer never meets anything that they protect from.

1. On another PC, make a USB stick with Microsoft's own installer for Windows 10.
2. Start the laptop from it, delete every partition, and install. Choose "I don't have internet", and a local account with a password. (Nobody has tried this step for this guide. The rest was tried.)
3. **Turn Wi-Fi and Bluetooth off** in the laptop's BIOS or UEFI if it can do that, else in Windows. Never plug a cable in.
4. Turn BitLocker on, if this Windows has it. No key is ever stored on the laptop, so this is a second line.
5. Set the clock. The tool writes the time into each release. Nothing depends on it, but you will read it.

*What it protects from:* whoever takes over your Mac, your server, your accounts or the project's CI finds no key there.

**Buy five new USB sticks and mark them with a pen:** `A1`, `A2`, `B1`, `B2`, and `CARRY`. The first four hold keys, and go into the offline laptop and nothing else. `CARRY` takes files between your Mac and the laptop, and never a key.

## 2. Make the two keys

You need two keys from the first release on (Q-27). If one is lost, you go on with the other. If one is stolen, the other one takes away its power. **So the two must never be lost or stolen together:**

| | First place, such as a safe at home | Second place, another building | Your password manager |
| --- | --- | --- | --- |
| Sticks | `A1` and `A2` | `B1` and `B2` | |
| Passphrases | The one of **B**, on paper | The one of **A**, on paper | **Both. You need this** |

- **You read a passphrase from the password manager on your phone,** and type it into the offline laptop. The papers are for the day on which you cannot get into the password manager.
- *A burglar at one place* gets a key without its passphrase. You still have the other key, and its passphrase on the phone.
- *A fire at one place* costs one key, and the paper of the other. That one still works, with the passphrase from the phone.
- *Whoever gets into your password manager* has two passphrases and no key. Then make new ones soon, as if [a key were lost](#a-key-is-lost).
- The second stick at each place is there because sticks die.

**The password manager has to open without either place:** try that you can sign in to it from another device, with what you carry or know. If you do not use one, find a third place for the papers, and do not begin before you have it.

First bring the tool. On the Mac, [compare a build](#compare-the-build) with `--rehearsal` in the place of `--keys` and the identifiers. **Write down the SHA-256 that it prints for `ownrmm-cli.exe`.** Copy the file from the folder `own` to `CARRY`. Then, at the offline laptop, in PowerShell:

1. Put in `CARRY`, copy `ownrmm-cli.exe` to `C:\release`, and compare its SHA-256 with your paper **and with [CI's own number on your phone](#cis-numbers-on-your-phone).** This program will see your keys and your passphrases, so do this each time you bring one:

   ```powershell
   Get-FileHash C:\release\ownrmm-cli.exe
   ```

2. Take `CARRY` out and put `A1` in. The examples call it `E:`.

   ```powershell
   cd C:\release
   .\ownrmm-cli.exe release new-key E:\release-a
   ```

   Let the password manager make a passphrase of five or six random words, and use it nowhere else.

   ```text
   This makes a release key. Whoever has it and the server can replace every agent.
   Make it on a machine that is offline, and keep the folder off every server and repository.
   Choose a passphrase of at least 12 characters. Four or five random words are good.
   It cannot be reset. Without it the key is worth nothing.
   Passphrase:
   The same once more:
   Made the release key: E:\release-a\release-key.json
   Keep a copy of that file in another place.
   Its public half, which goes into the agent. It is no secret.
     Public key  6hp-z6khB1qAT-s9ARbuu5L3ZYM87mBjbA85ghGypYw
     Identifier  4e969552b240e080
   The same key in a line for ssh-keygen, with which people check a download:
   ownrmm-release ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOoafs+pIQdagE/rPQEW7ruS92WDPO5gY2wPOYIRsqWM
   ```

3. Write the **Public key** and the **Identifier** on paper, and take a photo of the screen. Neither is a secret. **Never photograph a passphrase.**
4. Copy the folder to `A2`, and try the copy. This is what tells you that you have a backup, and not only a second stick:

   ```powershell
   Copy-Item E:\release-a F:\ -Recurse
   .\ownrmm-cli.exe release check-key F:\release-a
   ```

   ```text
   A copy that is damaged and a wrong passphrase look the same here.
   Type the release key's passphrase to try this copy (Enter alone: stop):
   This copy is good, and so is the passphrase. Nothing was signed.
   Its public half, which goes into the agent. It is no secret.
     Public key  6hp-z6khB1qAT-s9ARbuu5L3ZYM87mBjbA85ghGypYw
     Identifier  4e969552b240e080
   ...
   ```

5. Do the same with `B1` and `B2`, the folder `release-b`, and **another passphrase**.
6. Write each passphrase on its own paper, and nothing on it says what it is for. Take the `B` sticks and the paper with the passphrase of `A` to the second place today. Until then everything is in one place.

**What to write down,** on one sheet for each place:

- both identifiers and both public keys, with the date;
- which stick is where, and when each was last tried;
- for each release: the version, the commit, the SHA-256 of the program, and which key signed it;
- each identifier that a release has retired. A PC whose record is damaged asks for them ([UP-3](spec/self-update.md#4-what-outlives-a-rollback)).

## 3. Put the public halves into the agent

Send the photo of both public halves to whoever builds the software. They are no secrets. The change is one line for each key in [`crates/ownrmm-proto/src/manifest.rs`](../crates/ownrmm-proto/src/manifest.rs), `A` first:

```rust
const RELEASE_PUBLIC_KEYS: [&str; 2] = [
    "<the public key of A, 43 characters>",
    "<the public key of B, 43 characters>",
];
```

In the same change, the two lines for `ssh-keygen` go into [the guide for administrators](deploying.md#check-the-package-first). A test fails if the two do not fit, or if a key cannot be read.

**Then compare every character with your paper, not with the photo.** Whoever can change this line can take over the fleet at the next release. Look at the change at GitHub, on the phone if you like, and look at it again in [step 4](#4-sign-a-release): the comparison takes the identifiers **from your paper** and refuses a program that trusts any other key.

After that, bring a new `ownrmm-cli.exe` to the laptop, **with the same check as the first one** ([step 2](#2-make-the-two-keys), item 1). From now on it marks a key that it does not know.

## 4. Sign a release

### What has to be true before

- **Somebody has read what changed since the last release,** every line, the lockfile too. A new or changed crate runs as `SYSTEM` on every PC. This is the step that no tool does for you, and a title such as "Fix typo" proves nothing. Before the first release it is the whole source. **Write down the whole identifier of the commit that was read:** from here on you type that one, and not "the newest".
- **Nobody adds anything to `main` from then on until you have compared.** The reading can take long. So read first, then stop the changes, and read only what came meanwhile.

  ```bash
  git diff <commit of the last release>..<the commit that was read>
  ```

- The version in `crates/ownrmm-agent/src/main.rs` (`AGENT_VERSION`) is higher than every version that was ever signed. **Leave room below the next one:** after 1.4.0 comes 1.5.0, so that 1.4.1 is free if [a release has to be repeated](#repeat-a-release).
- **Until `P4.7b` has landed, a release that can install Windows updates goes to lab machines only.** Before that, whoever has taken over the server can have PCs install and restart by a policy, also in signed-script mode.
- CI has passed for this very commit and has built it. It keeps the files for 7 days, and it builds only what a commit can have changed. If files are missing, start it by hand, which builds everything. That works only while the commit is the newest one: `gh workflow run ci.yml --ref main`.
- Your build PC has what the script asks for. You do this once: the MSVC toolset 14.44.35207 for x64 and the Windows SDK 10.0.26100.0 (both are parts of Microsoft's Build Tools), CMake, [NASM](https://www.nasm.us) 2.16.01 and [Rust](https://rustup.rs), all on the `PATH`, and an SSH server that lets your Mac in with a key. The user's name has no space in it. The PC has no OwnRMM agent.

### Compare the build

On the Mac, in the checkout that was read. `<PC>` is the SSH name of your Windows build PC. The commit and the two identifiers come from your paper:

```bash
./scripts/compare-release.sh --keys <identifier of A>,<identifier of B> <the commit that was read> <PC>
```

It takes the source from your Mac, builds it on that PC, and compares each file with CI's, byte by byte.

```text
The source: ba0f62e747e8a60acecd36981d87e0c1ebdeda7c, on main at 2 hosts, which agree.
CI's files: run 4711.
Building the same source on buildpc. That takes about 10 minutes.
same       033d3dcbcdb0ba223c5dc664a38e2e8dacbba0cbee65824e69f6bebb4b3c4db1  ownrmm-agent.exe
same       7dbf9d0b7d2ec316c117224f2dbc424330edfaac624a6f6af91918c8ce0be120  ownrmm-agent-x64.msi
same       03eba7a2b429698ac6c1b52b601fa636b3e73adcf163f269123d4620094b7a03  install-agent.ps1
same       7bba3afaab62fb4cabe7560bd10ca54e3b23410a4f6a3826d8c91f73deb6e80d  write-input.ps1
same       a0dcb78255fa538e184c37ca8dbe32be048d2d21c7b753258d292037be735a63  make-transform.ps1
same       cace8b9dafb9565dca55135727954cad3a40be23a49ab742d9413a212c549fcb  Msi.cs
same       0c6c27efa4d3ed60a4f95ca0594a36cb008a261bafa1257f0ad69d2b3c6c843e  ownrmm-cli.exe
Version: 1.4.0. Release keys in the program: 2 4e969552b240e080 d23bd75af2d5b1e0.
artifacts/release-ba0f62e747e8a60acecd36981d87e0c1ebdeda7c/own/ownrmm-agent.exe does not trust the development release key

ALL THE SAME, and the program trusts your keys and no other.
Write these three down:
  Version                 1.4.0
  SHA-256 of the program  033d3dcbcdb0ba223c5dc664a38e2e8dacbba0cbee65824e69f6bebb4b3c4db1
  SHA-256 of the list     f3a79b481e5631aa96321ab919826cd00043c84a159899e8d1306254605bd899
```

- **`ALL THE SAME`: go on.** Write down the version and the two SHA-256. The one of the list stands for every file in it.
- **`SIGN NOTHING`: stop.** The line above it says why. If it says `DIFFERENT`, see [what to do then](#when-the-two-builds-differ). To try again, move the folder `artifacts/release-<commit>` away.

#### CI's numbers on your phone

Your paper has what the Mac said, and whoever has taken over the Mac can make it say anything. So take your phone with you to the laptop, and open CI's run there, at GitHub under **Actions**. **It has to be a run of the commit on your paper.** The numbers are in two jobs:

| File | Job | Line |
| --- | --- | --- |
| `ownrmm-agent.exe` | Agent build (x86_64-pc-windows-msvc, on windows-latest), step **Build ownrmm-agent, run it, and check its header and imports** | `agent-build … sha256=…` |
| The package, `install-agent.ps1`, `write-input.ps1`, `make-transform.ps1`, `Msi.cs` | The same job, step **Build the installer package and check it** | `SHA-256 …`, one for each file |
| `ownrmm-cli.exe` | Operator tool build (Windows), step **Build ownrmm-cli, run it, and check its header and imports** | `cli-build … sha256=…` |

You compare them with what the signing tool shows, in the next step. For each file, the first ten and the last ten characters are enough here, because your paper covers all of them.

*What it protects from:* whoever takes over the project's CI can build a program that is not what the source says. The signature would make it genuine. The comparison finds that, unless they have your build PC as well. Whoever takes over your Mac is found on the phone ([TM-46](spec/threat-model.md)).

**What it does not show.** Whoever has your Mac and the project's CI together deceives you. Both builds use the same Rust, the same Microsoft compiler and the same crates. If one of those is malicious, both programs are, and they are the same. Nor does it say that the source is good: that is what the reading was for. And it covers x64 only. **Do not sign a program for ARM64 yet,** because nobody has compared one.

### Sign

Copy the files from `artifacts/release-<commit>/own` to `CARRY`. At the offline laptop, copy them to a new folder `C:\release\1.4.0`, and take `CARRY` out. Then put the key in: `A1`, unless that key is lost or stolen.

1. **Sign the program.** This is what agents check:

   ```powershell
   cd C:\release
   .\ownrmm-cli.exe release sign E:\release-a C:\release\1.4.0\ownrmm-agent.exe
   ```

   ```text
   The version of this program: 1.4.0
   The oldest version that may update straight to it (Enter alone: any):
   The identifier of a release key that this version retires (Enter alone: no more):
   The release, whole:
     Program     C:\release\1.4.0\ownrmm-agent.exe
     Version     1.4.0
     Built for   x86_64-pc-windows-msvc
     Size        12592640 bytes
     SHA-256     033d3dcbcdb0ba223c5dc664a38e2e8dacbba0cbee65824e69f6bebb4b3c4db1
     Taken by    agents from version 0.0.0 on
     Signed at   2026-12-25 21:12 UTC
     Signed with 4e969552b240e080
     Retires     no key
   The program does not say its version here: compare the version and the SHA-256 with your build.
   An agent that has installed 1.4.0 never goes to a lower version.
   Type the release key's passphrase to sign this release (Enter alone: stop):
   Signed: C:\release\1.4.0\ownrmm-agent.exe.manifest.json
   It is no secret, and good from any server. A signed version cannot be called back.
   ```

   **Compare the SHA-256 with your paper, the whole of it, and with your phone** before you type the passphrase. This is the moment at which a program that somebody has exchanged on the way is noticed.

2. **Sign the list of the files that people download.** This is what an administrator checks before the first installation, when no agent is there yet (Q-177):

   ```powershell
   .\ownrmm-cli.exe release sign-files E:\release-a (Get-ChildItem C:\release\1.4.0\* -Exclude *.json).FullName
   ```

   ```text
   The version of this release: 1.4.0
   The list, whole:
     # OwnRMM 1.4.0
     03eba7a2b429698ac6c1b52b601fa636b3e73adcf163f269123d4620094b7a03  install-agent.ps1
     a0dcb78255fa538e184c37ca8dbe32be048d2d21c7b753258d292037be735a63  make-transform.ps1
     cace8b9dafb9565dca55135727954cad3a40be23a49ab742d9413a212c549fcb  Msi.cs
     7dbf9d0b7d2ec316c117224f2dbc424330edfaac624a6f6af91918c8ce0be120  ownrmm-agent-x64.msi
     033d3dcbcdb0ba223c5dc664a38e2e8dacbba0cbee65824e69f6bebb4b3c4db1  ownrmm-agent.exe
     0c6c27efa4d3ed60a4f95ca0594a36cb008a261bafa1257f0ad69d2b3c6c843e  ownrmm-cli.exe
     7bba3afaab62fb4cabe7560bd10ca54e3b23410a4f6a3826d8c91f73deb6e80d  write-input.ps1
     The list's own SHA-256  f3a79b481e5631aa96321ab919826cd00043c84a159899e8d1306254605bd899
     Signed with             4e969552b240e080
   Whoever checks a download believes this list. Its own SHA-256 is the one that the comparison
   of the builds named: compare all of it. It stands for every line above.
   Type the release key's passphrase to sign this list (Enter alone: stop):
   Signed: C:\release\1.4.0\SHA256SUMS
   Its signature: C:\release\1.4.0\SHA256SUMS.sig
   Neither is a secret. Publish both beside the files.
   ```

   Before you type the passphrase:
   - **Compare the list's own SHA-256 with your paper,** the whole of it. If one byte of one file is another one, or if there is one file more, this number is another one.
   - **Compare each of the seven files with your phone.**

3. Take the key out and lock it away. Only now put `CARRY` in, and copy the three new files to it: `ownrmm-agent.exe.manifest.json`, `SHA256SUMS` and `SHA256SUMS.sig`.

### Check what you signed, and hand it on

On the Mac, beside the files in `own`, with the two lines from [the guide for administrators](deploying.md#check-the-package-first) in a file `ownrmm-keys.txt`:

```bash
ssh-keygen -Y verify -f ownrmm-keys.txt -I ownrmm-release -n ownrmm.v1.release-files -s SHA256SUMS.sig < SHA256SUMS && shasum -a 256 -c SHA256SUMS
```

```text
Good "ownrmm.v1.release-files" signature for ownrmm-release with ED25519 key SHA256:24NXyMOlpisLLYGtSCqoBSHPnPfS+2nmKPgw73zTw44
install-agent.ps1: OK
make-transform.ps1: OK
Msi.cs: OK
ownrmm-agent-x64.msi: OK
ownrmm-agent.exe: OK
ownrmm-cli.exe: OK
write-input.ps1: OK
```

Then the release goes to two places. Neither needs a key, so somebody else can do both once you have said yes:

- **To GitHub,** for new installations: the package, the scripts, `ownrmm-cli.exe`, `SHA256SUMS` and `SHA256SUMS.sig`. Publishing a release is your decision each time.
- **To the server,** for the PCs that have an agent. On its host, with the program and its manifest side by side (Q-176):

  ```bash
  ownrmm-cli release add <the folder that OWNRMM_RELEASE_DIR names> ownrmm-agent.exe
  ```

  The server and this tool take it only if your public key is compiled into them, so both have to be newer than [step 3](#3-put-the-public-halves-into-the-agent). **No PC is offered it by that alone:** a `super_admin` starts a rollout, which begins with the PCs of the ring `canary` ([UP-32](spec/self-update.md#10-what-the-server-does)).

**A signature cannot be called back.** Whoever has the manifest can offer that version to every agent below it for ever. If a release turns out to be bad, the cure is a higher one.

### When the two builds differ

1. **Sign nothing, and do not try until it fits.** Keep both files: the script leaves them in `artifacts/`.
2. Look whether the tools differ. `build.log` has a line `tool` for Rust and, with a SHA-256, for the assembler, the compiler, the linker and each library that is linked in. CI prints the same lines in the job **Agent build (x86_64-pc-windows-msvc, on windows-latest)**. If one is different, Microsoft has repaired its toolset on one side: update the other, and compare again.
3. **If the tools are the same, treat it as an attack** until somebody has found the reason. Look at who could change the CI, the accounts of the project, and the build PC.

## 5. Try the keys, twice a year

At each place, with the offline laptop, both sticks: `release check-key`, as in [step 2](#2-make-the-two-keys). Read the passphrase from the password manager. Then compare it with its paper at the other place, when you are there. Write the date down. If one stick fails, make a new one from the other on the same day.

*What it protects from:* a stick that died in a drawer, and a passphrase that was written down wrongly, are found while the other key still works.

## A key is lost

Nobody has it, and it cannot be used any more: a stick that broke with its copy, a passphrase that is forgotten.

1. **Take the other key.** Every agent trusts it already, so nothing is urgent. The examples lose `A`.
2. Make a new key, `C`, as in [step 2](#2-make-the-two-keys), on two new sticks. It takes the place of `A`.
3. The next release names `B` and `C` in `RELEASE_PUBLIC_KEYS`, and no longer `A`. **Sign it with `B`.** Where the tool asks for a key that this version retires, type the identifier of `A` from your paper. Then every PC that installs it refuses `A` for good, also if somebody finds the stick later ([UP-4](spec/self-update.md#4-what-outlives-a-rollback)).

   ```text
   The version of this program: 1.5.0
   The oldest version that may update straight to it (Enter alone: any):
   The identifier of a release key that this version retires (Enter alone: no more): 4e969552b240e080
   The identifier of a release key that this version retires (Enter alone: no more):
   The release, whole:
     Program     C:\release\1.5.0\ownrmm-agent.exe
     Version     1.5.0
     Built for   x86_64-pc-windows-msvc
     Size        12592640 bytes
     SHA-256     033d3dcbcdb0ba223c5dc664a38e2e8dacbba0cbee65824e69f6bebb4b3c4db1
     Taken by    agents from version 0.0.0 on
     Signed at   2026-12-25 21:13 UTC
     Signed with d23bd75af2d5b1e0
     RETIRES     4e969552b240e080
                 for good, on every PC that installs this
   ...
   ```

   The new tool no longer knows `A`, so it says that beside it. That is right here, and the reason to compare each character: a key that was mistyped retires nothing.

4. **Go on signing with `B` until every PC has that release,** and with `C` only then. A PC that was off, or that went back to its old version, does not know `C` yet. If some have barred this release, [repeat it](#repeat-a-release), also signed with `B` ([UP-31](spec/self-update.md#10-what-the-server-does)).

The tool never lets a key retire itself. So a PC always keeps one that works.

## A key is stolen

Somebody has it, or may have it. **A stick that you cannot find is stolen,** unless you know that it is destroyed.

The thief needs the passphrase too, and then a way to reach the agents: the server, or control of its name and certificate. With all of that, every PC that meets them before your next release is theirs. A second key helps only those that you reach first ([threat model](spec/threat-model.md#6-what-remains), item 9). So be quick, in this order:

1. **Look at the server first:** who can sign in, and whether anything there is not yours. Pause every rollout.
2. Sign and send out a release **with the other key** that retires the stolen one: the last program with a higher version number, and with **only the good key** in `RELEASE_PUBLIC_KEYS`. What has come to `main` since that release is in it too: have it taken out first, or read it. For the comparison you give `--keys` that one identifier. Do not wait for a new key: you make it when this is over, and the next release brings it, as in [A key is lost](#a-key-is-lost). **Take a number far above the last one,** such as 1.20.0 after 1.4.0: the thief can sign high numbers too, and an agent takes only higher ones.
3. Compare the version of every PC in the console with what you released. **A PC with a version that you never signed is lost:** install Windows on it again. Think of it as a PC on which somebody else was `SYSTEM`.
4. **Say it in public the same day,** at GitHub and on the project's site: the identifier of the stolen key, and that nobody trusts a list that it has signed. The thief can sign lists for new installations too, and needs no server for that. The change of step 2 takes its line out of [the guide for administrators](deploying.md#check-the-package-first).
5. Reach the PCs that are off for a long time in another way, before they meet the server again.

## Both keys are gone

- **Lost:** the agents go on working, and never update themselves again. Make two new keys, build a package that trusts them, and install it on every PC with [another management tool or a domain](deploying.md). A package needs no release key.
- **Stolen:** the same, and no PC can be believed any more.

## Repeat a release

A PC that went back from a version refuses it for good, and every lower one too, also if the cause was only that the server was away for a few minutes ([UP-21](spec/self-update.md#8-going-back)). What helps is the same content under a higher number:

1. If a higher release is out **that is signed with a key which those PCs trust**, you need nothing of this: they take that one. If a higher one is out that only the new key signed, they refuse it. Then give this one a number above the highest, and not 1.4.1.
2. Raise `AGENT_VERSION` by one in the last place, 1.4.0 to 1.4.1. The number is in the program, so this is a new build. **What has come to `main` since 1.4.0 is in it too:** read that, or have it taken out first.
3. Sign it as in [step 4](#4-sign-a-release), with a key that those PCs trust. If 1.4.0 brought a new key or retired one, then 1.4.1 does the same and is **not** signed with the new one.

## What the tool asks

| Question of `release sign` | Answer |
| --- | --- |
| The version of this program | What the comparison said. The tool cannot read it from the program. If you type another one, agents refuse the release after they have downloaded it |
| The oldest version that may update straight to it | Enter, unless the notes of this version name one |
| The identifier of a release key that this version retires | Enter, unless [a key is lost](#a-key-is-lost) or [stolen](#a-key-is-stolen) |
