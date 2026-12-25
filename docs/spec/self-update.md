# The agent's own update

How the agent replaces its own program, and how a PC gets back to the old one when the new one does not work. A release is accepted only with the owner's offline signature (D-12). This document says what happens after that.

**Status:** written 2026-12-24 for `P4.5a`. **No agent can update itself yet.** `P4.5b` has built what comes before the swap: the signing (`ownrmm-cli release sign`), the checks, the update record, the download, the self-check and the behaviour on probation. The decisions are in `ownrmm_proto::update`, and the agent's part is in `ownrmm_agent_core::update`. Only a build with the development release key uses it so far, and there an update ends as `failed` with `not_prepared`. `P4.5s` builds the server's part, `P4.5c` the swap on Windows, and `P4.5d` the rollout.

**How to read it.** Every rule has an identifier (`UP-1`, `UP-2`, ...) that never changes and is never reused. A test that proves a rule names it. The step that builds a rule stands in brackets at its end.

**What it rests on.** D-12, D-13 and D-29 in [BUILD.md](../../BUILD.md#settled-decisions); Q-9, Q-16, Q-27, Q-57 and Q-156 in [decisions.md](../decisions.md); TM-14, TM-40, TM-55; PR-97 to PR-103, PR-130, PR-142, PR-151 and PR-209 in [protocol.md](protocol.md#13-updates-and-the-release-manifest); SI-9, SI-10, SI-56, SI-82; PF-9; PK-25 to PK-27 in [installer.md](installer.md).

Contents: [1. In short](#1-in-short) · [2. Words](#2-words) · [3. What a hostile server can gain](#3-what-a-hostile-server-can-gain) · [4. What outlives a rollback](#4-what-outlives-a-rollback) · [5. Before the swap](#5-before-the-swap) · [6. The swap](#6-the-swap) · [7. The probation](#7-the-probation) · [8. Going back](#8-going-back) · [9. After a cut or a crash](#9-after-a-cut-or-a-crash) · [10. What the server does](#10-what-the-server-does) · [11. What Windows says](#11-what-windows-says) · [12. What remains](#12-what-remains) · [13. Which step builds what](#13-which-step-builds-what) · [14. Independent reading](#14-independent-reading)

---

## 1. In short

1. The old agent checks the release, downloads it, tries it out beside itself, and lays two copies of its own program aside.
2. It hands over to a small Windows service of its own, the **recovery service**, which runs from one of those copies. This service stops the agent, exchanges the one program file, and starts the new agent.
3. The new agent has 90 seconds to reach the server and have a heartbeat acknowledged. If it does, the update is finished. If it does not, the recovery service puts the old program back.
4. After a rollback the PC refuses that version and every lower one. A higher release that the owner has signed is what comes next.

**A rollback exchanges one file, the program.** It changes nothing else, so nothing that the PC has learned meanwhile is forgotten.

## 2. Words

- **Predecessor:** the program that runs before the update. **Candidate:** the program of the release.
- **The program's place:** `C:\Program Files\OwnRMM\ownrmm-agent.exe`. The agent's service always starts what is there.
- **The update folder:** `C:\Program Files\OwnRMM Update`, beside the program's folder, because the package empties that one (PK-12). It and every file in it are open to `SYSTEM` and Administrators only, also for reading: a user who can open a file can keep it from being moved (W-2). It is not in `C:\ProgramData`, for the reason of PK-19.
- **Probation:** the time from the first start of the candidate to the end of the update.
- **The bar:** the highest version that this PC has rolled back from (UP-3).
- **Over:** an update is over when its outcome stands in the update record with the identifier of its transaction (UP-24).
- **Awake time:** the clock of `QueryUnbiasedInterruptTime`. Nobody can set it, and it stands still while the PC sleeps (W-9).

## 3. What a hostile server can gain

The server chooses which genuine release it offers, and when (PR-142). It also decides whether a heartbeat is acknowledged, and it can restart a PC (Q-156). It can sign nothing.

| What it does | What it gains | What bounds it |
| --- | --- | --- |
| Offers a file of its own, or changes one | Nothing | The signature, then size and SHA-256 (PR-100, PR-101) |
| Offers an old release | Nothing | A version has to be higher than the installed one and than the bar (UP-3, UP-6) |
| Withholds a release | The PC stays on its version | Nothing on the PC. The console shows versions, and that server can lie. This is "hold back" in the [threat model](threat-model.md#6-what-remains), section 6, item 3 |
| Repeats an offer, or cuts every download off | Traffic | Three downloads in 24 hours, one at a time, 60 minutes for each. A restart of the agent begins a new count (UP-7) |
| Makes swaps fail before the new agent starts, by restarting the PC at the right moment | A minute without an agent each time | Five in a row bar the version (UP-7) |
| Acknowledges the old agent and never the new one, or restarts the PC during the probation | One rollback, a few minutes without a working agent, and a bar on that version | Once for each genuine release above the bar. The same PC never tries a barred version again (UP-3). In effect it is the same as withholding |
| Provokes a rollback to get an older state back | Nothing | Only the program goes back, to the version that ran minutes before. Mode, key list, ledger, retired release keys and the bar stay (UP-1 to UP-5) |
| Acknowledges a candidate that does not work well | A genuine release stays | It is one that the owner signed. The server gets no code of its own in |
| Offers a release that retires a key | What the owner signed | A manifest cannot retire the key that signed it (UP-4) |

**So the harm is delay.** When the server is honest again, one new release with a higher number reaches every PC, whatever was barred before.

## 4. What outlives a rollback

- **UP-1.** *One file goes back.* A rollback exchanges the program and nothing else. No file of the state folder is copied before a swap, and none is put back after it. The job journal, the trust record, the configuration, the identity and the policy stay as the candidate left them. So a job never runs twice, a withdrawn signature stays withdrawn, and the PC stays in signed-script mode or out of it. [`P4.5c`]
- **UP-2.** *Compatible state* means: **both programs can read every file of the state folder as it was when the swap began.** Three things make it true:
  1. The candidate shows before the swap that it reads what is there (UP-9).
  2. While it is on probation it writes every file in the format it found, and adds no member that the predecessor does not know. It moves to a newer format only after the update is over. SI-56 and SI-82 say this for the trust record already. That is not enough for a document inside a file, such as a policy in a newer schema, so **it also stores nothing that the server sends** (UP-19).
  3. What the candidate creates for itself during the probation is a file of a new name, and the predecessor ignores it.

  If the trust record cannot be read after a rollback all the same, SI-9 holds: the PC is in the mode and runs nothing. [`P4.5b`]
- **UP-3.** *The update record* is a file of the state folder, `update-trust.cache`, sealed like the agent's other records. It holds what no rollback may take back:
  - the identifiers of **retired release keys**, which only become more, at most 32. A release that would need a 33rd place is refused as `record_full`; none is ever dropped;
  - **the bar**: the highest version that this PC has rolled back from. It only rises. An offer at or below it is refused as `previously_failed`, also after a restart, an outage and a higher release that is installed. One number is enough, because what replaces a barred release always has a higher number (PR-151);
  - how many swaps in a row have failed, and the highest version among them (UP-7);
  - **the proven version**: the highest version that has had a heartbeat acknowledged on this PC and has run for 60 seconds outside an update, or whose update was finished with `committed` (PK-25);
  - the last outcome, for the report (UP-30), and the identifier of the last transaction that is over. The two are kept apart: an update that failed before `prepared` has no transaction. It replaces the outcome and leaves the transaction, or what an earlier update has left in the update folder would look open again.

  The agent writes it. From the start of the recovery service until the update is over only that service does, so the candidate on probation never writes it. The transaction record holds a copy, from which the service replaces one that was damaged meanwhile.

  *One that cannot be read* outside an update is never replaced by itself: the agent works on and refuses every update as `record_unreadable`. An administrator starts a new one on the PC with `ownrmm-agent updates new-record`. It is a request to the service, as in SI-57. It is refused while an update is not over, and when the record can be read, because nothing lifts a bar (UP-21). The new record takes the running program's version as the proven one, and has no bar. The service empties the update folder with it. **It does not run without a list of the retired release keys (`--retired <identifier>` for each), or the words that there are none (`--none-retired`),** because the predecessor of a rollback may still have a retired key compiled in. It says so and names the owner's guide. A PC without a record has retired and barred nothing. A removal of the agent deletes the record with everything else (PK-21). A new enrollment keeps it. The last outcome is then no longer reported, but its transaction stays known, so that what is left in the update folder does not look like an open update. [`P4.5b`]
- **UP-4.** *Retiring a release key.* The manifest has a member `retired_keys`: a list of at most 8 key identifiers in ascending order, none twice, usually empty (PR-97). The agent that installs the release adds them to its update record **before the swap**, so that the predecessor refuses them too if it comes back. They stay retired whatever becomes of the update. A manifest that names the key it is signed with is refused, by the signing tool and as `retires_signer` by the agent. So at least one key of the predecessor always stays good. That the candidate has one as well is asked by UP-9. A manifest that is signed with a retired key is refused as `retired_key`. [`P4.5b`]
- **UP-5.** *Never back to an agent that does not know the mode* (SI-10, PF-9). The predecessor ran on this PC until the swap, and nobody can join the mode and no first floor can be written during a probation. So it knows whatever the PC holds. For the candidate, UP-9 asks. [`P4.5b`]

## 5. Before the swap

- **UP-6.** *What is checked,* in this order, before anything is downloaded. The first that fails is the reason in `update.status`:

  | Check | Reason |
  | --- | --- |
  | The update record can be read | `record_unreadable` |
  | No other update is under way | `busy` |
  | The envelope, its key and its signature | PR-24: `signature`, `untrusted_key`; and `retired_key`, for a key that is compiled in and retired |
  | The manifest: PR-100 in its order, then UP-4 | `malformed`, `format`, `target_triple`, `not_newer`, `min_version`, `size_bytes`, `retires_signer` |
  | The version is above the bar | `previously_failed` |
  | There is room in the update record for the keys it retires | `record_full` |
  | The limit of UP-7 | `too_often` |
  | Room on the drive for the candidate, two copies of the predecessor, and 64 MiB more | `disk_full` |

  Before the signature is good, the report names the version `0.0.0`, because nothing in the payload is trusted then. A retired key is not even tried, so its manifest is reported in the same way. Whether the connection is metered is not asked: a release goes over every one, so that it arrives on time (Q-170). "Installed" is the version of the program that runs, never a value from a file. [`P4.5b`]
- **UP-7.** *Limits.* A whole download may take 60 minutes, beside the 60 seconds of silence of PR-131, and three may begin in 24 hours of awake time. The agent counts those in memory. What was fetched is deleted when it is cut off or does not match. **Swaps are counted on the disk:** each one that got as far as `prepared` and ended as `failed`, but for `superseded`, adds one, and an installed release sets the count to 0. The fifth raises the bar to the highest version among them, and the count begins again. So a swap that never succeeds is not repeated for ever either, whoever is at fault. [`P4.5b`]
- **UP-8.** *The file.* The candidate is written into the update folder under a fixed name, flushed, closed, and then read again for its size and SHA-256. From that check until the rename it stays where only `SYSTEM` and Administrators can reach it, and it is checked again directly before the rename (TM-40, UP-14). [`P4.5b`, `P4.5c`]
- **UP-9.** *The self-check.* The predecessor starts the candidate once from the update folder, with fixed arguments and nothing from the server in them. The candidate opens the files of the state folder for reading only, each for a moment, and shares them fully. Windows still replaces no file while it is being read (W-2), so the agent that writes one tries again for a tenth of a second. The candidate reads one again that changed under it. The command is `ownrmm-agent update-check --state-dir <folder>`. It connects to nothing, changes nothing, and answers within 30 seconds with its version, its target, the names of what it knows, the names of the files that it cannot read, and the identifiers of its release keys. An answer that the agent comes to only after the 30 seconds, because it was trying to connect, does not count: it asks again at the next quiet moment. A policy in a schema that it does not enforce is one that it cannot read (UP-2). It has to
  1. be the version and the target of the manifest;
  2. be able to read every state file that is there, but for one that the predecessor cannot read either: that is no fault of the candidate, which may be what repairs it. The identity, the configuration and the device key are never excused: a predecessor that runs goes on without them only until its next start, and neither program could connect after a swap. The local log names each file that a candidate cannot read;
  3. know signed-script mode if there is a trust record or a trust text in the configuration, and the protection floor if the PC has one;
  4. trust at least one release key that neither this PC nor this release has retired. A program that was built without the owner's keys would work well and never take an update again, and no canary would show it.

  Otherwise the update ends as `failed` with `self_check`, and the old agent has never stopped. The version is not barred, because it never took over; UP-7 limits the repeats. This catches a build that does not start on this PC at all, or that a security product blocks, without a minute of outage. It is no way round the mode: only a program with the owner's signature is started. [`P4.5b`, `P4.5c`]
- **UP-10.** *Two copies of the predecessor.* The agent copies its own program twice into the update folder: one that the recovery service runs from, and one that lies ready to be moved back. Both are flushed and have to match the SHA-256 that the agent took of its program when it started. With the second copy in place, the first try to go back needs no space on the drive and no copying. If that copy is damaged or used up, the program of the recovery service is a copy as well: the service copies itself, checks the result and moves that. [`P4.5c`]
- **UP-11.** *The recovery service* is a Windows service of its own, `OwnRMMRecovery`. It runs as `LocalSystem` and starts with Windows. When it crashes, Windows starts it again after 1, 5 and then always 10 seconds. Its registered command line names the transaction, the version of the candidate and the SHA-256 of both programs, so it knows what to do also when the transaction record is unreadable. Only `SYSTEM` and Administrators have any right to it, or a user could keep its entry from being deleted (W-7). It has no network, opens no port and takes nothing from the server. Every wait in it for something else has an end, but for the two of UP-20, in which it keeps trying. It exists only during an update: an entry that belongs to no open transaction is removed when the agent starts, and before a new one is made. If it cannot be removed, the update ends as `not_prepared`. [`P4.5c`]
- **UP-12.** *The order of preparing.*
  1. The download and its check (UP-8), then the two copies (UP-10).
  2. The wait for a quiet moment (UP-13). From here on the agent accepts and starts no job, and nobody can join the mode. A policy that comes from the self-check on waits, unanswered, as in UP-19: the candidate has said that it can read what is there.
  3. The self-check (UP-9). After it the conditions of UP-13 have to hold once more, but for the 10 seconds: the connection is alive (PR-62), and the server has acknowledged a heartbeat of this connection at some time. If they do not, the agent takes jobs again and goes back to item 2, within the same 6 hours.
  4. The retired keys go into the update record (UP-4), and the boot mark is made (UP-16).
  5. The **transaction record** is written with the state `prepared`. It is one file in the update folder, at most 16 KiB, sealed and replaced as a whole. It holds an identifier, the state, both versions with their SHA-256 and sizes, the process of the agent that wrote it and when, in awake time, a copy of the update record, and later the begin of the probation, the candidate's process, and the outcome that a rollback will have. A file of 1 MiB beside it keeps space free: whoever finds the disk full deletes that first and tries again.
  6. The recovery service is registered, record and registration are flushed to the disk, and the service is started.

  **The transaction record is there before the service is registered, and until after it is deleted.** The agent writes it until it has started the service; from then on only the service does. [`P4.5c`]
- **UP-13.** *A quiet moment.* All of these at once:
  - no job runs or has an attempt, no terminal and no notice to a user is open, and the agent is not installing Windows updates or about to restart the PC (PR-130, RT-38, WU-39, WU-84: the notice runs the same program file);
  - Windows Installer is not at work (W-8);
  - **the server acknowledged a heartbeat of this connection within the last 10 seconds.** That is just what the candidate will have to achieve. It narrows Q-57's window, and a server that acknowledges nothing never gets a PC to stop its agent.

  The agent waits for such a moment for up to 6 hours after the download and then gives up with `never_idle`. [`P4.5b`, `P4.5c`]

## 6. The swap

- **UP-14.** *Who does it.* The recovery service alone, from its own copy. It first checks itself, the second copy and the candidate against the SHA-256 of its command line. If one is wrong, nothing is swapped, and the update ends as `failed` with `not_prepared`. What to make of the program in place is UP-25's to say. It begins the swap only within 60 seconds after `prepared` was written, and only while the agent's process that wrote it still runs and Windows Installer is not at work. Otherwise the update ends as `failed` with `interrupted`. [`P4.5c`]
- **UP-15.** *The states.* Each is on the disk before what it announces begins:

  | State | Written before | What it means |
  | --- | --- | --- |
  | `prepared` | the recovery service exists | Everything lies ready. The old agent runs |
  | `swapping` | the old agent is told to stop | The candidate may be in place. The recovery service has not started it |
  | `probation` | the candidate is started | The 90 seconds run. Once the candidate has started, its process is added to the record |
  | `restoring` | the candidate is stopped, or a cut is repaired | The bar is written already, if this rollback bars (UP-21, UP-25). The predecessor goes back |
  | `restored` | the predecessor is started | The predecessor is in place and has been checked |
  | `committed` | anything is deleted | The candidate is the agent now |
  | `quarantined` | the agent's service is disabled | No program that can be trusted is in place (UP-23) |

  The exchange itself is **one rename** of the candidate onto the program's place, inside one volume, replacing what is there. After it the file in place is read and checked again, and gets the access list that the program has.
  - *The old agent has 60 seconds to stop.* A stop that was sent cannot be taken back. So after that time the service ends its process, starts the old agent again and ends the update as `failed` with `stop_timeout`.
  - *Windows refuses the rename,* because another program has the file open: it is tried again for 20 seconds. Then the old agent is started again, with `swap_denied`.
  - *A state cannot be written,* also not with the space of UP-12: without `swapping` the agent is not stopped, and without `probation` the candidate is not started and the predecessor goes back. Both end as `failed` with `disk_full`.

  In none of these cases has the candidate run, so nothing is barred. **The service never ends an update before it has seen the agent's service run for 2 seconds,** or has tried for 2 minutes to start it. [`P4.5c`]
- **UP-16.** *The same boot.* Before it writes `prepared`, the agent creates a volatile registry key named after the transaction. Windows keeps it in memory only (W-10). If the key is missing, the PC has restarted since. If awake time is lower than what the record says, it counts as a restart as well. **The key is also the recovery service's sign of life:** its working loop writes awake time there every 30 seconds, which needs no room on the disk. That the key is gone after an ordinary restart, and what a shutdown with fast startup does to it and to the services (W-11), is for the lab. [`P4.5c`]

## 7. The probation

- **UP-17.** *The health deadline is 90 seconds* (90,000 ms) of awake time. It begins directly before the recovery service asks Windows to start the candidate. It is a constant: no policy, frame or file changes it. There is one deadline for each update. A recovery service that Windows restarted goes on with the old one, and after a restart of the PC there is none left (UP-22). If the deadline passed while the service was away, the time in the health mark counts. [`P4.5c`]
- **UP-18.** *What healthy means.* All of these:
  1. The candidate has authenticated, sent `hello` and its first heartbeat (PR-59), and received the `heartbeat.ack` for it **before the deadline**. It then writes the **health mark**: a small file in the update folder with the transaction's identifier, its process, how far it came and when, in awake time. If it cannot write it, it tries every second.
  2. Windows says that the agent's service runs with the process of the transaction record, identified by its number and its creation time.
  3. That process has run for at least 30 seconds.
  4. The file in place is the candidate, by SHA-256.

  Then the service writes `committed`. If it cannot, it tries until the deadline and then goes back. It never asks the candidate whether to go back, and never needs its help for it. **A candidate whose process ends before `committed` has failed at that moment;** nobody waits for the 90 seconds. The same holds if a restarted recovery service finds no process in the record, or another one running. [`P4.5c`]
- **UP-19.** *How a candidate behaves on probation.*
  - It waits 2 to 10 seconds between attempts to connect, in place of PR-104, and gives each step of PR-131 15 seconds, in place of 30. A wait that the server states still holds. No delay of the restart throttle applies.
  - It accepts no job (`busy`), starts none that waits, opens no terminal, and refuses an update (`busy`). It installs no Windows update, does not restart the PC, neither by policy nor because an operator asks, and carries out no removal that the console asked for. Each of these waits until the update is over. **Two states end this earlier.** Once the record says `committed`, the candidate takes jobs, terminals, restarts and removals: it stays, and a job may be what makes room on a full disk. Once it says `restoring`, it restarts the PC if an operator asks: the bar is written already, and the restart is the cure for a file that somebody holds open (UP-20).
  - **What the server sends to be stored it keeps in memory and does not answer:** a policy, a list of keys and a trust change, of each the newest. It takes them when the update is over, and drops them when the connection ends. The server sends them again on the next one, because nothing was acknowledged. A withdrawal it refuses with `on_probation`, which PR-208 sends again. No script runs meanwhile that it could have stopped.

    **Once the record says `committed`, scripts run again, so what stops them counts again:** the list of keys, a trust change and the withdrawal of a single script are taken from then on. None of them needs a newer format of the trust record. A policy still waits, and so does the withdrawal of a rule, because no rule runs yet.
  - It enforces the policy that it found.
  - It runs no rule (SI-82), nobody joins the mode, and no first floor is written (SI-10, PF-9).

  It is on probation from its start until the update is over, and writes newer formats only then. The recovery service wakes it then, and it also looks every 10 seconds. [`P4.5b`]

## 8. Going back

- **UP-20.** *The order.*
  1. The bar goes into the update record, then `restoring` with the outcome to come into the transaction record.
  2. The candidate is stopped, and its process is ended if it still runs after 30 seconds.
  3. The second copy is moved onto the program's place, checked, and given the program's access list. `restored` is written.
  4. The predecessor is started, and the update is ended (UP-24).

  **If a record cannot be written, the predecessor is put back and started all the same,** and the service tries to write every 10 seconds.

  *If Windows refuses to move the file,* the service tries again every second for 20 seconds. Any user of the PC can cause that, since the program in place may be read by everybody. **So if the candidate is in place and matches, it is started again and works as on probation,** and every 5 minutes the service stops it for a new try of 5 seconds. The PC is then not without an agent, but it takes no work, and perhaps has no connection. A restart of the PC ends this: the recovery service moves the file before anybody has signed in. If anything else is in place, it goes on trying every 10 seconds. A crash of the candidate can make Windows start it once more in between; each try stops it first. [`P4.5c`]
- **UP-21.** *What bars a version, and what lifts it.*
  1. **Every rollback bars, whatever the reason,** also one in which the server could not be reached at all, and one after a restart of the PC. The PC cannot tell an outage from a release that breaks its own connection, and that release would imitate the outage (Q-57). It does not try, so a broken release is tried once.
  2. **Nothing but a higher number helps.** No time, restart, reconnection, repeated offer or word of the server lifts the bar. A higher release only has to pass UP-6. It replaces the barred one also when an outage was the reason.
  3. *So an outage does not bar good code for good.* The owner builds the same source under the next version number and signs that. It costs one signature, and only the PCs that were caught need it: everybody else has the first one already. Until then those PCs run the version they had.
  4. An update that ended before the candidate could have been started bars nothing, but for the fifth in a row (UP-7): `failed` and not `rolled_back`.
  5. The bar is about offers from the server. An administrator who installs that version's package on the PC may do so (PK-25). [`P4.5b`]
- **UP-22.** *After a restart of the PC in the middle of a probation* the predecessor goes back, with the reason `restarted`, whatever the health mark says. The clock of the deadline has started again, and PR-151 wants no second chance on uncertainty. A PC that only sleeps keeps its deadline and the time that is left. [`P4.5c`]
- **UP-23.** *When no copy can be trusted.* The recovery service puts nothing in place that does not match its SHA-256, and starts nothing else.
  - If no copy of the predecessor is good, its own program included, and the candidate is in place and matches, **the candidate stays.** It is a release that the owner signed, and an agent that may connect later is better than none. The outcome is `installed` with the reason `no_predecessor`. It becomes the proven version only as any other does (UP-3), and a bar that is written already stays.
  - If the program in place does not match either, that is **quarantine**: the agent's service is stopped and disabled, so that Windows does not start that file at the next boot either. The Windows event log says so, and the package has to be installed again, which enables the service (PK-26). The recovery service stays and looks again at every start. [`P4.5c`]
- **UP-24.** *Ending an update.* When the agent's service is enabled and runs (UP-15) and the file in place has the program's access list, the recovery service writes the outcome with the transaction's identifier into the update record, wakes the agent, deletes its own registration, flushes, and ends. While Windows Installer is at work it waits with that, within the 10 minutes of UP-25. If the outcome cannot be written, it tries every 10 seconds and keeps its registration. **With that outcome the update is over,** for the candidate, the predecessor and the report. What is left in the update folder is rubbish: the agent deletes it, the transaction record last, and tries again every hour.

  *A predecessor that starts beside an update that is not over* works as always, jobs included, and refuses only updates, as `busy`.

  *Nobody waits for ever.* If there has been no sign of life of the recovery service (UP-16) for 10 minutes of awake time, and the agent itself has run for as long, the agent takes that service for dead. It ends its process and does the first of these that fits:
  - The candidate, if the state is `committed`, or if it is `probation` of the same boot and the acknowledgment came before the deadline: it writes the outcome `installed`.
  - The candidate otherwise: it registers the recovery service once more from the second copy, with the state `restoring`, if that copy is good. If not, it stays, as in UP-23.
  - The predecessor: it writes the outcome and the bar as UP-25 has them for the state, and for `prepared` `failed` with `interrupted`.
  - Any other program: it ends the update as `superseded`.

  Whoever takes over writes the outcome first, trying every 10 seconds, may replace a damaged update record from the copy, and only then removes the registration. [`P4.5c`]

## 9. After a cut or a crash

- **UP-25.** *The program in place decides, not the state alone.* When the recovery service starts, it reads the record, the boot (UP-16), and the SHA-256 of the program in place. It does not assume that a rename survived a power cut whole: Microsoft does not say so (W-3). The file can be the predecessor, the candidate, something else, or gone. Before the table:
  - An outcome with this transaction's identifier is in the update record already: it deletes its registration and ends.
  - The agent's service no longer exists: the agent was removed. It does the same.
  - **Windows Installer is at work, and the agent's program or its process is not as the service left it:** a package of ours may be exchanging it. Windows may also have left an exchange for the next restart (PK-18, item 3), which the service has to drop before it puts a program in place. The service moves nothing until the installer is done, and then looks again from the beginning. It waits like this for **10 minutes in all, once for each update**; after them it goes on. If a package of ours is at work even then, its own check finds another program than it installed and it takes itself back (PK-12). An installation that has not touched the agent holds nothing up. This holds during the swap, the probation and a rollback as well.
  - **The package has left its note for this transaction** (PK-26), the program in place is the one the note names, and Windows Installer is done: the update ends as `failed` with `superseded`, and the package's program stays. Before the installer is done the note means nothing, because the installation can still fail.

  Then the one row that fits:

  | State found | Boot | Program in place | What it does | Bars |
  | --- | --- | --- | --- | --- |
  | `prepared` | the same | predecessor | goes on with the swap (UP-14) | |
  | `prepared` | another | predecessor | ends it: `failed`, `interrupted` | no |
  | `swapping` | any | predecessor | ends it: `failed`, `interrupted` | no |
  | `prepared`, `swapping` | any | candidate | puts the predecessor back: Windows may have started the candidate | yes |
  | `prepared`, `swapping` | any | something else, or nothing | puts the predecessor back: `failed`, `interrupted` | no |
  | `probation` | the same | candidate | goes on watching, with the same deadline (UP-18) | |
  | `probation` | any | predecessor | ends it: `rolled_back` | yes |
  | `probation` | the same | something else, or nothing | puts the predecessor back | yes |
  | `probation` | another | anything but the predecessor | puts the predecessor back | yes |
  | `restoring`, `restored`, `quarantined` | any | predecessor | ends it, with the recorded outcome | as recorded |
  | `restoring`, `restored`, `quarantined` | any | anything else | puts the predecessor back, with the recorded outcome | as recorded |
  | `committed` | any | candidate | ends it: `installed` | no |
  | `committed` | any | predecessor | ends it: `failed`, `interrupted` | no |
  | `committed` | any | something else, or nothing | puts the predecessor back: `failed`, `interrupted` | no |
  | unreadable, or gone | any | predecessor | ends it: `rolled_back`, `record_unreadable` | yes |
  | unreadable, or gone | any | anything else | puts the predecessor back | yes |

  "Puts the predecessor back" is UP-20. Where no copy of the predecessor is good, it is UP-23. Ending an update also gives the program in place its access list, which a cut can have prevented. The table, with the reason of each row, is `fixtures/update/recovery.json`. The code of `P4.5b` is held against every line of it. [`P4.5b`, `P4.5c`]
- **UP-26.** *Both services start with Windows, in no fixed order.* So for a moment after a boot the candidate can run although it will be replaced. **Whoever may be the candidate behaves like one:** an agent that finds the recovery service registered or a transaction record, and no outcome for it, is on probation (UP-19), unless its own SHA-256 is that of the predecessor in the service's command line or in the record. [`P4.5b`, `P4.5c`]

## 10. What the server does

- **UP-27.** *It never offers a version again to a device that rolled back from it,* nor a lower one. Not after a reconnection, not after a restart or a restore, not to see whether the connection is good again, and not because an operator asks: there is no "try again" button. The console names the version, the reason and the cure, which is a higher release. The PC would refuse it anyway (UP-3); the rule keeps the honest server from asking. [`P4.5s`, `P4.5d`]
- **UP-28.** *After `failed`* it offers the same version again after 24 hours at the earliest, and twice at most. Then the device waits for a person, or for a higher release. `failed`, `rolled_back` and silence each block the next ring. "Without sending a failed version out again" in `P4.5d` means a version that was rolled back. [`P4.5d`]
- **UP-29.** *Fifty at once.* Over the whole instance at most 50 devices are between an offer and its outcome. A place is free again with the outcome, or 8 hours after the offer, which is longer than an update can take; a device that has said nothing by then counts as missing and blocks the ring. The server offers nothing in the first 5 minutes after it started.

  *How often an outage meets a probation* (Q-57 left this to be measured). A simulation, not a measurement: 50 places that all keep updating, 10 to 120 seconds for a download, 1 to 20 seconds for the old agent to stop, waits as in UP-19, 400 runs for each length. An outage of up to 60 seconds bars no PC, whether attempts are refused at once or hang for 15 seconds each. One of 90 seconds bars 3 to 5 on average, and one of 2 minutes or longer about 8, at most 17 in any run. PCs that sleep are not in it. So an ordinary restart of the server bars nobody, and a real outage costs a higher release for a handful of PCs. `P4.5d` compares this with the lab. [`P4.5d`]
- **UP-30.** *The outcome is reported at once and after every `hello`.* `update.status` has no acknowledgment. So the agent sends its last outcome (`installed`, `failed` or `rolled_back`, with version and reason) as soon as the update is over, if it is connected, and again on each connection, after its first `hello`, for as long as it is the last, and the server stores the same one twice without harm. A server that was restored from a backup learns it again in this way. `installed` alone proves nothing to a ring: the version in the `hello` of that connection has to agree. [`P4.5b`, `P4.5s`]
- **UP-31.** *A release that carries a new key.* PR-151 asks for a release that brings the new key before one that only the new key signs. A PC that barred the first can never take it. So the first has to be repeated for those PCs under a higher number, signed with a key that they hold and have not retired. The owner leaves room for it below the next version, and `docs/release-signing.md` says so (`P4.5`). [`P4.5`]

## 11. What Windows says

Read on 2026-12-24 on learn.microsoft.com. The date in brackets is the page's own. What a page does not say is not assumed: it is left to the lab.

| | What the page says | What follows here |
| --- | --- | --- |
| W-1 | [DeleteFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-deletefilew) (2023-12-15): deleting fails while the file is open elsewhere as normal I/O or memory-mapped, unless those handles share deletion. A deletion takes effect when the last handle is closed | No program is deleted or replaced while it runs. The service is stopped and its process has ended first |
| W-2 | [CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew) (2022-08-16): `FILE_SHARE_DELETE` allows both deleting and renaming to others | A scanner that opens the program without it blocks the rename: UP-15, UP-20. **Seen in the lab on 2026-12-24 (`P4.5b`, Windows 11 26H2 and Windows 10 21H2):** with it, too. `MoveFileExW` replaces no file that another handle has open, whatever that handle shares |
| W-3 | [MoveFileExW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw) (2018-12-05): with `MOVEFILE_REPLACE_EXISTING` it replaces an existing file, and with `MOVEFILE_WRITE_THROUGH` it does not return until the file has moved on the disk. **It promises nothing about a power cut in the middle.** [ReplaceFileW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-replacefilew) (2018-12-05) names errors after which the old file no longer exists under its name, and does not support write-through | `MoveFileExW` with both flags, and UP-25, which works from what is there |
| W-4 | [File Caching](https://learn.microsoft.com/en-us/windows/win32/fileio/file-caching) (2018-05-31) and [FlushFileBuffers](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers) (2018-12-05): written data can be lost in a power cut until it is flushed, and metadata is always cached | Every program and record is flushed before a state that relies on it is written |
| W-5 | [SERVICE_FAILURE_ACTIONS](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_failure_actionsw) (2018-12-05): a service has failed when it ends without reporting `SERVICE_STOPPED`. [The flag](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_failure_actions_flag) (2018-12-05) for other failures takes effect **at the next start of the system** | The recovery service exists for minutes, so it cannot rely on the flag. When it cannot go on, it ends without reporting that it stopped |
| W-6 | [CreateServiceW](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew) (2018-12-05): a path with spaces is quoted, and can carry arguments for an auto-start service. [Automatically starting services](https://learn.microsoft.com/en-us/windows/win32/services/automatically-starting-services) (2018-05-31): Windows starts them all at boot, ordered by group, tag and dependency | UP-11, UP-26. The hashes on the command line lie where only administrators write |
| W-7 | [DeleteService](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-deleteservice) (2018-12-05): the entry goes when every handle is closed and the service does not run. [RegFlushKey](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regflushkey) (2018-12-05): registry changes are otherwise written at intervals | UP-11, UP-24. The registration is flushed before the swap (UP-12), and so is its removal |
| W-8 | [_MSIExecute mutex](https://learn.microsoft.com/en-us/windows/win32/msi/-msiexecute-mutex) (2018-05-31): set only while an installation's execute sequence is processed | UP-13, UP-14, UP-25. The page does not give the full name of the object. It also names `QueryServiceStatusEx` as a way to ask whether the installer's service is busy |
| W-9 | [QueryUnbiasedInterruptTime](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryunbiasedinterrupttime) (2024-09-26): begins at zero at the start of the system, leaves out sleep and hibernation, and neither users nor the time service can adjust it | UP-7, UP-17 |
| W-10 | [RegCreateKeyExW](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regcreatekeyexw) (2018-12-05): a volatile key lives in memory. Under `HKEY_LOCAL_MACHINE` it goes only with a full shutdown, and a fast-startup shutdown is the default when a user shuts down | UP-16 |
| W-11 | [Fast startup](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/distinguishing-fast-startup-from-wake-from-hibernation) (2025-02-21): applications are closed and users logged off, the system session is running, and the kernel's memory image is saved and loaded again | UP-16. What a service sees of it is for the lab |
| W-12 | [Rollback Installation](https://learn.microsoft.com/en-us/windows/win32/msi/rollback-installation) (2018-05-31): Windows Installer keeps a copy of every file it deletes until the installation is complete. [REINSTALLMODE](https://learn.microsoft.com/en-us/windows/win32/msi/reinstallmode) (2018-05-31): `a` writes every file whatever its version | PK-25: a repair with an old package would put its old program back |

*For the lab* (`P4.5c`):
- Whether the rename onto a program whose process has just ended works at once, and how long a scanner holds it. Whether a rename with POSIX semantics ([FILE_RENAME_INFORMATION](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information), 2021-11-22: it allows replacing a file with open handles) gets past a handle that does not share deletion. If it does, UP-15 and UP-20 use it.
- What is in place after a power cut during the rename, and which access list a renamed file has.
- Whether a security product blocks a program in the update folder.
- The name and access of the installer's mutex.
- A restart, a full shutdown, one with fast startup, sleep and Modern Standby during a probation: the volatile key, awake time and both services.
- What Windows does with a start request while the service is still stopping.
- Whether Windows Installer puts back the program that was on the disk, and not the one it installed. Whether its action for services sets the start type of one that exists and is disabled.

## 12. What remains

- **Whoever controls the server can keep a PC on its version,** by withholding or by provoking one rollback for each release. The owner sees it only at the PC, because that server can lie to the console.
- **For a few minutes a PC has no working agent:** up to 60 seconds to stop, 20 for the rename, 90 of probation, 30 and 20 to go back, and once up to 10 minutes more if the agent stopped while Windows Installer was at work. Windows keeps the protection that was set. Nothing enforces it meanwhile.
- **Any user of the PC can stop an update,** by holding the program's file open or by unplugging the network. They can so keep the PC on its version, or have a good release barred there. They gain no right by it. If they do both, the new agent runs and enforces the policy it found, but the PC takes no work until they let go of the file, sign out, or the PC restarts. An operator can restart it from the console if it is connected (UP-19).
- **A release that connects and is broken otherwise stays.** The probation shows that a PC can still be reached, which is what the next update needs. Canary PCs and the rings are there for the rest (Q-16).
- **Programs that nobody can start.** If the recovery service's copy and the program in place are both damaged by the same cut, nothing starts, and the package has to be installed by hand.
- **A PC that is restarted within its 90 seconds, by anybody, bars that release** and waits for the next one. So does one on which our package is started then, even if it is refused, because Windows Installer stops the agent first. A PC that falls asleep keeps its deadline and has only what is left of it to reconnect.
- **Whoever holds a release key and the server has every PC** ([threat model](threat-model.md#6-what-remains), section 6, item 9). They can also retire the owner's other key.
- **A PC that is put back to an earlier state** forgets its bar and its retired keys with everything else.
- An administrator of the PC can change all of this. They are not kept out.

## 13. Which step builds what

| Step | Rules | What it takes from here |
| --- | --- | --- |
| `P4.5b` (built) | UP-2 to UP-9, UP-13, UP-19, UP-21, UP-26, UP-30, PR-209, the table of UP-25 as a pure function | The update record, the checks in their order, the self-check's answer, the flag for the probation. Three hostile tests: a barred version that is offered again, a manifest that retires its own signer, and one signed with a retired key after a rollback |
| `P4.5s` | UP-27, UP-30, PR-101, PR-209 | The release's bytes by their hash, the feature, and the stored outcome |
| `P4.5c` | UP-1, UP-8 to UP-18, UP-20, UP-22 to UP-26, PK-25 to PK-27 | The recovery service, the swap, a cut at each line of UP-15 and UP-25, and the lab questions of section 11 |
| `P4.5d` | UP-27 to UP-29 | Which device is offered what, and when |
| `P4.5` | UP-4, UP-31 | The guide for the owner, and the retirement of one of the two keys |

## 14. Independent reading

On 2026-12-24 a reader who had not written any of it read the rules, the fixtures, the neighbouring specs, the agent's code and the Microsoft pages of section 11, with a list of cases and without the author's reasons (Q-87). The same reader then read the corrections.

- *First reading:* 3 critical, 17 major, 16 minor. All were taken up, most as corrections and some as limits in section 12.
  - *Critical:* a user who holds the program's file open could have left a PC without an agent (UP-20, and the update folder that users cannot open). An old agent that needed more than 60 seconds to stop would have ended up stopped, with nobody to start it (UP-15). The package empties the program's folder, and with it would have deleted the way back and its own note, after which a good installation ended in quarantine (section 2, PK-26).
  - *Major,* among others: the boot mark was made too late, so that no update would ever have begun (UP-16). A success was reported only at the next connection (UP-30). Nothing said when an update is over (UP-24). A policy in a newer schema could have been unreadable after a rollback (UP-19). Failed swaps had no limit, because the update itself reset the count (UP-7). The candidate's process was not recorded (UP-18). A fresh update record forgot the retired keys (UP-3).
- *Second reading, of the corrections:* nothing critical, 6 major, 7 minor, all taken up. *Major:* the package's note counted before the installation had succeeded, and the wait for Windows Installer had no end (UP-25). The check of the heartbeat after the self-check hardly ever fitted (UP-12). A full disk after `committed` kept a healthy agent from the job that would have made room (UP-19). An operator could not restart a PC on which a user held the file (UP-19). A disabled service stood in the way of the package that cures quarantine (PK-26). **These last corrections were not read again.**

On the same day a reader who had not written any of it read what `P4.5b` built, against these rules (Q-87). *Nothing critical, 6 major, 11 minor*, and 8 tests that promised more than they proved. The reader found no way in which a server without a release key gets a file kept or started that was not signed. All major findings were taken up:

- Once the record said `committed`, a script ran although its signature had just been taken back (UP-19).
- The check for the development release key passed a program in which only a deeper crate had the feature (PR-98).
- After a new enrollment the outcome of the old identity was reported in the name of the new one (UP-3).
- Nothing asked whether a candidate could itself be updated later (UP-9).
- The self-check held the policy's file in a way that could stop the running agent from storing a new one (UP-9).
- A test had come to fail.

The same reader then read the corrections: *1 major, 4 minor*, all taken up. *Major:* a file that the predecessor could not read either was excused also where no program can connect without it, such as the identity (UP-9). **This last correction was tested and not read again.**

The swap, the recovery and what section 11 leaves to the lab have not run on Windows. `P4.5c` proves them.

