# Signed intent

How a PC knows that an operator, and not the server, wants a script to run on it. This is the format and the checks behind signed-script mode (D-13), and the first half of "hacked server, safe fleet" (D-29).

**Status:** written 2026-12-23 for `P4.6a`, before any of the mode exists. The types, the encoding, the checks and the test vectors are in `ownrmm_proto::intent`. **Nothing uses them yet, and no PC is protected by them today.** `P4.6s` builds the tool that signs, `P4.6b` the trust on the PC, `P4.6c` the check before a script starts, `P4.6d` schedules, and `P4.6` proves it all against a hostile server. [Section 11](#11-what-each-later-step-takes-from-here) says which rule belongs to which step.

**How to read it.** Every rule has an identifier (`SI-1`, `SI-2`, ...) that never changes and is never reused. A withdrawn rule keeps its number with the word *withdrawn*. A test that proves a rule names it.

**What it rests on.** D-7, D-11 to D-14 and D-29 in [BUILD.md](../../BUILD.md#settled-decisions); Q-10, Q-29, Q-39 and Q-131 to Q-135 in [decisions.md](../decisions.md); PR-9 to PR-26, PR-53, PR-70 to PR-84, PR-132, PR-135 to PR-157 in [protocol.md](protocol.md); TM-14, TM-17, TM-18, TM-50, TM-52, TM-53 in [threat-model.md](threat-model.md).

Contents: [1. The attacker](#1-the-attacker) · [2. Words](#2-words) · [3. Trust on the PC](#3-trust-on-the-pc) · [4. The key list](#4-the-key-list) · [5. What an operator signs](#5-what-an-operator-signs) · [6. Time](#6-time) · [7. Used once](#7-used-once) · [8. The check](#8-the-check) · [9. Every way to run code](#9-every-way-to-run-code) · [10. Tenants and PCs outside the mode](#10-tenants-and-pcs-outside-the-mode) · [11. What each later step takes](#11-what-each-later-step-takes-from-here) · [12. Replay, case by case](#12-replay-case-by-case) · [13. What remains](#13-what-remains) · [14. Independent reading](#14-independent-reading)

---

## 1. The attacker

- **SI-1.** *Who these rules are for.* The attacker holds the server: its process, its database with every backup, its keys, both hostnames, and every frame type. They can lie about the time, forget, repeat, reorder, hold back and invent. They hold every statement an operator ever signed. They do not hold an operator's signing key, a tenant root key, the PC where the tool runs, or `SYSTEM` on the managed PC. Every rule below has to hold against that attacker, on the PC alone, with nobody watching.
- **SI-2.** *What a signature cannot do.* It cannot make the server deliver something. The server can always hold back a script, a key list or a withdrawal, stop a running script, and lie to the console about what happened. Where a rule depends on something arriving, it also says what bounds the harm when it does not.
- **SI-3.** *When unsure, refuse.* A missing key list, a record that cannot be read, a member nobody knows, a time that cannot be judged: each refuses the script. None of them turns the mode off.

## 2. Words

| Word | Meaning |
| --- | --- |
| **the mode** | signed-script mode (D-13). A PC is in it or not; what the server records about a tenant is a wish, not a fact about a PC |
| **tenant root key** | an Ed25519 key kept offline by the tenant (Q-10). It signs key lists and trust changes, and never a script |
| **operator key** | an Ed25519 key made on an operator's own PC and never uploaded (Q-10). It signs statements about scripts |
| **anchor** | what a PC trusts: one tenant and one root public key, put there on the PC itself |
| **key list** | the operator keys a tenant trusts, signed by the root key |
| **statement** | one signed payload: a script to run, a withdrawal, or a trust change |
| **ledger** | the PC's own record of the statements it has used |
| **signed floor** | the earliest that the time can be, worked out from signed times only |

## 3. Trust on the PC

- **SI-4.** *The anchor.* An anchor is a tenant's identifier, the 32 bytes of that tenant's root public key, and the lowest serial of a key list that the PC may accept (SI-11). One tenant has one root key, and one root key serves one tenant. A PC is in the mode from the moment it is given an anchor, and until one of the two things of SI-7 takes it out.
- **SI-5.** *Joining is done on the PC.* An anchor is given only by something done on the machine itself by an administrator: the install, or later the agent's own local command (`P4.6b`). No frame and no policy gives one. An upgrade, a repair or a second install that does not name an anchor leaves the one that is there. Joining needs no restart of the agent.
  - *The mark.* When a PC that is already enrolled joins, joins again, or starts a new record (SI-9), it may have run scripts that no ledger remembers. So it refuses from then on every script and every trust change signed at or before the **mark**: 20 minutes after that moment by its own wall clock. Ten of them are for a signer whose clock is ahead (SI-25), and ten for a wall clock that is behind. The command says that what is signed in the next 20 minutes will be refused. A PC that gets its anchor as it enrolls needs no mark: it has just made its device key, and every statement names that key (SI-15).
  - *The clock.* The local command shows the machine's time, and stops if it differs from the server's by more than 10 minutes, unless the administrator confirms it. A mark in the future refuses every script until then. Within one record the mark never goes back, so the cure is to set the clock right and start a new record.
- **SI-6.** *The trust text.* The tool gives the anchor to the operator as one line of text, and the install takes that line:

  `ownrmm-trust-v1.<tenant_id>.<root public key, base64url>.<lowest serial>.<check>`

  `<check>` is the first 8 characters of the hexadecimal SHA-256 of everything before the last dot. It catches a slip of the hand and proves nothing. Nothing in the line is secret. **The line must come from the signing tool and never from the server**, the console included: whoever chooses this line chooses who may run code. It holds the whole key, not a shortened fingerprint, so there is no short value for an attacker to match. Whoever compares two anchors compares the whole line, by machine.
- **SI-7.** *Leaving, or changing the root.* Only two things take a PC out of the mode or change its root: an administrator's action on the PC itself, or a **trust change**, a statement signed by the root key that the PC trusts now. It has the purpose `ownrmm.v1.trust-change` and this payload, at most 4 KiB:

  | Member | Value |
  | --- | --- |
  | `format` | `1` |
  | `kind` | `leave` or `replace_root` |
  | `tenant_id` | the tenant |
  | `target` | the one PC, as in SI-15 |
  | `serial` | 1 to 2^53 − 1: higher than that of every trust change this PC has accepted |
  | `signed_ms`, `expires_ms` | as in SI-17 |
  | `new_root` | with `replace_root` only: `{"root", "min_list_serial"}`, the new root public key and the lowest serial of a list it signs |

  The PC checks, in this order: the envelope and the signature by its own root key, the form, the tenant, the target, the times (section 6), the mark (SI-5), and the serial. A `leave` is also the way to remove an agent from far away: SI-33.
- **SI-8.** *What stays.* The highest serial of an accepted trust change, the key list, the mark, the ledger and the signed floor outlive a leave and a later joining. An old `leave` is therefore worth nothing after the PC has joined again: its serial stops it if it was used, and the mark if it never arrived. `replace_root` drops the key list and keeps the rest, and nothing runs until a list signed by the new root arrives.
- **SI-9.** *Where it is kept.* One **record** holds everything: the anchor in force, or that the PC has left the mode; the key list as it was signed; the highest serial of a trust change; the mark; the ledger; and the signed floor. It is written atomically and replaced as a whole, so a trust change happens in one write or not at all. The configuration holds the trust text as it was given, and is what shows that a record should be there. Only `SYSTEM` and Administrators can write either (TM-39, TM-40).
  1. A record that can be read decides. The key list in it is verified again whenever it is read. One that the root in force did not sign, or whose serial is below the anchor's lowest, counts as no list.
  2. A record that is there and cannot be read, or a trust text in the configuration with no record beside it, means that the PC **is in the mode and runs nothing**, and says so.
  3. With neither a record nor a trust text, the PC is not in the mode.
  4. Joining writes the configuration first, then the record, and reports success after both. A leave writes the record first and then clears the configuration. A crash in between leaves a PC that runs nothing or one that is where it was, and the step is done again.
  5. An administrator can start a new record on the PC at any time. It is the cure for a record that is lost, and for a mark or a floor that a wrong clock carried too far. It asks for a trust text the tool has just made, whose lowest serial is that of the current list, and it sets the mark anew. If the old record can still be read, the new one keeps its ledger and its highest serial of a trust change, and only the mark, the floor and the anchor start again. If it cannot, the mark stands in for what was forgotten.
- **SI-10.** *No way back through an old program.* An agent that does not know the mode would ignore the anchor. So a PC that holds an anchor never installs or restores a version of the agent that does not know the mode, and a PC does not join while an update of its agent is on probation (PR-151).

## 4. The key list

- **SI-11.** *The payload.* Purpose `ownrmm.v1.operator-keys`, signed by the tenant root key, at most 128 KiB:

  | Member | Value |
  | --- | --- |
  | `format` | `1` |
  | `tenant_id` | the tenant |
  | `serial` | 1 to 2^53 − 1. Each new list has a higher one |
  | `signed_ms`, `expires_ms` | when it was signed, by the signer's clock, and when it ends: at most 400 days later |
  | `keys` | at most 256 entries. An empty list is allowed, and means that nobody may sign |

  An entry is `{"key", "name", "uses"}`. `key` is a public key, base64url. `name` says whose it is: 1 to 128 bytes with no control character, shown and never judged. `uses` is 1 to 8 names, each at most 32 characters from `a-z`, `0-9`, `.` and `-`, in ascending order, none twice.
- **SI-12.** *Uses.* This version knows one use, `script`: the key may sign the statements of section 5. A name the reader does not know grants nothing and is ignored. An entry whose `uses` does not hold a name the reader knows is skipped whole, whatever its members are, so a later step can add a kind of key (escrow in `P9.6`, for one) without stranding older agents. An entry with a use the reader does know must have exactly the three members and a key that PR-20 accepts, or the whole list is refused. No text of a `key` is in two entries, and the root key is in none.
- **SI-13.** *Accepting one.* The PC checks the envelope and the signature by its root key, the form, the tenant, the serial and the times. The serial must be at least the anchor's lowest, and higher than that of the list it holds. The same list again changes nothing. Another list with the serial it already holds is refused. The new list replaces the old one whole, and from that moment every statement is judged by it.
- **SI-14.** *A key that is removed is removed for everything.* A statement is judged by the list the PC holds when the script is about to start, not by the one in force when it was signed. What a removed key signed and has not started never starts. A list that has ended lets nothing start, and a script that is running goes on. The server sends its newest list after `hello` and before any statement. A server that holds a new list back keeps a removed key alive on the PCs it holds it back from, **until the old list ends**: that is why a list has an end. The tool proposes 180 days (Q-141), and the console warns 30 days before.
- **SI-40.** *How a key gets on the list.* The server must not be able to choose a key, or to bring a removed one back.
  1. An operator's tool shows its public key as one line, `ownrmm-operator-v1.<public key, base64url>.<check>`, with the check of SI-6. The operator hands that line to whoever holds the root key **by a way that does not pass through the server**: in person, or by a message from an account the holder already trusts. The root holder's tool takes keys in this form only. It never takes one from the server.
  2. The tool keeps the last list it signed beside the root key. Before it signs the next one it shows each key that is added, kept and removed. It starts from its own copy, and also reads the server's. If the server has one with a higher serial that the root key signed, the tool's own copy is old, as after a restore from a backup, and it says so. If it has no copy of its own, it starts from the server's and says that this may be an old one. In both cases every key has to be confirmed.

## 5. What an operator signs

- **SI-15.** *One statement, one PC, one run.* Purpose `ownrmm.v1.script`, signed by an operator key with the use `script`, at most 32 KiB:

  | Member | Value |
  | --- | --- |
  | `format` | `1` |
  | `kind` | `once`. Other names are reserved: SI-19 |
  | `tenant_id` | the tenant |
  | `target` | `{"device_id", "device_key", "hostname"}`: the PC; its device public key (D-11), base64url; and the name it had when the operator chose it, 1 to 255 bytes |
  | `statement_id` | the job's `job_id` (PR-143) |
  | `signed_ms`, `expires_ms` | when it was signed, by the signer's clock, and the job's `expires_ms` |
  | `action` | what runs: SI-16 |

  An operator who picks forty PCs signs once, and the tool makes forty statements. No PC then learns which other PCs were chosen, and none depends on another. The key is there because the **server** chooses `device_id`. It could give a reinstalled PC the identifier it had before, and every old statement would then fit a PC that remembers nothing. Only the PC can make its key.
- **SI-16.** *The action* binds everything that decides what the process does and how long and how much it may do it:

  | Member | Value |
  | --- | --- |
  | `interpreter` | as in PR-71 |
  | `body_sha256` | SHA-256 of the script's text |
  | `args` | the SHA-256 of each argument, in order |
  | `env` | for each public parameter, its name and the SHA-256 of its value |
  | `secret_env` | for each secret parameter, its name and its commitment (SI-18) |
  | `stdin_sha256` | SHA-256 of the standard input; absent when there is none |
  | `timeout_s`, `output_cap_bytes` | as in PR-70 |

  `args`, `env` and `secret_env` are always there, and empty when there is nothing. A name is in `env` or in `secret_env`, never in both. Values travel as hashes so that a statement stays small beside the job it belongs to. The tool works them out from the values it showed.
- **SI-17.** *Its life.* `expires_ms` is after `signed_ms` and at most 30 days and 10 minutes after it. The 10 minutes are for a signer's clock that is behind the server's, whose clock set the job's end.
- **SI-18.** *Secret parameters (PR-143, PR-144, TM-50).* A hash of a short secret can be guessed, so a secret is bound by a **commitment**: SHA-256 of `ownrmm.v1.secret-commitment`, a zero byte, a salt of 32 random bytes, the parameter's name, a zero byte, and the value. The tool makes one salt for each statement. The salt travels beside the statement and never in it, and is a secret as the value is: it is encrypted, stored, sent and erased with the value, at every edge of PR-144. What is left in the live database afterwards, the statement included, lets nobody test a guess. A backup made while the job waited holds the value itself, encrypted (PR-144, item 7). The audit log holds neither the salt nor the signature (PR-143).
- **SI-19.** *Room for what comes later.* A reader refuses a `format` or a `kind` it does not know, as `unsupported`, and refuses any member it does not know, as `malformed`. PR-12's tolerance does not apply to a signed payload: the member an old agent would skip could be the one that limits what was signed. A schedule or a trigger (Q-135) will be a new `kind` with the same `action`. Policy that weakens protection (Q-132) will have a purpose of its own in the operator family, and will reuse the target, the times, the ledger and the key list. Each is specified by its own step.
- **SI-20.** *One form.* Every payload in this document is written in the canonical form of MT-60: members in ascending order, no whitespace, one spelling for each string. After the signature is verified over the bytes as they came (PR-24), the reader writes what it read in the canonical form, and refuses the payload if the bytes differ or if any member is `null`. So a statement has one form, and nothing in it can be read in two ways.
- **SI-21.** *Withdrawing.* An operator can take back what was signed. A **withdrawal** has the purpose `ownrmm.v1.withdrawal`, is signed by any operator key with the use `script`, and has at most 4 KiB: `format` (`1`), `tenant_id`, `device_id`, `signed_ms`, and `withdrawn`, which is `{"statement_id", "signed_ms", "expires_ms"}` copied from the statement it takes back. The tool copies them from the statement itself, after verifying it, and never from what the server says about it. The PC checks the envelope, the signature, the form, the tenant, the device and that it was not signed in the future (SI-25), and puts the withdrawn statement in its ledger, whether or not it ever saw it. A renamed PC still accepts it, and so does one whose key list has ended, because a withdrawal can only stop something. If its script is running, the PC ends the script's process tree.
- **SI-22.** *Cancelling without a signature.* The server's own `job.cancel` (PR-82) goes on working in the mode, because it can only stop a script. For a job that has not started it is final on the PC as well: the statement goes into the ledger. The PC keeps what the entry needs with the job from the moment it accepts it, because the key list may have changed or ended by then. For a statement that was never delivered, the honest server erases the statement and its salt in the transaction that cancels the job, so that nobody finds it in the database later. A backup may still hold it, and it is then good until its end. A cancel that a hostile server holds back is bounded by the statement's end (SI-2).

## 6. Time

- **SI-23.** *Three clocks, each of which can only say no.* The PC judges an end by all three, and something is over as soon as **any** of them has reached `expires_ms`:
  1. *The signed floor.* The latest `signed_ms` of anything the PC has accepted, plus the time that has passed since. This is the only one that PR-152 counts as evidence, because the attacker of SI-1 cannot move it. It falls behind by the time the PC was off.
  2. *The server's time,* as PR-53 estimates it. With no estimate, nothing starts.
  3. *The machine's own wall clock.* It is no evidence that something is still valid. It is a second witness that something is over, and the server does not control it.

  An end is an end at equality (PR-157). PR-53 and PR-146 say that the wall clock never decides what is compared with a **server** time. That stands: here it is compared with a signer's, and only to refuse. The refusal says which clock decided, so that a PC with a fast clock is not taken for a fault of the server.
- **SI-24.** *Keeping the floor.* Time that passes is measured on the clock of PR-53 and counted at 999 parts in 1,000. That clock may run fast by up to 100 parts in a million (PR-146), and a floor that crept ahead would in the end refuse every new script. Counted slow, it can only remember for longer. The floor never goes back. It is saved whenever the record is written, and at least once an hour while the agent runs. After a restart it goes on from the saved value. The server's time and the wall clock never enter it and are never saved, so a lie about the time lasts only as long as it is told. The exception is a statement whose signer's clock was up to a day ahead: with the server's help it can put the floor that far ahead, where it stays. Scripts with a short life then end on arrival until a new record is started (SI-9).
- **SI-25.** *Signed in the future.* A statement or a list is refused, and does not move the floor, if its `signed_ms` is more than 10 minutes ahead of the server's time, **or** more than 24 hours ahead of the wall clock. One signature from a PC whose clock is years ahead would otherwise push the floor there for good, and everything signed correctly afterwards would be over on arrival. The honest server's time catches it at once. The wall clock catches it when a hostile server later brings that old mistake out again and claims to be living in that year.

## 7. Used once

- **SI-26.** *The ledger.* For each `once` statement used or taken back the PC keeps its `statement_id`, `signed_ms`, `expires_ms` and whether it was withdrawn. A statement whose identifier is there never starts anything. The server chooses `job_id`, so two statements can carry the same one. An entry that is there already keeps the later of each time, and can become withdrawn but never the reverse. The ledger is separate from the job journal: PR-81 lets the journal forget a job once the server's time has passed its end, and the attacker of SI-1 chooses that time.
- **SI-27.** *Forgetting safely.* An entry is dropped only when the **signed floor** is a day past its `expires_ms`, because a signer's clock can have put the floor a day ahead (SI-24). The ledger holds at most 1,024 entries. When it is full, the entry with the lowest `signed_ms` is dropped and the **mark** rises to that time. Everything signed at or before the mark is refused as `too_old`. If the new entry would itself be the lowest, its script does not start. The limit can so cost an old script its run, and can never give one a second run. The mark is for `once` statements and trust changes only. A `kind` that runs many times is signed long before most of its runs, so `P4.6d` gives it a bounded list of its own, from which nothing is dropped before its end.
- **SI-28.** *Used before it starts.* The entry is written, and the write is durable, before the journal's `running` (PR-141) and so before the process is created. The start grant of PR-147 is still needed. It is the honest server's guard against two starts, and the ledger is the PC's guard against the server.
  1. *The same start, checked again.* Later checks of the same start find the entry it made. They allow it for exactly as long as the job's attempt lives (PR-153, item 1): in the same process of the agent, for the same signed bytes, and for as long as the ledger holds the entry, until the attempt's nonce is spent or discarded, and only while the entry is not withdrawn. So a connection that drops between the write and the process does not cost the script its run.
  2. *A crash in between* leaves a script that never ran and never will. The next process of the agent finds the statement used and ends the job as `interrupted`.

## 8. The check

- **SI-29.** *When.* A PC in the mode checks a script when it reads the offer, before it writes the journal; before it asks for a start (PR-153, item 2); at the first check of PR-153, item 4; and at the second, with nothing awaited between that check and the process. A job that waited, or outlived a restart, is judged again from the start, by the list, the clocks and the ledger of that moment. The statement, the salt and the offer's own values, as they were sent, are kept with the job's parameters (PR-144, item 4) and deleted with them.
- **SI-30.** *In what order.* The first thing that fails is the answer:

  | | What is checked | The refusal |
  | --- | --- | --- |
  | 1 | The PC holds a key list | `no_key_list` |
  | 2 | The PC has an estimate of the server's time | `no_time` |
  | 3 | The list has not ended | `key_list_expired` |
  | 4 | The offer carries a statement | `unsigned` |
  | 5 | The envelope has the purpose and the size | `malformed` |
  | 6 | A key on the list with the use `script` has the envelope's `key_id` | `unknown_signer` |
  | 7 | The signature | `bad_signature` |
  | 8 | The `format` and the `kind` are known | `unsupported` |
  | 9 | The form (SI-15 to SI-20) | `malformed` |
  | 10 | The tenant is the anchor's | `wrong_tenant` |
  | 11 | The device is this one, by its identifier and by its key | `wrong_device` |
  | 12 | The name is the one this PC has now, byte for byte as it reports it in `hello`. A PC that cannot read its own name refuses | `wrong_hostname` |
  | 13 | It was not signed in the future | `signed_in_future` |
  | 14 | It has not ended, by any of the three clocks | `expired`, with the clock |
  | 15 | It is not in the ledger (but see SI-28, item 1), and was signed after the mark | `already_used`, `withdrawn`, `too_old` |
  | 16 | The offer is what was signed: each member of SI-16, `job_id` and `expires_ms` | `mismatch`, with the member's name |

  Row 16 compares every member of the offer that has an effect. What it leaves out is `created_ms`, on which nothing here depends. The reason goes to the PC's log and to the server. It names no value.
- **SI-41.** *What becomes of the job.* `no_key_list`, `no_time` and `key_list_expired` can pass, so they end nothing. At the offer the job is not taken and stays queued on the server, as with `busy` (PR-76). After it was accepted it waits, the PC asks for no start meanwhile, and the job's own end bounds the wait. Every other reason is final. At the offer the job is refused, as with `invalid` (PR-74). After it was accepted the job ends without a process and with `started_ms` `null`: `expired` for `expired`, `cancelled` for `withdrawn`, `interrupted` for `already_used`, and `failed_to_start` for the rest. The reason is reported beside the state.
- **SI-31.** *Which PC a name stands for.* The server says which `device_id` belongs to `RECEPTION-1`, and it can lie. The operator reads names, so the statement carries the name the tool showed, and the PC itself refuses if that is not its name (row 12). A swapped target therefore fails on the PC. Two PCs with the same name in one tenant are the gap. The tool shows each PC's site and identifier beside its name and says when a name occurs twice, but it has both facts from the server. A PC that was renamed after the signature refuses, and the operator signs again.
- **SI-32.** *What the check gives.* In code, the check returns a value that nothing else can make. Writing the ledger uses that value up. Only a later check of the same start, with the entry in the ledger, returns the leave to create the process, and that leave cannot be copied. `P4.6c` creates a process in the mode only with it. The code cannot see whether the ledger has reached the disk: waiting for that is the caller's (SI-28).

## 9. Every way to run code

- **SI-33.** *Denied unless listed.* A PC in the mode starts a process on the server's word only in a way this table allows. A step that adds a way adds a row first. Without a row it is refused.

  | What the server sends | In the mode |
  | --- | --- |
  | `job.offer` with a script | only with a statement that passes SI-30 |
  | A job made by a schedule, an enrollment or an alert (MT-89) | it is a `job.offer` like any other: refused until `P4.6d` gives it a `kind` |
  | `terminal.open` | refused (Q-133, RT-4). No signed terminal is planned |
  | `agent.uninstall` | refused (Q-143). It runs only the agent's own code, but it takes the check itself away. Remove the agent on the PC, or take the PC out of the mode with a signed `leave` first (SI-7). **From that moment the server may run anything on it** (section 13, item 10), so do not do that while the server is in doubt. `P4.7a` may define a signed removal, which must not pass through a PC that is outside the mode |
  | `update.offer` | unchanged: only a release key authorizes it (D-12), which is as strong as this document |
  | `policy.set` | starts nothing that comes from the frame: the agent's own repairs run its own code (PR-147). A policy that weakens protection is `P4.7a`'s |
  | Windows updates and restarts (`P3.2`) | Windows installs what Microsoft signed. The server supplies neither a file nor an address. What it may decline, hold or restart is `P4.7a`'s |
  | Package installs, tools, RustDesk repair, incident response (after 1.0) | refused until each has a row |
- **SI-42.** *Half a check is none.* An agent that can hold an anchor and does not have the check of section 8 yet refuses every full `job.offer` while it holds one. So the order in which `P4.6b` and `P4.6c` are built and rolled out leaves no PC that says it is in the mode and runs what the server sends.
- **SI-34.** *The honest server refuses too.* In a tenant in the mode it makes no job without a statement, and sends none. That spares the operator a refusal from the PC, and protects nobody by itself.

## 10. Tenants and PCs outside the mode

- **SI-35.** *A tenant that was there before the mode* stays as it is. Nothing turns the mode on for it, and nothing it runs stops. The console shows that it is without the mode.
- **SI-36.** *Moving a tenant into the mode later,* whether it is older than the mode or was created without it, needs no day on which everything stops:
  1. The tool makes the root key, the operators' keys and the first list.
  2. Each PC joins on its own (SI-5). A new install takes the trust text.
  3. When enough PCs have joined, the tenant is set to the mode. From then on the server makes only signed jobs, for every PC of the tenant. A PC that has not joined runs them too, and does not check them.
- **SI-37.** *A PC that enrolled before there was a root key* is not in the mode, whatever its tenant's setting. It joins with the agent's local command. An administrator can run that by hand, through Group Policy, or **as a script sent through OwnRMM** (Q-144). The last is the only practical way for a fleet, and it is a leap of faith: if the server was already taken over at that moment, it can put its own root key there, or pretend that the PC joined. It gives the attacker nothing they did not have, since such a PC runs whatever the server sends. But it is not proof. The guide says so, and for the PCs that matter most it says to join, or to compare the trust text, on the PC itself.
- **SI-38.** *Counted, never assumed.* What the console says about a PC comes from what that PC reports, never from the tenant's setting. A PC in the mode reports its tenant, its root key, its list's serial and end, and the names of what it enforces: `script` for section 8. The first row that fits decides:

  | State | When |
  | --- | --- |
  | `unknown` | it reports nothing about the mode, because it is too old, or it never connected |
  | `not_in_mode` | it reports that it holds no anchor |
  | `needs_repair` | it reports that it is in the mode and cannot read its record (SI-9). It runs nothing |
  | `other_anchor` | it reports another root key or another tenant than the console's tenant has, or that tenant has no root key. Somebody has to look at it |
  | `not_enforcing` | it does not report `script` among what it enforces |
  | `no_key_list` | it has no list, or one that has ended. It runs nothing |
  | `contained` | none of the above |

  Only `contained` counts as protected, and only against the server running code. What `P4.7` adds has a name of its own in that report. Every place that shows the mode for a tenant shows how many PCs are in each other state. A server that has been taken over can falsify all of this. The agent's local command says the truth on the PC.
- **SI-39.** *A tenant that leaves the mode* leaves on each PC (SI-7). The tenant's setting alone changes what the server sends, and every PC that holds an anchor goes on refusing unsigned scripts.

## 11. What each later step takes from here

| Step | Takes | Still has to decide |
| --- | --- | --- |
| `P4.6s` | SI-6, SI-11, SI-15 to SI-21, SI-31, SI-40 | How keys are stored on the operator's PC. How a request reaches the tool. How what it shows is made safe to look at. **The next serial:** the higher of one more than the last it knows and the signer's clock in seconds, so that a root key restored from a backup does not sign a serial that was used. The tool warns when its clock and the server's differ by more than 5 minutes, and does not sign when they differ by more than a day unless the operator confirms the date. It offers lives longer than the server's default of a day, since a PC that is off over the weekend misses that one |
| `P4.6b` | SI-4 to SI-14, SI-23 to SI-25, SI-35 to SI-39, SI-42 | The frames for the list, a trust change and the PC's report, and their feature name (PR-122). The local command. What the installer asks for |
| `P4.6c` | SI-15 to SI-34, SI-41 | How a statement and its salt travel with `job.offer`, and the reasons of SI-30 in `job.ack` (PR-74). Both peers match `AckReason` and the frame enums without a default arm, so Tracks P, S and A change together. The journal keeps the output cap after it was lowered and not which names are secret, so what row 16 compares has to be kept as it was offered. An agent that cannot read the machine's name reports a fixed one today: row 12 has to see that as no name |
| `P4.6d` | SI-15, SI-16, SI-19, SI-26, SI-27 | The new kinds: targets that are not known yet (an enrollment), the times, a count of runs in a list of its own (SI-27), and an end later than 30 days |
| `P4.6` | SI-33, SI-38 | The proof, and the table of SI-33 against the code |
| `P4.7a` | SI-19, SI-21 to SI-28, SI-33 | Its own purpose and payload |
| `P9.6`, `P15.3` | SI-12, SI-40 | A use name of its own for each new kind of key |

## 12. Replay, case by case

| What the attacker tries | What stops it |
| --- | --- |
| The same statement a second time | The ledger (SI-26), also after a restart, a new journal and a server time that jumps |
| Again after it has ended, with a false time | The entry goes only by the signed floor (SI-27), and the floor then says that the statement is over |
| On another PC | The identifier, the device key and the name (rows 11 and 12) |
| In another tenant | The root key, and `tenant_id` in the list and in the statement |
| As something else (a list as a script, a withdrawal as a list) | The purpose (PR-21), and one key family for each (PR-26) |
| An old key list | The serial (SI-13). On a PC that was just installed, the lowest serial in the trust text; if that text is old, the list's end |
| A statement by an operator who has left | It is judged by the list of now (SI-14) |
| A statement signed under a root key that was replaced | The new root's list decides who may sign (SI-8) |
| An old `leave`, after the PC joined again | The serial of trust changes if it was used, the mark if it was not (SI-8) |
| A second statement under a used `job_id`, to shorten what the ledger remembers | An entry keeps the later times (SI-26) |
| A key of the attacker's own under an operator's name, or an old list as the base of a new one | SI-40 |
| A schedule passed off as a single run, or the reverse | The `kind` (SI-19) |
| A restored server that offers what already ran | The ledger. The honest server also ends such jobs as `lost` and erases their statements (PR-148, TM-53) |
| A reinstalled PC, or new hardware under the old name, that the server gives the old `device_id` | The device key, which the PC has just made (SI-15) |
| A statement held back and delivered late | The three clocks (SI-23). What is left of this is section 13, item 1 |
| Whatever ran before a PC joined, or before its record was lost | The mark (SI-5) |
| A PC put back to an earlier state | Section 13, item 2 |

## 13. What remains

1. **Late delivery, on a PC whose clocks are all behind.** The signed floor stands still while a PC is off. A hostile server can then deliver a statement after its end if the machine's wall clock is wrong as well. The script is one an operator signed for that PC, and it runs once.
2. **A PC that is put back to an earlier state** (a snapshot, a disk image) forgets everything it learned since. Nothing on the machine survives being put back, so software there cannot notice. With a hostile server that means:
   - a script that ran after that state was saved can run again, until its signature ends, at most 30 days after it was made;
   - a key that was removed after that state was saved is trusted again, until the old list ends;
   - a PC put back to before it joined is not in the mode at all, and runs what the server sends.

   The wall clock is normally right again soon after, so the ends hold. **PR-152 asked for this case to be closed or stated: it is bounded and stated, not closed.** After putting a managed PC back, join it again with a fresh trust text: the mark then refuses what is older. Do not run managed PCs from snapshots (PR-147, [threat-model.md](threat-model.md#7-assumptions)).
3. **Order and absence.** Each statement stands alone. A server can deliver the second of two scripts and not the first, or in the other order. Steps that depend on each other belong in one script.
4. **Stopping.** A server can end a script in the middle. A script should be safe to interrupt.
5. **What a script fetches is not signed.** A signed script that downloads and runs something trusts wherever it downloads from.
6. **The PC checks a key, not a role.** Any key on the list can sign any script for any PC of the tenant. That a technician runs only approved scripts (D-7) is enforced by the server, so with the server taken over, a technician's key is worth a `tenant_admin`'s. The owner accepted that (Q-142). A limit can be added later as a new use (SI-12).
7. **A stolen operator key, together with the server,** runs anything on every PC of the tenant, until each PC has a list without it. One such script can change the anchor itself, so a PC that ran one has to be rebuilt, not only given a new list. The key alone delivers nothing.
8. **The results.** The server can show output that no PC sent. A signature protects what runs, not what is told about it.
9. **A PC that joined with a clock far behind.** The mark covers a wall clock that is up to 10 minutes behind. A hostile server can agree with a clock that is further behind, so that the command gives no warning. What ran in that time, before the PC joined, can then run once more. The same goes for a script that ran before the PC joined, or before its record was lost, if the operator's clock was more than 10 minutes ahead when they signed it.
10. **A signed `leave` hands the PC to the server.** A hostile server can deliver it and then run its own code there, or hold it for up to 30 days first. Nothing takes a trust change back but joining again or its end. Sign one only while the server is trusted.
11. **Everything D-13 already says:** none of this holds against somebody with `SYSTEM` on the PC, a stolen root key, or a changed signing tool.

## 14. Independent reading

Somebody who had not written this document read it on 2026-12-23, before any code, with the steps, the older rules, the agent's code and twelve cases, and without the author's reasons (Q-87). They found 3 critical, 10 major and 7 minor problems. All are corrected above.

**Critical.**
- *Nothing protected the way a key gets on the list.* The server could have put its own key under an operator's name, or offered an old list as the base for the next one (SI-40).
- *A `leave` that never arrived could take a PC out of the mode after it had joined again,* and a new record forgot what had run. Both are what the mark is for (SI-5, SI-8, SI-9).
- *One signature from a clock years ahead could have stopped a PC for good,* if a hostile server brought it out later. The test took the later of two clocks and now asks both (SI-25).

**Major.**
- A connection lost just before the start would have cost the script its run (SI-28). A job refused after it was accepted had no outcome (SI-41).
- A second statement under a used identifier could shorten what the ledger remembers (SI-26).
- An agent built halfway could have counted as contained while it checked nothing (SI-38, SI-42).
- The floor would have crept ahead by nearly an hour a year (SI-24). The mark would have ended schedules (SI-27).
- A script cannot remove the agent that runs it, so the way out is a signed `leave` (SI-33). A trust change could have been left half done by a crash (SI-9).
- Section 13 said too little about a PC that is put back. Seven older rules said the opposite of this document in places, and were amended with it.

**Minor.** What a backup still holds (SI-18, SI-22); a stolen key's reach (section 13); a PC without a readable name; the order of the states (SI-38); room for 256 keys; which clock decided.

**What the reader found sound:** a crash at every point gives no second run; false server time only denies service; a full ledger, a lost journal, reordered, withheld and equal lists; the commitment to a secret; swapped, duplicate and changed names; and that `job.offer` and `agent.uninstall` are the only two frames that make today's agent start a process.

**Second reading, the same day.** Another reader, who had not seen the document, read the corrected rules, the code, its tests and the vectors. They found 1 critical, 4 major and 8 minor problems.
- *Critical:* the server chooses `device_id`, so it could give a reinstalled PC its old identifier back, and every old script and every old `leave` would have fitted it again. A statement now names the device's key as well (SI-15).
- *Major:* the anchor in force could not be worked out after two changes of the root, or after a leave and a new joining, so the record now holds it (SI-9). A mark in the future had no cure (SI-5). The mark could have been too low by the difference of two clocks (SI-5). That a `leave` hands the PC to a hostile server was not said (SI-33, section 13).
- *Minor, all corrected:* the first check and the last one returned the same value, so a caller could have skipped the ledger (SI-32); an old copy of the list in the tool (SI-40); a floor that is a day ahead (SI-24); an entry of a later version with no readable key (SI-12); the order of rows 8 and 9; a member of the script that could have been added later and left unsigned; tests that proved less than their names; a state for a PC that needs repair (SI-38).
- *Then they read the corrections* and found 12 of the 13 closed, and 2 major and 1 minor new fault, corrected here, which the coordinating session read afterwards without objection: the last check of a start took another job's token, which two jobs at once make an easy slip (SI-32); a new record next to a readable one forgot what was used (SI-9, SI-27); and an unreadable record with no trust text had no rule (SI-9).
- *Sound:* they found no input that the check accepts and the rules refuse, no panic and no unbounded work.
