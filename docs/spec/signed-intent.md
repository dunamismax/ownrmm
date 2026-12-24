# Signed intent

How a PC knows that an operator, and not the server, wants a script to run on it. This is the format and the checks behind signed-script mode (D-13), and the first half of "hacked server, safe fleet" (D-29).

**Status:** written 2026-12-23 for `P4.6a`, before any of the mode exists. The types, the encoding, the checks and the test vectors are in `ownrmm_proto::intent`. The tool that signs exists since `P4.6s1` ([section 15](#15-the-signing-tool)). A PC can hold its trust since `P4.6b1` ([section 17](#17-trust-on-the-pc-as-it-is-built)), and one that does checks every script against it before it starts since `P4.6c1` ([section 19](#19-the-check-as-it-is-built)). **That is one part of the promise and not the whole.** A server that has been taken over can still weaken a PC's protection until `P4.7b`. `P4.6b2` lets the root holder change a PC's trust from far away, `P4.6d` brings schedules, and `P4.6` proves the mode as a whole against a hostile server. [Section 11](#11-what-each-later-step-takes-from-here) says which rule belongs to which step.

**How to read it.** Every rule has an identifier (`SI-1`, `SI-2`, ...) that never changes and is never reused. A withdrawn rule keeps its number with the word *withdrawn*. A test that proves a rule names it.

**What it rests on.** D-7, D-11 to D-14 and D-29 in [BUILD.md](../../BUILD.md#settled-decisions); Q-10, Q-29, Q-39 and Q-131 to Q-135 in [decisions.md](../decisions.md); PR-9 to PR-26, PR-53, PR-70 to PR-84, PR-132, PR-135 to PR-157 in [protocol.md](protocol.md); TM-14, TM-17, TM-18, TM-50, TM-52, TM-53 in [threat-model.md](threat-model.md).

Contents: [1. The attacker](#1-the-attacker) · [2. Words](#2-words) · [3. Trust on the PC](#3-trust-on-the-pc) · [4. The key list](#4-the-key-list) · [5. What an operator signs](#5-what-an-operator-signs) · [6. Time](#6-time) · [7. Used once](#7-used-once) · [8. The check](#8-the-check) · [9. Every way to run code](#9-every-way-to-run-code) · [10. Tenants and PCs outside the mode](#10-tenants-and-pcs-outside-the-mode) · [11. What each later step takes](#11-what-each-later-step-takes-from-here) · [12. Replay, case by case](#12-replay-case-by-case) · [13. What remains](#13-what-remains) · [14. Independent reading](#14-independent-reading) · [15. The signing tool](#15-the-signing-tool) · [16. Independent reading of the tool](#16-independent-reading-of-the-tool) · [17. Trust on the PC](#17-trust-on-the-pc-as-it-is-built) · [18. Independent reading of the trust](#18-independent-reading-of-the-trust) · [19. The check, as it is built](#19-the-check-as-it-is-built) · [20. Independent reading of the check](#20-independent-reading-of-the-check)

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
- **SI-5.** *Joining is done on the PC.* An anchor is given only by something done on the machine itself by an administrator: the install, or later the agent's own local command (SI-58). No frame and no policy gives one. An upgrade, a repair or a second install that does not name an anchor leaves the one that is there. Joining needs no restart of the agent.
  - *A repair can join an enrolled PC,* when it finds an input with a trust line in the fixed place (PK-11, PK-24). A standard user can start a repair, but only an administrator can have put that input there (PK-8), so it is still something an administrator did on the machine. The same command can so be sent to new and enrolled PCs. It never changes an anchor that is in force.
  - *The mark.* When a PC that is already enrolled joins, joins again, or starts a new record (SI-9), it may have run scripts that no ledger remembers. So it refuses from then on every script and every trust change signed at or before the **mark**: 20 minutes after that moment by its own wall clock. Ten of them are for a signer whose clock is ahead (SI-25), and ten for a wall clock that is behind. The command says that what is signed in the next 20 minutes will be refused. A PC that gets its anchor as it enrolls needs no mark: it has just made its device key, and every statement names that key (SI-15).
  - *The clock.* The local command shows the machine's time, and stops if it differs from the server's by more than 10 minutes, or if the agent has no server time, unless the administrator confirms it. An installation has nobody to ask and no server's time, so it takes the wall clock as it is; section 13, item 9, says what that leaves. A mark in the future refuses every script until then. Within one record the mark never goes back, so the cure is to set the clock right and start a new record.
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

  The PC checks, in this order: the envelope and the signature by its own root key, the form, the tenant, the target, the times (section 6), the mark (SI-5), and the serial. An agent is removed from far away with a signed removal, not with a `leave` (PF-23).
- **SI-8.** *What stays.* The highest serial of an accepted trust change, the key list, the mark, the ledger and the signed floor outlive a leave and a later joining. An old `leave` is therefore worth nothing after the PC has joined again: its serial stops it if it was used, and the mark if it never arrived. `replace_root` drops the key list and keeps the rest, and nothing runs until a list signed by the new root arrives. What becomes of the protection floor is in [protection-floor.md](protection-floor.md#4-what-a-pc-compares-with), section 4: a leave drops it, and `replace_root` does not.
- **SI-9.** *Where it is kept.* One **record** holds everything: the anchor in force, or that the PC has left the mode; the key list as it was signed; the highest serial of a trust change; the mark; the ledger; and the signed floor. `P4.7b` adds the protection floor, the tenant's exceptions list and a removal that is under way (PF-1, PF-18, PF-23). It is written atomically and replaced as a whole, so a trust change happens in one write or not at all. The configuration holds the trust text as it was given, and is what shows that a record should be there. Only `SYSTEM` and Administrators can write either (TM-39, TM-40).
  1. A record that can be read decides. The key list in it is verified again whenever it is read. One that the root in force did not sign, or whose serial is below the anchor's lowest, counts as no list.
  2. A record that is there and cannot be read, or a trust text in the configuration with no record beside it, means that the PC **is in the mode and runs nothing**, and says so.
  3. With neither a record nor a trust text, the PC is not in the mode.
  4. Joining writes the configuration first, then the record, and reports success after both. A leave writes the record first and then clears the configuration. A crash in between leaves a PC that runs nothing or one that is where it was, and the step is done again. *Doing it again:* where the configuration has a trust text and there is no record at all, joining under the same tenant and root key finishes what was begun, always with the mark.
  5. An administrator can start a new record on the PC at any time. It is the cure for a record that is lost, and for a mark or a floor that a wrong clock carried too far. It asks for a trust text the tool has just made, whose lowest serial is that of the current list, and it sets the mark anew. If the old record can still be read, the new one keeps its ledger, and under the same tenant and root key also the highest serial of a trust change. The mark, the floor and the anchor start again. **Under another root key the serials start again too:** whoever had the old key could have used up all of them, and the mark refuses what was signed before. If it cannot, the mark stands in for what was forgotten.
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
- **SI-12.** *Uses.* This version knows one use, `script`: the key may sign the statements of section 5 and those of [protection-floor.md](protection-floor.md) (PF-19). A name the reader does not know grants nothing and is ignored. An entry whose `uses` does not hold a name the reader knows is skipped whole, whatever its members are, so a later step can add a kind of key (escrow in `P9.6`, for one) without stranding older agents. An entry with a use the reader does know must have exactly the three members and a key that PR-20 accepts, or the whole list is refused. No text of a `key` is in two entries, and the root key is in none.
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
- **SI-19.** *Room for what comes later.* A reader refuses a `format` or a `kind` it does not know, as `unsupported`, and refuses any member it does not know, as `malformed`. PR-12's tolerance does not apply to a signed payload: the member an old agent would skip could be the one that limits what was signed. A schedule or a trigger (Q-135) will be a new `kind` with the same `action`. Policy that weakens protection (Q-132), a removal of the agent and a restart have a purpose of their own in the operator family, `ownrmm.v1.protection`, and reuse the target, the times, the ledger and the key list ([protection-floor.md](protection-floor.md)).
- **SI-20.** *One form.* Every payload in this document is written in the canonical form of MT-60: members in ascending order, no whitespace, one spelling for each string. After the signature is verified over the bytes as they came (PR-24), the reader writes what it read in the canonical form, and refuses the payload if the bytes differ or if any member is `null`. So a statement has one form, and nothing in it can be read in two ways.
- **SI-21.** *Withdrawing.* An operator can take back what was signed. A **withdrawal** has the purpose `ownrmm.v1.withdrawal`, is signed by any operator key with the use `script`, and has at most 4 KiB: `format` (`1`), `tenant_id`, `device_id`, `signed_ms`, and `withdrawn`, which is `{"statement_id", "signed_ms", "expires_ms"}` copied from the statement it takes back. The tool copies them from the statement itself, after verifying it, and never from what the server says about it. The PC checks the envelope, the signature, the form, the tenant, the device and that it was not signed in the future (SI-25), and puts the withdrawn statement in its ledger, whether or not it ever saw it. A renamed PC still accepts it, and so does one whose key list has ended, because a withdrawal can only stop something. If its script is running, the PC ends the script's process tree. A statement for one PC of [protection-floor.md](protection-floor.md) is withdrawn in the same way.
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

- **SI-26.** *The ledger.* For each `once` statement, and each statement for one PC of [protection-floor.md](protection-floor.md), used or taken back the PC keeps its `statement_id`, `signed_ms`, `expires_ms` and whether it was withdrawn. A statement whose identifier is there never starts anything. The server chooses `job_id`, so two statements can carry the same one. An entry that is there already keeps the later of each time, and can become withdrawn but never the reverse. The ledger is separate from the job journal: PR-81 lets the journal forget a job once the server's time has passed its end, and the attacker of SI-1 chooses that time.
- **SI-27.** *Forgetting safely.* An entry is dropped only when the **signed floor** is a day past its `expires_ms`, because a signer's clock can have put the floor a day ahead (SI-24). The ledger holds at most 1,024 entries. When it is full, the entry with the lowest `signed_ms` is dropped and the **mark** rises to that time. Everything signed at or before the mark is refused as `too_old`. If the new entry would itself be the lowest, its script does not start. The limit can so cost an old script its run, and can never give one a second run. The mark is for `once` statements, trust changes and the statements for one PC of [protection-floor.md](protection-floor.md) only. A `kind` that runs many times is signed long before most of its runs, so `P4.6d` gives it a bounded list of its own, from which nothing is dropped before its end.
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
- **SI-41.** *What becomes of the job.* `no_key_list`, `no_time` and `key_list_expired` can pass, and so can `no_record` (SI-67), so they end nothing. At the offer the job is not taken and stays queued on the server, as with `busy` (PR-76). After it was accepted it waits, the PC asks for no start meanwhile, and the job's own end bounds the wait. Every other reason is final. At the offer the job is refused, as with `invalid` (PR-74). After it was accepted the job ends without a process and with `started_ms` `null`: `expired` for `expired`, `cancelled` for `withdrawn`, `interrupted` for `already_used`, and `failed_to_start` for the rest. The reason is reported beside the state.
- **SI-31.** *Which PC a name stands for.* The server says which `device_id` belongs to `RECEPTION-1`, and it can lie. The operator reads names, so the statement carries the name the tool showed, and the PC itself refuses if that is not its name (row 12). A swapped target therefore fails on the PC. Two PCs with the same name in one tenant are the gap. The tool shows each PC's site and identifier beside its name and says when a name occurs twice, but it has both facts from the server. A PC that was renamed after the signature refuses, and the operator signs again.
- **SI-32.** *What the check gives.* In code, the check returns a value that nothing else can make. Writing the ledger uses that value up. Only a later check of the same start, with the entry in the ledger, returns the leave to create the process, and that leave cannot be copied. `P4.6c` creates a process in the mode only with it. The code cannot see whether the ledger has reached the disk: waiting for that is the caller's (SI-28).

## 9. Every way to run code

- **SI-33.** *Denied unless listed.* A PC in the mode starts a process on the server's word only in a way this table allows. A step that adds a way adds a row first. Without a row it is refused.

  | What the server sends | In the mode |
  | --- | --- |
  | `job.offer` with a script | only with a statement that passes SI-30 |
  | A job made by a schedule, an enrollment or an alert (MT-89) | it is a `job.offer` like any other: refused until `P4.6d` gives it a `kind` |
  | `terminal.open` | refused (Q-133, RT-4). No signed terminal is planned |
  | `agent.uninstall` | only with a signed removal (PF-23, Q-143), and refused until `P4.7b` builds that. It runs only the agent's own code, but it takes the check itself away. Until then: remove the agent on the PC, or take the PC out of the mode with a signed `leave` first (SI-7). **From that moment the server may run anything on it** (section 13, item 10) |
  | `update.offer` | unchanged: only a release key authorizes it (D-12), which is as strong as this document |
  | `policy.set` | starts nothing that comes from the frame: the agent's own repairs run its own code (PR-147). A policy that weakens protection is refused without a signed exception (PF-3) |
  | Windows updates and restarts (`P3.2`) | Windows installs what Microsoft signed. The server supplies neither a file nor an address. What it may decline, hold or change is in section 3 of [protection-floor.md](protection-floor.md). A restart from the console needs no signature (Q-156) |
  | Package installs, tools, RustDesk repair, incident response (after 1.0) | refused until each has a row |
- **SI-42.** *Half a check is none.* An agent that can hold an anchor and does not have the check of section 8 yet refuses every full `job.offer` while it holds one, or cannot read its record (SI-61). So the order in which `P4.6b1` and `P4.6c` are built and rolled out leaves no PC that says it is in the mode and runs what the server sends. *Since `P4.6c1`* the agent has the check, and this rule is about older ones.
- **SI-34.** *The honest server refuses too.* In a tenant in the mode it makes no job without a statement, and sends none. That spares the operator a refusal from the PC, and protects nobody by itself.

## 10. Tenants and PCs outside the mode

- **SI-35.** *A tenant that was there before the mode* stays as it is. Nothing turns the mode on for it, and nothing it runs stops. The console shows that it is without the mode.
- **SI-36.** *Moving a tenant into the mode later,* whether it is older than the mode or was created without it, needs no day on which everything stops:
  1. The tool makes the root key, the operators' keys and the first list.
  2. Each PC joins on its own (SI-5). A new install takes the trust text.
  3. When enough PCs have joined, the tenant is set to the mode. From then on the server makes only signed jobs, for every PC of the tenant. A PC that has not joined runs them too, and does not check them.
- **SI-37.** *A PC that enrolled before there was a root key* is not in the mode, whatever its tenant's setting. It joins with the agent's local command. An administrator can run that by hand, through Group Policy, or **as a script sent through OwnRMM** (Q-144). The last is the only practical way for a fleet, and it is a leap of faith: if the server was already taken over at that moment, it can put its own root key there, or pretend that the PC joined. It gives the attacker nothing they did not have, since such a PC runs whatever the server sends. But it is not proof. The guide says so, and for the PCs that matter most it says to join, or to compare the trust text, on the PC itself.
- **SI-38.** *Counted, never assumed.* What the console says about a PC comes from what that PC reports, never from the tenant's setting. A PC in the mode reports its tenant, its root key, its list's serial and end, its mark, and the names of what it enforces: `script` for section 8. The first row that fits decides:

  | State | When |
  | --- | --- |
  | `unknown` | it reports nothing about the mode, because it is too old, or it never connected |
  | `not_in_mode` | it reports that it holds no anchor |
  | `needs_repair` | it reports that it is in the mode and cannot read its record (SI-9), or a mark more than an hour ahead of the server's time (SI-5). It runs nothing, or nothing new, until somebody starts a new record there |
  | `other_anchor` | it reports another root key or another tenant than the console's tenant has, or that tenant has no root key. Somebody has to look at it |
  | `not_enforcing` | it does not report `script` among what it enforces |
  | `no_key_list` | it has no list, or one that has ended. It runs nothing |
  | `contained` | none of the above |

  Only `contained` counts as protected, and only against the server running code. A PC with an older key list than the tenant's newest is still `contained`, and is shown as holding an old list: a key that was removed is good there. What `P4.7` adds has a name of its own in that report. Every place that shows the mode for a tenant shows how many PCs are in each other state. A server that has been taken over can falsify all of this. The agent's local command says the truth on the PC.
- **SI-39.** *A tenant that leaves the mode* leaves on each PC (SI-7). The tenant's setting alone changes what the server sends, and every PC that holds an anchor goes on refusing unsigned scripts.

## 11. What each later step takes from here

| Step | Takes | Still has to decide |
| --- | --- | --- |
| `P4.6s` | SI-6, SI-11, SI-15 to SI-20, SI-31, SI-40 | Decided in [section 15](#15-the-signing-tool). `P4.6s2` still builds the withdrawal of SI-21 (SI-53) |
| `P4.6b1` | SI-4 to SI-14, SI-21, SI-23 to SI-25, SI-35 to SI-39, SI-42 | Decided in [section 17](#17-trust-on-the-pc-as-it-is-built), PR-200 to PR-202, PK-24 and MT-165 |
| `P4.6b2` | SI-7, SI-8, SI-31 | How the root holder's tool learns which PC it signs a trust change for, and how the file with the changes gets to the server and from there to each PC. The PC's half is built |
| `P4.6c1`, `P4.6c2` | SI-15 to SI-34, SI-41 | Decided in [section 19](#19-the-check-as-it-is-built), PR-203 to PR-205 and MT-166 to MT-168 |
| `P4.6d` | SI-15, SI-16, SI-19, SI-26, SI-27 | The new kinds: targets that are not known yet (an enrollment), the times, a count of runs in a list of its own (SI-27), and an end later than 30 days |
| `P4.6` | SI-33, SI-38 | The proof, and the table of SI-33 against the code |
| `P4.7a` | SI-19, SI-21 to SI-28, SI-33 | Decided in [protection-floor.md](protection-floor.md) |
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
9. **A PC that joined with a clock far behind.** The mark covers a wall clock that is up to 10 minutes behind. A hostile server can agree with a clock that is further behind, so that the command gives no warning. What ran in that time, before the PC joined, can then run once more. **An installation has no server's time to compare with** (SI-5), so it gives no warning in either direction. With a clock far ahead, the mark refuses every signature until then, the root holder's too, and only a new record on that PC helps. The console shows such a PC as `needs_repair` (SI-38). The same goes for a script that ran before the PC joined, or before its record was lost, if the operator's clock was more than 10 minutes ahead when they signed it.
10. **A signed `leave` hands the PC to the server.** A hostile server can deliver it and then run its own code there, or hold it for up to 30 days first. Nothing takes a trust change back but joining again or its end. Sign one only while the server is trusted. To remove an agent, sign a removal (PF-23).
11. **What the signing tool cannot see.** A server that has been taken over reads every secret an operator types for a script (SI-48). It can swap a PC for another one with the same name and tenant if the tool has not signed for that name before (SI-31, SI-49). It can say that signatures failed, have the operator sign again, and run each set once (SI-50). It can keep showing a request until somebody signs without reading.
12. **Everything D-13 already says:** none of this holds against somebody with `SYSTEM` on the PC, a stolen root key, or a changed signing tool.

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

## 15. The signing tool

Written 2026-12-23 for `P4.6s`. The tool is `ownrmm-cli` (D-3), on the operator's own PC. The routes it talks to are MT-163 and MT-164 in [multi-tenancy.md](multi-tenancy.md#signing-requests--2026-12-23-p46s). [The guide](../signing.md) says how to use it.

**The rule behind the rules.** The tool is the last place where a person sees what will run. So it takes three things from its owner and never from the server: the key, the trust line, and the act of signing. Everything else comes from the server and is shown before it is signed.

- **SI-43.** *Where a key is kept.* A private key is in one file, sealed with a passphrase: Argon2id (RFC 9106) with 256 MiB, 3 passes and 4 lanes over a salt of 16 random bytes, then XChaCha20-Poly1305 with a nonce of 24 random bytes. What the file says in the clear (its format, whose key it is, the public key, the tenant for a root key, the cost of Argon2id) is bound to the seal, so none of it can be changed. A file that asks for more than 1 GiB, 16 passes or 16 lanes is refused before any work.
  1. A passphrase has 12 to 128 bytes and is typed twice when a key is made. It is never an argument, a variable or a file.
  2. The tool never sends a key, a passphrase or a key file anywhere. No command prints a private key.
  3. A backup is a copy of the file. It is worth as much as the passphrase is hard to guess: somebody who has both the file and time can try passphrases on their own machine.
  4. The operator's key is in the account's own folder: `%LOCALAPPDATA%\OwnRMM\signing` on Windows, which does not roam to a file server, and `~/.config/ownrmm/signing` elsewhere, readable by that account alone. The root key is in a folder that its holder names, meant for a USB stick that is kept offline (Q-10).
  5. The tool never writes over a key file.
- **SI-44.** *What the tool knows by itself.* For each tenant the operator enters once: the trust line of SI-6, from whoever holds the root key and never from the server; a name of the operator's own choice; and the server's address. A request for a tenant that is not among them is refused. The screen shows the operator's own name for the tenant, never the server's. So a server cannot pass one tenant's PCs off as another's: the statement names the tenant by the identifier in the trust line that belongs to the name on the screen.
- **SI-45.** *How a request reaches the tool.* The operator starts the tool, and types a code of 8 characters that the console shows. The tool asks the server for the request of that code, over TLS 1.3, at the address of SI-44 and at no other: it follows no redirect.
  1. **Nothing the console shows is ever pasted into a command line.** A web page decides what is copied from it, so a server that has been taken over could put a command of its own in the clipboard and would have the operator's PC. The console therefore gives no command to copy and no button that copies the code, the guide says to type it, and the tool takes nothing but a code at that point: 8 letters and digits, with or without a dash.
  2. The code has 40 random bits, works for 30 minutes, for one request, and is stored only as its hash. With it one can read the request and hand in signatures for it, and nothing else: it starts no job.
  3. The code is not what protects a PC. A server that has been taken over can send whatever it likes for any code. SI-46 to SI-49 are what protects the operator then.
  4. *What was typed ahead is thrown away.* Before every question, every pause and the passphrase, the tool discards whatever is waiting in its input until nothing has come for a tenth of a second. An answer that arrives with more input behind it is thrown away whole and asked for again. So is one in which a key was pressed that writes nothing, such as Tab, an arrow or Delete: whoever presses it means another text than the tool has. At a pause, a key that stands in a burst of others turns nothing. The terminal echoes nothing by itself while the tool runs. So a paste can neither turn the pages, nor fill in a secret (SI-48).
  5. *Nothing the server says is repeated.* The tool chooses its own words by the known code of an error, and says `the server gave no usable answer` for every other. It never shows a message, an address or an instruction of the server's.
- **SI-46.** *It signs only what it showed.* Before it asks for the passphrase, the tool has shown all of this, in this order: the tenant; how the script runs, its time limit and its output limit; until when it is good; every argument, every parameter with its value, the standard input; every PC, with its name, its site and its identifier; and the whole text of the script, with its line numbers.
  1. A long request stops when the window is full and waits, so that nothing scrolls away unseen. The operator can ask for the rest at once. **It waits once more at the end of the script**, also then, because the summary that follows pushes the last page away. Leaving early signs nothing. The size of the window is read before every page, and a line that was broken for another size is shown again whole. The tool refuses to go on in a window of less than 60 columns or 15 lines.
  2. Nothing is shortened. What cannot be shown whole is refused, and so is standard input that is not text.
  3. The statement is made from the same value that was shown, in the same run of the tool. In code, only what was shown to its end can be signed.
  4. A short summary comes last, right above the passphrase: how many PCs, which tenant, until when, and every warning again.
- **SI-47.** *Safe to look at.* Every text that is not the tool's own is untrusted (AGENTS.md, section 8), names of PCs and sites included.
  1. A character is written as itself only if it is on a list of what every terminal draws in a place of its own: printable ASCII, and the visible characters of the blocks for Latin, Greek and Cyrillic, common punctuation and signs, and the scripts of East Asia. **Everything else is written as its number,** `<U+202E>`: control characters, what directs the order of text, spaces other than the ordinary one, what has no width or joins its neighbour, letters written from right to left, and whatever a later Unicode adds. A tab is written as an arrow and three spaces.
  2. A line ends at a line feed, or a carriage return and a line feed, and nowhere else. The tool says which of the two a text has, and warns when it has both.
  3. The tool counts, by itself, how many such characters a script has and in which lines, and says so. It also says how many characters are not ASCII, since a letter of another alphabet can look like a Latin one. It says as much of the names of PCs and sites, the arguments and the parameters.
  4. The tool breaks long lines itself, one column before the window's edge and at 120 at most, with everything it writes in front of the line counted, and any character outside ASCII counted as two wide. Each piece after the first begins with a mark of its own where a line number would be. So no text can end up where only the tool writes.
- **SI-48.** *Secrets are typed into the tool.* The request names the secret parameters and never has a value. The console does not ask for one, and the tool does, twice and unseen, after it has shown everything. So the server cannot replace a value the operator typed, and holds none before there is a job. The tool sends the values with the signatures. A secret that is not required may be left empty, and is then not part of the script. **The server learns every secret that is typed:** it has to deliver it. Until the run starts the honest server holds it in memory alone. The question says where the value goes, because a server that has been taken over could name a secret `PASSPHRASE`. A secret that equals the passphrase is not sent, and nothing is signed.
- **SI-49.** *What it refuses, and what it warns of.*
  1. It refuses a request that names a PC, a device key or a job twice, has no PC or more than 100, has an end that has passed or lies more than 30 days and 10 minutes ahead (SI-17), breaks a limit of PR-70, PR-71 or PR-150, or that an agent would refuse for its form. It also refuses a parameter that is both public and secret.
  2. It refuses to sign when the server has no key list for the tenant, when that list is not signed by the root of the trust line, has a serial below its lowest or has ended, and when the operator's own key is not on it. The PC would refuse all of those. Telling the operator now saves a day of waiting, and protects nobody.
  3. *Clocks.* It warns when the server's clock and its own differ by more than 5 minutes. It stops when its own is more than 10 minutes ahead of the server's, because every PC would refuse what it signs (SI-25). When its own is more than a day behind, it signs only after the operator has typed the date that its clock shows.
  4. It warns when two PCs of a request have the same name (SI-31), when the key list ends within 30 days (Q-141), and about the characters of SI-47.
  5. *What it remembers.* The tool keeps a record of what it signed, beside the operator's key: when, for which tenant, a hash of the script and what it is given, each PC's name, identifier and key, each `job_id`, and the end. It holds no secret and no script. It is written before anything is sent. From it the tool warns when the same script with the same parameters was signed for one of these PCs as another job, or with another end, and can still run, and when a name belonged to another PC (another key) the last time. Names are compared without regard to case. Entries go when they are over, but for the PCs that each name last stood for, and the oldest go when there are more than 10,000 PCs. A record that cannot be read is put aside, never written over. The record is a help: without it the tool still signs, and says that it is missing.
- **SI-50.** *The act of signing* is typing the passphrase, once, for every PC of the request. It comes last, and is what the server cannot know: whatever a page put in the clipboard, and whatever is typed ahead, signs nothing. An empty passphrase stops. Three wrong ones stop.
  1. The tool signs in a terminal only. With its input or output redirected it refuses, so that nobody builds a machine that signs whatever arrives.
  2. It makes one statement for each PC (SI-15), all with the same `signed_ms`, and a salt for each when there is a secret (SI-18).
  3. It sends back the signatures, the time and the `key_id` they were made with, the salts and the secrets, and no statement. The server makes each statement again from the request it sent, and stores it only if the signature fits. An honest server therefore notices at once if the two differ, and what a dishonest one stores is worth nothing on a PC.
  4. **Whatever the server answers, what was sent is signed.** A server that says `that failed` may keep the signatures and use them. So the tool says before it sends them until when they are good. After any answer but success it says that the server may have them all the same, and that signing again allows a second run. The whole exchange has 60 seconds, so that a server that answers a byte at a time cannot keep it from saying so.
  5. *Stopping.* Esc and Ctrl-C stop the tool at any moment, also while it opens the key or waits for the server. It looks once more right before the signatures leave. Until then stopping means that nothing was signed. After that it says what item 4 says.
- **SI-51.** *What the honest server does with them.*
  1. It accepts signatures only by a key on the tenant's list, for a request of an operator who may still act in that tenant, dated no more than 10 minutes ahead of its own clock (SI-25).
  2. Signatures start nothing. The operator's own session in the console starts the jobs, with everything that is judged for any run (MT-164). The console does it by itself when the page is still open.
  3. Each job is stored with its statement, as the envelope of PR-23, and with its salt, sealed as the secrets are. The audit entry `job.create` names the signing key by its `key_id`.
  4. The salt is erased whenever the secrets are, and the statement when the job has ended, however it ends. The database does both itself, so that no statement of the server can forget it.
  5. The statement and its salt go with the job's full offer to an agent that knows them (PR-203). To an older one the job goes as it did before, without them, and that PC does not check it.
- **SI-52.** *Making the root key and a list.* The tool does both without a network. A list travels as a file that the root holder uploads in the console: `{"format": 1, "trust": <the trust line>, "key_list": <the envelope>}`, at most 256 KiB.
  1. The root key is made for one tenant, whose identifier is in the console and in the key file. The tool shows the identifier it uses.
  2. *The base of a new list* is the copy beside the root key (SI-40). The holder also gives the tool the envelope that the console offers for download. If the server's is newer and signed by this root key, the tool says so and starts from that one. If it is older, the tool says that the server holds an old list. If there is neither, the holder has to say that this is the first list. **The tool never takes a trust line from a file**, and the download holds none.
  3. A key is added as a line of SI-40 with a name the holder types. The tool shows when the base was signed. Then every key on it is kept or removed by an answer of its own, each time: a copy that was restored from a backup looks like the right one, and a server can offer one just as old. Last it shows the new list whole, with each name and line, and asks for the passphrase.
  4. *The serial* is the higher of one more than the highest known, from its copy and from the server's file, and the signer's clock in seconds. A root key restored from an old backup therefore does not use a serial twice, unless its clock is behind as well. The life is 180 days unless the holder chooses another, up to 400 (Q-141).
  5. The copy beside the root key and the file for the upload are one and the same file. So the tool never knows less than what it gave away.
  6. The trust line is printed with the serial of the current list as its lowest. It is also written to a file beside the list, because it is longer than many windows are wide.
- **SI-53.** *Taking a statement back* (SI-21) needs a frame that carries it, which `P4.6b1` adds. The tool gets the command with it, in `P4.6s2`. Until then an operator cancels a job in the console (SI-22). The record of SI-49, item 5, has what a withdrawal needs after the server has erased the statement.
- **SI-54.** *Not on a PC that this server manages.* A server that has been taken over can run its own code as `SYSTEM` on any PC that does not check signatures. If the operator works on such a PC, it reads the key file and waits for the passphrase. So the tool makes and uses no key, an operator's or a root, on a PC where the OwnRMM agent is installed: where its program or its state is in the usual folder, or its service has the usual name. An install that was given other names for all three is not found, unless it says something by SI-74: that value is a trace too. There is no switch for it. SI-74 is the one exception, as the owner decided (Q-149): the agent on that PC enforces `script` itself.
- **SI-55.** *Where the tool comes from.* From where the server's own release came from, with its checksum, and never from the server or its console. The console offers no download, and the guide says why.

## 16. Independent reading of the tool

**The rules, 2026-12-23, before the code** (Q-87). Somebody who had not written section 15, MT-163 and MT-164 read them with thirteen cases and without the author's reasons. They found 1 critical, 10 major and 12 minor problems. All are corrected above.

- *Critical:* the operator's own PC may be managed by the same server, which can then run its code there and take the key. The threat model even assumed that such PCs are managed. The tool now refuses to work there (SI-54), and the assumption is corrected.
- *Major, about the tool:* a paste could turn the pages and fill in a secret (SI-45, item 4). A removed key could come back through a root key restored from a backup, together with an equally old list from the server (SI-52, item 3). Forty lines and 76 columns were fixed numbers, whatever the window (SI-46, SI-47). A server that says `failed` could collect several good sets of signatures (SI-49, item 5; SI-50, item 4). The console's download held a trust line, which SI-6 says must never come from a server (SI-52, MT-163). Nothing said where the tool comes from, or that the server's messages are not repeated (SI-45, SI-55).
- *Major, about the server:* an answer to `run` that was lost to a restart would have made somebody sign twice (MT-164, item 5). Ad-hoc scripts had no way in, and the rules did not say so (MT-164, Q-150). The hand-in did not name the time and the key. A `super_admin` would have been locked out.
- *Minor:* 30 days and a clock that is a little behind; a clock that is ahead is refused at the start and not at the end; a secret named like the passphrase; what the server learns of a secret; look-alike letters in names; proofs that go stale while somebody reads; sizes judged at the hand-in; a hand-in sent twice; a folder that roams to a file server; wiping by a timer; the wording of the permission table.

**The code, the same day.** Another reader read the tool, the server's half, the migration and the console against the rules, and ran parts of it. They found no way for a server to get a signature on bytes that the tool did not print. They found 5 major and 11 minor faults, all corrected.

- *Major:* the last page of a request was pushed away by the summary without a pause (SI-46). Look-alike letters were counted in scripts and names of PCs only (SI-47). The record of what was signed could outgrow its own limit and was then replaced by an empty one (SI-49). A server that sends a byte at a time could hold the tool open until the operator gave up, before it had said that the signatures were out (SI-50). An agent in another folder was not noticed (SI-54, where what is left is stated).
- *Minor:* marks that join their neighbour were taken for plain letters, so the list of what is hidden became a list of what is shown; line endings that a screen cannot tell apart; a window that shrinks in the middle of a line; keys that were dropped in silence; echo between two questions; a limit changed by one that hid an earlier signature; wiping that a compiler takes out; secrets that outlived a run whose browser had left; a cancel that answered `204` while the jobs were being made; a long script hashed a hundred times under a lock; the console asking for a secret it does not need.
- *Sound:* the order of authority and locks in every route, two runs at once, what is stored against what is sent, the trigger's states, TLS and the reading of answers, the binding of the key file, and AltGr.

**The corrections to the code, the same day.** A third reader, without the author's reasons, read those corrections alone and what was changed after the two trials of the guide. They ran the tests, took each correction out to see whether a test noticed, and used a real terminal. They found nothing critical: no signature on something that was not shown, and no key disclosed. They found 2 major and 7 minor faults, all corrected, and several corrections that no test held. Each has one now, but for the wiping and for hashing once, where a test would see no difference.

- *Major:* one control character in a script silenced the warning about letters that are not ASCII, because the two were counted against each other (SI-47). And, brought in by an earlier correction: with the terminal in raw mode, Ctrl-C was not heard while the key was opened or the server was awaited, and the signatures left all the same (SI-50, item 5).
- *Minor, in the tool:* the first letter of a paste could turn all the pages; an arrow or Delete was left out of a secret in silence; signing the same job again after a lost answer was called a second run; a list from the root holder's own old folder was taken for the server's without a word.
- *Minor, in the server and the console:* a cancel could fall between finding a request and counting its run; the console hid that a cancel had been refused; it offered an unsigned run while it did not know how the tenant runs scripts.
- *Also corrected:* a script's text was still hashed once for each job, and typed text was not wiped. Wiping is done as well as the language allows. A copy that the terminal, the system or the encoding of the hand-in made is out of reach.
- *The same reader then read these corrections,* and found 2 major and 1 minor fault in them, corrected as well. A server that gave a job's identifier twice with two ends silenced the warning about a second run, and the PC's ledger forgets the first at its end. After a cancel that failed, the console could still start the script by itself. The last key of a paste could still turn a page. These three corrections have a test each and were read by nobody but the author.
- *Not tried by anybody:* TLS time limits against a real TLS server.

## 17. Trust on the PC, as it is built

Written 2026-12-23 for `P4.6b1`. The frames are PR-200 to PR-202 in [protocol.md](protocol.md#trust-on-the-pc--2026-12-23-p46b1), what the server keeps is MT-165 in [multi-tenancy.md](multi-tenancy.md#what-a-pc-says-about-the-mode--2026-12-23-p46b1), and the installation is PK-24 in [installer.md](installer.md).

- **SI-56.** *The record's form.* It is one file, `trust.cache`, in the state folder, sealed like the agent's other records. The seal finds damage and proves nothing about who wrote it: the folder's protection does that (SI-9). Inside is a canonical object with exactly these members: `format` (`1`); `state` (`in_mode` or `left`); `anchor`, the trust line in force, only with `in_mode`; `key_list`, the envelope as it came, when there is one; `change_serial`, the highest serial of an accepted trust change, or 0; `floor_ms`, the signed floor when it was written; and `ledger`, with the mark.
  1. **A `format` or a member that the agent does not know makes the record unreadable.** An older agent that skipped a member would lose it at its next write, and a member that is lost could be a protection floor.
  2. *Room (PF-1, PF-13, PF-18, PF-23).* The record may have 2 MiB. A full key list and a full ledger take about a fifth of that. A later version adds the floor, the exceptions list and a removal under a higher `format`, and reads format 1 as a record that has none of them (PF-20). **While that version is on probation (PR-151) it writes the format it found**, or the older agent that comes back could not read the record.
  3. A record that cannot be read stays where it is until an administrator starts a new one or takes the PC out of the mode.
- **SI-57.** *One writer.* Two programs that both write the record could each undo what the other has just learned. So the service alone writes it while it runs. A local command leaves a request in the state folder, where only `SYSTEM` and Administrators can write, wakes the service, and waits for the answer. An installation writes the record only while the service is stopped (PK-24).
  1. *Requests.* Each has a file name of its own, made of its random identifier, and so has its answer, so two commands at once do not meet. The service takes a request away before it carries it out. It carries out none that is dated more than 5 minutes before or after its own wall clock. While the service is stopped, the commands that change something refuse and say so.
  2. *An answer that does not come.* The command waits for up to 2 minutes and then deletes its request. If the request was still there, nothing was done and nothing will be. If it was gone, the command says that it does not know, and to run `trust show`.
  3. Any user who is signed in may wake the service. It then looks for a request and does nothing else.
  4. *A record that cannot be read at this moment.* Another program can hold the file open. The service looks again every minute, and before a local command changes anything, so that a good record is not replaced for that.
  5. *Written first, used second.* If a write fails, the PC goes on as before and the answer says so. A write can also fail after the new file is in its place. What is on the disk counts at the next start. A join that fails puts the configuration back; if that fails as well, the PC goes by what is on the disk from that moment, which is "in the mode, and runs nothing".
- **SI-58.** *The commands,* run by an administrator on the PC:

  | Command | What it does |
  | --- | --- |
  | `ownrmm-agent trust show` | Says whether the PC is in the mode, its trust line, its key list with the names on it and its end, the mark, and what the agent enforces. It reads the record itself, also when the service is stopped, and asks the server nothing (SI-38) |
  | `ownrmm-agent trust join <trust line>` | Puts the PC in the mode (SI-5), with the mark. Under the anchor that is in force already, whatever lowest serial the line has, it changes nothing. Under another one, or beside a record that cannot be read, it refuses and names `new-record` |
  | `ownrmm-agent trust new-record <trust line>` | Starts a new record (SI-9, item 5), also with another root key or tenant. It keeps the key list if the new anchor accepts it |
  | `ownrmm-agent trust leave` | Takes the PC out of the mode (SI-7). It says that the server can then run anything here. In the place of a record that cannot be read it writes one that says that the PC has left, with the mark of that moment |

  The last three show the PC's own time and ask before they act. `--yes` answers in advance, for a script. A clock that is not the server's, or that cannot be compared (SI-5), needs `--accept-clock` as well. No command takes a trust line from the server or offers one. While an update of the agent is on probation, `join` and `new-record` refuse (SI-10).
- **SI-59.** *Going without is a choice.* A PC that enrolls for the first time is given a trust line or the words `ownrmm-allow-unsigned-scripts`. With neither, the installation stops and says so, and changes nothing. So an installation command that a server hands out without the trust line does not quietly give a PC without the mode. The words are kept in the configuration, so that a PC that has not enrolled yet is not asked again. They take no PC out of the mode: where there is a record or a trust text, they change nothing. A trust line that comes later takes their place.
- **SI-60.** *Scripts that were there before.* Whenever the agent finds that its PC is in the mode, at a start or when it joins, every job that was accepted without a statement and has no process ends as `failed_to_start`: nobody signed it (SI-72 is about the others). A script that is running goes on (SI-14), and it can be the very script that made the PC join (SI-37). In code, the part of the agent that starts scripts asks the part that keeps the PC's trust for leave each time (SI-70).
- **SI-61.** *An agent without the check* (SI-42, `P4.6b1`) in the mode, or one that cannot read its record, answers every full `job.offer` with `unsupported`, which is final. The operator sees at once that the script did not run, and nothing waits on the server for a later version of the agent. It reports an empty list of what it enforces, so it is counted as `not_enforcing` and never as contained.
- **SI-62.** *A removal that the server asks for* is refused in the mode, with `error` and `not_allowed` (SI-33), also one that was asked for before the PC joined, unless its report had been sent by then (PR-184). Such a report is sent once more, and if no receipt comes then, the removal is over. An administrator can remove the agent on the PC at any time. The honest server keeps a refused request as pending and sends it again at the next `hello`, so it is carried out should the PC leave the mode. `P4.7b` gives it an end.
- **SI-63.** *When something arrives.* The PC judges a key list by SI-13, a trust change by SI-7 and a withdrawal by SI-21, writes the record, and only then answers. Each of the three moves the signed floor. A withdrawal that the ledger has already is accepted and written no second time. A withdrawal also ends the job of that identifier, if the PC has one, as a cancel does. A trust change that is accepted takes effect for the next thing that is judged. After a `leave` the PC finishes clearing its configuration at the next start if it was cut off (SI-9, item 4), and until then the record says that it has left.
- **SI-64.** *A name that cannot be read is no name.* When Windows does not give the PC's name, the agent reports a fixed one in `hello`. A trust change is then judged as on a PC without a name, and refused (row 12 of SI-30).

## 18. Independent reading of the trust

**The rules, 2026-12-23, before the code** (Q-87). Somebody who had not written section 17, PR-200 to PR-202, MT-165 and PK-24 read them with fourteen cases and without the author's reasons. They found 1 critical, 6 major and 6 minor problems. All are corrected above.

- *Critical:* the agent erases an installer's input that was left over, whenever the server accepts it. On an enrolled PC it would have erased the trust line before the installation could read it, and that installation would have succeeded without joining (PK-14).
- *Major:* the server decided from an old report whether a PC needed the key list, so a PC that joined while it was connected got none until its next connection (PR-201). A first join that was cut off could not be done again (SI-9). A full disk could have left a PC that was outside the mode until its next start and in it afterwards (SI-57). An installation that Windows takes back weeks later, after a power cut, would have taken a working PC out of the mode (PK-24). A mark years ahead could be seen nowhere (SI-38, section 13). A command that had given up could still act (SI-57).
- *Minor:* a change that is sent again cannot be told from a wrong one (PR-201); waiting jobs were ended only at the moment of joining (SI-60); a removal that was refused stays pending (SI-62); `leave` beside a record that cannot be read (SI-56, SI-58); an earlier choice to go without (PK-24); and an update on probation that writes a newer record (SI-56).
- *Sound:* no frame without a signature puts a PC in the mode, takes it out or lowers what it holds; a cut at any point of a leave, a change of the root or a new list; keeping the ledger over a leave and a new record; and refusing a record with anything unknown in it.

**The code, 2026-12-23** (`P4.6b1`). Somebody else, who had seen none of it, read the agent's, the installer's, the server's and the console's part against the same rules. They found nothing critical, 2 major and 8 minor problems. All are corrected, and each correction has a test, but for the two in the guide and the one about the direct `install` command.

- *Major:* an installation that had nothing to do with the mode, and that Windows took back much later, would have undone a join that an administrator had made since, and an older program would then have run anything (PK-24, item 2). `ownrmm-agent install --trust` beside a running service wrote the mode to the disk and then failed, while the service went on as before (SI-57).
- *Minor:* a record that another program held open at the start counted as damaged until the next start, and its cure would have thrown it away (SI-57, item 4). A note of an installation that was cut off could be taken for one of the next (PK-24). A key list that was never answered held up every later one on that connection (PR-201). Whoever had the old root key could have used up the serials of trust changes for the new one (SI-9, item 5). A withdrawal that was sent again and again was written each time (SI-63). A removal whose report had left before the PC joined had no end (SI-62). The guide promised too much about a rollback and about clocks. Three tests proved less than their names said.
- *Sound:* there is one place where a script starts, and it is closed until the PC's trust has been read; no frame, order or timing takes a PC out of the mode or changes whom it trusts; a cut or a full disk at any point leaves the PC where it was, or running nothing; a standard user reaches neither the requests nor the input; and the server's locks, tenants and logs.

## 19. The check, as it is built

Written 2026-12-23 for `P4.6c`. The members of the frames are PR-203 to PR-205 in [protocol.md](protocol.md#signed-jobs--2026-12-23-p46c), and what the server does is MT-166 and MT-167 in [multi-tenancy.md](multi-tenancy.md#signed-jobs--2026-12-23-p46c). `P4.6c1` built SI-65 to SI-73, and `P4.6c2` SI-74 and SI-75.

- **SI-65.** *What is judged is what runs.* The agent makes one value out of what it was sent: the offer, with every member as it came. The check judges that value, and the process is made from the same value: its interpreter, text, arguments, parameters, input and time limit. Nothing that the process gets is read a second time from the job's files after the last check: the program file that the interpreter reads is written from that value. The interpreter's own reading of it is the one exception, in a folder that only `SYSTEM` and Administrators can write. The output limit alone may be lower than what was signed, because the connection's own limit can lower it (PR-140); it is judged as it was offered.
- **SI-66.** *What is kept with a job.* The file of PR-144, item 4, gains one member, `signed`, when the offer had a statement: the envelope as it came, the salt, the names of the secret parameters, the output limit as it was offered, and, when the check has passed, what a withdrawal of this statement would say (`statement_id`, `signed_ms`, `expires_ms`; SI-22). It is written before the journal, as the rest of that file is, and deleted with it. A PC outside the mode keeps `signed` too, without the last part, because it may join while the job waits. An older agent that an update goes back to (PR-151) cannot read a file with this member, and ends such a job as `failed_to_start`. The operator signs again.
- **SI-67.** *At the offer.* A PC in the mode first gives the answers of PR-74 that end a job (`expired`, `unsupported`, `invalid`), then those of SI-30, and only then `busy` and `journal_full`. An offer without a statement is `unsigned` before rows 1 to 3 of SI-30: no list and no time could let it through, so it does not wait for one. A PC that cannot read its record (SI-9, item 2) judges nothing. It answers `no_record`, which can pass like the three of SI-41: another program may only have held the file open. If the cure is a new record, the new mark refuses what was signed before, and the operator signs again.
- **SI-68.** *While a job waits.* Before the agent makes an attempt (PR-153, item 1), and before it asks again with one, it judges the job as SI-29 says, with the attempt's own entry in the ledger if it has one. A refusal that can pass makes no attempt and asks for nothing. It is looked for first, without reading the job's files, so that a PC without a key list does no work. A final refusal ends the job (SI-41). **An attempt that exists and meets a refusal that can pass** keeps its nonce and gives up its running place until it asks again. It does not count as running for an update meanwhile (PR-130, WU-39).
- **SI-69.** *The start,* in this order, for a PC in the mode:
  1. the grant is judged (PR-153, item 4, the first time), and the job's files are read once;
  2. the job is judged. If this attempt has no entry in the ledger yet, that is `check_script`, and what it returns is used up by writing the ledger. Otherwise it is `check_start` with the attempt's own entry;
  3. the record with the new entry is durable. The same write moves the signed floor to the statement's `signed_ms`, and forgets the entries that SI-27 lets go. If it fails, the entry does not count, and the attempt has none;
  4. the journal's `running` is durable;
  5. the grant is judged the second time, and then `check_start`, with the clocks, the name and the ledger of that moment;
  6. the nonce is spent and the process is created with the leave that `check_start` gave.

  A final refusal at item 2 or 5 ends the job by SI-41. After one that can pass, and if the ledger or the journal cannot be written, nothing starts, and the attempt lives on as SI-68 says.
- **SI-70.** *No process without leave.* In code, the one function of the job engine that creates a process takes a **leave** and uses it up. There are two ways to get one, both in the part that keeps the PC's trust: `check_start`, or that the PC is not in the mode at that moment. The engine has no switch of its own that says whether it may start something unsigned.
- **SI-71.** *A job that ends without a process is over for good.* When the PC has judged a job and accepted it, and it then ends without a process, whatever the outcome, its statement goes into the ledger as withdrawn. Otherwise a server that makes the journal forget (PR-81) could offer again what the operator was told is over, and has perhaps signed anew. The same holds, again whatever the outcome, if the PC had not judged the job, or cannot read what it kept (another program may only have held the file open): it then uses the job's identifier and end from the journal, and as the time of the signature its own wall clock and 24 hours, which no accepted signature can be past (SI-25).
  1. *The ledger first.* The entry is durable before the journal says that the job has ended, and before the result is sent. A crash in between finds the job waiting and the statement withdrawn, and ends it.
  2. *If the record cannot be written, or cannot be read,* the job does not end yet. It starts nothing from that moment, and the agent tries again while it is connected, at most once in 30 seconds and at once when what it trusts has changed. So the server never hears that a job is over while the PC could still forget it. After a restart the job is judged as any that waits, and the honest server sends its cancel again (PR-156, item 4).
  3. *If the journal itself is lost* (PR-137), nobody can say which jobs waited. What their files still say goes into the ledger before the files are deleted. The server records such a job as `lost`, which never means that it did not run. If the record cannot be written at that moment either, a statement that was waiting can still be offered until its end.
- **SI-72.** *A job without a statement* that waits when the PC joins, or at a start of the agent, ends at once (SI-60): no row of SI-30 can let it through. While the record cannot be read it waits instead, because the PC may have left the mode. A file that cannot be read says nothing about a statement: that job ends as `failed_to_start` when it would start, and nobody calls it `unsigned`. One that has a statement goes on waiting and is judged as SI-68 says. If it was signed before the PC joined, the mark refuses it.
- **SI-73.** *What a PC in the mode says about itself.* It reports `script` in what it enforces (SI-38). It reports that also while it cannot run anything, since it refuses then as well. `trust show` says it on the PC.
- **SI-74.** *Asking the agent on this PC* (Q-149). The signing tool may use an operator's key on a PC that has the agent, if that agent itself says that it enforces `script` for a tenant and root key that the tool's owner has entered.
  1. *The answer* is one text value, `State`, in the registry key `HKEY_LOCAL_MACHINE\SOFTWARE\OwnRMMAgentState`, in the registry's 64-bit view on both sides: `ownrmm-agent-state-v1 <process id> <what it enforces, joined by "+"> <the trust line in force>`, with one space between the parts. Only `SYSTEM` and Administrators can write below `HKEY_LOCAL_MACHINE\SOFTWARE`, and every user can read there. So another user's program, or any program without administrator rights, can neither write it nor stand in for whoever answers, as it could with a named pipe or a port. The agent opens nothing that somebody can connect to. It makes the key volatile, so that it does not outlive a restart of Windows, and sets its owner and its protection itself each time, also on a key that is there already: `SYSTEM` and Administrators write, users read.
  2. *When.* The service deletes the value first thing when it starts. It writes it once it has read its trust, and again whenever that changes, and only while the PC holds an anchor that it can read. It deletes the value, and the key, when it stops. It deletes the value **before** it lets go of the anchor, for a leave as for another root key: if it can neither delete nor overwrite it, it refuses the change, with `not_stored`. A process that never could say anything has nothing to take back, and can always leave. Only the process that is the service writes it.
  3. *What the tool asks.* It reads the value, and asks Windows' service manager whether the service `OwnRMMAgent` is running and with which process id. It asks Windows' own `reg.exe` and `sc.exe` in `C:\Windows\System32`. Where Windows is somewhere else, or the environment says so, it starts nothing at all, because any user may have made that folder there, and no key is used on that PC, with an agent or without one. The two have to be the same, so a value that an agent left behind when it was killed counts for nothing. What is enforced has to hold `script`, and the trust line has to have the tenant and the root key of one that the owner entered with `add-tenant` (SI-44). A PC can be in the mode and trust an attacker's root key, if the server was already taken over when it joined (SI-37).
  4. *How often.* It asks when the command starts, again right before it asks for a secret or the passphrase, and again before it opens the key or makes one. The commands of the root key ask as often. An operator may read a script for ten minutes, and the PC can leave the mode meanwhile.
  5. *Anything else refuses,* as before (SI-54): no value, another form, a service that does not run or has another name, an answer of Windows that the tool cannot read, a trust line that the tool does not know. The tool says which tenant to enter first when that is the reason.
  6. *Only for `sign` and `new-key`.* The commands that use the root key refuse on every PC with an agent. That key is used twice a year, on a PC that no server manages.
  7. *Two agents on one PC,* the second under another service name. When one of them starts or stops, it deletes the other's value, and the tool refuses until the other one has started again. If the one that is called `OwnRMMAgent` enforces and the second does not, the tool cannot know that: such a PC is no place for a key.
  8. *What it does not prove.* Whoever is `SYSTEM` or an administrator on the PC can write the value, and so can whatever a server left there before the PC joined. They can also read what is typed, so nothing is lost by it. A PC that had an agent without the mode, and that may have been misused then, is not the place for a key: the guide says so. A program of the operator's own account can read the key file and wait for the passphrase without any of this. The mode does not yet stop a server from weakening the PC's Defender (`P4.7b`).
- **SI-75.** *A one-off script* (Q-150) is a run whose text is in the request and not in a library. The console sends the text, the arguments, the public parameters, the standard input, the names of the secret parameters and the limits (MT-168). The tool shows and signs it exactly as a library script (SI-46). It learns that the text is in no library by nothing that it would believe, so it says nothing about it.

## 20. Independent reading of the check

**The rules, 2026-12-23, before the code** (Q-87). Somebody who had not written section 19, PR-203 to PR-205 and MT-166 to MT-168 read them with thirteen cases and without the author's reasons. They found nothing critical, 7 major and 13 minor problems. All are corrected above.

- *Major:* a cancel could get lost when the ledger could not be written or read, and the script could be offered again (SI-71). The same held for a job that ended without a process in another way (SI-71). A job without a signature that was on its way when a tenant turned the setting on would have held a place on the PC for a month (MT-166). A reason that can pass would have been shown beside a script that ran later (MT-167). A job without a signature waited for a key list that could not help it (SI-67). An attempt whose list ended at the wrong moment would have blocked updates for as long as the job lived (SI-68). The signing tool asked the agent once, and the PC could leave the mode while the operator read (SI-74).
- *Minor:* what waiting for a new record is worth (SI-67); an entry that says too early a time (SI-71); an update that goes back (SI-66); what the interpreter reads by itself (SI-65); the form of the agent's answer and which view of the registry (SI-74); which routes ask for a proof (MT-168); what turning the setting on and off does to what waits (MT-166); and four older rules that said something else.
- *Sound:* one value is judged and run; the ledger is durable before `running`, and `running` before the process; what a PC enforces does not depend on what a server announces; the salt goes with the secrets; and no order of joining, leaving and a new record gives a second run.

**The code, 2026-12-23, before it was tried on Windows** (Q-87). Somebody who had not written it read `P4.6c1` against these rules, tried cases of their own on the simulated agent, and broke the code in 14 places to see whether a test noticed. They found no way for a server that was taken over to run its own code, an altered script, a script on another PC, or one statement twice. They found nothing critical, 1 major and 7 minor problems, and 12 of the 14 changes went unnoticed.

- *Major:* a job whose file could not be read ended as `failed_to_start` or `expired` without an entry in the ledger, so its statement could still be offered and run once, although the operator had been told that it was over. The console then also said that nobody had signed it. SI-71 excused only `cancelled`; it now holds for every outcome.
- *Minor, corrected:* a lost journal (SI-71, item 3); an end that was tried again at every turn of the loop while the disk was full (SI-71, item 2); a statement too large for the job's file, which left the script behind on a PC outside the mode; a PC that repeats a `trust.report` drew the same offers again and again (PR-204); a reminder that a replaced connection did not send (MT-166, item 5); what the console says about scripts that a PC has already accepted; and two missing rows in [security.md](../security.md).
- *Tests:* each of the 14 changes, and one for each correction that the agent makes, is now noticed by a test.
- *Sound:* one place creates a process, and it needs a leave; every doubt about the record ends in "runs nothing"; the order and the outcomes are those of SI-30, SI-41 and SI-67; secrets stay out of logs and `Debug`; and old and new peers do as PR-203 says.

**The code of SI-74, SI-75 and MT-168, 2026-12-24** (`P4.6c2`, Q-87). Somebody who had not written it read the agent's word, the tool, the server's half and the console against the rules, compared the merged code for library and one-off runs with what was there before, and tried cases and broken versions of their own. They found nothing critical, 1 major and 9 minor problems, and six gaps in the tests. The unsigned routes do what they did.

- *Major:* where Windows is not on `C:`, any user may make `C:\Windows\System32` and put programs there. The tool started them before it noticed, in the account that has the key, and could then take the PC for one without an agent. It now looks first and starts nothing (SI-74, item 3).
- *Minor, corrected:* the commands of the root key looked only once; a one-off run with secrets could be signed although it was too large to run; `reg.exe` ends with the same number for "not there" and for a failure; a damaged file of tenants stood in the way on a PC without an agent; a PC that had never said anything could be kept from leaving; the service now deletes the whole key when it starts, so that an open handle to it is worth nothing; the console kept three days for a run that was not signed after all; and one message said more than the tool knew.
- *Named, and not changed:* two agents on one PC (SI-74, item 7).
- *Tests:* arguments and standard input are now followed to the PC, signed and unsigned, and each gap has a test that notices the change it was shown with.
- *Sound:* the order around a leave and a new root key, the process and the value, roles and proofs of the one-off route, repeats after a restart, and what is logged.
