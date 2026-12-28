# The protection floor

How a PC refuses to have its protection lowered by a server that has been taken over. This is the second half of "hacked server, safe fleet" (D-29). The first half, that a server cannot run its own code there, is [signed-intent.md](signed-intent.md).

**Status:** written 2026-12-23 for `P4.7a`. The list of every policy value, the comparison, the signed payloads and their test vectors are in `ownrmm_policy::floor` and `ownrmm_proto::intent::protection`. **No PC keeps a floor yet, so a server that has been taken over can still lower a PC's protection today.** `P4.7b` builds the check on the PC, and `P4.7` builds the signing and proves it all against a hostile server.

**How to read it.** Every rule has an identifier (`PF-1`, `PF-2`, ...) that never changes and is never reused. A test that proves a rule names it. "The mode" is signed-script mode, and "operator key", "key list", "ledger" and "mark" mean what [signed-intent.md](signed-intent.md#2-words) says. **The floor here is about protection. The *signed floor* of SI-23 is about time, and is always called that.**

**What it rests on.** D-13, D-17, D-18 and D-29 in [BUILD.md](../../BUILD.md#settled-decisions); Q-123, Q-132 and Q-140 to Q-143 in [decisions.md](../decisions.md); SI-1 to SI-42; PR-92 to PR-96, PR-168 to PR-171, PR-183, PR-194; DF-19 to DF-64; WU-52 to WU-93; MT-53 to MT-63, MT-96.

Contents: [1. What needs a signature](#1-what-needs-a-signature) · [2. The floor](#2-the-floor) · [3. Every policy value](#3-every-policy-value) · [4. What a PC compares with](#4-what-a-pc-compares-with) · [5. Signed exceptions](#5-signed-exceptions) · [6. How an exception ends](#6-how-an-exception-ends) · [7. Removing the agent and restarting a PC](#7-removing-the-agent-and-restarting-a-pc) · [8. What remains](#8-what-remains) · [9. What each later step takes](#9-what-each-later-step-takes-from-here) · [10. Independent reading](#10-independent-reading)

---

## 1. What needs a signature

For a tenant in the mode. Everything else is as before.

| No signature | An operator's signature |
| --- | --- |
| Turn a protection on, move a rule from audit to block, take an exclusion away | Turn a protection off, move a rule from block to audit, add an exclusion |
| Add a PC, also to a site with exceptions that were signed for the tenant | Switch Defender to observation only |
| Move a PC to another site, tag or ring, unless its policy there is weaker and nobody signed for that | Let OwnRMM take over updates from Windows, once for a tenant, and later change its windows or how it restarts PCs |
| Approve an update, install it now, lift a hold, include more kinds of updates | Decline or hold an update, leave out a kind of update, approve updates by hand, or let them wait longer than 14 days |
| Remove the agent on the PC itself, or restart a PC from the console | Remove the agent from the console |

The few settings that are not named here are in section 3. One signature covers a whole tenant, the PCs that are added later included (PF-13). It is made with the tool and the key that sign scripts.

## 2. The floor

- **PF-1.** *What it is.* A PC in the mode remembers, for each setting of its policy, the weakest value it may be given without a signature. That is its **floor**. It is the PC's own and is kept in the record of SI-9, so only `SYSTEM` and Administrators can write it.
- **PF-2.** *Raising is free.* A policy in which every setting is at or above the floor is accepted. It needs no signature, no key list, no server time and no question. The floor then rises to it: what a PC was given once, it does not give up on the server's word.
- **PF-3.** *Lowering is refused whole.* If one setting is below the floor and no exception of section 5 covers it, the PC refuses the whole policy. It keeps the policy it has, online and offline. It says which settings were too weak, by name and at most 32 of them, to the server and in the Windows event log. It names no value.
  - A PC that refuses a policy and holds none, as a new one may, holds Defender to its floor until it accepts one. A PC that was sent nothing changes nothing (PR-93).
- **PF-4.** *What the PC does not know.*
  1. **A value of a known setting that is not classified, or that this version of the agent does not know, is below every floor.** Taking it would switch the setting off.
  2. A whole setting, or a key of a map, that the agent does not know changes nothing on the PC. So it is accepted and reported as MT-61 says. The keys of `update_decisions` are the exception, because one of an unknown form may be meant for any update: section 3 has them. When a later version of the agent learns it, its floor starts at the value of section 3.
  3. A setting or a family that is *missing*, although the agent reads it, is at the floor: a server that is older than the agent leaves it out (PR-95). The PC goes on with what it held there, the floor does not move, and the report says so. Leaving something out therefore switches nothing off.
- **PF-5.** *What is enforced is never below the floor.* The agent raises the policy it holds to the floor each time it uses it. The two can differ when an exception has ended (PF-16), after a crash (PF-7) or after an update of the agent (PF-4). A value that was raised in this way is reported.
- **PF-6.** *Stronger on the machine stays.* DF-61 lets a value that an operator set lower a stronger one that is on the machine, and the policy itself says whether an operator set it. In the mode that is the server's word. So there the agent leaves a stronger value alone, whatever level the policy names. The exception is a value that needed an item of section 5, or that an item names exactly: it is written as it stands, for as long as the item is good. The PC remembers that beside the floor.
- **PF-7.** *In what order.* The record is written first, with the new floor and the ledger entry of PF-14 in one write. The policy goes into the cache after that, and `policy.ack` last. A crash in between leaves an old policy under a new floor. The server then sends the policy again, and nothing in it is below the floor.
- **PF-26.** *Judged again.* When a tenant's exceptions list arrives, the PC judges the policy it holds once more, with the same rules. So an exception that is renewed before its end goes on, though the policy did not change. If the policy it holds would now be refused, nothing changes. **A statement for one PC is never judged with the policy the PC holds**, because that would use it up before the policy it was signed for: it is judged only with the policy that comes with it (PF-14). To renew such an exception, the server sends the same policy again with the new statement.
- **PF-8.** *The server's own bookkeeping is not judged.* Which level set a value, which lock holds it and what a lock refused is about who may change what on the server. The PC compares only what would be enforced. The one exception is the *scope* in section 3.
- **PF-9.** *No way back through an old program.* As SI-10: a PC with a floor never installs or restores a version of the agent that does not know the floor. So the first floor is written only when no update of the agent is on probation (PR-151), and the update that brings the floor can still be taken back. An agent that is in the mode and has no floor yet does not say that it enforces `protection` (PF-22).

## 3. Every policy value

- **PF-10.** *The kinds.* Each setting has one rule, and `ownrmm_policy::floor` holds this table as data. A test compares it with what a compiled policy holds, so a setting that is added and not classified fails the build or a test. The rules:

  | Rule | A new value is at or above the floor when |
  | --- | --- |
  | **graded** | it is the same or stronger in the setting's order |
  | **list** | it has no member that the floor does not have. Each member stands for itself |
  | **as signed** | it is the same. Both directions can hurt, so any change needs a signature |
  | **up to a limit** | it is within the limit, or no further from it than the floor is |
  | **free** | always: it cannot weaken a PC |

**Defender** (`defender`, [defender-baseline.md](defender-baseline.md#4-the-settings)). The floor starts at the built-in values of schema `1.0`, version 1.

| Setting | Rule | Weakens |
| --- | --- | --- |
| `realtime_protection`, `behavior_monitoring`, `ioav_protection`, `script_scanning`, `cloud_protection`, `block_at_first_sight` | graded: `off`, `on` | turning it off |
| `network_protection` | graded: `off`, `audit`, `block`, with scope | a lower value, or giving the setting back to the built-in level (DF-19) |
| `pua_protection` | graded: `off`, `audit`, `block` | a lower value |
| `sample_submission` | graded: `never`, `prompt`, `safe`, `all` | a lower value |
| `cloud_block_level` | graded: `default`, `high`, `high_plus`, `zero_tolerance` | a lower value |
| `cloud_extended_timeout_s` | graded: more is stronger | a shorter time |
| `asr_rules`, each of the 19 | graded: `off`, `unmanaged`, `audit`, `warn`, `block`. Rule 3 with scope (DF-22) | a lower value |
| `exclusion_paths`, `exclusion_extensions`, `exclusion_processes`, `exclusion_ip_addresses`, `asr_exclusions`, `asr_rule_exclusions` of each rule | list | one more member, compared byte for byte |
| `remove_unlisted_exclusions` | graded: `off`, `on` | turning it off |
| `server_primary_antivirus` | graded: `third_party`, `undeclared`, `defender` | saying that another product protects a server, or that nobody has said |
| `enforcement_mode` | graded: `observe`, `enforce` | observation only |
| `expect_tamper_protection` | graded: `off`, `on`, with scope (DF-43) | turning it off |
| `signature_max_age_hours`, `drift_interval_minutes` | graded: less is stronger | a longer time |

*Scope.* For three settings the policy does more when a level other than the built-in one set the value. Once such a value was accepted, every value from the built-in level is below the floor, a stronger one too, because it may not be applied at all. An item of section 5 covers its value from either source.

**Windows Update** (`windows_update`, WU-53). Nothing on a PC reads this family before `P3.2d`. The floor starts at the values in the last column.

| Setting | Rule | Weakens | Starts at |
| --- | --- | --- | --- |
| `update_plan`: `enforcement_mode`, `windows_automatic_updates`, `maintenance_windows`, `restart_policy`, `notice_minutes`, `snooze_minutes`, `snooze_limit`, `away_sessions` and `notice_message` together | as signed, **all nine as one value** | see below | WU-53: `observe`, and the built-in rest |
| `classifications`, each | graded: `exclude`, `include` | leaving a kind of update out | WU-53 |
| `own_ring_approval`: `ring_approval` of the PC's own ring | graded: `manual`, `automatic` | updates that wait for a person | `automatic` |
| `own_ring_wait_days`: `ring_wait_days` of the PC's own ring | up to 14 days | waiting longer than that | 14 |
| `held_updates`: the keys of `update_decisions` with `hold` or `decline`, or with a decision that the PC does not know, and a key of a form it does not know unless it is an `approve` (WU-54). A hold behind an approval counts too (WU-61) | list | one more key. A `hold` that becomes a `decline`, or the reverse, is the same | none |
| `approved_updates`: the keys of `update_decisions` with `approve` | free | | |
| `metered_downloads` | graded: `pause`, `allow` | pausing | `pause` |
| `minimum_free_disk_mb` | graded: less is stronger | asking for more free space, so that a small disk is never updated | 10,240 |
| `licence_terms` | graded: `needs_attention`, `accept` | going back to asking | `needs_attention` |
| `optional_updates`, `scan_interval_hours` | free | a preview is no protection, and a scan is at most a day away | |

*The update plan.* Each of the nine can hurt in both directions. `observe` stops installing, and `enforce` with a window stops Windows' own updating (WU-16). A window at a time when the PC is off installs nothing, and more windows allow more restarts. A shorter notice restarts people sooner, and one that is longer than the window never restarts at all. People take what the message says for the word of their IT department. A plan with a window that the PC cannot read is unknown as a whole (PF-4). Together they decide more than each alone: `enforce` with a window and without a restart holds Windows back and never finishes an update. So an operator signs the nine as one plan, and a tenant whose sites have different windows has one item for each plan.

- **PF-11.** *A ring is an ordinary place to be.* A PC sees only the wait and the approval of its own ring. Its floor is about that effect and not about a ring's name, so it stays when the ring changes. Moving a PC between the rings as they are built in needs no signature: its updates wait at most 14 days from their release evidence (WU-48, WU-56). *Decided by the owner (Q-157).* A ring that is missing or unknown counts as `manual` (WU-55).
- **PF-12.** *The start is fixed.* The floor of a new PC starts at the values above and not at whatever a later agent or server builds in. Otherwise an agent that is newer than its server would refuse the server's built-in policy, and no PC could be added. Changing a start value is a change of this document.
- **PF-27.** *A window by two clocks.* The time in a window comes from the server (WU-57), so a server could say on Tuesday at eleven that it is Sunday at two. In the mode a slot (WU-69) counts only while it is open by the machine's own wall clock as well. If several do, the one that began first is in use, and the time that is left is the smaller of the two. The same goes for every restart by policy that needs a window (WU-74, WU-79). A wall clock that is wrong then costs an update its window, and is reported.

## 4. What a PC compares with

| When | The PC compares a policy with |
| --- | --- |
| It has just enrolled, with an anchor | the start values of section 3, and the tenant's signed exceptions. So the first policy cannot be weaker than the built-in one unless an operator signed that |
| It joins the mode later (SI-5) | **the policy it holds at that moment.** Nothing stops working on that day. The local command lists every setting that is weaker than its start value, because joining accepts it: whoever held the server before could have put it there (as SI-37 says of the root key). With no policy it can verify: the start values |
| It was off for months | its own floor, which does not age. Exceptions whose end has passed are over (PF-16). It gets the newest exceptions list before its policy. What was signed for this one PC meanwhile may have ended, and is signed again |
| It lost its policy cache | its own floor, which is in the record and not in the cache. Until a policy arrives it holds Defender to the floor. For updates it does nothing and leaves what WU-16 wrote, as WU-4 and WU-57 say |
| It lost the record, or cannot read it | nothing: it accepts no policy, keeps the one it has and says so (SI-9, item 2). A new record, started on the PC (SI-9, item 5), keeps the old floor if that can still be read. If it cannot, it starts as a PC that joins |
| It moved to another site, ring or tag | its own floor. **A PC cannot know that it was moved**: the server says so. It sees a policy that is stronger, or one that is weaker and needs an exception. One that was signed for the tenant is already there |
| It was put back to an earlier state | the floor of that state. What was signed since can be used again until it ends (section 8, item 3) |
| It enrolls again on the same machine | its own floor. The record stays, and the policy cache does not |
| It left the mode with a signed `leave` | nothing: outside the mode there is no floor. The leave drops the floor and every exception. It keeps the ledger and the time of the newest list (SI-8). If it joins again, it starts as a PC that joins |
| Its root key was replaced (SI-7) | its own floor. The exceptions list is judged by the new key list, so somebody on that one signs it |

- **PF-20.** *An agent that learns of floors.* A record that was written before the agent knew a floor has none. The PC then starts one as if it joined at that moment, once, and when PF-9 allows it.

## 5. Signed exceptions

- **PF-13.** *For a tenant.* The tenant's **exceptions list** says what its PCs may have below their floor. It has the purpose `ownrmm.v1.protection`, is signed by an operator key with the use `script`, and has at most 128 KiB:

  | Member | Value |
  | --- | --- |
  | `format` | `1` |
  | `kind` | `tenant` |
  | `tenant_id` | the tenant |
  | `signed_ms`, `expires_ms` | when it was signed, by the signer's clock, and until when it can be used: at most 400 days later |
  | `exceptions` | at most 1,024 items |

  An item is `{"family", "setting", "value"}`, and `until_ms` when it ends by itself (PF-16). `setting` is a name of section 3. A map has one name for each key: `asr_rules.<GUID>`, `asr_rule_exclusions.<GUID>`, `classifications.<name>`. `value` is what the setting may be lowered to: a string, an integer, or for `update_plan` an object with its nine members. For a list it is one member. A name has 1 to 128 characters from `a-z`, `0-9`, `_`, `-` and `.`, and a string 1 to 512 bytes with no control character.
  1. There is one list for a tenant, and the newest replaces the older one whole, as with the key list. So whoever signs sees everything that is allowed, and a PC that is added next month gets the same list. A newer list is one with a later `signed_ms`. The PC keeps the latest it has accepted, and refuses another list that is not later (`stale_serial`). There is no number of its own to use up: SI-25 lets nobody sign further ahead than 10 minutes. The tool takes a time after that of the list it starts from, and the honest server refuses a list that is not later than its own.
  2. **It holds for every PC of the tenant.** An operator may mean one site, but only the server knows which PC is in which site. A server that has been taken over can give any PC of the tenant whatever is on the list. An exception that must not reach every PC is signed for one PC.
  3. It is judged by the key list of now (SI-14). When the key that signed it is removed, nothing more is lowered by it, and what is in force stays (PF-17). So whoever removes a key from the key list has somebody else sign the exceptions list, and the console asks for that.
  4. The tool proposes 365 days (Q-155), and the console warns 30 days before. After its end what is in force stays. But a new PC, and one that moves to a site with an exception, refuses that policy until somebody signs the list again.
- **PF-14.** *For one PC.* The same purpose with the `kind` `pc`: `format`, `kind`, `tenant_id`, `target` (SI-15), `statement_id`, `signed_ms`, `expires_ms` (SI-17) and `exceptions`, 1 to 1,024 items, in at most 128 KiB. It travels with the policy it is for, and is judged with that one alone (PF-26). It is used once: when that policy is accepted, its identifier goes into the ledger, also if nothing in the policy needed it. After that it lowers nothing again. An operator can withdraw one that was not used (SI-21).
- **PF-15.** *What an item covers.* An item covers a value of its setting that is at or above the item's own value, by the rule of section 3. An item whose family, setting or value the PC does not know covers nothing, and the rest of the list still counts. Any member that is not named here makes the payload `malformed` (SI-19). Items are in ascending order of the bytes of their canonical form, and none is there twice. Several items may name one setting. If several cover a value, the one that ends last counts, and one without an end lasts longest.
- **PF-18.** *Checking one,* in this order. The first thing that fails is the answer, with the names of SI-30: a key list; the server's time; the end of the key list; the purpose, and a size of at most 128 KiB; the signer; the signature; the format and the kind; the form, and the smaller limit of the kind; the tenant; for every kind but `tenant`, the target (rows 11 and 12 of SI-30); the times, by the three clocks of [section 6](signed-intent.md#6-time). Then for `tenant` that no later list was accepted, and for every other kind the ledger and the mark (row 15).
  - *The mark is not for the tenant's list.* It guards against a second run, and a permission that stands is no run. A PC that joins in March can use the list of January.
  1. The list is stored in the record as it was signed, and is checked again each time a policy needs it.
  2. The server sends the key list first, then the tenant's list, then the policy, with the statement for this PC if there is one.
  3. If a policy was refused and somebody signs for it later, the policy is sent again. PR-95 forbids that for an unchanged policy, so `P4.7b` adds this case.
- **PF-19.** *Why the same key.* A key that may sign scripts can already run anything as `SYSTEM`, turning Defender off included. A second kind of key would be more to manage and would stop nobody. What Q-142 accepted holds here too: the PC checks a key and not a role.

## 6. How an exception ends

- **PF-16.** *By itself.* An item with `until_ms`, at most 400 days after `signed_ms`, is over as soon as one of the three clocks of SI-23 has reached that time. The setting goes back to the floor it had before, on the PC alone, online or offline.
  1. **A policy that still has the value is not refused.** The PC raises it (PF-5) and reports that. Otherwise the first change after the end, a stronger one too, would be refused until somebody had tidied up. The PC remembers the value for that, until a policy without it arrives. The same holds for a new PC whose list has an item that is over.
  2. Each setting, each key of a map and each member of a list has at most one such exception at a time. A later one takes its place, and what it goes back to stays.
  3. When a stronger value is accepted before the end, the exception goes no further than that value from then on. A statement for one PC cannot bring the weaker one back. An item on the tenant's list can, until it ends (PF-17).
  4. When an update plan ends, what the PC enforces from then on counts for WU-16 and not what the policy says: with the plan that observes, it takes back its hold on Windows' own updating.
  5. An exclusion that ended is removed from Defender as DF-63 says. If the agent has lost the record of what it added, it stays there as unlisted and raises the alert of DF-34.
- **PF-17.** *By a stronger policy.* An item without `until_ms` lowers the floor for good, to the value the policy has and not further. It ends when a policy with a stronger value arrives, which needs no signature. **It never ends because a list, a key or a statement has ended.** An exclusion that a clinic's software needs must not go away on a date that nobody chose.
  - After such a raise, a statement for one PC is used up. The tenant's list still allows the weaker value until a list without it is signed, so a server that has been taken over could lower it again. The console says so when a policy no longer needs an item, and offers the shorter list to sign.
- **PF-21.** *The clocks can only end it.* A server that lies about the time can end an exception too early, which raises protection, for as long as it lies. It cannot keep one alive.

## 7. Removing the agent and restarting a PC

- **PF-23.** *A signed removal (Q-143).* **An operator's signature may remove an agent, and the PC never leaves the mode for it.** The purpose is the same, the `kind` is `remove_agent`, and the payload is `format`, `kind`, `tenant_id`, `target`, `statement_id`, `signed_ms` and `expires_ms`, at most 4 KiB. `statement_id` is the `request_id` of `agent.uninstall` (PR-183).
  1. The PC checks it as PF-18 says, writes it to the ledger, and removes the agent by its own built-in removal. The trust text and the record are the last things deleted. So a removal that is interrupted leaves a PC that is still in the mode, and no moment exists at which the server could run something there.
  2. In the same write as the ledger entry, the record gets the `request_id` as a **removal under way**. The ledger alone could not tell it from a used script. An agent that starts and finds one finishes the removal, also after a crash or a restart of the PC, without another check or signature.
  3. It gives an operator key nothing new (PF-19), and the root key stays in its safe. A `leave` (SI-7) is for a PC that keeps its agent and gives up the mode.
  4. Without the statement, or with another `request_id` than the signed one (`mismatch`), the PC refuses `agent.uninstall`. A person on the PC can always remove the agent.
- **PF-24.** *Withdrawn* by the owner on 2026-12-23 (Q-156). It asked for a signature for each restart from the console. **A restart needs none.** Every other rule of WU-93 holds: the notice, the snoozes, and the refusal with `observe`. So a server that has been taken over can restart PCs (section 8, item 11). The kind `restart` and its check are still in `ownrmm_proto::intent::protection`, where nothing uses them, and `P4.7b` takes them out.
- **PF-25.** *What the check gives.* As SI-32: the check of a removal returns a value that nothing else can make, writing the ledger uses it up, and only what that returns lets the agent act.

## 8. What remains

1. **Holding back.** A server can keep a policy, an update, an approval or a newer list from a PC, or take back an approval that has not been used. No signature makes something arrive. **That includes the time:** a PC that gets none after a restart installs nothing (WU-57), while its plan keeps Windows from updating by itself. The console and a check outside the host are what notice it. After 45 days without an installation the PC goes back to Windows' own updating (Q-158, WU-164).
2. **What is on the tenant's list** can be given to any PC of the tenant, until a list without it arrives or the old one ends (PF-13, PF-17). A PC that was just added can be given an older list that has not ended. A statement for one PC that was held back can undo a later raise there, until its end.
3. **A PC that is put back to an earlier state** has the floor, the ledger and the lists of that time. A statement can then be used again until it ends, at most 30 days after it was made, and an older list for up to 400. After putting a managed PC back, start a new record on it.
4. **Too much protection.** Raising needs no signature, so a server that has been taken over can put every rule in block mode, take every exclusion away, turn Defender on beside another product on a server, have Defender send every sample to Microsoft, or accept licence terms and downloads over a metered connection. That can stop programs people need. *The way back* needs signatures: a list for the tenant with what was lost, and a statement for each PC that has exceptions of its own. Then a shorter list, or those values stay allowed for every PC. This is the price of never asking for a signature on the way up.
5. **A new PC starts at the built-in values,** not at what the tenant raised. It cannot know that the tenant's policy is stronger until it gets it. A new Windows Server starts at `undeclared`, where OwnRMM enforces no Defender setting (DF-60).
6. **Up to 14 days, or at once.** A server can move a PC to the slowest ring and delay its updates by 14 days (PF-11). It can also have any update that Microsoft offers a PC installed early and outside the windows. If the signed plan restarts PCs with a notice at any time of day (`notify`), the server so chooses the day on which people see that notice.
7. **A PC that joined later** trusted the policy it held (section 4).
8. **An exception may last too long** on a PC whose clocks are all behind, as in [signed-intent.md](signed-intent.md#13-what-remains), section 13, item 1.
9. **What the server says.** It can show that a PC is protected when it is not, and hold back an alert. The PC's event log and its local command say the truth.
10. **Everything D-13 already says:** none of this holds against somebody with `SYSTEM` on the PC, a stolen operator key together with the server, or a changed signing tool. It also holds only in the mode.
11. **Restarts.** A server can restart any PC, again and again. Somebody who is signed in gets the notice and the snoozes of WU-73. On a server with nobody signed in, nothing holds it up. The owner accepted that (Q-156).
12. **Installing at any hour.** A server can have a PC install an update that Windows offers there, outside every window (WU-146). The job restarts nothing; the restart that the policy allows can follow, with its notice. A hold or a decline does not stop it, because taking one away needs no signature (section 3): it sends a policy without the hold and then the job. A feature update stays out, and so does a PC whose signed plan says `observe`.

## 9. What each later step takes from here

- **PF-22.** *Reported by name.* A PC that keeps a floor says that it enforces `protection`, beside `script` (SI-38). The console counts a PC as protected against weakening only then.

| Step | Takes | Still has to decide |
| --- | --- | --- |
| `P3.2d1` | PF-27 | Asking both clocks at each check of a window. `P3.2a` has built the question (`ownrmm_policy::windows::open` takes both), and reads every setting of PR-194 into the rules of section 3 |
| `P4.6b1` | SI-9, PF-1 | Room in the record for the floor and the exceptions list. A record without them has to stay readable (PF-20) |
| `P4.7b` | PF-1 to PF-9, PF-14 to PF-21, PF-23 to PF-27 | How the list travels, and a statement together with its policy, with a feature name (PR-122). `Floor::judge` takes plain items, so nothing in the types makes the caller use up a statement before it keeps the new floor: let the new floor out only against the write to the ledger. A new reason in `policy.ack` with the names of PF-3. How the floor is written without rewriting a large record every hour. The report of a value that was raised (PF-5) |
| `P4.7` | section 1, PF-13, PF-17, PF-22 | An honest server sends a policy that needs a signature only once there is one (`MT-287`), and says which PCs still refuse theirs or await a signature (`MT-286`). The tool's commands (`SI-118`–`SI-120`, `MT-288`) and what they show: the whole list, with what is added and removed. What the console says before a change that weakens (`MT-287`). How it finds the PCs that a statement of their own is for (`MT-286`) |
| `P6.4` | section 1 | The shadow run starts with Defender in observation only, which takes one signature for the tenant |

## 10. Independent reading

**The rules, 2026-12-23, before the code** (Q-87). Somebody who had not written this document read it with fourteen cases and without the author's reasons. They found 5 critical, 14 major and 15 minor problems. All are corrected above, but for one that is now a question (Q-158).

- *Critical:* the server decided when a signed window was open, by saying what time it is (PF-27). An agent newer than its server would have refused every policy (PF-4, item 3). After an exception had ended, every later policy would have been refused, the stronger ones too (PF-16, item 1). The target and the ledger were asked for one kind only, so a removal would have worked on any PC and a restart many times (PF-18). The update that brings the floor could not have been taken back if it failed (PF-9).
- *Major:* the mark would have voided the tenant's list on every PC that joined after it was signed (PF-18). A setting with scope could be given back to the built-in level at a stronger value (section 3). The update settings were signed one by one, and a server could have mixed those of two sites (the update plan). A stolen key could have used up the list's serial numbers for good (PF-13). Two exclusions could not have had two ends, and a renewal would not have taken effect (PF-16, PF-26). An interrupted removal could not be finished (PF-23). A signed wait of more than 14 days would have been refused by the next policy (PF-10). A restart could have come 30 days later (PF-24). What a `leave` does to the floor, what the PC remembers of a signature, and what a removed key means for the list were not said (section 4, PF-6, PF-13).
- *Minor:* which of two items counts, a false time that is taken back, map keys nobody knows, sizes, and what sections 1 and 8 left out.
- *Sound:* the first policy of a new PC, a used statement, a crash at each point of PF-7, moves between sites and rings, the order of every Defender setting, removal and reinstalling, and that an operator key gains nothing new.

**The corrections and the code, the same day.** Another reader, without the author's reasons, compared them rule by rule, tried 55 changes to the code to see whether a test noticed, and ran 60,000 random series of policies, exceptions and clocks. They found 1 critical, 2 major and 7 minor problems.

- *Critical, in the rules:* PF-26, which the first corrections had added, would have judged the policy a PC holds with a statement for that PC. The statement would have been used up before the policy it was signed for arrived, so no exception for one PC could ever have worked. It is now judged only with the policy that comes with it.
- *Major:* a value that an item with an end had named stayed named after that end (PF-6). A removal could not be told from a used script after a crash (PF-23).
- *Minor, corrected:* an ended value was forgotten while another exception still ran (PF-16); a signed plan could hold a value nobody knows (PF-4); limits of an item that only the code had (PF-13); when the ledger is written for a restart (PF-24); what an ended plan means for WU-16; stale references. *Left to `P4.7b`, as section 9 says:* the types do not make the caller use up a statement.
- *Tests:* 22 of the 55 changes were not noticed, among them every start value of the update family. Those that matter have a test now.
- *Sound:* what is enforced never fell without an exception that covers it; the signed payloads; and the threat model claims nothing that is not built.
- *The last corrections* (PF-6, PF-14, PF-16, PF-18, PF-23, PF-26 and `judge_one`) were read the same day by the coordinating session, which had written none of this. It found no fault in them.

**Wire, server, and agent integration (`P4.7b`), 2026-12-28** (`Q-87`). A fresh-context reader checked `PR-122`, `PR-270`–`PR-275`, `MT-280`–`MT-285`, `SI-33`/`SI-56`/`SI-62`/`SI-117`, and `PF-1`–`PF-27` against the workspace source without author reasoning, finding 4 critical, 6 major, and 6 minor gaps. All 16 were folded in before coding:

- *Critical:* `PR-274` now refuses unsigned/invalid `agent.uninstall` with `error` (`not_allowed`), never `agent.uninstall_report` (which confirms removal and closes `1000`); `SI-62` and `SI-117` item 3 now permit the linear `PF-25` signed-removal constructor (`consume_signed_removal`) carried across `MissingReceipt`; `PR-271` refuses `trust.exceptions` on probation with `on_probation` (matching `UP-19`, `PF-9`, `PF-22`) instead of holding in memory; and `MT-282` keeps `policy_refused_reason = 'invalid'` (no widening of `0010_policy_delivery.sql`'s `CHECK`) while storing `below_floor` details in new nullable columns so pre-`0045` servers remain rolling-upgrade safe.
- *Major:* `MT-284` adds admin-only withdrawal authorization for non-job (`pc`/`remove_agent`) statements, `(device_id, statement_id)` scoping, `MT-95` `DeviceUninstallRequest` lock position, and `KeyList::protection_statement` bounds; `MT-283` moves `statement` to `app.device_uninstall_requests` with `AlreadyPending` conflict rules; `MT-285` specifies step-up conditions (`LoosensTenantSetting`/`WeakensDefender`), `JOB_REQUEST_BYTES` (512 KiB) body limit, full `PF-18` checks, and replacement/stale-`sha256` semantics; `MT-281` persists `policy_refused_exceptions_signed_ms`/`policy_refused_statement_id` and gates `policy.set` behind `trust.keys`/`trust.exceptions`; `PR-274` item 4 uses a **three-pass** clear (`config.json` before `trust.cache`); and `SI-56` defines `trust.cache` format 3 and its worst-case byte budget.
- *Minor:* added `signed-job.v1` to `PR-122` (16/16 feature cap); added `PolicyAck::from_value` null refusal and regex bounds on `check`/`detail`; noted exact `PF-24` removal scope (keeping `policy::AwaySessions`, `restart::*`, and `Field::JobId`); added `jsonb_array_length`/`octet_length` `CHECK`s in `MT-280`; confirmed `PF-4` item 3 omitted keys never enter `raised_settings`; and aligned `(with PF-24 withdrawn)` notes.

**Inspection, preview, honest-server gating, and signing CLI (`P4.7`), 2026-12-28** (`Q-87`). A fresh-context reader checked `MT-286`–`MT-288` and `SI-118`–`SI-120` against `PF-1`–`PF-27` and the Rust workspace without author reasoning, finding 4 critical, 6 major, and 8 minor gaps (detailed in [multi-tenancy.md](multi-tenancy.md#independent-reading--2026-12-28-p47--mt-286mt-288-si-118si-120)). All 18 were incorporated before coding, including narrowing honest-server `policy.set` withholding to new PCs and uncovered `below_floor` re-pushes, judging preview `needs_signature` against `Floor::joined(&before)` so strengthening never asks for a signature, separating registry `Entry.id` from `uninstall_request_id`, fixing `STATEMENT_LIFE_MS`, hardening `UnknownSigner` / `Oddities` / `PF-15` winning-item classification, and extending preview to `update-decisions/preview`.
