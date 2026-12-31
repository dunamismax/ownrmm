# Signing scripts

How an operator signs a script, so that a PC can tell that a person wanted it to run and not only the server. The rules behind this guide are in [spec/signed-intent.md](spec/signed-intent.md).

> **Disposable labs only.** For an installer or update, see [Verify a signed release](deploying.md#verify-a-signed-release). This guide covers a different decision. A tenant operator authorizes work on a PC. The project's release key cannot grant that permission.

New tenants default to signed-script mode. The agent checks scripts, rules, protection exceptions and remote removal against keys held separately from the server. It refuses an interactive shell. The [hostile-server test](hostile-server-proof.md) at `45349ea` covered 64 cases on each of Windows 10, Windows 11 and Server 2019. [Limits](#what-a-signature-does-not-do) include restarts. The [release-candidate repeat and further internal review](security.md#16-reporting-a-vulnerability) are pending.

**First run.** [Set up the tenant](#set-up-a-tenant), [install the agent](deploying.md#one-pc) on one lab PC or [join an enrolled PC](#bring-pcs-that-are-enrolled-already-into-signed-script-mode), then [sign a script](#sign-a-script). The [timed walkthrough](lab-walkthrough.md#step-8--sign-a-script-and-time-it-r-17) is still open. Use synthetic data and throwaway tenant keys.

## What you need

- **A trusted operator computer** with `ownrmm-cli.exe` on Windows x64 or `ownrmm-cli` built from source on macOS or Linux. The [Windows platform limits](deploying.md#windows-platforms-and-builds) apply to the managed PC.
- **The right PC.** If a server is taken over, it can run its own code on any PC that it manages and that does not check signatures. There it could read your key. So the tool makes and uses your key only on
  - a PC without the OwnRMM agent, or
  - a PC **in signed-script mode for a tenant that you have entered in the tool** ([step 4](#set-up-a-tenant)). The tool asks the agent there each time, and refuses if it gets no clear answer.

  **The root key is never used on a PC with the agent.** And if a PC had the agent for a while without the mode, think of it as one where somebody else may have been: install Windows again before you keep a key there.
- **A trusted copy of the tool.** Build from reviewed source with `cargo build -p ownrmm-cli --release --locked`. Run the resulting program from a trusted directory. On Windows, use its full path if it is outside your trusted search path. Never use a copy supplied by the management server. A CI checksum alone requires trusting CI.
- **A terminal window** of at least 60 columns and 15 lines. The tool shows everything in it, a page at a time.

Two kinds of key are involved:

| Key | Who has it | What it does | Where it is |
| --- | --- | --- | --- |
| **Root key**, one for each tenant | One or two people you trust most | Signs the list of who may sign scripts, about twice a year | On a USB stick, offline |
| **Your signing key** | Each operator, one each | Signs scripts, every day | On your own PC, sealed with your passphrase |

The server has neither. It holds only the list, which is public.

## Set up a tenant

Create a lab tenant with signed scripts enabled. Start with a trusted computer without the agent so that you can establish the first operator and root independently. Keep the root media away from the browser and the managed PC.

**1. Make your signing key.** On your own PC. If that PC has the OwnRMM agent, it has to be in signed-script mode, and you do step 4 first:

```text
ownrmm-cli signing new-key
```

Choose a long, unique passphrase of 12 to 128 bytes. The tool prints one line that starts with `ownrmm-operator-v1.` It is no secret. Give it to whoever holds the root key, in person or by a message from an account they already trust, and not through OwnRMM.

**2. Make the root key.** On an offline computer without the agent, use a new directory on removable media. In this example the drive is `E:`. Run

```text
ownrmm-cli signing new-root E:\clinic
```

The tool asks for the tenant's identifier. It is in the console, on the **Scripts** page under **Signing keys**. Then it asks for a passphrase for the root key, twice, and makes the key. After that it asks for each operator's line with a name, and for how long the list is good: press Enter for 180 days. Last it shows the whole list and asks for the root key's passphrase once more, to sign it. If you stop before that, the key is there and only the list is missing: go on with `ownrmm-cli signing keys E:\clinic`. It asks for a downloaded list, which you do not have yet: press Enter, and say yes when it asks whether this is the tenant's first list.

When the list is signed, the tool prints a line that starts with `ownrmm-trust-v1.` This is the **trust line**. It is also in `trust-line.txt` in the same folder.

**3. Upload the list.** Transfer only the public `key-list.json` to the console computer and upload it under **Scripts → Signing keys**. You have to be an administrator of the tenant or a super admin, and if you signed in or confirmed more than five minutes ago, the console asks you to confirm that it is you. The list on the page shows each name with the number of its key, which `ownrmm-cli signing show-key` prints too. Store the root media offline.

**4. Enter the tenant in your tool.** Every operator does this once for each tenant:

```text
ownrmm-cli signing add-tenant
```

It asks for the trust line, for a name of your own choice, and for the address of the console. **Take the trust line from whoever holds the root key, never from the server.** Whoever gives you that line decides whose keys you believe in. The tool does not try the address yet: you find out with the first script whether it is right. If your server has a certificate from a maker of your own, add `--ca` and the maker's PEM file.

**5. Tell each PC which root key to trust.** Give the independently obtained trust line to the [verified installer](deploying.md#one-pc) with `-TrustLine`. For [an already enrolled PC](#bring-pcs-that-are-enrolled-already-into-signed-script-mode), follow the join procedure. Check the result on the PC itself with `ownrmm-agent trust show`.

## Sign a script

One signing operation can target up to 100 PCs. The tool signs a separate one-run statement for each PC (`SI-15`).

The script has to be in the library. To put one there, open **Scripts** in the console, press **New script**, fill in the form and press **Save script**.

1. In the console, open **Scripts**, press **Inspect & run** beside the script (a script you have just saved is open already), choose its version, choose the PCs, fill in the parameters, and press **Sign and run**. The page does not ask for secret parameters: the tool does. An administrator can run a script that is not approved for technicians; a technician cannot.
2. The console shows a code such as `K7QF-2MXD`. On your own PC run `ownrmm-cli sign` and **type the code**.
3. Read what the tool shows: the tenant, the limits, every parameter, every PC and the whole script. Press Enter for the next page, and once more at the end. Stop before entering your passphrase if anything differs from the intended run. A failure after signing can leave valid signatures on the server.
4. **Verify any new or shared-name PC.** The first time you sign for a PC (or whenever its name conflicts with a PC you verified before), the tool stops and asks for that PC's 16-character **verification code** (like `K7QF-2MXD-9W4R-8H3P`). Run `ownrmm-agent trust show` on that PC itself and type the code — the console never shows it. Once verified, the tool remembers the PC in `verified-pcs.json` and does not ask again. If two verified PCs share a name, the tool shows your own local notes for both and asks you to confirm which one you mean. You can also record PCs ahead of time when you install or join them with `ownrmm-cli signing trust-pc`.
5. Type the secret parameters, if there are any. Then type your passphrase. That signs it for every PC in the list. Enter alone signs nothing.
6. Go back to the console. It starts the script by itself and shows the result. If you read for more than five minutes, it may first ask you to confirm that it is you.

The code is good for 30 minutes and for one request. If you leave the tool before you sign, type the same code again. A signed script waits three days for a PC that is off, unless you change **Queue expiry (seconds)** in the form: 259200 is three days.

The tool writes every time in UTC and says so. The console shows your PC's own time, so the same moment looks different in the two.

**Four habits that matter.**

- **Believe the tool, not the page.** The page comes from the server. If the two differ, stop, and find out why.
- **Read a PC's verification code from the PC itself, never from the console.** A server that was taken over can forge a site name, hide a duplicate-named PC, and swap one PC for another with the same name. The console never shows a PC's verification code: read it from `ownrmm-agent trust show` on the PC (or from your own onboarding record taken from that PC).
- **Never paste anything from the console into a command line.** A web page decides what is copied from it. That is why there is no copy button. Type the code.
- **Never type your passphrase anywhere but at the tool's last question.** If a script asks for a secret with a name like `PASSPHRASE`, do not sign it.

### If the tool says that this PC is no place for a key

| It says | What to do |
| --- | --- |
| The agent does not say that it runs only signed scripts | The PC has the agent and is not in signed-script mode, or the agent is stopped, too old or was just restarted. Look with `ownrmm-agent trust show`, or use another PC |
| This PC runs what is signed under a root key that the tool does not know | Enter that tenant first: `ownrmm-cli signing add-tenant`. If you do not know the root key either, ask its holder. Do not go on before that |
| A root key is never used on such a PC | Take the USB stick to a PC without the agent |
| Windows is not in `C:\Windows` | The tool cannot ask such a PC safely. Use another one |

If the PC leaves the mode while you are reading, the tool stops before it asks for your passphrase or before it uses it, and nothing is signed.

### What the tool warns of

| It says | What to do |
| --- | --- |
| This PC has not been verified yet | Run `ownrmm-agent trust show` on that PC itself (or check your own onboarding record) and type its 16-character verification code. Never read a code from the console. Once verified, the tool remembers it; to pin PCs ahead of time, run `ownrmm-cli signing trust-pc` |
| Two or more PCs have the same name (or this name is shared by more than one verified PC) | Do not compare sites: the site comes from the server and can be forged. Check your own local notes and the PC's verification code from `ownrmm-agent trust show`, and confirm the intended PC in the tool |
| This name is already verified as another PC | Was that PC reinstalled or replaced, or is this a second PC with the same name? Run `ownrmm-agent trust show` on the PC you intend and type its verification code. If the code does not match, stop: the server may have swapped the target |
| The file of verified PCs cannot be read | The tool refuses to sign while `verified-pcs.json` is damaged. Restore a backup, or inspect and move the damaged file away before signing again |
| You signed this same script before, and that signature is still good | The tool does not know whether it has run, so it says this after a finished run too. Look in the console. If it has finished and you want it again, go on. If it still waits, let it, or cancel it there first |
| You took that signature back | You did, but it counts only on a PC that has got the withdrawal. The console says which have it |
| Characters that cannot be seen, written as `<U+202E>` | An honest script seldom needs them. Look at that line closely |
| Characters outside plain ASCII | Normal in a comment or a name in another language. In a command or an address, a letter may imitate another |
| Some lines end in CR LF and some in LF | Usually a script that was put together from two files. The screen cannot show the difference |
| The clocks differ | Set the clock that is wrong. The tool does not sign when your PC is more than 10 minutes ahead |
| The list of keys ends soon | Ask the root holder for a new one |
| The server may have your signatures all the same | Something failed after you signed. Look in the console before you sign again |

### Verify PCs ahead of time

To avoid typing verification codes the first time you sign a script or a rule, record each PC when you install or join it:

```text
ownrmm-cli signing trust-pc
```

Run `ownrmm-agent trust show` on the PC, then enter its hostname, its verification code (`Pin code`), and an optional local note (such as its room or office). If two PCs in one tenant share a name, the tool requires a distinct local note for each so you can tell them apart without trusting the server's site name.

- `ownrmm-cli signing trust-pc list` shows every verified PC stored on your machine.
- `ownrmm-cli signing trust-pc remove` removes a retired or reinstalled PC.
- `ownrmm-cli signing trust-pc import <file>` imports verified PCs from a file you collected from the PCs themselves or from your own asset records — **never** from the OwnRMM server.
- Add `--root <folder>` to manage the verified PCs kept beside an offline root key (used by `signing leave` and `signing replace-root`).

If a PC has not joined signed-script mode yet while its tenant is moving into the mode, `ownrmm-agent trust show --tenant <tenant_id>` prints its verification code on that PC.

## Sign a script that is not in the library

For something that you need once, open **Jobs**, press **Run ad-hoc script**, type the script, choose the PCs, and press **Sign and run**. From there it goes as above: the console shows a code, and the tool shows the whole script. Nothing is saved in the library. The audit log records the run and who signed it, as for any script.

Only an administrator can do this, and the console asks for a proof that it is you when the last one is more than five minutes old: once when you press the button, and perhaps once more when the script starts. Mark a password or a token as **Secret** and leave its value out: the tool asks for it.

## Sign a rule

A **rule** runs a script by itself: at set times, when a PC enrolls, or when an alert opens. Nobody is there to sign then. So you sign the rule once, and that covers every run until the signature ends. If the tenant requires signatures, a rule without one is switched off.

1. In the console, open **Rules** and make the rule. In a tenant that requires signatures it is saved switched off.
2. Press **Sign rule**. Choose for how many days, 180 unless you change it, and press **Get a code for the signing tool**.
3. On your own PC run `ownrmm-cli sign` and type the code.
4. Read what the tool shows. Beside the script and its parameters that is:
   - when the rule runs, with its first times and its last one, worked out by the tool itself. Compare them with what you meant;
   - for whom it is. A rule for the whole tenant, and every onboarding script, says `EVERY PC OF` and the tenant: also PCs that join later. Any other rule names the PCs that it has today, and each named PC must be verified in `verified-pcs.json` (or by its verification code from `ownrmm-agent trust show` on the PC) before signing;
   - whether the rule is new to this tool, or replaces what you signed before.
5. Type your passphrase. The console then stores the signature and switches the rule on.

**What you sign, you sign for the worst day.** If the server is taken over, it still has the signature until its end. This is what it can make of it on a PC in signed-script mode:

- a **schedule** runs at its times, once for each. The PC compares its own clock with the server's, and runs no rule while they differ by more than 10 minutes. The server can hold a run back or let it start late;
- a script for an **alert** can run as often as its limits allow, whether or not there is an alert. The PC cannot know. So sign only what may safely run that often, and choose the cooldown and the cutoff with care;
- an **onboarding** script can run once on every PC that has not run it yet.

Outside signed-script mode a compromised server can run its own code. In either mode, review the [limits](#what-a-signature-does-not-do) before enabling a rule.

**When you change a rule,** anything but its name, its signature is gone and you sign again. The old signature is still valid on paper: a server that was taken over could go on running the old rule until its end, on each PC that has not yet run the new one. A short life limits that.

**Before the signature ends,** the console says so, 30 days ahead or for the last third of a short one. Open the rule and press **Sign it again**. If nobody does, the rule stops on that day and raises an alert.

**A PC that comes later** to a site, a ring or a tag is not covered until you sign again. The rule's page says how many are left out. The same goes for one that was renamed.

| The console says | What to do |
| --- | --- |
| This rule has a signature with a later time | Two signers' clocks differ. If yours is behind, set it right and sign again. If the other one was ahead, wait ten minutes |
| The PC's clock and the server's differ by more than 10 minutes | Shown on a job that waits. The PC runs no rule until its clock is right |
| A rule is signed for 1 to 1,000 PCs | The site, ring or tag has none, or too many. Aim the rule at the whole tenant, or split it |

| The tool warns | What to do |
| --- | --- |
| You signed a rule with the same script or the same name before, and this one does not replace it | Did somebody make the rule anew? Delete the old one. If nobody did, stop: a server that was taken over could have made up a second one |
| When you signed this rule before, something else set it off | Make sure that this is the rule you mean |
| The tenant's list of keys ends before this signature | Nothing now. The rule runs nowhere after the list has ended, until the root holder signs a new one |

## Sign protection exceptions and remote removal

In signed-script mode, every PC keeps a **protection floor** ([spec/protection-floor.md](spec/protection-floor.md)). Raising protection needs no signature. Weakening Microsoft Defender, adding Defender exclusions, declining or holding Windows updates, weakening the Windows Update plan, or removing the agent remotely requires a signature from an operator key on the tenant's key list:

- **Tenant protection exceptions list (`ownrmm-cli signing exceptions [<file>]`):** signs the tenant's whole exceptions list (used when a tenant, site, ring, or tag policy weakens protection). The tool shows every added, unchanged, and removed item compared with the verified current list, proposes a 365-day expiry (up to 400 days), writes a local copy, and submits it with a console code (or reads `<file>` offline).
- **Single-PC protection exception (`ownrmm-cli signing pc-exception [<file>]`):** signs a single-use exception bound to one PC (for an exception that must not be reusable across the tenant, or to resolve a `below_floor` refusal on one PC). Verifies the target PC against `verified-pcs.json` (or its `Pin code` from `ownrmm-agent trust show`) before signing.
- **Remote agent removal (`ownrmm-cli signing remove-agent [<file>]`):** signs a single-use remote uninstall statement (`PF-23`) bound to one PC and its `request_id`. Verifies the target PC against `verified-pcs.json` before signing; the PC never leaves signed-script mode to uninstall.

Unused per-PC protection exceptions and remote removal statements can be withdrawn with `ownrmm-cli signing take-back`.

## Take back a signature

**First stop it in the console.** Cancel the job, or disable the rule. With a server that you trust, that is enough: a cancelled job never runs, and a disabled rule makes no more jobs.

But what you signed is good until its end, for anybody who has a copy: a backup of the server has one, and so has whoever took the server over. **Take the signature back** when that worries you: you signed the wrong thing, a rule is good for months more, or you do not trust the server's past.

1. On your own PC run

   ```text
   ownrmm-cli signing take-back
   ```

   It asks whether your PC's clock is right. Then it lists what you signed that is still good, the newest first. Type the number. For a script on several PCs, type `all`, or the names one at a time.
2. Read what it shows, and type your passphrase. The tool writes a file, `taken-back-….json`, and prints its whole path. **Nothing is stopped yet.**
3. In the console, open **Scripts**, go to **Take back a signature** under **Signing keys**, and press **Get a code for the signing tool**. Type that code into the tool. It sends the file. The code is good for 30 minutes, once, and only while you stay signed in to the console.
4. The server cancels the job, or stops the rule, and sends the withdrawal to the PCs. The list there says which PCs have it. A PC that is off gets it when it comes back.
5. Keep the file until the date that the tool names. If the server is ever restored from a backup, upload it again, in the same place as the code.

**If the tool says `NOTHING IS KNOWN TO BE STOPPED`,** the server does not have it, or did not say so. The file is all right. Upload it in the same place: in the dialog that opens you can paste the path that the tool printed. Uploading it twice does no harm.

For a **rule** you take back everything that anybody signed for it until now, on every PC, also those that join later. To run it again, sign it again.

**For a signature that somebody else made,** or when your tool has lost its record: press **Download what is signed** in the same place, and give the tool that file:

```text
ownrmm-cli signing take-back C:\Users\you\Downloads\signed-statements.json
```

The tool checks who signed each entry. What a script or a rule is called there is the server's word, and the server can leave something out. Any operator on the list can take back what another one signed. A technician gets, and takes back, only runs that they could have started, and no rules.

> **What taking back cannot do.**
>
> - **It works on a PC only once that PC has it.** A server that was taken over can keep it back until the signature ends, and can tell the console that it arrived. On the PC, `ownrmm-agent trust show` says what was taken back there.
> - It undoes nothing that the script has done.
> - A PC outside signed-script mode does not enforce script signatures. There only the server keeps the script from running.
> - A PC that was put back to an earlier state has forgotten it, and nobody can see that.

**If you do not trust the server at all,** go to the PCs that matter:

1. For a rule, first [take its signer's key off the list](#remove-an-operator-or-replace-a-lost-key), and get the new trust line: `ownrmm-cli signing trust E:\clinic` prints it. (If you are that signer, make a new key and put it on the list.)
2. On each PC, as an administrator, run `trust new-record` with that line. The PC then refuses every script that was signed up to about 20 minutes from now. It also drops the old list, so it runs nothing by the old signer's rules, and nothing at all until it has the new list.

| It says | What to do |
| --- | --- |
| Nothing that was signed with this tool is still good | It ran out, or another tool signed it. For the second, use the download |
| Left out, because nobody on the tenant's list signed them | The PCs refuse those already, once they have the newest list. If you did not expect any, find out who made them |
| The server does not know this code | It was used, it is older than 30 minutes, you signed out of the console since, or it was mistyped. Get another one |
| The server says that whoever asked for the code may not take this back | A technician takes back no rule, and no run that they could not have started. An administrator can |
| This was signed on a day that has not come yet | Your clock was wrong then, or is wrong now. Look at another one |

| The console says | What to do |
| --- | --- |
| 1 of 3 PCs have it | The others are off, or name a reason below. Look again later |
| Not sent | Whoever signed the withdrawal is not on the list any more. Somebody who is takes it back once more |
| No PC checks it | No PC of the tenant is in signed-script mode |
| The rule runs on: it was signed again | Somebody signed it after your withdrawal. If that should stop too, take it back again |
| The rule runs on: it had no signature here | Your organization does not ask for signatures. Disable the rule |

## Look after the keys

### Back up a key

Copy the file, and keep the copy apart from the PC. `ownrmm-cli signing show-key` prints where your own key is. For a root key, copy the whole folder to a second USB stick and keep the two in different places. The copy is sealed with the same passphrase, so you need both. Whoever finds a copy can try passphrases on it for as long as they like: a long passphrase is what protects it. Keep the passphrase in a password manager or on paper, and not beside the copy.

Copy the root key's folder again after each new list, because the last list is in it.

### Add a second operator

1. They run `ownrmm-cli signing new-key` on their own PC and hand their line to the root holder. On a PC with the OwnRMM agent they do step 4 first.
2. The root holder downloads the current list in the console and runs `ownrmm-cli signing keys E:\clinic`. The tool asks for the downloaded file. Compare the list with your independent record. Stop if the server supplied an older or unexpected list. Pressing Enter without a file uses the local copy, which can also be stale. Then it asks whether each key on the list stays, and then for new lines.
3. The root holder uploads the new `key-list.json`.
4. The new operator runs `ownrmm-cli signing add-tenant` with the trust line, which `ownrmm-cli signing trust E:\clinic` prints again.

The trust line's last two parts change with each list. Operators who have entered an older one need not enter it again. Give the newest one to whoever is new.

**Every key on the list can sign every script for every PC of the tenant.** The server keeps a technician to approved scripts, but a PC knows keys and not roles. If the server is taken over, a technician's key is worth as much as an administrator's. Put only people on the list whom you would trust with that.

### Remove an operator, or replace a lost key

Sign a new list with `ownrmm-cli signing keys E:\clinic`, and answer `remove` for the key. Upload it at once. For a lost key, the operator moves the old file away, makes a new key, and hands over the new line.

- **A PC goes by the newest list it was given.** A server that was taken over can hold a new list back, and the old key then works until the old list ends. That is why a list has an end. A shorter one is safer and means more visits to the USB stick.
- **What the removed key signed is worth nothing** on a PC that has the new list. To stop one script or rule and keep the key, [take the signature back](#take-back-a-signature).
- **If somebody else may have the key and its passphrase,** remove it first and ask questions later. On a PC where a script they signed has run, a new list is not enough: rebuild that PC.
- **If you only forgot the passphrase,** the key is lost all the same. Nobody can reset it.

### Before the list ends

The console and the tool say so 30 days ahead. Run `ownrmm-cli signing keys E:\clinic`, keep every key, and upload the new list. After the end nobody can sign, and PCs in signed-script mode will run no script until a new list arrives.

### Give the PCs another root key

Do this when the root key passes to somebody else, when a copy of it cannot be found, or once in some years. It takes the old root key and its passphrase. Without them, see [the next section](#when-the-root-key-is-lost).

1. **Make the new root key,** in a folder of its own: `ownrmm-cli signing new-root F:\clinic-2027`. Put the same operators on its list.
2. **Upload its list** (`key-list.json`) in the console, and confirm that you replace the root key. That changes the server alone. Every PC goes on with the list that it has.
3. **Hand out the new trust line.** Each operator enters it with `ownrmm-cli signing add-tenant`. Put it into every installation command and Group Policy too: a PC that joins with the old line gets no list and runs nothing.
4. **Get the file of PCs:** on the **Scripts** page, under **Signing keys**, press **Download the file of PCs**. Take `pcs.json` to the PC where you use the root key.
5. **Sign,** with both folders at hand:

   ```text
   ownrmm-cli signing replace-root E:\clinic F:\clinic-2027
   ```

   The tool asks whether the clock of your PC is right, for the passphrase of the **new** key, for `pcs.json`, and for the PCs. Type their names one at a time, or `all`. It shows each of them with its identifier, its local verification state (from `verified-pcs.json` in the old root folder), and its server-supplied site. Any unverified or conflicting PC must be verified with its code from `ownrmm-agent trust show` before signing; to pre-populate the root folder, run `ownrmm-cli signing trust-pc --root E:\clinic` (or `import` from your operator pin file). The passphrase of the **old** key signs.
6. **Upload the file that the tool wrote,** `trust-changes-….json` in the old folder, under **Upload signed changes**. Each PC that is connected changes at once and gets the new list in the same minute. One that is off does it when it comes back, for 30 days unless you chose fewer.
7. **Keep the old root key until every PC is carried out.** For a PC that was off for longer, start again at step 4.

The console says how far each PC is. That is the PC's word, passed on by the server. For the PCs that matter most, look on the PC itself: `ownrmm-agent trust show` prints the trust line.

One act covers 500 PCs. With more, say `all` again with the same file: the tool takes those that it has not signed for yet.

### Take a PC out of signed-script mode

> **From then on whoever controls the server can run anything on that PC.** They can also keep what you signed, and use it at any time until it ends. Sign it only while you trust the server. To retire a PC, remove the agent on the PC instead.

Get the file of PCs as above, and run:

```text
ownrmm-cli signing leave E:\clinic
```

Type the names of the PCs. Each chosen PC is verified against `verified-pcs.json` in that folder (or by its verification code from `ownrmm-agent trust show` on the PC), as for `replace-root`. The tool proposes 7 days, because a signed `leave` is a present to whoever has the server until it ends. Then upload the file that it wrote.

The PC then runs what the server sends, signed or not. Scripts that wait without a signature are sent, and so is a removal of the agent that the PC had refused before. The console names those PCs when you upload.

**If you signed one by mistake** and did not upload it, delete the file. If you uploaded it, press **Take off** in the console. A PC that was off then does not get it from this server, but a server that was taken over keeps it. What makes it worthless is a later change that the PC has carried out, or `trust new-record` on the PC itself.

### What the tool says about trust changes

| It says | What to do |
| --- | --- |
| Is that the right time? | The tool has nothing to compare with, and a PC that is kept offline often has a wrong clock. Look at another one. If it is wrong, set it right first |
| A file was signed when this PC's clock said a time that has not come yet | One of the two times is wrong. If the clock is right now, that file was signed with a wrong one: move it to another folder |
| Two or more PCs have that name | Do not rely on the site: the site is only what the server says. Check your local notes and the PC's identifier and verification code from `ownrmm-agent trust show` on the PC itself, then type its identifier and confirm it in the tool |
| That PC trusts another root key, says the server | This key can sign nothing for it. Use the key that it trusts |
| An earlier change for these PCs is still good | Until a PC has carried one out, the server can choose which of them it gets |

| The console says | What to do |
| --- | --- |
| Upload the new root key's list first | Step 2 is missing. Without it the PCs would run nothing |
| Held back | The tenant's list is not one of the new root key any more, or it has ended. Upload one |
| The PC has another name now | It was renamed after you got the file. Get a new one, and sign for that PC again |
| The PC has taken this change or a later one, or a later one is stored | If neither is so, the clock of the PC where you signed was behind, or the other copy of the root key signed last |
| No longer fits | The PC has left the mode, or trusts another root key by now. Take the change off |

### When the root key is lost

If every copy of the root key is gone, or its passphrase is, then **for the tenant's PCs nobody can ever again**:

- add an operator, or remove one. A key that should go stays good until the list ends;
- extend the list. When it ends, PCs in signed-script mode run no script at all;
- take a PC out of signed-script mode from far away, or give it another root key from far away: both need the root key that the PC trusts.

What works until the list ends: the operators on it go on signing. Use that time. Make a new root key with `signing new-root`, upload its first list (the console asks whether you mean to replace the root key), hand out the new trust line, and give the new root key to **each PC, on that PC, as an administrator**:

```powershell
& 'C:\Program Files\OwnRMM\ownrmm-agent.exe' trust new-record ownrmm-trust-v1.<the rest of the new line>
```

What the PC trusted before is replaced. The PC then refuses everything that was signed up to about 20 minutes from now, so sign again after that.

If the root key was **stolen**, do the same at once. Whoever has it can put their own key on a list, and together with the server run anything on every PC of the tenant. If you still have a copy yourself, [give the PCs another root key](#give-the-pcs-another-root-key) from far away as well, because it is quick. It proves nothing: a thief who also has the server can be faster, or tell the console that it was done. So go to each PC afterwards.

## Bring PCs that are enrolled already into signed-script mode

> **Lab machines only.** Verify the installed version and its signing support before joining. Treat any machine previously managed without signatures as potentially compromised. Joining does not undo earlier changes. A PC in the mode requires [signed remote removal](#sign-protection-exceptions-and-remote-removal) or removal by a local administrator. It can remain in the mode until removal finishes.

**On the PC itself,** in a prompt that was started as an administrator:

1. Set the PC's clock right.
2. Join. The command shows what will change, and asks:

   ```powershell
   & 'C:\Program Files\OwnRMM\ownrmm-agent.exe' trust join ownrmm-trust-v1.<the rest of the line>
   ```

   If it says that the PC's clock and the server's differ, set the clock right and do it again.
3. Look at the result:

   ```powershell
   & 'C:\Program Files\OwnRMM\ownrmm-agent.exe' trust show
   ```

   It shows the trust line, the PC's identifier and 16-character verification code (`Pin code`), whose keys may sign, and until when that list is good. The list comes from the server by itself, a few seconds after the PC joined. Compare the trust line with the one you got from the root holder, and record the verification code in `ownrmm-cli signing trust-pc` if you want to pin the PC right away.
4. For about 20 minutes the PC refuses everything that is signed, so that nothing from before it joined can count. `trust show` says until when.

**On many PCs,** use whatever runs commands there today: Group Policy, another management tool, or the installer package, which joins a PC when its input has the trust line ([how](../installer/windows/msi/README.md#install)). In a script, `trust join` takes `--yes`: nobody is asked then, and it fails instead of going on with a clock that is wrong. **The package does not compare clocks.** On a PC whose clock is a year ahead, it would refuse every signature for that year, until somebody starts a new record there. So set the clocks right first.

**With a script that OwnRMM itself sends** it works too, and for a large fleet it can be the only practical way. That is a leap of faith. If the server was already taken over at that moment, it can give the PC its own root key, or pretend that the PC joined. It gains nothing it did not have, since such a PC runs whatever the server sends. But it proves nothing. For the PCs that matter most, join them on the PC itself or through Group Policy, or compare the trust line there.

The console says what each PC reported last: on the PC's own page, and counted under **Signing keys**. It is the PC's word, passed on by the server. `trust show` on the PC is the truth.

| Command on the PC | What it does |
| --- | --- |
| `trust show` | Says whether the PC is in the mode, whom it trusts, what was taken back there, its identifier and its verification code (`Pin code`). Changes nothing |
| `trust join <trust line>` | Puts the PC in the mode |
| `trust new-record <trust line>` | Replaces what the PC trusts: after a lost or stolen root key, when it cannot read its record any more, or when its clock was far ahead as it joined |
| `trust leave` | Takes the PC out of the mode. Whoever controls the server can then run anything on it |

An installation, a repair and an upgrade never take a PC out of the mode. Only one that fails or is cancelled can take back that it put the PC into it. Removing the agent takes the PC out.

## What a signature does not do

- It does not make the server deliver a script, or tell the truth about its result.
- It does not keep a secret from the server. The server has to deliver the secret, so it can read it.
- It does not cover what a script downloads while it runs.
- It does not help on a PC where somebody else is an administrator, or against a changed signing tool.
- It does not prevent an operator restart request. In Windows Update enforcement mode, the agent applies the restart limits and notice rules. Observation mode refuses restarts ([WU-4, WU-93 and WU-176](spec/patching.md)).

See also [the specification, section 13](spec/signed-intent.md#13-what-remains).
