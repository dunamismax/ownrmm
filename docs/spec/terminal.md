# The interactive terminal

How an operator gets a live shell on a managed machine, what keeps it theirs while it is open, and how it always ends.

**Status:** written 2026-12-22 for `P4.3a`, before any terminal code exists. The bodies of the agent's frames, the lease, the byte windows and the limits of time are in `ownrmm_proto::terminal`, with tests. Nothing sends them yet. `P4.3b` builds the agent's side, `P4.3c` the server's, and `P4.3` the console's. [Section 11](#11-what-microsofts-documentation-does-not-settle) lists what a lab machine has to answer first.

**How to read it.** Every rule has an identifier (`RT-1`, `RT-2`, ...) that never changes and is never reused. A new rule takes the next free number wherever it is placed, and a withdrawn rule keeps its number with the word *withdrawn*. A test that proves a rule names it. The wire frames are `PR-196` to `PR-199` in [protocol.md](protocol.md#the-interactive-terminal--2026-12-22-p43a). The route, its locks, its record and the switch for technicians are `MT-159` to `MT-162` in [multi-tenancy.md](multi-tenancy.md#the-interactive-terminal--2026-12-22-p43a).

**Where the facts come from.** Every statement about Windows was read from Microsoft's own pages on **2026-12-22**. "(S-n)" points into [section 14](#14-sources). Items 6, 7 and 12 of section 11 also say what the independent reader saw in the source Microsoft publishes for the console host and PSReadLine. No rule rests on that alone, and the lab decides. No other RMM's or remote-support product's source was read (D-1).

**What it rests on.** D-7, D-9, D-13 to D-16, D-26 and D-29 in [BUILD.md](../../BUILD.md#settled-decisions); Q-11, Q-13, Q-44, Q-45, Q-100, Q-128, Q-129 and Q-133 in [decisions.md](../decisions.md); PR-53, PR-112, PR-115, PR-138, PR-150 and PR-152; MT-37, MT-68, MT-95 and MT-112; TM-16 to TM-18, TM-23, TM-26, TM-27, TM-35, TM-49, TM-51, TM-58 and TM-59.

Contents: [1. Scope](#1-scope) · [2. Authority](#2-authority) · [3. The lease](#3-the-lease) · [4. Joining](#4-joining) · [5. Bounds](#5-bounds) · [6. On the agent](#6-on-the-agent) · [7. The record](#7-the-record) · [8. The browser](#8-the-browser) · [9. Compatibility](#9-compatibility) · [10. The limits in one place](#10-the-limits-in-one-place) · [11. What Microsoft's documentation does not settle](#11-what-microsofts-documentation-does-not-settle) · [12. What each step proves](#12-what-each-step-proves) · [13. What remains](#13-what-remains) · [14. Sources](#14-sources) · [15. Independent reading](#15-independent-reading)

---

## 1. Scope

- **RT-1.** A **terminal** is one shell on one device, run as the agent's own account (`LocalSystem`) and driven by one operator from one browser page. Version 1 has no second viewer, no recording, no file transfer, no choice of another account and no terminal that a rule or a schedule opens.
- **RT-2.** *Three things, one life.* A terminal is exactly one browser connection, one agent connection and one process tree. When any of the three ends, the terminal ends, and the other two are ended with it. It is never resumed, moved, shared or attached to again. An operator who loses one opens another, which is a new terminal with a new shell, a new judgement and a new record.
- **RT-3.** *When unsure, end it.* Lost authority, a lost peer, a clock that cannot be trusted, a broken rule or an internal error ends the terminal. No failure leaves one open.
- **RT-4.** *Signed-script mode.* An agent in signed-script mode refuses every `terminal.open` (PR-143, PR-152, TM-18), whatever the server says about the tenant. A signature on the opening frame could not cover what is typed later. The server refuses as well where the tenant's `signed_script_mode` is set. No signed terminal is planned (Q-133). `P4.6` makes the mode the default for a new tenant (D-13, Q-131). Once it has, a terminal exists only in a tenant that was created or switched without the mode, or that is older than it and has not been moved to it. Signed scripts and RustDesk do the work elsewhere.

## 2. Authority

- **RT-5.** *Who.* The row "Open an interactive terminal" of [multi-tenancy.md](multi-tenancy.md#10-roles-and-permissions), section 10, decides: a `super_admin`, a `tenant_admin`, and a `technician` where the tenant allows it (MT-68, off by default). An `auditor` never. A fresh proof (MT-67) is required, whatever the role. The server decides all of it.
- **RT-6.** *Opening is judged twice.* First at the gate, when the browser asks for the connection. Then, when its `open` frame arrives, in the transaction that records the terminal, under the locks of MT-159, with the age of the proof read again after the last wait. Only after that transaction has committed is `terminal.open` sent to the agent. If the commit fails, or its outcome is not known, nothing is sent.
- **RT-7.** *What the proof covers.* The proof is asked for the act of opening. It covers that one terminal until it ends (`Q-129`). Input is judged for the role and the session, not for the age of the proof, and RT-27 bounds how long that can last. The proof is not used up by opening: like every action that asks for one, a second terminal opened by the same session within the same five minutes needs no new one (MT-67, Q-44).
- **RT-8.** *Input is judged before it is sent.* What the browser sends for the shell (typed bytes, an answer of RT-28, a new size) is passed on only after a judgement under the locks of MT-159.
  1. One judgement covers what had arrived from that browser when it began, up to the frames of RT-21. What is left, and what arrives later, waits for the next.
  2. Judged is not yet sent: the frames wait in the connection's queue, and the task that empties it can itself be waiting for the database. So the terminal keeps its bytes until that task has written them, and **immediately before it writes any `terminal.*` frame but `terminal.close`, the task looks again:**
     - *Has the terminal ended?* Then nothing is written, not even `terminal.open`.
     - *Has the session reached one of its two limits,* as the judgement read them, or was the judgement more than 2 seconds ago? Then `terminal.input` and `terminal.resize` go back to the terminal, with every later frame of the same judgement, and are judged again. What went back is void in the queue and is skipped there. `terminal.open` is not written either. It goes back to the terminal's task, which judges the authority again on a snapshot (RT-9) and queues it again. The task that empties the queue never judges. The 2 seconds count from the clock reading under the locks, or from the one before the snapshot. If it is not written within 10 seconds of the commit, the terminal ends with `server_error`.
     - *The look and the note that the write has begun are one step,* under the lock that also guards the mark of the end (RT-12). A write that has begun counts as written, so an end that comes a moment later sends `terminal.close` after it. The locks have an order (MT-159, item 10), and none is held across the write.

     A new judgement begins only when every frame of the last one was written or has come back, and an offset counts as used only at the write. So the order and the offsets hold.
  3. A judgement may take 10 seconds from the moment it has the operator's turn. The wait for the turn has its own limit (MT-95). Past either, the terminal ends with `server_error`. Until then a slow change of the same operator only delays what they type.
- **RT-9.** *Output is judged by time and by signal.* The server judges the whole authority again every 5 seconds, on a fresh snapshot, as MT-112 does for job output, and it ends the terminal at once on the signal of a withdrawal in its own process.
  1. *What is asked,* here and in RT-8: the session is live; the operator is not disabled; **they hold the role the terminal was opened with, or a higher one**; the tenant still allows technicians, if it was opened as a technician; the tenant is neither archived nor in signed-script mode; the device is neither revoked nor removed; the terminal's row is still open; and the server's epoch is still the current one (MT-160). The age of the proof is not asked.
  2. A terminal remembers its role: `super_admin`, `tenant_admin` or `technician`. Without that, a `tenant_admin` who is lowered to a `technician` in a tenant that allows technicians would keep it.
  3. Output is held from 5 seconds after the last snapshot until the next judgement has answered. A judgement that has no answer from the database within 5 seconds ends the terminal.
- **RT-10.** *How soon each withdrawal ends it.* "At once" means before the request that withdraws is answered: from then on the server writes no input to the agent and no output to the browser. What was written to the network before that is on its way, and the agent reads it before the `terminal.close` that follows. A single write that had begun may still finish, within the 5 seconds a write may take.

  | What happens | When the server stops |
  | --- | --- |
  | The operator signs out; one of their sign-in factors changes through another session; they are disabled, recovered, or made or unmade a `super_admin` | at once |
  | The session reaches one of its two limits (Q-45) | at that millisecond, by the check before each write (MT-112) |
  | Their role in the tenant is removed or lowered, to any lower role | at once |
  | `technician_terminals` is turned off, for a terminal opened as a technician; `signed_script_mode` is turned on, for all | at once |
  | The tenant is archived; the device is revoked, and its connection closes with `4403`; its agent is removed | at once |
  | Any of these, committed outside the server's process, or whose own commit had no known outcome | input and a waiting `terminal.open`: 2 seconds after the commit at most (RT-8). Output: 5 seconds (RT-9) |
  | The operator closes it | at once |
  | The browser, or the agent, goes silent | within 30 seconds (RT-17) |

  On the agent the tree is ended as soon as `terminal.close` is read or the connection ends. If neither reaches it, the lease ends it, 30 seconds after the server last judged the authority (RT-13). RT-48 gives the recorded reason of each.
- **RT-11.** *No renewal.* An open terminal, its input included, never renews the operator's session (Q-45, MT-95). While the operator acts (RT-28), *Keep open* included, the console sends `POST /api/v1/session/activity`, at most once a minute, exactly as it does for an operator who reads. Output, an automatic answer and a page left open send nothing.
- **RT-12.** *What the end does.* First the server marks the terminal ended. From that moment it passes on no input and delivers no output, and it throws away what it holds of both. Then it does three things that do not wait for each other and of which none depends on another: it sends `terminal.close` to the agent, if the connection is still the terminal's; it tells the browser why and closes its connection, within 5 seconds or without telling; and it records the end (RT-39).
  1. *When the shell exited by itself,* `terminal.closed` marks the end and fixes the recorded reason, `exited`. Only the delivery of the output that came before it goes on, for at most 5 seconds. If a withdrawal, a broken rule or the operator's `close` stops it, the browser gets that cause's code of RT-48 and no `ended`, and the record stays `exited`. For that, the registration for withdrawals stays until the delivery is over, and a judgement during it does not ask for the terminal's row, which is ended by then.
  2. *Who does it.* The end belongs to a task of the server and not to the browser's connection, whose task can be dropped at any moment (MT-159, item 3).
  3. *Closing.* After its end the server keeps the terminal's name, in the state **closing**, until `terminal.closed` arrives, or the agent's connection ends, or 15 seconds have passed. It keeps its places meanwhile (RT-26), and the only frame it takes is `terminal.closed`, for `tree_ended` (RT-39). A terminal whose `terminal.open` was never written, or that the agent refused, has nothing to close and gives its places back at once. So has one whose `terminal.closed` was already read.
  4. *What is given back is only the places.* The server holds the terminal's name in memory from before the transaction of its opening until its end is recorded, however long that takes, or until it leaves the terminal to another server (MT-160, item 4). The name belongs to the terminal's task and goes with it, also when the task panics or is aborted. Its loss marks the terminal ended, gives back its places, sends `terminal.close` and closes the browser's connection.

## 3. The lease

The server can crash, hang or lose the network without the agent seeing the connection close, and a machine can sleep with unread input in its socket. The lease covers both.

- **RT-13.** An agent keeps a terminal only while it holds a **lease** for it: a time of the server's clock, `lease_until_ms`. The first one comes with `terminal.open`. Later ones come with `terminal.lease`, at least every 10 seconds.
  1. *The server* sets it to 30 seconds after the clock reading of the last judgement that succeeded (RT-6, RT-8, RT-9). It never sends a lease that no judgement stands behind.
  2. *The agent* compares it with its estimate of the server's time (PR-53), whose clock keeps counting while the machine sleeps. At the lease's end itself it has ended. Without an estimate there is no lease: when the agent discards its estimate (PR-53, PR-146), every terminal ends. The estimate can be behind the server by as long as its last sample travelled, so the 30 seconds can be that much longer.
  3. It accepts no lease that reaches more than 60 seconds past its estimate, and shortens one that does. That is the bound that depends on nobody's clock being right.
  4. A later end replaces an earlier one, never the reverse. **A lease that has ended stays ended.** A renewal that was waiting in the socket brings nothing back.
  5. The agent checks the lease when it reads a frame for the terminal, before it acts on it, and again immediately before it hands bytes to the pseudo-terminal.
  6. The timer that ends the terminal does not depend on the agent's loop (RT-30). It compares the clock with the lease at least every 250 milliseconds. It never waits for "the rest of the lease" in one wait: since Windows 8 a wait does not count the time the machine sleeps (S-12).
- **RT-14.** *Opening has the same deadline.* An agent whose estimate has reached the first lease starts nothing and answers `expired`. The server sends `terminal.open` once and never repeats it. If neither `terminal.opened` nor a refusal arrives within 10 seconds of the write, the server ends the terminal as `no_answer`. A `terminal.opened` that comes later finds it closing or gone, and is answered with `terminal.close`. An agent whose clock estimate is wrong refuses every opening until it connects again (PR-146), so the console says of `expired` that the device's connection has to be renewed first.
- **RT-15.** *What an agent refuses.* It answers `terminal.refused` with the first reason that applies, and starts nothing: `signed_mode` (RT-4); `unsupported` (no pseudo-terminal, or not this shell); `stopping` (the agent is stopping or being uninstalled); `machine_busy` (RT-38); `busy` (it holds two terminals, counting any that is starting or still being torn down, or it already holds this `terminal_id`); `expired` (RT-14); `failed_to_start`. A `terminal.open` that breaks a bound of PR-197 is answered with `error` and `invalid` (PR-57). The server takes any `error` whose `re` names its `terminal.open` as a refusal.

## 4. Joining

- **RT-16.** *There is nothing to join with.* The browser's connection does not attach to a terminal: it is the terminal (RT-2). No ticket, token or code exists, so none can be stolen, replayed, logged or put in a URL. The route names a tenant and a device, as other routes do, and never a terminal. No request and no browser frame can name a terminal: the server takes it from the connection the frame arrived on. The connection itself is authorised by the session's cookie, the exact `Origin` (TM-27) and the judgements of section 2.
- **RT-17.** *On the server* a terminal is bound, for its whole life, to one browser connection, one session, one operator with one role, one tenant, one device and one agent connection (its `session_id`, PR-50). It accepts a `terminal.*` frame from an agent only on that connection. It sends one only through that connection: the queue is chosen by the `session_id`, never by the device, because the device can have connected anew in between. When the device authenticates on a newer connection (PR-51), the terminal ends, even while the old one still answers.

  *Silence.* While a terminal is open the server sends a WebSocket ping every 10 seconds to its browser and to its agent (PR-64). It ends the terminal when it has read nothing from one of them, a pong included, for 30 seconds. The agent's connection itself goes on under PR-63.
- **RT-18.** *On the agent* a terminal is held from the moment `terminal.open` is read, and bound to the connection it arrived on. Input is given to a shell only if it arrived on that connection, names a terminal the agent holds there, and begins at exactly the next byte (RT-25). `terminal_id` is random, made by the server for one terminal and never used again. It is a name and proves nothing: only the authenticated connection does.
- **RT-19.** *Late frames.* Each side can have sent something before it learned of the end. A `terminal.*` frame that names a terminal its receiver does not hold on that connection does nothing and gets no answer: no `error` either, because ten of those a minute would close the connection (section 16 of the protocol). It still uses up its `seq` and counts against the frame rate. There are three exceptions: `terminal.open` (RT-15), a late `terminal.opened` (RT-14), and `terminal.closed` for a terminal that is closing (RT-12).

## 5. Bounds

- **RT-20.** *Pieces.* One frame carries at most 4,096 bytes of input or 16,384 bytes of output. Bytes are bytes: a character or a control sequence may be split between two frames, and neither the server nor the agent interprets, repairs or re-encodes them. The one exception is RT-28.
- **RT-21.** *Rates.* Terminals share the device's connection with everything else and always give way. The receiver counts a frame when it reads it, so frames that a stalled network holds back arrive together. Each limit below therefore bounds what is on the way as well as what is sent in a second.
  1. *Agent to server.* All terminals of a device together send at most 10 frames a second, with a burst of 16. Two terminals take turns. One terminal has at most 8 `terminal.output` frames on the way that the server has not confirmed (`frames_received`, PR-198), those that only confirm input included. The agent also counts its own frames as the server does (20 a second, 64 in a burst) and holds `terminal.output` back while fewer than 24 of that burst are left, so heartbeats, results and reports always fit. The other terminal frames are not held back. Output that waits is joined into larger pieces, and a confirmation of input goes with the next piece.
  2. *Server to agent.* For one terminal there is at most one judgement at a time and at most 10 a second. Neighbouring pieces with the same `active` are joined first. One judgement hands over at most one `terminal.resize` and 7 `terminal.input` frames. A `terminal.lease` is due within 200 milliseconds after the server has read a `terminal.output`, one without `data` included, or the browser has confirmed bytes. At most 5 a second are sent for one terminal, each with the latest numbers. One that the rate or the queue holds back is sent as soon as it fits, so neither window can stay shut. All terminals of a device together are sent at most 25 frames a second, with a burst of 32, and take turns when both have something to send. After every 32 `terminal.*` frames to a device the server sends a ping, and it sends no more of them while 64 are on the way that no pong has covered. Both numbers are checked before a frame is queued, and a queued frame counts as on the way. One that goes back, is void or is skipped (RT-8) stops counting at once. The task that empties the queue never waits for a pong. A pong covers every frame written before its ping, those of earlier pings included. A lease that waits goes before input. `terminal.close` is exempt from all of this. So a stalled network cannot hand the agent more than half of the burst that section 16 of the protocol allows.
  3. *The queue.* A judgement begins only when 32 of the 64 places of the connection's queue are free and the rate of item 2 allows its frames. It looks again under its locks. If the places are gone, it hands over nothing, and the input is judged again later. At most one `terminal.lease` of a terminal waits in the queue, and its numbers are read when it is written. A `terminal.lease` or a `terminal.open` is queued only while 8 places are free. A lease that finds fewer waits, and an opening that does ends with `server_error`. So a terminal does not fill the queue and close the connection (PR-115). `terminal.close` is always queued. If even that does not fit, PR-115 closes the connection, which ends the terminal too.
  4. *Browser to server.* At most 50 data frames a second with a burst of 100, each at most 8 KiB, and 30 control frames a minute. The page stays well inside: it joins what is typed while 16 of its pieces are not confirmed, and it sends at most 2 sizes and 10 answers a second (RT-44).
- **RT-22.** *The input window.* At most 16,384 bytes of input are on the way between the browser and the pseudo-terminal. The agent confirms bytes when the pseudo-terminal has taken them (`input_received`). The server passes the number on to the browser, which sends no more than the window allows. Nothing of OwnRMM's in between has to buffer more than one window. Whether Windows' own console host passes a shell's slowness on, or takes everything and keeps it in its memory, is item 12 of section 11. Until that is known the page takes at most 65,536 bytes in one paste and refuses a longer one with a message.
- **RT-23.** *The output window.* At most 65,536 bytes of output are on the way between the agent and the browser. The browser confirms bytes when its terminal has processed them. The server passes the number on (`output_received`) and confirms no bytes by itself. When the window is full the agent sends no more output, only confirmations of input, and once its own buffer of 65,536 bytes is full too it stops reading from the pseudo-terminal. The program then waits when it prints, as it does in front of any slow terminal. This is the opposite of PR-85 on purpose: a job's output may be cut, and a terminal's may not, because a missing piece garbles the screen.
- **RT-24.** *Size.* 20 to 500 columns and 5 to 200 rows. A resize replaces one that still waits, so only the latest size is sent, before the input of the same judgement. It is not an act of the operator (RT-27).
- **RT-25.** *Offsets.* Each piece says how many bytes came before it in its direction. A gap, a repeat, a piece past the window, a confirmation lower than an earlier one or higher than what was sent ends the terminal: `protocol` from an agent, `protocol_error` on the server. So does a frame out of place: output or a second `terminal.opened` for a terminal that is not open. A frame that cannot be read at all is answered with `error` and `invalid` (PR-57), and the piece that is missing then shows as a gap. The connection to the device stays open.
- **RT-26.** *How many.* Two for a device, four for an operator, 16 for a server (`Q-128`). A place is taken when the browser's `open` is read, before the judgement, and given back when the terminal is no longer closing (RT-12). The agent enforces the first number by itself. With the streams of MT-112 and everything else that holds an operator connection, that is 432 of 512. A terminal over a limit is refused as `busy`, and no other is ended for it.
- **RT-27.** *Time.* A terminal ends after 15 minutes without an act of the operator, and 4 hours after it was opened, whatever happens in it (`Q-128`). Each limit is reached at equality. The server and the agent each keep both, on a clock that cannot be set and that counts sleep. The values travel in `terminal.open`, and an agent never accepts more than its own 15 minutes and 4 hours. The browser is told two minutes before either.
- **RT-28.** *What counts as an act.* A key, a paste, or a press of *Keep open*. Not output, not a new size, and not an **answer**: some programs ask the terminal where the cursor is, and the terminal in the browser replies by itself, on the same path as typed bytes. The browser sends such a reply as `answer`, and it travels with `active` `false`. The server and the agent both accept only the fixed forms of `is_terminal_answer` there: a cursor position, the terminal's attributes, its status, each made of digits and semicolons. Anything else ends the terminal (RT-25). A program can thus neither keep a terminal open nor put text into it (TM-59). Each piece of one long paste counts as an act. RT-22 keeps that short.

## 6. On the agent

- **RT-29.** *The trait.* The core of the agent drives terminals through one trait that names nothing of Windows. It keeps the Windows calls in one place, and tests put a stand-in behind it (D-9). No call blocks:

  | Call | What it does |
  | --- | --- |
  | open (shell, size) | begins to start the shell in a tree of its own, and returns at once |
  | status | starting; running; exited, with a code; broken; or ended, and whether the whole tree is gone. A start that fails ends with nothing left behind |
  | offer input | takes as many bytes as fit into a buffer of 16,384. Another call says how many the pseudo-terminal has taken in all |
  | take output | gives at most the number of bytes asked for, from a buffer of at most 65,536 |
  | resize | sets the latest size |
  | renew, act | moves the end of the lease to a later time; notes an act of the operator. Both are times of the clock of RT-27, and the terminal's own thread compares them |
  | end | begins the teardown of RT-34 |
  | end all | the same for every terminal, for a stop, for `4403` and before the machine sleeps |
  | forget | lets go of one that is over. Its place is free once nothing of it is left (RT-34) |

  *While it starts,* the terminal counts and is bound like any other (RT-18), and the server sends nothing for it but `terminal.lease` and `terminal.close`: no input and no size before `terminal.opened`. If it has to end meanwhile, whatever the start produced is torn down as soon as the start returns. The lease is checked once more before `terminal.opened` is sent.

- **RT-30.** *Threads.* Microsoft's page asks for each of the pseudoconsole's channels to be served by a thread of its own, because one thread for both can deadlock (S-1). Starting, reading, writing, resizing, closing and the timer of the lease and of RT-27 therefore never run on the agent's loop. A full buffer, a program that does not read, or a close that does not return leaves heartbeats, jobs and policy untouched.

  *The other way round,* the agent's own work must not hold a terminal up. While one is open, whatever reads the connection acts on `terminal.lease` and `terminal.close` within one second of their arrival, answers a ping in that time, and looks for output and input at least every 25 milliseconds. So nothing that waits for another program of Windows runs on the loop once it is connected (RT-51). With no terminal open the agent wakes as rarely as before (TM-41).
- **RT-51.** *The agent asks Windows on threads of their own.* This is about a policy cycle first, and items 6 and 7 name the rest. A cycle (DF-50) asks for the machine's capabilities and for Defender's state, writes what differs and reads it back. That usually takes a few hundred milliseconds. But each call can wait for another program, up to 30 seconds (DF-10), and a cycle makes many. So the loop prepares a cycle, a thread asks and writes, and the loop takes the answer in. The look for the startup grace (DF-49) and the one for a damaged cache (DF-55) go the same way. While a thread asks, the loop looks for its answer four times a second. A driver without such a part still asks on the loop.
  1. *One at a time.* What asks for a cycle meanwhile (a new policy, a change of the security center, a resume) is remembered, and one cycle follows. So two never write at once, unless Windows lets go of a lost one (item 5).
  2. *Standing down.* A running cycle can be told to begin no more writes. It looks before each one, also between two entries of one list. A write that has begun is still finished and read back, and if it took away an entry that the policy wants, that one is put back. That happens when a new policy is stored, so that the old one begins nothing after its successor was acknowledged (DF-64), and its report is dropped. It also happens before everything in item 4. If the policy is still the same afterwards, the next cycle comes 10 seconds later.
  3. *The thread touches nothing of the agent's own.* It gets a copy of what a cycle has to remember (DF-55, DF-63) and gives it back changed. Only the loop writes files. A report takes its number when it is stored (PR-174).
  4. *Nothing that ends the agent or its identity goes ahead of a running cycle:* a stop of the service, a reset of the identity and a new enrollment tell it to stand down and wait up to 25 seconds for its answer. A remote uninstall that nothing else holds up tells it to stand down and waits for it like for an install (WU-39), with the loop going on. A cycle may have added exclusions to Defender that only its answer names, and nobody would take them away again. No update of the agent begins beside one (UP-13). Scripts and installs of Windows updates run beside a cycle, as they did before.
  5. *What gets lost.* If a thread ends without an answer, or has none 10 minutes after the end of its time for writes (DF-50), counted while the machine is awake, it is told to stand down, that is logged, and the cycle is tried again at its next time. What it had written is then forgotten, as after a crash, and so it is if the 25 seconds of item 4 are not enough. At most three such threads are there at once. While Windows keeps three, a cycle counts as lost at once. A policy that was stored while a damaged cache was being reported is never erased by that report.
  6. *The machine's capabilities* for `hello` (PR-67, PR-69) are asked for once before the loop begins, because the server waits only 10 seconds for a `hello` (PR-58). The service waits for that answer for at most 2 minutes, or until it is told to stop. If there is none by then, the loop asks itself, and only then does it wait. After that it gives what was seen last, and a thread looks again when that is a minute old. So a change shows one look later.
  7. *The event log* (PR-178) is read on a thread too, one at a time. As long as the log's service gives no answer, nothing is reported, and nothing else waits.
- **RT-31.** *The program.* `shell` is a name from a closed list, never a path. PR-138 says which file it is and that no ordinary account may be able to write it. The command line is fixed and holds nothing from a frame. The one path in it is the agent's own, made of characters that need no quoting:
  - `powershell`: `-NoLogo -NoProfile -NoExit -Command` and the fixed text `Set-PSReadLineOption -HistorySaveStyle SaveNothing -HistorySavePath` with a file name in the directory of RT-32 (RT-41). No execution policy is set.
  - `cmd`: `/d`, so that no `AutoRun` command of the registry runs (S-9).

  It starts in the system directory, which no ordinary account can write. Its start information names its standard handles as none. If it named nothing, a shell of an agent whose own handles are redirected would print into those, past the pseudoconsole (section 11, item 5).
- **RT-32.** *The environment* is the fixed one of PR-150, with nothing from a frame, and with two differences. `TEMP`, `TMP`, `APPDATA` and `LOCALAPPDATA` point into a protected directory made for this terminal, which is deleted after it has ended and, for one left behind, when the agent starts. Nothing waits for that, so a folder full of files does not keep the terminal's place. A link is deleted itself and never followed, also when it stands in place of the folder: whoever works in the terminal can put one there, and the agent deletes as `LocalSystem`. `NoDefaultCurrentDirectoryInExePath` is set: `cmd` then does not look for a program in the current directory first (S-8). Without it, an operator who changes into a user's folder and types `ipconfig` would run that user's `ipconfig.exe` as `SYSTEM`. No handle of the agent is inherited (TM-16).
- **RT-33.** *How it ends on the agent:* `exited` (the shell itself exited, with its code), `closed` (`terminal.close`), `lease_expired`, `idle`, `life_over`, `failed`, `protocol`, `stopping` and `suspended` (RT-49). RT-48 says what the server makes of each. When the shell exits, the terminal ends, and whatever else still runs in its tree is ended with it.
- **RT-34.** *Teardown on Windows.* The shell is created inside a Job Object that has `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and neither breakaway limit, so its children belong to the job and none can leave it (S-5). The order is fixed:
  1. No more input is taken, and input that waits is thrown away.
  2. `TerminateJobObject` ends the whole tree. No process can postpone it (S-6). This comes before the pseudoconsole is closed, because closing sends `CTRL_CLOSE_EVENT` and lets each program go on writing (S-3), and because closing while a program is still starting can leave an error dialog (S-1). When the shell exited by itself, this step waits 250 milliseconds for its last output, and never longer.
  3. The output is read until the pipe breaks, on its own thread. `ClosePseudoConsole` runs on another. Before Windows 11 24H2 it waits without limit for the pseudoconsole to exit, and it never returns if nobody reads. From 24H2 it returns at once, and only the end of the output says that every client is gone (S-3). Closing can itself print a last piece (S-1).
  4. The reader never stops during a teardown, whatever the browser does: with a full buffer it would keep the pipe, and so the close, from ending. What is read is thrown away, except when the shell exited by itself. Then what fits into the buffer is kept and sent, within the window and for at most 5 seconds, and what does not fit is dropped and reported as `output_dropped`.
  5. **It is done when three things are true: the job is empty, `ClosePseudoConsole` has returned, and the output pipe has broken.** The agent waits at most 5 seconds for them, in which the machine is awake, at the same time as it sends what item 4 keeps, and sends `terminal.closed` when both are over. If one of the three is missing it says `tree_ended` `false`, and the terminal keeps its place in the count of RT-26 until all three are true. The agent does not close its own end of the pipe before that. Two such leave the device without a terminal until the agent restarts, and nothing else is affected.
- **RT-52.** *The console host.* Windows starts one for each pseudoconsole, as a child of the agent and outside the shell's job. It takes all input into its memory, without a limit, when the shell does not read (section 11, item 12): 1 MB of typed text costs it about 88 MB. An operator could thus fill the memory of a PC through a window of 16 KB.
  1. The agent puts it into a job of its own, which ends with the last handle to it and allows 128 MB. At the limit the host of Windows 11 ends, and its terminal with it, as `failed`, or as `exited` if the shell is seen to go first. The host of Windows 10 and Server 2019 goes on and drops the input that does not fit any more. Either way no other terminal and nothing else on the PC is touched. With the window of RT-22 and pastes of at most 64 KB it takes well over a megabyte of text that a program has not read.
  2. The host is found by comparing the agent's children named `conhost.exe` before and after the pseudoconsole is made, one start at a time. There has to be exactly one new one, and it has to be there still once the agent holds a handle to it. Otherwise the terminal is refused as `failed_to_start`.
  3. A teardown that is not over after 3 seconds ends the host by force. That breaks its pipes, so a close that hangs returns. RT-34 item 5 also asks whether the host is gone.
- **RT-35.** *The connection ends.* Whatever the reason (a close, `4403`, an error, two silent intervals, a replaced connection), the agent ends every terminal of that connection as soon as it sees it, sends nothing more about them, and keeps nothing for the next connection. PR-112 therefore covers terminals. PR-195 does not count them, because none is left while the agent waits.
- **RT-36.** *The agent stops.* On a normal stop it ends its terminals first, in the part of the service that receives the request, so that a busy loop does not hold that up. It opens none after that. It says `stopping` if it still can, and then closes the connection. The service waits for at most 6 seconds until nothing of them is left. If its process is killed or crashes, Windows closes the last handle of each Job Object and that ends the trees (S-5). The agent keeps no record of a terminal on its disk, so a new process has none to find, and it resumes none. The one thing it finds is a directory of RT-32 that was left behind, and it deletes that.
- **RT-37.** *What the tree does not hold.* A process that another service starts for the shell is not its child: one made through WMI (S-5), a scheduled task, a service, a job of the update service. It goes on after the terminal has ended, as it would after any administrator's console. The console says so where a terminal is opened.
- **RT-38.** *Beside updates.* A terminal is no job: `jobs_running` does not count it, it does not hold the lock of WU-39, and scripts run beside it. But wherever a rule asks whether a script runs before it installs an update, restarts by policy or replaces the agent (PR-130, WU-39, WU-41), an open terminal counts as one, and the report on updates says `script_running` for it. A policy write does not wait for a terminal. The other way round, a `terminal.open` that arrives while an install, a restart or an agent update holds the machine is refused as `machine_busy`. An operator's own restart or uninstall does not wait for a terminal. It ends it, as `stopping`.
- **RT-49.** *Sleep.* When Windows announces that the machine is about to be suspended (`PBT_APMSUSPEND`, S-11), the agent ends every terminal at once, as `suspended`. It does the same on a resume (`PBT_APMRESUMEAUTOMATIC`, S-13), whatever the lease says. `PBT_APMRESUMESUSPEND` ends nothing: it also comes when somebody first touches a PC that woke by itself, which can be hours later. The first keeps a line that was typed ahead from running hours later. The second covers a suspend that was not announced.
  1. Windows allows about two seconds, which is less than a teardown may take. So the part of the service that receives the announcement calls `TerminateJobObject` for each terminal itself, without waiting for the agent's loop, waits at most 1 second for the jobs to be empty, and answers. The rest of RT-34 follows on the terminal's threads.
  2. From the announcement until the resume, every `terminal.open` is refused as `stopping`, and a shell that is just starting is ended when its start returns (RT-29). Should the resume never be announced, the refusal ends after 60 seconds in which the machine was awake (a wait of S-12).

## 7. The record

- **RT-39.** *Two entries for each terminal* in the tenant's audit chain: `terminal.open`, written in the transaction of RT-6, and `terminal.close`, written in the transaction that marks its row ended (MT-160). There is never one without the other, except while a terminal is open or its end is still being written. Each names the operator, the device, the terminal, the shell and the time. The second adds the reason (RT-48), how long it was open, and the shell's exit code if there is one. A terminal that was recorded and then never started has both.
  1. If two things end a terminal at once, the first one the server recorded stands.
  2. *A crash.* A pseudo-terminal that broke or an agent that failed inside is `failed`. An agent or a machine that vanished is `agent_lost`: the server cannot tell a crash from a cut cable, and says so by that name. A crash of the server is `server_restart` (RT-42).
  3. *Ending never waits for the record.* The process is ended first. If the entry cannot be written, the server tries again until it can, and `ended_ms` in the entry keeps the true time.
  4. *A third entry in one case.* If `terminal.closed` says `tree_ended` `false`, also while the terminal is closing (RT-12), the server adds one entry `terminal.tree_left`, and the console shows it on the device. The word of an agent that lies cannot be checked.
- **RT-40.** *What is never kept.* No byte that was typed or printed, and no count, hash or excerpt of it, is written to a log, an audit entry, the database, a metric, an error message, a file of the agent or the browser's storage. This holds in every build and at every log level. `Debug` of a type that carries such bytes shows their length only. A log line about a terminal holds its identifier, the device's, and a reason from a closed list.
- **RT-41.** *The endpoint's own history.* Windows PowerShell's PSReadLine writes each command that is typed to a file in the account's profile unless told otherwise (S-7). RT-31 tells it to write nothing, and also names a file in a directory that is deleted, in case the first is not obeyed. Setting `APPDATA` alone is not relied on (item 6 of section 11). A transcript or script-block log that the machine's own policy turns on (S-10) is that machine's, and OwnRMM neither turns it off nor on. The console says so.
- **RT-42.** *The server stops or crashes.* A stopping server ends its terminals first, with `server_stopping`, before it refuses waiting judgements, and waits for their entries, within its time to drain, before it closes its database connections. After a crash, the next server to become active ends every row that an earlier one left open, with `server_restart` (MT-160). It resumes none: each browser has lost its connection, and each agent has ended its tree, by the closed connection or by the lease.
- **RT-48.** *Why a terminal ended, in one list.* A new name goes here first.

  | Cause | Recorded reason | The browser gets |
  | --- | --- | --- |
  | The operator closed it | `operator_closed` | `ended`, `1000` |
  | The browser left, went silent (RT-17), or did not take a write within its limit (MT-112) | `browser_lost` | nothing |
  | The agent: `exited`; `idle`; `life_over` | the same name | `ended`, `1000` |
  | The server reached the limit first | `idle`, `life_over` | `ended`, `1000` |
  | The agent: `lease_expired`; `failed` | the same name | `ended`, `1001` |
  | The agent: `closed`, though the server had sent no `terminal.close` | `failed` | `ended`, `1001` |
  | The agent: `stopping`; `suspended` | `agent_stopping`; `suspended` | `ended`, `1001` |
  | The server finds its epoch no longer current, or, when no other line fits, the row ended by another (RT-9) | none from this server: the row has its entry, or gets it from the current one | `ended` with `server_stopping`, `1001` |
  | The task behind it failed (RT-12, item 4) | `server_error` | no frame, `1001` |
  | The agent: `protocol`; or it broke RT-25 itself, or sent `terminal.refused` after `terminal.opened` | `protocol_error` | `ended`, `1001` |
  | The agent's connection ended, was replaced, or went silent | `agent_lost` | `ended`, `1001` |
  | The agent answered `terminal.refused` or `error` | `refused`, with the agent's reason, or `invalid` for an `error` | `refused`, `1000` |
  | The agent did not answer in time (RT-14) | `no_answer` | `refused`, `1001` |
  | The browser broke a rule | `protocol_error` | `4413` for a frame over 8 KiB; `4429` for a rate; `4400` for everything else |
  | A judgement failed or took too long; anything inside the server | `server_error` | `ended`, `1001` |
  | The server is stopping | `server_stopping` | `ended`, `1001` |
  | An earlier server left it open | `server_restart` | nothing |
  | The operator is disabled, or was made or unmade a `super_admin` | `operator_changed` | `4401` |
  | The session was ended, by a sign-out, a changed factor or a recovery | `signed_out` | `4401` |
  | The session reached a limit, or the server's clock went back before its last use (MT-112) | `session_expired` | `4401` |
  | The role was removed or lowered | `role_lost` | `4403` |
  | Technicians' terminals were turned off | `terminals_disabled` | `4403` |
  | Signed-script mode was turned on | `signed_mode` | `4403` |
  | The tenant was archived | `tenant_archived` | `4403` |
  | The device was revoked; its agent was removed | `device_revoked`; `agent_removed` | `4403` |

  With `4401`, `4403` and the codes for a broken rule there is no `ended` frame. For a withdrawal that the server finds by judging, the reason is the first in the order of the table that the rows show. That can differ from what a signal would have said: a recovery outside the process shows only an ended session. `ended` carries the recorded reason, except on the one line that records none.

  *An opening that fails after its row may have been written* and before `opened` was sent is always told as `refused`: with the agent's reason, `invalid` or `no_answer` as above, and otherwise with `server_error` and `1001`. `agent_lost` and `agent_stopping` at that point are told as `refused` with `device_offline` and `1001`. What is recorded is the reason of the table. This does not apply to a withdrawal, a rule the browser broke, a browser that left, or the operator's `close`: they keep their line of the table.

  *Refused before anything was recorded.* The browser gets `refused` with one of these, and `1000`: `proof_needed` (the proof grew too old on the way), `busy` (RT-26), `device_offline`, `agent_outdated` (no `terminal.v1`), `unsupported` (no capability), or, with `1001`, `server_error`. A fact of RT-9 that no longer holds, but for the server's epoch, such as a session that ended, an archived tenant, signed-script mode, or a device that was revoked or removed since the gate, closes with the code of its line in the table instead, and no `refused` is sent. Nothing is written to the audit log, as for any request that is refused.

## 8. The browser

- **RT-43.** *The frames.* The connection uses the subprotocol `ownrmm.operator.v1` and JSON text frames, as MT-112 does. `P4.3c` adds the types to `api.rs`. Bytes are `data_b64`, base64url without padding (PR-13).

  | From the browser | Members | When |
  | --- | --- | --- |
  | `open` | `shell`, `cols`, `rows` | first, once, within 10 seconds |
  | `input` | `offset`, `data_b64`: 1 to 4,096 bytes | the operator typed or pasted |
  | `answer` | `offset`, `data_b64`: a form of RT-28 | the terminal replied by itself. It shares its offsets with `input` |
  | `keep` | | *Keep open* was pressed |
  | `resize` | `cols`, `rows` | the size changed |
  | `ack` | `received` | output was processed: at least every 16,384 bytes, and when the browser has caught up |
  | `close` | | the operator closes the terminal |

  | From the server | Members | When |
  | --- | --- | --- |
  | `refused` | `reason`: one of the list at the end of RT-48, a reason of RT-15, `invalid` or `no_answer` | nothing was opened, or the agent refused |
  | `opened` | `terminal_id`, `shell`, `opened_ms`, `idle_s`, `life_s` | the shell runs |
  | `output` | `offset`, `data_b64` | |
  | `ack` | `received` | the shell has taken input |
  | `ending_soon` | `reason` (`idle`, `life_over`, `session_expired`), `at_ms` | two minutes before |
  | `ended` | `reason`, `exit_code`, `output_dropped` | last, before the close, where RT-48 says so |

  A frame that is unknown, malformed, out of place or over a bound ends the terminal. Before the `open` frame has been read there is no terminal, and the connection just closes. RT-48 has the codes. Between `open` and `opened` the page sends only `resize` and `close`. The server keeps the latest size until the shell runs. Keys pressed meanwhile are dropped by the page, which shows that the shell is starting.
- **RT-44.** *What output can do in the page.* Draw characters in the terminal, and nothing else (TM-59). The page ignores a sequence that sets a title, opens or makes a link, reads or writes the clipboard, moves or resizes the window, asks for a download or a notification, or asks for anything to be sent back beyond the answers of RT-28. No text from the output, and no title, colour name or setting, is ever part of an answer. What was typed and printed lives in the page's memory only, and is gone when the page is.
  1. *What it sends by itself.* The page answers only the questions that RT-28 has a form for, at most 10 a second, and drops the rest before it gives them an offset. It never reports that the window has the focus or lost it, nor the mouse, even when a program asks for it: such a report is neither a key nor an answer. A console host asks for the focus reports as soon as it starts (item 7 of section 11).
  2. *How it tells a reply from a key.* A terminal library may hand both to the page through one event. The page sends as `input` only what the operator entered, by any means: a key, a paste, an input method, dictation or another aid. Whatever else the library produces is an `answer` if it has the form of one, and is dropped if not.
- **RT-50.** *Everyone can use it, under the strict policy (D-8, Q-13).* The page loads and runs under the console's Content-Security-Policy as it is. If xterm.js needs an exception, the terminal is written without it (Q-13), and the policy is not loosened.
  1. *By keyboard.* The terminal is reached by keyboard like any control. Inside it every key belongs to the shell, `Tab` and `Esc` included, so one key combination leaves it. That combination is written beside the terminal, read out on entering, and never sent to the shell.
  2. *With a screen reader.* New output is available as text in reading order and announced without cutting itself off. A flood is not read out line by line: the page says that much was printed. Opening, `ending_soon`, a refusal and the end, with its reason, are announced.
  3. When the terminal ends, the focus moves to a control that still works, and what was printed stays readable until the page is left.

## 9. Compatibility

- **RT-45.** *The order of the steps.* The feature is `terminal.v1` (PR-196). `P4.3b` adds the frames to both peers and lets the agent announce it. **The server announces it only from `P4.3c`,** the step that enforces section 2. Until then no terminal can be opened by anyone, whatever an agent can do.
- **RT-46.** *Old and new.* A server sends `terminal.open` only on a connection where both sides announced the feature. An old agent is shown as needing an update and is never sent one. A new agent beside an old server is never asked. An agent that reads a `terminal.*` frame without the feature in force answers `error` with `not_allowed` (PR-122), and one that does not know the type answers `unknown_type` (PR-57). Neither starts anything. A shell, a reason or a member that changes what an existing peer does needs a new feature name.
- **RT-47.** *A system without a pseudo-terminal.* The feature says that an agent speaks these frames. The capability says that the machine can do it: `conpty` on Windows (PR-67). `CreatePseudoConsole` needs Windows 10 version 1809 or Server 2019 (S-2), which D-26 requires anyway. Where the capability is absent the console offers no terminal and says why, the server refuses as `unsupported` without asking the agent, and an agent that is asked all the same answers `unsupported`. It is never an error.

## 10. The limits in one place

| What | Limit | When it is passed | Rule |
| --- | --- | --- | --- |
| Input in one frame; output in one frame | 4,096 bytes; 16,384 bytes | the terminal ends | RT-20 |
| Input on the way; output on the way | 16,384 bytes; 65,536 bytes | the sender waits; a sender that does not wait ends the terminal | RT-22, RT-23 |
| The agent's buffers for one terminal | 16,384 bytes in; 65,536 bytes out | it stops reading | RT-29 |
| Terminal frames from one device | 10 a second, 16 in a burst, 8 not confirmed for each terminal | the agent waits and joins pieces | RT-21 |
| Terminal frames to one device | 25 a second, 32 in a burst, 64 not covered by a pong; 5 leases a second for each terminal | the server waits and joins pieces | RT-21 |
| From a judgement to the write | 2 seconds | the input is judged again | RT-8 |
| Judgements of input for one terminal | one at a time, 10 a second, 8 frames, 10 seconds each once it has the turn | input waits; past the 10 seconds the terminal ends | RT-8, RT-21 |
| Frames from the browser | 50 a second, 100 in a burst, 8 KiB each; 30 control frames a minute | `4429`, `4413` | RT-21 |
| Window size | 20 to 500 columns, 5 to 200 rows | from a browser the terminal ends; an agent answers `invalid` | RT-24 |
| One paste | 65,536 bytes | the page refuses it | RT-22 |
| Terminals for a device, an operator, a server | 2, 4, 16 | refused as `busy` | RT-26 |
| Without an act of the operator | 15 minutes | the terminal ends | RT-27 |
| In all | 4 hours | the terminal ends | RT-27 |
| The lease | 30 seconds after the last judgement, renewed at least every 10 | the agent ends the terminal | RT-13 |
| Judging the authority again | every 5 seconds | the terminal ends if it cannot be judged | RT-9 |
| The browser's `open`; the agent's answer | 10 seconds each | the connection closes; `no_answer` | RT-14, RT-43 |
| Silence from the browser or the agent | 30 seconds, asked every 10 | the terminal ends | RT-17 |
| An opening, from the browser's `open` to its commit | 20 seconds | refused as `server_error` | MT-159 |
| Closing, on the server | 15 seconds | the place is given back | RT-12 |
| Teardown on the agent | 3 seconds; 5 seconds | the console host is ended by force; `tree_ended` `false` | RT-52, RT-34 |
| Memory of one console host | 128 MB | it ends, and its terminal with it | RT-52 |

## 11. What Microsoft's documentation does not settle

Each needs an answer on a lab machine, on the oldest and the newest Windows that D-26 names. Until then the cautious reading in the third column is built.

| Item | Question | Until it is answered | Step |
| --- | --- | --- | --- |
| 1 | Does a pseudoconsole work for a service in Session 0 as `LocalSystem`? The pages do not mention services. | An open that fails answers `failed_to_start`. The capability means only that the function exists. | `P4.3b` |
| 2 | Windows starts a console host for the pseudoconsole, which is the agent's child and not in the shell's job. Does it end when the agent's process is killed? | The agent is taken to leave it behind. `P4.3b` is not done before a killed agent leaves no process. | `P4.3b` |
| 3 | How long does `ClosePseudoConsole` take after the job was terminated, while the output is read, on each Windows? Only 24H2 is documented to return at once. | It runs on its own thread, and 5 seconds later the terminal counts as not cleaned up (RT-34). | `P4.3b` |
| 4 | May one attribute list hold both the pseudoconsole and the job (`PROC_THREAD_ATTRIBUTE_JOB_LIST`, S-4)? No page shows them together. | The shell is created suspended, assigned to the job and then resumed, as jobs are today. | `P4.3b` |
| 5 | Does the shell use the pseudoconsole when the agent itself has redirected standard handles? | The start information names no standard handle, and a test runs the agent both ways. | `P4.3b` |
| 6 | Does the fixed command of RT-31 reach PSReadLine before the first prompt, under each execution policy? And does PSReadLine take the profile's path from `APPDATA`, as S-7 writes it, or from Windows? The reader found the second in its published source. | Both options are set. The test looks for a history file in the real profile of `LocalSystem`. | `P4.3b` |
| 7 | Does the pseudoconsole ask the terminal something when it starts, and does it wait for the answer? S-1 describes this only for a flag that is not used here. | The first reader found in the published source of the console host that it asks for the terminal's attributes, for focus reports and for a private key mode at every start. The browser answers what RT-28 has a form for and ignores the rest. The agent never waits for an answer. | `P4.3b`, `P4.3` |
| 8 | Is `Ctrl+C` acted on while the output pipe is full, or only once somebody reads? | It is sent as input like any key. *Close* always works, because it ends the job. | `P4.3b` |
| 9 | Can `ResizePseudoConsole` block while the output pipe is full? | It never runs on the agent's loop (RT-30). | `P4.3b` |
| 10 | What does `NoDefaultCurrentDirectoryInExePath` change for a program that `cmd` starts by a relative path, or for one that starts others? S-8 speaks of a name without a backslash only. | The shell starts in the system directory, and section 13 names what remains. | `P4.3b` |
| 11 | Does the clock behind PR-53 count hibernation and fast startup on a physical machine? It is the open part of `P1.6h`. | The lease: at the first look after waking it has ended, or the estimate is discarded. | `P1.6h` |
| 12 | Does the console host stop taking input when the shell does not read, or does it take everything into its own memory? The first reader found the second in its published source. | One paste is at most 65,536 bytes (RT-22), and what the host has taken counts as delivered (section 13, item 8). | `P4.3b` |
| 13 | Does a service get `PBT_APMSUSPEND` before each kind of sleep, and are its two seconds enough to end two terminals? | RT-49 also ends them on waking, and the lease does so without either. | `P4.3b`, `P1.6h` |

### What the lab answered (`P4.3b2`, 2026-12-25)

Asked on Windows 11 (26H2, 26300.10253, and Enterprise LTSC, 26100.10253), Windows 10 Pro 22H2 (19045) and Windows Server 2019 (17763), as `SYSTEM` in Session 0. Items 6 to 9 were asked on Windows 11 only, but for the history in item 6. An answer without a name of a system is the same on all of them. Windows 10 1809 as a client was not there to ask (D-26).

- **Item 1.** Yes. A pseudoconsole works for `LocalSystem` in Session 0.
- **Item 2.** Yes. When the agent is killed during a flood, the shell, what it started and the console host are gone. RT-52 makes sure of the host with a job.
- **Item 3.** With the tree ended first and the reader running, a teardown in a flood took 4 to 28 milliseconds in all, also where the close waits for the host.
- **Item 4.** Yes. One list holds both, so the shell is in its job from its first moment.
- **Item 5.** Not by itself. A shell whose start information says nothing about standard handles prints past the pseudoconsole when the agent's are redirected. With `STARTF_USESTDHANDLES` and three null handles it does not (RT-31).
- **Item 6.** Yes, under the default policy, `Restricted` and `AllSigned`. No history was in the real profile, and none in the terminal's folder.
- **Item 7.** It turns on a private key mode and focus reports at the start. The prompt came without an answer from the terminal.
- **Item 8.** Only once somebody reads. A `Ctrl+C` that was typed into a full pipe ended the flood after the reading went on.
- **Item 9.** No. It returned after 1 millisecond.
- **Item 10.** A plain name does not run a program in the current directory, neither from `cmd` nor from a `cmd /c` that it starts. `.\name` does.
- **Item 12.** The host takes everything, about 88 KB of memory for each KB of typed text on Windows 11, and more than 1 GB when it is not bounded. RT-52 bounds it. One key repeated without a pause costs next to nothing, because the host counts it as held down.
- **Not asked before:** Windows 10 and Server 2019 keep one handle in the agent for each pseudoconsole, to its host that has ended, also when nothing else of the agent is involved. Windows 11 keeps none. The agent does not search for it: a mistake would close somebody else's handle.
- **Item 13** is open. No lab machine was put to sleep. The code for it has tests with a stand-in only.

## 12. What each step proves

- **`P4.3b`, on Windows lab machines and in CI.** RT-13 to RT-15, RT-18 to RT-38, RT-40, RT-41, RT-45 to RT-47, RT-49, and items 1 to 10, 12 and 13 above. A connection cut, a lease that ends, a resize, both limits of time, a normal stop and a killed agent, each while a program floods the output: every process of the tree and the console host are gone, and the count of handles returns to what it was. Two terminals at once, with marked input for each, and input for an ended terminal and for one of an earlier connection: no byte arrives in the wrong shell. A shell that never reads and one that never stops printing: heartbeats stay on time and memory stays inside the buffers. A planted program in the current directory does not run. A machine that is suspended with input in its socket, and with a line typed ahead of a running program, runs neither on waking.
- **`P4.3c`, on real sockets.** RT-5 to RT-12, RT-16, RT-17, RT-19, RT-21 to RT-28, RT-39, RT-40, RT-42, RT-43, RT-48, and MT-159 to MT-162. Every line of RT-10, with input and output in flight: what the agent and the browser receive afterwards, and exactly one `terminal.open` and one `terminal.close`. A withdrawal committed at each point of an opening, while input waits for its judgement, and while judged input waits in the queue behind a slow database. A `tenant_admin` lowered to a `technician`. An opening whose browser leaves at the moment of the commit. A network that stalls for 25 seconds with a progress bar running: the device stays connected. A frame sent on a second connection, a device that reconnects, a server that is killed. The whole log and the database are searched for marked input and output, and nothing is found.
- **`P4.3`, in five browsers.** RT-11, RT-28, RT-43, RT-44 and RT-50, with a recorded set of hostile sequences, and what an operator is told by RT-10, RT-27, RT-37 and RT-41.
- **`P4.6`.** RT-4, from a test server made hostile.

## 13. What remains

1. **One proof can last four hours.** Somebody who sits down at an unlocked workstation with an open terminal can type as `SYSTEM` until 15 minutes pass without a key. They need no proof for it. A stolen cookie cannot reach an open terminal (RT-16). It can open another one only while the proof of that session is under five minutes old, as with every action that asks for one (Q-44).
2. **A compromised server can open a terminal** on any agent that is not in signed-script mode, as it can run a script there (threat model, section 6, item 1). The promise of D-29 therefore does not hold in a tenant without the mode, with a terminal or without one. The lease, the limits and RT-28 bind an honest server's operators. They do not bind the server.
3. **What an operator starts outside the tree goes on** (RT-37).
4. **The endpoint sees everything.** Whoever controls the machine can read what is typed, a password included, and can print what it likes. The console says so in a sentence.
5. **An operator can still be tricked by what is printed.** RT-44 keeps output from acting. It cannot keep it from lying.
6. **The proxy in front ends TLS** and could read a terminal, as it could read everything else (B4). It logs a URL without a terminal's name and never a frame.
7. **A program in the current directory** can still be run by a name with a path, such as `.\setup`, or by a script that does so.
8. **What the pseudo-terminal has taken is out of the agent's hands,** and it takes everything at once (RT-52). A line typed ahead of a running program waits in the console, not in the agent. When a machine loses power to its processor before RT-49 can act, that line can be read in the instant between waking and the end of the tree.

## 14. Sources

Microsoft's pages, read on 2026-12-22. The date is the one the page carries as its last update.

| ID | Page | Dated |
| --- | --- | --- |
| S-1 | [Creating a Pseudoconsole session](https://learn.microsoft.com/en-us/windows/console/creating-a-pseudoconsole-session) | 2025-08-05 |
| S-2 | [CreatePseudoConsole](https://learn.microsoft.com/en-us/windows/console/createpseudoconsole) and [ResizePseudoConsole](https://learn.microsoft.com/en-us/windows/console/resizepseudoconsole) | 2024-02-23 |
| S-3 | [ClosePseudoConsole](https://learn.microsoft.com/en-us/windows/console/closepseudoconsole) and [ReleasePseudoConsole](https://learn.microsoft.com/en-us/windows/console/releasepseudoconsole), the second from Windows 11 24H2 and not used | 2025-07-09 |
| S-4 | [UpdateProcThreadAttribute](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute) | 2025-07-01 |
| S-5 | [Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) | 2025-07-16 |
| S-6 | [TerminateJobObject](https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-terminatejobobject) | 2024-02-22 |
| S-7 | [Set-PSReadLineOption](https://learn.microsoft.com/en-us/powershell/module/psreadline/set-psreadlineoption?view=powershell-5.1): `HistorySaveStyle`, by default `SaveIncrementally`, and `HistorySavePath` | 2026-06-16 |
| S-8 | [NeedCurrentDirectoryForExePathW](https://learn.microsoft.com/en-us/windows/win32/api/processenv/nf-processenv-needcurrentdirectoryforexepathw) | 2024-11-20 |
| S-9 | [cmd](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd) | 2025-10-22 |
| S-10 | [about_Group_Policy_Settings](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings?view=powershell-5.1) | 2026-01-19 |
| S-11 | [PBT_APMSUSPEND](https://learn.microsoft.com/en-us/windows/win32/power/pbt-apmsuspend): "approximately two seconds" | 2025-07-16 |
| S-13 | [PBT_APMRESUMEAUTOMATIC](https://learn.microsoft.com/en-us/windows/win32/power/pbt-apmresumeautomatic) and [PBT_APMRESUMESUSPEND](https://learn.microsoft.com/en-us/windows/win32/power/pbt-apmresumesuspend), read on 2026-12-25 | 2025-07-14 |
| S-12 | [WaitForSingleObject](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitforsingleobject) | 2024-11-20 |

## 15. Independent reading

Somebody who had not written this document read it on 2026-12-22 with PR-196 to PR-199, MT-159 to MT-161, TM-58, TM-59, `terminal.rs`, its tests and fourteen cases, but without the author's reasons (Q-87). They found 4 critical, 15 major and 18 minor problems. After the corrections they read it again and found that all four critical ones were closed, and 9 major and 13 minor new problems. The rules above contain the corrections of both readings. The second round of corrections had a reading of its own, below.

**First reading, critical.**
- *A `tenant_admin` who was lowered to a `technician` kept the terminal,* where the tenant allows technicians. A terminal now remembers the role it was opened with (RT-9).
- *Judged input could be typed after the withdrawal.* It waited in the connection's queue behind a slow database, and `terminal.close` behind it. The check is now made again immediately before the write (RT-8).
- *Three texts said that a second terminal always asks for a new proof.* It does not within the same five minutes (RT-7, section 13, threat model item 17).
- *A line typed ahead could run after a night's sleep,* because the pseudo-terminal held it already, and the lease's timer would have counted no sleep. Terminals now end before the machine sleeps and again on waking (RT-13, RT-49).

**First reading, major.**
- *Bounds:* a progress bar and a stalled network would have closed the device's connection, because limits for a second do not bound what arrives together; leases and frames for one judgement had no number; the clock of the idle limit could end a terminal at the very key that kept it open (RT-21, `terminal_time_is_up`).
- *Lifecycle:* the end was tied to the browser's connection, so an opening could commit and never be closed; `tree_ended` was thrown away; a terminal had no starting state; the last output of a shell was lost; "closed" was believed too early on Windows 11 24H2 (RT-12, RT-29, RT-34, MT-159).
- *Authority and the record:* the periodic judgement did not look at the terminal's own row or the epoch; the access layer had no way to judge input; one slow change of an operator ended all their terminals, and what is left of that is said; the lists of reasons and codes had gaps (RT-9, RT-48, MT-159, MT-160).
- *The machine and the page:* the agent's loop waits for Defender for up to 30 seconds; the fallback for PowerShell's history would not have worked; the console host may keep a whole paste in memory; reports of focus and mouse had no rule, and a flood of questions ended a terminal (RT-22, RT-30, RT-41, RT-44).
- *Not covered at all:* the switch for technicians' terminals, and use by keyboard and screen reader (MT-162, RT-50).
- *Outside this document:* the lines in `BUILD.md` that lead a builder here go in with the commit. The owner decided `Q-128` and `Q-129` on 2026-12-22, and both defaults stand. `patching.md` still has to mention RT-38.

**Second reading, major.**
- *The check before the write could make a gap,* when old bytes went back and newer ones did not. It also left out `terminal.open`, so a shell could have started after a sign-out (RT-8).
- *A commit whose outcome was unknown could still leave a row open,* and an archive could have left a task that tries for ever (MT-159, MT-160).
- *Nothing said when a confirmation is due,* so output could have paused for 10 seconds (RT-21).
- *The announcement of sleep allows two seconds and the teardown took five* (RT-49).
- *A slow browser would have made a clean exit look like a tree that was left behind* (RT-34).
- *The browser's `refused` had two lists* (RT-43).
- *The two questions for the owner and the lines in `BUILD.md`,* as above.

**Third reading, the same day.** Another reader, who had not seen the document before, read only what the second round of corrections had changed (RT-8, RT-12, RT-21, RT-34, RT-43, RT-48, RT-49, MT-159, MT-160). They found 3 critical, 12 major and 9 minor problems. They read the corrections of those and found 1 critical, 4 major and 9 minor ones left, and then read these corrections too. That last look closed everything but one major point, whose correction is the reader's own sentence in RT-21, item 2, and was not read again.
- *Critical:* input that waited in the queue could be written up to 2 seconds after the session's limit (RT-8). A row could stay open with nobody responsible for it when the task behind a terminal failed, and the first correction did not yet cover a name that the failed task left behind (RT-12, MT-160). A server that was replaced and still ran could have ended the rows of the live one (MT-161).
- *Major, order:* a `terminal.open` could wait without a limit, and an end could slip between the last look and the write; a sign-out could miss a terminal whose browser had just left, or the last output of a shell that had exited; the opening did not look at the server's epoch; output could outlast a withdrawal outside the server by 10 seconds and not 5; the new locks had no order (RT-8, RT-9, RT-12, MT-159).
- *Major, bounds:* leases could fill the queue; nothing bounded the frames on their way to the agent, and the first bound could have stopped a device's terminals for good (RT-21).
- *Major, reasons:* an archive, a revocation, an exit followed by a sign-out, a refusal under the locks and a commit with an unknown outcome each had two answers (RT-48).
- *What held in every order the reader tried:* one closing entry for each row, the offsets, the two byte windows, and the return of frames that are judged again.

**RT-51, 2026-12-25 (`P4.3b1`).** Somebody who had not written the rule read it with the code, without the author's reasons, and found 8 major and 8 minor problems. A shorter second look at the corrections found 2 major and 8 minor ones. The rule contains the corrections of both, but nobody has read the last ones again.
- *First reading, major:* a stop without a connection, a new enrollment and a remote uninstall went ahead of a running cycle, and the record of what it had added to Defender was lost; the loop woke without a pause during the startup grace; `hello` still asked Windows on the loop; a thread without an answer was waited for without a limit; a stop could take longer than Windows allows; and the old policy went on writing after its successor was acknowledged.
- *Second look, major:* a cycle that was told to stand down still finished its list of exclusions, and the event log was still read on the loop.

**RT-52 and the agent's part of sections 3 and 6, 2026-12-25 (`P4.3b2`).** Somebody who had not written it read the rules with the code, without the author's reasons, and found 3 major and 9 minor problems and 8 gaps in the tests. A shorter second look at the corrections found 1 major and 4 minor new ones. What follows from both is corrected, but nobody has read the last corrections again.
- *First reading, major:* a folder full of files made a clean end look like one that had failed, and kept the place; one read-only file kept a folder for good; and the first key that somebody pressed on a PC that had woken by itself ended a terminal that was opened since.
- *Second look, major:* the corrected deletion followed a link that stood in place of the terminal's own folder, and would have emptied what it named.
- *Left as it is:* a console host that could not be put into its job is ended only by the pipe that breaks (RT-52, item 2).
