# Backup results

How the agent learns what became of each Duplicati backup job on a PC, what of it leaves the PC, and what the server keeps. `P4.2a` builds this; the monitor, its alerts and its page are `P4.2`'s, and section 7 is the contract for them. The frames are PR-260 to PR-262 in [protocol.md](protocol.md), the storage is MT-220 in [multi-tenancy.md](multi-tenancy.md).

**How to read it.** Each rule has an identifier (`BK-1`, ...) that never changes and is never used again. A test that proves a rule names it.

**The one principle.** A backup is called good only if a result says so that was found, read whole and belongs to the last run. Everything else has another word. No answer at all is `unknown`, and `unknown` is never shown, counted or alerted on as good.

## 1. Sources

All read on 2026-12-26 (UTC). No source code of Duplicati was read for this document, and none is copied (D-1 speaks of other RMM products; the same care is taken here).

| | Source | What it says |
| --- | --- | --- |
| S-1 | [The server database](https://docs.duplicati.com/database-and-storage/the-server-database) | Configuration, logs and settings are in `Duplicati-server.sqlite`, which "can be viewed and updated by any tool that works with SQLite databases". Secrets may be encrypted field by field, by default since 2.3, and the rest stays readable. The default folders on Windows, and that the folder's access is limited to the account, Administrators and `SYSTEM`, checked since 2.3.1.0 |
| S-2 | [Database versions](https://docs.duplicati.com/technical-details/database-versions) | A picture of the tables and columns of both databases. Server versions: 6 (2.0.8.1), 8 (2.1.0.0), 9 (2.2.0.0), 11 (2.3.0.0), 12 (2.4.0.0), 13 (canary 2.4.1.101) |
| S-3 | [The local database](https://docs.duplicati.com/database-and-storage/the-local-database) | One more database for each backup, in the same folder, with a random name. It has the log messages |
| S-4 | [Scripts](https://docs.duplicati.com/automation-and-integration/scripts), and [the command line](https://docs.duplicati.com/duplicati-programs/command-line-interface-cli) | An operation's result is one of `Unknown`, `Success`, `Warning`, `Error`, `Fatal`. Every command can be run with `--dry-run`, and then changes nothing. `--max-backup-runtime` ends a backup early and saves what there is as a partial one |
| S-5 | [The server](https://docs.duplicati.com/duplicati-programs/server) | Times are recorded in UTC. After a run the server records metadata and log data in the database. Logs are kept 30 days unless set otherwise. The data folder can be moved by an option or by `DUPLICATI_HOME` |
| S-6 | [Migrating between user and service](https://docs.duplicati.com/platform-specific-guides/using-duplicati-with-windows/migrating-between-user-and-windows-service) | A folder that is no longer used can stay behind |
| S-7 | [Database file format](https://www.sqlite.org/fileformat2.html) of SQLite (last changed 2025-12-25; public domain) | The file, its rollback journal and its write-ahead log |
| E-1 | Exported jobs in the maker's forum, 2023 to 2026: [20335](https://forum.duplicati.com/t/20335), [20796](https://forum.duplicati.com/t/20796), [19833](https://forum.duplicati.com/t/19833), [22371](https://forum.duplicati.com/t/22371) | The names in `Metadata`: `LastBackupStarted`, `LastBackupFinished`, `LastBackupDuration`, `LastErrorDate`, `LastErrorMessage`, with times such as `20250321T190307Z` and lengths such as `00:03:07.3835855`. An old error stays beside a newer good run. The error can come from another operation than a backup, such as a repair |
| E-2 | Results in the same forum: [12398](https://forum.duplicati.com/t/12398), [16407](https://forum.duplicati.com/t/16407), [19788](https://forum.duplicati.com/t/19788), [7429](https://forum.duplicati.com/t/7429) | Each operation leaves one row of type `Result` in `LogData` of the job's local database, whose `Message` is a JSON object with `MainOperation`, `ParsedResult`, `BeginTime`, `EndTime`, `Dryrun`, `PartialBackup` and, in newer versions, `Interrupted`, and the same names again inside nested objects |
| E-3 | [A developer's report](https://forum.duplicati.com/t/21344), 2025-09-23 | Newer versions use SQLite's write-ahead log |
| E-4 | [19788](https://forum.duplicati.com/t/19788), version 2.1.0.2 | A backup was refused on a day on which `LastBackupStarted` still named a run a week earlier. So `S` may be written only at the end of a run |
| L-1 | Duplicati 2.4.1.2 on a lab PC with Windows 11 Pro, 2026-12-26, with made-up files ([the record](../windows-lab-matrix.md#34-backup-results-of-a-real-duplicati-p42a-2026-12-26)) | E-1 to E-4 hold for it. **`S` and `F` are written when a run ends, both together.** Its start is in the table `Operation` of the job's database: `ID`, `Description` (`Backup`, `Test`, `Compact` and others) and `Timestamp` in whole seconds. `LogData.OperationID` names the operation of a result. A backup that failed before it began has no row there |

E-1 to E-4 are observations of a program and not promises of its maker. **What rests on them is read defensively: if a name is missing or a value has another form, the answer is `unknown`** (BK-9). Section 8 says what a real installation has confirmed.

## 2. How the results are reached

- **BK-1.** *The files, and nothing else.* The agent reads Duplicati's two database files itself. It asks Duplicati nothing: its interface wants a password, and OwnRMM keeps none (D-19). It sets no option, adds no script and starts no program, because that would change what the owner of the PC has set up. It does not read the key that encrypts Duplicati's fields and decrypts nothing. What cannot be learned without a secret is reported as not readable.
- **BK-2.** *Where it looks.* For `Duplicati-server.sqlite` directly in these folders, and in no other:

  | `place` | Folder |
  | --- | --- |
  | `program_data` | `Duplicati` in the machine's folder for program data |
  | `system_profile` | `System32\config\systemprofile\AppData\Local\Duplicati` in the Windows folder |
  | `user_local`, `user_roaming` | `AppData\Local\Duplicati` and `AppData\Roaming\Duplicati` in the profile of each local or domain user, at most 64 profiles |

  A folder that was moved by an option is not found. The report then says `not_found`, and `program_present` when `Duplicati 2` is in the folder for programs. It never follows a path that a file, an environment variable of a user or a command line names.
- **BK-3.** *Opening.* The agent is `SYSTEM`, and a user can write to their own profile. So each part of a path is opened by its bare name, relative to the open folder above it, and never as a path again: no name is looked up twice, and nobody can put something else in its place in between. No link, junction or other reparse point is followed. The drive has to be a local one. The file has to be an ordinary file on a disk with one name alone, because a second name could be in somebody else's folder. It is opened for reading, and everything is shared, so that Duplicati can go on writing, replacing and deleting. A file that somebody holds with an exclusive lock on its opening (an oplock) is `busy` at once, and nobody waits for them. In the places `program_data` and `system_profile` the folder and each file in it have to belong to `SYSTEM` or Administrators, or it is `untrusted_place` and is not read: every user may make a folder or a file in the first.
- **BK-4.** *Without a lock, and whole.* The agent takes no lock and writes nothing, so Duplicati can write while the agent reads. Every page is therefore read twice, and between the two passes there is one moment at which nothing is open:
  1. *With a rollback journal:* there is none with content at that moment.
  2. *With a write-ahead log:* its frames were checked against the salts and the checksums up to the last commit, and pages are taken from there first. At that moment its header, the headers of all frames after the last commit and the whole first frame that was not valid are what they were.
  3. Every page then holds in the second pass what it held in the first, there is still no journal, and the file still has its name, its change counter and its size. So every page held the same at that moment too, and it was the committed state. A large change that goes into the file before its commit and is taken back is noticed as well, although it leaves counter, size and journal as they were.
  4. Otherwise the read is thrown away and done again after 0.3 seconds, three times in all. Then the answer is `busy`.

  Three things this cannot see: a writer that keeps its journal in memory or has turned it off; one in SQLite's exclusive locking mode, whose commits need not move the counter; and one that makes the very same change twice within one read, taking it back both times. What does not fit together is `damaged`.
- **BK-5.** *Bounds.* Every number that a file states is checked before it is used, and nothing in a file can make the agent stop, wait or grow. For one database: pages of 512 to 65,536 bytes; 20 levels of a tree; 4,096 pages and 32 MB for one pass, and besides these 64 MB of a write-ahead log; 1 MB for one value and 64 KB for the declaration of a table; 8,192 rows of a table. For one installation 256 jobs, and for one job the 64 newest results in `LogData`, with rows of other kinds between them up to the bound of a table. *Time,* looked at before each page and before each new try: 10 seconds for each of the machine's two places, which come first, and 20 for all users together. So no user can use up the time of the machine's own. What goes past a bound is `too_large`, and never a shorter answer that looks complete.

  In the two files that read (`backup/sqlite.rs`, `backup/duplicati.rs`) the compiler refuses every index, slice and sum that is not checked. One entry, `backup::fuzz::read_everything`, hands any bytes to all of it, as a file and as a file with a log whose checksums it makes right. It runs on every `cargo test`, and the fuzzer calls it (`crates/ownrmm-agent-core/fuzz/`).
- **BK-6.** *Only these columns.* By name, whatever their order: `Version.Version`; `Backup.ID`, `Name` and `DBPath`; `Metadata.BackupID`, `Name` and, for the five names of E-1 alone, `Value`; `Operation.ID`, `Description` and `Timestamp`; `LogData.Type` and, for the type `Result` alone, `OperationID` and `Message`. Of a message the reader takes the seven members `MainOperation`, `ParsedResult`, `Dryrun`, `PartialBackup`, `Interrupted`, `BeginTime` and `EndTime` of the outermost object and passes over the rest without keeping it. It is no message of a peer, and can hold what `ownrmm_proto::json` refuses, so a small scanner of its own goes through it. **`Backup.TargetURL`, `Option`, `Source`, `Filter`, `Log`, `ErrorLog` and `Notification` are never decoded.** `DBPath` names the job's database. It is a bare name in version 2.4 (L-1) and a whole path in older ones (E-1). The agent uses it only if it lies directly in the same folder and has a plain name, and says `elsewhere` otherwise. If two jobs name the same one, both are `shared`, because a result does not say whose it is. The path never leaves the PC.
- **BK-7.** *Versions.* A server database of version 6 to 13 is read. Any other, or one without a table or a column of BK-6, is `unsupported_version`, and nothing is said about its jobs. A local database is judged by its columns alone.

## 3. What a run was

- **BK-8.** *The last run of a job* is worked out from the five metadata, the newest result of a backup and the newest `Operation` that is a backup, all read in the same look. `F` is `LastBackupFinished`, `S` `LastBackupStarted`, `X` `LastErrorDate`, and `R` the newest result of a backup (BK-9), with `R.begin` and `R.end`. `B` is the time of the newest `Operation` that is a backup, but only if none of the results that were read is its own: that run goes on, hangs, was killed, or was a dry run. A result is its own if it is one of a backup, names its number and does not end 2 seconds or more before it. A result of another kind, or an old one with a number that was given twice, does not count. The metadata have whole seconds, so two times are *the same* when they are less than 2 seconds apart. The first line that fits holds:

  | | Found | `outcome` |
  | --- | --- | --- |
  | 1 | A time of `S`, `F` or `X` that does not parse, or an `R` that is not understood | `unknown`, `not_understood` |
  | 2 | One of the times is more than 10 minutes after the PC's clock | `unknown`, `time_in_future` |
  | 3 | There is no `B`, `R` says `error`, `failed` or `interrupted`, neither `S` nor `F` is later than `R.end`, and `X` at most 2 minutes | what `R` says |
  | 4 | `X` is not earlier than the begin of the last run: `S`, or `F` if there is no `S` before it, or `R.begin` | `failed` |
  | 5 | `S` is later than `F`, or there is no `F` | `unknown`, `not_finished` |
  | 6 | There is a `B`, and one of these holds: `F` is missing, `F` is earlier than `B`, or `S` and `F` are the same as the ends of `R` | `unknown`, `not_finished`, begun at `B` |
  | 7 | `R` says `success` or `warning`, `R.begin` is the same as `S` **and** `R.end` the same as `F`, and the database notes at least one backup in `Operation` | what `R` says |
  | 8 | `F` | `unknown`, with why `R` was not read, or `result_missing`. A dry run ends here (L-1), unless it came within 2 seconds of a good one: then line 6 |
  | 9 | None of `S`, `F`, `X`, `R` and `B`, and all rows of the job's database were read, or it has no database | `never` |
  | 10 | Anything else | `unknown`, with why |

  Bad news needs less proof than good. A good result that belongs to another run or another job fits line 7 only if both its ends do. *Two cases are left, and in both the good word of the run before stays:* (a) a run that has not come as far as its `Operation`. It waits in the queue behind another job, or a script that runs before it hangs. No file shows it (L-1). (b) After the PC's clock was set back, a run that failed and left nothing but `X` can lie before the last good run, and the files do not show their order.

  A failed restore or repair also leaves `X` (E-1). Line 4 calls the job failed then, until its next backup. That is on purpose: the note says that something is wrong with this job, and the PC does not say with what (Q-220).
- **BK-9.** *Words.* `success`, `warning`, `error` and `failed` are `Success`, `Warning`, `Error` and `Fatal` of S-4. A run that says that it was interrupted is `interrupted`, whatever else it says, and so is a partial backup that calls itself good. **A dry run is no backup:** its row is passed over like that of a restore. Any other word, also `Unknown`, is `unknown` with `not_understood`, and so is a result without `Dryrun` or `PartialBackup`, because then nobody can tell whether a backup was made. `Interrupted` may be missing, as older versions do not have it. `never` needs proof that nothing ran. **No path through the code leads to `success` but line 7 with a result that says `Success`.**
- **BK-10.** *The last completed run,* `last_completed_ms`, is the end of the newest run whose result says `Success` or `Warning`, among the rows that were read. It tells a job that is late from one that failed. It is never later than line 2 of BK-8 allows, and never beside `never`. While a job's own database, or the installation, cannot be read, the agent repeats what it saw in this database since it started. A job with another database inherits nothing, and nothing is ever made up from `F`.

## 4. What leaves the PC

- **BK-11.** *An allowlist.* The report has the members of PR-261 and nothing else. A path, a storage address, an account's name, an option, a file's name and a size of the user's data are not among them. A user's installation is named by `source_id`, 16 hexadecimal digits of a hash over a word of ours, the PC's identifier and the folder. So it is the same in each report, and cannot be compared between PCs. It hides a name from whoever reads a report, and not from the server, which knows the PC's identifier and could try names that it has from the inventory. The console shows the `place` and that id (Q-218).
- **BK-12.** *A job's name* is what a person typed, and is sent because nobody could tell the jobs apart otherwise. Control characters become spaces, characters that show nothing or change the direction of a text are dropped, and it is cut at 100 bytes. A name with a word that has a backslash, `@`, `=`, `:/`, `//` or two slashes in it, or that begins with `--`, or with `-` or `/` before a letter or a digit, could be an address, a path or a command line: it is not sent, and `name_withheld` says so.
- **BK-13.** *The text of the last error* is written by other programs and can hold paths, addresses and passwords. It is not searched for secrets, because no search finds them all. **Only words that are in our own list get through** (`ownrmm_proto::backup::WORDS`: general English, the words of errors, networks and storage), in lower case, with numbers of at most three digits and a full stop where a sentence ended. A sentence ends with `.`, `!`, `?` or `;` at the end of a word, and with a line that does not end with a colon. Everything else becomes one `…`:
  1. What has a character that is no letter, but for punctuation at its ends, is not a word. So a pair with `=` or `:` and a file's name go as a whole. An address and a path can have spaces, so after a word with a backslash, `:/` or `//`, or with `/` at its beginning, nothing more of the line is said.
  2. What stands in quotation marks or square brackets goes, and after an opening mark without an end everything goes. If a path or a word of item 3 was in it, the rest of the sentence is treated as after one.
  3. After a word with `account`, `credential`, `key`, `login`, `pass`, `pwd`, `secret`, `token` or `user` in it, also one that is itself left out, only words that say what is wrong with it get through until the end of the sentence (`is`, `not`, `invalid`, `expired`, `missing` and 14 more), and no number.
  4. Of two numbers in a row only the first is said.
  5. The result has at most 200 bytes. A text in another language usually becomes `….` alone.

  A secret of nothing but words from the list can still pass, if nothing before it in its sentence gives it away. It then looks like the rest of the sentence. The server puts the text through its own list once more before it stores it, so an agent that was changed cannot store more than these words either.
- **BK-14.** *Logs and errors.* The agent writes nothing about backups into its log: what it has to say is in the report. The server logs the kind of a database error and nothing of a report. No error value of the reader carries a byte of a file, and `Debug` of a report, a job and a value shows no text.

## 5. Words for "I do not know"

- **BK-15.** `access_denied`, `untrusted_place`, `busy`, `damaged`, `too_large`, `unsupported_version` and `unavailable` can be said of an installation, and of a job's own database. Of a job alone: `result_missing` (no row belongs to the last run; it was deleted, or the run left none), `not_finished` (a run began and has not said how it ended: it runs, or it was cut off), `elsewhere` and `shared` (BK-6), `not_understood` and `time_in_future`.

## 6. When

- **BK-16.** *Off the loop.* The files are read on a thread of its own, one at a time (`RT-51`). If something holds it up all the same, the agent reports after 10 minutes what was read until then, once, with `incomplete` and the clocks of the beginning of the look. If that is nothing, and from then on every hour, it reports `unavailable`: said again, an old result would look new. It starts no second thread while the first hangs, and an answer that comes after the 10 minutes is thrown away. What a look finds is used only for the identity for which it began. It may go on over a new connection, because its report has its own clocks.
- **BK-17.** *How often.* The agent looks every 5 minutes while the feature is in force, and reports at once when something changed, or after an hour if nothing did. The first look comes with the connection. It keeps nothing on the disk: after a start it looks again.

## 7. The contract for the monitor (`P4.2`)

- **BK-18.** What `P4.2` may rely on, and what it has to do itself:
  1. **The server's row is the last report and has no judgement.** A PC without a row has never said anything: an old agent, or one that never got to it. That is `unknown`.
  2. **A report gets old.** One comes at least every hour while the PC is connected. The monitor counts from `received_at`, the server's clock, and says `unknown` for a report that is older than its limit. 3 hours are safe.
  3. **The age of a backup** is `device_now_ms` minus the time in the report, plus the time since the report was *made*: from `collected_at_ms` if `time_source` is `server_estimate`, and else from `received_at`. A report can wait on the PC before it arrives. All times of a run and `device_now_ms` come from the PC's own clock, which may be wrong. Never compare them with the server's. A time can be up to 10 minutes later than `device_now_ms`: count that as no age, and never subtract without looking.
  4. **Only `success` is good.** `warning` means that the backup was made and something was left out. `last_completed_ms` counts both, for "late".
  5. **A backup that runs, hangs or was cut off is `not_finished`,** begun at `started_ms`, from the moment Duplicati notes its operation (L-1). After a run that failed it stays `failed` until the new one has ended. `not_finished` and `busy` are usual for hours, so alert on them only when they last. **What comes before that note is invisible:** a job that waits in the queue behind one that hangs, a script of the job that hangs, a schedule or a whole Duplicati that stands still. The PC then goes on naming the last run, with its good word. **Only "late", from `last_completed_ms`, finds that,** so a monitor without a limit for "late" is not enough. A gentle stop is `interrupted`, and the end of the program is `not_finished`.
  6. `not_found` is no good news: there is no Duplicati, or its folder was moved. With `program_present` it is the second.
  7. `jobs_omitted` above 0 and `incomplete` mean that something may be wrong that nobody sees. The jobs that need somebody are cut last, and half of the places are the machine's own first.
  8. **A job or an installation that is gone from a report was not necessarily deleted.** With `incomplete` its folder may not have been readable. Say when it was last seen, and do not close an alert for it.
  9. One PC can have several installations, and one of them may be left over (S-6). Two jobs are the same only if `source_id` and `job_id` are.
  10. **A user can write what they like into the files in their own profile.** What a PC says about a user's own Duplicati is as true as that user. For the machine's own the files have to belong to the machine (BK-3).
  11. **`time_in_future` and `not_understood` can stay for years.** Duplicati does not clear an old error (E-1), and one that was noted under a clock far ahead speaks against every later run. Name the reason, so that somebody can look at the PC's clock and at the job.
  12. Nothing here says that a backup can be restored. Label it so.

## 8. What was tried, and limits

Duplicati 2.4.1.2 on Windows 11 Pro with Defender on, 2026-12-26 (L-1). Other versions were tried only with files that SQLite itself wrote after the tables of S-2.

| Question | Answer |
| --- | --- |
| Are the names those of E-1 and E-2? | Yes, all. The server's database is version 12, a job's own 22. `DBPath` is a bare name and no path, which the reader refused as `elsewhere` before the run |
| Are `S` and `F` the begin and the end of the result within 2 seconds? | Yes. They are its times without the fraction of a second |
| When is `S` written? | At the end of a run, with `F`. While a backup ran after a good one, and after it was killed, both named the good one, **and the agent said `success`.** The table `Operation` and line 6 of BK-8 are the answer |
| Is every run seen from its start? | No. While a script of the job hung before the backup, and while a job waited behind another, the files said nothing and the good word stayed. A destination that took the connection and never answered was given up after about 12 seconds, and that is `failed` |
| What leaves a run that ended badly? | *Failed before it began* (a missing source, a server that does not answer): `X` and its message alone, no operation and no result. *Aborted by hand:* a result with `Error`, `PartialBackup` and `Interrupted`, and `X`. *Stopped gently by hand:* a result with `Success` and `Interrupted`, and `S` and `F` stay those of the run before. *Killed:* an operation without a result. *Dry:* an operation without a result, and `S` and `F` are its own |
| Does a secret leave the PC? | The made-up passphrase, the password and the account in an address, the folders, the names of the files and Duplicati's encrypted fields were searched in the raw frames, a dump of the whole server database, the server's log and every file that the agent keeps. None was there |
| What leaves one that ends early by `--max-backup-runtime`? | Not seen. This version answers that it does not know the option, and makes the whole backup with a `Warning` |
| Which journal has each database, and does Duplicati lock it? | The server's has a rollback journal and a job's own a write-ahead log. Neither is locked so that a reader is refused. No look failed while a backup ran |
| Can a standard user give a database of the machine a second name? | No. The folder is open to `SYSTEM` and Administrators alone |

Not covered: a data folder that was moved; `--dbpath` to another folder; a server database that is not in UTF-8; Duplicati's command line without its server, which writes no server database; whether a job is switched off (a flag since version 13 of the database, whose name is not published), so such a job looks late; the time that a job is due.

## 9. Independent reading · 2026-12-26 (`P4.2a`)

Read by a fresh-context reader (`Q-87`) with the rules, the code and eight cases, and without the author's reasoning. The reader proved most findings with tests of their own and ran no Windows and no PostgreSQL. 2 critical, 9 major and 16 minor points. What they changed:

- **A good result of another run counted as the last one,** for a second run right after a good one, for two jobs with one database, and after a change of the clock. Line 7 of BK-8 (6 at that time) asks for both ends of the run now, and `shared` is new.
- **A dry run and a partial backup were a success.** BK-9 names both.
- **The memory of BK-10** gave a new job the time of an old one with its number, a completed run could lie in the future, and a look from before a long time offline was told as new.
- **One user could hide the machine's own jobs,** with 64 failed ones, with a journal that uses up the time, or with a file in a folder of the machine. BK-3, BK-5 and BK-18 (item 7) are the answers.
- **Pages of a change that was taken back could be believed,** and a log that was filled and emptied between two looks went unnoticed. BK-4 reads twice since then, and trusts no time of a file.
- **Words after `password` came through** when a mark stood in between, and words of a path with spaces.
- **`not_finished` may never appear.** E-4 said it and the lab showed it (section 8). It appears since line 6 of BK-8.
- *The same reader looked at the corrections once more* and found 1 critical, 1 major and 9 minor points: what a look had found before it hung was reported again every hour with a clock that stood still, so an old success would never have become late (BK-16); and a word such as `password` inside quotation marks was forgotten (BK-13). Both are corrected with tests, and so are the minor points. **These last corrections were tested and not read again.**
- *Not taken:* nothing.

Found by a live SQLite, and by no reading: a frame whose header was there and whose page was not yet. BK-4, item 2, looks at the whole frame for it. Found by the fuzzer of the wire: a text that was cut right after a full stop came out otherwise when it was cleaned again.

**A second reading, 2026-12-26,** of what the real Duplicati changed: the table `Operation`, `B`, the new line 6 of BK-8 and the bare name of a database. Another fresh-context reader, with the rules, the code before and after and nine cases, ran about 45 cases of their own. 1 critical and 1 contrived critical, 1 major and 5 minor points, none of them seen with a real Duplicati:

- **Any result with the number of a running backup ended it,** also one of a compaction. It has to be a result of a backup now.
- **A number that was given twice** let an old result end a new run, and a database that notes no backup at all still gave a good word. The time is compared, and line 7 asks for the note.
- **The rules claimed that a good word is gone "from the moment it begins".** It is not: the lab then showed a script and a queue. BK-8 and item 5 of BK-18 say so.
- The rest was wording, and `\\?\` in front of a bare name, which is `elsewhere` again.
- *Not taken:* nothing. The corrections were tested, also against the databases of the real one, and not read again.
