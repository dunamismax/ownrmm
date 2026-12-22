# Windows Update

How OwnRMM finds, chooses, installs and proves Windows updates, how it asks the person at the desk before a restart, and what the server may claim about a device afterwards.

**Status:** written 2026-12-22 for `P3.1a`. The types of sections 2, 5 and 14 are in `ownrmm_proto::patch`, with tests. `P3.1b` corrected the rules on 2026-12-22 after asking five lab machines ([section 16](#16-what-microsofts-documentation-does-not-settle)) and built sections 2 to 4 and the report of section 14. What is still open is in section 16 too, and the step that needs each answer finds it on a lab machine first.

**How to read it.** Every rule has an identifier (`WU-1`, `WU-2`, ...) that never changes and is never reused. A new rule takes the next free number wherever it is placed, and a withdrawn rule keeps its number with the word *withdrawn*. A test that proves a rule names it. The two wire frames and the compiled policy are `PR-191` to `PR-194` in [protocol.md](protocol.md#patch-reports--2026-12-22-p31a).

**Where the facts come from.** Every statement about Windows was read from Microsoft's own pages on **2026-12-22**. [Section 19](#19-sources) lists each page with the date it carries. "(S-n)" points into that list. No other RMM's source or documentation was read (D-1).

**What it rests on.** D-2, D-13, D-14, D-18 and D-26, R-8, Q-25, Q-38, Q-50 and Q-114 in [BUILD.md](../../BUILD.md#settled-decisions) and [decisions.md](../decisions.md); the cascade in [multi-tenancy.md](multi-tenancy.md#9-the-policy-cascade); time in PR-53 and PR-146; TM-19, TM-45, TM-52 and TM-54.

Contents: [1. Scope](#1-scope) · [2. An update](#2-an-update) · [3. Where updates come from](#3-where-updates-come-from) · [4. Scanning](#4-scanning) · [5. Asynchronous work and its results](#5-asynchronous-work-and-its-results) · [6. Downloading and installing](#6-downloading-and-installing) · [7. Release evidence and supersedence](#7-release-evidence-and-supersedence) · [8. The policy](#8-the-policy) · [9. Which updates may install](#9-which-updates-may-install) · [10. Maintenance windows](#10-maintenance-windows) · [11. Restarts](#11-restarts) · [12. The notice](#12-the-notice) · [13. What an operator does](#13-what-an-operator-does) · [14. What the agent reports](#14-what-the-agent-reports) · [15. What the server may claim](#15-what-the-server-may-claim) · [16. What Microsoft's documentation does not settle](#16-what-microsofts-documentation-does-not-settle) · [17. Which rule serves which step](#17-which-rule-serves-which-step) · [18. Tests](#18-tests) · [19. Sources](#19-sources) · [20. Independent reading](#20-independent-reading--2026-12-22)

---

## 1. Scope

- **WU-1.** OwnRMM manages updates through the Windows Update Agent (WUA) and its COM interfaces (D-18), on Windows 10 version 1809 and later, Windows 11, and Windows Server 2019 and later (D-26). It runs no `wusa`, `usoclient`, `dism` or PowerShell module for this. Where the capability `wua_com` (PR-67) is unavailable, every setting of section 8 is *not applicable* (MT-59) and nothing is scanned.
- **WU-2.** Version 1.0 installs software updates only. It never installs a driver (`updateType` 2), a feature update, a beta (`IsBeta`), or an update deployed for removal, and it uninstalls nothing. No decision or policy changes that. Drivers and feature updates are `P7.4`.
- **WU-3.** *When unsure, wait.* An update that cannot be read, dated, matched or verified is deferred and shown with its reason. It is never installed, and never counted as installed, on a guess. The same holds for a restart (TM-54).
- **WU-4.** *Observation first.* With `enforcement_mode` at `observe`, its built-in value, or with a value the agent does not know, the agent scans and reports and does nothing else. It downloads nothing, installs nothing, writes no Windows Update setting, shows no notice and restarts nothing, whoever asks. The same holds while the agent has no verified policy for this family. The one change it still makes is to take back its own values, when WU-16 says so.

## 2. An update

- **WU-5.** *Identity.* An update is one `UpdateID` together with one `RevisionNumber`. Microsoft calls the first the "revision-independent identifier" (S-9). `UpdateID` is a UUID, held in canonical lowercase form. The revision is an integer from 0 to 2,147,483,647. A KB number, a title and a classification are never an identity.
- **WU-6.** Two revisions of one `UpdateID` are two updates. Each has its own release evidence, attempts and result. What was learned about one is never copied to the other. A verified revision 201 does not verify revision 202.
- **WU-115.** *One identity, several entries.* A search can return the same `UpdateID` and revision more than once. In the lab one search for installed updates returned `KB5007651` ten times, with one identity, five different dates and a title for each release channel (section 16, item 4). They are one update. The agent keeps the title, the numbers and the time of the entry with the latest `LastDeploymentChangeTime`, because the wait of a ring then ends no earlier than any of them allows. An entry without a readable time counts as the latest, and the update then has no evidence. If the times are equal, it keeps the entry whose cleaned title comes first byte by byte. The flags are taken from all of them, on the careful side: the update is optional, or downloaded, only if every entry is, and it is hidden, a beta or in need of a person if any is. A second entry does not make the snapshot incomplete.
- **WU-7.** *KB numbers.* `KBArticleIDs` is a collection (S-10). An update may carry none, one or several, and several updates may carry the same number. The agent reads each as decimal digits, with an optional leading `KB`, into an integer from 1 to 4,294,967,295. It drops anything else, sorts, removes duplicates and keeps at most 16. An update with no KB number is reported, chosen and shown by its identity and title, and no number is made up for it. If more than 16 remain, `kb_truncated` is set, and WU-63 (line 3) holds the update as one it cannot match.
- **WU-8.** *Classification.* The agent reads the update's categories by `CategoryID` and never by name, because names are localized. The first twelve are the identifiers Microsoft publishes (S-11). `upgrades` is Windows' own name for its category of feature updates (section 16, item 3):

  | Name here | `CategoryID` |
  | --- | --- |
  | `application` | `5c9376ab-8ce6-464a-b136-22113dd69801` |
  | `connectors` | `434de588-ed14-48f5-8eed-a15e09a991f6` |
  | `critical_updates` | `e6cf1350-c01b-414d-a61f-263d14d133b4` |
  | `definition_updates` | `e0789628-ce08-4437-be74-2495b842f43b` |
  | `developer_kits` | `e140075d-8433-45c3-ad87-e72345b36078` |
  | `feature_packs` | `b54e7d24-7add-428f-8b75-90a396fa584f` |
  | `guidance` | `9511d615-35b2-47bb-927f-f73d8e9260bb` |
  | `security_updates` | `0fa1201d-4330-4fa8-8ae9-b877473b6441` |
  | `service_packs` | `68c5b0a3-d1a6-4553-ae49-01d3a7827828` |
  | `tools` | `b4832bd8-e735-4761-8daf-37f882276dab` |
  | `update_rollups` | `28bc880e-0592-4cbf-8f95-c79b17911d5f` |
  | `updates` | `cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83` |
  | `upgrades` | `3689bdc8-b205-4af4-8d4a-a63924c5e9d5` |

  An update with none of them, or with more than one, has the classification `unknown`. An `upgrades` update is a feature update, which WU-2 rules out. No `unknown` update is installed either, not even one that is approved or asked for (WU-63, line 2), so a feature update that carried another identifier could not slip in.
- **WU-9.** *Severity.* `MsrcSeverity` is `critical`, `important`, `moderate` or `low` (S-12). Anything else, or nothing, is no severity. It is shown as "not rated" and never guessed from the classification. Expect that often: on every lab machine the monthly cumulative update of Windows itself had no severity, also when its classification was `security_updates` (section 16, item 10).
- **WU-10.** *Size and optional updates.* `MaxDownloadSize` is reported as an upper bound and never as what was downloaded. An update is **optional** when `BrowseOnly` is true or its `DeploymentAction` is 4, `daOptionalInstallation` (S-46), such as a preview.
- **WU-11.** *Untrusted text.* A title is endpoint data (TM-26). The agent removes control characters and cuts it to 200 bytes on a character boundary. The console shows it as plain text, and no decision reads it.

## 3. Where updates come from

- **WU-12.** *The agent uses the source Windows is set to use.* It searches with `ServerSelection` left at its default, which uses the managed server where one is set up and otherwise the service registered with Automatic Updates (S-13). It never sets another server, never registers or removes an update service, never opts a machine into Microsoft Update, and never writes a source policy. When the configured source fails, the scan fails. The agent does not try another one.
- **WU-13.** *Naming the source.* The agent reads the registered services (`IUpdateServiceManager`) immediately before and after each search, and reports `source.kind` by the first line that applies:

  | Kind | When |
  | --- | --- |
  | `unknown` | the services could not be read, or differ between the two readings; not exactly one is the default of Automatic Updates (`IsDefaultAUService`); or the services and the policy disagree: `UseWUServer` is 1 and `WUServer` is set, and no managed service is registered, or the reverse |
  | `other` | a managed service is registered and is not the default. A policy then takes different kinds of update from different sources (S-15), and one search asks several |
  | `wsus` | the default service is marked managed (`IsManaged`) |
  | `microsoft_update` | the default service is `7971f918-a847-4430-9279-4a52d1efe18d` (S-14) |
  | `windows_update` | the default service is `9482f4b4-e343-43b6-b170-9a65bc822c77` (S-14) |
  | `other` | any other service |

  The disagreement is real. Windows Update keeps the policy it last read: on two lab machines a WSUS policy had been written, and the next search still asked Windows Update and succeeded (section 16, item 2). The agent does not restart the service or ask Windows to read its policy again. It reports `unknown`, and a later scan settles it.

  The default service's identifier is reported and its address is not. Microsoft warns that a service identifier names a client abstraction and not a server (S-14), so the kind describes the setting, not where a byte came from.
- **WU-14.** *Who manages updates here.* Before it acts, the agent reads the policy values under `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate` and its `AU` key, the values an MDM service set, and whether the Configuration Manager client is installed. It reports `manager`:

  | Manager | Meaning, by the first line that applies |
  | --- | --- |
  | `elsewhere` | the device is registered with an MDM service (`IsDeviceRegisteredWithManagement`, S-47); an MDM service set an update policy; the Configuration Manager client is there; or a value of the second list below is set |
  | `unknown` | a value could not be read, has the wrong type or is named by neither list; or `NoAutoUpdate` is neither 0 nor 1; or it could not be found out whether MDM or Configuration Manager is there |
  | `source_only` | automatic installing is explicitly off: `NoAutoUpdate` is 1, or `AUOptions` is 1, 2, 3 or 7 (S-16) |
  | `elsewhere` | `AUOptions` is 4 |
  | `unknown` | `AUOptions` is any other number, such as 5, which lets a local administrator choose |
  | `elsewhere` | there is a managed source (`UseWUServer` 1 with a `WUServer`, or a managed service), because Automatic Updates is on by default (S-16) |
  | `none` | otherwise: nothing else decides, whatever values of the first list there are |

  A value that the agent's journal says it wrote itself, and that still holds what it wrote (WU-16), is left out before the table is read. Otherwise the hold would make the agent its own other manager.

  The two lists are every value that Windows' own policy templates can write under the two keys. `P3.1b` read them on 2026-12-22 from `WindowsUpdate.admx` of Windows Server 2019, Windows 11 24H2 and Windows 11 26H2 (section 16, item 13). Names are compared without regard to case. For a name on a list, a value of 0 or an empty text counts as not set. A name on neither list is `unknown` with any value, because nobody here knows what its 0 means.

  Windows Server 2019 comes with `AUOptions` 3 already set, so an unmanaged one reads as `source_only`.

  1. *They choose a source, a schedule, a notification or what is offered, and nothing here installs or restarts because of them:* `UseWUServer`, `WUServer`, `WUStatusServer`, `UpdateServiceUrlAlternate`, `FillEmptyContentUrls`, `DoNotEnforceEnterpriseTLSCertPinningForUpdateDetection`, `DoNotEnforceHTTPSForUpdateDetectionFromIntranetUpdateService`, `SetProxyBehaviorForUpdateDetection`, `UseUpdateClassPolicySource`, the four `SetPolicyDrivenUpdateSourceFor…` (S-15), `TargetGroup`, `TargetGroupEnabled`, `DisableDualScan`, `DoNotConnectToWindowsUpdateInternetLocations`, `AcceptTrustedPublisherCerts`, `ElevateNonAdmins`, `DetectionFrequency`, `DetectionFrequencyEnabled`, `ScheduledInstallDay`, `ScheduledInstallTime`, `ScheduledInstallEveryWeek`, `ScheduledInstallFirstWeek` to `ScheduledInstallFourthWeek`, `AutomaticMaintenanceEnabled`, `RescheduleWaitTime`, `RescheduleWaitTimeEnabled`, `AllowMUUpdateService`, `IncludeRecommendedUpdates`, `EnableFeaturedSoftware`, `ExcludeWUDriversInQualityUpdate`, `SetAllowOptionalContent`, `AllowOptionalContent`, `AllowTemporaryEnterpriseFeatureControl`, `DisableWUfBSafeguards`, `AllowAutoWindowsUpdateDownloadOverMeteredNetwork`, `AUPowerManagement`, `NoAUShutdownOption`, `NoAUAsDefaultShutdownOption`, `NoAutoRebootWithLoggedOnUsers`, `RebootRelaunchTimeout`, `RebootRelaunchTimeoutEnabled`, `RebootWarningTimeout`, `RebootWarningTimeoutEnabled`, `SetActiveHours`, `ActiveHoursStart`, `ActiveHoursEnd`, `SetActiveHoursMaxRange`, `ActiveHoursMaxRange`, `SetDisableUXWUAccess`, `SetDisablePauseUXAccess`, `SetMaxPauseDays`, `MaxPauseDaysEnabled`, `SetAutoRestartRequiredNotificationDismissal`, `AutoRestartRequiredNotificationDismissal`, `SetAutoRestartNotificationConfig`, `AutoRestartNotificationSchedule`, `SetAutoRestartNotificationDisable`, `SetRestartWarningSchd`, `ScheduleRestartWarning`, `ScheduleImminentRestartWarning`, `SetUpdateNotificationLevel`, `UpdateNotificationLevel` and `NoUpdateNotificationsDuringActiveHours`.
  2. *They install, restart, set a deadline, defer, pause or pin a release:* `AutoInstallMinorUpdates`, `AlwaysAutoRebootAtScheduledTime`, `AlwaysAutoRebootAtScheduledTimeMinutes`, `SetEDURestart`, `BranchReadinessLevel`, `TargetReleaseVersion`, `TargetReleaseVersionInfo`, `ProductVersion`, and every name that begins with `SetComplianceDeadline`, `ConfigureDeadline`, `SetAutoRestartDeadline`, `AutoRestartDeadline`, `SetEngagedRestart`, `EngagedRestart`, `DeferFeatureUpdates`, `DeferQualityUpdates`, `PauseFeatureUpdates`, `PauseQualityUpdates`, `ManagePreviewBuilds` or `MaintenanceWindow`.

  `NoAutoUpdate` and `AUOptions` are read as the table says. *MDM values* are under `HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Update`. A name there that an MDM service set has a companion value, the name with `_ProviderSet`, equal to 1. After the service took the policy back, the name stays, with Windows' default and without the companion, so a name alone proves nothing. *Configuration Manager* is taken to be there when its service `CcmExec` or the key `HKLM\SOFTWARE\Microsoft\CCM` exists. No lab machine has the client, so only its absence was tested.

- **WU-15.** *One owner.* With `manager` at `elsewhere` or `unknown` the agent observes only, reports `control` as `held` with the reason if the mode is `enforce`, and leaves every value as it is. With `source_only` it may install what that source offers. It never writes over, deletes or works around a value it did not write (DF-39 takes the same position for Defender).
- **WU-16.** *Windows' own automatic updating.* Left alone, Windows downloads, installs and in most cases restarts by itself (S-14). That would break the rings, the windows and the promise of WU-73. The setting `windows_automatic_updates` says what the agent does about it.
  1. `leave`: nothing. The console says that Windows may also install and restart on its own.
  2. `hold`: the agent writes `NoAutoUpdate` = 0 and `AUOptions` = 2 (notify before downloading) under the `AU` key, and nothing else. It does this only while all of these are true: the mode is `enforce`; at least one maintenance window is set; `manager` is `none`; and the device was positively read as not joined to a domain and not enrolled in MDM. Microsoft documents these registry values for an environment without Active Directory (S-16).

  The agent records what it wrote before it writes it, and removes only values that still hold what it wrote. It removes them in three cases: a **verified** policy says `observe`, `leave` or no window; another owner was positively identified (`elsewhere`, a domain or MDM); or the agent is uninstalled. Doubt never removes them. With a discarded cache, a value it does not know or a `manager` it cannot read, the agent leaves the hold as it is, because taking it away would let Windows restart the machine in working hours. Each report says whether the hold is in place now (`automatic_updates`).

  `AUOptions` = 2 is chosen over `NoAutoUpdate` = 1 for two reasons. A person at the machine is still told about updates if the agent stops working. And disabling Automatic Updates makes a WSUS setting ineffective (S-16), so it could change the source. Microsoft also recommends disabling the Windows Update orchestrator beside this interface (S-17). OwnRMM does not: its services stay as they are, so that the machine is not left without updates if the agent stops working. Section 16, item 1 finds out whether the hold is enough. *Decided by the owner as Q-119.*
- **WU-17.** The agent sets `ClientApplicationID` to `OwnRMM` on every session, so that the update history says who acted. Updates handled through this interface do not appear in the Settings app (S-17), so the console is the place to see them.

## 4. Scanning

- **WU-18.** *When.* One scan starts after a random wait of 0 to 30 minutes from each start of the agent's process, because a new process does not know what the last one left behind (WU-31). After that the agent scans every `scan_interval_hours`, each interval moved by a random amount within ±10%, measured on a clock that counts through sleep. If a scan was missed because the machine slept, it starts after the same random wait and not at once.

  An attempt that ended `failed`, `aborted` or `timed_out`, or `incomplete` for another reason than a pending restart, is tried again after 1, 2, 4 and 8 hours, moved by ±10%, and never later than the next scheduled scan. One that is incomplete only because a restart is pending waits for the schedule: trying again changes nothing until the restart, after which there is a new process.

  The agent also scans when an operator asks, before the first install of a window if the last complete scan is over 4 hours old, and wherever sections 5 and 6 require one. `P3.1c` and later steps build these three. Until then nothing but the schedule starts a scan.
- **WU-19.** *What.* The scan is online (`Online` true) and its criteria are `IsInstalled=0 and Type='Software' and DeploymentAction='Installation'` or, joined at the top level, the same with `DeploymentAction='OptionalInstallation'`. Without the second part a search implies `Installation` alone (S-8). `IsHidden` is not filtered: a hidden update is reported as hidden. Drivers are left out until `P7.4`.
- **WU-20.** *How an attempt ends.* Each attempt has one result:

  | Result | When |
  | --- | --- |
  | `succeeded` | the result code is 2 (`orcSucceeded`) and the search carries no warning |
  | `incomplete` | the code is 3 (`orcSucceededWithErrors`), or it is 2 with a warning (S-5), and the next line does not apply. Microsoft: "the results might be incomplete" (S-6) |
  | `failed` | the code is 4, or a call returned an error; or no update was returned, and either the code is 3 or a warning carries an error (an HRESULT with its highest bit set). A source did not answer, and nothing was learned |
  | `aborted` | the code is 5 |
  | `timed_out` | WU-27's limit passed. Whether it later completes does not change this attempt |

  A result code this list does not name is `failed`. The report's `hresult` is the error of the call. Where the call succeeded, it is the first warning that carries an error, or else the first warning.

  The second half of `failed` comes from the lab. With one WSUS server that did not answer and one source that did, the search ended with code 3, one warning (`0x80240438`) and no update. As a snapshot, that would have replaced the last good list with an empty one.

  *A pending restart makes every search incomplete.* While Windows waits for a restart, a search ends with code 2 and the warning `0x00240005`, `WU_S_REBOOT_REQUIRED` (S-48): "The result of search may be incorrect." So a machine that waits for a restart has no complete scan until it has restarted (WU-28, WU-41, WU-104).
- **WU-21.** *The last good answer is kept apart from the last attempt.* The agent stores two things. The **attempt** is the latest try, whatever its result. The **snapshot** is the list from the latest attempt that ended `succeeded` or `incomplete`. An attempt that ended any other way replaces only the attempt. It never empties, ages, refreshes or changes the snapshot.

  *A partial answer does not replace a whole one.* An `incomplete` attempt with the reason `source` (WU-22), or one of which no update could be read, replaces a snapshot that is itself incomplete, and never a complete one. With one source dead, the other's single update would otherwise wipe out yesterday's full list. The complete snapshot stays and grows stale.
- **WU-22.** A snapshot is **complete** when its attempt `succeeded` and every update it returned could be read and is listed. Otherwise it says why not, with every reason that applies:

  | Reason | When |
  | --- | --- |
  | `cut` | more updates were returned than fit |
  | `paused` | somebody paused updates in Settings: `PauseQualityUpdatesEndTime` under `HKLM\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings` is there and is not a time that has passed. A search then leaves the monthly updates out without a warning (section 16, item 16) |
  | `restart` | the search carried the warning `0x00240005` (WU-20) |
  | `source` | the result code was 3, the search carried any other warning, or the warnings could not be read |
  | `unreadable` | an update had no readable identity and was dropped, or one of its yes-or-no properties could not be read (WU-37) |

  It also says how many different updates were returned (`offered`). An incomplete snapshot proves that the updates in it are offered. It proves nothing about an update that is missing from it. `last_complete` keeps the time of the last snapshot that was sent as complete. `observed` is the time at which the search began.

  The agent holds up to 1,024 updates for its own use and reports at most 128 (WU-98): those that are not optional first, then by identity. A list that was cut only for the report is still complete for the agent, which goes on installing until the rest fits. The server is told that it is incomplete (`cut`) and shows the device as `unverified`.
- **WU-23.** *An empty scan* is a complete snapshot with no updates. It says that the configured source offered nothing. It does not say that the machine is supported, that its source is current, or that it has ESU coverage (IN-11, WU-102).
- **WU-24.** *Offline and unreachable.* A scan without a network, or with the WSUS server unreachable, is an attempt that `failed`. The agent keeps the HRESULT as Windows gave it and adds no cause that it did not observe.
- **WU-25.** *How old a snapshot may be (Q-50, DF-65).* A snapshot is current while both its receipt and its observation are younger than two missed scheduled scans with jitter: `scan_interval_hours × 7,920,000` ms, which is 48.4 hours at the built-in 22 hours. It is stale at equality. The conditions on ambiguous times in DF-65 apply unchanged. A heartbeat, a failed attempt or a report that repeats a snapshot never makes it younger: its receipt is the first time the server received it.

## 5. Asynchronous work and its results

- **WU-26.** *One worker.* All WUA calls run on one dedicated thread that initializes COM for itself. The agent's loop sends it commands over a bounded channel and never waits for it. Callbacks do only one thing: they pass the operation's number and "completed" to the worker. `CleanUp` is never called from a callback (S-1) and never from the loop, because it waits for the operation to finish (S-4).
- **WU-27.** *Limits.* Microsoft gives no time in which an operation must end and tells callers to set their own limit (S-1). They are: a search 1 hour, a download 6 hours, an install 3 hours. The clock counts through sleep, so a search that was running when a machine went to sleep for longer has passed its limit when it wakes.
- **WU-28.** *One operation.* At most one WUA operation runs at a time, and each has a number that is never used again in the life of the agent's process. The states are:

  | State | Meaning | Leaves it |
  | --- | --- | --- |
  | `idle` | nothing runs and nothing is in doubt | a start: to `running` |
  | `running` | started and inside its limit | completion: to `idle`, or to `rescan_required` if anything it reports is uncertain. The limit, or a cancellation: to `aborting` |
  | `aborting` | `RequestAbort` was called once. It is a request and may not be honoured (S-3) | completion: to `rescan_required`. 15 minutes: to `stuck` |
  | `stuck` | the operation neither ended nor stopped | completion: to `rescan_required` |
  | `rescan_required` | what the machine now has is not known | a scan, and nothing else, may start: to `running`. If it is the whole search of WU-19 and complete for the agent (WU-22), the next state is `idle`. If not, it is `rescan_required` again. A pending restart keeps the state here (WU-20), and WU-41 says what that means |

  A search for one identity, or for what is installed (WU-34), never clears a doubt. A completion that arrives at or after the limit is late, even if nothing had looked at the clock yet.
- **WU-29.** *R-8, in order.* When an operation passes its limit, the agent starts no new operation, requests cancellation, records every revision without a result as `unknown`, and keeps sending heartbeats. It waits for the operation to complete, then scans, then may try again only the revisions that are still offered and still eligible. While `stuck` it reports `control` as `held` with `wua_stuck`, also when the mode is `observe`, and starts no WUA operation and no restart by policy. Other work goes on (WU-39), and an operator may restart the machine (WU-93), which is the cure. It never kills a Windows process, never restarts the Windows Update service and never abandons the operation to start another.
- **WU-30.** *A late completion.* A completion that carries the number of the current operation is used, however late, to read results: an outcome recorded as `unknown` at the limit takes the update's own result by WU-33, and the state is still `rescan_required`. One that carries any other number is dropped. Neither ever starts an install, a restart or a retry by itself.
- **WU-31.** *After the agent itself restarts* there is no operation to wait for. Every revision in the journal (WU-38) without a result becomes `unknown`, and the state is always `rescan_required`, whatever the journal says. The agent also waits while `IsBusy` is true, because Windows may still be working on what the old process asked for. After 3 hours of that it reports `wua_stuck`, and WU-29 applies until `IsBusy` is false.
- **WU-32.** *Each update answers for itself.* The agent reads `GetUpdateResult(i)` for each update it asked for (S-2). The result of the whole operation is recorded and never used to improve an update's own result. An update whose own result is missing is `unknown`, even when the operation says `orcSucceeded`.
- **WU-33.** *From result to outcome, for an install:*

  | The update's own result | Outcome |
  | --- | --- |
  | 0 `orcNotStarted` | `not_started` |
  | 1 `orcInProgress` | `unknown` |
  | 2 `orcSucceeded`, no restart required | `installed_unverified` |
  | 2 `orcSucceeded`, restart required | `restart_pending` |
  | 3 `orcSucceededWithErrors` | `unknown` |
  | 4 `orcFailed` | `failed`, with the HRESULT |
  | 5 `orcAborted` | `unknown`, because nothing says what an aborted install left behind |
  | another number, or none | `unknown` |

  A restart counts as required for an update when its own `RebootRequired` says so. If only the operation's does, every update in it that succeeded is `restart_pending`. A download is read the same way, with one difference: 2 is `downloaded`, which is final and says nothing about installing.
- **WU-34.** *Verification.* `verified` needs a search that ended without a warning and that began after the outcome was recorded. The search asks for that identity with each deployment action: `(UpdateID='…' and RevisionNumber=n and DeploymentAction='Installation') or (UpdateID='…' and RevisionNumber=n and DeploymentAction='OptionalInstallation')`. Without the second part an optional update would never be found (S-8). If it finds nothing, a second search, `IsInstalled=1 and Type='Software'` with each deployment action, looks for a successor.

  | What the searches show, by the first line that applies | Outcome |
  | --- | --- |
  | the revision, with `RebootRequired` true (S-40), whatever `IsInstalled` says | `restart_pending` |
  | the revision, with `IsInstalled` true | `verified` |
  | the revision, with `IsInstalled` false | `not_installed` |
  | an installed update that supersedes it, or a later revision of the same `UpdateID` that is installed | `superseded` |
  | nothing, for the first or second time in a row | `unresolved` |
  | nothing, for the third time in a row | `not_installed` |

  A failed or incomplete search leaves the outcome as it was, and does not count towards the three. The last line lets a withdrawn update end. It errs on the safe side: the update is never called installed.

  *A boot.* `restart_pending` stays so until the machine boots again, whatever a search says. At that boot it becomes `installed_unverified`, because the restart it waited for has happened and only a search can say what came of it.

  *What OwnRMM did not install.* When an update that an earlier complete snapshot offered is missing from a new complete one, the agent makes the second search, and repeats it at each complete scan until it ends without a warning. If it finds the update or a successor installed, it records an outcome with the operation `observed`, by the same table: `restart_pending` if what it found still needs a restart, otherwise `verified` or `superseded`. An observed outcome is not OwnRMM's own, so it starts no restart by policy (WU-74). If the search finds neither, it records nothing: nobody tried to install the update, so there is no outcome, and the server goes on counting it as missing (WU-112).
- **WU-35.** *Final and open outcomes.* `not_started`, `failed`, `not_installed`, `superseded`, `downloaded` and `verified` are final for that attempt. `unknown`, `installed_unverified`, `restart_pending` and `unresolved` are open. An open outcome is reported on its own, counts as not installed, and is checked again at each complete scan. Only `verified` is ever shown as installed.
- **WU-36.** *Trying again.* A revision may be tried again only from `idle`, after a complete scan still offers it and WU-63 still allows it. It is tried at most once in one slot (WU-65) and at most three times in all. An attempt that ended as `not_started`, or that Windows refused as busy, uses up none. Neither does an install that an operator asked for (WU-92), which these limits do not stop. After the third attempt it needs attention (`repeated_failure`). That ends with a new revision, or with an approval whose decision identifier or version differs from the one in force at the third attempt, which the journal keeps.
- **WU-37.** *No undefined input.* Every value read through COM is checked for type and range before use (TM-45). What could not be read never makes the machine look better than it is. A failed read of the identity drops the update and makes the snapshot incomplete. A failed read of a property that may be absent leaves it absent, and one of the KB numbers sets `kb_truncated`. A failed read of `BrowseOnly`, `DeploymentAction`, `IsBeta`, `IsHidden` or `IsDownloaded` is sent as false, holds the update (WU-63, line 3) and makes the snapshot incomplete, because an update that was wrongly called optional or a beta would leave the compliance of WU-103. A failed read of `ISystemInformation::RebootRequired` is sent as `unknown` and never as "no restart".

## 6. Downloading and installing

- **WU-38.** *Intent first.* Before a download or an install starts, the agent writes to its journal, durably: a new outcome identifier, the operation, the identity, the time, the boot it happens in (WU-114) and the hash of the policy that allowed it. If the write fails, nothing starts.
- **WU-114.** *Which boot.* The agent names a boot with a random identifier of 16 bytes that it keeps in a volatile registry key under `HKLM`, writable by `SYSTEM` alone. Windows holds such a key in memory and drops it only at a full shutdown (S-44). If the key is there, this is the same boot. If it is not, this is a new one, and the agent makes a new identifier. No clock is involved, so a corrected clock never looks like a boot. A shutdown with fast startup keeps session 0 (S-45) and the key with it, and is rightly no boot: it completes no update. If the key cannot be read or written, no install and no restart by policy starts.
- **WU-39.** *Operations that change the machine never overlap.* An install, a policy write of WU-16, a restart, an agent update, an uninstall of the agent and a script job hold the same lock, one at a time. An install waits for a running script job, and a script job that arrives during an install waits. A scan or a download may run beside a script. An operation that is `stuck` gives the lock up, so that one hung install does not stop scripts, an agent update or an uninstall for ever. No install and no restart by policy follows while it is stuck.
- **WU-40.** *One update in each install.* An install operation carries one update. The agent can then check the window, the policy and the machine again before each one, and an update that must be installed alone (`InstallationImpact` 2, S-18) is no special case. A download may carry several. WU-32 holds for both.
- **WU-41.** *Checks before each install,* in this order, each read at that moment and not from the scan. The first that fails stops this install, and the report names it (`blocked`, `control`, or the update's `decision` or `attention`):
  1. The state is `idle`, `control` is `enforce`, and the clock is certain (PR-146). If the state is `rescan_required` and the only warning of the last scan was `0x00240005`, the check that fails is the fifth and not this one: `blocked` is `restart_first`, and WU-74 may restart the machine, once. Otherwise a pending restart would stop the scan that would allow the restart.
  2. The current policy still allows this identity (WU-63), read from the verified cache.
  3. A maintenance window is open with at least 30 minutes left, or an operator's request covers this identity (WU-92).
  4. `IsBusy` is false. It reserves nothing (S-19), so an install refused as already running is `busy`, not a failure, and uses up no attempt.
  5. `RebootRequiredBeforeInstallation` is false. If it is true, the restart comes first (WU-74).
  6. The update needs no attention (WU-42).
  7. The system drive has free space of at least `minimum_free_disk_mb` or `RecommendedHardDiskSpace`, whichever is larger.
- **WU-42.** *An update that needs attention* is not installed until the reason is gone. The report names the first that applies, in this order:
  - `licence_terms`: `EulaAccepted` is false and the policy does not accept them, or they cannot be read. It ends when the policy accepts them or someone at the machine does.
  - `user_input`: `CanRequestUserInput` is true. OwnRMM never installs it. A failed read counts as true. It ends when someone installs it at the machine or it is no longer offered.
  - `hidden_locally`: someone at the machine hid it. The agent never unhides an update.
  - `repeated_failure`: WU-36.
  - `low_disk`: it ends by itself when there is room.
- **WU-43.** *Licence terms.* The agent calls `AcceptEula` only when `licence_terms` is `accept` in the effective policy, and records that it did in the outcome (`licence_accepted`), with the identity and the policy's hash in its journal. The built-in value is `needs_attention`. Accepting terms is the operator's act and never a default.
- **WU-44.** *Quiet.* The agent sets `ForceQuiet` to true, and `AllowSourcePrompts` and `IsForced` to false. If an update does not support a quiet install, it fails with its HRESULT.
- **WU-45.** *Downloads* may run outside a window, for eligible updates only. With `metered_downloads` at `pause`, none starts while the connection's cost is fixed, variable, roaming, over its data limit or unknown (S-20), and one that is running is cancelled as in WU-28 when the cost becomes one of these. A paused download is `metered`, not a failure, and uses up no attempt. The same free-space check applies.
- **WU-46.** *The end of a window does not interrupt an install.* When the window closes, no new install starts and the running one goes on to its end or its limit. The agent never requests cancellation because a window closed.
- **WU-47.** *Declined at the last moment.* If the policy changes during an operation, the running operation is not cancelled, and nothing the new policy forbids starts after it.

## 7. Release evidence and supersedence

- **WU-48.** *When an update was released.* Release evidence belongs to one identity and one source. It is a time and its kind:

  | Kind | What it is | Used for |
  | --- | --- | --- |
  | `published` | `LastDeploymentChangeTime` of the revision, read from `windows_update` or `microsoft_update` | the ring's wait, and latency |
  | `server_deployed` | the same property read from `wsus`. Microsoft defines it as the last published date "on the server that deploys the update" (S-21), so it says when that server offered the update | the ring's wait only. It is never a release date |
  | `microsoft_dated` | a release date from a Microsoft page, in a table kept in this repository with its address and date | latency only, before `published` |

  Microsoft gives a day and no time: every value read in the lab was 00:00 of a day (section 16, item 4), and the property is in UTC (S-21). The agent reports it as read. An update that is released at 18:00 UTC therefore has evidence that is 18 hours old, and a ring's wait can end up to a day early. The order of the rings and the time between them do not change.

  1. The agent keeps the first value it read for an identity and a source. A later scan that gives another value does not move the wait, and the report says that it changed (`evidence_changed`).
  2. A new revision has evidence of its own, so its wait starts again. New content has had no time in an earlier ring.
  3. When the source changes, the evidence of the new source is used.
  4. No value, a value before 2015-07-29 (the day Windows 10 was released, S-24), or one more than 5 minutes ahead of the agent's estimate of the server's time is **no evidence**. So is a source of kind `other` or `unknown`.
  5. One device's report never sets the evidence used for another device's wait. A machine can report anything (DF-58).
- **WU-49.** *Missing evidence defers.* An update without evidence for its wait has the decision `release_unknown`. It installs only under an approval of its identity (WU-62). It stays visible, and it is outside every verified target (WU-106).
- **WU-50.** *Supersedence.* `SupersededUpdateIDs` lists `UpdateID`s without revisions (S-22). The agent keeps the relations between updates it has seen on this machine. An offered update is `superseded` only while an update that supersedes it, directly or through others, is already `verified`, or is offered in the same snapshot, has the decision `eligible` and needs no attention (WU-42). The checks of the moment in WU-41 do not count here. While the newer one waits, is held, is declined or needs a person, the older one is judged on its own. Relations that form a cycle are ignored as a whole.
- **WU-51.** *What a search still shows.* Microsoft says that `IncludePotentiallySupersededUpdates` is no longer supported from Windows 10 version 1709 (S-23), which is every version in scope. In the lab it changed nothing: each search returned the newest Defender definition and the newest cumulative update, and none that they replace (section 16, item 14). So an update vanishes from the offer when its successor appears.

  Whether the successor names what it replaced depends on the kind. Defender definitions, .NET updates and the removal tool do. The cumulative update of Windows itself does not: on all five machines its `SupersededUpdateIDs` was empty. No rule may therefore wait for that relation, and WU-112 has a way to close a monthly update without it. A ring's wait is at most 21 days (WU-53), shorter than the 28 days that can lie between two monthly releases, so that a ring can finish before the update vanishes.

## 8. The policy

- **WU-52.** The family is `windows_update`, schema `1.0`. It is folded, locked and compiled by MT-49 to MT-62 and MT-85, and carried by PR-168. Every setting has a built-in value, and the built-in policy changes nothing on any machine.
- **WU-53.** The settings:

  | Setting | Kind | Values | Built-in |
  | --- | --- | --- | --- |
  | `enforcement_mode` | choice | `observe`, `enforce` | `observe` |
  | `scan_interval_hours` | choice | 4 to 24 | 22, Microsoft's own default interval (S-16) |
  | `windows_automatic_updates` | choice | `leave`, `hold` | `hold`, in force only as WU-16 says |
  | `classifications` | map of choices | for each name of WU-8: `include`, `exclude` | `include` for `critical_updates`, `security_updates`, `update_rollups`, `updates`, `service_packs`; `exclude` for the rest |
  | `optional_updates` | choice | `include`, `exclude` | `exclude` |
  | `ring_wait_days` | map of choices | for each ring: 0 to 21 | `canary` 0, `standard` 7, `critical` 14 (D-18) |
  | `ring_approval` | map of choices | for each ring: `automatic`, `manual` | `automatic` for each |
  | `update_decisions` | map of choices | section 9 | empty |
  | `maintenance_windows` | choice of a whole list | 0 to 14 windows (WU-65) | an empty list |
  | `restart_policy` | choice | `suppress`, `notify`, `window_only` | `suppress` |
  | `notice_minutes` | choice | 5 to 1,440 | 30 |
  | `snooze_minutes` | choice | 15 to 1,440 | 60 |
  | `snooze_limit` | choice | 0 to 20 | 3 |
  | `notice_message` | choice | 0 to 500 bytes of plain text, no control character but a line feed | empty: the notice shows its standard text alone |
  | `away_sessions` | choice | `wait`, `after_notice` (WU-77) | `wait` |
  | `metered_downloads` | choice | `pause`, `allow` | `pause` |
  | `minimum_free_disk_mb` | choice | 2,048 to 102,400 | 10,240 |
  | `licence_terms` | choice | `needs_attention`, `accept` | `needs_attention` |

  *The owner decided the built-in values as Q-120.* `definition_updates` are excluded because Defender fetches its own (DF-14); `definition_updates` that are offered stay visible.
- **WU-54.** *Unknown values.* A value that the agent does not know, from a newer minor version (MT-61), is `not_applicable` with `unknown_setting`, and its setting is named in the report (`unknown_settings`). The agent then acts on the cautious side. An integer outside its range counts as unknown.

  | Setting | What an unknown value means |
  | --- | --- |
  | `enforcement_mode` | `observe`, and the hold of WU-16 stays as it is |
  | `windows_automatic_updates` | nothing is written and nothing is taken back |
  | `classifications`, `optional_updates` | `exclude` |
  | `ring_wait_days`, `ring_approval` | `manual` |
  | `maintenance_windows` | no window |
  | `restart_policy`, `notice_minutes`, `snooze_minutes`, `snooze_limit`, `notice_message` | `suppress`, because the promise of WU-73 cannot be read |
  | `away_sessions` | `wait` |
  | `metered_downloads` | `pause` |
  | `licence_terms` | `needs_attention` |
  | `minimum_free_disk_mb` | nothing downloads and nothing installs |
  | `scan_interval_hours` | 22, for the agent and for the server's WU-25 |
  | `update_decisions`: a value | the update is `held` |
  | `update_decisions`: a form of key | if its value is `approve`, it is ignored. Otherwise every update is `held`, because it cannot be known which one was meant |
- **WU-55.** *Which ring.* A device's ring (MT-3) is an input to the compile and is written into the compiled family's `settings` as `ring` (PR-194), so an agent that is offline knows its own. The whole of both ring maps is compiled as well (MT-59). A device whose compiled `ring` is missing or unknown uses `manual`.
- **WU-56.** *The wait is measured* from the evidence of WU-48 as `days × 86,400,000` ms. The update may install at equality. It is not rounded to a day and has no time zone.
- **WU-57.** *Offline.* The agent acts on its verified cached policy while it is disconnected, including after a restart (PR-108). A cached decision or wait never expires into something more permissive. A cache that fails its check is discarded, and WU-4 applies (TM-52).

  An agent that starts without a connection has no estimate of the server's time until the next `welcome` (PR-53, PR-146). Until then it keeps every limit of the cached policy and starts nothing: no install, no notice and no restart by policy. An agent that was connected since it started, and then lost the connection, goes on installing in its windows. A test of an offline install must therefore disconnect after `welcome`.
- **WU-58.** *Step-up.* No settled rule asks for a fresh proof here: MT-63 judges Defender policies only, and the permission table asks none for approving an update. But one stolen session of a tenant's administrator could then switch a whole fleet from observing to installing and restarting. DF-64 and MT-96 ask for step-up when Defender's `enforcement_mode` changes. *Decided by the owner as Q-123:* a change that can alter the effective `enforcement_mode` of this family on any device asks for step-up, in either direction, and nothing else in the family does. `P3.2b` builds it.

## 9. Which updates may install

- **WU-59.** *A decision* is `approve`, `hold` or `decline` for one key at one level of the cascade, with a reason of 1 to 500 characters, its author, its time and whether it is `locked` (MT-56). Locking one is the row "Create, edit or assign a policy", because it binds other levels.
  - `approve`: may install without waiting for the ring, and despite an excluded classification.
  - `hold`: must not install until the hold is removed. A hold does not end by itself.
  - `decline`: this organisation does not want it.

  `hold` and `decline` stop an install equally. They differ in what a person means and in how the console words it.
- **WU-60.** *A key* is `kb:<number>` or `update:<UpdateID>`. A `kb` key matches every update that carries the number. An `update` key matches every revision of that identifier.
- **WU-61.** *Levels.* Decisions are stored as rows of their own and not inside a policy document, because a technician may decide updates and may not edit a policy (the permission table). At compile time they fold per key as a choice (MT-53, MT-57): the narrowest level wins, unless a wider level locked its decision (MT-56). Each entry names the level, the target, the decision's identifier and its version, in a form of its own (PR-194), because it comes from no policy.
- **WU-62.** *What an approval covers.* An approval is given for content that exists, not for whatever follows. It carries a limit, set by the server when it is made:
  - an approval of `update:` carries `through_revision`, the revision that the operator saw. It covers that revision and earlier ones, with or without release evidence;
  - an approval of `kb:` carries `released_through_ms`, the server's time when it was made. It covers updates whose evidence is at or before it. It does not cover an update without evidence.

  An update outside the limit is judged as if there were no approval. `released_through_ms` is part of the stored decision. It is not a compile time, so the same inputs still give the same bytes (MT-61). A hold or a decline has no limit and covers every revision, present and future.
- **WU-63.** *The decision for one update,* by the first line that applies:

  | # | If | Decision |
  | --- | --- | --- |
  | 1 | WU-2 rules it out | `excluded` |
  | 2 | its classification is `unknown` | `excluded` |
  | 3 | `kb_truncated` is set, a property could not be read (WU-37), or a relation or key cannot be read (WU-54) | `held` |
  | 4 | any key that matches it is `decline` | `declined` |
  | 5 | any key that matches it is `hold` | `held` |
  | 6 | WU-50 finds it superseded | `superseded` |
  | 7 | an approval that covers it matches | `eligible` |
  | 8 | it is optional and `optional_updates` is `exclude`; or its classification is excluded | `excluded` |
  | 9 | the ring's approval is `manual` | `awaiting_approval` |
  | 10 | it has no release evidence | `release_unknown` |
  | 11 | the time is uncertain, or the wait is not over | `waiting`, with the time it ends if known |
  | 12 | otherwise | `eligible` |

  *Without a policy.* An agent that has no policy for this family (WU-4), as every agent until `P3.2a`, takes the built-in values of WU-53. It has no compiled ring, so line 9 applies (WU-55). Each update is then `excluded`, `held` or `awaiting_approval`, and never `eligible`.

  So a hold beats an approval when two *keys* match one update, at whatever levels they were set. For one key, WU-61 has already chosen. An `eligible` update still has to pass WU-41.
- **WU-64.** The decision is one pure function in `ownrmm-policy`. The agent uses it to act, and the server uses it to preview and explain. It takes the policy, the snapshot, the relations, the evidence and a time, and reads no clock. It returns each update's decision with the setting or key that caused it. The report carries only the decision. The server finds the cause by running the same function on the reported snapshot and the policy whose hash the report names, and shows none if it no longer has that policy.
- **WU-113.** *What this changes elsewhere.* MT-55 names approved updates as an example of a set. They are a map (MT-57), because one key can be approved at one level and held at another. A decision is one more input that compiles a device's policy again (MT-62), and saving or removing one raises `policy_revision`, or at the `global` level the version of the family's global policy (MT-117).

## 10. Maintenance windows

- **WU-65.** *A window* is a set of weekdays, a local start time in whole minutes, and a length of 60 to 1,440 minutes. A **slot** is one local date on one of those weekdays. The window belongs to the date on which it starts, so a window that starts on Friday at 23:00 for four hours is Friday's window, and its last three hours are on Saturday.
- **WU-66.** *A slot in time.* Its start is the instant at which the device's local clock shows that date and time. Its end is the start plus the length in elapsed time, so a clock change in the middle makes a window neither longer nor shorter. It is open from its start, included, to its end, excluded. Overlapping slots are one open period.
- **WU-67.** *Daylight saving.* A start time that does not occur on that date gives no slot: the window is skipped that day. A start time that occurs twice gives one slot, at the first of the two. Rules that run scripts differ on purpose (MT-147): a script that moves by an hour is harmless, and an install or a restart at a time nobody chose is not.
- **WU-68.** *Finding the instant.* `TzSpecificLocalTimeToSystemTimeEx` returns a time for a skipped local time too, and takes the first of two (S-25). So the agent converts the answer back to local time, and a result that differs from the start time means that the start does not occur. The device's dynamic time zone is read each time and never cached across a change.
- **WU-69.** *A change of time zone* changes the slots from that moment. A slot is known by its local date and its window, and each is used once: a machine that travels west does not get the same Friday window twice. An open window is judged again at once and may close.
- **WU-70.** *No catching up.* A window that passed while the machine was off, asleep, offline or unsure of the time is gone. Nothing runs late because of it. The next window is the next slot that starts after now, or one that is open now. When a slot passed and an update was eligible for the whole of it and nothing was started, the report names the latest such slot (`missed_window`), so the console can say that a window was missed.
- **WU-71.** Nothing installs outside a window, except what an operator asked for by name (WU-92). With no window set, nothing installs by policy. The agent reports the next slot, or that there is none. While the time is uncertain (PR-146), no window counts as open.

## 11. Restarts

- **WU-72.** *Only the service decides* (TM-54). A restart by OwnRMM comes from this section or from an operator's request (WU-93). No update, script result, notice process or message starts one.
- **WU-73.** *The promise.* A person who is signed in is never restarted by OwnRMM without the notice their policy promises: a notice that was shown in their session, for the whole of `notice_minutes` without a break, with the snoozes the policy gives. The one way to shorten it is that every signed-in session answers *Restart now* (WU-76). *Signed in* means any session with a user, whether active, locked or disconnected. "Shown" is what the process in that session said. A session's own user can make it lie, about their own session only.

  Two gaps remain, and the console's help names them. Windows can carry out a restart that it accepted long before (WU-82), and then somebody who signed in meanwhile had no notice from this rule. And a person who signs in between the last check and the call, which follow each other directly, cannot be seen.
- **WU-74.** *The three policies:*

  | `restart_policy` | When OwnRMM restarts | Snooze |
  | --- | --- | --- |
  | `suppress` | never by policy | none; no notice is shown |
  | `notify` | when the notice and its snoozes are over, at any time of day. With nobody signed in: only while a window is open | up to `snooze_limit` times |
  | `window_only` | only while a window is open, after the full notice to whoever is signed in | none |

  In `window_only`, a notice starts only while a window is open with at least `notice_minutes` and 5 minutes left. The server warns when a policy is saved whose windows are all shorter than that, because it would never restart a machine that somebody uses.

  *What may start a restart by policy* is one of two causes, both `ownrmm`: an outcome of OwnRMM's own that is `restart_pending`, or an eligible update that WU-41's fifth check stops. The second counts even when something else left the restart pending, because OwnRMM cannot go on without it. Every other need of the machine has the cause `other`. It is reported as `pending` and waits for a person.

  *A cause belongs to one boot.* The agent stores the identity of the boot (WU-114) with each cause. A cause from an earlier boot starts nothing, so a machine that its user has already restarted is not restarted again.

  *Once.* OwnRMM restarts at most once by policy for one update that is `restart_pending`. It restarts at most once by policy because of `RebootRequiredBeforeInstallation`, however many updates that stops, until the property has been read as false. If Windows still asks for a restart afterwards, the state is `pending` with `still_required`, and a person decides.
  *Once for both signs.* The warning `0x00240005` of a scan (WU-41, line 1) and `RebootRequiredBeforeInstallation` are one need and share one limit: after one restart by policy for either, there is no second until a search has ended without that warning and the property has been read as false. If Windows still asks after the restart, the state is `pending` with `still_required`. The property can be false while the warning stays, and two separate limits would then restart the machine again and again.
- **WU-75.** *States.* Each restart has an origin: the policy, or an operator (WU-93, cause `operator`).

  | State | Meaning | Leaves it |
  | --- | --- | --- |
  | `none` | no restart is needed | a need: to `pending` |
  | `pending` | a restart is needed, and nothing has been promised | somebody is signed in and a notice may start (below): to `noticing`. Nobody is signed in and WU-79 holds: to `restarting`. The need is gone: to `none` |
  | `noticing` | every signed-in person is being shown the notice, and time is counting | a snooze: to `snoozed`. The deadline, or *Restart now* from every session: to `restarting` if WU-79 holds, otherwise to `pending`. A failed notice, or the last person signs out: to `pending` |
  | `snoozed` | somebody asked for more time | the snooze ends: to `pending`, from which a new notice with its full time may start |
  | `restarting` | OwnRMM is asking Windows to restart, or Windows accepted | a check of WU-79 fails, or Windows refuses: to `pending`. 10 minutes without a shutdown: to `pending`, reported as `restart_not_observed` |

  *A notice may start* when WU-79 holds but for its notices, no snooze is running, and, with `away_sessions` at `wait`, nobody signed in is away (WU-77).

  *A boot* moves every state to `none`. Then WU-83 decides whether a need is left. *The need is gone* when no outcome of this boot is `restart_pending`, `ISystemInformation::RebootRequired` (S-41) is false, `RebootRequiredBeforeInstallation` is false, and no request of an operator is open.

  For a restart by policy, `suppress`, `observe`, `held` control, a policy that is gone and uncertain time return `noticing` and `snoozed` to `pending` at once, and the notices are withdrawn. `none` stays `none`. A snooze that was running is kept: no new notice starts before its end (WU-80).
- **WU-76.** *Several people.* Each signed-in session gets its own notice, and there is one deadline for all: `notice_minutes` after the last of them said *shown*. Whenever the deadline has to move, every notice is withdrawn and shown again with the full time, so no window ever shows a time that is not true. A snooze by one person snoozes for all, and counts once against the limit. *Restart now* by one person restarts at once only if every other signed-in session has also answered *Restart now*. Otherwise that answer is kept for as long as this notice is shown, and the notice goes on for the others. A snooze beats a *Restart now* that has not yet taken effect. Of two answers from one session, the first counts.
- **WU-77.** *Someone who is away.* A notice in a locked or disconnected session may not be seen.
  - With `away_sessions` at `wait`, no notice is shown to anybody while such a session exists. The state is `pending` with `session_away`. If a session is locked or disconnected during `noticing`, every notice is withdrawn and the state is `pending`; when everyone is back, everyone gets a new notice with its full time. So nobody's time runs out while the machine waits for somebody else. A machine on which one person always stays signed in and away is not restarted by policy, and the fleet's view of pending restarts says why.
  - With `after_notice`, a locked or disconnected session gets its notice like any other and its time counts, and unsaved work there can be lost.

  *Decided by the owner as Q-121.*
- **WU-78.** *People who come and go.* A person who signs in during `noticing` moves the deadline: everyone gets a new notice with the full time (WU-76). That holds each time, also for someone who signs out and in again. A user can put off a restart that way, as with WU-90, and it is shown. A session that ends during a notice is no longer waited for, and its notice has not failed. In `window_only`, a deadline that would fall after the window's end returns the state to `pending`.
- **WU-79.** *Checks immediately before a restart,* each read at that moment. For every restart:
  1. no WUA operation runs, by the worker's state and by `IsBusy`. An operator's restart may go on while the state is `stuck` (WU-29);
  2. no script job, policy write or agent update runs (WU-39);
  3. for each signed-in session, the notice now shown there ran its full time or was answered with *Restart now*;
  4. no wait before a retry is running (WU-82, WU-90).

  For a restart by policy, also: the verified policy still allows it; the mode is `enforce` and `control` is not held; the time is certain; the cause is of this boot and still there; no restart that Windows accepted in this boot is still open (WU-82); and, for `window_only` or with nobody signed in, a window is open. If one fails, nothing restarts and the state is `pending`.
- **WU-80.** *What is kept.* Before each change of state the agent writes the state, the cause, the boot, the snoozes used and the end of a snooze to its journal. The snoozes used and the end of a snooze belong to the need and not to the process or the boot. They are dropped when the need is gone and not before. So if the agent restarts, or the machine boots and a restart is still needed, the count goes on and no notice starts before the snooze ends. The end is kept as a server time (PR-53); without an estimate of it, the whole length of the snooze counts again from the start. A notice that was on the screen is gone, so `noticing` becomes `pending` and a new notice runs its full time.
- **WU-81.** *No catching up.* A deadline that passed while the machine slept, was off or could not tell the time is not acted on. The state is `pending`, and the promise starts again. The time of a notice is counted on a clock that stops while the machine sleeps (S-39), so a notice does not run out unseen in a closed laptop.
- **WU-82.** *The call,* in this order: the agent sends the report that says `restarting` (WU-98); it calls `Commit` if that is due; it makes every check of WU-79; and it calls `InitiateShutdownW` with nothing in between. Whatever takes time comes before the checks, so that somebody who signs in meanwhile is seen.

  The agent enables `SE_SHUTDOWN_NAME` and calls `InitiateShutdownW` with a grace period of 0, `SHUTDOWN_RESTART`, and the reason *operating system, security fix, planned*. A reason of zero is not used (S-26). `SHUTDOWN_FORCE_OTHERS` is added only when somebody is signed in, because the call otherwise fails (S-26), and WU-73 has been kept. `SHUTDOWN_INSTALL_UPDATES` is never set: it would install updates that nobody approved.
  - *`Commit`.* If OwnRMM installed anything since the last boot, it calls `IUpdateInstaller4::Commit(0)` on the worker's thread. Microsoft requires that for a feature update, calls it safe for the others, and warns against calling it twice (S-7). So the journal records the call before it is made, and there is one in each boot, also when the restart after it is refused. Once it was called, no install starts before the next boot. If it has not returned after 10 minutes, the worker is `stuck` and the restart is given up. While the worker is `stuck` it is not called at all, and an operator's restart goes on without it.
  - *Refused.* If the call returns an error, including `ERROR_NOT_READY` with nobody signed in, the state is `pending` with `restart_refused`. It is tried again after the times of WU-90, with a new notice.
  - *Accepted and not seen.* A successful return does not mean that the machine will restart, and the shutdown can come long after the call (S-26). It cannot be taken back, because `AbortSystemShutdownW` works only during a grace period (S-42). So after `restart_not_observed` OwnRMM starts no notice and no restart by policy again in that boot. Only an operator can. Until the next boot, anybody who signs in is shown a notice without buttons that says that Windows may restart at any moment.
- **WU-83.** *After the restart* the agent turns each `restart_pending` outcome of an earlier boot into `installed_unverified`, scans, verifies them (WU-34) and only then starts anything new. Until that scan the device is `unverified` and not waiting for a restart. If scans fail, it stays so, and nothing restarts because of it.

## 12. The notice

- **WU-84.** *What it is.* The notice is `ownrmm-agent` itself in **notice mode** (D-2), one process in each signed-in session, running as that session's user. It shows the text, the time that is left and the buttons *Snooze* (while the policy gives one) and *Restart now*. It holds no key, reads no file of the agent, opens no network connection, listens on nothing, and can only report which button was pressed.
- **WU-85.** *How it starts.* The service, for each session:
  1. lists the sessions and keeps those with a user (`WTSEnumerateSessionsW`);
  2. takes the user's token (`WTSQueryUserToken`, S-29), checks that it belongs to that session and is not `SYSTEM`, builds the user's own environment (`CreateEnvironmentBlock`, S-30, inheriting nothing) and closes the token as soon as the process exists;
  3. calls `CreateProcessAsUserW` with the full path of its own program, handle inheritance **off**, the desktop `winsta0\default`, the system directory as working directory, no console window, `CREATE_UNICODE_ENVIRONMENT` for the block of step 2 (S-27), and suspended;
  4. puts the process in a job object that allows one process and ends it when the service's handle closes, so that a notice cannot start a child or outlive the service;
  5. creates an anonymous pipe whose handles cannot be inherited, and duplicates only its write end into the process with `DuplicateHandle` (S-31, S-32), with write access and nothing more;
  6. closes its own copy of the write end, resumes the process, and tells it the handle's value (WU-86).

  Windows does not let a handle be inherited across sessions (S-27), so nothing relies on that. If any step fails, the process is ended, all handles are closed, and the session has no notice (WU-90).
- **WU-86.** *What the process is given.* Its command line is `notice` followed by one argument: base64url of a JSON object of at most 4 KiB with the version 1, a random `notice_id` of 16 bytes, the message, the seconds left, the snooze minutes (0 when none is left) and the kind of restart. That alphabet needs no quoting, and none of it is secret: the user is meant to read it.

  The handle's value cannot be there, because it does not exist until the process does. The service passes it as the description of the process's main thread (`SetThreadDescription`, S-28), in the form `ownrmm-notice:<16 hexadecimal digits>`. Rust's own start-up code names the main thread `main` before the program's first line runs, so a description set only while the process is suspended is lost. The service therefore sets it after it resumes the process, and again every 100 ms until the process says *shown* or its 30 seconds are over. The process reads the description of its main thread every 50 ms until it has that form, uses the first value it reads, and gives up after 10 seconds. Neither side has to know when the other is ready. Section 16, item 7 proves this in the lab before `P3.2c` relies on it. There is no named pipe, no port and no second executable.

  The process counts the time down from its own start. At zero it says that the machine is about to restart, and stays until the service ends it.
- **WU-87.** *What it may say.* A message is exactly 24 bytes: the four bytes `ONRN`, the version 1, a kind, two zero bytes, and the 16 bytes of `notice_id`. The kinds are 1 *shown*, 2 *snooze* and 3 *restart now*. The first message must be *shown*, within 30 seconds of the start. There is no length, no text and no other kind.
- **WU-88.** *How it is read.* One thread of the service, never its loop, looks at every open pipe every 200 ms with `PeekNamedPipe`, which also takes the read end of an anonymous pipe (S-43), and reads only bytes that are already there, into a buffer of fixed size. No other thread touches these handles. The service can therefore close a pipe at any moment, also when another process of that user has copied the write end and keeps it open: no read hangs, and no thread or pipe is left behind by a retry. It accepts at most 8 messages from one process. Any other byte, version or kind, a wrong `notice_id`, a part of a message at the end, or a ninth message is **malformed**. The service then ends that process, and the session's notice has failed.
- **WU-89.** *What an answer can do.* A valid *snooze* or *restart now* changes the state of WU-75 and nothing else. No message can start a program, name a file, change a policy or shorten anyone else's notice. An answer counts only for the notice it names, while that notice is on the screen: one that arrives after the notice was withdrawn, or names an earlier one, is dropped. A *snooze* when none is left is dropped.
- **WU-90.** *A lost notice defers.* The notice of a session has failed when it could not be started, did not say *shown* in time, sent something malformed, or ended before the deadline without an answer while its session went on. The promise of WU-73 is then not kept, so nothing restarts: the state is `pending`, and `notice_failed` is reported. The agent tries again after 15 minutes, then after twice as long each time, up to 4 hours. A user who keeps closing the notice can therefore put off a restart. The fleet's view of pending restarts (WU-110) and AL-15 show it.
- **WU-91.** *Withdrawing.* When the state leaves `noticing`, the service ends every notice process and closes its pipes. It learns of sessions from the service control manager's session events, and lists them again every 30 seconds in case an event is lost.

## 13. What an operator does

- **WU-92.** *Install now.* An operator can ask for named identities, at most 64, to be installed on one device outside a window. The request is a job: it has an author, expires after at most 24 hours, starts at most once and needs a start grant (PR-147). It stands in for the window and for lines 7 to 12 of WU-63. It does not override lines 1 to 6 (WU-2, an unknown classification, a hold, a decline), `observe` or a held `control`, a need for attention, or any other check of WU-41. A `repeated_failure` alone does not stop it. It allows an install and never a restart. The job's result gives for each identity its `outcome_id`, or why nothing was tried. An identity that the newest scan does not offer, because its revision changed for example, is `not_offered`, and no other revision takes its place.
- **WU-93.** *Restart.* An operator can ask for one device to be restarted. The request is a job like that of WU-92, and it works under `suppress` too, because a person decided it. It needs no window and no certain time after its start grant. It never skips the notice: signed-in people get `notice_minutes` and their snoozes, as under `notify`. The operator chooses `away_sessions` for this one request. It is `wait` unless they say otherwise, and the console shows how many people are signed in or away. With `observe` or a held `control` by another manager the agent refuses it with the reason, because something else owns restarts there. `wua_stuck` does not refuse it. If the policy's `notice_minutes` or any snooze setting is unknown to the agent (WU-54), it refuses the job with `unknown_setting`, because it cannot tell what was promised.

  The expiry limits only the start. The job then runs until the machine has booted again, which is its success, or until 24 hours have passed, when it fails as `restart_not_done` and the operator's origin is dropped. A boot that somebody else caused in that time is a success too.
- **WU-94.** *Who.* Approving, holding, declining, withdrawing a decision, recording an exception (WU-107) and WU-92 are the row "Approve, decline or hold an update". WU-93 is "Request a reboot". Changing this family's settings is "Create, edit or assign a policy". A decision at the `global` level is a `super_admin`'s. A foreign tenant's device, update history or decision is `404` (TM-24). *The owner decided as Q-122 that an exception uses the approval row.*
- **WU-95.** *Preview, then commit.* Before a decision is saved, the server shows what it would change: how many devices, in which rings, and which updates would become eligible or stop being so. The preview names the tenant's `policy_revision` and the version of the family's global policy, `base_tenant_revision` and `base_global_version` (MT-117), because either can change the answer. The commit sends both back, and the server refuses with `409` if one has moved, so that the operator looks at a fresh preview. The commit takes the locks of MT-95, writes the decision and its audit entry, and raises `policy_revision`, in one transaction.

  A decision at the `global` level belongs to no tenant. Its preview counts devices over all tenants and names the global version alone, and its commit raises that version.
- **WU-96.** *Audit.* Every action of this section writes one audit entry in the same transaction, with the actor, the key, the level and target, the reason, and the value before and after (MT-72). A decision that widens or narrows what an outer level set says so in its entry.
- **WU-97.** *Bounds.* A tenant has at most 2,000 decisions and a device's compiled policy at most 512. A change that would pass either is refused when it is saved. A decision at the `global` level cannot be checked against every tenant then, and MT-55 says what happens: a device whose limit it would pass keeps the policy it has, and the server raises an alert. A decision made at the wrong level is removed or replaced, never edited in place, so its history stays whole.

## 14. What the agent reports

- **WU-98.** *One report.* The agent sends `patch.report` (PR-192) after every scan attempt, every change of an outcome, every change of the restart state, and every change of policy, `manager` or source. It sends at most one a minute, and the newest state replaces what was not yet sent. A report that says `restarting` does not wait: it is sent before the call of WU-82, which waits for it for at most 5 seconds. It carries the latest attempt, the snapshot (at most 128 updates; one that is cut is incomplete, WU-22), the outcomes the server has not confirmed (the 64 oldest first, the rest in the next reports), the restart state and the next window. A report is a statement of the device about itself (DF-58).

  Between scans the agent looks at `manager`, the source and the need for a restart, at its start and then every 15 minutes, on the worker's thread and only while no operation runs. A look that differs from the last report makes a new one. It is no scan: it changes neither the attempt nor the snapshot, each of which keeps the source it came from. The report's own `source` is what the last look or scan found. The need for a restart is `ISystemInformation::RebootRequired` (S-41).

  *`control` when nothing is enforced.* It is `observe`, whatever `manager` says. Two reasons are reported as `held` in either mode, because the agent then cannot even scan: `wua_stuck` (WU-29), and `wua_unavailable`, when the last attempt failed because the interface is not there (`0x80040154`) or the update service is disabled (`0x80070422`). An agent on a system without this interface at all sends no report.

  *Before `P3.1c`* the agent has no outcomes and never restarts anything. `outcomes` is empty, `automatic_updates` is `left`, `policy_sha256` is absent, and a restart that is needed is `pending` with the cause `other`, since the moment the agent first saw it. `attention` is reported from the start.
- **WU-116.** *What the agent keeps, and how a report gets there.* The latest report, whether the server confirmed it, the next sequence and the evidence of WU-48 are one record, written atomically before the report is sent. A new report is made only when something changed and gets a new identifier and the next sequence; it replaces one that was not confirmed. A report that is sent again is the same, byte for byte. It is sent again on every new connection, and after 30 seconds without an answer, until the server confirms it. A record that is missing or fails its check is lost as a whole: the agent starts again at sequence 1, the server answers `stale`, and the agent sends its present state under the next free sequence, without a new scan. When the device is enrolled anew or its identity is reset, the record is erased, so that nothing of one tenant reaches another. A moment in the record is never converted to another clock later, because the server would take an old snapshot for a new one (MT-158, item 2).
- **WU-99.** *Quiet during planned maintenance (AL-21).* The server holds back the notification of a `device_offline` incident, for one device, only while all of these are true:
  - the policy that the server last sent it says `enforce` and a `restart_policy` other than `suppress`, or an operator's restart of it is running;
  - its last report says that it is `restarting` or has a `restart_pending` outcome;
  - the present time is in the window which that report named, or within 30 minutes of the server's receipt of a `restarting` report.

  A device reports its own window, and a stolen or compromised one could name a window of years. So a reported window counts only if its length is that of a window in the policy that the server sent. That makes it at most 24 hours, and a device that is offline cannot name another. The incident and every event are recorded as always. At the end of that time a device that is still offline is notified at once, as a device that has just reached its threshold. Nothing else is held back: a Defender, administrator, disk or remote-access alert is delivered as at any other time.

## 15. What the server may claim

- **WU-100.** *Evidence.* For each device and identity the server keeps: when it was first and last offered, its release evidence with the kind, each attempt with its result, and the time it was verified. It also keeps the decisions and exceptions that applied, with author and reason. A row is never rewritten to say something better. What is unknown is stored as unknown.
- **WU-101.** *Servicing.* Whether Microsoft still services a release comes from a table in this repository. Each row has the product, the edition group, the version or build, the last day of updates, the page's address and the day it was read. A release is serviced through the end of that day in Pacific Time, as Microsoft's lifecycle pages state it (S-24). An edition is matched exactly: LTSC, IoT LTSC, Enterprise, Education, Home, Pro and Server have different dates (S-34, S-35, S-38). A release that no row matches has *unknown servicing*. It is never assumed to be serviced.
- **WU-102.** *ESU.* Windows 10 22H2 after 2025-10-14 is out of servicing unless ESU covers it. It is labelled **ESU-covered** only when the device reports an activated licence whose year is the current ESU year (IN-11). The program is yearly, starts in November 2025 and lasts at most three years (S-36). LTSC releases have their own dates and are not covered by it (S-37). A year whose dates are not in the table, or a licence that is unknown, expired or for another year, is not coverage. No scan result, empty or not, is evidence of coverage. IN-11 reads the licences of the commercial program only. A machine that a consumer enrolment or a cloud service covers therefore reads as out of servicing, and the console says so beside the label.
- **WU-103.** *In scope.* The compliance of a device counts software updates that are not optional and not a beta, and that have a severity or one of the classifications `critical_updates`, `security_updates`, `update_rollups`, `updates`, `service_packs` or `unknown`. An unknown one counts because it could be any of the others. A feature update, which is one with the classification `upgrades` (WU-8), does not count. The policy does not change this. An update that the policy excludes, holds or declines is still missing, and is shown with the reason.
- **WU-112.** *Missing.* An in-scope update is **missing** on a device from the first time the device was offered it until one of these:
  1. the update, a later revision of it, or an update that supersedes it directly or through others is `verified` there, or its own outcome is `superseded`;
  2. it is no longer offered; a complete snapshot from `windows_update` or `microsoft_update` offers no in-scope update at all; the same report says that no restart is needed, and not that it is unknown; and `manager` is `none` or `source_only`. It is then closed as `no_longer_offered`: Microsoft withdrew it, or it no longer applies;
  3. it is no longer offered, and an operator closes it with a reason, as `closed_by_operator`. This is the only way for an update that a WSUS server withdrew. It is an exception (WU-107) and follows the same permission and audit.

  Whatever happened before, an in-scope update that the current snapshot offers is missing. If the user uninstalled it or the machine was rolled back, its row opens again.

  The first line cannot close the cumulative update of Windows, because its successor does not name it (WU-51). The second line closes it when the machine is up to date, as `no_longer_offered`, and WU-106 then says `missed` if its target had passed. `P3.3a` decides whether the server may join the monthly updates of one Windows version in another way; until then nothing is called installed on such a guess.

  That an update is no longer offered is not enough. A monthly update vanishes when the next one appears, and a machine that installs nothing would otherwise start again at zero each month. It keeps its own release date while it is missing, and one install of a successor closes both.
- **WU-104.** *One state for each device,* the first that applies. Every device has exactly one, so the states add up to the devices in scope.

  | # | State | When |
  | --- | --- | --- |
  | 1 | `out_of_servicing` | WU-101 and WU-102 say so |
  | 2 | `never_scanned` | the server has no snapshot |
  | 3 | `stale` | the snapshot is not current (WU-25) |
  | 4 | `unverified` | the snapshot is incomplete; or servicing is unknown; or nothing is missing and its source is `wsus`, `other` or `unknown`, or its `manager` is `elsewhere` or `unknown`, because such a source or a deferral proves only what was offered (WU-23); or an in-scope update has an outcome of `unknown`, `installed_unverified` or `unresolved`; or one is missing and has no release evidence of either kind (WU-48), or an unknown classification |
  | 5 | `behind` | an in-scope update is missing (WU-112) past its target. For this state alone, an update without a target has 30 days, and one with no release date counts from `server_deployed`, which can only be later than the release |
  | 6 | `restart_pending` | an in-scope update waits for a restart, or the last report says that one is needed |
  | 7 | `waiting` | an in-scope update is missing and inside its target |
  | 8 | `current` | none is missing |

  A snapshot whose only reason for being incomplete is `restart` (WU-22) does not count as incomplete in line 4 if the report says that a restart is needed. Without this, no machine that waits for a restart would ever be `restart_pending`. A report that says `unknown` about the restart is `unverified`.

  Only `current` is shown as fully patched. A device behind WSUS is therefore never `current`; the console says "nothing missing that its server offers". An `out_of_servicing` device never is, and ESU coverage is shown beside `current` and not hidden in it. A failed attempt changes the shown attempt and its reason and never the state, except that time goes on and a snapshot grows stale.
- **WU-105.** *Latency.* For a device and an in-scope `UpdateID`, latency runs from its release to its verified install. The release is the `microsoft_dated` time, or else the earliest `published` time of any of its revisions that the device reported. A later revision never restarts it. `server_deployed` is not a release (WU-48). If the update was superseded, the install of the update that superseded it ends the latency. The time of the install is the observation time of the scan that verified it. Days are shown rounded up.
- **WU-106.** *Targets.* A tenant sets a target in days, 1 to 365, for each severity. The built-in targets are 14 for critical and 30 for important, and none for moderate, low and not rated. One kind of update without a severity does have a target: with the classification `security_updates` or `critical_updates` it takes the tenant's target for critical, and is still shown as "not rated" (WU-9). The monthly cumulative update of Windows is one of these (section 16, item 10). *Decided by the owner as Q-125.* An update meets its target if it was verified at or before release plus target × 86,400,000 ms. Over the updates released in the 365 days before the report:
  - `met`: verified in time;
  - `missed`: verified late, or still missing after the target;
  - `not_due`: still missing, inside the target;
  - `outside`: no release date, no target, released before the device was enrolled, or closed as `no_longer_offered` or `closed_by_operator` before its target (WU-112). One that was closed after its target is `missed`.

  "Still missing" is WU-112's word, so an update that vanished from the offer while it was not installed is still judged against its own date.

  The share is `met / (met + missed)`. `not_due` and `outside` are counted and shown beside it and are not part of it. With nothing to divide by, the share is "no data" and never 100%.
- **WU-107.** *Exceptions.* An exception says why an update was late or absent. It has a device, site or tenant, a key, a reason, an author and a time. A hold and a decline are exceptions by themselves. An exception never turns `missed` into `met` and never leaves the share. The report shows how many of the missed have one, and lists each with who recorded it and why.
- **WU-108.** *Kept for* 400 days: attempts, outcomes, first and last offers and exceptions, so that a full rolling year is always there. The row of an update that is still missing is kept until it closes. Purging follows MT-111's pattern (TM-35).
- **WU-109.** *Exports.* An export is one read of the database at one moment (`REPEATABLE READ`), so a change during it cannot make its parts disagree. It states the time, the scope, the policy versions in force and WU-104's totals, which are those the dashboard shows for the same moment. The server checks the permission again before it sends the first byte.
  - *CSV:* every field is quoted. In text from an endpoint or an operator, line breaks and other control characters become a space, and a field whose first character after any white space is `=`, `+`, `-` or `@` gets an apostrophe in front (TM-36). One device or update is always one line.
  - *PDF:* it is made by the server with fonts inside it. It holds no link, script, form, attachment or reference to anything outside it.
  - An export has at most 100,000 rows as CSV and 5,000 as PDF. One that would pass its limit is refused with the count, and never cut short. `P3.3c` measures both limits.
- **WU-110.** *Pending restarts.* The fleet view lists every device whose heartbeat or patch report says that a restart is pending, since when, why, whether OwnRMM or something else caused it, the policy, the state of WU-75 with its `problem`, and the snoozes used.
- **WU-111.** *Shown for each device:* the last complete scan, the latest attempt with its reason, the effective ring, the source, `manager`, the next window if there is one, the last one that was missed, the state, and each missing update with its decision and what caused it (WU-64).

## 16. What Microsoft's documentation does not settle

Each item is something the pages read on 2026-12-22 leave open. The step named finds it out on Windows 10, Windows 11 and Windows Server lab machines, writes the result here with the date, and only then writes the code that depends on it. Until then the rule named is the cautious reading.

`P3.1b` answered items 2, 3, 4, 10, 13, 14 and 16 on 2026-12-22. It asked as `SYSTEM`, on Windows 10 Pro 22H2 (19045.6456, with a restart pending), Windows 10 IoT Enterprise LTSC 21H2 (19044.7943), Windows 11 Pro 26H2 (26300.10253), Windows 11 IoT Enterprise LTSC 24H2 (26100.10253) and Windows Server 2019 (17763.9625). Test policies were set on disposable machines only, by hand and not by the agent.

1. **Does Windows restart by itself after an install through this interface?** S-14 says that its own orchestrator restarts "in most cases". It is not said whether `AUOptions` 2 stops that for an update the agent installed. If it does not, WU-16 needs another value and the rule changes first. Until it is proved, WU-73 is a promise about OwnRMM's own restarts only, and the console must say so. (`P3.1c`, `P3.2d`)
2. **Which source answered** when a scan-source policy (S-15) sends different kinds of update to different places. *Answered.* A search result does not say, and one search asks all of them. A WSUS server appears as a managed service, `3da21691-e39d-4da6-8a4b-b43877bcb1b7`, which is the default of Automatic Updates. With a scan-source policy that service stays registered and Windows Update is the default instead, and a WSUS server that did not answer still showed as a warning, even with all four kinds set to Windows Update. Those are the signs WU-13 uses. A policy that was only just written has no effect until Windows reads it. (`P3.1b`)
3. **The category of a feature update,** and whether any security update carries more than one classification. *Answered in part.* Windows itself lists a classification `Upgrades`, `3689bdc8-b205-4af4-8d4a-a63924c5e9d5`, among the root categories of a search, and a new WSUS server lists the same name and identifier once it has fetched Microsoft's categories. No lab machine was offered a feature update, also not with a policy that asked for Windows 11 25H2, so none was seen carrying it. One that carries something else is `unknown`, which installs nothing and reads as `unverified`. Every one of the 41 updates seen had exactly one classification. The first machine that is offered a feature update confirms the identifier (`P7.4` at the latest). (`P3.1b`)
4. **Does `LastDeploymentChangeTime` change with a revision,** and how fine is it? *Answered in part.* It is a whole day, 00:00 UTC, for every update seen. It belongs to a deployment and not to a revision: one identity and revision came back with five different days (WU-115). No update was on offer in two revisions, so whether a new revision moves it was not seen. WU-48 does not depend on it, because each revision has its own evidence. `P3.2a` looks again when a lab machine is offered a second revision. (`P3.1b`, `P3.2a`)
5. **What does a search for one identity return** once that revision is installed, replaced or withdrawn? WU-34 treats nothing as `unresolved`. (`P3.1c`)
6. **Does an install go on when the process that asked for it dies,** and does `IsBusy` then say so? (`P3.1c`)
7. **The handoff of WU-86:** whether the service can set the description of a thread in another session, whether the process reads the same value back, and whether a pipe handle duplicated with write access alone can be written and not read. If any of the three fails, `P3.2c` stops and this section changes first. (`P3.2c`)
8. **Whether `WTSINFOEX` tells locked from unlocked reliably** (S-33) on each version, with fast user switching and over Remote Desktop. An unknown state counts as locked. (`P3.2c`)
9. **Whether a cumulative update needs `IUpdateInstaller4::Commit`** before the restart. The page requires it for a feature update. (`P3.1c`)
10. **Whether cumulative updates carry `MsrcSeverity`.** *Answered: those of Windows do not.* The cumulative update of Windows had none on all five machines. The .NET updates for Windows 10 and Server had `Important`, those for Windows 11 had none, and an ESU preparation package had `Critical`. By severity alone the most important update of each month would have no target, so the owner decided that it takes the one for critical (WU-106, Q-125). (`P3.1b`, `P3.3`)
11. **The day on which each ESU year ends.** The pages give the start and the longest duration. (`P3.3a`)
12. **Whether the connection's cost can be read as `SYSTEM`** with nobody signed in. Unknown counts as metered. (`P3.1c`)
13. **Where an MDM service's update values and the Configuration Manager client show themselves** to a program. *Answered for MDM, by its own Windows interface.* Policies written through the MDM bridge (`MDM_Policy_Config01_Update02`) appeared where WU-14 says, with `_ProviderSet`, and lost that mark when they were removed. `IsDeviceRegisteredWithManagement` answered *no* on all five machines, Server 2019 included, though its page names no server. A real enrolment was not tested, because it needs an outside service. The Configuration Manager client was not tested either. (`P3.1b`)
14. **What a search returns once a successor is published,** now that potentially superseded updates cannot be asked for (WU-51), and whether `SupersededUpdateIDs` then names the predecessor. *Answered.* Only the successor. It names the predecessor for Defender definitions, .NET updates and the removal tool, and never for the cumulative update of Windows. WU-51 and WU-112 say what follows. (`P3.1b`)
15. **What `InitiateShutdownW` answers with nobody signed in** and fast user switching on. S-26 names `ERROR_NOT_READY`. (`P3.2d`)
16. **What a search returns while somebody has paused updates in Settings.** Raised by the third reading. *Answered.* It ends with code 2 and no warning of its own, and the cumulative update of Windows is simply missing. On Windows 10 Pro 22H2 the update that was offered before and after was gone while `PauseQualityUpdatesStartTime` and `PauseQualityUpdatesEndTime`, which Settings writes together, were set and the end lay in the future. The end alone, the other pause values alone and a pause that had ended changed nothing. The agent goes by the end alone, which is the careful side. Without the reason `paused` (WU-22) such a machine would read as `current`. (`P3.1b`)

## 17. Which rule serves which step

Every criterion of `P3.1b` to `P3.3c`, and the rules it is built from. A step that finds no rule for something it must do fixes this document first.

| Step | Criterion | Rules |
| --- | --- | --- |
| `P3.1b` | KB, title, categories, severity, size, state, restart pending | WU-5 to WU-11, WU-115, WU-98, PR-192, MT-158 |
| `P3.1b` | source reported, WSUS and Group Policy never fought, source never changed | WU-12 to WU-17 |
| `P3.1b` | when it scans, on its own thread and inside a limit | WU-18, WU-19, WU-26 to WU-29, WU-116 |
| `P3.1b` | offline, WSUS unavailable, externally managed, empty scan, changed revision | WU-24, WU-14, WU-15, WU-23, WU-6 |
| `P3.1b` | last successful scan kept apart from a failed attempt | WU-20 to WU-22, WU-25, WU-37 |
| `P3.1c` | own COM thread, time limits, cancellation, loop never blocked | WU-26 to WU-29 |
| `P3.1c` | result of each item, partial success, late callback | WU-30, WU-32, WU-33 |
| `P3.1c` | busy WUA, pending restart, licence terms, attention, low disk, metered | WU-41 to WU-45 |
| `P3.1c` | intent stored first; no two operations that change the machine | WU-38 to WU-40, WU-114 |
| `P3.1c` | scan before any retry after an uncertain end | WU-28, WU-31, WU-34, WU-36 |
| `P3.1` | lab: Windows 10, 11 and Server, a failed install, a restart in the middle of one | WU-31, WU-33, WU-34, WU-83, section 16 |
| `P3.1` | each revision compared with what is installed after the restart; a batch closes nothing; unresolved kept apart | WU-32 to WU-35, WU-83 |
| `P3.2a` | rings, classifications, approve, decline, hold at any level | WU-52 to WU-63, WU-113, PR-194 |
| `P3.2a` | missing evidence, hold against approval, supersedence | WU-48 to WU-51, WU-63 |
| `P3.2a` | windows over midnight, skipped and repeated times, change of zone, resume | WU-65 to WU-71 |
| `P3.2a` | overrides in the audit log | WU-96 |
| `P3.2b` | the permission row of each action, foreign device, concurrent change needs a fresh preview | WU-58, WU-94, WU-95, WU-97 |
| `P3.2c` | the notice process, its handle, its messages, its failures | WU-84 to WU-91 |
| `P3.2d` | the three policies, offline, uncertain time, rechecks, snoozes over a restart, several users, lost notice, no catching up | WU-46, WU-57, WU-72 to WU-83, WU-114 |
| `P3.2` | in each ring a normal and an offline install, from the notice to `verified`; `suppress` never restarts | WU-41, WU-56, WU-57, WU-72 to WU-83 |
| `P3.2` | planned maintenance silences only the expected availability notification | WU-99 |
| `P3.3a` | dated servicing sources, a rolling year of evidence, unknown dates visible | WU-100 to WU-102, WU-107, WU-108 |
| `P3.3b` | dashboard, pending restarts, history; a failed scan turns nothing green | WU-104, WU-110, WU-111 |
| `P3.3c` | CSV and PDF, one frozen scope, formulas, no outside resource | WU-109 |
| `P3.3` | last good scan, latest attempt, ring, next window, a missed window | WU-21, WU-70, WU-111 |
| `P3.3` | one total, stale and unknown apart, out of servicing, ESU, latency, targets, exceptions | WU-101 to WU-107, WU-112 |

## 18. Tests

A test names its rule (`wu_33_...`). Those of `P3.1a` are in `crates/ownrmm-proto/tests/patch.rs`. The rest are written by the step that builds the rule, and these cases must be among them:

1. **Asynchronous work** (`P3.1a` for the state machine, `P3.1c` for the worker): completion at the limit and one millisecond before it; a cancellation that is honoured and one that is not; a completion that arrives while `stuck`; a completion with an old number; a second start while one runs; a scan in `rescan_required` that is incomplete; a process that starts with a clean journal.
2. **Partial results** (`P3.1a`): the operation succeeded and one item failed; the operation failed and one item succeeded; an item without a result; `orcSucceededWithErrors` for an item; a result number that does not exist; a restart required by the operation only.
3. **Evidence** (`P3.2a`): none; from WSUS; a day ahead; a second value for the same revision; a new revision during the wait; equality with the end of the wait.
4. **Decisions** (`P3.2a`): each line of WU-63; two keys that match one update and disagree, at every pair of levels; an approval by KB and then a new revision; a locked hold above a device's approval.
5. **Windows** (`P3.2a`): both changes of clock in a zone north and one south of the equator; a window over midnight on the night of a change; 24 hours; two overlapping; a machine that moves west and east; one that wakes in and after a window.
6. **Restarts** (`P3.2c`, `P3.2d`): two users of whom one snoozes and one restarts now; a locked session under both values of `away_sessions`; a user who arrives one second before the deadline; a policy that becomes `suppress` one second before it; sleep across a deadline; the agent killed in each state; a window that ends during a notice; a user who restarts the machine by hand, after which scans fail; one person away for two days while another works; everyone answering *Restart now*; a refused shutdown and one that never comes; an operator's restart under `suppress`, while `stuck`, after a restart that never came, and with a notice setting the agent does not know; one person who answers *Restart now* and another who lets the time run out; somebody who signs in while `Commit` runs; a clock corrected by a day; five updates stopped by one foreign restart; a refusal with nobody signed in.
7. **The notice's pipe** (`P3.2c`): each malformed message of WU-88; an answer after withdrawal; a process that never speaks, one that floods and one that is ended by its user; another process of that user that keeps a copy of the write end, over ten retries.
8. **Claims** (`P3.3`): each state of WU-104 alone and each neighbouring pair together; a failed scan after a good one; one missed target with one exception; an unknown release date; an unknown edition; ESU of last year; a machine that installs nothing for three monthly releases; an update that is withdrawn; a WSUS server that offers nothing, and one that withdraws an update; a new revision that is installed in time; an update installed in Settings that waits for a restart; one that is uninstalled after it was verified.

## 19. Sources

Read on 2026-12-22. The date is the one the page carries. Unless a full address is given, a path continues `https://learn.microsoft.com/en-us/windows/`, and `wuapi/` stands for `win32/api/wuapi/`.

| | Page | Its date | Address |
| --- | --- | --- | --- |
| S-1 | Guidelines for asynchronous WUA operations | 2018-05-31 | `win32/wua_sdk/guidelines-for-asynchronous-wua-operations` |
| S-2 | IUpdateInstallationResult | 2018-12-05 | `wuapi/nn-wuapi-iupdateinstallationresult` |
| S-3 | ISearchJob::RequestAbort | 2018-12-05 | `wuapi/nf-wuapi-isearchjob-requestabort` |
| S-4 | ISearchJob::CleanUp | 2018-12-05 | `wuapi/nf-wuapi-isearchjob-cleanup` |
| S-5 | ISearchResult::Warnings | 2018-12-05 | `wuapi/nf-wuapi-isearchresult-get_warnings` |
| S-6 | OperationResultCode | 2018-12-05 | `wuapi/ne-wuapi-operationresultcode` |
| S-7 | IUpdateInstaller4::Commit | 2018-12-05 | `wuapi/nf-wuapi-iupdateinstaller4-commit` |
| S-8 | IUpdateSearcher::Search (criteria) | 2018-12-05 | `wuapi/nf-wuapi-iupdatesearcher-search` |
| S-9 | IUpdateIdentity::UpdateID | 2018-12-05 | `wuapi/nf-wuapi-iupdateidentity-get_updateid` |
| S-10 | IUpdate::KBArticleIDs | 2018-12-05 | `wuapi/nf-wuapi-iupdate-get_kbarticleids` |
| S-11 | Classification GUIDs | 2016-10-19 | `https://learn.microsoft.com/en-us/previous-versions/windows/desktop/ff357803(v=vs.85)` |
| S-12 | IUpdate::MsrcSeverity | 2018-12-05 | `wuapi/nf-wuapi-iupdate-get_msrcseverity` |
| S-13 | ServerSelection | 2017-10-18 | `https://learn.microsoft.com/en-us/previous-versions/windows/desktop/aa387280(v=vs.85)` |
| S-14 | How Windows Update works | 2026-03-28 | `deployment/update/how-windows-update-works` |
| S-15 | Use Windows Update client policies and WSUS together | 2025-04-01 | `deployment/update/wufb-wsus` |
| S-16 | Manage additional Windows Update settings | 2026-02-11 | `deployment/update/waas-wu-settings` |
| S-17 | WUA API and the Settings app | 2018-05-31 | `win32/wua_sdk/portal-client` |
| S-18 | InstallationImpact | 2018-12-05 | `wuapi/ne-wuapi-installationimpact` |
| S-19 | IUpdateInstaller::IsBusy | 2018-12-05 | `wuapi/nf-wuapi-iupdateinstaller-get_isbusy` |
| S-20 | NLM_CONNECTION_COST | 2018-12-05 | `win32/api/netlistmgr/ne-netlistmgr-nlm_connection_cost` |
| S-21 | IUpdate::LastDeploymentChangeTime | 2018-12-05 | `wuapi/nf-wuapi-iupdate-get_lastdeploymentchangetime` |
| S-22 | IUpdate::SupersededUpdateIDs | 2018-12-05 | `wuapi/nf-wuapi-iupdate-get_supersededupdateids` |
| S-23 | IUpdateSearcher::IncludePotentiallySupersededUpdates | 2018-12-05 | `wuapi/nf-wuapi-iupdatesearcher-get_includepotentiallysupersededupdates` |
| S-24 | Lifecycle: Windows 10 Home and Pro | 2024-09-17 | `https://learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro` |
| S-25 | TzSpecificLocalTimeToSystemTimeEx | 2025-12-16 | `win32/api/timezoneapi/nf-timezoneapi-tzspecificlocaltimetosystemtimeex` |
| S-26 | InitiateShutdownW | 2018-12-05 | `win32/api/winreg/nf-winreg-initiateshutdownw` |
| S-27 | CreateProcessAsUserW | 2018-12-05 | `win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw` |
| S-28 | SetThreadDescription | 2018-12-05 | `win32/api/processthreadsapi/nf-processthreadsapi-setthreaddescription` |
| S-29 | WTSQueryUserToken | 2018-12-05 | `win32/api/wtsapi32/nf-wtsapi32-wtsqueryusertoken` |
| S-30 | CreateEnvironmentBlock | 2018-12-05 | `win32/api/userenv/nf-userenv-createenvironmentblock` |
| S-31 | DuplicateHandle | 2018-12-05 | `win32/api/handleapi/nf-handleapi-duplicatehandle` |
| S-32 | CreatePipe | 2018-12-05 | `win32/api/namedpipeapi/nf-namedpipeapi-createpipe` |
| S-33 | WTSINFOEX_LEVEL1_W | 2018-12-05 | `win32/api/wtsapi32/ns-wtsapi32-wtsinfoex_level1_w` |
| S-34 | Windows 10 release information | 2026-12-11 | `release-health/release-information` |
| S-35 | Supported versions of Windows client | 2026-09-29 | `release-health/supported-versions-windows-client` |
| S-36 | Extended Security Updates for Windows 10 | 2026-11-10 | `whats-new/extended-security-updates` |
| S-37 | Enable Extended Security Updates | 2026-04-21 | `whats-new/enable-extended-security-updates` |
| S-38 | Windows Server release information | 2026-12-11 | `release-health/windows-server-release-info` |
| S-39 | QueryUnbiasedInterruptTime | 2024-09-26 | `win32/api/realtimeapiset/nf-realtimeapiset-queryunbiasedinterrupttime` |
| S-40 | IUpdate2::RebootRequired | 2018-12-05 | `wuapi/nf-wuapi-iupdate2-get_rebootrequired` |
| S-41 | ISystemInformation::RebootRequired | 2018-12-05 | `wuapi/nf-wuapi-isysteminformation-get_rebootrequired` |
| S-42 | AbortSystemShutdownW | 2018-12-05 | `win32/api/winreg/nf-winreg-abortsystemshutdownw` |
| S-43 | PeekNamedPipe | 2018-12-05 | `win32/api/namedpipeapi/nf-namedpipeapi-peeknamedpipe` |
| S-44 | RegCreateKeyExW | 2018-12-05 | `win32/api/winreg/nf-winreg-regcreatekeyexw` |
| S-45 | System power states | 2025-07-14 | `win32/power/system-power-states` |
| S-46 | DeploymentAction | 2018-12-05 | `wuapi/ne-wuapi-deploymentaction` |
| S-47 | IsDeviceRegisteredWithManagement | 2018-12-05 | `win32/api/mdmregistration/nf-mdmregistration-isdeviceregisteredwithmanagement` |
| S-48 | WUA success and error codes | 2018-05-31 | `win32/wua_sdk/wua-success-and-error-codes-` |

## 20. Independent reading · 2026-12-22

Somebody who had not written this document read it with PR-191 to PR-193, `patch.rs`, its tests, the criteria of `P3.1b` to `P3.3` and fifteen cases, but without the author's reasons (Q-87). They found 4 critical, 26 major and 14 minor problems. After the corrections they read it again and found 1 critical, 10 major and 5 minor ones. The rules above contain the corrections of both readings. The second round of corrections was not read again.

**First reading, critical.**
- *The notice could not have read its pipe handle.* Rust names the main thread before `main` runs, and so overwrote the description (WU-85, WU-86).
- *A machine that its user had restarted would have been restarted again,* while scans failed (WU-34, WU-74, WU-75, WU-83).
- *A person's notice could have run out days before the restart,* while the machine waited for somebody else. There is now one deadline, and it starts again for everybody when it moves (WU-76 to WU-78).
- *A machine that never installs anything was never late,* because each month's update vanishes when the next one appears (WU-112).

**First reading, major.**
- *Work and outcomes:* an update that needs a restart was called not installed; optional updates could not be verified; a restarted agent forgot its doubt, and any search cleared it; one hung install stopped everything for ever (WU-22, WU-28 to WU-31, WU-34, WU-39).
- *Restarts:* *Restart now*, an operator's restart, a refused shutdown, somebody signing out and a kept snooze each had a contradiction or no way on (WU-75 to WU-82, WU-93).
- *Ownership:* a WSUS setting alone was taken to mean that Windows installs nothing itself, and a doubt would have released the hold (WU-14, WU-16).
- *Policy and decisions:* a feature update could pass by approval; four references named the wrong rule; the compiled form broke PR-168; many unknown values had no cautious side; a preview missed global changes (WU-36, WU-54, WU-57, WU-63, WU-95, WU-113, PR-194).
- *Claims and security:* a WSUS server that offers nothing made a device green; a stolen machine could have silenced its own alert for years; a user could have left threads of the service hanging; several facts had no field in PR-192 (WU-88, WU-99, WU-104, PR-192).
- *Raised for the owner, who settled it the same day:* step-up for `enforcement_mode` (WU-58, Q-123).

**Second reading.**
- *Critical:* the checks before a restart came before a wait of 5 seconds and `Commit`, and somebody could have signed in meanwhile (WU-82).
- *Major:* an update uninstalled again, or installed elsewhere and waiting for a restart, read as `current`; rows that a new revision, an unseen successor or a WSUS server ends never closed; a mixed answer to the notice never restarted; an operator's restart was stopped by a lost one; a refused one was tried again without a wait; a restart that Windows carries out late was not named; five blocked updates meant five restarts; an operator's restart guessed an unknown notice time; the identity of a boot was not defined (WU-34, WU-73, WU-74, WU-79, WU-82, WU-93, WU-103, WU-104, WU-112, WU-114).

**Third reading, for `P3.1b`, the same day.** Another reader read the rules after the lab had changed them, with the second round of corrections, MT-158, the types and sixteen cases (Q-87). They found 1 critical, 13 major and 8 minor problems. All are corrected above, but the corrections were not read again.
- *Critical:* a warning that survives a restart would have restarted the machine again and again (WU-41, WU-74).
- *Major, for this step:* a partial scan replaced a complete list; failed reads could look like good news; two entries of one update could hide that it is required; a changed source had no place in the report; a snapshot did not say why it was incomplete; `control` could not say that scanning is impossible; it was open when a scan starts again; a removed device was closed like a revoked one; a report that the database refuses would have kept a device offline; nothing said what the agent keeps (WU-18, WU-21, WU-22, WU-37, WU-98, WU-115, WU-116, PR-192, PR-193, MT-158).
- *Major, for later steps:* the hold of WU-16 made the agent its own other manager; an outcome could be confirmed in a state that was never sent; one contradictory outcome blocked every later report (WU-14, PR-193, MT-158).

**Not taken.** PR-192 does not check the order of two moments: a wall clock can move back, and refusing the report would lose it. And `RebootRequiredBeforeInstallation` does start a restart by policy, with the full notice, when it stops an eligible update, whoever caused it: OwnRMM could otherwise never go on there (WU-74).
