# Windows Update

How OwnRMM finds, chooses, installs and proves Windows updates, how it asks the person at the desk before a restart, and what the server may claim about a device afterwards.

**Status:** written 2026-12-22 for `P3.1a`. The types of sections 2, 5 and 14 are in `ownrmm_proto::patch`, with tests. `P3.1b` corrected the rules on 2026-12-22 after asking five lab machines ([section 16](#16-what-microsofts-documentation-does-not-settle)) and built sections 2 to 4 and the report of section 14. `P3.1c` had them read again, asked the lab again, and built sections 5 and 6. `P3.1` had the last corrections read, proved the driver through restarts, power cuts and rollbacks in the lab, and built the outcomes `observed` (WU-34). `P3.2a` built sections 7 to 10 as pure functions on 2026-12-25 (`ownrmm_proto::policy`, `ownrmm_policy::updates` and `ownrmm_policy::windows`), and nothing on a PC uses them yet. `P3.2c` built the notice of section 12 the same day and proved it in the lab. Nothing gives it an order before `P3.2d`. What is still open is in section 16 too, and the step that needs each answer finds it on a lab machine first.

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

  *Until `P3.2d` opens the door* no policy can make a shipped agent install. `P3.2a` built the policy, the decision and the windows as pure functions, and the agent does not list the family (PR-95). The engine takes what is allowed as an input (WU-41), the service has nothing to give it, and the calls that download and install are not in the program at all. Only a build with the feature `lab-install` has them, for lab machines, where `lab-install.json` in the agent's own directory names the identities and the window. Every other check and the journal apply there unchanged. No release build enables the feature, and `scripts/agent-cannot-install.sh` reads each finished program for those calls.

## 2. An update

- **WU-5.** *Identity.* An update is one `UpdateID` together with one `RevisionNumber`. Microsoft calls the first the "revision-independent identifier" (S-9). `UpdateID` is a UUID, held in canonical lowercase form. The revision is an integer from 0 to 2,147,483,647. A KB number, a title and a classification are never an identity.
- **WU-6.** Two revisions of one `UpdateID` are two updates. Each has its own release evidence, attempts and result. What was learned about one is never copied to the other. A verified revision 201 does not verify revision 202.
- **WU-115.** *One identity, several entries.* A search can return the same `UpdateID` and revision more than once. In the lab one search for installed updates returned `KB5007651` ten times, with one identity, five different dates and a title for each release channel (section 16, item 4). They are one update. The agent keeps the title, the numbers and the time of the entry with the latest `LastDeploymentChangeTime`, because the wait of a ring then ends no earlier than any of them allows. An entry without a readable time counts as the latest, and the update then has no evidence. If the times are equal, it keeps the entry whose cleaned title comes first byte by byte. The flags are taken from all of them, on the careful side (installed, only if every entry is): the update is optional, or downloaded, only if every entry is, and it is hidden, a beta or in need of a person if any is. A second entry does not make the snapshot incomplete.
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

  The agent writes only a value that is absent, records it before it writes it, and removes only values that it recorded and that still hold what it wrote. The record is kept in the journal (WU-116) and under the agent's own key in the registry, where the uninstaller reads it. It removes them in three cases: a **verified** policy says `observe`, `leave` or no window, or has no `windows_update` family although the agent listed it; another owner was positively identified (`elsewhere`, a domain or MDM), and then only after one refresh of its policy and only what that policy does not name; or the agent is uninstalled. Doubt never removes them. In signed-script mode a missing family does not either (PF-4), and an update plan whose signature ended counts as `observe` (PF-16). With a discarded cache, a value it does not know or a `manager` it cannot read, the agent leaves the hold as it is, because taking it away would let Windows restart the machine in working hours. Each report says whether the hold is in place now (`automatic_updates`).

  `AUOptions` = 2 is chosen over `NoAutoUpdate` = 1 for two reasons. A person at the machine is still told about updates if the agent stops working. And disabling Automatic Updates makes a WSUS setting ineffective (S-16), so it could change the source. Microsoft also recommends disabling the Windows Update orchestrator beside this interface (S-17). OwnRMM does not: its services stay as they are, so that the machine is not left without updates if the agent stops working. Section 16, item 1 finds out whether the hold is enough. *Decided by the owner as Q-119.* After 45 days in which OwnRMM installed nothing, the hold goes, so that a PC whose server is dead or silent still gets its updates (Q-158). `P3.2d` writes that rule.
- **WU-17.** The agent sets `ClientApplicationID` to `OwnRMM` on every session, so that the update history says who acted. Updates handled through this interface do not appear in the Settings app (S-17), so the console is the place to see them.

## 4. Scanning

- **WU-18.** *When.* One scan starts after a random wait of 0 to 30 minutes from each start of the agent's process, because a new process does not know what the last one left behind (WU-31). After that the agent scans every `scan_interval_hours`, each interval moved by a random amount within ±10%, measured on a clock that counts through sleep. If a scan was missed because the machine slept, it starts after the same random wait and not at once.

  An attempt that ended `failed`, `aborted` or `timed_out`, or `incomplete` for another reason than a pending restart, is tried again after 1, 2, 4 and 8 hours, moved by ±10%, and never later than the next scheduled scan. One that is incomplete only because a restart is pending waits for the schedule: trying again changes nothing until the restart, after which there is a new process.

  The agent also scans when an operator asks (`P3.2b`), before the first install of a window if the last scan without a warning is over 4 hours old (trigger `window`), and wherever sections 5 and 6 require one. A slot whose first install was held up for longer than those 4 hours gets another such scan. After the last install of a run, and whenever the state becomes `rescan_required`, a scan with the trigger `verify` starts at once. If it fails, the times above apply.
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

  *A pending restart makes most searches incomplete.* While Windows 10 or Windows Server 2019 waits for a restart, a search ends with code 2 and the warning `0x00240005`, `WU_S_REBOOT_REQUIRED` (S-48): "The result of search may be incorrect." Such a machine has no complete scan until it has restarted (WU-28, WU-41, WU-104). Windows 11 26H2 gave no warning: its search was complete and offered the update again, not installed and with its own `RebootRequired` true. So an update that a scan returns with `RebootRequired` true, or unreadable, is never downloaded or installed, whatever the warnings say.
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

  *A look has a limit too:* 10 minutes awake. One that passes it is reported as `held` with `wua_stuck`, because nothing else can use the thread, and ends that when it ends. If the thread itself dies, what it was doing ends with it: a look counts as unreadable, a scan as `failed`, something only prepared as never started, a download as `failed`, and an install as one that may still run (WU-31). The next command gets a new thread.
- **WU-27.** *Limits.* Microsoft gives no time in which an operation must end and tells callers to set their own limit (S-1). They are: a search 1 hour, a download 6 hours, an install 3 hours. For a search and a download the clock counts through sleep, so a search that was running when a machine went to sleep for longer has passed its limit when it wakes. For an install, and for the 15 minutes after its cancellation, only the time counts that the machine was awake: otherwise closing a laptop for the night would cancel a healthy install in the morning. The agent counts that time by its own ticks and leaves out every gap of more than 2 minutes.
- **WU-28.** *One operation.* At most one WUA operation runs at a time, and each has a number that is never used again in the life of the agent's process. The states are:

  | State | Meaning | Leaves it |
  | --- | --- | --- |
  | `idle` | nothing runs and nothing is in doubt | a start: to `running` |
  | `running` | started and inside its limit | completion: to `idle`, or to `rescan_required` if anything it reports is uncertain. A scan that began in `idle` and ends in time leaves `idle`, whatever it found. The limit, or a cancellation: to `aborting` |
  | `aborting` | `RequestAbort` was called once. It is a request and may not be honoured (S-3) | completion: to `rescan_required`. 15 minutes: to `stuck` |
  | `stuck` | the operation neither ended nor stopped | completion, or for an inherited one `IsBusy` false or a boot: to `rescan_required` |
  | `inherited` | an install that an earlier process of the agent started may still run (WU-31). A scan may start, and nothing else | what WU-31 names: to `rescan_required`. 3 hours with `IsBusy` true or unreadable: to `stuck` |
  | `rescan_required` | what the machine now has is not known | a scan, and nothing else, may start: to `running`. If it is the whole search of WU-19 and complete for the agent (WU-22), the next state is `idle`. The reasons `paused` and `cut` do not count here. If it is not, it is `rescan_required` again. A pending restart keeps the state here (WU-20), and WU-41 says what that means |

  A search for one identity, or for what is installed (WU-34), never clears a doubt. A completion that arrives at or after the limit is late, even if nothing had looked at the clock yet.
- **WU-29.** *R-8, in order.* When an operation passes its limit, the agent starts no new operation, requests cancellation, records every revision of an install without a result as `unknown`, and keeps sending heartbeats. A download has only final outcomes (WU-33), so it has none until it ends; `control` says that it is stuck. The agent waits for the operation to complete, then scans, then may try again only the revisions that are still offered and still eligible. While `stuck` it reports `control` as `held` with `wua_stuck`, also when the mode is `observe`, and starts no WUA operation and no restart by policy. Other work goes on (WU-39), and an operator may restart the machine (WU-93), which is the cure. It never kills a Windows process, never restarts the Windows Update service and never abandons the operation to start another.
- **WU-30.** *A late completion.* A completion that carries the number of the current operation is used, however late, to read results: an install recorded as `unknown` at the limit takes the update's own result by WU-33, a download gets its outcome only now, and the state is still `rescan_required`. One that carries any other number is dropped. Neither ever starts an install, a restart or a retry by itself.
- **WU-31.** *After the agent itself restarts* there is no operation to wait for. Every install in the journal (WU-38) without a result becomes `unknown`, every download `failed`, and the state is always in doubt, whatever the journal says.

  *An install outlives the agent.* In the lab, Windows finished an install whose process had been killed (section 16, item 6). Windows 10 and Server 2019 say so: `IsBusy` stayed true for every other process until it was done. **Windows 11 does not:** `IsBusy` was false for another process during whole installs. So "not busy" proves nothing.

  An intent of an install without a result, written in the present boot, therefore counts as a running one: the state is `inherited`, the lock of WU-39 is held, and nothing starts but a scan. Every 30 seconds the agent reads `IsBusy` and the boot. While `IsBusy` is false it also scans, at once and then every 10 minutes, and checks that install (WU-34). The wait ends, and the state is `rescan_required`, when
  - the machine has booted;
  - a search finds the update installed or waiting for a restart. Any other finding settles nothing yet, because it may be true for one more minute;
  - or 3 hours have passed (WU-27) and `IsBusy` is false. From then on every finding counts.

  If `IsBusy` is still true or unreadable after 3 hours, the state is `stuck` and WU-29 applies until it is false. A scan that hangs meanwhile does not give the machine up, and neither does it hold it past the 3 hours.

  The same holds for an install that passed its limit before the agent ended, and for one that began and whose end this process cannot see, because its thread died or Windows gave no usable job. A scan does not take the state out of `inherited` by itself. The price is that after a crash in the middle of an install that then fails, scripts wait up to 3 hours.

  The journal keeps the fact that an install was started, and in which boot, apart from the outcomes, so it is there after a new enrollment too (WU-116). With a journal that is missing or damaged nothing is known of such an install. The agent then scans, and Windows itself runs one install after the other.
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

  A restart counts as required for an update when its own `RebootRequired` says so. If only the operation's does, every update in it that succeeded is `restart_pending`. If neither says so and one of them could not be read, a success is `unknown`.

  *When there is no result.* An error of `AcceptEula` or of `BeginInstall` means that nothing started. `0x80240009` (another operation runs) and `0x80240016` (another install runs, or a restart is due) end the outcome as `not_started`, and so does an error of `AcceptEula`. Any other error of `BeginInstall` is `failed`. The same two codes as an update's own error are `not_started` as well. An error of `EndInstall` is `unknown`. The outcome carries the HRESULT in each case. `0x80240016` is reported as `restart_first`, because `IsBusy` was false a moment before (WU-41). It is never by itself a cause for a restart.

  *A success is not enough.* In the lab, installing an update again that already waited for its restart returned 2 and no restart required, for the update and for the operation, while the machine still needed one. And on Windows 11 the reverse: installing an update whose content was still there from before it had been removed returned 2 with a restart required within 3 seconds, three times, and after the restart nothing had been installed. Windows 10 did the same once, within 5 seconds, after it had taken the update back (`P3.1`). That is why a success is only `installed_unverified`, or `restart_pending`, until a search has looked.

  *A download* has only final outcomes: 2 is `downloaded`, 0 is `not_started`, a download that the agent itself cancelled and that did not end as 2 is `not_started`, and everything else is `failed`. WU-34 is about installs only.
- **WU-34.** *Verification.* `verified` needs a search that ended without a warning and that began after the outcome was recorded. The searches below are part of a scan, after its own search and inside its limit. The search asks for that identity with each deployment action: `(UpdateID='…' and RevisionNumber=n and DeploymentAction='Installation') or (UpdateID='…' and RevisionNumber=n and DeploymentAction='OptionalInstallation')`. Without the second part an optional update would never be found (S-8). If it finds nothing, a second search, `IsInstalled=1 and Type='Software'` with each deployment action, looks for a successor.

  | What the searches show, by the first line that applies | Outcome |
  | --- | --- |
  | the revision, with `RebootRequired` true (S-40), whatever `IsInstalled` says | `restart_pending` |
  | the revision, with `IsInstalled` true | `verified` |
  | the revision, with `IsInstalled` false | `not_installed` |
  | an installed update that supersedes it, or a later revision of the same `UpdateID` that is installed, and that needs no restart itself | `superseded` |
  | nothing, for the first or second time in a row | `unresolved` |
  | nothing, for the third time in a row | `not_installed` |

  *The warning of a restart.* A search with code 2 whose only warning is `0x00240005` can settle the first line and no other, and does not count towards the three. Without this the first line could never apply on Windows 10 or Server 2019, where every search carries that warning while a restart is due. The order of the lines matters: on Windows 10 an update read `IsInstalled` true and `RebootRequired` true together. A property that cannot be read settles nothing. Neither does a successor that still waits for a restart, because Windows can take it back, or whose entries disagree. If several entries of one identity disagree (WU-115), one that needs a restart is enough for the first line, and they never prove an install.

  A failed or incomplete search leaves the outcome as it was, and does not count towards the three. The last line lets a withdrawn update end. It errs on the safe side: the update is never called installed.

  *A boot.* `restart_pending` stays so until the machine boots again, whatever a search says. At that boot it becomes `installed_unverified`, because the restart it waited for has happened and only a search can say what came of it.

  *The first half hour after a boot settles nothing.* Windows finishes an update, or takes it back, after its services have started. In the lab Windows 10 had no mark of a restart any more 15 seconds after a boot, and a second later restarted once more by itself to take the update back (section 16, item 17). So an install that has crossed a boot is settled only by a scan that began when the agent had been awake for 30 minutes since its own start, moved by a random 0 to 10 minutes. Until then only the first line counts. What somebody else installed is not judged at all before that. If something waits for it, a scan is made at the end of that time, also when an earlier one was still running then. The time begins again with each start of the agent, and so after a second restart. The price: on a machine whose agent never stays awake that long, such an outcome stays open.

  Until a complete scan from after that time has ended, no install and no download starts while an install of OwnRMM's own that crossed the boot is open (WU-83; `rescan_required`).

  *A restart that is found after a boot.* If the first line applies to an install that has crossed a boot, the outcome is `restart_pending` in the present boot, and the next boot ends it. If nothing names the present boot (WU-114), the next start of the agent ends it instead: it becomes `installed_unverified`, and if the restart is still due, the first scan says so again. Such an outcome never starts a restart by policy.

  *What OwnRMM did not install.* The agent keeps the identities that its last complete snapshot offered, each with its source. Complete is meant for the agent here (WU-22): `cut` does not count, `paused` does. When one of them is missing from a new complete one, the scan also makes the second search. If that ends without a warning, and the agent has been awake for the time above, it settles the update: found installed itself, or a successor, it becomes an outcome with the operation `observed`: `restart_pending` if what was found still needs a restart, otherwise `verified` or `superseded`. If neither is there, nothing is recorded: nobody tried to install the update, so there is no outcome, and the server goes on counting it as missing (WU-112). Only the source that offered it can say so; after a change to another one the update is still looked for. It is also looked for again at the next complete scan if the search failed, was incomplete or could not be read.

  An observed outcome starts when that scan began. It has no HRESULT, no licence and no policy. It is not OwnRMM's own: it starts no restart by policy, and the cause of a restart stays `other` (WU-74); it uses up no attempt and gives none back (WU-36). While OwnRMM's own outcome for an update is open, that one says what becomes of it, and one that ended `verified` or `superseded` is not observed as well. An update that is removed, offered and installed again is observed again.
- **WU-35.** *Final and open outcomes.* `not_started`, `failed`, `not_installed`, `superseded`, `downloaded` and `verified` are final for that attempt. `unknown`, `installed_unverified`, `restart_pending` and `unresolved` are open. An open outcome is reported on its own, counts as not installed, and is checked again at each complete scan. Only `verified` is ever shown as installed.
- **WU-36.** *Trying again.* A revision may be installed again only from `idle`, after a complete scan still offers it, no earlier outcome of it is open, and WU-63 still allows it. The policy installs it at most once in one slot (WU-65) and at most three times in all. These limits count installs only, and an install counts from its intent on, so one that the agent did not live to see has counted. After the third it needs attention (`repeated_failure`). A verified install sets the count back to zero: if the update is removed and offered again, that is a new beginning. The attention ends with a new revision, or with an approval that covers the update and was not there at the third attempt. The journal keeps the identifier and version of every approval that covered it then, those behind another one included (WU-61), for at most 128 revisions and 32 approvals each. So taking an approval away, which lets a wider one speak that was there all along, ends nothing. Where the journal has no such note, only a new revision ends it.

  *What uses up no attempt:* an outcome of `not_started`, an install that WU-118 describes, and one that an operator asked for (WU-92), which these limits do not stop. After a `not_started` the same revision waits 15 minutes, and after the fourth in one slot for the next slot. Otherwise a busy machine would be asked in a loop, and each time would leave one more outcome.

  *A download* that failed is made again after 1, 2, 4 and 8 hours, moved by ±10%, and then every 8 hours. It never leads to `repeated_failure`.
- **WU-37.** *No undefined input.* Every value read through COM is checked for type and range before use (TM-45). What could not be read never makes the machine look better than it is. A failed read of the identity drops the update and makes the snapshot incomplete. A failed read of a property that may be absent leaves it absent, and one of the KB numbers sets `kb_truncated`. A failed read of `BrowseOnly`, `DeploymentAction`, `IsBeta`, `IsHidden` or `IsDownloaded` is sent as false, holds the update (WU-63, line 3) and makes the snapshot incomplete, because an update that was wrongly called optional or a beta would leave the compliance of WU-103. A failed read of `ISystemInformation::RebootRequired` is sent as `unknown` and never as "no restart".

## 6. Downloading and installing

- **WU-38.** *Intent first.* Before a download or an install starts, and after every check has passed, the agent writes to its journal, durably: a new outcome identifier, the operation, the identity, the time, the boot it happens in (WU-114) and the hash of the policy that allowed it. If the write fails, nothing starts, and `blocked` is `journal`.
- **WU-114.** *Which boot.* The agent names a boot with a random identifier of 16 bytes that it keeps in a volatile registry key under `HKLM`, writable by `SYSTEM` alone. Windows holds such a key in memory and drops it only at a full shutdown (S-44). If the key is there, this is the same boot. If it is not, this is a new one, and the agent makes a new identifier. No clock is involved, so a corrected clock never looks like a boot. A shutdown with fast startup keeps session 0 (S-45) and the key with it, and is rightly no boot: it completes no update. If the key cannot be read or written, no install and no restart by policy starts, and `blocked` is `boot_unknown`.

  Windows ignores the volatile option for a key that is already there, and a lasting key at that path would make every boot look like the same one. So the agent checks: a volatile key refuses a lasting child (`ERROR_CHILD_MUST_BE_VOLATILE`). If it takes one, both are removed and the boot has no name. The key is made with the first install, in place of any key without a usable name, and never by a scan. Without the key, everything written before belongs to an earlier boot. A name that is there is never written over because it could not be read for a moment.
- **WU-39.** *Operations that change the machine never overlap.* An install, a policy write of WU-16, a restart, an agent update, an uninstall of the agent and a script job hold the same lock, one at a time. An install waits for a running script job, and a script job that arrives during an install waits. A scan or a download may run beside a script. An open terminal counts as a running script here and in WU-41, although it does not hold the lock (RT-38). An operation that is `stuck` gives the lock up, so that one hung install does not stop scripts, an agent update or an uninstall for ever. No install and no restart by policy follows while it is stuck.

  The lock is held from the moment an install is prepared (WU-117) until its result is written. A job that arrives meanwhile is accepted and asks for no start grant, so it may expire. A script that has asked for one holds the lock already. It gives its place up after 15 minutes without a connection, because it cannot start without one and WU-57 lets installs go on. An accepted remote uninstall keeps its place for as long as it waits: an agent that is about to go starts nothing new. The lock is there from the agent's first moment, before its first frame, if an earlier process's install may still run; and a start grant that arrives while it is held starts nothing. A remote uninstall waits, also over a new connection. Between two installs whatever waits has its turn: a remote uninstall goes first, and a script has 2 seconds to ask. A *local* uninstall and a stop of the service do not wait: they are another process's doing, and hanging for hours without a word would be worse. They end the agent's part, and Windows finishes what it began (section 16, item 6).
- **WU-40.** *One update in each install.* An install operation carries one update. The agent can then check the window, the policy and the machine again before each one, and an update that must be installed alone (`InstallationImpact` 2, S-18) is no special case. A download may carry several. WU-32 holds for both.
- **WU-41.** *Checks before each install.* The order is: take the lock of WU-39; get the live update (WU-117); make every check below; write the intent (WU-38); give the order to install. Nothing that can wait comes between the first check and the order. If the lock is not free, nothing is kept: when it is free, everything is checked again from the start. Otherwise an install could wait 40 minutes for a script and start when the window has closed.

  Each value is read at that moment and not from the scan. For an install that is at most 2 minutes before the order; if more time has passed, for instance in sleep, nothing starts, a scan follows (WU-117) and the agent waits as below. For a download it is 15 minutes. An install that crossed a boot and is not settled comes before all of these (WU-34). The first check that fails stops this install, and the report names it (`blocked`, `control`, or the update's `decision` or `attention`). After such a stop the agent waits 15 minutes before it prepares this update again, or any, if the reason concerns the machine.
  1. The state was `idle`, `control` is `enforce`, `manager` still allows it, and the clock is certain (PR-146). If the state is `rescan_required`, and the last scan *of this process* ended with code 2 and with no other warning than `0x00240005`, the check that fails is the fifth and not this one: `blocked` is `restart_first`, and WU-74 may restart the machine, once. Otherwise a pending restart would stop the scan that would allow the restart. This exception replaces the condition on the state and nothing else. Before the first scan of a process `blocked` is `rescan_required`, and nothing restarts: an older scan may be from before a restart that a person has made since. A scan that passed its limit says nothing about a restart either.
  2. The current policy still allows this identity (WU-63), read from the verified cache.
  3. A maintenance window is open with at least 30 minutes left, or an operator's request covers this identity (WU-92). The first install of a window also needs a scan without a warning that is at most 4 hours old. If the scan made for it is incomplete only because of a restart, the fifth check fails. If it failed or is incomplete for another reason, nothing is installed (`rescan_required`) until one succeeds.
  4. No script runs (`script_running`), and `IsBusy` is false. It reserves nothing (S-19). One that cannot be read counts as true. On Windows 11 it is false also while another process installs. Nothing overlaps there either: Windows made the second process wait until the first install had ended.
  5. `RebootRequiredBeforeInstallation` is false. If it is true, the restart comes first (WU-74). If it cannot be read, nothing is installed, and that is never a cause for a restart. In the lab it was false on a machine that waited for a restart, and Windows installed another update there.
  6. The update needs no attention (WU-42), and is not one that WU-63, lines 1 to 3, rule out.
  7. Its content is there (WU-118).
  8. The system drive has free space of at least `minimum_free_disk_mb` or `RecommendedHardDiskSpace`, whichever is larger. A drive that cannot be read has none.
  9. The boot has a name (WU-114), and the journal has room.

  A pause that somebody set in Settings (WU-22) also stops downloads and installs, read at this moment and not from the scan, so a pause that has ended no longer counts (`paused`; Q-126). On battery no install by policy starts (Q-127); `P3.2d` builds that check, and gives it a name in the report first (PR-192).
- **WU-117.** *The live update.* An install needs Windows' own object for the update, and nothing of a scan is kept. So a download or an install begins with a search for each identity, with the criteria of WU-34, in Windows' own store (`Online` false), which has what the last scan found and answers in under a second. The search, the checks and the work are one operation with one number (WU-28), and its limit covers all three. No other command to the worker can come between them.

  Of several entries the one that WU-115 keeps is used, and the flags of all are joined as there. The warning `0x00240005` does not stop the use of what was found; any other warning or an error does. If the update is not found, is installed, waits for a restart or cannot be read, there is no intent and no outcome: the state is `rescan_required`, and a scan starts.
- **WU-118.** *Content that is not there.* An update is installed only if the live object says `IsDownloaded`. If it does not, the update is downloaded first (`not_downloaded`). If it still does not say so after that, the agent waits 15 minutes.

  Windows can be wrong about it. With the content deleted, Windows 10 still said `IsDownloaded`, accepted the install and failed it at once with `0x80246010`, a code that no page lists. An install that `failed` with `0x8024200D` ("needs to be downloaded again") or with any code from `0x80246000` to `0x80246FFF`, those of Windows' download manager (S-49), has therefore used up no attempt. The content is downloaded and the update installed again, once in each slot, whatever WU-36 counts there.
- **WU-42.** *An update that needs attention* is neither downloaded nor installed until the reason is gone. The report names the first that applies, in this order:
  - `licence_terms`: `EulaAccepted` is false and the policy does not accept them, or they cannot be read. It ends when the policy accepts them or someone at the machine does.
  - `user_input`: `CanRequestUserInput` is true. OwnRMM never installs it. A failed read counts as true. It ends when someone installs it at the machine or it is no longer offered.
  - `hidden_locally`: someone at the machine hid it. The agent never unhides an update.
  - `repeated_failure`: WU-36.
  - `low_disk`: it ends by itself when there is room.
- **WU-43.** *Licence terms.* The agent calls `AcceptEula` only when `licence_terms` is `accept` in the effective policy, and records that it did in the outcome (`licence_accepted`), with the identity and the policy's hash in its journal. It does so after the intent is written, before the download if there is one. If the call fails, the outcome is `not_started`. `licence_accepted` is true for the updates for which the call succeeded and, if nobody saw the operation end, for every update whose terms it was to accept: "not accepted" would hide an act that the operator answers for. The built-in value is `needs_attention`. Accepting terms is the operator's act and never a default.
- **WU-44.** *Quiet.* The agent sets `ForceQuiet` to true, and `AllowSourcePrompts` and `IsForced` to false. If an update does not support a quiet install, it fails with its HRESULT.
- **WU-45.** *Downloads* may run outside a window, for eligible updates only, with the state at `idle`, `control` at `enforce` and a certain clock. An update that is already there is not downloaded and has no such outcome. Inside a window installs come first, and no download starts while an update is ready to install. Updates that are not optional come first, then the order is by identity. One download carries at most 32. The checks 1, 2, 6 and 8 of WU-41 apply, and WU-38.

  With `metered_downloads` at `pause`, none starts while the connection's cost is fixed, variable, roaming, over its data limit or unknown (S-20), and one that is running is cancelled as in WU-28 when the cost becomes one of these. The worker reads the cost before a download and every 30 seconds during it. After it was seen to cost money, no download starts for 15 minutes, so that a connection that changes back and forth does not cancel one download after the other. A paused download is `metered`, not a failure. Installs go on.

  *A Windows without costs.* Windows Server 2019 has the network list and no `INetworkCostManager` (`E_NOINTERFACE`, section 16, item 12). Nothing on it can be metered, so that answer is "free" and not "unknown". The agent asks the network list for it, and does not ask Windows for the interface alone: then the answer was "class not registered" (`0x80040154`), which would also be the answer of a machine whose network list is broken. Otherwise such a server would never download anything.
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
  4. No value, a value before 2015-07-29 (the day Windows 10 was released, S-24), or one more than 5 minutes ahead of the agent's estimate of the server's time is **no evidence**. So is a source of kind `other` or `unknown`. The agent looks at a scan, and the function of WU-64 looks again, at the kind of the source too, because the server gives it what a device reported.
  5. One device's report never sets the evidence used for another device's wait. A machine can report anything (DF-58).
- **WU-49.** *Missing evidence defers.* An update without evidence for its wait has the decision `release_unknown`. It installs only under an approval of its identity (WU-62). It stays visible, and it is outside every verified target (WU-106).
- **WU-50.** *Supersedence.* `SupersededUpdateIDs` lists `UpdateID`s without revisions (S-22). The agent keeps the relations between updates it has seen on this machine. An offered update is `superseded` only while an update that supersedes it, directly or through others, is already `verified`, has an install that is not settled, or is offered in the same snapshot, has the decision `eligible` and needs no person (WU-42; `low_disk` ends by itself and does not count). The checks of the moment in WU-41 do not count here. While the newer one waits, is held, is declined or needs a person, the older one is judged on its own.
  - *Through others:* if C replaces B and B replaces A, C counts for A also when B is not offered, is held or is itself superseded.
  - *`verified`* counts only while no revision of that newer update is offered. One that is offered again is missing (WU-112), and is then judged by its decision like any other.
  - *Not settled* is an outcome of an install that is `unknown`, `installed_unverified`, `restart_pending` or `unresolved`, OwnRMM's own or an observed one. It counts whether or not the newer update is still offered: on Windows 10 one that waits for its restart may be gone from the offer.
  - *Licence terms* need no person here if the policy accepts them.
  - *What the agent keeps:* the relations, and which newer updates were verified, for as long as an update that they replace is offered, also after the server has confirmed the outcome. `P3.2d` stores both with the journal (WU-116).
  - *A cycle:* if two updates replace each other, directly or through others, every relation between them is ignored. A relation that leads into or out of the cycle still counts.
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
  | `maintenance_windows` | choice of a whole list | 0 to 14 windows (WU-65, WU-120) | an empty list |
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
- **WU-54.** *Unknown values.* A value that the agent does not know, from a newer minor version (MT-61), is `not_applicable` with `unknown_setting`, and its setting is named in the report (`unknown_settings`). The agent then acts on the cautious side. An integer outside its range counts as unknown, and so does a window or a decision with a member that the agent does not know: what it would leave out could be a limit. In schema `1.0` itself nothing is unknown. There a value, a name or a member that this document does not have, and a setting that is missing, make the policy invalid (PR-171).

  | Setting | What an unknown value means |
  | --- | --- |
  | `enforcement_mode` | `observe`, and the hold of WU-16 stays as it is |
  | `windows_automatic_updates` | nothing is written and nothing is taken back |
  | `classifications`, `optional_updates` | `exclude` |
  | `ring_wait_days`, `ring_approval` | `manual` |
  | `maintenance_windows`: any part of any window | no window at all |
  | `restart_policy`, `notice_minutes`, `snooze_minutes`, `snooze_limit`, `notice_message` | `suppress`, because the promise of WU-73 cannot be read |
  | `away_sessions` | `wait` |
  | `metered_downloads` | `pause` |
  | `licence_terms` | `needs_attention` |
  | `minimum_free_disk_mb` | nothing downloads and nothing installs |
  | `scan_interval_hours` | 22, for the agent and for the server's WU-25 |
  | `update_decisions`: a value | the update is `held` |
  | `update_decisions`: a form of key | if its value is `approve`, it is ignored. Otherwise every update is `held`, because it cannot be known which one was meant |

  A name of a map that the agent does not know, a classification or a ring for example, changes nothing for the names it does know. It is reported all the same.
- **WU-120.** *How a window and the ring maps are written.* A window is `{"days", "length_minutes", "start_minute"}`. `days` holds 1 to 7 of `monday` to `sunday`, in the order of the week and none twice. `start_minute` is 0 to 1,439, counted from local midnight, and `length_minutes` 60 to 1,440. The list is ordered by start, then length, then days, and has no window twice, so that the same windows are always the same bytes: an operator signs them as part of the plan (PF-10). A policy may be saved in any order and is stored in this one. Every compiled policy names all 13 classifications and all three rings.
- **WU-119.** *What the server says when a policy is saved.* None of these stops the change. They are judged on the values one device would get. The *longest period* is the longest time without a gap that its windows give in a week (WU-66), changes of clock left out:

  | Warning | When |
  | --- | --- |
  | `no_window` | `enforce` with no window: nothing installs by policy (WU-71), and Windows goes on updating by itself (WU-16) |
  | `no_restart_in_window` | `enforce` and `window_only`, and the longest period is shorter than `notice_minutes` and 5 minutes: a machine that somebody uses is never restarted (WU-74) |
  | `one_install_per_window` | `enforce` with a window and a `restart_policy` other than `suppress`, and the longest period is shorter than 70 minutes: after a restart in it nothing installs until the next one. The first 30 to 40 minutes after a start settle nothing (WU-34), and an install needs 30 minutes that are left (WU-41) |
  | `never_restarts` | `enforce` with a window and `suppress`: updates that need a restart are never finished by OwnRMM |
- **WU-55.** *Which ring.* A device's ring (MT-3) is an input to the compile and is written into the compiled family's `settings` as `ring` (PR-194), so an agent that is offline knows its own. The whole of both ring maps is compiled as well (MT-59). A device whose compiled `ring` is missing or unknown uses `manual`.
- **WU-56.** *The wait is measured* from the evidence of WU-48 as `days × 86,400,000` ms. The update may install at equality. It is not rounded to a day and has no time zone.
- **WU-57.** *Offline.* The agent acts on its verified cached policy while it is disconnected, including after a restart (PR-108). A cached decision or wait never expires into something more permissive. A cache that fails its check is discarded, and WU-4 applies (TM-52).

  An agent that starts without a connection has no estimate of the server's time until the next `welcome` (PR-53, PR-146). Until then it keeps every limit of the cached policy and starts nothing: no download, no install, no notice and no restart by policy. An agent that was connected since it started, and then lost the connection, goes on installing in its windows. A test of an offline install must therefore disconnect after `welcome`.
- **WU-58.** *Step-up.* No settled rule asks for a fresh proof here: MT-63 judges Defender policies only, and the permission table asks none for approving an update. But one stolen session of a tenant's administrator could then switch a whole fleet from observing to installing and restarting. DF-64 and MT-96 ask for step-up when Defender's `enforcement_mode` changes. *Decided by the owner as Q-123:* a change that can alter the effective `enforcement_mode` of this family on any device asks for step-up, in either direction, and nothing else in the family does. WU-127 says how it is judged. *In signed-script mode* the agent also asks for an operator's signature before it takes a weaker policy of this family. Section 3 of [protection-floor.md](protection-floor.md) says which values those are.

- **WU-127.** *How a change of `enforcement_mode` is found.* The server compiles the setting before and after, inside the transaction that commits (MT-63), once with locks and once as if there were none. It does so for each active device that the change reaches, and for one imagined device of each target that is not a device, which carries the wider levels as well (MT-117). A site and a ring are imagined together, in each combination in which either has a policy of this family: a device that enrolls in a site begins in the ring `standard`, and what the ring says there has to have been confirmed by somebody. So a policy that enforces cannot wait unseen on an empty tag, or under a lock. If the value differs anywhere, the change asks for step-up. Which level the value comes from does not matter: unlike a Defender setting, the same value from another level does the same. In the global document, any change of the setting's entry asks, its lock included, because no tenant is compiled for it (MT-63).

  A policy, an assignment, a move of a device, a change of a tag and the global document can all do this. A decision on an update never can. The server says this apart from a weakening of Defender (`changes_patching`), so that the console can name the right reason.
## 9. Which updates may install

- **WU-59.** *A decision* is `approve`, `hold` or `decline` for one key at one level of the cascade, with a reason of 1 to 500 characters that are not all white space, its author, its time and whether it is `locked` (MT-56). Locking one is the row "Create, edit or assign a policy", because it binds other levels. *In signed-script mode* a PC takes a new hold or decline only with an operator's signature, and an approval without one (PF-10).
  - `approve`: may install without waiting for the ring, and despite an excluded classification.
  - `hold`: must not install until the hold is removed. A hold does not end by itself.
  - `decline`: this organisation does not want it.

  `hold` and `decline` stop an install equally. They differ in what a person means and in how the console words it.
- **WU-60.** *A key* is `kb:<number>` or `update:<UpdateID>`. A `kb` key matches every update that carries the number. An `update` key matches every revision of that identifier. The number is written in plain decimal digits without a leading zero, and the identifier in canonical lowercase form, so one update has one key of each kind. Where several keys lead to the same decision, the first in the order of their text is named as the cause.
- **WU-61.** *Levels.* Decisions are stored as rows of their own and not inside a policy document, because a technician may decide updates and may not edit a policy (the permission table). At compile time they fold per key as a choice (MT-53, MT-57): the narrowest level wins, unless a wider level locked its decision (MT-56). Each entry names the level, the target, the decision's identifier and its version, in a form of its own (PR-194), because it comes from no policy. There is no built-in decision. One level has at most one decision for a key.

  *An approval replaces a wider decision only for what it covers* (WU-62). About any other update the next wider level that did not lose to a lock speaks, and so on outwards. Otherwise an approval of revision 200 that a device still has would hide the hold that its tenant puts on revision 201. So the compiled entry of an approval carries the wider decisions behind it, as `otherwise`: from the narrowest on, and up to the first hold or decline, which is the last.
- **WU-62.** *What an approval covers.* An approval is given for content that exists, not for whatever follows. It carries a limit, set by the server when it is made:
  - an approval of `update:` carries `through_revision`, the revision that the operator chose (WU-121). It covers that revision and earlier ones of that identifier, with or without release evidence;
  - an approval of `kb:` carries `released_through_ms`: the release evidence of an update with that number that the operator chose (WU-121), as a device it is for reported it, and never later than the server's time then. It covers updates whose evidence is at or before it. It does not cover an update without evidence. If no such device has reported evidence for the number, the approval is refused (`Q-187`). The server's own time would be too late a limit: evidence is a day without a time (WU-48), so what Microsoft releases in the evening has a time before an approval of that morning.

    *What remains:* two updates with one number and the same day cannot be told apart by it. An approval of `update:` is exact, and the console offers it first.

  An update outside the limit is judged by the next wider decision (WU-61), and without one as if there were no approval. `released_through_ms` is part of the stored decision. It is not a compile time, so the same inputs still give the same bytes (MT-61). A hold or a decline has no limit and covers every revision, present and future.
- **WU-121.** *The operator chooses how far an approval reaches, among what devices report.* A device can report anything (DF-58), so the highest value is never taken by itself: one compromised machine could name a revision that covers every later one, or today's date for an old update. The preview of an approval (WU-95) lists each limit that some active device it is for reported for the key, with the number of these devices, and how many of them get their updates from a WSUS server. For `update:` that is each revision, and for `kb:` each date that counts as evidence (WU-48). The date from a WSUS server is later than the release, so an approval up to it can reach further on a device that asks Microsoft: the console says what kind of date it is. The request names one of them. The server stores exactly that one, and refuses it with `409` if no such device reports exactly it any more. The console proposes the one that most devices report, and says so when it is only one device, or when others report something else.

  *What remains:* an operator can still choose what a single machine invented. For a decision about that one machine this harms nobody else.
- **WU-122.** *Only what exists.* So an approval is refused with `409` if no active device it is for was offered an update with that key: for `kb:` as Q-187 says, and for `update:` for the same reason (*Q-188*). Otherwise one request could approve every revision that will ever be made. A hold and a decline need no report, because they can only stop, and an operator may want one before the update arrives.

  In this section and in WU-125 a device is *active* while it is not revoked and its agent was not removed (PR-186).
- **WU-63.** *The decision for one update,* by the first line that applies:

  | # | If | Decision |
  | --- | --- | --- |
  | 1 | WU-2 rules it out | `excluded` |
  | 2 | its classification is `unknown` | `excluded` |
  | 3 | `kb_truncated` is set, a property could not be read (WU-37), or a relation or key cannot be read (WU-54) | `held` |
  | 4 | what speaks for any key that matches it (WU-61) is a `decline` | `declined` |
  | 5 | what speaks for any key that matches it is a `hold` | `held` |
  | 6 | WU-50 finds it superseded | `superseded` |
  | 7 | an approval that covers it matches | `eligible` |
  | 8 | it is optional and `optional_updates` is `exclude`; or its classification is excluded | `excluded` |
  | 9 | the ring's approval is `manual` | `awaiting_approval` |
  | 10 | it has no release evidence | `release_unknown` |
  | 11 | the time is uncertain, or the wait is not over | `waiting`, with the time it ends if known |
  | 12 | otherwise | `eligible` |

  *Without a policy.* An agent that has no policy for this family (WU-4), as every agent until `P3.2d`, takes the built-in values of WU-53. It has no compiled ring, so line 9 applies (WU-55). Each update is then `excluded`, `held`, `superseded` or `awaiting_approval`, and never `eligible`.

  So a hold beats an approval when two *keys* match one update, at whatever levels they were set. For one key, WU-61 says which level speaks. An `eligible` update still has to pass WU-41. A key whose decision the agent does not know counts as a `hold` in line 5 (WU-54).

  In line 11 the end of the wait is named also while the time is uncertain, because it follows from the evidence alone.
- **WU-64.** The decision is one pure function in `ownrmm-policy`. The agent uses it to act, and the server uses it to preview and explain. It takes the policy, the snapshot, the relations, the evidence and a time, and reads no clock. It returns each update's decision with the setting or key that caused it. The report carries only the decision. The server finds the cause by running the same function on the reported snapshot and the policy whose hash the report names. It shows none if it no longer has that policy, or if its answer differs from the reported one: a snapshot that was cut, or a relation through an update that is not offered, is known to the agent alone.

  *What could not be read* (line 3) is an input of its own, beside the update. The report has no member for it. If the server's answer differs from a reported `held` and the snapshot is incomplete as `unreadable`, the cause is that a property could not be read. The agent keeps that mark for each update of its snapshot, apart from the decision: a `held` that a policy caused has to end with that policy.

  *An operator's request* (WU-92) asks the same function: it may go on unless one of lines 1 to 6 decided.
- **WU-113.** *What this changes elsewhere.* MT-55 names approved updates as an example of a set. They are a map (MT-57), because one key can be approved at one level and held at another. A decision is one more input that compiles a device's policy again (MT-62), and saving or removing one raises `policy_revision`, or at the `global` level the platform's global version (MT-117), which makes the sweep of MT-86 compile every device again.

## 10. Maintenance windows

- **WU-65.** *A window* is a set of weekdays, a local start time in whole minutes, and a length of 60 to 1,440 minutes. A **slot** is one local date on one of those weekdays. The window belongs to the date on which it starts, so a window that starts on Friday at 23:00 for four hours is Friday's window, and its last three hours are on Saturday.
- **WU-66.** *A slot in time.* Its start is the instant at which the device's local clock shows that date and time. Its end is the start plus the length in elapsed time, so a clock change in the middle makes a window neither longer nor shorter. It is open from its start, included, to its end, excluded.

  *Overlapping slots are one open period:* the time that is left (WU-41) runs on through each slot that begins before the last one ends, or at that moment. It is counted at most 48 hours ahead, because windows can follow each other for ever. For the limits of WU-36 the slot **in use** is the open one that began first, until it ends. Windows of 24 hours on every day are therefore a new slot each day, and not one that never ends.

  Two windows that begin at the same time on one date are one slot, with the longer length.
- **WU-67.** *Daylight saving.* A start time that does not occur on that date gives no slot: the window is skipped that day. A start time that occurs twice gives one slot, at the first of the two. Rules that run scripts differ on purpose (MT-147): a script that moves by an hour is harmless, and an install or a restart at a time nobody chose is not.
- **WU-68.** *Finding the instant.* Only one question is put to Windows: what the local clock shows at an instant (`SystemTimeToTzSpecificLocalTimeEx`, S-50, with the zone of `GetDynamicTimeZoneInformation`). The difference is the **offset**, in whole minutes. The way back, `TzSpecificLocalTimeToSystemTimeEx`, is not used: it returns a time for a skipped local time too, and Microsoft advises against it where precision matters (S-25).

  For a local start time `L`, read as if it were UTC, the offsets at `L` − 15 hours and `L` + 15 hours are the two that can apply, because no zone is further than 14 hours from UTC. Each gives one candidate, `L` minus the offset. A candidate counts only if the offset *at that candidate* is the one that made it. If neither counts, the time does not occur. If both do, the earlier one is the start. An offset that cannot be read, or is over 15 hours, gives no slot.

  The device's zone is read each time and never kept across a change.
- **WU-69.** *A change of time zone* changes the slots from that moment. A slot is known by its **name**: its local date and start time, as the minutes from 1970-01-01 00:00 on the local clock. Each is used once. The agent notes every slot that it sees open, by its name and the instant at which it began, and a slot whose name was noted with another instant is not open. Nor does it count anywhere else in this section: not for the time that is left, not as the next window, and not as a missed one. So a machine that travels west does not get the same Friday window twice, one that travels back to where it began finds its window as it was, and a change between two zones with the same time changes nothing. An open window is judged again at once and may close.

  The notes are kept through a restart of the agent. A note may go once its date is more than 2 days from the local date of now, and at most 128 are kept, the latest by name. `P3.2d` stores them with the journal (WU-116).
- **WU-70.** *No catching up.* A window that passed while the machine was off, asleep, offline or unsure of the time is gone. Nothing runs late because of it. The next window is the next slot that starts after now, or the one in use now, looked for 15 days ahead: a weekly window whose time is skipped once is still found. While the time is uncertain, no next window is reported.

  When a slot passed and an update was eligible for the whole of it and no install of any update began in it, the report names the latest such slot (`missed_window`), so the console can say that a window was missed. It is looked for 15 days back. The agent keeps since when some update has been eligible without a break, and since when its windows have been what they are, and a slot counts only if both were so at its start. So neither an approval nor a new window makes a slot look missed that was before it.
- **WU-71.** Nothing installs outside a window, except what an operator asked for by name (WU-92). With no window set, nothing installs by policy. The agent reports the next slot, or that there is none. While the time is uncertain (PR-146), no window counts as open. *In signed-script mode* a slot counts only while it is open by the machine's own wall clock as well. The slot in use is the one of these that began first, and the smaller of the two times that are left counts (PF-27).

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

  *What may start a restart by policy* is one of two causes, both `ownrmm`: an outcome of OwnRMM's own that is `restart_pending`, or an eligible update that WU-41's fifth check stops because the property or the scan's warning says so, and never because something could not be read. For this cause the third check of WU-41 does not count: `restart_policy` says when a restart may happen. The second counts even when something else left the restart pending, because OwnRMM cannot go on without it. Every other need of the machine has the cause `other`. It is reported as `pending` and waits for a person.

  *A cause belongs to one boot.* The agent stores the identity of the boot (WU-114) with each cause. A cause from an earlier boot starts nothing, so a machine that its user has already restarted is not restarted again.

  *Once.* OwnRMM restarts at most once by policy for one update that is `restart_pending`. It restarts at most once by policy because of `RebootRequiredBeforeInstallation`, however many updates that stops, until the property has been read as false. If Windows still asks for a restart afterwards, the state is `pending` with `still_required`, and a person decides.
  *Once for both signs.* The warning `0x00240005` of a scan (WU-41, line 1) and `RebootRequiredBeforeInstallation` are one need and share one limit: after one restart by policy for either, there is no second until a search has ended without that warning and the property has been read as false. If Windows still asks after the restart, the state is `pending` with `still_required`. The property can be false while the warning stays, and two separate limits would then restart the machine again and again. Any boot, whoever caused it and for whatever reason, uses up this limit if the sign was there before it and is there after it. So the restart for a `restart_pending` update counts too.
- **WU-75.** *States.* Each restart has an origin: the policy, or an operator (WU-93, cause `operator`).

  | State | Meaning | Leaves it |
  | --- | --- | --- |
  | `none` | no restart is needed | a need: to `pending` |
  | `pending` | a restart is needed, and nothing has been promised | somebody is signed in and a notice may start (below): to `noticing`. Nobody is signed in and WU-79 holds: to `restarting`. The need is gone: to `none` |
  | `noticing` | every signed-in person is being shown the notice, and time is counting | a snooze: to `snoozed`. The deadline, or *Restart now* from every session: to `restarting` if WU-79 holds, otherwise to `pending`. A failed notice, or the last person signs out: to `pending` |
  | `snoozed` | somebody asked for more time | the snooze ends: to `pending`, from which a new notice with its full time may start |
  | `restarting` | OwnRMM is asking Windows to restart, or Windows accepted | a check of WU-79 fails, or Windows refuses: to `pending`. 10 minutes without a shutdown: to `pending`, reported as `restart_not_observed` |

  *A notice may start* when WU-79 holds but for its notices, no snooze is running, and, with `away_sessions` at `wait`, nobody signed in is away (WU-77).

  *A boot* moves every state to `none`. Then WU-83 decides whether a need is left. *The need is gone* when no outcome of this boot is `restart_pending`, `ISystemInformation::RebootRequired` (S-41) is false, `RebootRequiredBeforeInstallation` is false, the last scan of this process did not carry `0x00240005`, and no request of an operator is open.

  For a restart by policy, `suppress`, `observe`, `held` control, a policy that is gone and uncertain time return `noticing` and `snoozed` to `pending` at once, and the notices are withdrawn. `none` stays `none`. A snooze that was running is kept: no new notice starts before its end (WU-80).
- **WU-76.** *Several people.* Each signed-in session gets its own notice, and there is one deadline for all: `notice_minutes` after the last of them said *shown* (whoever has answered *Restart now* is not waited for). Whenever the deadline has to move, every notice is withdrawn and shown again with the full time, so no window ever shows a time that is not true. A snooze by one person snoozes for all, and counts once against the limit. *Restart now* by one person restarts at once only if every other signed-in session has also answered *Restart now*. Otherwise that answer is kept for as long as this notice is shown, and the notice goes on for the others. A snooze beats a *Restart now* that has not yet taken effect. Of two answers from one session, the first counts.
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

  For a restart by policy, also: the verified policy still allows it; the mode is `enforce` and `control` is not held; the time is certain; the cause is of this boot and still there; no restart that Windows accepted in this boot is still open (WU-82); and, for `window_only` or with nobody signed in, a window is open. None starts in the first 30 minutes after the agent's start, and none for an outcome that names no boot (WU-34). If one fails, nothing restarts and the state is `pending`.
- **WU-80.** *What is kept.* Before each change of state the agent writes the state, the cause, the boot, the snoozes used and the end of a snooze to its journal. The snoozes used and the end of a snooze belong to the need and not to the process or the boot. They are dropped when the need is gone and not before. So if the agent restarts, or the machine boots and a restart is still needed, the count goes on and no notice starts before the snooze ends. The end is kept as a server time (PR-53); without an estimate of it, the whole length of the snooze counts again from the start. A notice that was on the screen is gone, so `noticing` becomes `pending` and a new notice runs its full time.
- **WU-81.** *No catching up.* A deadline that passed while the machine slept, was off or could not tell the time is not acted on. The state is `pending`, and the promise starts again. The time of a notice is counted on a clock that stops while the machine sleeps (S-39), so a notice does not run out unseen in a closed laptop.
- **WU-82.** *The call,* in this order: the agent sends the report that says `restarting` (WU-98); it calls `Commit` if that is due; it makes every check of WU-79, for which it asks for a new look (WU-133); and it calls `InitiateShutdownW` with nothing in between. Whatever takes time comes before the checks, so that somebody who signs in meanwhile is seen.

  The agent enables `SE_SHUTDOWN_NAME` and calls `InitiateShutdownW` with a grace period of 0, `SHUTDOWN_RESTART`, and the reason *operating system, security fix, planned*. A reason of zero is not used (S-26). `SHUTDOWN_FORCE_OTHERS` is added only when somebody is signed in, because the call otherwise fails (S-26), and WU-73 has been kept. `SHUTDOWN_INSTALL_UPDATES` is never set: it would install updates that nobody approved.
  - *`Commit`.* If OwnRMM installed anything since the last boot, it calls `IUpdateInstaller4::Commit(0)` on the worker's thread. Microsoft requires that for a feature update, calls it safe for the others, and warns against calling it twice (S-7). So the journal records the call before it is made, and there is one in each boot, also when the restart after it is refused. Once it was called, no install starts before the next boot. If it has not returned after 10 minutes, the worker is `stuck` and the restart is given up. While the worker is `stuck` it is not called at all, and an operator's restart goes on without it.
  - *Refused.* If the call returns an error, including `ERROR_NOT_READY` with nobody signed in, the state is `pending` with `restart_refused`. It is tried again after the times of WU-90, with a new notice.
  - *Accepted and not seen.* A successful return does not mean that the machine will restart, and the shutdown can come long after the call (S-26). It cannot be taken back, because `AbortSystemShutdownW` works only during a grace period (S-42). So after `restart_not_observed` OwnRMM starts no notice and no restart by policy again in that boot. Only an operator can. Until the next boot, anybody who signs in is shown a notice without buttons that says that Windows may restart at any moment.
- **WU-83.** *After the restart* the agent turns each `restart_pending` outcome of an earlier boot into `installed_unverified`, scans, verifies them when WU-34 allows it and only then starts anything new. Until that scan the device is `unverified` and not waiting for a restart. If scans fail, it stays so, and nothing restarts because of it.

## 12. The notice

- **WU-84.** *What it is.* The notice is `ownrmm-agent` itself in **notice mode** (D-2), one process in each signed-in session, running as that session's user. It shows the text, the time that is left and the buttons *Snooze* (while the policy gives one) and *Restart now*. It holds no key, reads no file of the agent, opens no network connection, listens on nothing, and can only report which button was pressed. It ends at once if it runs as `LocalSystem`, `LocalService` or `NetworkService`, or in session 0, so that no window of ours ever belongs to a service. Without a pipe (WU-86) it ends without having shown a window, so nobody can use the program to show a notice that the service did not ask for.
- **WU-85.** *How it starts.* The service, for each person of WU-131, one after the other, and between two of them it reads every pipe (WU-88):
  1. takes the user's token (`WTSQueryUserToken`, S-29), and checks that it is the logon that was listed, that it belongs to that session, and that it is none of the three service accounts. If it is another logon, it starts nothing and lists the sessions again;
  2. makes a copy of the token without its privileges (`CreateRestrictedToken` with `DISABLE_MAX_PRIVILEGE`, S-51), builds the user's own environment (`CreateEnvironmentBlock`, S-30, inheriting nothing), and closes both tokens as soon as the process exists;
  3. makes a job object without a name that allows one process and ends it when the service's handle closes;
  4. calls `CreateProcessAsUserW` with the full path of its own program, handle inheritance **off**, the desktop `winsta0\default`, the system directory as working directory, `CREATE_UNICODE_ENVIRONMENT` for the block of step 2 (S-27), `DETACHED_PROCESS`, and that job in the attribute list (`PROC_THREAD_ATTRIBUTE_JOB_LIST`, S-57). So the process is in the job from its first moment, can start no child and cannot outlive the service. `DETACHED_PROCESS` gives it no console, so Windows starts no `conhost.exe` beside it (S-52);
  5. hands it the one handle (WU-130). If that fails, the process is ended and waited for like any other (WU-134).

  Windows does not let a handle be inherited across sessions (S-27), so nothing relies on that, and the handles of job, process and thread cannot be inherited by a script either. If any step fails, the process is ended, all handles are closed, and the session has no notice (WU-90).
- **WU-130.** *The one handle.* Once the process has started, the service creates an anonymous pipe whose handles cannot be inherited, keeps its read end, and duplicates the write end into the process with `DuplicateHandle` (S-31, S-32) and `FILE_WRITE_DATA` alone. That is less than the `GENERIC_WRITE` that `CreatePipe` gives, which also lets its holder change the pipe's mode and read its access list (S-53). Then it closes its own copy of the write end, so that the pipe breaks when nobody in the user's session holds it any more, and only then tells the process the handle's value (WU-86).

  **The transfer is verified by its use.** It counts as proven when *shown* has come through this pipe with the right `notice_id`, which only that process was given. Until then, and if anything here fails, nothing relies on the notice, and the restart is deferred (WU-90). The service never copies a handle back out of the process to look at it: by then the user can have put any object of their own in its place, and the service would hold that. What the handle can do is proven by a test and in the lab instead (section 16, item 7).

  The service holds the server end of the pipe. So no holder of the other end can take on the service's identity (`ImpersonateNamedPipeClient` works for the server end alone, S-54), and the service never calls it.
- **WU-86.** *What the process is given.* Its command line is `notice` followed by one argument: base64url of a JSON object of at most 4 KiB with exactly the members `v` (1), `notice_id` (16 random bytes, base64url), `message`, `seconds` (1 to 86,400), `snooze_minutes` (0 when none is left, else 15 to 1,440) and `kind` (`policy` or `operator`; the notice without buttons of WU-82 is a third kind that comes with `P3.2d`, and nothing here is said about it). That alphabet needs no quoting, and none of it is secret: the user is meant to read it. The process refuses anything else and ends.

  The handle's value cannot be there, because it does not exist until the process does. The service passes it as the description of the process's main thread (`SetThreadDescription`, S-28), in the form `ownrmm-notice:<16 hexadecimal digits>`. Rust's own start-up code names the main thread `main` before the program's first line runs, so a description set too early is lost. The service therefore sets it again every 100 ms until the process says *shown* or its 30 seconds are over. The process reads the description of its main thread every 50 ms until it has that form, uses the first value it reads if that is a pipe, and gives up after 10 seconds. Neither side has to know when the other is ready. There is no named pipe, no port and no second executable.

  The process counts the time down from the moment its window is there, on a clock that stops while the machine sleeps (S-39). At zero it says that the machine is about to restart, turns its buttons off, and stays until the service ends it.
- **WU-87.** *What it may say.* A message is exactly 24 bytes: the four bytes `ONRN`, the version 1, a kind, two zero bytes, and the 16 bytes of `notice_id`. The kinds are 1 *shown*, 2 *snooze* and 3 *restart now*. The first message must be *shown*, within 30 seconds of the start. There is no length, no text and no other kind.
- **WU-88.** *How it is read.* One thread of the service, never its loop, reads every open pipe every 200 ms, at most 256 bytes at a time, into a buffer of fixed size. Its end of the pipe is set to `PIPE_NOWAIT` (S-58), so a read answers at once, whatever is there. A look with `PeekNamedPipe` before a read that waits would not be enough: it also counts the bytes of a write that still waits for room, and whoever made that write can take it back between the two (`CancelSynchronousIo`). In the lab such a read then waited until the user wrote again. No other thread touches these handles. The service can therefore close a pipe at any moment, also when another process of that user has copied the write end and keeps it open: no read hangs, and no thread or pipe is left behind by a retry. It accepts at most 8 messages from one process. Any other byte, version or kind, a wrong `notice_id`, a second *shown*, an answer before *shown*, a part of a message that is not complete 2 seconds later or when the pipe breaks, or a ninth message is **malformed**. The service then ends that process, and the session's notice has failed.
- **WU-89.** *What an answer can do.* A valid *snooze* or *restart now* changes the state of WU-75 and nothing else. No message can start a program, name a file, change a policy or shorten anyone else's notice. An answer counts only for the notice it names, while that notice is on the screen: one that arrives after the notice was withdrawn, or names an earlier one, is dropped. A *snooze* when none is left is dropped. Of two answers from one session the first counts, and the second changes nothing.
- **WU-90.** *A lost notice defers.* The notice of a session has failed when it could not be started, did not say *shown* in time, sent something malformed, or ended before the deadline without an answer while its session went on. A pipe that breaks counts as ended, whatever its process does. Windows ends a user's programs before the session is gone, so a notice that ended has failed only if its user is still signed in 10 seconds later. In those 10 seconds it does not count as shown either. A round of which nobody knows anything for a minute has failed too (WU-133). The promise of WU-73 is then not kept, so nothing restarts: the state is `pending`, and `notice_failed` is reported. The agent tries again after 15 minutes, then after twice as long each time, up to 4 hours. Another text or another time in the policy ends neither this wait nor a snooze. The count starts again when a whole round has ended without a failure, by its deadline, by everybody's answer or by a snooze. A user who keeps closing the notice can therefore put off a restart. The fleet's view of pending restarts (WU-110) and AL-15 show it.

  A notice whose process ended after it had answered *Restart now* has not failed: that answer stands for as long as the round lasts (WU-76).
- **WU-91.** *Withdrawing.* The notices stay on the screen through `restarting`, because the last check needs them (WU-79, item 3). When the state goes anywhere else from `noticing` or `restarting`, the service ends every notice process and closes its pipes. While a notice is open, its thread lists the sessions every 2 seconds. Nothing depends on the session events of the service control manager, which can be lost.
- **WU-131.** *Who is signed in.* The service asks `WTSEnumerateSessionsW` (S-55) and leaves out session 0, which has no users, and sessions that only listen. For each other session it takes the user's token and reads `WTSINFOEX` (S-33). A token is a person. **Nobody is there only if both say so:** `WTSQueryUserToken` answers `ERROR_NO_TOKEN`, and the session has no user name. While somebody signs in, the name is there before the token. Every other answer, and a token of a service account, is a person whom the service cannot reach. For a minute they count as somebody who is signing in: the others keep their notice, and nothing restarts. When the token is there, everybody gets a new notice (WU-78). After a minute without one the notice has failed (`unreachable`). If a session is gone by the time it is asked, the whole list counts as not read, and the next one comes 2 seconds later. A person is one logon: the session's number together with the logon identifier of the token (`TokenStatistics`, S-56), so a number that Windows gives out again is somebody new. A list that cannot be read, or that has more than 256 people, means that nothing restarts.

  *Away* (WU-77) is everything but a session that is `WTSActive` and whose `SessionFlags` say *unlocked* (S-33). An unknown state counts as locked.
- **WU-132.** *What the window shows.* The policy's text comes from the server, and somebody who has taken that over must not be able to make the notice look like something else.
  - Title, heading, the time that is left, the buttons and what they do are fixed text of the program. The message stands apart in a frame of its own under the fixed words *Message from your administrator:*. It is plain text without links, in one size, scrolls inside its frame, and can neither move nor cover anything else. Under it stands, also fixed, *This notice never asks for a password.*
  - The program shows no character of the message that changes how others are read: control characters but a line feed, the marks for writing direction, line and paragraph separators, variation selectors and characters that cannot be seen are left out, and so is every mark above or below a letter after the fourth, which would draw over other lines. An `&` is an `&`.
  - It opens above the other windows and does not take the keyboard, so nobody answers it with a key that was meant for something else. It has no default button. For its first 1.5 seconds, and for 1.5 seconds after it has brought itself back, it takes no click.
  - It cannot be closed by its frame, only made small. When 5 minutes and when 1 minute are left it brings itself back.
  - After an answer both buttons are off, and it says that the answer **was sent**, and which one. It cannot say more, because nothing comes back from the service.
- **WU-133.** *What the rest of the agent sees* is a list of facts: for each person whether the notice is starting, shown and since when, answered or failed; whether somebody is away; whether the sessions could be listed; and when the thread last looked. A look counts from its beginning, so an answer that took Windows long is old when it comes. Facts older than 5 seconds count as *unknown*, and then nothing restarts. The loop gives the thread an order or takes it back, and never waits for it. So a thread that hangs in a call to Windows holds up a restart and never the agent.

  **For the checks of WU-79 no such facts are good enough,** because somebody can have signed in or pressed *Snooze* a second ago. Right before the call of WU-82 the loop asks the thread for a new look. The question has a number, and only facts that carry it, or a later one, count: every session, pipe and process was looked at after the question. If none come within 5 seconds, the state is `pending`. With nobody signed in the agent begins a round as well: it shows no notice, and its facts say that nobody is there. `P3.2c` asks such a question before it calls a round over, and `P3.2d` once more before the call.
- **WU-134.** *A notice and the agent's own update exclude each other* (UP-13). A round is open while it has a process or is about to start one, and until the last is gone. So long the agent begins no update of its own. A round without a process, because nobody is there or somebody is away, keeps no update back. No round starts from the quiet moment of an update until that is over, nor on probation (UP-19).

  *A process that does not go away.* Windows cannot always end one at once, and a user may be able to delay it. **There is at most one process for each logon:** while the last one is not gone, that person gets no new one, and after 5 seconds their notice has failed (`still_there`). 10 minutes after the last notice was in use, whatever is still there no longer keeps an update back. The exchange of the program then deals with it like with any other holder of the file (UP-20).
- **WU-135.** *What a user can do to their own notice.* It runs as them, so they can suspend it, attach a debugger, replace what it does, copy its handle, read its `notice_id` and answer in its place. All of this lies about their own session and no other: WU-73 counts it as their own answer. What they cannot do: speak for another user's session, because its process belongs to that user (an administrator can, and so can the same account signed in twice); read from the pipe, change it or open it anew; hang, fill or crash the service, because it reads at most 256 bytes at a look from each pipe and waits for none; learn anything, because nothing secret is in the process; or make a restart come that the policy does not allow, because WU-79 still asks for everything else. A suspended notice that was shown counts as shown.
- **WU-136.** *Until `P3.2d` no shipped agent shows a notice.* The program has the notice mode and what starts it, and nothing gives the order: `NoticeOrder::from_policy` answers "none" for every policy. Only a build with the feature `lab-install` takes an order from `lab-notice.json` in the agent's own directory. It shows the notice, writes to the log what came of it, and restarts nothing. The snoozes used are counted in memory until `P3.2d` stores them (WU-80).

## 13. What an operator does

- **WU-92.** *Install now.* An operator can ask for named identities, at most 64, to be installed on one device outside a window. The request is a job: it has an author, expires after at most 24 hours, starts at most once and needs a start grant (PR-147). It stands in for the window and for lines 7 to 12 of WU-63. It does not override lines 1 to 6 (WU-2, an unknown classification, a hold, a decline), `observe` or a held `control`, a need for attention, or any other check of WU-41. A `repeated_failure` alone does not stop it. It allows an install and never a restart. The job's result gives for each identity its `outcome_id`, or why nothing was tried. An identity that the newest scan does not offer, because its revision changed for example, is `not_offered`, and no other revision takes its place.
- **WU-93.** *Restart.* An operator can ask for one device to be restarted. The request is a job like that of WU-92, and it works under `suppress` too, because a person decided it. It needs no window and no certain time after its start grant. It never skips the notice: signed-in people get `notice_minutes` and their snoozes, as under `notify`. The operator chooses `away_sessions` for this one request. It is `wait` unless they say otherwise, and the console shows how many people are signed in or away. With `observe` or a held `control` by another manager the agent refuses it with the reason, because something else owns restarts there. `wua_stuck` does not refuse it. If the policy's `notice_minutes` or any snooze setting is unknown to the agent (WU-54), it refuses the job with `unknown_setting`, because it cannot tell what was promised. It needs no signature in signed-script mode either (Q-156).

  The expiry limits only the start. The job then runs until the machine has booted again, which is its success, or until 24 hours have passed, when it fails as `restart_not_done` and the operator's origin is dropped. A boot that somebody else caused in that time is a success too.
- **WU-94.** *Who.* Approving, holding, declining, withdrawing a decision, recording an exception (WU-107) and WU-92 are the row "Approve, decline or hold an update". WU-93 is "Request a reboot". Changing this family's settings is "Create, edit or assign a policy". A decision at the `global` level is a `super_admin`'s. A foreign tenant's device, update history or decision is `404` (TM-24). *The owner decided as Q-122 that an exception uses the approval row.*
- **WU-95.** *Preview, then commit.* Before a decision is saved, the server shows what it would change: how many devices, in which rings, and which updates would become eligible or stop being so. The preview names the tenant's `policy_revision` and the platform's global version, `base_tenant_revision` and `base_global_version` (MT-117), because either can change the answer. The commit must send both back, and the server refuses with `409` if one has moved, so that the operator looks at a fresh preview. The commit takes the locks of MT-95, writes the decision and its audit entry, and raises `policy_revision`, in one transaction.

  A decision at the `global` level belongs to no tenant. Its preview counts devices over all tenants and names the global version alone, and its commit raises that version. It is the one counter that every change at the `global` level raises, whether or not this family has a global policy.
- **WU-96.** *Audit.* Every action of this section writes one audit entry in the same transaction, with the actor, the key, the level and target, the reason, and the value before and after (MT-72). A decision that widens or narrows what an outer level set says so in its entry (`outer_effect`): what the wider levels say about the same key is compared with what counts from now on. The wider levels are those that hold the whole target: `global` and `tenant` for a site, a ring or a tag, and every wider level for a device. Both sides are folded as in WU-61, and **what is compared is how far the approvals reach together**: the highest limit among those that are heard, from the narrowest on and up to the first hold or decline. Further `widens`, less far `narrows`, and as far is the `same`. A hold or a decline that comes first reaches nothing. An approval that reaches less far than a wider one is therefore the `same`, because the wider one speaks for the rest. The member is absent where no wider level has a decision for the key. A change that a lock voids (MT-56) is written with `refused_by`, the level that holds the lock.

  *For a withdrawal,* what counted until then is compared with what the wider levels say, which counts from now on. So taking a device's hold away under its tenant's approval `widens`, and taking away an approval that reached further than the tenant's `narrows`. It never has `refused_by`. An entry also says how many devices were compiled again and how many of them got another policy.

  A decision for a ring or a tag can be void on some of its devices only, by the lock of a site for example. The entry names a lock only of a level that holds the whole target, and the preview counts the rest (WU-125).

  A change of the *settings* of this family, on a policy or an assignment, is audited like one of any family: the entry names the family, the level, the target and the versions before and after (`policy.update`, `policy_assignment.set`).
- **WU-97.** *Bounds.* A tenant has at most 2,000 decisions and a device's compiled policy at most 512. A change that would pass either is refused when it is saved. A decision at the `global` level cannot be checked against every tenant then, and MT-55 says what happens: a device whose limit it would pass keeps the policy it has, and the server raises an alert. A decision made at the wrong level is removed or replaced, never edited in place, so its history stays whole.

- **WU-126.** *Room for a global hold.* A device whose policy passes a limit keeps the one it has (MT-55). A hold for all tenants must not end there. So the bounds of WU-97 are divided:
  - at the `global` level there are at most 128 decisions;
  - a device gets at most 256 keys from its own tenant's decisions, and 128 and 256 stay below its 512;
  - after a change of a decision, of a policy of this family, of a placement or of a tag, a device's whole document has at most 196,608 bytes, compiled as if its agent listed every family. The other 65,536 of PR-92 are for the 128 global decisions, 512 for each. That is enough because the document does not hold what a lock voids (PR-194): otherwise one locked hold could write every decision of a tenant into it that a hold on the device had hidden.

  The server judges every active device that the change reaches, and an imagined one for each combination of a site and a ring in which either has a decision, because a device may enroll there tomorrow.

  *Only what makes it worse is refused.* Each bound is judged for itself: a change is refused with `409` if the value after it is over the bound and higher than before. A document that is past a limit and cannot be compiled is measured all the same, before and after, so that what repairs it is seen to make it smaller. While a policy above a device cannot be read, nobody knows how long its document would be, and only its keys are judged: they come from no policy, and a policy that is repaired must not find more than a device takes. A withdrawal is never refused. A device that cannot be compiled even so keeps its document and its alert (MT-123).

  *What remains:* a change of a Defender policy is judged by PR-92 alone for a device whose agent does not list this family, and by the 196,608 for one that does. A *global* change of another family can use up the room, and then the alert of MT-123 says so.
- **WU-123.** *A locked decision binds other levels.* So whoever makes one, and whoever replaces or withdraws one that is locked, must also be allowed by the row "Create, edit or assign a policy". A technician is refused with `403` (*Q-189*), and the preview refuses it in the same way.

  A narrower decision that differs from a locked one is stored and says nothing at all while the lock is there (MT-56). That is so also where the locked one is an approval that does not cover a later revision: a hold below it does not stop that revision. The preview therefore says in plain words that the decision has no effect, and at which level the lock is.
- **WU-124.** *How a decision ends.* It is withdrawn, with a reason of its own, or it is replaced by another for the same key at the same level and target. Its row then moves to the history, with who ended it, when, how and why. The new one has an identifier of its own, and its version is one more than that of the one it replaces; a first one has version 1.
  - *A request for what is in force already* (the same decision, limit and lock) changes nothing, **also with another reason.** The identifier of a decision is part of a device's policy, and a new approval gives a failed update new attempts (WU-36). A corrected spelling must not do that on every machine. Whoever wants a new approval withdraws the old one first. An approval with another limit or another lock is a new one, and gives new attempts. That is meant.
  - *A tag that is deleted* ends its decisions in the same transaction, and the entry for the tag counts them. That is a change of the policy of the devices that carried it, like the end of an assignment, and its preview says how many decisions end.
  - *A site* with a decision in force cannot be deleted, as one with a policy cannot.
  - *A device that is revoked* keeps its decisions. They reach nobody, count towards the bound of the tenant, and can be withdrawn. No new one can be made for it.
- **WU-125.** *What a preview counts.* All of it is for the active devices that the decision is for:
  - how many there are, by ring, and how many of them never sent a snapshot or have one that is not current (WU-25);
  - **on how many it will do nothing yet:** those whose agent does not list this family, so that nothing is sent to them (PR-95), and those whose policy only observes;
  - how many were offered an update that the key matches;
  - for each update whose decision (WU-63) changes on some device, from what to what, and on how many devices. That includes one that changes only because another supersedes it (WU-50);
  - on how many devices a wider lock voids the decision (WU-123), for each level that holds one;
  - for an approval, the limits of WU-121.

  The server judges with its own time and each device's last snapshot, also one that is not current. It does not know what only the device knows (WU-64), so the numbers say what the policy does, and not when something will install. In signed-script mode the preview of a hold or a decline also says that it needs a signature, from the step on that builds it (`P4.7`, section 9 of [protection-floor.md](protection-floor.md)).

  The preview of a decision in a tenant reads one snapshot of the database. *At the `global` level* the server reads one tenant after another, in the order of their names, until it has read the bound of MT-187, and says how many it read and whether there are more. A device that keeps an older policy, because what its agent takes is past a limit after the change or cannot be read (MT-186, item 8), is counted as not judged: what is decided now does not reach it. So is one whose last report cannot be read. Neither stops anything. The limits of an approval need no policy, so they are read in a tenant whose policies cannot be read as well. A hold, a decline and a withdrawal need no report, so a tenant that cannot be read never keeps one of them from being saved.
- **WU-129.** *What the first preview of an approval does.* Nobody knows the limits before a preview has listed them (WU-121). So a preview may ask about an approval without a limit. The server then judges the limit that most devices report, and among those that equally many report the one that reaches least far, and names it in its answer. The request that decides must name a limit, and the server never fills one in. If no device reports a limit, the preview says so by an empty list, and changes nothing in its counts. A preview that names a limit which no device reports is refused like the commit (`409`).

  A device can also report updates that nobody else has. So a preview counts at most 2,000 different changes, names the 100 on the most devices and at most 100 limits, and says when there are more.
- **WU-128.** *An exception* (WU-107) is written once. Nobody changes or removes it, and a wrong one is answered with another. It changes no policy and no `policy_revision`. Its audit entry names the key, the target and the reason.
## 14. What the agent reports

- **WU-98.** *One report.* The agent sends `patch.report` (PR-192) after every scan attempt, every change of an outcome, every change of the restart state, and every change of policy, `manager` or source. It sends at most one a minute, and the newest state replaces what was not yet sent. A report that says `restarting` does not wait: it is sent before the call of WU-82, which waits for it for at most 5 seconds. It carries the latest attempt, the snapshot (at most 128 updates; one that is cut is incomplete, WU-22), the outcomes the server has not confirmed (the 64 oldest first, the rest in the next reports), the restart state and the next window. A report is a statement of the device about itself (DF-58).

  Between scans the agent looks at `manager`, the source and the need for a restart, at its start and then every 15 minutes, on the worker's thread and only while no operation runs. A look that differs from the last report makes a new one. It is no scan: it changes neither the attempt nor the snapshot, each of which keeps the source it came from. The report's own `source` is what the last look or scan found. The need for a restart is `ISystemInformation::RebootRequired` (S-41).

  *`control` when nothing is enforced.* It is `observe`, whatever `manager` says. Two reasons are reported as `held` in either mode, because the agent then cannot even scan: `wua_stuck` (WU-29), and `wua_unavailable`, when the last attempt failed because the interface is not there (`0x80040154`) or the update service is disabled (`0x80070422`). An agent on a system without this interface at all sends no report.

  *Until `P3.2d`* a shipped agent has no outcomes but observed ones (WU-34) and never restarts anything. `automatic_updates` is `left`, `policy_sha256` is absent, and a restart that is needed is `pending` with the cause `other`, since the moment the agent first saw it. `attention` is reported from the start. Once an install of OwnRMM's own is `restart_pending`, the cause is `ownrmm`, whatever Windows says of the machine as a whole.
- **WU-116.** *What the agent keeps, and how a report gets there.* The latest report, whether the server confirmed it, the next sequence and the evidence of WU-48 are one record, written atomically before the report is sent. A new report is made only when something changed and gets a new identifier and the next sequence; it replaces one that was not confirmed. A report that is sent again is the same, byte for byte. It is sent again on every new connection, and after 30 seconds without an answer, until the server confirms it. A record that is missing or fails its check is lost as a whole: the agent starts again at sequence 1, the server answers `stale`, and the agent sends its present state under the next free sequence, without a new scan. When the device is enrolled anew or its identity is reset, the record is erased, so that nothing of one tenant reaches another. A moment in the record is never converted to another clock later, because the server would take an old snapshot for a new one (MT-158, item 2). Outcomes that the last confirmed report did not carry count as a change, so that the 65th does not wait for something else to happen.

  *The journal* (WU-38) is a second record with a check of its own, so that neither is lost with the other. It holds every outcome that is open or not confirmed, how often each revision was tried and in which slot, how many empty searches in a row an outcome has seen (WU-34), whether the machine has booted since, which updates the last complete scan offered and by which source (at most 2,048 with those still looked for), and whether an install runs and in which boot. Later steps add the restart limits, the call of `Commit` and what WU-16 wrote. It holds at most 1,024 outcomes; when it is full, nothing starts. None is observed once it is half full, so that they never stop an install. One without room is looked for again, and is lost if it has been replaced by then. It remembers the tries of at most 1,024 revisions and forgets first those that are neither offered nor open.

  *A journal that is there and fails its check* is set aside. Each revision then has one attempt left, because nobody knows how many it had, and no restart by policy starts before the next boot. The state is in doubt as after every start (WU-31).

  *A new enrollment* erases outcomes, tries and what was offered. What belongs to the machine stays: that an install runs, the restart limits, `Commit`, and the values of WU-16. The result of an operation that was started before it is not recorded, so that it never reaches the new tenant.
- **WU-99.** *Quiet during planned maintenance (AL-21).* The server holds back the notification of a `device_offline` incident, for one device, only while all of these are true:
  - the policy that the server last sent it says `enforce` and a `restart_policy` other than `suppress`, or an operator's restart of it is running;
  - its last report says that it is `restarting` or has a `restart_pending` outcome;
  - the present time is in the window which that report named, or within 30 minutes of the server's receipt of a `restarting` report.

  A device reports its own window, and a stolen or compromised one could name a window of years. So a reported window counts only if its length is that of a window in the policy that the server sent. That makes it at most 24 hours, and a device that is offline cannot name another. The incident and every event are recorded as always. At the end of that time a device that is still offline is notified at once, as a device that has just reached its threshold. Nothing else is held back: a Defender, administrator, disk or remote-access alert is delivered as at any other time.

## 15. What the server may claim

- **WU-100.** *Evidence.* For each device and identity the server keeps: when it was first and last offered, its release evidence with the kind, each attempt with its result and the policy that allowed it (PR-213), and the time it was verified. It also keeps the decisions and exceptions that applied, with author and reason. A row is never rewritten to say something better. What is unknown is stored as unknown.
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

`P3.1c` answered items 1, 5, 6, 9 and 12 on the same day, on Windows 10 Pro 22H2, Windows 10 IoT Enterprise LTSC 21H2, Windows 11 Pro 26H2 and Windows Server 2019. An update was removed there by hand, so that it was offered again.

`P3.1b` answered items 2, 3, 4, 10, 13, 14 and 16 on 2026-12-22. It asked as `SYSTEM`, on Windows 10 Pro 22H2 (19045.6456, with a restart pending), Windows 10 IoT Enterprise LTSC 21H2 (19044.7943), Windows 11 Pro 26H2 (26300.10253), Windows 11 IoT Enterprise LTSC 24H2 (26100.10253) and Windows Server 2019 (17763.9625). Test policies were set on disposable machines only, by hand and not by the agent.

1. **Does Windows restart by itself after an install through this interface?** S-14 says that its own orchestrator restarts "in most cases". *Answered as far as hours go: it did not, and `AUOptions` 2 made no difference to that.* What Windows plans can be seen: it enables the tasks `Reboot_AC` and `Reboot_Battery` under `\Microsoft\Windows\UpdateOrchestrator` with a time.
   - *Windows' own install.* On Windows 10 Pro, where Automatic Updates had installed the cumulative update, both tasks were enabled at once, for 23:21 the same evening.
   - *An install through this interface, nothing set.* On Windows 10 LTSC the agent installed an update that Automatic Updates would install too, and the machine then waited for its restart for an hour, outside the active hours and with nobody signed in, after a scan by Windows' own orchestrator. No task was enabled and nothing restarted. The same on Windows 11 Pro for 60 minutes.
   - *With `NoAutoUpdate` 0 and `AUOptions` 2.* The same: 30 minutes on Windows 10 LTSC. On Windows Server 2019, which comes with `AUOptions` 3, 20 minutes.

   So WU-16 keeps its value, and the hold is needed for what Windows installs by itself, not for what OwnRMM installs. The cautious reading stays: WU-73 is a promise about OwnRMM's own restarts, and the console says so, until `P3.2d` has watched a machine through a night and a maintenance window of Windows. (`P3.1c`, `P3.2d`)
2. **Which source answered** when a scan-source policy (S-15) sends different kinds of update to different places. *Answered.* A search result does not say, and one search asks all of them. A WSUS server appears as a managed service, `3da21691-e39d-4da6-8a4b-b43877bcb1b7`, which is the default of Automatic Updates. With a scan-source policy that service stays registered and Windows Update is the default instead, and a WSUS server that did not answer still showed as a warning, even with all four kinds set to Windows Update. Those are the signs WU-13 uses. A policy that was only just written has no effect until Windows reads it. (`P3.1b`)
3. **The category of a feature update,** and whether any security update carries more than one classification. *Answered in part.* Windows itself lists a classification `Upgrades`, `3689bdc8-b205-4af4-8d4a-a63924c5e9d5`, among the root categories of a search, and a new WSUS server lists the same name and identifier once it has fetched Microsoft's categories. No lab machine was offered a feature update, also not with a policy that asked for Windows 11 25H2, so none was seen carrying it. One that carries something else is `unknown`, which installs nothing and reads as `unverified`. Every one of the 41 updates seen had exactly one classification. The first machine that is offered a feature update confirms the identifier (`P7.4` at the latest). (`P3.1b`)
4. **Does `LastDeploymentChangeTime` change with a revision,** and how fine is it? *Answered in part.* It is a whole day, 00:00 UTC, for every update seen. It belongs to a deployment and not to a revision: one identity and revision came back with five different days (WU-115). No update was on offer in two revisions, so whether a new revision moves it was not seen. WU-48 does not depend on it, because each revision has its own evidence. `P3.2a` looks again when a lab machine is offered a second revision. (`P3.1b`, `P3.2a`)
5. **What does a search for one identity return** once that revision is installed, replaced or withdrawn? *Answered for the first two.* Installed: the revision, with `IsInstalled` true. Installed and waiting for its restart: the revision with `RebootRequired` true, and `IsInstalled` false on Windows 11 and Server 2019. On Windows 10 it was false right after the install and true later, beside the same `RebootRequired`. Replaced, tried with four earlier Defender updates: nothing, code 2 and no warning. An identity that never existed: the same nothing. So nothing found means nothing by itself, as WU-34 has it. No update was withdrawn while we looked. (`P3.1c`)
6. **Does an install go on when the process that asked for it dies,** and does `IsBusy` then say so? *Answered: yes; and not on Windows 11.* On Windows Server 2019 a process was killed 6 seconds into an install. `IsBusy` stayed true for another process for the 10 seconds until Windows was done, and the update then waited for its restart. The agent's own service was killed in the same way: `IsBusy` was true until 2 seconds after its next process had started, and that process found the update waiting for its restart, and verified after one. Windows 10 Pro said true in the same way. **On Windows 11 26H2 the second answer is no:** another process, asking every quarter of a second, was told false from the start to the end of three installs. A second process that wanted to install meanwhile was made to wait by Windows until the first had ended. (`P3.1c`) An ordinary restart in the middle of an install: on Windows 10 Windows held the restart until a short install had ended, and the agent still heard its result. On Windows 11 the restart broke off the install of the cumulative update after 45 seconds, and nothing of it was left. (`P3.1`)
7. **The handoff of WU-86:** whether the service can set the description of a thread in another session, whether the process reads the same value back, and whether a pipe handle duplicated with write access alone can be written and not read. *Answered: yes, all three,* on Windows 10 LTSC 21H2, Windows 11 Pro 26H2 and Server 2019, with two people signed in. The access of the handle was `0x2`, which is `FILE_WRITE_DATA` and nothing else, and more rights were refused with error 5. On Windows 10 reading, looking, changing the mode of the pipe and its access list were tried too and refused in the same way. (`P3.2c`)
8. **Whether `WTSINFOEX` tells locked from unlocked reliably** (S-33) on each version, with fast user switching and over Remote Desktop. An unknown state counts as locked. *Answered: yes,* on Windows 10 LTSC 21H2, Windows 11 Pro 26H2 and Server 2019. An active session was *unlocked*, at the console and over Remote Desktop, and *locked* after `LockWorkStation`. On Windows 10 and Windows 11 a disconnected session was *locked* too, and *unlocked* again once it was back at the console. At the sign-in screen, with nobody signed in, Windows also said *locked*, and there `WTSQueryUserToken` answered `ERROR_NO_TOKEN` and the user name was empty. (`P3.2c`)
9. **Whether a cumulative update needs `IUpdateInstaller4::Commit`** before the restart. The page requires it for a feature update. *Answered: no.* On Windows 11 the cumulative update of Windows was installed twice, once by the agent, and was complete after a plain restart each time (26300.10251 became 26300.10253). The .NET updates on Windows 10 and Server 2019 were too. `Commit` was never called. WU-82 may still call it, which Microsoft calls safe. (`P3.1c`)
10. **Whether cumulative updates carry `MsrcSeverity`.** *Answered: those of Windows do not.* The cumulative update of Windows had none on all five machines. The .NET updates for Windows 10 and Server had `Important`, those for Windows 11 had none, and an ESU preparation package had `Critical`. By severity alone the most important update of each month would have no target, so the owner decided that it takes the one for critical (WU-106, Q-125). (`P3.1b`, `P3.3`)
11. **The day on which each ESU year ends.** The pages give the start and the longest duration. (`P3.3a`)
12. **Whether the connection's cost can be read as `SYSTEM`** with nobody signed in. *Answered: yes, on Windows 10 and 11.* `INetworkCostManager::GetCost` gave `0x1` (unrestricted), and `0x2` (fixed) once the connection had been marked as metered and the machine restarted. Windows Server 2019 has no such interface: `E_NOINTERFACE`, also with the network list there. WU-45 says what that means. (`P3.1c`)
13. **Where an MDM service's update values and the Configuration Manager client show themselves** to a program. *Answered for MDM, by its own Windows interface.* Policies written through the MDM bridge (`MDM_Policy_Config01_Update02`) appeared where WU-14 says, with `_ProviderSet`, and lost that mark when they were removed. `IsDeviceRegisteredWithManagement` answered *no* on all five machines, Server 2019 included, though its page names no server. A real enrolment was not tested, because it needs an outside service. The Configuration Manager client was not tested either. (`P3.1b`)
14. **What a search returns once a successor is published,** now that potentially superseded updates cannot be asked for (WU-51), and whether `SupersededUpdateIDs` then names the predecessor. *Answered.* Only the successor. It names the predecessor for Defender definitions, .NET updates and the removal tool, and never for the cumulative update of Windows. WU-51 and WU-112 say what follows. (`P3.1b`)
15. **What `InitiateShutdownW` answers with nobody signed in** and fast user switching on. S-26 names `ERROR_NOT_READY`. (`P3.2d`)
16. **What a search returns while somebody has paused updates in Settings.** Raised by the third reading. *Answered.* It ends with code 2 and no warning of its own, and the cumulative update of Windows is simply missing. On Windows 10 Pro 22H2 the update that was offered before and after was gone while `PauseQualityUpdatesStartTime` and `PauseQualityUpdatesEndTime`, which Settings writes together, were set and the end lay in the future. The end alone, the other pause values alone and a pause that had ended changed nothing. The agent goes by the end alone, which is the careful side. Without the reason `paused` (WU-22) such a machine would read as `current`. (`P3.1b`)
17. **What Windows says while it finishes or takes back an update after a boot.** Raised by the reading of `P3.1c`. *Answered in part.* A file that the boot needed was taken away by hand, so that Windows had to roll the cumulative update back. On Windows 10 22H2 its own marks for a restart that is due (`RebootRequired` of Automatic Updates and `RebootPending` of the servicing stack) were gone 15 seconds after the boot; one second later TrustedInstaller restarted the machine by itself, and after that boot the Setup log had `0x80070002`. On Windows 11 26H2 TrustedInstaller restarted it in the same way. After the last boot, searches ended with code 2 and no warning, with `IsBusy` false and no restart due, while the servicing processes were still at work, for an update that was there and for one that was not. *Not seen:* a search that calls the update settled between the two boots. The one that was tried there ended with `0x8024001E`, because the machine was already going down. On a slower machine that time is longer, so WU-34 waits. Windows' own update history changed the entry of the install from a success to `0x80070002` afterwards. (`P3.1`)

## 17. Which rule serves which step

Every criterion of `P3.1b` to `P3.3c`, and the rules it is built from. A step that finds no rule for something it must do fixes this document first.

| Step | Criterion | Rules |
| --- | --- | --- |
| `P3.1b` | KB, title, categories, severity, size, state, restart pending | WU-5 to WU-11, WU-115, WU-98, PR-192, MT-158 |
| `P3.1b` | source reported, WSUS and Group Policy never fought, source never changed | WU-12 to WU-17 |
| `P3.1b` | when it scans, on its own thread and inside a limit | WU-18, WU-19, WU-26 to WU-29, WU-116 |
| `P3.1b` | offline, WSUS unavailable, externally managed, empty scan, changed revision | WU-24, WU-14, WU-15, WU-23, WU-6 |
| `P3.1b` | last successful scan kept apart from a failed attempt | WU-20 to WU-22, WU-25, WU-37 |
| `P3.1c` | own COM thread, time limits, cancellation, loop never blocked | WU-26 to WU-29, WU-117 |
| `P3.1c` | result of each item, partial success, late callback | WU-30, WU-32, WU-33 |
| `P3.1c` | busy WUA, pending restart, licence terms, attention, low disk, metered | WU-41 to WU-45, WU-118 |
| `P3.1c` | intent stored first; no two operations that change the machine | WU-38 to WU-40, WU-114, WU-116 |
| `P3.1c` | nothing installs without a policy that says `enforce` | WU-4 |
| `P3.1c` | scan before any retry after an uncertain end | WU-28, WU-31, WU-34, WU-36 |
| `P3.1` | lab: Windows 10, 11 and Server, a failed install, a restart in the middle of one | WU-31, WU-33, WU-34, WU-83, section 16 |
| `P3.1` | each revision compared with what is installed after the restart; a batch closes nothing; unresolved kept apart; what OwnRMM did not install | WU-32 to WU-35, WU-83 |
| `P3.2a` | rings, classifications, approve, decline, hold at any level | WU-52 to WU-64, WU-113, WU-119, WU-120, PR-194 |
| `P3.2a` | missing evidence, hold against approval, supersedence | WU-48 to WU-51, WU-63 |
| `P3.2a` | windows over midnight, skipped and repeated times, change of zone, resume | WU-65 to WU-71 |
| `P3.2a2` | overrides in the audit log | WU-96, WU-124, WU-128 |
| `P3.2d` | the agent acts on the policy: it lists the family, reads the zone, keeps its slots, and the calls that install are compiled in | WU-4, WU-16, WU-57, WU-68, WU-69 |
| `P3.2b` | an operator's *install now*, and which policy allowed an install | WU-92, PR-191 item 4, WU-100 |
| `P3.2d` | an operator's restart | WU-93 |
| `P3.2b` | the permission row of each action, foreign device, concurrent change needs a fresh preview | WU-58, WU-94, WU-95, WU-97, WU-121 to WU-128 |
| `P3.2c` | the notice process, its handle, its messages, its failures | WU-84 to WU-91, WU-130 to WU-136 |
| `P3.2d` | the hold on Windows' own automatic updating | WU-16 |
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
7. **The notice's pipe** (`P3.2c`): each malformed message of WU-88; an answer after withdrawal; a process that never speaks, one that floods and one that is ended by its user; another process of that user that keeps a copy of the write end, over ten retries; a write that is taken back while the service reads; somebody who signs in and whose token comes later; a process that Windows cannot end.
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
| S-49 | Windows Update error codes by component | 2018-09-18 | `deployment/update/windows-update-error-reference` |
| S-50 | SystemTimeToTzSpecificLocalTimeEx (read 2026-12-25) | 2018-12-05 | `win32/api/timezoneapi/nf-timezoneapi-systemtimetotzspecificlocaltimeex` |
| S-51 | CreateRestrictedToken (read 2026-12-25) | 2018-12-05 | `win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken` |
| S-52 | Process creation flags (read 2026-12-25) | 2025-07-14 | `win32/procthread/process-creation-flags` |
| S-53 | Anonymous pipe security and access rights (read 2026-12-25) | 2018-05-31 | `win32/ipc/anonymous-pipe-security-and-access-rights` |
| S-54 | ImpersonateNamedPipeClient (read 2026-12-25) | 2018-12-05 | `win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient` |
| S-55 | WTSEnumerateSessionsW (read 2026-12-25) | 2018-12-05 | `win32/api/wtsapi32/nf-wtsapi32-wtsenumeratesessionsw` |
| S-56 | TOKEN_STATISTICS (read 2026-12-25) | 2018-12-05 | `win32/api/winnt/ns-winnt-token_statistics` |
| S-57 | UpdateProcThreadAttribute (read 2026-12-25) | 2021-02-02 | `win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute` |
| S-58 | SetNamedPipeHandleState (read 2026-12-25) | 2018-12-05 | `win32/api/namedpipeapi/nf-namedpipeapi-setnamedpipehandlestate` |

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

**Fourth reading, for `P3.1c`, the same day.** Another reader, with a fresh context, read the rules that `P3.1b` had changed last and everything this step is built from, with the types, the scanner's code and eighteen cases, but without the reasons of either author (Q-87). They found 2 critical, 17 major and 12 minor problems. All are corrected above except those named at the end.
- *Critical:* nothing ordered the lock, the checks, the intent and the call, so an install could have started after its window had closed (WU-41). A scan from before a person's own restart could have asked for another one (WU-41).
- *Major, for this step:* there was no permitted way to install anything before `P3.2a`; the line for a pending restart could never apply; nobody held the machine for an install that outlived the agent; a refused install had no outcome, no pause and a code that was misread; a cancelled download was judged like an install; it was open whether a download is an attempt, where the live update comes from, what happens when its content is gone, whether a foreign restart blocks installs, and what the journal holds and what losing it does; closing a laptop would have cancelled a healthy install; four reasons had no name in the report; one bad outcome blocked all reports; the lock could not hold a local uninstall (WU-4, WU-27, WU-28, WU-31, WU-33, WU-34, WU-36, WU-39, WU-41, WU-45, WU-116 to WU-118, PR-192, PR-193).
- *Major, for later steps:* the limit on restarts left out OwnRMM's own first one; an unreadable property could have restarted a machine; the hold of WU-16 could have outlived everybody who wanted it, and no step built it (WU-16, WU-74, WU-75, WU-79).
- *Left to a later step:* the report does not say which policy allowed an install, and the agent forgets it once the outcome is confirmed. `P3.2b` adds it, before any policy can install (section 17). An outcome that the server holds as open for ever, because the agent lost its journal, is `P3.3a`'s.
- *Raised for the owner:* whether a pause set in Settings stops installs (Q-126), and whether a laptop on battery installs (Q-127). The owner kept both defaults on 2026-12-22: the pause stops them, and no install by policy starts on battery.

The lab then changed five things that no reader could have known: Windows 11 says that it is not busy in the middle of an install (WU-31), and searches without a warning while a restart is due (WU-20), Windows calls deleted content downloaded (WU-118), Windows Server 2019 cannot say what a connection costs (WU-45), and a success can be none at all (WU-33).

**Fifth reading, of the changed rules against the code.** The lab had changed WU-20, WU-31, WU-33, WU-36, WU-45 and WU-118 after the fourth reading, and this is the first code that changes a machine. So another reader, with a fresh context, traced the changed rules through the code. They found 1 critical, 9 major and 8 minor defects. All are corrected, and each of the ten has a test that fails without its correction.
- *Critical:* after the agent had ended in the middle of an install, a script that was waiting could start beside it, because the lock was only set after the first frames of the new connection (WU-39).
- *Major:* an install that had passed its limit was no longer waited for after a restart of the agent; a pause set after the last scan was not seen; a window whose scan had failed installed on an old one; a preparation that failed was repeated in a loop of online scans; the agent's loop span without a pause while it waited for an earlier install; a look that hung, or a thread that died, stopped everything without a word; a scan that hung gave up the lock of an earlier install; an accepted uninstall and a waiting script were passed over by the next install; and something prepared for one enrollment could have been carried out for the next (WU-18, WU-26, WU-31, WU-39, WU-41, WU-116).
- *Minor:* a lasting boot key was not removed, a licence could read as accepted when it was not, an update service that could not be read counted as nobody's, and several entries of one update that disagree could have verified it (WU-14, WU-43, WU-114, WU-115).

The sixth reading checked these last corrections.

**Sixth reading, for `P3.1`, of the last corrections and the rules they rest on.** Another reader, with a fresh context, traced the corrections of the fifth reading. Sixteen of its eighteen were right and two only in part. They found 3 major and 6 minor faults, and no critical one.
- *Major:* a `restart_pending` that was found after a boot was undone by the next look; a slot whose first install was held up for four hours lost the rest of its window; and the first search after a boot was final, although Windows may still finish the update or take it back (WU-18, WU-34).
- *Minor:* a pause that had ended still counted; entries that disagree hid a restart; a scan that timed out left "restart first" standing; a script without a connection blocked installs; two rules shared one counter; a late download changed a final outcome (WU-30, WU-34, WU-39, WU-41, WU-118).

**Seventh reading, of the answers and of the outcomes `observed`.** A second fresh reader found 2 major and 6 minor faults.
- *Major:* at the end of the half hour the next install went before the scan that should verify the last one, and an outcome that a search had found to wait for a restart outlived the restart (WU-34, WU-83).
- *Minor:* a scan that ran when the half hour ended was not followed by another; entries of one successor that disagree proved it; a change of source ended the search for an update; and three rules said more than the code does (WU-34, WU-39, WU-43, WU-116).

The corrections of the seventh reading were read by nobody but their author. Each fault in the code has a test that fails without its correction, and the lab ran the final program.

**Eighth reading, for `P3.2a`, 2026-12-25, before the code** (Q-87). A reader with a fresh context read sections 7 to 10 with sixteen cases and without the author's reasons. They compared the method of WU-68 with a search minute by minute over every zone of the IANA data from 1995 to 2037, and found no difference. They found 2 critical, 5 major and 9 minor problems. All are corrected above.
- *Critical:* an old approval on a device hid its tenant's hold on the next revision (WU-61, PR-194). An approval by KB also covered what is released later on the same day (WU-62).
- *Major:* an older update could install while its successor waited for a restart, or after the server had confirmed it (WU-50); nothing said how this family is decoded (WU-54, PR-171); two clocks with overlapping windows had no answer (WU-71, PF-27); an approval or a new window made earlier slots look missed (WU-70); and the audit entry compared a decision with a wider one that need not exist (WU-96).
- *Minor:* no bound for the time that is left, slots of another zone in the report, `low_disk` in two rules, warnings that judged windows one by one, and forms and orders that were not said (WU-50, WU-60, WU-66, WU-69, WU-119, WU-120).

**Ninth reading, of the code against the rules, the same day.** Another reader traced each rule through the code and made 50 changes to it to see whether a test notices. They found no critical fault, 1 major and 4 minor ones. All are corrected, and what no test had noticed has a test now.
- *Major:* the journal kept only the approval that spoke, so taking it away made the one behind it look new and gave three more attempts (WU-36). The approvals behind another one are now all carried (WU-61).
- *Minor:* the compiler took decisions of two tenants, whose document every agent refuses; an unknown decision behind an approval was not reported; `null` was taken for a later setting, and the days of a saved window had to be in order; and the kind of the source was not looked at again (WU-48, WU-54, WU-120, PR-194).

The corrections of the ninth reading were read by nobody but their author.

**Tenth reading, for `P3.2b`, 2026-12-25, before the routes** (Q-87). A reader with a fresh context read WU-121 to WU-128, PR-213 and MT-181 to MT-188 with fourteen cases and without the author's reasons. They found 2 critical, 13 major and 12 minor problems.
- *Critical:* the limit of an approval was the highest value that any device reported, so one compromised machine could have had every later revision approved for a whole tenant or for all of them (WU-121, WU-122). And a global hold could have passed the limit of 512 on a device that then kept its old policy and installed the update (WU-126).
- *Major, corrected:* a device over a limit could not have been repaired one decision at a time, the size of the document was judged nowhere before `P3.2d`, and the limits of this family could have kept a device from a Defender policy (WU-126, MT-186); a deleted tag ended its decisions without a word (WU-124, MT-186); a new reason alone would have given every failed update new attempts (WU-124); the preview counted devices that will never see the decision, and the global one had neither a bound nor an answer for a tenant that cannot be read (WU-125, MT-187); and the older rules still spoke of Defender alone (MT-186).
- *Minor, corrected:* a withdrawal had no reason of its own, and its effect was always `same` (WU-96, WU-124); decisions for revoked devices, a lock on some devices of a tag, a verified outcome that gets its hash later, one counter for the built-in values of two families, and what `active` means.
- *Not taken:* a narrower hold that a locked approval voids does not come alive for a later revision. A lock voids what differs from it (MT-56), and the preview says so (WU-123). The hash of an outcome does not come with the approval that allowed it: the history has the decisions with their times (PR-213). The number of exceptions of one operator has no bound of its own.
- *Left to a later step:* a restore brings back approvals that were withdrawn and forgets holds that were made since, as it does with every policy (MT-181). That a hold needs a signature in signed-script mode is said by `P4.7`.

**Eleventh reading, of those corrections and of the code of `P3.2b1`, the same day.** A second fresh reader computed the sizes of WU-126 again and compared the tables, the queries and the pure functions with the rules line by line. They found 1 critical, 2 major and 6 minor problems, and six changes to the code that no test would have noticed.
- *Critical:* the room for global decisions was enough in keys and not in bytes. A document held every decision that a lock voided, so 128 locked holds could make a small policy pass 262,144 bytes, and none of them would have reached the device. A compiled policy no longer holds them (WU-126, PR-194). A test compiles the worst case of every level.
- *Major:* between two approvals the audit entry said `same` where a withdrawal narrowed and `widens` where nothing changed (WU-96). What a restore does to decisions had no step (MT-181).
- *Minor, corrected:* what "worse" means, a site and a ring that were imagined apart (WU-126, WU-127), one more contradiction about tags and placements (MT-186), dates of a WSUS server among release dates (WU-121), a new lock (WU-124), and a table that accepted a KB number and characters that the types refuse.

The correction of the critical one was checked with the size test, which fails without it. The other corrections were read by nobody but their author.

**Twelfth reading, of the code of `P3.2b2`, the same day.** A fresh reader compared the code with the rules and tried to begin patching without a fresh proof. They found no way to, no foreign or wrong document, and 3 major and 7 minor problems.
- *Major, corrected:* one stored policy of this family that cannot be read stopped every Defender change of its tenant, or of all tenants, and could not be replaced (MT-186, item 1). A change that repaired a Defender policy past its limit could be refused as if it made the document larger, because it was measured without Defender before and with it after (WU-126). A preview answered `200` where the commit answered `409`, for a device that was past a limit already (MT-186, item 8).
- *Minor, corrected:* places that several targets imagine were judged again for each, documents of devices with settings of their own were held twice in memory, a tag without a Defender policy was stuck behind a device past a Defender limit, a preview did not say which devices keep their policy, and the generated types.
- *What no test would have noticed:* ten changes to the code, two of which would have let somebody stop patching by deleting a policy or an assignment without a proof. Each that changes what the server does has a test now.

The same reader read the corrections and found one more major problem and 4 minor ones. A device that was left out of a change stayed without it for good, once nothing kept it any more: it is now marked as due (MT-186, item 8). Replacing an unreadable policy could be refused for the size of the document, and a preview held its connection to the database while it waited to be judged. These last corrections were tested, and nobody but their author has read them.

*Not taken:* the view of a device's policy answers `500` while its agent takes a policy that cannot be read, as it does for an unreadable Defender policy.

**Thirteenth reading, of the code of `P3.2b3` against the rules, the same day.** A fresh reader traced fifteen cases, three of them about the last corrections of the twelfth reading, which they found right but for one gap. They found no critical problem, no way to decide without the permission and none to another tenant's data. They found 7 major and 6 minor problems.
- *Major, corrected:* a preview judged a device that keeps an older policy as if the decision reached it, and the preview of a withdrawal counted such a device as changed (WU-125). A `super_admin` who lost the role during a look at every tenant got the counts of the tenants read so far as if they were all (MT-184). A device whose agent was removed still counted, and its decisions could refuse one for everybody (WU-122). One operator could have kept every other from a preview (MT-187). While a policy could not be read, no bound held, and a hold for all tenants would not have arrived after the repair (WU-126). One offer that cannot be read hid all updates of a tenant (MT-188).
- *Minor, corrected:* a preview and its commit named different bounds, limits were missing from a tenant whose policies cannot be read, an approval that is in force was looked for in every tenant, and three rules said less than the code does (WU-59, MT-185).
- *What no test would have noticed:* thirteen changes to the code. Twelve such changes were made on purpose after the corrections, and a test caught each.
- *Not taken:* that there may be more tenants can be said when the rest have no device.

The same reader read the corrections and found nothing critical or major and 6 minor points, among them: a withdrawal that makes a policy fit again was counted as not judged, a preview could wait twice as long as for a turn, and rules that said too much. They are corrected; these last corrections were tested, and nobody but their author has read them.

**Fourteenth and fifteenth reading, of `P3.2c`, 2026-12-25.** A fresh reader read the rules, and another the code against the corrected rules.
- *First, critical:* a restart could have been decided on facts that were 5 seconds old, and somebody who had just signed in or snoozed would have been missed (WU-133).
- *First, major:* the notices were withdrawn before the last check that needs them (WU-91); processes that Windows cannot end could have piled up and kept the agent's own update back for ever (WU-134); to verify the transfer the service copied an object of the user's choosing into itself (WU-130); "nobody is signed in" rested on one error code (WU-131); one thread started every process before it read a pipe (WU-85).
- *Second, major:* a user could make the reading thread wait by taking back a write between the look and the read, which the lab confirmed (WU-88); facts were dated at the end of a look (WU-133); a round without any process kept the agent's own update back (WU-134); an ordinary sign-in counted as a failure (WU-131); an edit of the policy ended a snooze (WU-90).
- 21 changes that no test had noticed were named. The tests now notice each one in the core. What only Windows can show is in the lab matrix.
