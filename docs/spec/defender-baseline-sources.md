# The Defender baseline: what Microsoft's documentation says

The record behind [defender-baseline.md](defender-baseline.md): what each page of Microsoft's documentation said on **2026-12-10**, with the page's address and the date it carried, plus the **2026-12-20** `P2.2a` Group 1, Group 2, and Group 3 verification records appended at the end (ASR re-check, OS release builds, `WindowsDefender.admx` extraction, Windows SDK COM identifiers, ASR event/warn-mode/update docs, `ProtectionManagement.dll` / `MSFT_MpPreference.cdxml` inspection, and live lab measurements for all 13 section 11 checks). The baseline cites this file by section. It is a record of sources, not a set of rules: where it and the baseline differ, the baseline is the specification and this file shows what it was built from.

How it was made:

- Every fact below was read from a page on `learn.microsoft.com` fetched on 2026-12-10, in the Markdown rendering Learn serves for each page. Nothing here is from memory.
- "Updated" is the `updated_at` date Learn returned with each page.
- The PowerShell reference pages exist in several views (`?view=windowsserver2025-ps`, `windowsserver2022-ps`, `windowsserver2019-ps`) with **different content**. The default (2025) view is the thinner one. Both were read; each fact says which view it came from.
- Where a page does not state something, this file says **NOT FOUND** and does not fill the gap. The first section lists every such gap, and the last sections list where Microsoft's pages contradict each other and how the rule GUIDs were verified.
- Short phrases in quotation marks are Microsoft's words; everything else is paraphrase.

When the baseline is revised, the pages are read again and this file is replaced as a whole, with its date.

## Not found, or not fetchable

| # | Item | Result |
| --- | --- | --- |
| N1 | `root\SecurityCenter2` namespace / `AntiVirusProduct` WMI class | **NOT FOUND** in any Learn reference page. A Learn search returned only Microsoft Q&A (community) threads, which are not documentation and were not used. The documented API is `IWSCProductList` / `IWscProduct` (`iwscapi.h`); see section 7. |
| N2 | An explicit sentence "Windows Security Center is not present on Windows Server" | **NOT FOUND** as a sentence. What the pages do say: every WSC API page lists "Minimum supported server: None supported"; and the compatibility page says Windows Server does not enter passive mode automatically. See section 7. |
| N3 | `MSFT_MpPreference` WMI class documentation for ASR, network protection, PUA, cloud block level, cloud extended timeout, `ExclusionIpAddress` | **NOT FOUND** on the WMI class page or its `Set`/`Add`/`Remove` method pages. Those pages list only the older property set (section 2.1). These settings are documented only as `Set-MpPreference` parameters and CSP nodes. |
| N4 | A `Set-MpPreference` / `MSFT_MpPreference` parameter or property for per-rule ASR exclusions | **NOT FOUND** in any view of `Set-MpPreference`, `Add-MpPreference`, `Remove-MpPreference`, or the WMI pages. The ASR overview states per-rule exclusions are supported only by Group Policy (and the corresponding registry settings), Intune endpoint security policy, and Defender portal endpoint security policy. |
| N5 | A `Set-MpPreference` parameter for `DisableLocalAdminMerge`, `HideExclusionsFromLocalAdmins`, `HideExclusionsFromLocalUsers` | **NOT FOUND** in any view of the cmdlet reference. Documented only as Defender CSP nodes and (for local admin merge) a Group Policy setting with registry value. |
| N6 | `MSFT_MpComputerStatus` WMI class documentation for `AMRunningMode`, `IsTamperProtected`, `TamperProtectionSource`, `IsVirtualMachine`, `DefenderSignaturesOutOfDate` | **NOT FOUND** on the WMI class page (updated 2021-10-26; it lists 32 properties and none of these). They appear only in example output in the `windowsserver2022-ps` view of `Get-MpComputerStatus`, and in prose on other pages (section 3). No type is documented for them. |
| N7 | Documented list of `TamperProtectionSource` values | **NOT FOUND**. One example value (`E5 transition`) appears in sample output; one page describes the property in one line. |
| N8 | `AMRunningMode` value for "disabled"; a single authoritative list of values | **NOT FOUND**. Three pages list three values, one page lists four (section 3.2). |
| N9 | What a local `Set-MpPreference` call returns (error vs silent success) when tamper protection blocks it | **NOT FOUND** as a stated return value or error code. Pages say changes "might appear to succeed" but are blocked, are "ignored", and that Event ID 5013 is logged (section 4.3). |
| N10 | A documented way to tell, from `Get-MpPreference` / `MSFT_MpPreference` output alone, whether a value came from policy or from local preference | **NOT FOUND**. What is documented: the policy registry locations, a dimmed control in the Windows Security app, and Event ID 5007 (section 5.4). |
| N11 | Numeric default for `SignatureUpdateInterval` on the `Set-MpPreference` page | **NOT FOUND** there ("the default interval"). The Policy CSP and Intune pages say 8 hours (section 9). |
| N12 | Microsoft's stated default for `EnableNetworkProtection` on the `Set-MpPreference` page | **NOT FOUND** there. Policy CSP: default `0` (Disabled). |
| N13 | The page `learn.microsoft.com/en-us/windows/win32/api/_wsc/` | HTTP 404. The header pages `wscapi/` and `iwscapi/` loaded and were used instead. |
| N14 | Fact that state "disabled vs passive" on a Windows 10/11 client **onboarded to Defender for Endpoint with Smart App Control Off** and a third-party antivirus | Missing row in the compatibility page's second table; stated in prose on other pages (section 6.1). |

---

## 1. Attack surface reduction (ASR) rules

### 1.1 Rule list, GUIDs, category

There are **19** rules. GUIDs below are copied from the "ASR rule details" section of the reference page. **Verification:** after writing this table the reference page was fetched a second time and every GUID was compared programmatically against (a) the re-fetched reference page and (b) the GUID table on the ASR overview page. All 19 matched in both. (The comparison output is recorded at the end of this file.)

| # | Rule name (Intune name, exact) | GUID | Group | Category (overview page) |
| --- | --- | --- | --- | --- |
| 1 | Block abuse of exploited vulnerable signed drivers (Device) | `56a863a9-875e-4185-98a7-b882c64b5ce5` | Standard protection | Misc |
| 2 | Block credential stealing from the Windows local security authority subsystem | `9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2` | Standard protection | Lateral movement & credential theft |
| 3 | Block persistence through WMI event subscription | `e6db77e5-3df2-4cf1-b95a-636979351e5b` | Standard protection | Lateral movement & credential theft |
| 4 | Block Adobe Reader from creating child processes | `7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c` | Other | Productivity apps |
| 5 | Block all Office applications from creating child processes | `d4f940ab-401b-4efc-aadc-ad5f3c50688a` | Other | Productivity apps |
| 6 | Block executable content from email client and webmail | `be9ba2d9-53ea-4cdc-84e5-9b1eeee46550` | Other | Email |
| 7 | Block executable files from running unless they meet a prevalence, age, or trusted list criterion | `01443614-cd74-433a-b99e-2ecdc07bfc25` | Other | Polymorphic threats |
| 8 | Block execution of potentially obfuscated scripts | `5beb7efe-fd9a-4556-801d-275e5ffc04cc` | Other | Script |
| 9 | Block JavaScript or VBScript from launching downloaded executable content | `d3e037e1-3eb8-44c8-a917-57927947596d` | Other | Script |
| 10 | Block Office applications from creating executable content | `3b576869-a4ec-4529-8536-b80a7769e899` | Other | Productivity apps |
| 11 | Block Office applications from injecting code into other processes | `75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84` | Other | Productivity apps |
| 12 | Block Office communication application from creating child processes | `26190899-1602-49e8-8b27-eb1d0a1ce869` | Other | Email, Productivity apps |
| 13 | Block process creations originating from PSExec and WMI commands | `d1e49aac-8f56-4280-b9ba-993a6d77406c` | Other | Lateral movement & credential theft |
| 14 | Block rebooting machine in Safe Mode | `33ddedf1-c6e0-47cb-833e-de6133960387` | Other | Misc |
| 15 | Block untrusted and unsigned processes that run from USB | `b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4` | Other | Polymorphic threats |
| 16 | Block use of copied or impersonated system tools | `c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb` | Other | Misc |
| 17 | Block Webshell creation for Servers | `a8f5898e-1dc8-49a9-9878-85004b8a61e6` | Other | Misc |
| 18 | Block Win32 API calls from Office macros | `92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b` | Other | Productivity apps |
| 19 | Use advanced protection against ransomware | `c1db55ab-c21a-4637-bb3f-a12568109d35` | Other | Polymorphic threats |

**Documentation defect to be aware of:** the PowerShell example on the "Configure ASR rules and exclusions" page contains the truncated GUID `e6db77e5-3df2-4cf1-b95a-636979351e5` (35 characters, missing the final `b`). The correct value, from the reference and overview pages, is `e6db77e5-3df2-4cf1-b95a-636979351e5b`. Do not copy GUIDs from that example.

### 1.2 Standard protection rules (item g)

Microsoft's "Standard protection rules" are exactly rules 1, 2 and 3 above. The overview says Microsoft recommends enabling them in Block mode without extensive testing, with two stated exceptions:

- Rule 3 (WMI event subscription): if Microsoft Configuration Manager manages the device, do not activate it in Block or Warn by another method without extensive Audit testing, because the Configuration Manager client relies heavily on WMI.
- Rule 2 (LSASS): redundant if LSA protection is enabled.

All other rules "require testing in Audit mode" first.

### 1.3 Operating system support (item c)

The reference page states ASR rules are available on any edition of Windows that includes Microsoft Defender Antivirus (example given: Windows 11 Home) and can be configured locally with PowerShell or Group Policy; "All ASR rules are supported by both methods on local devices." The overview adds that Group Policy is available on Pro and Enterprise editions. The table below is the page's table for Defender for Endpoint centralized management.

| Rule | Windows 11 or later | Windows 10 | Windows Server 2019 or later | Windows Server 2016* | Windows Server 2012 R2* |
| --- | --- | --- | --- | --- | --- |
| 1 Vulnerable signed drivers | Y | 1709 or later | Y | Windows Server 1803 (SAC) or later | Y |
| 2 LSASS credential stealing | Y | 1803 or later | Y | Y | Y |
| 3 WMI event subscription persistence | Y | 1903 or later | Windows Server 1903 (SAC) or later | N | N |
| 4 Adobe Reader child processes | Y | 1809 or later | Y | Y | Y |
| 5 All Office apps child processes | Y | 1709 or later | Y | Y | Y |
| 6 Executable content from email/webmail | Y | 1709 or later | Y | Y | Y |
| 7 Prevalence, age, or trusted list | Y | 1803 or later | Y | Y | Y |
| 8 Obfuscated scripts | Y | 1709 or later | Y | Y | Y |
| 9 JS/VBScript launching downloads | Y | 1709 or later | Y | N | N |
| 10 Office creating executable content | Y | 1709 or later | Y | Y | Y |
| 11 Office injecting code | Y | 1709 or later | Y | Y | Y |
| 12 Office communication app child processes | Y | 1709 or later | Y | Y | Y |
| 13 PSExec and WMI process creation | Y | 1803 or later | Y | Y | Y |
| 14 Rebooting in Safe Mode | Y | 1709 or later | Y | Y | Y |
| 15 Untrusted/unsigned from USB | Y | 1709 or later | Y | Y | Y |
| 16 Copied or impersonated system tools | Y | 1709 or later | Y | Y | Y |
| 17 Webshell creation for Servers | n/a | n/a | Exchange servers only | Exchange servers only | N |
| 18 Win32 API calls from Office macros | Y | 1709 or later | n/a | n/a | n/a |
| 19 Advanced ransomware protection | Y | 1803 or later | Y | Y | Y |

\* Server 2016 and 2012 R2 require onboarding with the "modern unified solution" package.

Oddities on the page, reported as written: the Server 2016 cell for rule 1 reads "Windows Server 1803 (SAC) or later" while the 2012 R2 cell reads "Y"; the Server 2019 cell for rule 3 reads "Windows Server 1903 (SAC) or later" (not a plain "Y").

Per-rule notes on the reference page: rules 3, 9, 17 and 19 are "not supported when deployed via Microsoft Intune to Windows Server 2012 R2 or Windows Server 2016 using the modern unified solution".

### 1.4 Rule modes and numeric values (item f)

From the overview page's "Modes for ASR rules" table and the configure page:

| Mode | Code | `Set-MpPreference` names (configure page) | Meaning (short) |
| --- | --- | --- | --- |
| Off / Disabled | `0` | `0` or `Disabled` | Explicitly disabled. Can cause conflicts when different policies assign different modes. |
| Block / Activated | `1` | `1` or `Enabled` | Block mode. |
| Audit / Audit mode | `2` | `2` or `AuditMode` or `Audit` | Evaluated as in Block but no action. Event IDs 1122, 1125, 1132, 1134. |
| Not configured | `5` | `5` or `NotConfigured` | "Functionally equivalent to Disabled or Off, but without the potential for rule conflicts." |
| Warn / Warning | `6` | `6` or `Warn` | As Block, but the user can select Unblock to bypass for 24 hours. |

There are no codes 3 or 4 on any page.

Warn mode facts (overview page):

- Supported on Windows 10 version 1809 or later. On unsupported Windows versions a rule in Warn mode is "effectively in Block mode".
- Requires platform `4.18.2008.9` or later and engine `1.1.17400.5` or later.
- Not available in Microsoft Configuration Manager.
- "Administrator approval is now required to use the Unblock option", introduced in platform version `4.18.26060`. The Defender CSP node `Configuration/AttackSurfaceReductionRequireAdminToUnblock` (default `1`) controls this; `0` lets standard users unblock.

Inconsistencies between pages (all reported as written):

- `Set-MpPreference`, `windowsserver2022-ps` view: the `-AttackSurfaceReductionRules_Actions` section lists "0 or Deactivated, 1 or Activated, 2 or Audit mode, 6 or Warning" (no `5`), while the `-AttackSurfaceReductionRules_Ids` section of the same page lists "0 or Disabled, 1 or Enabled, 2 or AuditMode, 5 or NotConfigured, 6 or Warn".
- `Set-MpPreference`, `windowsserver2025-ps` view: gives no values for the action type at all, and its `-AttackSurfaceReductionRules_Ids` description is a copy of the `_Actions` description.
- Policy CSP `AttackSurfaceReductionRules` and the ADMX-backed `ExploitGuard_ASR_Rules` text say "Not Configured: the rule is enabled with default values" and "Unless the ASR rule is disabled, a subsample of audit events are collected for ASR rules with the value of not configured." The overview says Not configured is "functionally equivalent to Disabled or Off". These are not the same statement.

### 1.5 Warn mode support per rule (item d)

Rules that do **not** support Warn mode, per both the reference page (footnote 1 and per-rule notes) and the overview page:

- Rule 2, Block credential stealing from the Windows local security authority subsystem
- Rule 11, Block Office applications from injecting code into other processes

No other rule is listed as not supporting Warn. Related but different: the reference page's "User notifications" column is `N` for rules 2, 14, 17 and 18 (no pop-up in Block or Warn).

### 1.6 Dependencies and exclusion behaviour (item e)

Dependencies as stated per rule on the reference page:

| Rule | Dependencies (as written) | Other requirement stated |
| --- | --- | --- |
| 1 Vulnerable signed drivers | None | |
| 2 LSASS | Microsoft Defender Antivirus | Not required if LSA protection is enabled |
| 3 WMI persistence | Microsoft Defender Antivirus, RPC | |
| 4 Adobe Reader | Microsoft Defender Antivirus | |
| 5 Office child processes | Microsoft Defender Antivirus | Enforced only if Office is installed under `%ProgramFiles%` or `%ProgramFiles(x86)%` |
| 6 Email/webmail executables | Microsoft Defender Antivirus | |
| 7 Prevalence/age/trusted list | Microsoft Defender Antivirus, Cloud Protection | "you must enable cloud-delivered protection" |
| 8 Obfuscated scripts | Microsoft Defender Antivirus, Antimalware Scan Interface (AMSI), Cloud Protection | "you must enable cloud-delivered protection" |
| 9 JS/VBScript | Microsoft Defender Antivirus, Antimalware Scan Interface (AMSI) | |
| 10 Office executable content | Microsoft Defender Antivirus, RPC | Not affected by Office install location |
| 11 Office code injection | Microsoft Defender Antivirus | Requires restarting Microsoft 365 Apps to take effect; enforced only if Office is under `%ProgramFiles%` / `%ProgramFiles(x86)%`; incompatible with BeyondTrust Privilege Guard and Heimdal security |
| 12 Office communication app | Microsoft Defender Antivirus | Enforced only if Office is under `%ProgramFiles%` / `%ProgramFiles(x86)%` |
| 13 PSExec/WMI | Microsoft Defender Antivirus | Do not enable by other methods on Configuration Manager-managed devices |
| 14 Safe Mode | Microsoft Defender Antivirus | |
| 15 USB | Microsoft Defender Antivirus | |
| 16 Copied/impersonated tools | Microsoft Defender Antivirus | |
| 17 Webshell | Microsoft Defender Antivirus | If ASR is managed in Defender for Endpoint, leave this rule `Not Configured` in Group Policy/local settings |
| 18 Win32 API from macros | Microsoft Defender Antivirus, Antimalware Scan Interface (AMSI) | |
| 19 Ransomware | Microsoft Defender Antivirus, Cloud Protection | "you must enable cloud-delivered protection" |

Rules that need cloud-delivered protection to work at all: **7, 8, 19**. Rules 4, 6 and 9 additionally need cloud protection level High (pop-ups) or High plus/Zero tolerance (EDR alerts) for alerts and notifications only.

General requirements for any ASR rule (overview page): Defender Antivirus enabled and in Active mode (not Passive, not Passive with EDR in block mode, not limited periodic scanning, not Off); real-time protection on; cloud-delivered protection described as "critical to ASR rule functionality"; platform, engine and security intelligence "no more than two versions older than the most currently available version".

Which exclusions each rule honours (overview page table, verbatim Y/N):

| Rule | MDAV file and folder exclusions | Global ASR exclusions | Per-ASR rule exclusions | IoCs for files | IoCs for certificates |
| --- | --- | --- | --- | --- | --- |
| 1 Vulnerable signed drivers | Y | Y | Y | Y | Y |
| 2 LSASS | N | Y | Y | N | N |
| 3 WMI persistence | N | Y | Y | N | N |
| 4 Adobe Reader | N | Y | Y | Y | Y |
| 5 Office child processes | Y | Y | Y | Y | Y |
| 6 Email/webmail executables | Y | Y | Y | Y | Y |
| 7 Prevalence/age/trusted list | Y | Y | Y | Y | Y |
| 8 Obfuscated scripts | Y | Y | Y | Y | Y |
| 9 JS/VBScript | Y | Y | Y | Y | Y |
| 10 Office executable content | N | Y | Y | Y | Y |
| 11 Office code injection | N | Y | Y | N | N |
| 12 Office communication app | N | Y | Y | Y | Y |
| 13 PSExec/WMI | N | Y | Y | Y | Y |
| 14 Safe Mode | Y | Y | Y | Y | Y |
| 15 USB | Y | Y | Y | Y | Y |
| 16 Copied/impersonated tools | Y | Y | Y | Y | Y |
| 17 Webshell | Y | Y | Y | Y | Y |
| 18 Win32 API from macros | Y | Y | Y | Y | N |
| 19 Ransomware | Y | Y | Y | Y | Y |

So: every rule honours global ASR exclusions and per-rule exclusions. Rules **2, 3, 4, 10, 11, 12, 13** do not honour ordinary Defender Antivirus file and folder exclusions. The overview also says "All ASR rules honor process exclusions in Microsoft Defender Antivirus."

Ambiguity: the reference page labels rules 2, 3, 4, 7, 10, 11, 12, 13 and 19 as having "limited exclusion support" and points to the table above; for rules 7 and 19 the table shows `Y` in every column, so the page does not say what is limited for those two.

Other exclusion facts (overview): excluded files produce no reports or events; paths may use system environment variables and wildcards (not user environment variables; wildcards cannot define a drive letter); "Exclusions apply only when the application or service starts."

### 1.7 How exclusions are configured

**Global ASR exclusions** (apply to all rules). "All ASR rule configuration methods also support configuring global ASR rule exclusions."

- PowerShell: `<Add-MpPreference | Set-MpPreference | Remove-MpPreference> -AttackSurfaceReductionOnlyExclusions "<path>","<path>",...`. `Set-MpPreference` overwrites the whole list; `Add-`/`Remove-` change individual entries. Read with `(Get-MpPreference).AttackSurfaceReductionOnlyExclusions`. Type `String[]`. A value is a folder path (all files in it) or a path and filename.
- Group Policy: Computer configuration > Administrative templates > Windows components > Microsoft Defender Antivirus > Microsoft Defender Exploit Guard > Attack Surface Reduction > "Exclude files and paths from Attack surface reduction rules". Value name = path; value = `0`. ADMX mapping: registry key `Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR`.
- Policy CSP: `./Device/Vendor/MSFT/Policy/Config/Defender/AttackSurfaceReductionOnlyExclusions`, list delimited by `|`.
- WMI: **NOT FOUND** on the `MSFT_MpPreference` pages (see N3).

**Per-rule exclusions.** The overview states only these methods support them:

- Group Policy "(and the corresponding registry settings)": setting "Apply a list of exclusions to specific attack surface reduction (ASR) rules". Value name = rule GUID; value = `Path1\ProcessName1>Path2\ProcessName2>...` (entries separated by `>`). Needs the 24H2 or later Administrative Templates. The registry key and value name for this setting are **NOT FOUND** on the fetched pages.
- Intune endpoint security Attack Surface Reduction Rules profile ("ASR only per rule exclusions").
- Defender portal endpoint security policy (same policy as Intune).
- The Defender CSP has a node `./Device/Vendor/MSFT/Defender/Configuration/ASROnlyPerRuleExclusions` (string; description is only "Apply ASR only per rule exclusions."; no format documented).
- Not available through `Set-MpPreference`/WMI according to the pages (N4).

**Effect of DisableLocalAdminMerge on ASR exclusions** (configure page): with "Disable admin merge" set to true by Intune, Defender security settings management, the Defender CSP or Group Policy, "adding ASR rules per-rule exclusions or local ASR rule exclusions don't apply". The controlled-configuration page adds that under configuration protection, locally defined ASR exclusions are not honoured even when local admin merge is enabled.

**Rule state through PowerShell** (configure page): `<Add-MpPreference | Set-MpPreference | Remove-MpPreference> -AttackSurfaceReductionRules_Ids <guid>,<guid> -AttackSurfaceReductionRules_Actions <mode>,<mode>`. IDs and actions are parallel arrays matched by position. `Set-MpPreference` "overwrites any existing rules and their corresponding modes"; `Add-MpPreference` adds without affecting existing values; `Remove-MpPreference` removes the named rules only. Group Policy stores rule states under the same ASR registry key, value name = GUID, value = mode code. Group Policy note: "Quotation marks, leading spaces, trailing spaces, and extra characters aren't supported in any of the ASR rule-related values."

### Sources (section 1)

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference (updated 2026-12-05; fetched twice)
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview (updated 2026-12-05). The old URL `/defender-endpoint/attack-surface-reduction` redirects here.
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure (updated 2026-12-05). The old URL `/defender-endpoint/enable-attack-surface-reduction` redirects here.
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender (updated 2026-10-23)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-microsoftdefenderantivirus (updated 2026-10-23)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp (updated 2026-12-07)
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference?view=windowsserver2022-ps (updated 2025-07-02) and `?view=windowsserver2025-ps` (updated 2026-05-07)
- https://learn.microsoft.com/en-us/defender-endpoint/secure-controlled-configuration (updated 2026-10-01)

---

## 2. `MSFT_MpPreference` and `Set-MpPreference`

### 2.1 What the WMI class pages document

- Class `MSFT_MpPreference`, namespace `Root\Microsoft\Windows\Defender`, MOF `ProtectionManagement.mof`, DLL `ProtectionManagement.dll`. Minimum supported client Windows 8.1, server Windows Server 2012 R2.
- Every property is listed with "Access type: Read-only". Changes are made through the methods.
- Methods: **`Set`**, **`Add`**, **`Remove`** (each described only as "TBD"). All return `uint32`. No return codes are documented.
  - `Set(...)`: one `[in]` parameter per classic setting plus `[in] boolean Force`. Documented parameters include `ExclusionPath[]`, `ExclusionExtension[]`, `ExclusionProcess[]`, `MAPSReporting`, `DisableBehaviorMonitoring`, `DisableIOAVProtection`, `DisableRealtimeMonitoring`, `DisableScriptScanning`, `SignatureUpdateCatchupInterval`, `SignatureUpdateInterval`, and the scan, schedule and threat-action settings.
  - `Add(ExclusionPath[], ExclusionExtension[], ExclusionProcess[], ThreatIDDefaultAction_Ids[], ThreatIDDefaultAction_Actions[], Force)`.
  - `Remove(ExclusionPath[], ExclusionExtension[], ExclusionProcess[], ThreatIDDefaultAction_Ids[], UnknownThreatDefaultAction, LowThreatDefaultAction, ModerateThreatDefaultAction, HighThreatDefaultAction, SevereThreatDefaultAction, Force)`; in `Remove` the five `*ThreatDefaultAction` parameters are typed `boolean`.
  - `Force`: "A user confirmation is sought by default by this cmdlet. If -Force is specified, the default confirmation is not sought from the user."
- The exclusions page says the `Set`, `Add` and `Remove` methods "are analogous to the Set-MpPreference, Add-MpPreference, and Remove-MpPreference cmdlets".
- **Gap:** the class syntax and `Set` method list **none** of: `AttackSurfaceReductionRules_Ids`, `AttackSurfaceReductionRules_Actions`, `AttackSurfaceReductionOnlyExclusions`, `EnableNetworkProtection`, `PUAProtection`, `CloudBlockLevel`, `CloudExtendedTimeout`, `ExclusionIpAddress`, `DisableBlockAtFirstSeen`, `AllowNetworkProtectionOnWinServer`. `SubmitSamplesConsent` is a class property but is **not** a parameter of the documented `Set` method. Yet the cloud protection page tells readers to use the `Set` method "to configure the properties" `MAPSReporting`, `SubmitSamplesConsent`, `CloudBlockLevel`. The WMI reference is therefore incomplete relative to what other Microsoft pages say the method accepts; the spec should treat the WMI parameter set for these settings as unverified by documentation.

### 2.2 Settings table

"PS 2022" = `Set-MpPreference`, `windowsserver2022-ps` view (updated 2025-07-02). "PS 2025" = `windowsserver2025-ps` view (updated 2026-05-07). Every parameter shows "Default value: None" in the parameter-properties table; the defaults below are those stated in the description text.

| Setting | Name | Type | Values and meaning | Microsoft's stated default |
| --- | --- | --- | --- | --- |
| Real-time monitoring | `DisableRealtimeMonitoring` (alias `drtm`) | `Boolean` (WMI `boolean`) | `$true`: real-time protection disabled, "You can set this value only if Tamper Protection is disabled". `$false`: enabled. | `$false` "default and recommended value" (PS 2022). Policy CSP `AllowRealtimeMonitoring` default `1` (Allowed). |
| Behaviour monitoring | `DisableBehaviorMonitoring` (alias `dbm`) | `Boolean` | `$true`: disabled (only if tamper protection is disabled). `$false`: enabled. | `$false` (PS 2022). Policy CSP `AllowBehaviorMonitoring` default `1`. |
| IOAV protection (downloaded files and attachments) | `DisableIOAVProtection` (alias `dioavp`) | `Boolean` | `$true`: automatic scanning of all downloaded files and attachments disabled (only if tamper protection is disabled). `$false`: enabled. | `$false` (PS 2022). Policy CSP `AllowIOAVProtection` default `1`. |
| Script scanning | `DisableScriptScanning` (alias `dscrptsc`) | `Boolean` | `$true`: script scanning disabled (only if tamper protection is disabled). `$false`: enabled. | `$false` (PS 2022). Policy CSP `AllowScriptScanning` default `1`. **PS 2025 contradicts itself:** "If you specify a value of $False or do not specify a value, Windows Defender does not scan scripts." |
| Network protection | `EnableNetworkProtection` | `ASRRuleActionType` | `0` or `Disabled`; `1` or `Enabled` (block mode); `2` or `AuditMode`. `Get-MpPreference` returns `0`, `1`, `2`. | Not stated on the PS page (N12). Policy CSP default `0` (Disabled); GP "Disable (Default)". |
| PUA protection | `PUAProtection` | `PUAProtectionType`; accepted `Disabled, Enabled, AuditMode` | `0` or `Disabled`; `1` or `Enabled` (blocked); `2` or `Audit` (text) / `AuditMode` (accepted value). | Policy CSP and the PUA page's query table: `0` (off) is the default. The same PUA page's "default settings" tables say otherwise: not onboarded, security intelligence 1.329.495.0 or later: Audit mode (2); onboarded to Defender for Endpoint, Windows 10 2004+/Server 2019+, 1.329.495.0 or later: Block mode (1). See 2.4. |
| Cloud-delivered protection / MAPS | `MAPSReporting` | `MAPSReportingType` (WMI `uint8`); accepted `Disabled, Basic, Advanced` | `0` Disabled: send no information. `1` Basic. `2` Advanced. Cloud page: verify that it "is `2` (Advanced)"; turn on with `-MAPSReporting Advanced`. Policy CSP: "In Windows 10, Basic membership is no longer available, so setting the value to 1 or 2 enrolls the device into Advanced membership." | PS (both views): `0` Disabled "is the default value". Contradicted by the cloud page ("Cloud protection is enabled by default") and Policy CSP `AllowCloudProtection` (default `1`, Allowed). See 2.4. |
| Sample submission | `SubmitSamplesConsent` | `SubmitSamplesConsentType` (WMI `uint8`); accepted `AlwaysPrompt, SendSafeSamples, NeverSend, SendAllSamples` | `0` Always prompt; `1` Send safe samples automatically; `2` Never send; `3` Send all samples automatically. Cloud page: Always Prompt and Never send lower the protection state; Never send disables Block at First Sight. | PS 2022: `0` AlwaysPrompt "(default)". Policy CSP and Intune page: `1` (Send safe samples automatically). See 2.4. |
| Cloud block level | `CloudBlockLevel` | `CloudBlockLevelType` | PS 2022: `0` Default; `1` Moderate; `2` High; `4` HighPlus; `6` ZeroTolerance. Cloud page (PowerShell section) lists only `Default`, `High`, `HighPlus`, `ZeroTolerance`. Policy CSP allowed values: `0`, `2`, `4`, `6` (text also mentions `0x1` Moderate). | `0` (Policy CSP default; Intune "By default ... `0x0`"). Requires MAPS enabled. |
| Cloud extended timeout | `CloudExtendedTimeout` (alias `cloudextimeout`) | `UInt32` | Seconds added to the standard cloud check. PS 2025: "Standard time is 10 seconds. Extend by up to 50 seconds." Policy CSP: range `[0-50]`; total maximum 60 seconds. PS 2022: "A valid value is an integer from 0 to 4294967295" (type range, conflicts with the 50 limit). Depends on Block at First Sight, MAPS and sample submission being enabled. | `0` (Policy CSP), i.e. 10-second timeout. |
| ASR rule IDs | `AttackSurfaceReductionRules_Ids` | `String[]` | Rule GUIDs. Paired by position with `_Actions`. | None stated. |
| ASR rule actions | `AttackSurfaceReductionRules_Actions` | `ASRRuleActionType[]` | `0` Disabled; `1` Enabled (Block); `2` AuditMode; `5` NotConfigured; `6` Warn (section 1.4). | None stated. |
| ASR global exclusions | `AttackSurfaceReductionOnlyExclusions` | `String[]` | Folder path or fully qualified file path. | None stated. |
| ASR per-rule exclusions | **NOT FOUND** (N4) | | | |
| Path exclusions | `ExclusionPath` | `String[]` (WMI `string[]`) | Path and filename, or folder path. Excluded from scheduled and real-time scanning. | None stated. |
| Extension exclusions | `ExclusionExtension` | `String[]` | Extensions such as `obj`, `lib`. Excluded from scheduled, custom and real-time scanning. | None stated. |
| Process exclusions | `ExclusionProcess` | `String[]` | Paths to process images. Excludes files **opened by** the process, not the process itself. Exclusions page: process exclusions apply only to real-time protection, not scheduled or on-demand scans. | None stated. |
| IP address exclusions | `ExclusionIpAddress` | `String[]` | "IP addresses to exclude from scheduled and real-time scanning" (PS text). Defender CSP `Configuration/ExcludedIpAddresses` describes it as disabling "network packet inspection made by wdnisdrv on a particular set of IP addresses". Present in the 2022 and 2025 views, absent from the 2019 view and from the WMI pages. | None stated. |
| Local admin merge | `DisableLocalAdminMerge` | Not a documented `Set-MpPreference` parameter (N5). Defender CSP `./Device/Vendor/MSFT/Defender/Configuration/DisableLocalAdminMerge`, `int`. GP registry: key `Software\Policies\Microsoft\Windows Defender`, value `DisableLocalAdminMerge`. | CSP: `1` Yes (merge disabled), `0` No. See section 5.3. | `0` (merge enabled). |
| Hide exclusions from local admins | `HideExclusionsFromLocalAdmins` | Not a documented `Set-MpPreference` parameter (N5). Defender CSP node, `int`. Windows 10 1809 and later. | `1`: local admins can no longer see exclusions in the Windows Security app or PowerShell. `0`: visible. Exclusions stay enforced; they are "not visible via ... Get-MpPreference nor by the registry editor to the Defender owned registry hive". Setting it implicitly sets `HideExclusionsFromLocalUsers`. | `0`. |
| Hide exclusions from local users | `HideExclusionsFromLocalUsers` | Defender CSP node, `int`. Windows 10 1809 and later. | `1`: local users cannot see the exclusion list. `0`: visible. | `0`. |

Other parameters relevant to a spec (PS 2022 unless noted):

- `DisableBlockAtFirstSeen` (`Boolean`, alias `dbaf`): `$false` enables block at first seen, "the default value".
- `AllowNetworkProtectionOnWinServer`, `AllowNetworkProtectionDownLevel`, `AllowDatagramProcessingOnWinServer` (`Boolean`): see section 8.
- `DisableTamperProtection` (`Boolean`, alias `dtp`): present **only** in the 2022 view, described as "reserved for internal Microsoft use". The troubleshooting-mode page uses `Set-MPPreference -DisableTamperProtection $true`, valid only while the device is in Defender for Endpoint troubleshooting mode. PS 2022 also names a readable property: `Get-MpPreference | Format-List DisableTamperProtection`.
- `SignatureUpdateCatchupInterval`, `SignatureUpdateInterval`: section 9.

### 2.3 Set, Add and Remove semantics

- `Set-MpPreference` replaces the whole list for list-valued settings (exclusions, ASR IDs/actions, ASR exclusions).
- `Add-MpPreference` (2025 view syntax) accepts only: `ExclusionPath`, `ExclusionExtension`, `ExclusionProcess`, `ExclusionIpAddress`, `ThreatIDDefaultAction_Ids`, `ThreatIDDefaultAction_Actions`, `AttackSurfaceReductionOnlyExclusions`, `ControlledFolderAccessAllowedApplications`, `ControlledFolderAccessProtectedFolders`, `AttackSurfaceReductionRules_Ids`, `AttackSurfaceReductionRules_Actions`, `Force`.
- `Remove-MpPreference` "removes exclusions for file name extensions, paths, and processes, or default actions"; "If you attempt to remove an exclusion that is not in the list, this cmdlet reports the error." Its syntax takes the list parameters with values (`ExclusionPath`, `ExclusionExtension`, `ExclusionProcess`, `ExclusionIpAddress`, `AttackSurfaceReductionOnlyExclusions`, `AttackSurfaceReductionRules_Ids`, `AttackSurfaceReductionRules_Actions`) and shows most scalar parameters as switches without a value (for example `[-MAPSReporting]`, `[-SubmitSamplesConsent]`); the page does not explain what a valueless scalar switch does.
- All three "affect only local settings"; policy from Group Policy, Configuration Manager, Intune or security settings management "can overwrite changes made with PowerShell" / WMI.

### 2.4 Contradictions about defaults

| Setting | Source A | Source B |
| --- | --- | --- |
| `MAPSReporting` | `Set-MpPreference` (both views): `0` Disabled "is the default value". Policy CSP `AllowCloudProtection` description text: "(0x0) Disabled (default)". | Cloud protection page: "Cloud protection is enabled by default". Policy CSP `AllowCloudProtection` value table: default `1` (Allowed). Intune page: "By default, Microsoft Defender Antivirus turns on cloud-delivered protection." Updates page: cloud-delivered protection "is always on". |
| `SubmitSamplesConsent` | `Set-MpPreference` 2022 view: `0` AlwaysPrompt "(default)". | Policy CSP: default `1`. Intune page: default is send safe samples automatically. |
| `PUAProtection` | Policy CSP default `0`; PUA page query table "`0` PUA Protection off (Default)". | PUA page default tables: Audit (2) or Block (1) depending on onboarding, OS version, security intelligence version (1.329.495.0 threshold) and Smart App Control. |
| `CloudBlockLevel` value `1` Moderate | Listed by `Set-MpPreference` 2022 view, Group Policy ("Moderate blocking level") and Policy CSP description text. | Not in the Policy CSP allowed-values table (`0, 2, 4, 6`), not in the cloud page's PowerShell value list, not in the Intune option list. |
| `CloudExtendedTimeout` range | Policy CSP `[0-50]`; PS 2025 "up to 50 seconds". | PS 2022 "0 to 4294967295". |

### Sources (section 2)

- https://learn.microsoft.com/en-us/previous-versions/windows/desktop/defender/msft-mppreference (updated 2026-04-30)
- https://learn.microsoft.com/en-us/previous-versions/windows/desktop/defender/set-msft-mppreference (updated 2025-06-16)
- https://learn.microsoft.com/en-us/previous-versions/windows/desktop/defender/add-msft-mppreference (updated 2021-10-26)
- https://learn.microsoft.com/en-us/previous-versions/windows/desktop/defender/remove-msft-mppreference (updated 2021-10-26)
- https://learn.microsoft.com/en-us/previous-versions/windows/desktop/defender/windows-defender-wmiv2-apis-portal (updated 2021-10-26; the Markdown rendering has a title and no body)
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference?view=windowsserver2025-ps (updated 2026-05-07; 107 parameters)
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference?view=windowsserver2022-ps (updated 2025-07-02; 112 parameters; has value lists and defaults)
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference?view=windowsserver2019-ps (updated 2025-05-14; 70 parameters; no ASR, network protection or `ExclusionIpAddress`)
- https://learn.microsoft.com/en-us/powershell/module/defender/add-mppreference?view=windowsserver2025-ps (updated 2025-05-14)
- https://learn.microsoft.com/en-us/powershell/module/defender/remove-mppreference?view=windowsserver2025-ps (updated 2026-05-07)
- https://learn.microsoft.com/en-us/powershell/module/defender/get-mppreference?view=windowsserver2025-ps (updated 2025-05-14)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender (updated 2026-10-23)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp (updated 2026-12-07)
- https://learn.microsoft.com/en-us/defender-endpoint/cloud-protection-configure (updated 2026-11-17). The old URL `/specify-cloud-protection-level-microsoft-defender-antivirus` redirects here.
- https://learn.microsoft.com/en-us/defender-endpoint/configure-cloud-block-timeout-period-microsoft-defender-antivirus (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/detect-block-potentially-unwanted-apps-microsoft-defender-antivirus (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-exclusions-configure (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-exclusions-overview (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/use-intune-config-manager-microsoft-defender-antivirus (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/use-wmi-microsoft-defender-antivirus (updated 2026-11-17)
- https://learn.microsoft.com/en-us/defender-endpoint/use-powershell-cmdlets-microsoft-defender-antivirus (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/configure-real-time-protection-microsoft-defender-antivirus (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/troubleshooting-mode-enable (updated 2026-12-05)

---

## 3. `MSFT_MpComputerStatus` and `Get-MpComputerStatus`

### 3.1 Properties documented on the WMI class page

Class `MSFT_MpComputerStatus : BaseStatus`, namespace `Root\Microsoft\Windows\Defender`. All read-only. Page updated 2021-10-26.

| Property | Type | Meaning as documented |
| --- | --- | --- |
| `AMServiceEnabled` | `boolean` | "If the AM Engine is enabled" |
| `AntivirusEnabled` | `boolean` | "Specifies whether Antivirus protection is enabled" |
| `AntispywareEnabled` | `boolean` | "Specifies whether Antispyware protection is enabled" |
| `RealTimeProtectionEnabled` | `boolean` | "Specifies whether real-time protection is enabled" |
| `OnAccessProtectionEnabled` | `boolean` | "Specifies whether the computer is monitoring file and program activity on your computer" |
| `IoavProtectionEnabled` | `boolean` | "Scan all downloaded files and attachments" |
| `BehaviorMonitorEnabled` | `boolean` | "Specifies whether behavior monitoring is enabled" |
| `NISEnabled` | `boolean` | "If the NRI Engine is enabled" |
| `AMEngineVersion` | `string` | AM Engine version (major, minor, build, revision) |
| `AMProductVersion` | `string` | Product version |
| `AMServiceVersion` | `string` | Service version |
| `NISEngineVersion` | `string` | NRI Engine version |
| `AntivirusSignatureVersion` | `string` | Antivirus signature version |
| `AntivirusSignatureAge` | `uint32` | "Antivirus Signature age in days- if signatures have never been updated you will see an age of 65535 days" |
| `AntivirusSignatureLastUpdated` | `DateTime` | "Antivirus Last updated local time"; null if never updated |
| `AntispywareSignatureVersion` / `AntispywareSignatureAge` / `AntispywareSignatureLastUpdated` | `string` / `uint32` / `DateTime` | Same pattern for antispyware; age 65535 if never updated |
| `NISSignatureVersion` / `NISSignatureAge` / `NISSignatureLastUpdated` | `string` / `uint32` / `DateTime` | Same pattern for NRI signatures |
| `FullScanAge`, `QuickScanAge` | `uint32` | Last scan age in days; page says 65535 if never (see note) |
| `FullScanStartTime`, `FullScanEndTime`, `QuickScanStartTime`, `QuickScanEndTime` | `DateTime` | Null if never |
| `LastFullScanSource`, `LastQuickScanSource` | `uint8` | `0` Unknown, `1` User, `2` System, `3` Real-time, `4` IOAV |
| `RealTimeScanDirection` | `uint8` | `0` Both, `1` Incoming, `2` Outcoming |
| `ComputerState` | `uint32` | "The current computer state". Values are not on this page; Defender CSP `Health/ComputerState` lists `0` Clean, `1` Pending full scan, `2` Pending reboot, `4` Pending manual steps, `8` Pending offline scan, `16` Pending critical failure. |
| `ComputerID` | `string` | "Computer ID created by MAPS" |

Note: the page says a never-run age is `65535`, but both `Get-MpComputerStatus` example outputs show `FullScanAge : 4294967295` for a machine with no full scan. The two disagree; treat "never" as either sentinel.

### 3.2 `AMRunningMode`

Not on the WMI class page (N6). It appears in `Get-MpComputerStatus` example output (`AMRunningMode : Normal`) and in prose:

| Value | Meaning | Where stated |
| --- | --- | --- |
| `Normal` | Active mode | Overview ("Microsoft Defender Antivirus in Windows"), compatibility, passive-mode pages |
| `Passive` (written "Passive mode" on the overview page) | Running but not the primary antivirus. Only for devices onboarded to Defender for Endpoint that meet the requirements. | Same three pages |
| `EDR Block Mode` | Defender Antivirus is running and EDR in block mode is enabled. Overview page adds: "Check the ForceDefenderPassiveMode registry key. If its value is 0, it's running in normal mode; otherwise, it's running in passive mode." | Same three pages |
| `SxS Passive Mode` | "running alongside another antivirus/anti-malware product, and limited periodic scanning is used" | Overview page only |

The compatibility and passive-mode pages say you see `Normal`, `Passive` or `EDR Block Mode` "if Microsoft Defender Antivirus is enabled on the endpoint". No page documents what the property holds when Defender is disabled (N8). The exact string for passive mode is given as `Passive` on two pages and as "Passive mode" on one.

### 3.3 Tamper protection, virtual machine and other newer properties

These are **not** on the WMI class page; no type is documented (N6). Names as they appear in the example output of the `windowsserver2022-ps` view of `Get-MpComputerStatus` (the `2025` and `2019` views show an older example without them):

| Property | Example value | What a page says about it |
| --- | --- | --- |
| `IsTamperProtected` | `False` | Tamper configure page: `Get-MpComputerStatus \| Select-Object IsTamperProtected, RealTimeProtectionEnabled`; "The value `True` means the setting is enabled." Controlled-configuration page: "Indicates whether tamper protection ... is active." |
| `TamperProtectionSource` | `E5 transition` | Controlled-configuration page: "The source that enforces the current state." No value list (N7). |
| `ControlledConfigurationState` | (not in example output) | Controlled-configuration page: "The current configuration protection enforcement state on the device." (Preview feature.) |
| `IsVirtualMachine` | `True` | No description on the cmdlet page. Defender CSP `Health/IsVirtualMachine` (bool): "Indicates whether the device is a virtual machine." |
| `DefenderSignaturesOutOfDate` | `False` | No description on the cmdlet page. Related: Defender CSP `Health/SignatureOutOfDate`. |
| `ProductStatus` | `524288` | Defender CSP `Health/ProductStatus` bitmask: `1` service not running; `2` service started without any malware protection engine; `32` AV signatures out of date; `64` AS signatures out of date; `128` no quick scan for a specified period; `256` no full scan for a specified period; `16384` product expired; `524288` no status flags set (well initialized state); `1048576` platform is out of date; `2097152` platform update in progress; `4194304` platform about to be outdated; `8388608` signature or platform end of life past or impending (full list on the CSP page). |
| `SmartAppControlState`, `SmartAppControlExpiration` | `Off`, empty | No description. |
| `RebootRequired`, `FullScanRequired`, `FullScanOverdue`, `QuickScanOverdue` | `False` | No description on the cmdlet page; equivalents exist under Defender CSP `Health/`. |
| `InitializationProgress` | `ServiceStartedSuccessfully` | No description. |
| `TroubleShootingMode`, `TroubleShootingModeSource`, and related | `Disabled`, `ATP` | No description on the cmdlet page. |
| `DeviceControlState`, `TDT*` | `Disabled`, `N/A` | No description. |

Defender CSP `Health/` nodes that parallel these (all `Get` only): `DefenderEnabled` ("whether the Windows Defender service is running"), `RtpEnabled`, `NisEnabled` ("whether network protection is running"), `TamperProtectionEnabled`, `ControlledConfigurationEnabled`, `IsVirtualMachine`, `SignatureOutOfDate`, `SignatureVersion`, `EngineVersion`, `DefenderVersion`, `ComputerState`, `ProductStatus`.

Tamper protection page caveat: on Windows Server 2016 the Windows Security app "might also show an inaccurate real-time protection status when tamper protection is enabled"; use the PowerShell properties instead.

### Sources (section 3)

- https://learn.microsoft.com/en-us/previous-versions/windows/desktop/defender/msft-mpcomputerstatus (updated 2021-10-26)
- https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus?view=windowsserver2022-ps (updated 2025-05-14; modern example output)
- https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus?view=windowsserver2025-ps and `?view=windowsserver2019-ps` (updated 2025-05-14; 2013-era example output)
- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-windows (updated 2026-11-17)
- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility (updated 2026-11-17)
- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-passive-mode (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-windows-configure (updated 2026-11-17)
- https://learn.microsoft.com/en-us/defender-endpoint/secure-controlled-configuration (updated 2026-10-01)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp (updated 2026-12-07)

---

## 4. Tamper protection

The page formerly titled "Protect security settings with tamper protection" (`/prevent-changes-to-security-settings-with-tamper-protection`) now redirects to "Tamper protection overview". The FAQ is a separate page.

### 4.1 What it locks (Windows, mode Enabled)

The overview lists, as "tamper-protected settings [that] can't be changed":

- Virus and threat protection remains enabled.
- Real-time protection remains turned on.
- Behavior monitoring remains turned on.
- Antivirus protection, including IOfficeAntivirus (IOAV), remains enabled.
- Cloud protection remains enabled.
- Security intelligence updates occur.
- Automatic actions are taken on detected threats.
- Notifications are visible in the Windows Security app.
- Archived files are scanned.
- Exclusions can't be modified or added (under the conditions in 4.4).
- Attempts to modify Microsoft Defender Antivirus settings through the registry are blocked.

Additional statements on other pages:

- Since security intelligence update `1.383.1159.0` (March 2023) tamper protection no longer locks "Allow Scanning Network Files".
- `Set-MpPreference` 2022 view: `DisableRealtimeMonitoring`, `DisableBehaviorMonitoring`, `DisableIOAVProtection`, `DisableScriptScanning` and `DisableArchiveScanning` can be set to `$true` "only if Tamper Protection is disabled".
- Policy CSP: `AllowRealtimeMonitoring`, `AllowBehaviorMonitoring`, `AllowIOAVProtection`, `AllowScriptScanning`, `AllowCloudProtection` each carry "Changes to this setting aren't applied when tamper protection is enabled." The Intune page says the same for Cloud Block Level. The ADMX page says it for `DisableAntiSpywareDefender` and `DisableRealtimeMonitoring`.
- Threat default actions `Allow (6)` and `None (11)` "can't be configured when tamper protection is enabled" (WMI class page and `Set-MpPreference`).
- The controlled-configuration page characterises the scope as a "small fixed set of security settings (~10-13 settings)" with "Microsoft-defined defaults only" and "No customization".
- Tamper protection "continues to protect the Microsoft Defender Antivirus service and its features when Defender Antivirus runs in passive mode", and does not affect how third-party antivirus registers with the Windows Security app.
- On Windows Server onboarded to Defender for Endpoint (platform 4.18.2208.0 and later), tamper protection "allows a switch to active mode, but not to passive mode", even if `ForceDefenderPassiveMode` is `1`.

ASR rules and network protection are **not** in the list of tamper-protected settings. (Script scanning is not in the overview's list either, but the cmdlet and CSP pages say it is blocked.)

### 4.2 Can tamper protection itself be changed locally or by script?

- "You can't use PowerShell to configure tamper protection during normal operation."
- "You can't turn off tamper protection by using Group Policy."
- It can be toggled in the Windows Security app (Virus & threat protection > Manage settings > Tamper Protection) by a local administrator, on a device that "isn't managed by a security team". A policy or the Defender portal setting takes precedence over what a local administrator sets in the app. An Intune/Configuration Manager policy takes precedence over the Defender portal tenant-wide setting.
- Central methods: Intune (Windows Security Experience profile), Defender portal (Advanced features), Configuration Manager via tenant attach. The Defender CSP node `Configuration/TamperProtection` takes a signed blob.
- Exception: in Defender for Endpoint troubleshooting mode, `Set-MPPreference -DisableTamperProtection $true` temporarily disables it; the device must be online; the change is discarded when troubleshooting mode expires.
- Tamper protection is "on by default for new deployments" of Defender for Endpoint (built-in protection).

### 4.3 What happens to a local change aimed at a protected setting

As stated, without a documented return code (N9):

- "changes made through a management tool, including Group Policy, might appear to succeed, but tamper protection blocks the changes."
- Real-time protection and Group Policy pages: such changes "are ignored".
- "Attempts to modify Microsoft Defender Antivirus settings through the registry are blocked."
- Event ID 5013 is logged: "Tamper protection blocked a change to Microsoft Defender Antivirus"; it "states which setting change was blocked". (The troubleshooting page lists the symbolic name of 5013 as `MALWAREPROTECTION_SCAN_CANCELLED`, which looks like a documentation error.)
- Tampering attempts appear in advanced hunting as `DeviceEvents` with `ActionType == "TamperingAttempt"`.
- To really change a protected setting: troubleshooting mode (temporary), or change the tamper protection policy.

### 4.4 Exclusions

Exclusions are tamper protected only when **all** of these hold:

- Platform version `4.18.2211.5` (November 2022) or later.
- `DisableLocalAdminMerge` is enabled.
- The device is managed only by Intune or only by Configuration Manager (co-management is not supported), and the Defender for Endpoint sensor (Sense) is enabled.
- Exclusions are managed in Intune or Configuration Manager.

Read-only verification in the registry:

| Value | Key | Meaning |
| --- | --- | --- |
| `TPExclusions` | `HKLM\SOFTWARE\Microsoft\Windows Defender\Features` | `1`: exclusions are tamper protected. `0`: not. |
| `ManagedDefenderProductType` | `HKLM\SOFTWARE\Microsoft\Windows Defender` | `6`: managed only by Intune. `7`: Configuration Manager (see `EnrollmentStatus`). Other: exclusions not tamper protected. |
| `EnrollmentStatus` | `HKLM\SOFTWARE\Microsoft\SenseCM` | With `ManagedDefenderProductType` `7`: `4` Configuration Manager only (supported), `3` co-managed (not supported). |

New exclusion policy from Intune or Configuration Manager applies without disabling tamper protection. Outside these conditions the pages do not say that exclusions are locked.

### 4.5 Supported operating systems (Windows)

- Windows 10 or later, including Enterprise multi-session
- Windows Server 2016 and later; Windows Server, version 1803 or later
- Windows Server 2012 R2 using the modern unified solution
- Azure Stack HCI OS, version 23H2 and later

The Windows Security app does not show whether tamper protection is enabled on: Windows Server 2012 R2 (unified solution), Windows Server 2016, Windows Server 2019, Windows 10 versions 1809, 1803 and 1709. Intune management needs Windows 10 1709 or later, platform `4.18.1906.3`, engine `1.1.15500.X`. Defender portal management needs platform `4.18.2010.7`, engine `1.1.17600.5`, and cloud-delivered protection on (from platform `4.18.2111.5`, turning on tamper protection turns cloud-delivered protection on). The Defender CSP `TamperProtection` node lists Windows 10, version 1903 and later. Central configuration requires onboarding to Defender for Endpoint; otherwise status shows "Not applicable".

### Sources (section 4)

- https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-overview (updated 2026-12-08)
- https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-faq (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-windows-configure (updated 2026-11-17)
- https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-antivirus-exclusions (updated 2026-11-17)
- https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-troubleshoot (updated 2026-12-08)
- https://learn.microsoft.com/en-us/defender-endpoint/troubleshooting-mode-enable (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/configure-real-time-protection-microsoft-defender-antivirus (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/use-group-policy-microsoft-defender-antivirus (updated 2026-11-17)
- https://learn.microsoft.com/en-us/defender-endpoint/secure-controlled-configuration (updated 2026-10-01)
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference?view=windowsserver2022-ps (updated 2025-07-02)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender (updated 2026-10-23); https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp (updated 2026-12-07)

---

## 5. Precedence between Group Policy, MDM/Intune and local settings

### 5.1 What the pages state

| Statement | Page |
| --- | --- |
| "Group Policy (GPO) wins over Microsoft Configuration Manager wins over Microsoft Intune wins over Microsoft Defender for Endpoint Security Configuration Management, Powershell, WMI, or MpCmdRun." Also: "please choose 1 method". | Manage Microsoft Defender Antivirus in your business |
| Local device settings (`Set-MpPreference`) "have the lowest precedence. Any policy-based method overwrites them on startup." Group Policy overwrites conflicting local settings on startup. MDM overwrites conflicting local settings on startup. When GP and MDM configure the same ASR rule, "Group Policy takes precedence by default, unless MDMWinsOverGP is enabled". Configuration Manager applies ASR rules through the Policy CSP, so it follows MDM precedence. | Configure ASR rules and exclusions |
| `MDMWinsOverGP` (`./Device/Vendor/MSFT/Policy/Config/ControlPolicyConflict/MDMWinsOverGP`): default `0`; `1` makes MDM policy win and blocks the equivalent GP. It "only applies to policies in Policy CSP" and "doesn't apply to ... other CSPs such as the Defender CSP"; for those, with both GPO and MDM set, "there's a race condition and no guarantee which one wins". Windows 10 1803 and later. Settable only through MDM. | ControlPolicyConflict Policy CSP; ASR configure page |
| Changes made with PowerShell or WMI "affect only local settings"; policy deployed by Group Policy, Configuration Manager, Intune or security settings management "can overwrite" them. | Use PowerShell / Use WMI pages |
| "Settings configured with management tools, such as group policy, Microsoft Intune, or Microsoft Configuration Manager, take precedence over the settings in the Windows Security." | Windows Security app page |
| "By default, Microsoft Defender Antivirus settings that you deploy through a Group Policy Object (GPO) prevent users from changing those settings locally." Per-setting "Configure local setting override ..." GP policies (default Disabled) can allow a local change through the Windows Security app, `gpedit.msc`, or `Set-MpPreference` "(where supported)". Group Policy is the only method to configure these override policies. | Configure local overrides |
| Controlled configuration / configuration protection (Preview): only Intune and Defender for Endpoint policy is honoured; "Group Policy Object (GPO), scripts, Configuration Manager, and local admin changes are ignored". Requires onboarding, Intune or security settings management, platform `4.18.26060.3004` or later. | Configuration protection page |

### 5.2 Contradiction to resolve in the spec

- The management-reference page and the ASR pages say **Group Policy wins** over Configuration Manager and Intune (absent `MDMWinsOverGP`).
- The exclusions page says: "Exclusion settings from Intune or Configuration Manager overwrite any conflicting Group Policy or PowerShell settings on startup." The ASR configure page's Group Policy warning similarly says management software "can overwrite conflicting Group Policy settings".

All pages agree on the one point that matters to a local agent: **a local `Set-MpPreference`/WMI value has the lowest precedence and is overwritten by any policy source.**

### 5.3 `DisableLocalAdminMerge`

- Applies to "complex list" settings: exclusion lists, specified threat remediation lists, and file and folder exclusions for ASR rules (local-overrides page). Disabling local list merging also "overrides controlled folder access settings" and any protected folders or allowed apps set by the local administrator.
- Default (merge enabled): "unique items defined in Group Policy and in preference settings configured by the local administrator will be merged into the resulting effective policy. In the case of conflicts, Group policy Settings will override preference settings."
- Enabled (merge disabled): "only items defined by Group Policy will be used in the resulting effective policy."
- Where it is set:
  - Group Policy: Computer configuration > Administrative templates > Windows components > Microsoft Defender Antivirus > "Configure local administrator merge behavior for lists". Registry: key `Software\Policies\Microsoft\Windows Defender`, value `DisableLocalAdminMerge`.
  - Defender CSP: `./Device/Vendor/MSFT/Defender/Configuration/DisableLocalAdminMerge`, `int`, `1` Yes / `0` No (default `0`).
  - Intune / Defender portal Microsoft Defender Antivirus profile: "Disable local admin merge".
  - Not a documented `Set-MpPreference` parameter (N5).
- **Contradiction inside the local-overrides page:** the Group Policy procedure says to open the setting and "select Disabled" to disable local list merging, and then a note says that in the Windows 11 22H2 and Windows 10 21H2 administrative templates you set it to "Enabled" to disable the merge. The ADMX CSP text (enable = policy-only) agrees with the note, not with the procedure step.
- It is a prerequisite for tamper-protected exclusions (4.4). With it on, local and per-rule ASR exclusions added locally "don't apply" (1.7).

### 5.4 Where policy values live, and how a local reader can tell

Registry locations documented (ADMX mapping tables in the Policy CSP pages):

| Setting (Group Policy friendly name) | Registry key (under `HKLM`) | Value name |
| --- | --- | --- |
| Turn off Microsoft Defender Antivirus | `Software\Policies\Microsoft\Windows Defender` | `DisableAntiSpyware` |
| Configure local administrator merge behavior for lists | `Software\Policies\Microsoft\Windows Defender` | `DisableLocalAdminMerge` |
| Configure detection for potentially unwanted applications | `Software\Policies\Microsoft\Windows Defender` | (not shown in the mapping) |
| Turn off real-time protection | `Software\Policies\Microsoft\Windows Defender\Real-Time Protection` | `DisableRealtimeMonitoring` |
| Turn on behavior monitoring | same key | `DisableBehaviorMonitoring` |
| Scan all downloaded files and attachments | same key | `DisableIOAVProtection` |
| Monitor file and program activity on your computer | same key | `DisableOnAccessProtection` |
| Local override policies | same key | `LocalSettingOverrideDisableRealtimeMonitoring`, `LocalSettingOverrideDisableBehaviorMonitoring`, `LocalSettingOverrideDisableIOAVProtection`, `LocalSettingOverrideDisableOnAccessProtection`, `LocalSettingOverrideRealtimeScanDirection` |
| Join Microsoft MAPS | `Software\Policies\Microsoft\Windows Defender\Spynet` | `SpynetReporting` |
| Send file samples when further analysis is required | same key | (not shown) |
| Configure the 'Block at First Sight' feature | same key | `DisableBlockAtFirstSeen` |
| Local override for MAPS reporting | same key | `LocalSettingOverrideSpynetReporting` |
| Select cloud protection level; Configure extended cloud check | `Software\Policies\Microsoft\Windows Defender\MpEngine` | (not shown) |
| Path / Extension / Process exclusions | `Software\Policies\Microsoft\Windows Defender\Exclusions` | `Exclusions_Paths`, `Exclusions_Extensions`, `Exclusions_Processes` (as printed in the ADMX mapping) |
| Configure Attack Surface Reduction rules; Exclude files and paths from ASR rules | `Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR` | `ExploitGuard_ASR_Rules`, `ExploitGuard_ASR_ASROnlyExclusions` (as printed) |
| Prevent users and apps from accessing dangerous websites (network protection) | `Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection` | `EnableNetworkProtection` |
| Signature age and catch-up | `Software\Policies\Microsoft\Windows Defender\Signature Updates` | `AVSignatureDue`, `ASSignatureDue`, `SignatureUpdateCatchupInterval` |
| Defender passive mode on Server | `SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection` | `ForceDefenderPassiveMode` |

Local (non-policy) locations that the pages name:

- Network protection: check `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager` (enable page) or `...\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection` (overview page) first; "If that path doesn't exist", `HKLM\SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection`, value `EnableNetworkProtection`. This is the only place the pages spell out a policy-path-then-local-path lookup, and it shows three hives: `Policies\...\Policy Manager` (MDM), `Policies\...` (Group Policy), and `SOFTWARE\Microsoft\Windows Defender\...` (local preference).
- "the Defender owned registry hive" (Defender CSP wording) and `HKLM\SOFTWARE\Microsoft\Windows Defender\Features` (`TPExclusions`).

Ways the pages give for recognising a policy-set value:

- The policy registry keys above are present.
- In the Windows Security app, "If Group Policy manages these settings, they appear dimmed ... and can't be changed locally."
- RSOP caution: RSOP reads a setting with value `0` as disabled; confirm the registry key under `...\Policies\Microsoft\Windows Defender\MpEngine` or use GPresult.
- `ManagedDefenderProductType` (4.4) identifies the managing product.
- Event ID 5007 (`MALWAREPROTECTION_CONFIG_CHANGED`) records old and new configuration values, including registry value names such as `ForceDefenderPassiveMode`.
- **NOT FOUND:** any statement that `Get-MpPreference` output distinguishes a policy value from a local value, or which of the two it returns when both exist (N10). `HideExclusionsFromLocalAdmins` additionally hides exclusions from `Get-MpPreference`.

### Sources (section 5)

- https://learn.microsoft.com/en-us/defender-endpoint/configuration-management-reference-microsoft-defender-antivirus (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/configure-local-policy-overrides-microsoft-defender-antivirus (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure (updated 2026-12-05)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-controlpolicyconflict (updated 2026-12-07)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-microsoftdefenderantivirus (updated 2026-10-23)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender (updated 2026-10-23)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp (updated 2026-12-07)
- https://learn.microsoft.com/en-us/defender-endpoint/use-powershell-cmdlets-microsoft-defender-antivirus (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/use-wmi-microsoft-defender-antivirus (updated 2026-11-17)
- https://learn.microsoft.com/en-us/defender-endpoint/use-group-policy-microsoft-defender-antivirus (updated 2026-11-17)
- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-exclusions-configure and `-overview` (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/cloud-protection-configure (updated 2026-11-17)
- https://learn.microsoft.com/en-us/defender-endpoint/enable-network-protection and https://learn.microsoft.com/en-us/defender-endpoint/network-protection (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/secure-controlled-configuration (updated 2026-10-01)
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/system-security/windows-defender-security-center/windows-defender-security-center (updated 2026-10-08)

---

## 6. Defender beside another antivirus

### 6.1 Windows 10 and 11 clients

| Situation | Defender Antivirus state | Source |
| --- | --- | --- |
| Defender is the primary antivirus | Active mode | Compatibility page |
| Third-party antivirus, device **not** onboarded to Defender for Endpoint | "Disabled mode (happens automatically)" | Compatibility page, first table |
| Third-party antivirus, not onboarded, Windows 11 with Smart App Control enabled | May be passive mode instead of disabled; the page says this is "not the same as passive mode on devices onboarded" | Compatibility page |
| Third-party antivirus, onboarded or not, Smart App Control "Evaluation or On" | Passive mode | Compatibility page, second table |
| Third-party antivirus, not onboarded, Smart App Control Off | Disabled | Compatibility page, second table |
| Third-party antivirus, **onboarded**, Smart App Control Off | **Row missing from the table** (N14). Prose elsewhere: "When client endpoints are onboarded to Defender for Endpoint, if those endpoints are still running a non-Microsoft antivirus solution, Microsoft Defender Antivirus goes into passive mode instead of the disabled state" (migration page); "On Windows 10 or newer, Defender Antivirus automatically enters passive mode when a non-Microsoft antimalware solution is installed and registered" with onboarding as a prerequisite (passive-mode page). | Migration phase 2 page; passive-mode page |
| Defender primary, not onboarded, Smart App Control On | "Hybrid mode" (not defined on the page) | Compatibility page, second table |

- "In general, Microsoft Defender Antivirus can be set to passive mode only on endpoints that are onboarded to Defender for Endpoint."
- Requirements for passive mode: Windows 10 or newer (or the server versions in 6.2); Defender Antivirus installed; a third-party product installed and used as primary; onboarded to Defender for Endpoint; **Windows Security Center Service enabled**.
- Warning: if the Windows Security Center Service is disabled on Windows clients, Defender "can't detect non-Microsoft antivirus installations and will stay Active", which is unsupported.
- The ADMX page for "Turn off Microsoft Defender Antivirus": not configured means "Windows will internally manage Microsoft Defender Antivirus. If you install another antivirus program, Windows automatically disables Microsoft Defender Antivirus." Disabled means Defender "will run regardless of any other installed antivirus product". Microsoft recommends leaving it unconfigured; changes are not applied when tamper protection is enabled.
- Limited periodic scanning: a mode on Windows 10/11 when another antivirus is installed; turned on in the Windows Security app only; "Microsoft does not support this feature in enterprise settings"; cannot be managed by policy. `AMRunningMode` then reads `SxS Passive Mode` (3.2).

### 6.2 Windows Server (2012 R2 unified solution, 2016, 2019, 2022, 2025, version 1803+)

- "Microsoft Defender Antivirus doesn't enter passive mode automatically when you install a non-Microsoft antivirus product."
- Not onboarded, third-party antivirus: state is "Disabled (set manually...)", meaning the administrator must disable or uninstall Defender (`Uninstall-WindowsFeature Windows-Defender`; on 2016 also `Windows-Defender-Gui`; restart).
- Onboarded: set passive mode manually with
  - Path `HKLM\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection`
  - Name `ForceDefenderPassiveMode`, type `REG_DWORD`, value `1` (`0` = active)
  - The value "needs to be set before onboarding the device to Microsoft Defender for Endpoint" if passive mode is to be kept.
  - Validation: Event 5007 in the `Microsoft-Windows-Windows Defender Operational` log shows `ForceDefenderPassiveMode` or `PassiveMode` set to `0x1`.
- Passive mode on Server 2016 and 2012 R2 works only when onboarded with the modern unified solution.
- Platform 4.18.2208.0 and later, server onboarded to Defender for Endpoint: the Group Policy "Turn off Windows Defender" "no longer completely disables" Defender on Server 2012 R2 and later but "places Microsoft Defender Antivirus into passive mode". If it was set before onboarding, Defender stays disabled.
- With tamper protection on, once Defender is active it cannot be returned to passive even with `ForceDefenderPassiveMode = 1`.
- **Inconsistency:** the Windows Server configuration page says "If a non-Microsoft antivirus product is installed on Windows Server, Microsoft Defender Antivirus is probably set to passive mode", which sits awkwardly with "doesn't enter passive mode automatically" on the compatibility page; it presumably refers to an administrator having set it.

### 6.3 What works in each mode

From the compatibility page's table ("informational only"):

| Protection | Active | Passive | Disabled or uninstalled |
| --- | --- | --- | --- |
| Real-time protection | Yes | See note 1 | No |
| Cloud-delivered protection | Yes | No | No |
| Network protection | Yes | No | No |
| Attack surface reduction rules | Yes | No | No |
| File scanning and detection information | Yes | Yes (note 2) | No |
| Threat remediation | Yes | Note 3 | No |
| Security intelligence updates | Yes | Yes (note 4) | No |
| Data Loss Prevention | Yes | Yes | No |
| Controlled folder access | Yes | No | No |
| Web content filtering | Yes | Note 5 | No |
| Device control | Yes | Yes | No |
| PUA protection | Yes | No | No |

- Note 1: in passive mode real-time protection and behaviour monitoring provide no antivirus blocking or enforcement. With Endpoint DLP disabled they are Disabled; with Endpoint DLP enabled they are "Enabled for DLP specific functionalities" only. So `RealTimeProtectionEnabled` may read true in passive mode without antivirus enforcement.
- Note 2: scans are not scheduled in passive mode and a configured schedule is ignored, with three exceptions (scan-only-when-idle task unless disabled; a catch-up quick scan "Every 30 days (default number of days)" if catch-up quick scan is enabled; a quick scan after a security intelligence update unless disabled).
- Note 3: Defender Antivirus does not remediate in passive mode; EDR in block mode can.
- Note 4: in passive mode "The security intelligence update cadence is controlled by Windows Update settings only"; Defender-specific update schedulers are ignored.
- Note 5: web content filtering works only with Microsoft Edge.
- Inconsistency: the prose above the table says "real-time protection works when Microsoft Defender Antivirus is in active or passive mode", while note 1 and the EDR-in-block-mode page say real-time protection "is not available" in passive mode.
- "Don't disable, stop, or modify" the services `wscsvc`, `SecurityHealthService`, `MsSense`, `Sense`, `WinDefend`, `MsMpEng`.

### 6.4 When the third-party antivirus is uninstalled or expires

- Clients: "In cases where Microsoft Defender Antivirus is disabled automatically, it can be re-enabled automatically if the non-Microsoft antivirus/antimalware product expires, is uninstalled, or otherwise stops providing real-time protection". Limited-periodic-scanning page: Defender "turns on when no other antivirus product is installed", and "also turns on if the other product is out-of-date, expired, or not working". Migration page (onboarded clients): "If the non-Microsoft antivirus solution is then uninstalled, Microsoft Defender Antivirus goes into active mode automatically."
- Clients, caveat: disabling the Windows Security Center Service "may also prevent Microsoft Defender Antivirus from enabling itself if you have an old or outdated third-party antivirus, or if you uninstall any third-party antivirus".
- In passive mode with a third-party product still providing real-time protection, "you can't move Microsoft Defender Antivirus into active mode".
- Servers: no automatic guarantee. "If you uninstall your non-Microsoft antivirus product, make sure that Microsoft Defender Antivirus is re-enabled." The server page: after uninstall Defender "should switch to active mode automatically. However, that switch might not occur on certain versions of Windows Server, such as Windows Server 2016, where Microsoft Defender Antivirus can remain in passive mode or stay disabled." Manual fix: set `ForceDefenderPassiveMode` to `0` and restart; if the feature was removed, reinstall (`Install-WindowsFeature -Name Windows-Defender`, or DISM `Windows-Defender`), and on Server 2016 possibly `MpCmdRun.exe -WdEnable`.

### Sources (section 6)

- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility (updated 2026-11-17)
- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-passive-mode (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-windows (updated 2026-11-17)
- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-windows-server-configure (updated 2026-11-17). The old URL `/microsoft-defender-antivirus-on-windows-server` redirects here.
- https://learn.microsoft.com/en-us/defender-endpoint/enable-update-mdav-to-latest-ws (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/switch-to-mde-phase-2 (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/switch-to-mde-troubleshooting (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/limited-periodic-scanning-microsoft-defender-antivirus (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/edr-in-block-mode (updated 2026-11-17)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-microsoftdefenderantivirus (updated 2026-10-23)
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/system-security/windows-defender-security-center/windows-defender-security-center (updated 2026-10-08)

---

## 7. Windows Security Center: discovering registered antivirus products

- `root\SecurityCenter2` / `AntiVirusProduct`: **NOT FOUND** in Learn reference documentation (N1). Do not cite Learn for it.
- The documented, official interface is the Windows Security Center COM API in `iwscapi.h` (library `Wscapi.lib`, DLL `Wscapi.dll`):

| Item | Documented facts | URL |
| --- | --- | --- |
| `IWSCProductList` | "Provides methods to collect product information for the selected type of providers installed on the computer." Methods: `Initialize(ULONG provider)`, `get_Count`, `get_Item`. `Initialize` takes one `WSC_SECURITY_PROVIDER` value (values cannot be OR-ed here) and "may only be called once for each instance". Accepted: `WSC_SECURITY_PROVIDER_ANTIVIRUS`, `WSC_SECURITY_PROVIDER_ANTISPYWARE`, `WSC_SECURITY_PROVIDER_FIREWALL`. | https://learn.microsoft.com/en-us/windows/win32/api/iwscapi/nn-iwscapi-iwscproductlist |
| `IWscProduct` | Methods: `get_ProductName`, `get_ProductState`, `get_ProductStateTimestamp`, `get_RemediationPath`, `get_SignatureStatus`. | https://learn.microsoft.com/en-us/windows/win32/api/iwscapi/nn-iwscapi-iwscproduct |
| `WSC_SECURITY_PRODUCT_STATE` | `WSC_SECURITY_PRODUCT_STATE_ON = 0`, `_OFF = 1`, `_SNOOZED = 2`, `_EXPIRED = 3`. | https://learn.microsoft.com/en-us/windows/win32/api/iwscapi/ne-iwscapi-wsc_security_product_state |
| `WSC_SECURITY_SIGNATURE_STATUS` | `WSC_SECURITY_PRODUCT_OUT_OF_DATE = 0`, `WSC_SECURITY_PRODUCT_UP_TO_DATE = 1`. | https://learn.microsoft.com/en-us/windows/win32/api/iwscapi/ne-iwscapi-wsc_security_signature_status |
| `WSC_SECURITY_PROVIDER` (`wscapi.h`) | `_FIREWALL = 0x1`, `_AUTOUPDATE_SETTINGS = 0x2`, `_ANTIVIRUS = 0x4`, `_ANTISPYWARE = 0x8`, `_INTERNET_SETTINGS = 0x10`, `_USER_ACCOUNT_CONTROL = 0x20`, `_SERVICE = 0x40`, `_NONE = 0`, `_ALL`. Remark: `_ANTISPYWARE` only before Windows 10 1607; from 1607 WSC tracks antivirus but not anti-spyware. | https://learn.microsoft.com/en-us/windows/win32/api/wscapi/ne-wscapi-wsc_security_provider |
| `WscGetSecurityProviderHealth` (`wscapi.h`) | Aggregate health of provider categories. "If the WSC service is not running, the return value is always S_FALSE and the pHealth out parameter is always set to WSC_SECURITY_PROVIDER_HEALTH_POOR." Health enum: `GOOD`, `NOTMONITORED`, `POOR`, `SNOOZE`. | https://learn.microsoft.com/en-us/windows/win32/api/wscapi/nf-wscapi-wscgetsecurityproviderhealth |
| `WscRegisterForChanges` / `WscUnRegisterChanges` | Callback when WSC detects a change affecting provider health. | https://learn.microsoft.com/en-us/windows/win32/api/wscapi/ |

- Requirements on every one of these pages: **Minimum supported client** Windows 8 (`iwscapi.h` items) or Windows Vista (`wscapi.h` items), desktop apps only; **Minimum supported server: "None supported"**. This is the documented basis for "not available on Windows Server"; an explicit prose statement is NOT FOUND (N2).
- Consistent with that: the compatibility page says Windows Server does not switch Defender's mode automatically when a third-party antivirus is installed, and lists the Windows Security Center Service requirement with a warning written for "Windows Clients".
- Service names: the Windows Security app uses `SecurityHealthService`, which uses the Windows Security Center Service `wscsvc`; that information "includes protection offered by third-party antivirus products". Disabling `wscsvc` can make the app show "stale or inaccurate information about any antivirus or firewall products".
- User-facing check documented for clients: Windows Security > Virus & threat protection > "Who's protecting me?" > Manage providers.
- No CLSID, no sample code and no statement about required privileges were on the fetched API pages.

### Sources (section 7)

- https://learn.microsoft.com/en-us/windows/win32/api/iwscapi/ (updated 2025-10-01)
- https://learn.microsoft.com/en-us/windows/win32/api/iwscapi/nn-iwscapi-iwscproductlist (updated 2024-02-22)
- https://learn.microsoft.com/en-us/windows/win32/api/iwscapi/nf-iwscapi-iwscproductlist-initialize (updated 2024-02-22)
- https://learn.microsoft.com/en-us/windows/win32/api/iwscapi/nf-iwscapi-iwscproductlist-get_item (updated 2024-02-22)
- https://learn.microsoft.com/en-us/windows/win32/api/iwscapi/nn-iwscapi-iwscproduct (updated 2024-02-22)
- https://learn.microsoft.com/en-us/windows/win32/api/iwscapi/nf-iwscapi-iwscproduct-get_productstate (updated 2024-02-22)
- https://learn.microsoft.com/en-us/windows/win32/api/iwscapi/ne-iwscapi-wsc_security_product_state (updated 2024-02-22)
- https://learn.microsoft.com/en-us/windows/win32/api/iwscapi/ne-iwscapi-wsc_security_signature_status (updated 2024-02-22)
- https://learn.microsoft.com/en-us/windows/win32/api/wscapi/ (updated 2025-10-01)
- https://learn.microsoft.com/en-us/windows/win32/api/wscapi/ne-wscapi-wsc_security_provider (updated 2024-02-22)
- https://learn.microsoft.com/en-us/windows/win32/api/wscapi/ne-wscapi-wsc_security_provider_health (updated 2024-02-22)
- https://learn.microsoft.com/en-us/windows/win32/api/wscapi/nf-wscapi-wscgetsecurityproviderhealth (updated 2024-02-22)
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/system-security/windows-defender-security-center/windows-defender-security-center (updated 2026-10-08)
- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility (updated 2026-11-17)
- Not fetchable: https://learn.microsoft.com/en-us/windows/win32/api/_wsc/ (HTTP 404)

---

## 8. Network protection

### 8.1 Prerequisites

- Operating systems: Windows 10 version 1709 or later, or Windows 11 (the pages say "Pro or Enterprise"); Windows Server 2012 R2 and 2016 (modern unified solution), Windows Server version 1803 or later.
- "Network protection requires Microsoft Defender Antivirus in active mode with real-time protection enabled." It does not work in passive mode (6.3).
- On Windows 10 1709+, Windows 11, Windows Server 1803+: real-time protection, **behavior monitoring** and **cloud-delivered protection** must be enabled.
- On Windows Server 2012 R2 and 2016 (unified solution): platform update `4.18.2001.x.x` or later.
- Windows Server supports network protection "when you configure it directly by using Microsoft Configuration Manager, Group Policy, or PowerShell".
- Block mode is required for IP/URL indicators and web content filtering. On Windows, network protection "doesn't monitor Microsoft Edge" (Edge uses SmartScreen).

### 8.2 Values

`EnableNetworkProtection`: `0` Disabled (off), `1` Enabled (block mode), `2` AuditMode. Same numbers in `Get-MpPreference`, the Policy CSP (`./Device/Vendor/MSFT/Policy/Config/Defender/EnableNetworkProtection`, default `0`) and the registry value. Group Policy: "Prevent users and apps from accessing dangerous websites" (Block / Disable (Default) / Audit Mode).

### 8.3 Extra settings on Windows Server

"On Windows Server, network protection is an opt-in capability." "Without these settings, Microsoft Defender Antivirus ignores the network protection configuration."

| Setting | `Set-MpPreference` | Applies to | Stated effect and default |
| --- | --- | --- | --- |
| `AllowNetworkProtectionOnWinServer` (alias `anpws`) | `Boolean` | All Windows Server versions | `$true`: network protection is controlled by `EnableNetworkProtection`. `$false`: it is not (value ignored). Enable page: must be set to `$true`. **Defender CSP says default `1` (Allow)**, which conflicts with "opt-in"; see below. |
| `AllowNetworkProtectionDownLevel` (alias `anpdl`) | `Boolean` | Windows Server 2016 and 2012 R2 (CSP wording: Windows "downlevel of RS3") | `$true` required in addition to the above. Defender CSP default `0`; if false, `EnableNetworkProtection` is ignored. |
| `AllowDatagramProcessingOnWinServer` (alias `adpows`) | `Boolean` | Windows Server | Controls inspection of UDP connections. `$true` enabled, `$false` disabled. Defender CSP default `0` (disabled); if false, `DisableDatagramProcessing` is ignored. Microsoft says to set `$false` on roles with high UDP volume (domain controllers, DNS, file servers, SQL Server, Exchange). |

Commands as documented:

- Windows Server 2019 or later: `Set-MpPreference -AllowNetworkProtectionOnWinServer $true [-AllowDatagramProcessingOnWinServer $false] -EnableNetworkProtection <Disabled | Enabled | AuditMode>`
- Windows Server 2016 / 2012 R2 (unified solution): add `-AllowNetworkProtectionDownLevel $true`.
- Verify: `Get-MpPreference | Select-Object EnableNetworkProtection, AllowNetworkProtectionOnWinServer, AllowNetworkProtectionDownLevel, AllowDatagramProcessingOnWinServer`.

Registry (network-protection overview): under `HKLM\SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection`: `AllowNetworkProtectionOnWinServer` (DWORD) `1`, `EnableNetworkProtection` (DWORD) `1`, and on 2012 R2/2016 `AllowNetworkProtectionDownLevel` (DWORD) `1`. Datagram processing: `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\NIS\Consumers\IPS`, `AllowDatagramProcessingOnWinServer` (DWORD).

Inconsistencies:

- Default of `AllowNetworkProtectionOnWinServer`: Defender CSP says `1` (Default, Allow); the enable page says it must be set and network protection on Server is opt-in.
- Datagram processing: the enable page tells you to set `AllowDatagramProcessingOnWinServer $false` on busy servers; the overview page's server section lists `Set-MpPreference -AllowDatagramProcessingOnWinServer 1` among the commands to run, with a note that it can affect performance.
- The same overview section applies the extra settings to "Windows 10 Enterprise Multi-Session 1909 and later" used in Azure Virtual Desktop as well as to servers.
- `Set-MpPreference` 2025 view describes `AllowNetworkProtectionDownLevel` as for "Windows versions before 1709"; the 2022 view says "Windows Server 2016 or Windows Server 2012 R2".

### Sources (section 8)

- https://learn.microsoft.com/en-us/defender-endpoint/enable-network-protection (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/network-protection (updated 2026-12-05)
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference?view=windowsserver2022-ps (updated 2025-07-02) and `?view=windowsserver2025-ps` (updated 2026-05-07)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp (updated 2026-12-07)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender (updated 2026-10-23)
- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility (updated 2026-11-17)

---

## 9. Security intelligence (signature) updates

### 9.1 Properties for age and currency

| Property | Where | Documented meaning |
| --- | --- | --- |
| `AntivirusSignatureAge` | `MSFT_MpComputerStatus` (`uint32`) | Age in days; `65535` if signatures have never been updated. |
| `AntivirusSignatureLastUpdated` | `MSFT_MpComputerStatus` (`DateTime`) | Last updated, local time; null if never. |
| `AntivirusSignatureVersion` | `MSFT_MpComputerStatus` (`string`) | Version (major, minor, build, revision). |
| `AntispywareSignatureAge` / `LastUpdated` / `Version` | same | Same pattern. |
| `NISSignatureAge` / `LastUpdated` / `Version` | same | Same pattern for NRI signatures. |
| `DefenderSignaturesOutOfDate` | `Get-MpComputerStatus` example output (2022 view) only | No description (N6). |
| `Health/SignatureOutOfDate` | Defender CSP (`bool`, Get) | "Indicates whether the Windows Defender signature is outdated." |
| `Health/ProductStatus` | Defender CSP bitmask; also in `Get-MpComputerStatus` example output as `ProductStatus` | `32` AV signatures out of date; `64` AS signatures out of date; `1048576` platform is out of date; `8388608` signature or platform end of life past or impending. |

No page states how `DefenderSignaturesOutOfDate` / `SignatureOutOfDate` is computed; the only threshold documented is the "considered out of date" policy below.

### 9.2 Thresholds and intervals the pages state

| Setting | Meaning | Default | Where configured |
| --- | --- | --- | --- |
| "Define the number of days before virus security intelligence is considered out of date" (`AVSignatureDue`) | Days without an update before virus security intelligence is considered out of date. When out of date this "may trigger several additional actions, including falling back to an alternative update source or displaying a warning icon"; the client "will report itself as 'out of date' and will show an error to the endpoint user". | **7 days** | Group Policy only on the out-of-date page ("You can use Group Policy to specify"). Registry: `Software\Policies\Microsoft\Windows Defender\Signature Updates`, value `AVSignatureDue`. Also the ADMX-backed CSP `SignatureUpdate_AVSignatureDue`. No `Set-MpPreference` parameter documented. |
| "...before spyware security intelligence is considered out of date" (`ASSignatureDue`) | Same for spyware. | **7 days** | Same key, value `ASSignatureDue`. |
| `SignatureUpdateCatchupInterval` (alias `siguci`) | Days after which a catch-up security intelligence update is required. WMI: "Works with SignatureUpdateLastChecked. 0 = no catch-up; 1 = 1 day; 2 = 2 days, etc." | **1 day** (`Set-MpPreference` both views; ADMX CSP) | `Set-MpPreference`, WMI `Set`, Group Policy. `UInt32`; PS 2022 says valid 0 to 4294967295. This is a catch-up trigger, not an "out of date" threshold. |
| `SignatureUpdateInterval` (alias `sigui`) | Hours between update checks, 1 to 24. Policy CSP range `[0-24]`; Intune page: `0` means no scheduled checks. | **8 hours** (Policy CSP default `8`; Intune page). Not stated numerically on the PS page (N11). | `Set-MpPreference`, WMI `Set`, Policy CSP, Group Policy. |
| `SignatureScheduleDay` | Day of week for update checks; `0` Every Day ... `7` Saturday, `8` Never. PS 2022 mentions "8 or Never (the default value)". | `8` Never (PS 2022, as an aside in the catch-up text) | `Set-MpPreference`, WMI. |
| ASR requirement | Platform, engine and security intelligence "no more than two versions older than the most currently available version". | n/a | ASR overview. |
| Platform/engine support | Versions older than N-2 are no longer supported; N-2 gets technical upgrade support only. Platform and engine updates are monthly. | n/a | Updates page. |
| Scan catch-up | In passive mode a catch-up quick scan runs "Every 30 days (default number of days)" if enabled. | 30 days | Compatibility page. |

Other statements:

- Security intelligence updates are released under KB2267602; platform updates under KB4052623 (monthly); engine updates ship with security intelligence updates, monthly.
- On Windows Server, "the Windows Update service must be running" to get security intelligence updates, and "By default, Windows Update doesn't download and install updates automatically on Windows Server 2016 and later"; set `AUOptions` under `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU` to `4` (install automatically) or `3` (lets Defender download and install security intelligence updates automatically, other updates not installed automatically).
- In passive mode the update cadence is "controlled by Windows Update settings only"; Defender's own schedule settings are ignored.

### Sources (section 9)

- https://learn.microsoft.com/en-us/defender-endpoint/manage-outdated-endpoints-microsoft-defender-antivirus (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-updates (updated 2026-12-05)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-microsoftdefenderantivirus (updated 2026-10-23)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender (updated 2026-10-23)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp (updated 2026-12-07)
- https://learn.microsoft.com/en-us/previous-versions/windows/desktop/defender/msft-mpcomputerstatus (updated 2021-10-26)
- https://learn.microsoft.com/en-us/previous-versions/windows/desktop/defender/msft-mppreference (updated 2026-04-30)
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference?view=windowsserver2022-ps (updated 2025-07-02) and `?view=windowsserver2025-ps` (updated 2026-05-07)
- https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus?view=windowsserver2022-ps (updated 2025-05-14)
- https://learn.microsoft.com/en-us/defender-endpoint/use-intune-config-manager-microsoft-defender-antivirus (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-windows-server-configure (updated 2026-11-17)
- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility (updated 2026-11-17)
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview (updated 2026-12-05)

---

## Summary of contradictions and ambiguities in the documentation

1. `Set-MpPreference` and `Get-MpComputerStatus` reference pages differ by view; the default `windowsserver2025-ps` view is less complete than `windowsserver2022-ps` (no value lists, no `DisableTamperProtection`, 2013-era status example).
2. The `MSFT_MpPreference` and `MSFT_MpComputerStatus` WMI pages omit every setting and property added since about 2016 (ASR, network protection, PUA, cloud block level, `AMRunningMode`, `IsTamperProtected`, ...), yet other pages tell readers to set some of them through the WMI `Set` method.
3. Defaults disagree for `MAPSReporting`, `SubmitSamplesConsent` and `PUAProtection` (2.4).
4. `CloudBlockLevel` value `1` (Moderate) and the `CloudExtendedTimeout` range disagree between pages (2.4).
5. ASR action value lists disagree inside one page; "Not configured" is described as equivalent to Off on one page and as "enabled with default values" with audit sampling on another (1.4).
6. A truncated ASR GUID appears in a PowerShell example (1.1).
7. Precedence: "Group Policy wins" versus "Intune or Configuration Manager overwrite Group Policy" for exclusions (5.2).
8. `DisableLocalAdminMerge` Group Policy instructions say both "Disabled" and "Enabled" disable merging (5.3).
9. Compatibility table lacks the "third-party antivirus, onboarded, Smart App Control Off" row; passive-mode real-time protection is described both as working and as not available (6.1, 6.3).
10. Windows Server: "doesn't enter passive mode automatically" versus "is probably set to passive mode" and "should switch to active mode automatically" (6.2, 6.4).
11. `AllowNetworkProtectionOnWinServer` default (`1` in the Defender CSP) versus "opt-in, must be set" (8.3); `AllowDatagramProcessingOnWinServer` recommended both `$false` and `1` (8.3).
12. "Never" sentinel for scan age: `65535` on the WMI page, `4294967295` in example output (3.1).
13. Event ID 5013's symbolic name is printed as `MALWAREPROTECTION_SCAN_CANCELLED` (4.3).

## GUID verification record

Performed 2026-12-10 after the table in section 1.1 was written.

1. The reference page `https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference` was fetched a second time (HTTP 200, 38,806 bytes, same size as the first fetch).
2. A script extracted each rule heading and its `**GUID**:` line from the first fetch and from the re-fetch, each row of the GUID table on the overview page, and each row of the table in section 1.1 of this file, and compared them by rule name.
3. Result: 19 rules in the first fetch, 19 in the re-fetch, 19 in the overview table, 19 in this file; all 19 GUIDs identical across all four; 19 distinct values; each is 36 characters in 8-4-4-4-12 lowercase hexadecimal form; no rule name present in one source and absent from another.
4. A further scan of this whole file found 20 full GUID occurrences (the 19 table rows plus the corrected WMI-persistence GUID quoted in the defect note), 19 distinct, none outside the reference set. The one deliberately quoted non-GUID is the 35-character truncated value from Microsoft's PowerShell example, which is flagged as a defect in section 1.1.

---

## P2.2a Group 1 verification record (2026-12-20)

Resolves items **1, 4, 11, 12 and 13** of [defender-baseline.md, section 11](defender-baseline.md#11-what-microsofts-documentation-does-not-settle) using primary Microsoft documentation, Microsoft's shipped `WindowsDefender.admx` / `WindowsDefender.adml` templates, Windows SDK Win32 metadata, and live `NT AUTHORITY\SYSTEM` (Session 0) probes across four clean lab VMs (all reset to their clean checkpoints and verified afterwards):

- **Windows 10 Pro `22H2`** (`10.0.19045.6456`, `ProductType=1`, Defender platform `4.18.26110.10`, engine `1.1.26110.10`, `AMRunningMode=Normal`, `IsTamperProtected=True`, `TamperProtectionSource=Signatures`, `ManagedDefenderProductType=0`, no GPO)
- **Windows 10 IoT Enterprise LTSC `21H2`** (`10.0.19044.7943`, `ProductType=1`, Defender platform `4.18.26110.10`, engine `1.1.26110.10`, `AMRunningMode=Normal`, `IsTamperProtected=True`, `TamperProtectionSource=Signatures`, `ManagedDefenderProductType=0`, no GPO)
- **Windows 11 Pro `26H2`** (`10.0.26300.10253`, `ProductType=1`, Defender platform `4.18.26110.10`, engine `1.1.26110.10`, `AMRunningMode=Normal`, `IsTamperProtected=True`, `TamperProtectionSource=Signatures`, `ManagedDefenderProductType=0`, no GPO)
- **Windows Server 2019 Standard `1809`** (`10.0.17763.9625`, `ProductType=3`, Defender platform `4.18.26110.10`, engine `1.1.26110.10`, `AMRunningMode=Normal`, `IsTamperProtected=False`, `TamperProtectionSource=N/A`, `ManagedDefenderProductType=0`, no GPO)

### G1.1 ASR rule reference re-check (2026-12-20)

- Re-fetched `https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference` (`updated_at: 2026-12-14T08:35:00Z`).
- Programmatic extraction confirmed **19** rules with the exact same 19 GUIDs and the exact same OS support table as on 2026-12-10.

### G1.2 Windows release build numbers (Item 13, DF-24)

Extracted programmatically on 2026-12-20 from Microsoft Learn:

- `https://learn.microsoft.com/en-us/windows/release-health/release-information` (`updated_at: 2026-12-12T17:38:00Z`)
- `https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information` (`updated_at: 2026-12-12T17:38:00Z`)
- `https://learn.microsoft.com/en-us/windows-server/get-started/windows-server-release-info` and `https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info` (`updated_at: 2026-12-12T17:38:00Z`)
- `https://learn.microsoft.com/en-us/windows/win32/sysinfo/operating-system-version` (`updated_at: 2025-03-11T20:16:00Z`)

| OS family | Version named in docs / ASR table | OS build number | Notes for DF-2 / DF-24 / DF-43 |
| --- | --- | --- | --- |
| Windows 10 | 1709 / 1803 | `16299` / `17134` | Below D-26 floor |
| Windows 10 | 1809 / LTSC 2019 | `17763` | D-26 client floor; excludes ASR Rule 3 and built-in DF-43 alert |
| Windows 10 | 1903 | `18362` | Minimum build for ASR Rule 3 and built-in DF-43 client alert |
| Windows 10 | 1909 / 2004 / 20H2 / 21H1 / 21H2 (LTSC 2021) / 22H2 | `18363` / `19041` / `19042` / `19043` / `19044` / `19045` | All `>= 18362` |
| Windows 11 | 21H2 / 22H2 / 23H2 / 24H2 / 25H2 / 26H2 / 26H1 | `22000` / `22621` / `22631` / `26100` / `26200` / `26300` / `28000` | All `>= 22000` |
| Windows Server | 2012 R2 / 2016 (`1607`) / 1803 (SAC, retired) | version `6.3` / `14393` / `17134` | Below D-26 floor (SAC 1803 shares build `17134` with Win10 1803) |
| Windows Server | 2019 (`1809`, LTSC) | `17763` | D-26 server floor; ASR Rule 3 does **not** apply (G1.5) |
| Windows Server | 1903 (SAC, retired) | `18362` | Minimum server build for ASR Rule 3 (shares build `18362` with Win10 1903) |
| Windows Server | 2022 (LTSC) / 2025 (LTSC) | `20348` / `26100` | Both `>= 18362` |

### G1.3 Group Policy registry locations from `WindowsDefender.admx` (Item 4, DF-40)

Extracted via XML parser from Microsoft's `C:\Windows\PolicyDefinitions\WindowsDefender.admx` (124 KB, 153 policies) and `en-US\WindowsDefender.adml` (134 KB) on Windows 11 Pro `26H2` (`10.0.26300.10253`), cross-checked against inbox `WindowsDefender.admx` on Windows 10 Pro `22H2` (86 KB), Windows 10 IoT Enterprise LTSC `21H2` (86 KB), and Windows Server 2019 Standard `1809` (87 KB) — zero key/value-name differences wherever a policy existed across OSes — and cross-checked with `policy-csp-admx-microsoftdefenderantivirus`.

- Five policies present in Windows 11 `26H2` ADMX were absent from the older Win10/Server 2019 inbox ADMX files (yet honoured by modern Defender when deployed via AD Central Store): `RealtimeProtection_DisableSriptScanning` (`DisableScriptScanning`), `AllowNetworkProtectionOnWinServer`, `ExploitGuard_ASR_ASROnlyPerRuleExclusions`, `Exclusions_IpAddresses`, and `HideExclusionsFromLocalUsers`.
- The full key/value-name/type mapping is recorded in [defender-baseline.md, DF-40](defender-baseline.md#7-who-else-owns-a-setting).
- On clean Windows 10/11 machines, `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender` and `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager` exist as empty keys (zero values), so policy-ownership checks must inspect named values or list entries, not key presence.

### G1.4 `IWSCProductList` / `IWscProduct` identifiers and `SYSTEM` Session 0 probe (Item 12, DF-48)

Verified against `windows-sys 0.61.2` (`Win32::System::SecurityCenter::WSCProductList`), Microsoft's `microsoft/windows-rs` (`crates/libs/windows/src/Windows/Win32/System/SecurityCenter/mod.rs`, generated from Windows SDK Win32 metadata / `iwscapi.h`), and live `HKCR\CLSID` + `HKCR\Interface` registry keys on Windows 10 and Windows 11 (`InprocServer32 = C:\Windows\System32\wscapi.dll`):

| Identifier | GUID | Base / vtable order |
| --- | --- | --- |
| `CLSID_WSCProductList` | `{17072f7b-9abe-4a74-a261-1eb76b55107a}` | In-proc COM server (`wscapi.dll`) |
| `IID_IWSCProductList` | `{722a338c-6e8e-4e72-ac27-1417fb0c81c2}` | `IDispatch`: `Initialize`, `get_Count`, `get_Item` |
| `IID_IWscProduct` | `{8c38232e-3a45-4a27-92b0-1a16a975f669}` | `IDispatch`: `get_ProductName`, `get_ProductState`, `get_SignatureStatus`, `get_RemediationPath`, `get_ProductStateTimestamp`, `get_ProductGuid`, `get_ProductIsDefault` |
| `IID_IWscProduct2` / `IID_IWscProduct3` | `{f896ca54-fe09-4403-86d4-23cb488d81d8}` / `{55536524-d1d1-4726-8c7c-04996a1904e7}` | Registered on Windows 10/11 |

Live execution as `NT AUTHORITY\SYSTEM` in Session 0:

- **Windows 10 Pro `22H2`, Windows 10 IoT Enterprise LTSC `21H2`, Windows 11 Pro `26H2`:** `wscsvc` Running/Automatic; `CoCreateInstance(..., CLSCTX_INPROC_SERVER, ...)` -> `0x00000000` (`S_OK`), `Initialize(4)` -> `0x00000000`, `count = 1` (`Microsoft Defender Antivirus`, `ProductState = 0` [ON], `SignatureStatus = 1` [UP_TO_DATE], RFC-1123 `ProductStateTimestamp`, `RemediationPath = windowsdefender://`); `WscGetSecurityProviderHealth(4)` -> `0x00000000`, `health = 0` (GOOD).
- **Windows Server 2019 Standard `1809`:** `wscsvc` and CLSID/IIDs absent; `CoCreateInstance` -> `0x80040154` (`REGDB_E_CLASSNOTREG`); loading `wscapi.dll` fails with `0x8007007E` (`ERROR_MOD_NOT_FOUND`). `ownrmm-agent` must never statically import `wscapi.dll`.

### G1.5 WMI `MSFT_MpPreference` methods, `Force`, and ASR Rule 3 on Server 2019 (Items 1 and 11)

- **WMI schema & write/read-back (Item 1):** Identical across all four clean VMs (`141` properties, `141` `Set` params, `17` `Add` params, `140` `Remove` params; `0` parameters in `Set-MpPreference` missing from WMI `Set`). All 27 live `SYSTEM` WMI calls covering omitted settings (`EnableNetworkProtection`, `AllowNetworkProtectionOnWinServer`, `PUAProtection`, `DisableBlockAtFirstSeen`, `SubmitSamplesConsent`, `CloudBlockLevel`, `CloudExtendedTimeout`, `AttackSurfaceReductionRules_Ids`/`_Actions`, `AttackSurfaceReductionOnlyExclusions`, `ExclusionPath`/`Extension`/`Process`/`IpAddress`), `Force` omitted/`false`/`true` (via both `Invoke-CimMethod` and classic `[wmiclass]` `ExecMethod`), and `Remove` on missing exclusions produced identical successful results and exact read-back across all four OSes. No `DF-8` PowerShell fallback is needed.
- **Note for Item 8 (`Q-28`):** `MSFT_MpPreference.Add` on platform `4.18.26110.10` also lists `AttackSurfaceReductionRules_RuleSpecificExclusions` (`StringArray`) and `AttackSurfaceReductionRules_RuleSpecificExclusions_Id` (`StringArray`); left unverified for Item 8.
- **ASR Rule 3 (`e6db77e5-3df2-4cf1-b95a-636979351e5b`) on Windows Server 2019 (Item 11):** On Windows 10 Pro `22H2`, Windows 10 IoT Enterprise LTSC `21H2`, and Windows 11 Pro `26H2`, creating a harmless `root\subscription` `__EventFilter` + `CommandLineEventConsumer` + `__FilterToConsumerBinding` triggered Event ID `1122` in Audit (`2`) and was blocked (`Generic failure`) with Event ID `1121` in Block (`1`). On Windows Server 2019 Standard `1809` (`17763.9625`), ASR positive control rule 13 (`d1e49aac-8f56-4280-b9ba-993a6d77406c`) logged `1122` in Audit and blocked `Win32_Process.Create` (`ReturnValue=2`) with `1121` in Block, proving ASR works there — yet rule 3 was silently accepted and read back via WMI (`5007` logged) while allowing permanent WMI event subscription creation unimpeded in both Audit and Block modes with zero `1121`/`1122` events. Rule 3 does not apply below OS build `18362`.

---

## P2.2a Group 2 verification record (2026-12-20)

Resolves items **2, 3, 9 and 10** of [defender-baseline.md, section 11](defender-baseline.md#11-what-microsofts-documentation-does-not-settle) from re-fetched primary Microsoft Learn documentation and live `NT AUTHORITY\SYSTEM` (Session 0) probes across the same four clean lab VMs (all restored to clean checkpoints and verified via `./scripts/lab-windows.sh reset` + `check-clean` between and after runs):

- **Windows 10 Pro `22H2`** (`10.0.19045.6456`, `ProductType=1`, Defender platform `4.18.26110.10`, engine `1.1.26110.10`, `AMRunningMode=Normal`, `IsTamperProtected=True`, `TamperProtectionSource=Signatures`, `SmartAppControlState=Off`, `ManagedDefenderProductType=0`, `TPExclusions=0`, `Microsoft-Windows-Windows Defender/Operational` enabled / `16,777,216` B circular)
- **Windows 10 IoT Enterprise LTSC `21H2`** (`10.0.19044.7943`, `ProductType=1`, Defender platform `4.18.26110.10`, engine `1.1.26110.10`, `AMRunningMode=Normal`, `IsTamperProtected=True`, `TamperProtectionSource=Signatures`, `ManagedDefenderProductType=0`, `TPExclusions=0`)
- **Windows 11 Pro `26H2`** (`10.0.26300.10253`, `ProductType=1`, Defender platform `4.18.26110.10`, engine `1.1.26110.10`, `AMRunningMode=Normal`, `IsTamperProtected=True`, `TamperProtectionSource=Signatures`, `SmartAppControlState=Eval`, `VerifiedAndReputableTrustModeEnabled=1`, `ManagedDefenderProductType=0`, `TPExclusions=0`)
- **Windows Server 2019 Standard `1809`** (`10.0.17763.9625`, `ProductType=3`, Defender platform `4.18.26110.10` and transiently rolled back via `MpCmdRun.exe -ResetPlatform` to inbox `4.18.1807.18075`, engine `1.1.26110.10` and `0.0.0.0`, `AMRunningMode=Normal`, `IsTamperProtected=False`, `TamperProtectionSource=N/A`, `ManagedDefenderProductType=0`, `TPExclusions=0`)

### G2.1 Re-fetched primary Microsoft Learn sources (2026-12-20)

- `https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview` (`updated_at: 2026-12-14T08:35:00Z`)
- `https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure` (`updated_at: 2026-12-14T08:35:00Z`)
- `https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference` (`updated_at: 2026-12-14T08:35:00Z`)
- `https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-windows-events` (`updated_at: 2026-12-14T08:35:00Z`) — documents ASR Operational Event IDs `1121` (Block), `1122` (Audit), `1129` (user override in Warn mode), and `5007` (settings changed).
- `https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-overview` (`updated_at: 2026-12-08T18:41:00Z`)
- `https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-troubleshoot` (`updated_at: 2026-12-08T13:34:00Z`)
- `https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus` (`updated_at: 2026-12-05T08:32:00Z`) — Event `5007` (`MALWAREPROTECTION_CONFIG_CHANGED`), Event `5013` ("Tamper protection blocked a change to Microsoft Defender Antivirus").
- `https://learn.microsoft.com/en-us/defender-endpoint/configuration-management-reference-microsoft-defender-antivirus` (`updated_at: 2026-12-05T08:32:00Z`)
- `https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-updates` (`updated_at: 2026-12-05`) — documents `MpCmdRun.exe -ResetPlatform`, `-RemoveDefinitions -All`, N-2 platform/engine support policy, and inbox versions (Windows 10 `1809` RS5 / Windows Server 2019: platform `4.18.1807.5`, engine `1.1.15000.2`, technical upgrade support only).

### G2.2 Blocked write return values and Operational events 5013 / 5007 (Item 2, DF-38/DF-39/DF-54)

| Call / transport (as `NT AUTHORITY\SYSTEM`, Session 0) | Win10 Pro / LTSC / Win11 Pro (`IsTamperProtected=True`) | Windows Server 2019 (`IsTamperProtected=False`) |
| --- | --- | --- |
| `Invoke-CimMethod` `Set(DisableRealtimeMonitoring=true)` | Silent success (empty `ReturnValue`, 0 errors), read-back `False`; async Event `5013` | Silent success, read-back `True`; async Event `5007` |
| Classic `ManagementClass.InvokeMethod` `Set(DisableRealtimeMonitoring=true)` | `outParams = null`, 0 errors, read-back `False`; async Event `5013` | `outParams = null`, read-back `True` |
| Raw COM `IWbemServices::ExecMethod` `Set(DisableRealtimeMonitoring=true)` | `HRESULT = 0x00000000` (`S_OK`), `ppOutParams = NULL`, read-back `False`; Event `5013` (~64–96 ms in isolation) | n/a (not TP-protected) |
| Raw COM `IWbemServices::ExecMethod` `Set(CloudExtendedTimeout=25)` (allowed) | `HRESULT = 0x00000000` (`S_OK`), `ppOutParams = NULL`, read-back `25`; Event `5007` (~550 ms) | Same (`S_OK`) |
| Raw COM `IWbemServices::ExecMethod` `Set(DisableRealtimeMonitoring=false)` (idempotent no-op) | `HRESULT = 0x00000000` (`S_OK`), `ppOutParams = NULL`, read-back `False`; **still emitted Event `5013`** on both Win10 Pro and Win11 Pro | n/a |
| Raw COM `Add`/`Remove`/`Remove` missing `ExclusionPath` | `HRESULT = 0x00000000` (`S_OK`), `ppOutParams = NULL` for all three | Same |
| Raw COM `Set(CloudBlockLevel=99)` (out-of-range enum) | `HRESULT = 0x00000000` (`S_OK`), stored `0x63` (`99`) and read back `99` (no WMI range check) | Same |
| Single mixed `Set(DisableRealtimeMonitoring=true, CloudExtendedTimeout=37)` | Silent `S_OK`: `CloudExtendedTimeout` changed `0 -> 37`, `DisableRealtimeMonitoring` stayed `False` + Event `5013` | Both changed (`True`, `37`) |
| Direct registry write `HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring = 1` | `UnauthorizedAccessException` (`ERROR_ACCESS_DENIED`) + Event `5013` | `UnauthorizedAccessException` (`ERROR_ACCESS_DENIED`), 0 Event `5013` |

- **COM proxy security requirement for `P2.2b`/`P2.2c`:** Calling `IWbemServices::ExecMethod` on `root\Microsoft\Windows\Defender` requires `CoSetProxyBlanket` on the `IWbemServices` interface pointer with `RPC_C_AUTHN_LEVEL_PKT_PRIVACY` (`6`) and `RPC_C_IMP_LEVEL_IMPERSONATE` (`3`); `RPC_C_AUTHN_LEVEL_CALL` (`3`) fails with `0x80041003` (`WBEM_E_ACCESS_DENIED`).
- **Why `5013` and `5007` are unsuitable as required `DF-39` signals:**
  - `5013` arrives asynchronously (~60–100 ms isolated, > 600 ms–2 s under consecutive writes), carries no caller PID/WMI correlation (naming only the registry value, with `"Blocked"` for local/WMI writes and `"Ignored"` for GPO writes), fires false positives on idempotent no-op writes (`DisableRealtimeMonitoring = false`), and does not fire for GPO overrides or Windows 11 Smart App Control clamps.
  - `5007` arrives asynchronously (~500 ms–2 s), coalesces rapid consecutive writes (e.g. `PUAProtection` `0 -> 2 -> 1` emitted a single `0x0 -> 0x1` event), and on Windows 11 Pro (`SmartAppControl = Eval`) logged `Old value: PUAProtection = 0x1 -> New value: 0x0` even while Defender immediately clamped read-back to `2`.

### G2.3 Group Policy vs local precedence in `MSFT_MpPreference` (Item 3, DF-37/DF-38/DF-40)

Probed across all four clean VMs (`Win10 Pro 22H2`, `Win10 LTSC 21H2`, `Win11 Pro 26H2`, `Server 2019 1809`) by writing local WMI settings first, then transiently writing conflicting GPO values under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender`, calling WMI `Set`/`Add` under GPO, toggling `DisableLocalAdminMerge`, and removing the GPO keys (clean checkpoints restored afterward per `Q-28`):

| Setting | Local value (Step 1) | Conflicting GPO value (Step 2) | `MSFT_MpPreference` read-back under GPO (2 s, no `gpupdate`) | Local WMI write under GPO (Step 3) -> read-back under GPO -> read-back after GPO removed (Step 5) |
| --- | --- | --- | --- | --- |
| `DisableRealtimeMonitoring` / `DisableBehaviorMonitoring` | `False` / `False` | `1` / `1` | **Win10/11 (TP=True):** `False` / `False` (TP logged `5013` `"Ignored"`). **Server 2019 (TP=False):** `True` / `True` (`RTP=False`, `5007`) | n/a |
| `EnableNetworkProtection` | `2` | `1` | **`1` (GPO)** on all 4 OSes | Set `0` (`S_OK`) -> read back **`1` (GPO)** -> after GPO removed: **`0` (Step 3 local)** |
| `AllowNetworkProtectionOnWinServer` (Server 2019) | `True` | `0` | **`False` (GPO)** | After GPO removed: **`True` (Step 1 local)** |
| `PUAProtection` | `2` | `1` | **`1` (GPO)** on all 4 OSes | Set `0` (`S_OK`) -> read back **`1` (GPO)** -> after GPO removed: **`0`** |
| `MAPSReporting` (`SpynetReporting`) | `2` | `0` | **`0` (GPO)** on all 4 OSes (including TP=True `Signatures`) | After GPO removed: **`2`** |
| `DisableBlockAtFirstSeen` | `False` | `1` | **`True` (GPO)** on all 4 OSes | After GPO removed: **`False`** |
| `SubmitSamplesConsent` | `3` | `1` | **`1` (GPO)** on all 4 OSes | Set `2` (`S_OK`) -> read back **`1` (GPO)** -> after GPO removed: **`2`** |
| `CloudBlockLevel` (`MpCloudBlockLevel`) | `4` | `2` | **`2` (GPO)** on all 4 OSes (including TP=True `Signatures`) | Set `6` (`S_OK`) -> read back **`2` (GPO)** -> after GPO removed: **`6`** |
| `CloudExtendedTimeout` (`MpBafsExtendedTimeout`) | `45` | `15` | **`15` (GPO)** on all 4 OSes | Set `30` (`S_OK`) -> read back **`15` (GPO)** -> after GPO removed: **`30`** |
| ASR rules (`R4`, `R13`, `R14`) | `R4=2, R13=2` | `R13=1, R14=1` | **`R14=1, R4=2, R13=1`** (merged; GPO wins conflict on `R13`) | `Add(R13=0)` (`S_OK`) -> read back **`R13=1` (GPO)** -> after GPO removed: **`R4=2, R13=0`** |
| `ExclusionPath` / `AttackSurfaceReductionOnlyExclusions` | `C:\LocalOnlyExcl` / `C:\LocalAsrExcl` | `C:\GpoOnlyExcl` / `C:\GpoAsrExcl` | **Both** GPO and local entries returned (merged) | After GPO removed: local entries only |

- **`DisableLocalAdminMerge` ADMX polarity & WMI read-back:** Inspected live `C:\Windows\PolicyDefinitions\WindowsDefender.admx`: Windows 10 `22H2` maps `<enabledValue>0</enabledValue>` / `<disabledValue>1</disabledValue>`; Windows 11 `26H2` maps `<enabledValue>1</enabledValue>` / `<disabledValue>0</disabledValue>` — so registry DWORD `1` unambiguously disables merge on every OS. Setting `DisableLocalAdminMerge = 1` under `Policies\Microsoft\Windows Defender` (logged Event `5007`: `Default\DisableLocalAdminMerge = 0x0 -> 0x1`) or under `Policy Manager` did **not** remove `C:\LocalOnlyExcl`, `C:\LocalAsrExcl`, or local ASR rule `R4` from `MSFT_MpPreference` read-back on any OS, confirming `DF-37`'s registry check is required.

### G2.4 Strengthen vs weaken matrix under Tamper Protection (Item 9, section 4)

Measured across `Win10 Pro 22H2`, `Win10 LTSC 21H2`, and `Win11 Pro 26H2` (`IsTamperProtected=True`, `TamperProtectionSource=Signatures`, `ManagedDefenderProductType=0`, `TPExclusions=0`, platform `4.18.26110.10`, engine `1.1.26110.10`), with `Server 2019 1809` (`IsTamperProtected=False`) confirming every setting weakens unimpeded without TP:

| Setting | Result under `TamperProtectionSource=Signatures` | Events observed |
| --- | --- | --- |
| `DisableRealtimeMonitoring`, `DisableBehaviorMonitoring`, `DisableIOAVProtection`, `DisableScriptScanning`, `DisableArchiveScanning` | **Blocked** (`False -> False` on both WMI `Set` and GPO write) | `5013` (`Blocked` / `Ignored`) |
| `CloudBlockLevel` | **Allowed both ways:** `0 -> 1 -> 2 -> 4 -> 6 -> 4 -> 2 -> 0 -> 2` all held (CIM & raw COM WMI); GPO `2` also overrode local `4` | `5007`, zero `5013` |
| `MAPSReporting` | **Allowed both ways:** `2 -> 0` (persisted 10 s+), `0 -> 1 -> 2` all held; GPO `SpynetReporting = 0` also applied | `5007`, zero `5013` |
| `DisableBlockAtFirstSeen`, `SubmitSamplesConsent`, `CloudExtendedTimeout`, `EnableNetworkProtection`, `ExclusionPath`, `AttackSurfaceReductionOnlyExclusions` | **Allowed both ways** on all 3 clients | `5007`, zero `5013` |
| `PUAProtection` | **Win10 Pro & LTSC (`SmartAppControl=Off`):** `0 -> 2 -> 1 -> 2 -> 0 -> 1` all held. **Win11 Pro (`SmartAppControl=Eval`):** started at `2`; `2 -> 1` and `1 -> 2` held; direct local `Set(PUAProtection=0)` read back `2` in both `MSFT_MpPreference` and `HKLM\SOFTWARE\Microsoft\Windows Defender\PUAProtection` | `5007` (even on Win11 `0x1 -> 0x0` before clamp), zero `5013` |

### G2.5 `MSFT_MpPreference.Add` on existing ASR rules and Warn mode (`6`) behavior (Item 10, DF-23/DF-25)

- **`Add` on existing ASR rules (`DF-25`):** Identical across all four OSes on platform `4.18.26110.10` AND on Windows Server 2019 rolled back to inbox `4.18.1807.18075` (both CIM and classic `ManagementClass`):
  - `Add([R13, R4], [2, 1])` -> `R4=1, R13=2`.
  - `Add([R13], [1])` -> `R4=1, R13=1`; classic WMI `Add([R13], [6])` -> `R4=1, R13=6`; `Add([R13], [0])` -> `R4=1, R13=0`; uppercase `Add([R13.ToUpper()], [2])` -> `R4=1, R13=2` (lowercase normalized, zero duplicates).
  - Mixed `Add([R13, R14], [1, 2])` -> `R14=2, R4=1, R13=1` (updated existing + added new in one call, `R4` preserved).
  - `Remove([R13])` (IDs only) and `Remove([R4], [1])` each removed only the targeted rule.
- **Warn mode (`6`) on current platform `4.18.26110.10` / engine `1.1.26110.10` (`DF-23`):**
  - Across all four OSes (with `RealTimeProtectionEnabled = True`), setting Rule 13 (`d1e49aac-8f56-4280-b9ba-993a6d77406c`) to `6` read back `6` and triggering via WMI `Win32_Process.Create` in Session 0 (`SYSTEM`) blocked (`ReturnValue = 2`) with Event ID `1121` (matching Block `1`; Audit `2` returned `ReturnValue = 0` with Event ID `1122`).
  - Rules 2 (`9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2`, LSASS) and 11 (`75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84`, Office injection) — documented as not supporting Warn — plus Rule 14 (`33ddedf1-c6e0-47cb-833e-de6133960387`, no notification) were silently accepted and read back as `6` on all four OSes, confirming `DF-23`'s server-side refusal for Rules 2 and 11.
- **Warn mode (`6`) on older inbox platform `4.18.1807.18075` (`< 4.18.2008.9`) on Windows Server 2019 (`10.0.17763.9625`):**
  - After `MpCmdRun.exe -ResetPlatform` (`AMProductVersion = 4.18.1807.18075`, `AMEngineVersion = 1.1.26110.10`, `RealTimeProtectionEnabled = True`, `AMRunningMode` absent): WMI `Set` accepted `6` with zero error and read back `6`; triggering Rule 13 blocked (`ReturnValue = 2`) with Event ID `1121` (identical to Block `1`, while Audit `2` returned `0` with Event ID `1122`).
  - After `MpCmdRun.exe -RemoveDefinitions -All` (`AMProductVersion = 4.18.1807.18075`, `AMEngineVersion = 0.0.0.0`): WMI `Set` still accepted and read back `6`, while no ASR mode (`Audit`, `Block`, or `Warn`) enforced without an engine (`ReturnValue = 0`, zero `1121`/`1122`). An authentic pre-August-2020 engine binary (`< 1.1.17400.5`) is EOL and not retained after updates.

---

## P2.2a Group 3 verification record (2026-12-20)

Resolves the final four items (**5, 6, 7 and 8**) of [defender-baseline.md, section 11](defender-baseline.md#11-what-microsofts-documentation-does-not-settle) from re-fetched primary Microsoft Learn documentation, Microsoft's shipped `ProtectionManagement.dll` (`4.18.26110.10-0`) and Windows 11 `MSFT_MpPreference.cdxml`, and live `NT AUTHORITY\SYSTEM` (Session 0) + Local Administrator probes across the four clean lab VMs (all restored to clean checkpoints and verified via `./scripts/lab-windows.sh reset` + `check-clean` between rounds and at completion):

- **Windows 10 Pro `22H2`** (`10.0.19045.6456`, `ProductType=1`, Defender platform `4.18.26110.10`, engine `1.1.26110.10`, `AMRunningMode=Normal`, `IsTamperProtected=True`, `TamperProtectionSource=Signatures`)
- **Windows 10 IoT Enterprise LTSC `21H2`** (`10.0.19044.7943`, `ProductType=1`, Defender platform `4.18.26110.10`, engine `1.1.26110.10`, `AMRunningMode=Normal`, `IsTamperProtected=True`, `TamperProtectionSource=Signatures`)
- **Windows 11 Pro `26H2`** (`10.0.26300.10253`, `ProductType=1`, Defender platform `4.18.26110.10`, engine `1.1.26110.10`, `AMRunningMode=Normal`, `IsTamperProtected=True`, `TamperProtectionSource=Signatures`, `SmartAppControlState=Eval`)
- **Windows Server 2019 Standard `1809`** (`10.0.17763.9625`, `ProductType=3`, Defender platform `4.18.26110.10`, engine `1.1.26110.10`, `AMRunningMode=Normal`, `IsTamperProtected=False`, `TamperProtectionSource=N/A`)

### G3.1 Re-fetched primary Microsoft Learn sources (2026-12-20)

- `https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-windows` (`updated_at: 2026-11-17T23:36:00Z`)
- `https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility` (`updated_at: 2026-11-17T23:36:00Z`)
- `https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-passive-mode` (`updated_at: 2026-12-05T08:32:00Z`)
- `https://learn.microsoft.com/en-us/defender-endpoint/edr-in-block-mode` (`updated_at: 2026-11-17T23:36:00Z`)
- `https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-windows-server-configure` (`updated_at: 2026-11-17T23:36:00Z`)
- `https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp` (`updated_at: 2026-12-07T06:53:00Z`)
- `https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-exclusions-overview` and `-configure` (`updated_at: 2026-12-05T08:32:00Z`)
- `https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview` and `-configure` (`updated_at: 2026-12-14T08:35:00Z`) — 0 mentions of `RuleSpecificExclusions`.
- `https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference?view=windowsserver2025-ps` (`updated_at: 2026-12-11T19:26:00Z`), `add-mppreference` (`2025-05-14`), `remove-mppreference` (`2026-05-07`) — 0 mentions of `RuleSpecificExclusions` or `HideExclusionsFromLocalAdmins`.

### G3.2 `AMRunningMode`, disabled Defender, namespace availability, and `ForceDefenderPassiveMode` (Items 5 and 6, DF-11/DF-12)

- **Exact `AMRunningMode` string table in `ProtectionManagement.dll`** (`C:\ProgramData\Microsoft\Windows Defender\platform\4.18.26110.10-0\ProtectionManagement.dll`, registered as WMI provider `ProtectionManagement`, CLSID `{A7C452EF-8E9F-42EB-9F2B-245613CA0DC9}`): contiguous UTF-16LE table `Normal`, `Passive Mode` (capital `M`), `SxS Passive Mode`, `EDR Block Mode`, `Passive Audit Mode`, `Not running` (lowercase `r`), plus `TamperProtectionSource` literals (`Signatures`, `E3 transition`, `E5 transition`, `Intune`, `PS\WMI`) and the hidden-exclusions sentinel `N/A: Administrators are not allowed to view exclusions`.
- **Clean non-MDE baseline across all four VMs:** `HKLM\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection` exists as an **empty key** (`ForceDefenderPassiveMode` is absent, never `0`).
- **Setting `ForceDefenderPassiveMode = 1` without MDE onboarding:** Checked immediately (3 s) on Win10 LTSC, Win11 Pro, and Server 2019, and after a full OS reboot on Windows Server 2019 (`IsTamperProtected = False`): `WinDefend` remained `Running`, `AMRunningMode = "Normal"`, `AMServiceEnabled = True`, `AntivirusEnabled = True`, `RealTimeProtectionEnabled = True`, `ProductStatus = 524288`. Confirms `ForceDefenderPassiveMode` requires MDE onboarding (`DF-1`) and confirms `DF-12`'s fail-safe handling of `EDR Block Mode` when `ForceDefenderPassiveMode` is absent.
- **Disabled/stopped Defender (`DisableAntiSpyware = 1` + reboot on Windows Server 2019, `NT AUTHORITY\SYSTEM`, Session 0):**

| Probe | Observed result (`WinDefend` Stopped / Manual) |
| --- | --- |
| `ROOT\Microsoft\Windows\Defender` namespace (`__Namespace`) | **Exists** (`True`) |
| `MSFT_MpComputerStatus` class definition (`Get-CimClass` & `[wmiclass]`) | **Exists** (`59` properties) |
| `MSFT_MpPreference` class definition (`Get-CimClass` & `[wmiclass]`) | **Exists** (`141` properties, `141` `Set` params) |
| `MSFT_MpComputerStatus` instance query (CIM, classic WMI, `Get-MpComputerStatus`) | **Answers:** `AMRunningMode = "Not running"`, `AMServiceEnabled = False`, `AntivirusEnabled = False`, `AntispywareEnabled = False`, `RealTimeProtectionEnabled = False`, `ProductStatus = 1` |
| `MSFT_MpPreference` instance enumeration (CIM & classic WMI) | **Fails:** CIM `0x800106ba` (`CimException`, `NativeErrorCode = Failed`), classic WMI `WBEM_E_FAILED` (`"Generic failure"`) |

### G3.3 Exclusion storage normalization and `HideExclusionsFromLocalAdmins` / `LocalUsers` (Item 7, DF-32/DF-36/DF-63)

Identical across all four clean VMs (`Win10 Pro 22H2`, `Win10 LTSC 21H2`, `Win11 Pro 26H2`, `Server 2019 1809`; platform `4.18.26110.10`):

| Exclusion kind | Inputs added via WMI `Add` | Stored & read back via WMI & registry | Deduplication & `Remove` behaviour |
| --- | --- | --- | --- |
| `ExclusionPath` | `C:\MixedCase\SubDir`, `C:\TrailBack\`, `C:\MultiTrail\\\`, `C:/Forward/Slash/`, `C:\Mix/Slash\Dir/`, `%ProgramFiles%\MyApp\`, `%SYSTEMROOT%\Temp\TestFile.log`, `C:\Wild\*\Test?.exe`, `C:\Wild\**\Sub`, `\\Server01\Share\Folder\`, `C:\DupPath\` + `c:\duppath` | **100% verbatim** (no case fold, slash conversion, trailing-slash strip, env-var expansion, or wildcard rewrite); both `C:\DupPath\` and `c:\duppath` stored | Case-insensitive exact match: `Remove('c:\removecase')` left `C:\RemoveCase\` intact; `Remove('c:\removecase\')` removed it |
| `ExclusionExtension` | `.TMP`, `BAK`, `.MyExt`, `*.abc`, `*.XYZ`, `..DoubleDot`, `.DupExt` + `dupext` | **100% verbatim**; both `.DupExt` and `dupext` stored | `Remove` ignores leading `.`: `Remove('remext')` removed `.RemExt`, `Remove('.nodotrem')` removed `NoDotRem`, `Remove('.dupext')` removed **both** `.DupExt` and `dupext` |
| `ExclusionProcess` | `C:\Program Files\MyApp\Worker.EXE`, `MyTool.EXE`, `C:\Apps\TrailProc.exe\`, `C:/Apps/FwdProc.exe`, `%ProgramFiles%\Vendor\*\Agent?.exe`, `C:\DupProc\App.exe` + `c:\dupproc\app.EXE` | **100% verbatim**; `C:\DupProc\App.exe` + `c:\dupproc\app.EXE` deduplicated to `C:\DupProc\App.exe` | Case-insensitive exact match: `Remove('c:\remproc\tool.exe')` removed `C:\RemProc\Tool.EXE` |
| `ExclusionIpAddress` | `192.0.2.10`, `192.0.2.0/24`, `198.51.100.5/32`, `2001:0DB8:0000:0000:0000:0000:0000:0001`, `2001:db8::2`, `2001:0DB8::/32`, `2001:db8::1`, `not-an-ip` | **100% verbatim** (no IPv6 canonicalization, no IP validation); uncompressed & compressed IPv6 stored separately | Case-insensitive exact match: `Remove('2001:db8::1')` removed only `2001:db8::1`, leaving uncompressed IPv6 intact |
| `AttackSurfaceReductionOnlyExclusions` | `C:\AsrMixed\Dir\`, `C:/AsrFwd/Sub/`, `%ProgramFiles%\AsrApp\*.exe`, `C:\AsrDup\Sub\` + `c:\asrdup\sub` | **100% verbatim**; both `C:\AsrDup\Sub\` and `c:\asrdup\sub` stored | Case-insensitive exact match: `Remove('c:\asrrem\sub')` left `C:\AsrRem\Sub\` intact; `Remove('c:\asrrem\sub\')` removed it |

Hidden-exclusion policy checks (`DF-36`):

- `MSFT_MpPreference` exposes `HideExclusionsFromLocalUsers: Boolean` (default **`True`** on all four clean OSes; GPO `0`/`1` flips it to `False`/`True`) and does **not** expose `HideExclusionsFromLocalAdmins`. Setting `HideExclusionsFromLocalUsers = 1` does not hide exclusions from `SYSTEM` or Local Admins.
- Setting `HideExclusionsFromLocalAdmins = 1` under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender` (all 4 OSes) or `...\Policy Manager` (Win10 Pro, Win10 LTSC, Win11 Pro; where Defender also denies Local Admins registry read access to `Policy Manager` and `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\*` while `SYSTEM` retains registry read access) causes WMI `MSFT_MpPreference` (CIM, classic WMI, and `Get-MpPreference`) to return the 1-element sentinel array `["N/A: Administrators are not allowed to view exclusions"]` even to **`NT AUTHORITY\SYSTEM` (Session 0)** across all six exclusion properties (`ExclusionPath`, `ExclusionExtension`, `ExclusionProcess`, `ExclusionIpAddress`, `AttackSurfaceReductionOnlyExclusions`, and `AttackSurfaceReductionRules_RuleSpecificExclusions*`).
- Calling `MSFT_MpPreference.Add` while `HideExclusionsFromLocalAdmins = 1` silently succeeded (`OK`) and persisted `C:\AddedWhilePolHidden` into Defender (verified after removing the hide policy), while WMI read-back continued returning the sentinel.

### G3.4 Local per-rule ASR exclusions via `MSFT_MpPreference` (Item 8, DF-29/Q-28)

Probed as `NT AUTHORITY\SYSTEM` (Session 0) across clean `Win10 Pro 22H2`, `Win10 LTSC 21H2`, `Win11 Pro 26H2`, and `Server 2019 1809` (all on platform `4.18.26110.10`, engine `1.1.26110.10`):

- **Schema & CDXML:** `MSFT_MpPreference` exposes `AttackSurfaceReductionRules_RuleSpecificExclusions_Id` and `AttackSurfaceReductionRules_RuleSpecificExclusions` as `StringArray` in class properties, `Set`, and `Add`, and as **scalar `String`** in `Remove` (passing `StringArray` to `Remove` throws `Type mismatch`). All three cmdlets (`Set-`/`Add-`/`Remove-MpPreference`) expose both parameters (explicitly declared in Windows 11 `26H2` `C:\Windows\System32\WindowsPowerShell\v1.0\Modules\Defender\MSFT_MpPreference.cdxml`, lines 1000–2068).
- **Storage & zero GPO writes (`Q-28`):** WMI `Add`/`Set` writes exclusively to Defender's local store `HKLM\SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\ASROnlyPerRuleExclusions` (value name = rule GUID, `REG_SZ` data = `>`-delimited paths); WMI reads back `|`-delimited paths per rule GUID; `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR` remained absent throughout. Repeated `Add` for the same rule GUID appends and deduplicates (`asr_a\whoami.exe|asr_c\extra.exe|asr_e\multi.exe`); adding a second rule preserves existing rules; scalar `Remove(Id, Exclusions)` removes one path from a multi-path rule; scalar `Remove(Id)` removes all local exclusions for that rule. When GPO `ASROnlyPerRuleExclusions` sets the same rule GUID, WMI read-back returns the GPO value for that GUID while keeping non-conflicting local rule GUIDs.
- **Live per-rule enforcement proof (Rule 13 `d1e49aac-...` vs Rule 16 `c0033c00-...`, identical across all four OSes):**
  1. Baseline (Rule 13 = Block `1`, zero global or per-rule exclusions): WMI `Win32_Process.Create` blocked both `C:\Windows\Temp\asr_a\whoami.exe` and `C:\Windows\Temp\asr_b\whoami.exe` (`ReturnValue = 2`, Event `1121` `D1E49AAC`).
  2. Local per-rule exclusion **for Rule 13 only** on `C:\Windows\Temp\asr_a\whoami.exe` (`AttackSurfaceReductionOnlyExclusions = <null>`, `GPO_ASR_EXISTS = False`): WMI `Win32_Process.Create` **allowed** `asr_a\whoami.exe` (`ReturnValue = 0`, spawned PID) while `asr_b\whoami.exe` stayed **blocked** (`ReturnValue = 2`).
  3. Removed Rule 13's per-rule exclusion and added a local per-rule exclusion **for Rule 16 only** (`c0033c00-...`) on the exact same `C:\Windows\Temp\asr_a\whoami.exe`: WMI `Win32_Process.Create` on `asr_a\whoami.exe` was **blocked again** (`ReturnValue = 2`, Event `1121` `D1E49AAC`), proving local per-rule exclusions do not broaden to global exclusions.
