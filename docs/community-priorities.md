# What operators need from OwnRMM

Reviewed 2026-12-10. The owner's Windows fleet gives OwnRMM its first test. Could a technician retire an existing tool and still explain, the morning after Patch Tuesday, which laptops updated, which missed their window, which need a reboot, and when each was last checked? A small IT team that already maintains its own infrastructure has a reason to try that product. A managed service provider (MSP) considering it for client machines will also need evidence that it can recover the service, trust the maintainer's updates, and keep its existing help desk working.

## What the evidence says

- **Daily work.** Kaseya surveyed 984 respondents across 35+ countries, including executives and technicians. Its 2024 RMM feature table places automation at 60%, remote control at 55% and OS patching at 50%. Security, inventory and integration with professional services automation (PSA) tools each drew 37%, and third-party patching drew 22%. Devolutions' separate community poll names the same three leading tasks. Both publishers sell IT software. Practitioners describe using these tools to find workstations missing antivirus during onboarding, prepare client reports and troubleshoot while the user keeps working. [Kaseya benchmark, pp. 4, 6 and 21](https://www.kaseya.com/assets/downloads/resources/Whitepaper-2024-MSP-Benchmark-Survey_Kaseya.pdf#page=21) · [Devolutions poll](https://devolutions.net/blog/november-poll-results-managed-service-providers-what-are-your-top-3-features-in-a-remote-monitoring-and-management-solution/) · [MSP accounts of daily use](https://www.reddit.com/r/msp/comments/1bwkac2/)
- **Patch reports need evidence from the machine.** One administrator described offline machines, open applications and pending reboots blocking approved updates. Another needed an installed-software report that application owners could use. NIST includes verifying installation in the patch-management process. A successful scan that found nothing to install means little if the Windows edition has left servicing or its Extended Security Updates (ESU) coverage is unknown. [Missed patches](https://www.reddit.com/r/sysadmin/comments/1kqc1f5/) · [Inventory workflow](https://www.reddit.com/r/SCCM/comments/1hv85yn/) · [NIST SP 800-40r4](https://csrc.nist.gov/pubs/sp/800/40/r4/final) · [Microsoft servicing tables](https://learn.microsoft.com/en-us/windows/release-health/supported-versions-windows-client) · [Windows 10 ESU](https://learn.microsoft.com/en-us/windows/whats-new/extended-security-updates)
- **Alert quality matters at the service desk.** A Datto operator described one site outage generating a queue of redundant tickets. The same operator separately reported expected shutdown alerts during planned patching. These examples come from one contributor. Kaseya's 2025 summary reports that about 95% of respondents considered integration between RMM, PSA and documentation tools essential. Together these support testing whether OwnRMM's webhook can open and close one external ticket across a site's outage. [Site outage](https://www.reddit.com/r/msp/comments/1kvprm0/) · [Maintenance window](https://www.reddit.com/r/msp/comments/1kn6h5s/) · [Kaseya integration findings](https://www.kaseya.com/blog/key-findings-from-kaseyas-2025-global-msp-benchmark-report/)
- **Self-hosting attracts a different audience.** In selfh.st's voluntary 2026 survey, 5,498 of 6,221 respondents selected privacy and 4,082 selected cost. Across the full sample, 5,243 described their setup as personal, 961 as both personal and enterprise, and 17 as enterprise only. A first-install account shows how a reachable console can still leave someone stuck on HTTPS and agent setup. A USENIX study of 994 users of one self-hosting suite, with 41 follow-up interviews, found uneven security practices across commercial, private and nonprofit users. These findings support install diagnostics and a rehearsable restore. The size of a potential MSP audience remains unknown. [Survey results](https://selfh.st/survey/2026-results/) · [Published chart data](https://r2.selfh.st/surveys/annual/2026.json) · [First-install account](https://www.reddit.com/r/selfhosted/comments/1qt7snd/) · [USENIX study](https://www.usenix.org/conference/usenixsecurity23/presentation/grober)
- **A client deployment requires trust in the operator and the maintainer.** One MSP explicitly asked who bears the risk of self-hosting remote access. Joint government guidance recommends least privilege, strong authentication and logging. OpenSSF also asks evaluators to examine maintenance activity, security response and the scope of prior review. For OwnRMM, an evaluator should be able to find the supported release, verify it, report a problem privately, and see what was tested and what risk the owner accepted. [MSP discussion](https://www.reddit.com/r/msp/comments/1nx1lxx/) · [Joint remote-access guidance, pp. 7–8](https://www.ic3.gov/CSA/2023/230606.pdf#page=7) · [OpenSSF evaluation guide](https://best.openssf.org/Concise-Guide-for-Evaluating-Open-Source-Software.html)

## What a team can choose today

The comparisons below use the projects' published terms and product documentation as of the review date. Product quality, setup time and operating costs require hands-on comparison.

| Alternative | What an evaluator already gets | What OwnRMM would need to demonstrate |
| --- | --- | --- |
| Tactical RMM | Its license permits managing in-house and customer systems, describes itself as non-open-source and restricts offering the software as a service. Project-signed agents and SSO require sponsorship. [License](https://docs.tacticalrmm.com/license/) · [Signing terms](https://docs.tacticalrmm.com/code_signing/) | An operator downloads the same Windows build for their architecture as any other site and uses it with their own server, without a project account. It is not code-signed (D-22). |
| NetLock RMM | Its self-hosted Community Edition lists signed Windows agents, unlimited tenants and up to 25 devices. Its console documents a Members Portal key. [Edition comparison](https://netlockrmm.com/pricing/) · [Licensing documentation](https://docs.netlockrmm.com/docs/part-iv/a01-system-overview-and-licensing) | The same MIT edition remains usable as a team adds devices. The operator can install, upgrade and recover it using infrastructure under their control. |
| OpenUEM | An open-source, self-hosted alternative already documents multi-tenancy, inventory, Windows update history, antivirus status, RustDesk assistance and software deployment. [Project overview](https://openuem.eu/docs/intro/) · [Feature guide](https://openuem.eu/docs/Introduction/features/) | Show the technician which policy controls a setting, what the endpoint observed while offline and which machines still need attention. Let evaluators compare that workflow with their existing one. |
| Action1 | A team willing to use a cloud service can already patch its first 200 endpoints free. [Product announcement](https://www.action1.com/company-news/action1-expands-its-free-offering-to-200-endpoints/) · [Licensing](https://www.action1.com/documentation/licensing-and-subscription-allowance/) | Ownership must be worth the time someone spends on upgrades, backups and incident response. Measure that work during the trial. |
| Breeze | An AGPL core with some commercial extensions, free to self-host without a device limit. Its documentation covers Windows, macOS and Linux agents, patch rings, third-party patching, remote desktop, ticketing, a Docker install, and guides for leaving Datto RMM and Kaseya. [Documentation](https://docs.breezermm.com/) · [Repository](https://github.com/LanternOps/breeze) | That a server taken over by an attacker cannot harm the PCs, and that Windows hardening holds offline. See [the comparison](#breeze-and-what-ownrmm-is-for). |

OwnRMM's MIT license is in the repository today, and the agent enforces Defender policy offline in the lab. The self-hosting kit is a roadmap item. Windows builds carry no Authenticode signature, by the owner's decision of 2026-12-25 (D-22), so Windows shows no publisher and SmartScreen can warn. The offline release signature authenticates an update manifest to the agent. A timed upgrade and restore will show what operating the proposed server stack costs a technician. Today a compromised server can issue privileged commands across the fleet. Before 1.0, signed scripts (`P4.6`) and the protection floor (`P4.7`) are meant to end that, and neither is built yet. [Build tracker](../BUILD.md) · [Microsoft on SmartScreen](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation) · [OwnRMM threat model](spec/threat-model.md#6-what-remains)

## Ranked decisions

Rank orders the next improvement to OwnRMM by the owner's workflow, evidence from other operators, consequence of failure and ongoing maintenance cost. The surveys describe feature preferences. The practitioner accounts illustrate cases to test. Neither measures willingness to switch to OwnRMM.

| Rank | Operator outcome | Where to prove it |
| --- | --- | --- |
| 1 | Explain which Windows machines need attention and why. | Show observation time, source of policy and last scan result. A laptop that resumes heartbeats with stale Defender data stays stale. The patch dashboard and exports agree on the devices with verified, missing and unknown coverage (`P2.5`, `P3.3`). |
| 2 | Find out what happened to a job after closing the browser. | Queue a harmless diagnostic, disconnect, and return to the result and its audit record. Exercise expiry and failure. If execution is uncertain, preserve that uncertainty (`P1.4`, `P1.8`). |
| 3 | Install, diagnose, upgrade and recover independently. | Follow the Windows lab guide from a clean start (`P1.10`). Verify the installer and the signed update, document how to build with one's own keys, and restore the public kit on a clean host (`P4.4`, `P4.5`, `P5.3`, `P5.5`). |
| 4 | Receive one actionable incident and update the same ticket on recovery. | Group a site's simultaneous connectivity symptoms, retain individual device evidence, and suppress only expected maintenance notifications. Deliver stable incident and event IDs across retries (`P2.6`, `P3.2`). |
| 5 | Investigate before interrupting the person at the desk. | Use last-observed services, software and audited diagnostics first. Show RustDesk service or relay problems before launch, explain attended and unattended access, and distinguish a launch request from evidence of a connection (`P1.8`, `P4.1`, `P4.3`). [Technician's example](https://www.reddit.com/r/sysadmin/comments/15n9jrq/) |
| 6 | Find every reported copy of an application and decide what to patch. | Ship scoped name/version search in `P1.8`. Investigate third-party Windows application patching first after 1.0; it is now Phase 7 (`P7.2`). Ask which packages, release channels, running applications and exceptions block a switch. Maintaining a trustworthy catalog is continuing work. [Self-hosted patching request](https://www.reddit.com/r/selfhosted/comments/1nkyhml/) · [Missing catalog entries](https://www.reddit.com/r/sysadmin/comments/1l14r37/) |
| 7 | Tell a successful backup job, a fresh destination and a tested restore apart. | Show Duplicati's last result (`P4.2`) and, after 1.0, the optional B2 observation beside it (`P11.5`). Rehearse recovery of OwnRMM's own database separately (`P6.3`). Backup and recovery was a service offered by 79% in Kaseya's 2026 report. That supports monitoring the outcome and leaves the choice of backup software to the operator. [2026 MSP report, p. 22](https://www.kaseya.com/assets/downloads/resources/Kaseya_2026-State-of-the-MSP_report_2026.pdf#page=22) · [CISA guidance for MSPs](https://www.cisa.gov/sites/default/files/publications/CISA%20Insights_Guidance-for-MSPs-and-Small-and-Mid-sized-Businesses_S508C.pdf#page=2) |

## What could change the ranking

Keep the Windows milestones first. A lab walkthrough can show whether people can use the product. Continued use through an upgrade or a patch cycle is better evidence that they would miss it. Broad adoption is an open question. A successful replacement on the owner's fleet would already justify the project.

1. **At the first walkthrough (`P1.10`), count attempts as well as completions.** With consent, record the evaluator's existing tool, the task they wanted to replace, elapsed time to first inventory, where they needed help or stopped, whether they could retrieve the diagnostic result after reconnecting, and the one thing that would keep them from returning. Use aggregate counts and synthetic examples. Three independent evaluations, ideally including a small IT team and an MSP, are a research target. The owner's own walkthrough is useful separately.
2. **Ask what they kept using.** If an evaluator offers a follow-up after an upgrade or a month, ask which task they now do in OwnRMM, which tool they still open for it, and roughly how much technician time the work and the upgrade took. Record a decision to leave and its reason. A return visit to retrieve inventory is different evidence from trusting patching on client machines.
3. **Let observed failures decide.** Repeated stalls before first inventory put installation and diagnostics first. Repeated returns to another tool for particular application updates identify packages worth investigating after 1.0. During the owner's shadow run (`P6.4`), compare the two tools against endpoint evidence when they disagree. Record who controlled each setting and reboot so that a successful result can be attributed to the right tool.

Every invitation outside the owner's team before 1.0 requires the owner's approval (Q-43). An evaluator uses their own instance, disposable lab machines and synthetic data, with the build's actual signing and audit status disclosed. Before the Compose kit (`P5.3`), an outside trial also requires building the server from source. Voluntary feedback fits the project's no-telemetry commitment. [Build tracker](../BUILD.md#open-questions)

### Windows lab walkthrough findings

**2026-12-31 · One fresh-session attempt, zero completions (`P1.10`, `Q-115`).** The task was to replace a manual Windows inventory check and retrieve a diagnostic result after closing the console. The [walkthrough](lab-walkthrough.md) stopped at the prerequisites before Step 1.1. The evaluator needed a lab-only console sign-in and a verified way to reach the Windows desktop. Neither was available.

- **Independent checks.** All seven x64 files from [CI run 52970914442](https://github.com/dunamismax/ownrmm/actions/runs/52970914442) matched the job's SHA-256 values. The agent (`34eb1664c6c0…`) imported no C runtime DLLs.
- **Separate Windows check.** Windows 10 Pro 22H2 x64 (`19045.6466`) had Remote Desktop disabled and reported `Restricted` for `Get-ExecutionPolicy`. No installer ran or policy changed. After checkpoint restore, `check-clean` passed with Defender real-time protection on and a separate check found zero detections. The restored checkpoint had one active console session despite none at cold start. The evaluator left that session untouched and returned the VM to its original off state.
- **Missing from the guide.** A way to check before enrollment that the interactive installer can run under the PC's existing PowerShell policy. Step 4B specifies a process policy override. The evaluator did not try it.
- **Unmeasured.** Installation never started, so there is no time to first inventory. TLS diagnosis, enrollment, live output, retrieval after reopening, audit, uninstall and the separate human signing exercise (`R-17`) remain untested.

## Breeze, and what OwnRMM is for

Reviewed 2026-12-22, from Breeze's public documentation, release notes and advisories. Its source was not read (D-1), and it was not installed. "None found" means that its documentation did not mention it.

Breeze already documents most of what a technician does in a day. Matching it feature for feature would be a race that OwnRMM loses. The differences that matter to a Windows sysadmin are these:

| | Breeze, as documented | OwnRMM |
| --- | --- | --- |
| Who can authorize an agent update | The server signs update manifests with a key of its own, which agents trust from enrollment ([signing](https://docs.breezermm.com/deploy/sign-your-own-packages/)) | Only a release key kept offline (`P4.5`, not built yet) |
| Scripts signed by an operator and checked on the PC | None found | On by default (`P4.6`, not built yet) |
| Policy that weakens protection | None found that needs a signature | Refused by the PC without one (`P4.7`, not built yet) |
| Microsoft Defender | Policies for real-time protection, scans and exclusions ([security](https://docs.breezermm.com/features/security/)). No management of attack surface reduction rules found | Every setting and rule as policy, repaired offline, with an alert on an exclusion nobody allowed (built) |
| Windows agent signing | The public Windows agent is unsigned, and each site signs its own ([code signing](https://docs.breezermm.com/deploy/code-signing/)) | The Windows builds are unsigned too (D-22). Agent updates are signed offline by the release key (`P4.5`, not finished) |
| Third-party patching, remote desktop, ticketing, macOS and Linux | Documented | After 1.0, through RustDesk, through Zammad, and not planned |

About 50 [advisories](https://github.com/LanternOps/breeze/security/advisories) were published from August to December 2026, two of them critical. Publishing and fixing them is to its credit. They also show how much an RMM server exposes, which is the reason for D-29.

**One of OwnRMM's features is no longer unusual.** Breeze documents a [hash-chained audit log with anchors](https://docs.breezermm.com/reference/audit-logs/), and so does the small MIT project [Reins](https://github.com/V-T-V/reins). OwnRMM's writes the entry in the same transaction as the action, so an action that cannot be recorded does not happen. Do not present the chain itself as unique.

**What followed.** On 2026-12-22 the owner made containment the first promise (D-29), put it before features in 1.0, and cut the road to 2.0 from 45 steps to 30 (D-27, Q-130 to Q-139).

## Beyond 1.0: the road to 2.0

*The research below is from 2026-12-11. The owner cut the plan it led to on 2026-12-22, and the "In the plan" column shows the plan as it is now.*

Reviewed 2026-12-11, the day the owner chose the road to 2.0 ([BUILD.md](../BUILD.md#road-to-20), D-27). Three surveys were made that day:

- what operators ask for;
- what nineteen RMM and endpoint-management products document;
- what regulators, security frameworks and insurers ask of endpoints.

Figures are as each source published them. A vote board measures one vendor's own gaps, its counts build up over years, and it is not a sample of the market. Kaseya and Datto, which publish the MSP surveys, sell RMMs. Vendor features were read from vendor pages and not tested.

### What operators ask for

| Capability | Evidence | In the plan |
| --- | --- | --- |
| Third-party patching and software deployment | Kaseya 2024: 22% name it, up from 16%. Atera's board: Office updates, 791 votes | `P7.1`, `P7.2` |
| An alert when an agent is removed; uninstall protection | Atera: alert on uninstall, 1,505 votes; password-protected uninstall, 1,654 | `P2.6` (1.0), `P15.5` |
| Network discovery and SNMP | Kaseya 2024: discovery 37%, network monitoring 35%. Atera: UniFi, 1,010; discovery audit, 978 | Not planned |
| Linux and macOS agents | Atera: Linux agent, 949. Tactical RMM's most-upvoted issue | Not planned |
| Microsoft 365 | Atera: Office 365 integration, 1,598; onboarding and offboarding, 886 | Not planned |
| PSA and documentation integration | Kaseya 2025: about 95% call integration essential. Atera: documentation management, 1,265 | `P12.4`, Zammad only |
| Dashboards, client reports, white-labelling | Atera: custom dashboard, 1,574; white-label, 440 | Evidence exports only (`P3.3`, `P9.5`) |
| Asset lifecycle | Atera: asset management, 822; archive retired devices, 325; battery health, 274 | Not planned |
| A mobile app for technicians | Level's second most-requested idea (90) | Not planned |
| An end-user tray app | Tactical RMM's third issue (17); Level, 56 | Not planned |
| Background tools | Level: registry editor, 45; event viewer, 40 | `P10.1` |
| BitLocker reporting and keys | Atera: BitLocker reporting, 588 | `P1.6` (state), `P9.1` (keys) |
| Wider backup monitoring | Atera: Veeam, 569; Synology, 407 | `P11.4` |
| Server, hypervisor and RAID monitoring | Atera: RAID, 383; AD server and VM, 327 | `P11.3` |
| Vulnerability management | An r/msp thread of 83 comments; Atera, 143 | `P7.3` |
| Dynamic groups and custom fields | Atera: dynamic groups, 82 | `P10.2` |
| Wake-on-LAN | Level, 49; Atera, 128 | `P10.2` |
| AI | Kaseya 2026: 48% say AI and automation is clients' top need. Atera: "Less AI, more fixing existing issues", 85 | `P12.3`: an MCP server, with a model the operator brings |
| MDM for phones | Atera's top idea, 2,321 votes | Out of scope (D-27) |

Atera's second idea, dark mode (1,952), is already in 1.0 (D-8).

Sources:
- Surveys: [Kaseya 2024 benchmark, p. 21](https://www.kaseya.com/assets/downloads/resources/Whitepaper-2024-MSP-Benchmark-Survey_Kaseya.pdf#page=21), [Kaseya 2025 findings](https://www.kaseya.com/blog/key-findings-from-kaseyas-2025-global-msp-benchmark-report/), [Kaseya 2026 State of the MSP](https://www.kaseya.com/wp-content/uploads/dlm_uploads/2026/04/Kaseya_2026-State-of-the-MSP_report_2026.pdf), [selfh.st 2026](https://selfh.st/survey/2026-results/).
- Vote boards and issues: [Atera's board](https://atera.uservoice.com/forums/936306-ideas-and-feedback/filters/top), [Level's board](https://feedback.level.io/feedback), [Tactical RMM issues](https://github.com/amidaware/tacticalrmm/issues).

### What other products already have

**Table stakes.** By late 2026 nearly every commercial RMM documents:
- agent monitoring with automatic fixes;
- OS and third-party patching, often in rings, with software deployment (WinGet is now the common source);
- remote control, built in or bundled, with background tools;
- a script library, custom fields and inherited policy;
- multi-tenancy, roles and single sign-on;
- a REST API and PSA integration;
- scheduled client reports;
- network discovery and SNMP;
- a mobile app;
- an AI assistant.

Level, Action1 and Intune are the exceptions on network monitoring.

**OwnRMM's distinguishing features.** *Breeze was not among the nineteen; see [above](#breeze-and-what-ownrmm-is-for).* None of the nineteen products documents a hash-chained audit log, a step-up check on the server before a risky action, or agent updates signed by a key kept offline. Only Action1 enforces signed scripts, and only as an option. Only Intune and NetLock manage Defender as policy.

Attacks through RMM and remote-support products make these worth more:
- [N-able N-central, 2026](https://n-able.com/blog/n-central-security-update-august-2-2026);
- [ScreenConnect CVE-2024-1709](https://unit42.paloaltonetworks.com/connectwise-threat-brief-cve-2024-1708-cve-2024-1709/);
- [SimpleHelp, CISA AA25-163A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-163a).

Huntress also reports a 277% rise in 2025 in attackers' abuse of legitimate remote tools ([2026 threat report](https://www.huntress.com/resources/2026-cyber-threat-report)).

Sources: [Datto RMM 15.1.0](https://rmm.datto.com/help/en/Content/0HOME/ReleaseNotes/2026/ReleaseNotesDattoRMMv15.1.0.htm), [N-central 2026.4](https://documentation.n-able.com/N-central/Release_Notes/GA/Content/N-central_2026.4_Release_Notes.htm), [NinjaOne](https://www.ninjaone.com/rmm/), [Level](https://level.io/features/rmm-feature-checklist), [NetLock](https://docs.netlockrmm.com/docs/part-v/x7-feature-matrix), [Action1 rings](https://www.action1.com/documentation/update-rings/), [ManageEngine](https://www.manageengine.com/products/desktop-central/features.html).

### What regulators and insurers ask

**HIPAA.** The Security Rule in force requires audit controls, and makes encryption and automatic logoff addressable ([45 CFR 164.312](https://www.law.cornell.edu/cfr/text/45/164.312)). HHS treats encrypted data as secured only when the key is kept apart from it ([breach guidance](https://www.hhs.gov/hipaa/for-professionals/breach-notification/guidance/index.html)).

The January 2025 proposal is not final as of this review. Its regulatory agenda now lists it as a long-term action ([RIN 0945-AA22](https://www.reginfo.gov/public/do/eAgendaViewRule?pubId=202510&RIN=0945-AA22)). It asks for:
- an asset inventory;
- critical patches within 15 days and high within 30;
- encryption;
- MFA;
- restore tests every month.

([proposal](https://www.govinfo.gov/content/pkg/FR-2025-01-06/html/2024-30983.htm))

**Insurers.** Current applications (At-Bay 06/2026, Chubb 2026, Travelers, Beazley) ask about:
- encryption;
- EDR, where Defender Antivirus alone is not EDR;
- patch targets in days, and how well they were met over twelve months;
- end-of-life systems;
- the number of administrator accounts;
- tested backups;
- MFA for administrative access to endpoints, which covers the RMM itself.

([At-Bay](https://www.at-bay.com/wp-content/uploads/2023/09/AB-CYB-APP-_-Cyber-Insurance-Application-_-Ed.06.2026-.pdf), [Chubb](https://www.chubb.com/content/dam/chubb-sites/chubb-com/nz-en/business/fin-lines/chubb-cyber-enterprise-risk-management-standard-cyber-prop-form.pdf), [Travelers](https://www.travelers.com/business-insurance/professional-liability-insurance/apps-forms/cyberrisk))

**Frameworks.**
- **CIS Controls v8.1, IG1:** inventories, secure configuration, patching, anti-malware, recovery and logs ([guide](https://researchsoc.iu.edu/resources/crosswalks/cis_controls__v8.1_guide__2024_0801.pdf)).
- **Cyber Essentials v3.3:** critical and high updates within 14 days ([requirements](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf)).
- **Essential Eight, maturity level 2:** managed local administrator credentials ([maturity model](https://www.cyber.gov.au/business-government/asds-cyber-security-frameworks/essential-eight/essential-eight-maturity-model)).

**Windows.**
- Windows 10's commercial ESU Year 1 ended on 2026-10-13, and Year 2 ends on 2027-10-12 ([ESU FAQ](https://learn.microsoft.com/en-us/lifecycle/faq/extended-security-updates)).
- The 2011 Secure Boot certificates expired between June and October 2026 ([KB5062710](https://support.microsoft.com/help/5062710)).
- Windows LAPS backs up only to Active Directory or Entra ID ([LAPS CSP](https://learn.microsoft.com/en-us/windows/client-management/mdm/laps-csp)).

### How this shaped the plan

1.0 gained what the owner's own clients need as evidence:
- Windows 11 readiness;
- the ESU licence year;
- Secure Boot certificates;
- patch latency;
- alerts on a removed agent and on an unexpected remote tool.

The rest became the first road to 2.0. Since 2026-12-22 that road is shorter and starts with Windows hardening ([road-to-2.0.md](road-to-2.0.md)).
