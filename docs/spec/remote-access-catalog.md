# Remote-Access Product Catalog

Dated, clean-room (`D-1`) catalog of remote-access and remote monitoring and management (RMM) products monitored by OwnRMM's `unapproved_remote_access` monitor (`P2.6`, `AL-43`, `AL-44`, `PR-187` to `PR-190`, `MT-143` to `MT-145`).

- **Catalog version:** `2026-12-22` (`REMOTE_ACCESS_CATALOG_VERSION = "2026-12-22"`)
- **Last verified:** `2026-12-22`
- **Authoritative code:** `crates/ownrmm-policy/src/remote_access.rs` (pure, deterministic; tested to match this document's product IDs and version)

---

## 1. Scope and Precision Rules

1. **Clean room (`D-1`):** Every product entry is derived from primary vendor administration/deployment documentation and public threat-intelligence advisories (CISA Joint CSA `AA23-025A`, Huntress 2026 Cyber Threat Report, and LOLRMM). No source code from any other RMM or remote-support product is read or copied.
2. **High precision, zero false positives:**
   - The catalog covers **23** remote-desktop, remote-support, and third-party RMM tools commonly deployed or abused on Windows 10, 11, and Server endpoints.
   - General-purpose VPN clients (WireGuard, OpenVPN, Tailscale) and built-in Windows features (Windows Remote Desktop Services / `TermService`, Quick Assist) are intentionally excluded from this default catalog to prevent false positives on normal corporate workstations.
   - Generic filenames, shared cross-VNC binaries, and generic service names are **explicitly excluded** even when a vendor uses them in some versions:
     - Datto RMM's generic `Agent.exe`, Kaseya VSA's generic `agentmon.exe`, Parsec's generic `pservice.exe`, SimpleHelp's generic `simpleservice.exe` and `"Remote Access"` service string (which resembles Windows Routing and Remote Access `RemoteAccess`), Splashtop's generic `ssuservice`/`ssuservice.exe`/`srservice.exe`/`srserver.exe`/`srapp.exe` (which collide with Intel/Samsung/Veritas utilities), and Zoho Assist's `zaservice.exe` (which collides with ZoneAlarm).
     - Shared VNC binaries `winvnc.exe` and `vncviewer.exe` are omitted from individual VNC entries so allowlisting one VNC flavor (for example `realvnc` or `tightvnc`) never false-alerts on another VNC flavor.
3. **Three independent evidence sources (`P2.6`, `AL-43`):**
   - **`installed_software`** (`inventory.software`, `IN-1`): matched against ASCII-lowercased, trimmed `SoftwarePackage.name` using:
     - `exact`: exact normalized match;
     - `prefix` (word-delimited): exact match OR starts with `prefix` followed immediately by an ASCII delimiter (`' '`, `'-'`, `'_'`, `'('`, `'/'`, `':'`, `'.'`);
     - `contains`: substring match reserved strictly for multi-word or vendor-unique phrases.
   - **`services`** (`inventory.services`, `IN-1`): matched against ASCII-lowercased, trimmed `ServiceInfo.name`, `ServiceInfo.display_name`, and the executable basename extracted from `ServiceInfo.executable_path` (against the product's process executable list; see `AL-43.1` for exact basename extraction). Service `prefix` matchers use raw ASCII `starts_with` (so concatenated Windows service names like `GoToResolveUnattended`, `KaseyaAgent`, `SplashtopSoftwareUpdater`, `NinjaOneAgent`, and `Action1Agent` match reliably; every service `prefix` below is vendor-specific). Any registered service matches regardless of current `ServiceState` (`running`, `stopped`, `paused`, etc.), because a stopped unauthorized RMM service remains installed persistence.
   - **`running_processes`** (`remote_access.report`, `PR-188`): matched strictly by ASCII-lowercased executable basename (`1..=128` B, zero `/`, `\`, or `:`, zero command-line arguments).
4. **RustDesk default tenant-relay exception (`D-19`, `AL-44`, `P4.1`):**
   - `rustdesk` is included in this catalog like any other remote-access product.
   - If a tenant does **not** explicitly list `"rustdesk"` in its `allowed_products` allowlist, RustDesk is allowed **by default** if and only if the tenant has configured a valid RustDesk relay (`host`, `port`, and `public_key`) **and** the device's latest fresh `remote_access.report` confirms `RustDeskObservationStatus::Configured` with an exact match on `host`, `port`, optional explicit `relay_host`, and `public_key` (`RustDeskRelayVerdict::TrustedMatch`).
   - An unknown, missing, stale, unconfigured, ambiguous, unreadable, parse-error, or mismatched relay **never** inherits the trusted exception.

---

## 2. Primary Reference Advisories

| Reference | URL | Verified |
| --- | --- | --- |
| CISA / NSA / MS-ISAC Joint CSA `AA23-025A`: *Protecting Against Malicious Use of Remote Monitoring and Management (RMM) Software* | https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a | 2026-12-22 |
| Huntress 2026 Cyber Threat Report (277% rise in legitimate remote-access tool abuse) | https://www.huntress.com/resources/2026-cyber-threat-report | 2026-12-22 |
| LOLRMM — Living Off the Land Remote Monitoring and Management catalog | https://lolrmm.io/ | 2026-12-22 |

---

## 3. Product Catalog (`2026-12-22`, 23 Products)

Sorted lexicographically by canonical `product_id` (`^[a-z][a-z0-9_]{0,63}$`). Every matcher string below is evaluated ASCII case-insensitively.

| `product_id` | Display Name | Software Matchers (`installed_software`, word-delimited prefix) | Service Matchers (`services`, raw ASCII `starts_with` prefix) | Process Executables (`running_processes` & service binary basename) | Primary Source(s) (Verified 2026-12-22) |
| --- | --- | --- | --- | --- | --- |
| `action1` | Action1 | prefix `action1` | prefix `action1` | `action1_agent.exe`, `action1-agent.exe` | Action1 Documentation (https://www.action1.com/documentation/), LOLRMM |
| `anydesk` | AnyDesk | prefix `anydesk` | prefix `anydesk` | `anydesk.exe` | AnyDesk Help Center (https://support.anydesk.com/), CISA AA23-025A, LOLRMM |
| `atera` | Atera | prefix `ateraagent`, `atera agent`, `atera rmm` | prefix `ateraagent`, `atera agent` | `ateraagent.exe`, `ateraagentmaintenance.exe` | Atera Help Center (https://support.atera.com/), LOLRMM |
| `beyondtrust_rs` | BeyondTrust Remote Support | contains `beyondtrust remote support`, `bomgar jump client`, `bomgar representative` | prefix `bomgar-ps`, `bomgar-scc`, `beyondtrust remote support` | `bomgar-scc.exe`, `bomgar-jcs.exe`, `bomgar-rdp.exe`, `bomgar-pac.exe` | BeyondTrust Remote Support Docs (https://www.beyondtrust.com/docs/remote-support/), LOLRMM |
| `chrome_remote_desktop` | Chrome Remote Desktop | contains `chrome remote desktop` | exact `chromoting`, `chrome remote desktop service` | `remoting_host.exe`, `remoting_desktop.exe`, `remoting_native_messaging_host.exe` | Google Chrome Enterprise Docs (https://support.google.com/chrome/a/answer/9298138), LOLRMM |
| `datto_rmm` | Datto RMM | prefix `datto rmm`, `centrastage` | exact `cagservice`; prefix `datto rmm`, `centrastage` | `aemagent.exe`, `cagservice.exe` | Datto RMM Admin Guide — Services, dependencies, and folders (Windows) (https://rmm.datto.com/help/), LOLRMM |
| `dwservice` | DWService | prefix `dwagent`, `dwservice` | exact `dwagent`, `dwservice` | `dwagent.exe`, `dwagsvc.exe`, `dwaglnc.exe` | DWService Documentation (https://docs.dwservice.net/), LOLRMM |
| `goto_resolve` | GoTo Resolve | contains `goto resolve`, `gotoresolve` | prefix `gotoresolve`, `goto resolve` | `gotoresolveprocesschecker.exe`, `gotoresolveunattended.exe`, `gotoresolveexternalmodulehandler.exe`, `gotoresolveui.exe` | GoTo Resolve Admin Guides (https://support.goto.com/resolve), LOLRMM |
| `kaseya_vsa` | Kaseya VSA | prefix `kaseya agent`, `kaseya vsa`, `kaseya live connect` | prefix `kaseya` | `kausrtsk.exe`, `kaseya.agentendpoint.exe`, `kaseyaliveconnect.exe` | Kaseya VSA Agent Architecture Docs (https://helpdesk.kaseya.com/), LOLRMM |
| `logmein` | LogMeIn | prefix `logmein` | exact `lmiguardiansvc`, `lmimaint`; prefix `logmein` | `logmein.exe`, `lmiguardiansvc.exe`, `logmeinsystray.exe`, `ramaint.exe` | LogMeIn Central / Pro Documentation (https://support.logmeininc.com/), LOLRMM |
| `meshcentral` | MeshCentral | prefix `meshagent`, `meshcentral`, `mesh agent` | exact `mesh agent`, `mesh agent service`; prefix `meshagent`, `meshcentral` | `meshagent.exe`, `meshagent64.exe`, `meshagent32.exe` | MeshCentral Documentation (https://ylianst.github.io/MeshCentral/), LOLRMM |
| `ninjaone` | NinjaOne | prefix `ninjarmm`, `ninjaone` | prefix `ninjarmm`, `ninjaone` | `ninjarmmagent.exe`, `ninjarmmagentpatcher.exe`, `ninjarmm-cli.exe` | NinjaOne Documentation (https://www.ninjaone.com/docs/), LOLRMM |
| `parsec` | Parsec | exact `parsec`; prefix `parsec app`, `parsec virtual display` | exact `parsec`, `parsec service` | `parsecd.exe` | Parsec Support Docs (https://support.parsec.app/), LOLRMM |
| `realvnc` | RealVNC | prefix `realvnc`, `vnc server`, `vnc connect` | exact `vncserver`; prefix `realvnc` | `vncserver.exe`, `vncservice.exe`, `vncserverui.exe` | RealVNC Help Center (https://help.realvnc.com/), LOLRMM |
| `rustdesk` | RustDesk | prefix `rustdesk` | prefix `rustdesk` | `rustdesk.exe` | RustDesk Official Docs — Self-Host Client Configuration (https://rustdesk.com/docs/en/self-host/client-configuration/), LOLRMM |
| `screenconnect` | ScreenConnect (ConnectWise Control) | contains `screenconnect`, `connectwise control` | prefix `screenconnect`, `connectwise control` | `screenconnect.clientservice.exe`, `screenconnect.windowsclient.exe`, `screenconnect.client.exe`, `screenconnect.service.exe`, `connectwise.control.client.exe` | ConnectWise ScreenConnect Docs (https://docs.connectwise.com/ScreenConnect_Documentation), CISA AA23-025A, LOLRMM |
| `simplehelp` | SimpleHelp | prefix `simplehelp`, `jwrapper-remote access` | prefix `simplehelp`, `jwrapper-remote access` | `simplehelp.exe`, `remote accesswinlauncher.exe` | SimpleHelp Guides (https://guides.simple-help.com/), LOLRMM |
| `splashtop` | Splashtop | prefix `splashtop` | prefix `splashtop` | `splashtopservice.exe`, `splashtopstreamer.exe`, `splashtopsos.exe` | Splashtop Support Docs (https://support-splashtopbusiness.splashtop.com/), LOLRMM |
| `tactical_rmm` | Tactical RMM | prefix `tactical rmm`, `tacticalrmm`, `tactical agent` | exact `tacticalagent`; prefix `tacticalrmm`, `tactical rmm`, `tactical agent` | `tacticalrmm.exe` | Tactical RMM Documentation (https://docs.tacticalrmm.com/), LOLRMM |
| `teamviewer` | TeamViewer | prefix `teamviewer` | prefix `teamviewer` | `teamviewer.exe`, `teamviewer_service.exe`, `tv_w32.exe`, `tv_x64.exe` | TeamViewer Community / Docs (https://www.teamviewer.com/en/global/support/knowledge-base/), LOLRMM |
| `tightvnc` | TightVNC | prefix `tightvnc` | exact `tvnserver`; prefix `tightvnc` | `tvnserver.exe`, `tvnviewer.exe` | TightVNC Windows Documentation (https://www.tightvnc.com/docs.php), LOLRMM |
| `ultravnc` | UltraVNC | prefix `ultravnc` | exact `uvnc_service`; prefix `ultravnc` | `uvnc_service.exe` | UltraVNC Documentation (https://www.uvnc.com/docs/uvnc-server.html), LOLRMM |
| `zoho_assist` | Zoho Assist | contains `zoho assist` | prefix `zoho assist` | `zohoassist.exe`, `zohoassistservice.exe`, `za_connect.exe` | Zoho Assist Help Docs (https://www.zoho.com/assist/help/), LOLRMM |

---

## 4. RustDesk Windows Configuration Paths (Primary Source Reference for `P2.6` and `P4.1`)

Per RustDesk's official self-hosted client configuration documentation (verified 2026-12-22):

- **Windows service name:** `RustDesk` (`Rustdesk`, matched ASCII case-insensitively).
- **Default ports:** `hbbs` ID/rendezvous server port **`21116`**; `hbbr` relay server port **`21117`** (for a custom `hbbs` port `P`, `hbbr` runs on `P + 1` or `21117`).
- **Configuration files (`RustDesk2.toml`):**
  - Service context (`LocalService`): `C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk2.toml`
  - System profile fallback (`SYSTEM`): `C:\Windows\System32\config\systemprofile\AppData\Roaming\RustDesk\config\RustDesk2.toml`
  - Interactive user profiles: `C:\Users\<Account>\AppData\Roaming\RustDesk\config\RustDesk2.toml`
- **Relevant keys in `RustDesk2.toml`:**
  - Top-level `rendezvous_server = '<host>[:<port>]'`
  - `[options]` `custom-rendezvous-server = '<host>[:<port>]'`
  - `[options]` `relay-server = '<host>[:<port>]'` (optional; when empty/absent, RustDesk uses `custom-rendezvous-server`'s host on port `21117` / `P + 1`)
  - `[options]` `key = '<server public key>'` (the `id_ed25519.pub` public key string; not a secret)
- **`RustDesk.toml` is never opened (`PR-310`).** It has `enc_id` (the client ID, encrypted), `password`, `salt` and `key_pair` (the PC's private key), as files of the real product showed in the lab on 2026-12-26. Before that this list said `id = '<digits>'`.
- **The client ID** comes from the program: `rustdesk.exe --get-id`, which the maker's deployment scripts use ([client deployment](https://rustdesk.com/docs/en/self-host/client-deployment/), read 2026-12-26).
- **The Windows installer** (`rustdesk-<version>-x86_64.msi`) installs to `C:\Program Files\RustDesk` by default ([MSI](https://rustdesk.com/docs/en/client/windows/msi/), read 2026-12-26).
