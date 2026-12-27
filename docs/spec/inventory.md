# Endpoint inventory

How an OwnRMM agent collects, canonicalises, hashes, chunks and delivers endpoint inventory; how the server reassembles, validates, stores and serves it; how capability, unavailable and unknown states are distinguished; and what privacy boundaries hold. `ownrmm-proto` (`P1.6a`) holds the wire types, canonical hasher, chunk splitter, bounded reassembler and operator API types; `ownrmm-db` and `ownrmm-server` (`P1.6b`, `P1.6f`) persist and serve it; and `ownrmm-agent` (`P1.6d`, `P1.6e`, `P1.6f`) collects and sends it.

**Status:** written 2026-12-14 for `P1.6a` and read independently the same day ([Independent reading](#independent-reading--2026-12-14-p16a)). Paired with [protocol.md](protocol.md#inventory--2026-12-14-p16a) (`PR-163` to `PR-167`) and [multi-tenancy.md](multi-tenancy.md#inventory-storage-and-routes--2026-12-14-p16a) (`MT-107` to `MT-110`). `ownrmm-proto` holds the wire types, canonicaliser, chunker, reassembler and operator API types; `web/src/lib/api/types.ts` is generated from them. The server's storage (`P1.6b`), the agent's collectors (`P1.6d`, `P1.6e`) and the delivery between them (`P1.6f`) are built.

**How to read it.** Every rule has an identifier (`IN-1`, `IN-2`, ...). An identifier never changes and is never reused: a new rule takes the next free number wherever it is placed, and a withdrawn rule keeps its number with the word *withdrawn*. A test that proves a rule names it.

**What it rests on.** The settled decisions D-9, D-20 and D-26 and the answers Q-12 and Q-50 in [BUILD.md](../../BUILD.md#settled-decisions) and [decisions.md](../decisions.md); the invariants in [AGENTS.md](../../AGENTS.md#8-conventions-and-invariants); [protocol.md](protocol.md) (`PR-9` to `PR-18`, `PR-53` to `PR-68`, `PR-122`, `PR-149`, `PR-163` to `PR-167`); [multi-tenancy.md](multi-tenancy.md) (`MT-13`, `MT-60`, `MT-95`, `MT-107` to `MT-110`); [threat-model.md](threat-model.md) (`TM-9`, `TM-26`, `TM-34`, `TM-36`, `TM-39` to `TM-41`, `TM-45`); and the primary Microsoft documentation cited in [section 6](#6-readiness-and-primary-sources) (read 2026-12-14).

Contents: [1. Sections and fields](#1-sections-and-fields) · [2. Observation, capability and unknown states](#2-observation-capability-and-unknown-states) · [3. Canonical form and hash](#3-canonical-form-and-hash) · [4. Chunking, generations and acknowledgments](#4-chunking-generations-and-acknowledgments) · [5. Time at the source](#5-time-at-the-source) · [6. Readiness and primary sources](#6-readiness-and-primary-sources) · [7. Privacy handling](#7-privacy-handling) · [8. Bounds](#8-bounds) · [9. Compatibility](#9-compatibility) · [Independent reading](#independent-reading--2026-12-14-p16a)

---

## 1. Sections and fields

Endpoint inventory is divided into **seven independent sections**, matching the collectors of `P1.6d` and `P1.6e` and separating rarely changing hardware and large software/service lists from more volatile OS and account state. Each section is collected, canonicalised, hashed, versioned by its own monotonic `generation`, transmitted and stored independently.

- **IN-1.** *The seven sections.* A section name is one of seven fixed lowercase identifiers: `hardware`, `os`, `network`, `software`, `services`, `accounts`, `readiness`. No other section name is valid under feature `inventory.v1`; a later section requires a new feature (PR-122).
- **IN-2.** *Untrusted endpoint text (PR-66, TM-26).* Every string in every section originates from the managed endpoint. Every string is valid UTF-8 with no NUL character (`\0`), bounded to its field's byte limit ([section 8](#8-bounds)). No inventory string ever decides identity, tenancy or permission, and the console renders every string strictly as text.

### `hardware`

Static and slowly changing physical machine facts, disks with SMART health, BitLocker volume state, TPM and firmware (`P1.6d`).

| Field | Type | Notes and bounds |
| --- | --- | --- |
| `manufacturer` | `Observed<String>` | System manufacturer (≤ 128 bytes) |
| `model` | `Observed<String>` | System model/product name (≤ 128 bytes) |
| `serial_number` | `Observed<String>` | System serial number (≤ 128 bytes) |
| `bios` | `Observed<BiosInfo>` | `{ vendor (≤ 128 B), version (≤ 128 B), release_date_ms: Option<u64> }` — UTC midnight of BIOS release date (PR-15) |
| `cpu` | `Observed<CpuInfo>` | `{ name (≤ 256 B), manufacturer (≤ 128 B), arch: Arch, physical_cores: u32, logical_cores: u32, max_clock_mhz: Option<u32>, family: Option<u32>, model_id: Option<u32>, stepping: Option<u32> }` |
| `memory` | `Observed<MemoryInfo>` | `{ total_kib: u64, slots_total: Option<u16>, slots_used: Option<u16> }` — physical installed memory in KiB |
| `disks` | `Observed<Vec<PhysicalDisk>>` | At most 64 physical disks, sorted by `(disk_index, device_id, serial_number, ...)` (full field tie-break, IN-5): `{ disk_index: u32, device_id (≤ 128 B), model (≤ 128 B), serial_number: Option<String> (≤ 128 B), interface_type (≤ 64 B), media_type: DiskMediaType, size_kib: u64, smart_status: SmartStatus, smart_detail: Option<String> (≤ 256 B; stable status/warning text only, never monotonic counters such as power-on hours or bytes written), wear_percent: Option<u8> (0..=100) }` |
| `volumes` | `Observed<Vec<VolumeInfo>>` | At most 64 logical volumes, unique by `mount`, sorted by `mount`: `{ mount (1..=128 B), filesystem: Option<String> (≤ 64 B), total_kib: u64, bitlocker: Observed<BitLockerVolume> }` |
| `tpm` | `Observed<TpmInfo>` | `{ present: bool, enabled: TriState, activated: TriState, owned: TriState, spec_version: Option<String> (≤ 64 B), manufacturer_id: Option<String> (≤ 64 B), firmware_version: Option<String> (≤ 64 B) }` |
| `firmware` | `Observed<FirmwareInfo>` | `{ kind: FirmwareKind, secure_boot_capable: TriState, secure_boot_enabled: TriState }` |

Enumerations:
- `DiskMediaType`: `hdd`, `nvme`, `removable`, `ssd`, `unknown`, `virtual`.
- `SmartStatus`: `degraded`, `failing`, `healthy`, `unknown`, `unsupported`.
- `BitLockerVolume`: `{ conversion_status: BitLockerConversionStatus, protection_status: BitLockerProtectionStatus, encryption_method: Option<String> (≤ 64 B), encryption_percentage: Option<u8> (0..=100), lock_status: BitLockerLockStatus }`. No recovery key, password or key protector is ever collected (IN-12).
  - `BitLockerConversionStatus`: `decryption_in_progress`, `decryption_paused`, `encryption_in_progress`, `encryption_paused`, `fully_decrypted`, `fully_encrypted`, `unknown`.
  - `BitLockerProtectionStatus`: `off`, `on`, `unknown`.
  - `BitLockerLockStatus`: `locked`, `unknown`, `unlocked`.
- `FirmwareKind`: `bios`, `uefi`, `unknown`.

Note on volatile metrics: `hardware.volumes` omits `free_kib` (live disk free space travels every 60 seconds in `heartbeat.disks`, PR-60), `hardware.disks` omits continuously fluctuating drive temperature (`temperature_c`), and `smart_detail` carries stable warning/status text only (never monotonic counters such as power-on hours or bytes written), so `hardware`'s canonical hash stays stable across collections until real hardware or health state changes (`P1.6f`).

### `os`

Operating system identity, activation, directory join, boot time, pending reboot state, timezone and the D-9 capability flags (`P1.6d`).

| Field | Type | Notes and bounds |
| --- | --- | --- |
| `hostname` | `String` | Machine hostname (≤ 255 bytes) |
| `os` | `OsDetail` | `{ family: OsFamily, name (≤ 128 B), version (≤ 128 B), display_version: Option<String> (≤ 64 B), build (≤ 128 B), ubr: Option<u32>, edition (≤ 128 B), arch: Arch }` |
| `activation` | `Observed<OsActivation>` | `{ status: ActivationStatus, license_channel: LicenseChannel, description: Option<String> (≤ 128 B) }` — no product key or partial key (IN-12) |
| `join` | `Observed<DirectoryJoin>` | `{ kind: JoinKind, domain_name: Option<String> (≤ 255 B), entra_tenant_id: Option<Id>, workgroup_name: Option<String> (≤ 128 B) }` |
| `boot_time_ms` | `Observed<u64>` | When the machine last booted in Unix milliseconds (PR-15), worked out once per boot session / agent start (matching `hello.boot_time_ms`, PR-65, and never recomputed from a drifting wall clock on every cycle) so `os`'s hash does not churn; live uptime seconds come from `heartbeat.uptime_s` (PR-60) |
| `pending_reboot` | `Observed<PendingReboot>` | `{ required: bool, reasons: Vec<PendingRebootReason> }` — sorted in ascending UTF-8 wire order and deduplicated (`cbs`, `computer_rename`, `domain_join`, `file_rename`, `other`, `windows_update`); empty when `required == false` |
| `timezone` | `Timezone` | `{ iana: Option<String> (≤ 64 B), utc_offset_s: i32 (-86,400..=86,400) }` (same shape as `hello.timezone`, PR-65) |
| `capabilities` | `BTreeMap<String, Capability>` | At most 64 entries under PR-67's rules; carries all seven D-9 / PR-67 capability flags (`conpty`, `ps_version`, `defender_modern`, `security_center2`, `wua_com`, `bitlocker`, `tpm`) |

Enumerations:
- `ActivationStatus`: `licensed`, `unlicensed`, `grace`, `notification`, `extended_grace`, `unknown`.
- `LicenseChannel`: `oem`, `retail`, `volume_kms`, `volume_mak`, `subscription`, `unknown`.
- `JoinKind`: `workgroup`, `active_directory`, `entra_id`, `hybrid_entra_id`, `unknown`.
- `PendingRebootReason`: `cbs`, `windows_update`, `file_rename`, `computer_rename`, `domain_join`, `other`.

### `network`

Network adapters and addresses (`P1.6d`).

| Field | Type | Notes and bounds |
| --- | --- | --- |
| `adapters` | `Observed<Vec<NetworkAdapter>>` | At most 64 adapters, sorted by `(name, mac_address)` |

`NetworkAdapter`:
- `name`: `String` (1..=128 B)
- `description`: `Option<String>` (≤ 256 B)
- `mac_address`: `Option<String>` (exact lowercase colon-separated `xx:xx:xx:xx:xx:xx`, 17 bytes, when present)
- `kind`: `AdapterKind` (`ethernet`, `loopback`, `other`, `tunnel`, `virtual`, `wifi`)
- `status`: `AdapterStatus` (`disconnected`, `down`, `unknown`, `up`)
- `dhcp_enabled`: `Option<bool>`
- `ipv4_addresses`: `Vec<String>` (at most 32, each 1..=64 B, sorted ascending, deduplicated; address or CIDR)
- `ipv6_addresses`: `Vec<String>` (at most 32, each 1..=64 B, sorted ascending, deduplicated; address or CIDR)
- `gateways`: `Vec<String>` (at most 16, each 1..=64 B, sorted ascending, deduplicated)
- `dns_servers`: `Vec<String>` (at most 16, each 1..=64 B, sorted ascending, deduplicated)
- `metered`: `Option<bool>`

Volatile wireless link bitrate (`speed_mbps`) is omitted so Wi-Fi rate adaptation on laptops does not churn `network`'s canonical hash.

### `software`

Installed software, including machine-wide installs, per-user installs from loaded profiles, and per-user installs read from unloaded user profile hives (`P1.6d`, `P1.6b`, `P1.8c`).

| Field | Type | Notes and bounds |
| --- | --- | --- |
| `packages` | `Observed<Vec<SoftwarePackage>>` | At most 4,096 packages, sorted by `(name, version, scope, arch, source, publisher, account_sid, account_name)` |
| `unloaded_profiles` | `UnloadedProfilesSummary` | Explicit status of unloaded user profile hive inspection (`P1.6d`): `{ status: ObservationStatus, scanned_count: u32, failed_count: u32, detail: Option<String> (≤ 256 B) }` |

`SoftwarePackage`:
- `name`: `String` (1..=256 B)
- `version`: `String` (0..=128 B; empty string when the installer recorded no version)
- `publisher`: `Option<String>` (≤ 256 B)
- `install_date_ms`: `Option<u64>` (UTC midnight of install date per PR-15)
- `scope`: `SoftwareScope` (`machine`, `unknown`, `user`)
- `arch`: `SoftwareArch` (`aarch64`, `neutral`, `unknown`, `x86`, `x86_64`)
- `source`: `SoftwareSource` (`msi`, `msix`, `other`, `registry_uninstall`, `winget`)
- `account_name`: `Option<String>` (≤ 128 B; present only when `scope == user` and the account name resolved; `None` when `scope != user`)
- `account_sid`: `Option<String>` (≤ 128 B; present only when `scope == user` and the SID is known; `None` when `scope != user`)

Invariants on `UnloadedProfilesSummary`:
- When `status == Ok`, `failed_count == 0`.
- When `status == Partial`, `failed_count >= 1` (some unloaded hives were readable and others could not be loaded or denied access).
- When `status` is `NotApplicable`, `AccessDenied`, or `Unavailable`, `scanned_count == 0`.

### `services`

Operating system services (`P1.6d`, `P1.8c`).

| Field | Type | Notes and bounds |
| --- | --- | --- |
| `services` | `Observed<Vec<ServiceInfo>>` | At most 2,048 services, unique by `name`, sorted by `name` |

`ServiceInfo`:
- `name`: `String` (1..=256 B; internal service name)
- `display_name`: `String` (0..=256 B)
- `state`: `ServiceState` (`running`, `stopped`, `start_pending`, `stop_pending`, `paused`, `unknown`)
- `start_type`: `ServiceStartType` (`auto`, `auto_delayed`, `manual`, `disabled`, `boot`, `system`, `unknown`)
- `account`: `Option<String>` (≤ 128 B; logon account name, never a password, IN-12)
- `executable_path`: `Option<String>` (≤ 512 B; executable path only, with command-line arguments stripped to prevent leaking credentials passed as flags, IN-12)

### `accounts`

Local administrators, currently signed-in users, and the last signed-in user (`P1.6d`, D-20).

| Field | Type | Notes and bounds |
| --- | --- | --- |
| `local_administrators` | `Observed<Vec<LocalAdmin>>` | At most 256 members, sorted by `(sid, name, principal_type)`: `{ name (1..=256 B), sid: Option<String> (≤ 128 B), principal_type: PrincipalType, enabled: Option<bool>, source: AccountSource }` |
| `signed_in_users` | `Observed<Vec<SignedInUser>>` | At most 128 sessions, sorted by `(sid, username, domain, session_kind, session_state)`: `{ username (1..=128 B), domain: Option<String> (≤ 128 B), sid: Option<String> (≤ 128 B), session_kind: SessionKind, session_state: SessionState, logon_time_ms: Option<u64> }` |
| `last_signed_in_user` | `Observed<LastSignedInRecord>` | `{ user: Option<LastSignedInUser> }`; `Ok` with `user: null` means the source was read cleanly and no user has ever signed in; `Ok` with `user: Some(...)` carries `{ username (1..=128 B), domain: Option<String> (≤ 128 B), sid: Option<String> (≤ 128 B), last_logon_ms: Option<u64> }` |

Enumerations:
- `PrincipalType`: `local_user`, `domain_user`, `entra_user`, `group`, `well_known`, `unknown`.
- `AccountSource`: `local_sam`, `active_directory`, `entra_id`, `unknown`.
- `SessionKind`: `console`, `rdp`, `other`.
- `SessionState`: `active`, `disconnected`, `locked`, `unknown`.

### `readiness`

Windows 11 hardware readiness, Windows 10 Extended Security Updates (ESU) licence year, and 2023 Secure Boot certificate presence (`P1.6e`, `P3.3`).

| Field | Type | Notes and bounds |
| --- | --- | --- |
| `windows_11` | `Windows11Readiness` | `{ applicable: bool, eligible: TriState, checks: Windows11Checks, detail: Option<String> (≤ 256 B) }` |
| `esu` | `EsuReadiness` | `{ applicable: bool, status: EsuStatus, licensed_year: Option<u8> (1..=3), activation_id: Option<Id>, detail: Option<String> (≤ 256 B) }` |
| `secure_boot_2023` | `SecureBoot2023Readiness` | `{ firmware_capable: TriState, certificates_present: TriState, servicing_status: SecureBootServicingStatus, error_code: Option<u32>, detail: Option<String> (≤ 256 B) }` |

Details and validation invariants are fixed in [section 6](#6-readiness-and-primary-sources).

---

## 2. Observation, capability and unknown states

- **IN-3.** *Explicit observation status (`Observed<T>`).* Every collector field group that can fail, be denied access or not apply on a platform is wrapped in `Observed<T>`:

  | `status` | Meaning | `value` | `detail` |
  | --- | --- | --- | --- |
  | `ok` | Collected cleanly from the operating system | required (`Some`) | optional (≤ 256 B) |
  | `partial` | Collected in part; some sub-sources failed or denied access (e.g. a subset of disks or user hives) | required (`Some`) | optional (≤ 256 B) |
  | `not_applicable` | Feature or subsystem does not exist on this OS or hardware (D-9; never an error) | forbidden (`None`) | optional reason (≤ 256 B) |
  | `access_denied` | Collector lacked OS permission to read the source | forbidden (`None`) | optional reason (≤ 256 B) |
  | `unavailable` | Source was absent, stopped, timed out or returned an unreadable answer | forbidden (`None`) | optional reason (≤ 256 B) |

  A decoder refuses an `Observed<T>` that violates the `value` column (e.g. `ok` without `value`, or `unavailable` with a `value`).

- **IN-4.** *Tri-state facts (`TriState`) and capability flags (D-9, PR-67).* Boolean-like endpoint facts that can be unknown or not applicable use `TriState` (`yes`, `no`, `unknown`, `not_applicable`) rather than collapsing unknown into `false`. The `os.capabilities` map carries the seven D-9 / PR-67 capability flags (`conpty`, `ps_version`, `defender_modern`, `security_center2`, `wua_com`, `bitlocker`, `tpm`) alongside `hello.capabilities`, under PR-67's exact rules. A missing capability is treated as unavailable (PR-68), and a `not_applicable` field is never reported as an error.

---

## 3. Canonical form and hash

- **IN-5.** *Deterministic canonicalisation (MT-60).* Before serialising a section for hashing or transmission, the agent canonicalises it:
  1. Every ordered collection in [section 1](#1-sections-and-fields) is sorted in ascending lexicographic UTF-8 byte order by its primary key with total deterministic tie-breakers across all remaining fields (for optional fields, absent `None` sorts before any present `Some` value; enums sort by their wire string; booleans sort `false < true`; integers sort numerically). `hardware.volumes` must have unique `mount` values and `services.services` must have unique `name` values. `pending_reboot.reasons`, `ipv4_addresses`, `ipv6_addresses`, `gateways` and `dns_servers` are deduplicated.
  2. The section's JSON object is serialised in the canonical form of `MT-60` (`ownrmm_proto::json::to_canonical`): object members sorted in ascending UTF-8 byte order at every depth, no whitespace, integers only (`PR-11`), strings written in one form, and optional absent fields omitted (`skip_serializing_if = "Option::is_none"`), with two explicit nullable exceptions that always serialize as `null` when absent: `os.timezone.iana` (shared with `hello.timezone`, PR-65) and `accounts.last_signed_in_user.value.user` (distinguishing "no user ever signed in" from collection failure).
  3. Timestamps of collection (`collected_at_ms`, `time_source`), `generation` and frame metadata are **outside** the canonical section bytes, so re-collecting an unchanged machine always produces the exact same bytes and hash.

- **IN-6.** *Domain-separated canonical hash.* The canonical hash of a section is:

  ```text
  section_sha256 = SHA-256("ownrmm.v1.inventory." || section_name || 0x00 || canonical_bytes)
  ```

  encoded as 64 lowercase hexadecimal characters (`PR-14`). Domain separation ensures two different sections can never share a digest even if their JSON objects were structurally identical. Both peers compute `section_sha256` with `ownrmm_proto::inventory::section_hash`.

- **IN-7.** *Canonical verification on the server.* After reassembling all chunks of a section, the server:
  1. checks that the assembled byte length equals `total_bytes` and is in `1..=1,048,576`;
  2. computes `section_hash(section, &assembled_bytes)` and requires it to equal `section_sha256`;
  3. parses `assembled_bytes` with `ownrmm_proto::json::parse` into the typed section struct and validates every field bound and invariant;
  4. verifies that re-encoding the parsed struct in canonical form produces bytes identical to `assembled_bytes` (so a non-canonical or unsorted payload is refused as `invalid_payload` rather than causing spurious hash drift).

---

## 4. Chunking, generations and acknowledgments

- **IN-8.** *Splitting a section into bounded chunks (PR-163).*
  - A canonical section is at most **1,048,576 bytes (1 MiB)** (`INVENTORY_MAX_SECTION_BYTES`).
  - The agent splits the canonical UTF-8 byte slice into contiguous chunks of at most **32,768 bytes (32 KiB)** each (`INVENTORY_CHUNK_BYTES`), yielding `chunk_count` in `1..=32` (`INVENTORY_MAX_CHUNKS`). Each chunk carries raw bytes encoded as base64url without padding (`PR-13`), so a chunk frame stays well below `FRAME_BYTES_TO_SERVER` (256 KiB; 32 KiB raw encodes to 43,692 base64url bytes plus ~250 bytes of metadata) and does not starve heartbeats or live job output.
  - Every chunk carries `section`, `generation` (`>= 1`), `section_sha256`, `total_bytes`, `chunk_count`, `chunk_index` (`0..chunk_count`), `collected_at_ms`, `time_source` and `data` (1..=32,768 bytes).
  - Frame-level invariants checked on every `inventory.chunk`:
    - `generation >= 1`;
    - `1 <= total_bytes <= 1,048,576`;
    - `1 <= chunk_count <= 32`;
    - `chunk_index < chunk_count`;
    - `1 <= data.len() <= 32,768`;
    - if `chunk_count == 1`, `data.len() == total_bytes`;
    - if `chunk_count > 1`, `chunk_count <= total_bytes <= chunk_count * 32,768` and `data.len() <= total_bytes - (chunk_count - 1)` (since every chunk is at least 1 byte).

- **IN-9.** *Generations, reassembly, missing chunks, out-of-order delivery and deduplication (PR-164, P1.6b, P1.6f).*
  - *Agent-side monotonic generation.* The agent persists, per section, its current `(generation, section_sha256, collected_at_ms, time_source)` and last server-acknowledged `(acked_generation, acked_sha256)`. On first collection after enrollment, `generation` starts at `1`. When a subsequent collection produces a different `section_sha256`, the agent increments `generation` by `1` and sends the new section. When a subsequent collection produces the same `section_sha256`, `generation` does **not** increment: on a routine cycle the agent sends nothing; on the daily full refresh (`P1.6f`) or after a lost acknowledgment, it sends the section with its existing `generation` and `section_sha256`. On receiving `unchanged` for chunk 0 of a multi-chunk refresh, the agent stops sending the remaining chunks for that section.
  - *A daily services reading (Q-50, Q-250).* The optional extension in IN-15 distinguishes a scheduled live reading from another delivery of the same bytes. Require a known previous full refresh and a due daily pass. The first send after enrollment or loss of the refresh time establishes the baseline. An ordinary poll, manual collection, snapshot repair or forced resend never establishes a daily reading.
    - For an unfinished daily pass, persist one optional `cycle_ms` in the local inventory state. Set it to the collection time of the **first live scheduled services reading** in that pass, even when the hash changes. Publish it atomically with the state for that snapshot, before delivery. It must be later than the previous completed refresh. Retain it through retries, later readings, a services acknowledgment with other sections outstanding, disconnect and process restart. Clear it only on full completion or inventory reset. Older caches lack this field.
    - Mark only a successfully saved, unchanged services snapshot collected from start to finish and sent on the same live connection with both features and a certain PR-53 estimate throughout. Require `cycle_ms <= collected_at_ms`. Keep that eligibility in memory only, tied to this snapshot. Lose it on disconnect, uncertain time, failed read, repair, replacement or reset. Never promote a buffered report on a new connection. A due reading can start after a new welcome. Preserve the pass time when it does.
    - Finish a full refresh only after all seven sections have been collected successfully and acknowledged for that pass. Require the live services reading for an overdue negotiated daily pass. Old acknowledgments, an empty delivery queue or a collection still in progress cannot finish it. Keep due work after a failed start or failed persistence. After an offline or interrupted collection finishes, schedule the outstanding live read when eligible. Use bounded retry delays, including after storage failure. Keep ordinary inventory delivery available throughout.
  - *One in-flight multi-chunk assembly per connection.* To stay within the 2,500-agent memory budget (`Q-15`), a server connection buffers at most **one** incomplete multi-chunk section at a time (at most 1 MiB), with a **fixed 30-second assembly timeout from the first chunk received** (never refreshed by trickled chunks) and a server-wide cap of **64** concurrent incomplete multi-chunk assemblies (`Bounds::inventory_assemblies_in_flight`). Single-chunk sections (`chunk_count == 1`) require no assembly buffer and are processed immediately even while a multi-chunk assembly for another section is active.
  - *Server decision rules on `inventory.chunk` and `inventory.daily_services`.* Let `stored` be the server's currently committed `(stored_generation, stored_sha256)` for `(device_id, section)` (or `None` if the device has never reported this section). If the device's tenant is archived (MT-7, MT-109), the server writes nothing and replies `inventory.ack` with `status: "rejected"`, `reason: "archived_tenant"`. Otherwise:
    1. **Stale generation:** if `stored` exists and (`chunk.generation < stored.generation` or (`chunk.generation == stored.generation` and `chunk.section_sha256 != stored.sha256`)), the server does not buffer and writes nothing; it replies `inventory.ack` with `status: "stale"`, `accepted_generation: Some(stored.generation)`, `accepted_sha256: Some(stored.sha256)`.
    2. **Already-committed exact duplicate / daily unchanged refresh:** if `stored` exists and `chunk.generation == stored.generation` and `chunk.section_sha256 == stored.sha256`, the server does not buffer or change inventory. It writes nothing at all except for the limited AL-11 evaluation in MT-109 on a qualifying `inventory.daily_services` frame. After processing it replies `inventory.ack` with `status: "unchanged"`, `accepted_generation: Some(stored.generation)`. Because an exact refresh preserves the inventory row, `device_inventory_current.received_at` records when the current state was first received. Freshness checks (`Q-50`, `P3.3`) account for this alongside device presence and heartbeats.
    3. **Single-chunk completion (`chunk_count == 1`):** first check any active multi-chunk buffer for the **same** section: if `chunk.generation < buf.generation`, keep the buffer untouched and reply `stale` (naming `stored` if present, else `None`); if `chunk.generation == buf.generation`, drop the buffer and reply `rejected` (`inconsistent_chunk`); if `chunk.generation > buf.generation`, drop the older buffer. Then validate and verify per IN-7 immediately. If verification fails, reply `rejected` with the matching reason (`hash_mismatch`, `size_mismatch`, `invalid_payload`). If valid:
       - If `stored` exists and `chunk.section_sha256 == stored.sha256` (e.g. a section changed A → B → A while offline so `generation > stored.generation` with the same hash): update `generation`, `collected_at`, `time_source` and `received_at` on current state, append **no** history entry, and reply `inventory.ack` with `status: "unchanged"`, `accepted_generation: Some(chunk.generation)`.
       - Otherwise: commit the new current state and append **one** history entry (and replace `device_installed_software` if `section == software`), and reply `inventory.ack` with `status: "accepted"`, `accepted_generation: Some(chunk.generation)`.
    4. **Multi-chunk assembly (`chunk_count > 1`):**
       - If the connection's active buffer has passed its 30-second assembly deadline (`now_ms >= started_at_ms + 30_000`), drop it first.
       - If an active buffer exists for a **different** section, reply `rejected` with `reason: "assembly_busy"` and keep the existing buffer untouched.
       - If no active buffer exists and the server-wide cap of 64 in-flight assemblies (`Bounds::inventory_assemblies_in_flight`) is full, reply `rejected` with `reason: "assembly_busy"`.
       - If an active buffer exists for the **same** section with an **older** `generation` (`chunk.generation > buf.generation`), discard the incomplete older buffer and start a new buffer for `chunk.generation`.
       - If an active buffer exists for the **same** section with a **newer** `generation` (`chunk.generation < buf.generation`), ignore the chunk and reply `stale` (naming `stored` if present, or `accepted_generation: None`).
       - If an active buffer exists for the **same** `(section, generation)`:
         - `section_sha256`, `total_bytes`, `chunk_count`, `collected_at_ms` and `time_source` must all match the buffer's header; any mismatch clears the buffer and replies `rejected` with `reason: "inconsistent_chunk"`.
         - If `chunk_index` was already received: if the bytes are identical, accept idempotently; if the bytes differ, clear the buffer and reply `rejected` with `reason: "inconsistent_chunk"`.
       - Insert `chunk.data` at `chunk_index` and check the running byte count: if `received_bytes + remaining_chunks > total_bytes` or `received_bytes + remaining_chunks * 32,768 < total_bytes`, fail fast by clearing the buffer and replying `rejected` (`size_mismatch`).
       - If chunks remain missing, reply `inventory.ack` with `status: "chunk_received"` and `missing_chunks` listing every still-missing 0-based index in ascending order.
       - Once all `chunk_count` chunks are present, clear the buffer, concatenate chunks `0..chunk_count` in index order, run IN-7 verification (replying `size_mismatch`, `hash_mismatch` or `invalid_payload` on failure), and commit or deduplicate exactly as in step 3.
  - *Agent recovery on missing chunks, lost acks and cache loss.*
    - PR-164 applies to **every** acknowledgment status. Match the current connection, outstanding sequence and exact pending snapshot before changing any state. Retire an older upload when the replacement is saved, even if generation and hash agree. A late reply cannot change the missing set, retire a snapshot, bump generation, start repair, alter retry timing or complete a pass.
    - On `chunk_received`: if the agent has already sent all chunks for this section, it retransmits only the indexes listed in `missing_chunks`.
    - On lost `inventory.ack` (no ack for 15 seconds): the agent retries unacknowledged chunks (or restarts from chunk 0 if the server expired the assembly).
    - On `stale` with `accepted_generation`: if the agent's local cache was wiped so its `local_generation <= accepted_generation`, the agent advances its local `generation` to `accepted_generation + 1` (checked against `MAX_INT`) and retransmits; if the agent already holds a higher generation, it ignores the delayed `stale` ack for the older generation.
    - While offline, the agent keeps only the **latest** collected canonical snapshot per section (with its incremented `generation`). Multiple offline changes coalesce into one upload on reconnect, and if the final state matches what the server already holds, the server writes no duplicate history entry (`P1.6f`).

---

## 5. Time at the source

- **IN-10.** *Source time vs. receipt time (PR-15, PR-53, PR-146, Q-50).*
  - Every `inventory.chunk` carries:
    - `collected_at_ms`: Unix milliseconds when the collector finished reading the section on the endpoint.
    - `time_source`: `server_estimate` when derived from the agent's PR-53 monotonic estimate anchored to `welcome`/`heartbeat.ack`, or `device_wall_clock` when collected without a valid PR-53 estimate (e.g. offline after boot or an uncertain resume under PR-146).
  - Apply the same fields to the first chunk sent as `inventory.daily_services`. Use the actual collection time on every attempt to deliver that snapshot. The pass time never replaces it. For services read offline, across a disconnect or with uncertain continuity, use the device wall clock at collection and `device_wall_clock`, even when an earlier estimate is cached. This also applies to changed generations. A later welcome or retry cannot retime or upgrade a saved reading.
  - The server records `received_at_ms` from its own clock when a complete section is committed, and stores `collected_at_ms`, `time_source` and `received_at_ms` together.
  - The server never uses `collected_at_ms` to accept, reject or order sections (PR-66): ordering is strictly by `generation`. Downstream freshness checks (`Q-50`, `P3.3`) inspect `received_at_ms`, `collected_at_ms` and `time_source` together and treat `device_wall_clock` or stale observations as unable to establish current compliance.

---

## 6. Readiness and primary sources

- **IN-11 (Readiness rules and primary sources, `P1.6e`, `P3.3`).** The `readiness` section records three independent readiness evaluations. Primary Microsoft documentation was read on **2026-12-14** and re-verified on **2026-12-15** for `P1.6e` ([Independent reading · 2026-12-15](#independent-reading--2026-12-15-p16e)); any SKU-specific adjustments discovered on live Windows 10, Windows 11 and Windows Server lab machines are recorded here.

  1. **Windows 11 hardware requirements** ([Microsoft: Windows 11 specifications and system requirements](https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements), [Supported Intel processors](https://learn.microsoft.com/en-us/windows-hardware/design/minimum/supported/windows-11-24h2-supported-intel-processors), [Supported AMD processors](https://learn.microsoft.com/en-us/windows-hardware/design/minimum/supported/windows-11-24h2-supported-amd-processors), [Supported Qualcomm processors](https://learn.microsoft.com/en-us/windows-hardware/design/minimum/supported/windows-11-24h2-supported-qualcomm-processors), and Microsoft's official [`HardwareReadiness.ps1`](https://aka.ms/HWReadinessScript), verified 2026-12-15):
     - `applicable`: `true` on Windows 10 client (`ProductType == "WinNT"` and `CurrentBuildNumber < 22000`); `false` on Windows 11 (`ProductType == "WinNT"` and `CurrentBuildNumber >= 22000`, `detail = "already_windows_11"`), Windows Server (`ProductType` is `"ServerNT"`/`"LanmanNT"` or server installation type, `detail = "windows_server"`), macOS and Linux. If Windows `ProductType` or `CurrentBuildNumber` is unreadable/unparseable, fall back to `OsDetail` (`name` containing `"Server"` → not applicable; `name` containing `"Windows 11"` → not applicable; otherwise evaluate with `applicable = true` and a diagnostic note).
     - `checks` holds five `ReadinessCheck` values (`{ status: ReadinessCheckStatus, observed: Option<String> (≤ 128 B), detail: Option<String> (≤ 256 B) }`, where `ReadinessCheckStatus` is `pass`, `fail`, `unknown`, `not_applicable`). Within every individual check, definite failures take precedence over missing/unknown auxiliary fields (`fail` overrides `unknown`), and no ticking counter or wall-clock timestamp ever enters `observed` or `detail` (`IN-5`):
       - `tpm_2_0`: TPM specification version 2.0 present and enabled. Precedence: if `tpm` value is present and (`!present`, or `spec_version` parses to major `< 2`, or `enabled == no`) → `fail`; else if `present && spec_major >= 2 && enabled == yes` → `pass`; else (probe denied/unavailable, missing/unparseable `spec_version`, or `enabled` unknown) → `unknown`.
       - `uefi_secure_boot`: UEFI firmware that is Secure Boot capable (separate from whether Secure Boot is currently enabled in `hardware.firmware.secure_boot_enabled`). Precedence: if `firmware` value is present and (`kind == bios` or `secure_boot_capable` is `no` or `not_applicable`) → `fail`; else if `kind == uefi && secure_boot_capable == yes` → `pass`; else → `unknown`.
       - `cpu_supported`: compatible 64-bit processor (`x86_64` or `aarch64`), `≥ 2` logical cores, `≥ 1,000 MHz` (`1 GHz`), verified against Microsoft's `HardwareReadiness.ps1` / supported processor family-model-stepping rules (verified 2026-12-15). Any base failure (`!is_64_bit`, `logical_cores < 2`, or `max_clock_mhz == Some(mhz)` with `mhz < 1000`) returns `fail` immediately. Otherwise evaluate vendor rules:
         - *Intel (`GenuineIntel`, `x86_64`):* fails if `family < 6`, or `family == 6 && model <= 95 && model != 85`; for Kaby Lake (`family == 6 && (model == 142 || model == 158)`), if `stepping` is `None` return `unknown`; if `stepping == Some(9)`, passes when **both** CPU brand name matches `i7-7820HQ` and `hardware.model` matches `Surface Studio 2` or `Precision 5520` (ASCII case-insensitive), or when `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\Platform Specific Field 1` equals `16` (model `142`) or `8` (model `158`); fails on other `Platform Specific Field 1` values (unless CPU is `i7-7820HQ` and `hardware.model` is unavailable, which returns `unknown`); returns `unknown` when `Platform Specific Field 1` is unavailable; higher Intel models/families pass once `max_clock_mhz >= 1000` is verified.
         - *AMD (`AuthenticAMD`, `x86_64`):* fails if `family < 23` or `family == 23 && (model == 1 || model == 17)` (first-generation Zen / Raven Ridge); higher AMD Family 23 models and Family `>= 24` (Zen+/2/3/4/5) pass once `max_clock_mhz >= 1000` is verified.
         - *Qualcomm (`Qualcomm Technologies Inc` / Qualcomm, `aarch64`, does not require x86 `family`/`model`):* passes when ARMv8.1 atomic instructions are supported (`IsProcessorFeaturePresent(PF_ARM_V81_ATOMIC_INSTRUCTIONS_AVAILABLE)` is true, or `REG_QWORD` `CentralProcessor\0\CP 4030` bits `[23:20] >= 2`); fails when the API reports false and `CP 4030` is read with bits `[23:20] < 2`; returns `unknown` when the API reports false and `CP 4030` is absent/unreadable, or when no probe is available.
         - *Unverified (`unknown`):* unreadable CPU metadata, missing x86 `family`/`model`, missing `max_clock_mhz` (when no definite failure applies), or an unrecognized vendor outside Intel/AMD/Qualcomm returns `unknown` rather than guessing `pass` or `fail`.
       - `memory_4gib`: installed physical RAM `≥ 4 GiB` (`4,194,304 KiB` / `4,096 MiB`, read from `GetPhysicallyInstalledSystemMemory` with `GlobalMemoryStatusEx` fallback; unreadable or `0 KiB` returns `unknown`).
       - `storage_64gb`: system storage `≥ 64 GiB` (`67,108,864 KiB`, binary GiB matching `HardwareReadiness.ps1`'s `64 * 1GB` PowerShell unit; note that commercial decimal 64 GB / 59.6 GiB drives report `< 64 GiB` and fail strictly). Measured as the sum of unique, sorted backing physical disks hosting `%SystemDrive%` via `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` (handling `ERROR_MORE_DATA` resizing so multi-extent volumes and 64 GiB disks with GPT ESP/MSR/WinRE partitions evaluate deterministically), reading exact byte capacities from `MSFT_PhysicalDisk` (matching `hardware.disks` and avoiding `Win32_DiskDrive`'s CHS-rounded truncation, falling back to `Win32_DiskDrive` only if `MSFT_PhysicalDisk` is absent). When disk-extent resolution is unavailable, a `%SystemDrive%` logical volume `≥ 64 GiB` proves `pass`, while a smaller logical volume returns `unknown` rather than false-failing an exact 64 GiB disk; missing/unreadable/`0 KiB` storage returns `unknown`.
     - **Consistency invariant:** when `applicable == false`, `eligible` must be `not_applicable` and all five checks must be `not_applicable`. When `applicable == true`, no check may be `not_applicable`, and `eligible` must equal the deterministic derivation:
       - `no` if any check is `fail`;
       - `yes` if all five checks are `pass`;
       - `unknown` otherwise (no `fail`, at least one `unknown`).

  2. **Windows 10 Extended Security Updates (ESU) licence record** ([Microsoft: Enable Extended Security Updates (ESU)](https://learn.microsoft.com/en-us/windows/whats-new/enable-extended-security-updates), verified 2026-12-15):
     - Read from Windows Software Licensing (`SoftwareLicensingProduct`) filtering strictly by the three documented commercial Windows 10 ESU Activation IDs and selecting only static, non-secret fields (`ID`, `Name`, `Description`, `LicenseStatus`, `LicenseStatusReason`, `ProductKeyChannel`; never `PartialProductKey`, `ProductKeyID`, `DigitalProductId`, or ticking `GracePeriodRemaining`, IN-12 / IN-5):
       - Year 1 (`licensed_year = 1`): `f520e45e-7413-4a34-a497-d2765967d094`
       - Year 2 (`licensed_year = 2`): `1043add5-23b1-4afb-9a0f-64343c8f3f8d`
       - Year 3 (`licensed_year = 3`): `83d49986-add3-41d7-ba33-87c7bfb5c0fb`
     - Matched `ID` strings are normalized by stripping optional `{...}` braces and ASCII-lowercasing before lookup (`PR-16`).
     - `applicable`: `true` on Windows 10 client non-LTSC/LTSB editions; `false` on Windows 11, Windows Server, Windows 10 LTSC/LTSB editions (`EditionID` case-insensitively matching `EnterpriseS`, `EnterpriseSN`, `EnterpriseSEval`, `EnterpriseSNEval`, `IoTEnterpriseS`, `IoTEnterpriseSK`, `IoTEnterpriseSEval`, or product name containing `LTSC`/`LTSB`), and non-Windows.
     - Order-independent classification across matched `SoftwareLicensingProduct` rows:
       - `LicenseStatus == Some(1)` (`Licensed`) → **activated** for that year (emitting the canonical lowercase year UUID).
       - `LicenseStatus` in `Some(2..=6)` (grace / notification / extended grace) → **expired** for that year.
       - `LicenseStatus == Some(0)` (`Unlicensed`): if `LicenseStatusReason == Some(0xC004F014)` (`SL_E_PRODUCT_KEY_NOT_FOUND`), or `ProductKeyChannel` is absent with `LicenseStatusReason == Some(0xC004F055)` (`SL_E_DEPENDENT_PROPERTY_NOT_SET`, observed on Windows 10 `10.0.19044`), treat as a dormant pre-registered SKU template (no key installed); otherwise, if `ProductKeyChannel` is non-empty or `LicenseStatusReason` is a non-zero code other than `0xC004F014`, classify as **expired**; otherwise treat as dormant.
       - `LicenseStatus` absent (`None`) or outside `0..=6` on a matched ESU row → **unreadable row** (fail closed to `unknown` unless a year is `activated`).
       - Reduction across years 1..=3 is order-independent: if any year is `activated`, return the highest activated year (`3 > 2 > 1`); else if any matched row was unreadable (`unknown`), return `unknown`; else if any year is `expired`, return the highest expired year (`3 > 2 > 1`); else if the licensing query succeeded cleanly, return `absent`; if the licensing query failed (`access_denied`, timeout or WMI error), return `unknown` with `detail`.
     - `status` (`EsuStatus`) invariants:
       - `activated`: `applicable == true` and `licensed_year` is `Some(1..=3)` (the highest activated ESU year observed); `activation_id` is `Option<Id>` on the wire and populated by the Windows collector with the canonical Activation ID UUID.
       - `expired`: `applicable == true` and `licensed_year` is `Some(1..=3)` (an ESU licence record exists but is expired/unlicensed and no higher year is activated); `activation_id` is `Option<Id>` on the wire and populated by the Windows collector with the canonical Activation ID UUID.
       - `absent`: `applicable == true`, `licensed_year` is `None`, `activation_id` is `None` (licensing queried cleanly; no ESU licence installed).
       - `unknown`: `applicable == true`, `licensed_year` is `None`, `activation_id` is `None` (licensing could not be read or returned an unreadable ESU row; `detail` explains why).
       - `not_applicable`: `applicable == false`, `licensed_year` is `None`, `activation_id` is `None` (Windows 11, Windows Server, LTSC still in servicing, or non-Windows).
     - **Non-inference & determinism rule (`P1.6e`, `P3.3`, IN-5):** `readiness.esu` reports Windows' own licensing entitlement record only — it never uses wall-clock date comparisons inside the agent (`P3.3` evaluates program-year dates server-side) and never infers that security updates are installed from ESU activation. A WUA scan with zero offered updates never establishes ESU coverage.

  3. **2023 Secure Boot certificates** ([Microsoft Support KB5062710](https://support.microsoft.com/help/5062710), Microsoft *Registry key updates for Secure Boot: Windows devices with IT-managed updates*, and `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing`, verified 2026-12-15):
     - Reported on **every** machine (`P1.6e`).
     - `firmware_capable: TriState` and `certificates_present: TriState` are **separate facts**: a machine may have Secure Boot-capable UEFI firmware (`firmware_capable = yes`) while still lacking the `Windows UEFI CA 2023` certificate in its UEFI `db` (`certificates_present = no`), or be unable to read `db` (`certificates_present = unknown`).
     - *Certificate presence probe (`certificates_present`, no wall-clock X.509 validity checks, IN-5):*
       - When `firmware_capable` is `no` or `not_applicable`, `certificates_present` is `not_applicable`.
       - When `firmware_capable` is `yes` or `unknown`, the agent attempts to read UEFI variable `db` (`EFI_IMAGE_SECURITY_DATABASE_GUID = {d719b2cb-3d3a-4596-a3bc-dad00e67656f}`) using a **thread-scoped impersonation token** (`ImpersonateSelf` → `OpenThreadToken` → `AdjustTokenPrivileges` for `SeSystemEnvironmentPrivilege` → `RevertToSelf` in an RAII drop guard, never mutating the process token) and growing the read buffer on `ERROR_INSUFFICIENT_BUFFER` up to `256 KiB`.
       - The raw `db` blob is parsed strictly as a sequence of `EFI_SIGNATURE_LIST` records (`SignatureListSize >= 28`, `28 + SignatureHeaderSize <= SignatureListSize`, in bounds; non-X509 lists skipped cleanly; for `EFI_CERT_X509_GUID = {a5c059a1-94e4-4aa7-87b5-ab155c2bf072}`, `SignatureSize > 16` and evenly divides payload). Each X.509 DER payload is parsed structurally (`Certificate → TBSCertificate → subject`) to match an exact Subject RDN `OID 2.5.4.3` (`CN`) value equal to `"Windows UEFI CA 2023"` (supporting `UTF8String`, `PrintableString`, `IA5String`, and `BMPString` — never matching `issuer` CN or raw substrings).
       - If parsing succeeds cleanly and finds the Subject CN → `certificates_present = yes`. If parsing succeeds cleanly without finding it → `certificates_present = no` (provided `firmware_capable == yes`; if `firmware_capable == unknown`, still `no` because `db` was genuinely read). If `db` is absent (`ERROR_ENVVAR_NOT_FOUND`) on `firmware_capable == yes` → `no` (on `unknown` → fall back to registry / `unknown`). If `db` is malformed, truncated, exceeds `256 KiB`, or cannot be read (`ERROR_PRIVILEGE_NOT_HELD`, `ERROR_ACCESS_DENIED`, Win32 error), treat `db` as unreadable (never `no`) and fall back to `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing`:
         - `UEFICA2023Status == Updated` (authoritative per Microsoft) or `WindowsUEFICA2023Capable` in `{1, 2}` → `yes`;
         - else `WindowsUEFICA2023Capable == 0` → `no`;
         - else → `unknown` (with diagnostic `detail`).
     - `servicing_status: SecureBootServicingStatus` (`not_started`, `in_progress`, `updated`, `unknown`, `not_applicable`):
       - Trimmed ASCII case-insensitive `UEFICA2023Status`: `NotStarted` → `not_started`, `InProgress` → `in_progress`, `Updated` → `updated`.
       - On `firmware_capable` in `{no, not_applicable}` with no recognized servicing status → `not_applicable`.
       - On `firmware_capable` in `{yes, unknown}` when `UEFICA2023Status` is absent, unrecognized, or denied → `unknown` (never guessed as `not_started`).
     - `error_code: Option<u32>` carries `UEFICA2023Error` when non-zero (`0` or absent is omitted); `detail` carries any diagnostic note (≤ 256 B).
     - **Consistency invariant:** when `firmware_capable == no` or `firmware_capable == not_applicable`, `certificates_present` must not be `yes`.

---

## 7. Privacy handling

- **IN-12.** *Forbidden data (TM-34, TM-35, Q-11, threat-model.md section 6 item 15).* Inventory collectors **never** collect, transmit or store:
  - BitLocker recovery keys, recovery passwords, external key files, or key protector material;
  - Windows product keys (full, partial or digital product IDs) or ESU MAK key strings (only the public ESU Activation ID UUID and year);
  - TPM owner authorisation secrets or private key material;
  - Wi-Fi passphrases, VPN credentials, proxy credentials, service logon passwords, SAM hashes, LSA secrets, DPAPI blobs, or browser data;
  - user document contents, clipboard contents, process command lines or environment variable values.
  For Windows services (`services.services[*].executable_path`), the collector records the executable path **only** and omits command-line arguments from `ImagePath` so credentials mistakenly passed as service flags are never collected.
  When the boundary is ambiguous, omit only `executable_path`. Keep the service and its other fields (Q-251). Apply the same rule to the service configuration and the registry fallback. Trim the input first. An empty or whitespace-only path, even in quotes, gives no path.
  - A leading double quote requires a closing double quote followed by whitespace or the end of the text. Keep only the enclosed path. An unmatched opening quote or a quote inside an unquoted first word gives no path.
  - Omit a path ending in `\` or `/`. Check the cleaned, trimmed path before shortening it and check again after applying the 512-byte limit at a UTF-8 boundary and trimming the result.
  - For an unquoted path, only the first whitespace-delimited word can be reported. Keep it when it stands alone or the next word starts an argument as defined below. A leading double quote on the next word or an absolute drive path gives a boundary. Ordinary words do not. Even when the first word ends in `.exe`, a later word could be either a positional argument or part of the same unquoted name.
  - Inventory treats a named option as an argument. Its name starts with `-`, `--` or `/` followed by a letter or digit and then zero or more letters, digits, hyphens or underscores. It can have a value after `=` or `:`. Thus `-x` counts as an option, while `-`, `-Copy.exe` and `-Copy\Tool.exe` do not.
  - For a hyphen option, check for a relative directory separator in the attached value, if any, and in later words. Omit the path if one occurs before a slash option, quoted argument or absolute drive path. A quoted or absolute drive value also establishes a boundary inside an option. Neither `=` nor `:` alone resolves ambiguity. Never look for a later executable extension to decide where a path ends.

- **IN-13.** *Handling of personal and endpoint identifiers.* Usernames, SIDs, per-user software entries, hostnames, serial numbers and network addresses are tenant-scoped personal/asset data (`threat-model.md` section 6 item 15):
  - stored strictly in tenant-owned RLS-protected tables (`MT-29`, `MT-31`);
  - readable only by operators holding a role in that tenant (`Action::SeeDevices`);
  - inventory sections (usernames, SIDs, per-user software, serial numbers and network addresses) are omitted from cross-tenant fleet summaries (`GET /api/v1/fleet/devices`, which carries only the device's `hostname` from `devices`, MT-102);
  - never written to server logs, error messages, `Debug` output of assembled sections, audit event details, URLs or pagination cursors (pagination cursors use opaque UUIDs, never usernames, hostnames or package names);
  - never sent to any third party (no telemetry);
  - escaped against spreadsheet formula injection on export (`TM-36`) and rendered strictly as plain text in the console (`TM-26`).

---

## 8. Bounds

- **IN-14.** *Inventory wire and schema bounds (PR-18, TM-10, TM-45).* Every bound below is enforced by `ownrmm-proto` on both encode and decode:

  | Bound | Limit | When passed |
  | --- | --- | --- |
  | Assembled canonical section (`INVENTORY_MAX_SECTION_BYTES`) | 1,048,576 bytes (1 MiB) | `inventory.ack` `rejected` (`size_mismatch` / `invalid_payload`) or frame `invalid` |
  | Raw chunk payload (`INVENTORY_CHUNK_BYTES`) | 1..=32,768 bytes (32 KiB) | `error` `invalid` |
  | Chunks per section (`INVENTORY_MAX_CHUNKS`) | 1..=32 | `error` `invalid` |
  | In-flight multi-chunk assemblies per connection | 1 | `inventory.ack` `rejected` (`assembly_busy`) |
  | In-flight multi-chunk assemblies server-wide | 64 (`Bounds::inventory_assemblies_in_flight`) | `inventory.ack` `rejected` (`assembly_busy`) |
  | Incomplete multi-chunk assembly deadline (from first chunk) | 30,000 ms (30 s) | Partial buffer discarded |
  | Physical disks (`hardware.disks`) | ≤ 64 | `invalid_payload` |
  | Logical volumes (`hardware.volumes`) | ≤ 64 | `invalid_payload` |
  | Capabilities (`os.capabilities`) | ≤ 64 (PR-67) | `invalid_payload` |
  | Network adapters (`network.adapters`) | ≤ 64 | `invalid_payload` |
  | IPv4 / IPv6 addresses per adapter | ≤ 32 each | `invalid_payload` |
  | Gateways / DNS servers per adapter | ≤ 16 each | `invalid_payload` |
  | Installed software packages (`software.packages`) | ≤ 4,096 | `invalid_payload` |
  | Services (`services.services`) | ≤ 2,048 | `invalid_payload` |
  | Local administrators (`accounts.local_administrators`) | ≤ 256 | `invalid_payload` |
  | Signed-in user sessions (`accounts.signed_in_users`) | ≤ 128 | `invalid_payload` |
  | `Observed.detail` / `ReadinessCheck.detail` | ≤ 256 bytes, no NUL | `invalid_payload` |

---

## 9. Compatibility

- **IN-15.** *Feature negotiation and version pairing (PR-122, PR-149).* Inventory travels under the optional protocol v1 feature **`inventory.v1`**, listed in `hello.features` and `welcome.features`. It adds two frame types (`inventory.chunk` and `inventory.ack`) and changes no existing v1 frame byte-for-byte.

  | Agent | Server | Behaviour |
  | --- | --- | --- |
  | announces `inventory.v1` | announces `inventory.v1` | Agent sends `inventory.chunk`; server reassembles and answers `inventory.ack`. |
  | does not | announces `inventory.v1` | Server sends no `inventory.ack` and rejects any unsolicited `inventory.chunk` with `error` `not_allowed` (PR-122). Heartbeats, jobs, policy and updates continue unchanged; API returns `null` for unreported sections. |
  | announces `inventory.v1` | does not | Agent sends no `inventory.chunk` and keeps its local inventory cache without failing the channel. Heartbeats, jobs, policy and updates continue unchanged. |
  | does not | does not | No `inventory.*` frames are sent. |

  `inventory.v1` is independent of `job.start-grant`: every combination of the two features works without interference, and a peer that negotiates neither continues to speak base `ownrmm.agent.v1` unchanged.

  `inventory.daily-services.v1` requires `inventory.v1` on both sides (PR-167). It changes only how the agent sends chunk zero for the eligible reading in IN-9. Without the extension the existing pairing table, frame bytes and delivery rules still apply. An unmarked exact repeat never advances a service monitor.

---

## Independent reading · 2026-12-14 (`P1.6a`)

Done inside the authoring session's run by a reader with a fresh context (Q-87), given `docs/spec/inventory.md`, `docs/spec/protocol.md`, `docs/spec/multi-tenancy.md`, `crates/ownrmm-proto/src/{inventory,channel,api,json,encoding,fuzz,lib}.rs`, `web/src/lib/api/types.ts`, `crates/ownrmm-proto/tests/{inventory,protocol}.rs`, `crates/ownrmm-proto/fuzz/seeds/` and `BUILD.md`, and nine adversarial check areas without the author's reasoning. Every finding below was applied to `inventory.md`, `protocol.md`, `multi-tenancy.md`, `ownrmm-proto` and `web/src/lib/api/types.ts`.

**Holes closed**

- **Single-chunk fast path dropped an active higher- or equal-generation multi-chunk assembly for the same section.** `SectionAssembler::accept_chunk` cleared `self.active` without comparing `chunk.generation` against `active.generation`, allowing a delayed single-chunk upload to overwrite an in-flight higher generation or accept a conflicting `chunk_count == 1` for the same generation. Fixed in `IN-9` step 3 and `inventory.rs`: `<` keeps `active` and returns `stale`, `==` clears `active` and returns `inconsistent_chunk`, `>` clears `active` and finalizes.
- **Enum sort order disagreed with `IN-5`'s UTF-8 byte order.** Six enums used in sort keys derived `Ord` in Rust declaration order rather than ascending UTF-8 wire order. Reordered variants to ascending UTF-8 wire order and added a unit test verifying `Ord` matches wire JSON string order for every sorted enum.
- **Volatile fields inside hashed inventory sections would have churned canonical hashes.** Removed `PhysicalDisk.temperature_c` and `NetworkAdapter.speed_mbps` (volatile drive temperature and Wi-Fi link rate adaptation), and documented that `smart_detail` carries stable status/warning text only (never monotonic counters).
- **Incomplete sort keys allowed two distinct orderings to pass `decode_canonical_section`.** Added total deterministic tie-breakers across all remaining fields in `canonicalize()` and enforced unique `VolumeInfo.mount` and `ServiceInfo.name`, ensuring one unique canonical byte representation per section.
- **Multi-chunk size checks and unvalidated `accept_chunk` inputs.** Tightened `InventoryChunk::validate()` to enforce `data.len() <= total_bytes - (chunk_count - 1)`, added fail-fast running `received_bytes` checks in `ActiveAssembly`, and validated every `InventoryChunk` inside `SectionAssembler::accept_chunk()`.
- **Server-wide 64-assembly cap coordination.** Added `allow_new_assembly: bool` to `SectionAssembler::accept_chunk()` and `SectionAssembler::clear(&mut self)` so `P1.6b` enforces the global 64-slot cap only when allocating a new multi-chunk buffer, without misclassifying `stale`, `unchanged` or single-chunk frames as `assembly_busy`.

**Inconsistencies and precision fixes**

- Fixed wrong rule citations `(IN-11)` → `(IN-12)` in `inventory.md`, tightened `SecureBoot2023Readiness.error_code` to forbid `Some(0)`, tightened `SoftwarePackage` account fields to require `scope == user` (excluding `unknown` as well as `machine`), and tightened `InventoryAck::validate()` to require `accepted_generation == Some(generation)` on `accepted`/`unchanged`.
- Aligned the 30-second multi-chunk timeout wording to "assembly timeout from first chunk" across `inventory.md`, `protocol.md`, `multi-tenancy.md` and `inventory.rs`; added `archived_tenant` to `IN-9`; corrected `IN-13` regarding `FleetDeviceInfo.hostname`; documented the two nullable exceptions (`os.timezone.iana`, `accounts.last_signed_in_user.value.user`) and `None < Some` ordering in `IN-5`; fixed `BiosInfo.release_date_ms` doc comment and `1..=` string minimums in `inventory.md`.
- Implemented custom `Debug` on `CompletedSection` so raw `canonical_bytes` and endpoint PII are never dumped to logs; made `InventorySectionData::canonical_bytes()` auto-canonicalise on a clone while `decode_canonical_section` still strictly rejects unsorted/non-canonical bytes; removed redundant double `json::parse`.
- Clarified `MT-107`–`MT-109`: `device_inventory_history` as immutable per-row history with bounded retention (`UPDATE` revoked, oldest pruned), explicit `MT-12`/`MT-13` columns, `A → B → A` timestamp updates, `Q-50` freshness on unchanged daily refreshes, agent stopping after `unchanged` on chunk 0, and `GET .../inventory/software` cursor behavior and index notes for `P1.6b`.
- Expanded tests in `tests/inventory.rs` and `tests/protocol.rs` to cover every finding above, unknown JSON fields, explicit `null` on omitted `Option` fields, multi-chunk proptests, all `InventoryAckStatus` variants in proptests, and `pr_56` coverage of `inventory_frames()`.

---

## Independent reading · 2026-12-15 (`P1.6e`)

Done inside the `P1.6e` session by a fresh-context reader (`Q-87`), given `docs/spec/inventory.md` (`IN-11`), `crates/ownrmm-proto/src/inventory.rs`, `crates/ownrmm-proto/tests/inventory.rs`, `crates/ownrmm-agent/src/os/windows/{inventory,registry,wmi}.rs`, `inventory_parse.rs` and `BUILD.md`. Every finding below was applied to `IN-11` before implementation:

- **Eliminated process-token privilege mutation and hash-churn risks:** switched UEFI `db` reading from process-token privilege toggling to a thread-scoped impersonation token (`ImpersonateSelf` → `OpenThreadToken` → `AdjustTokenPrivileges` → `RevertToSelf` on drop) so concurrent script spawns never inherit `SeSystemEnvironmentPrivilege`; dropped ticking `GracePeriodRemaining` from ESU WQL; prohibited wall-clock X.509 validity checks and required order-independent ESU reduction and sorted/deduplicated backing disk aggregation (`IN-5`).
- **Hardened UEFI `db` X.509 and `EFI_SIGNATURE_LIST` rules:** required structural DER `Certificate → TBSCertificate → subject` parsing for Subject CN `Windows UEFI CA 2023` (never matching `issuer` CN or raw byte substrings), strict `EFI_SIGNATURE_LIST` bounds with `SignatureSize > 16`, growing `db` buffer up to `256 KiB`, treating malformed/truncated `db` as unreadable (fallback / `unknown`, never `no`), and fixing registry fallback precedence (`UEFICA2023Status == Updated` or `WindowsUEFICA2023Capable in {1, 2}` → `yes`, else `0` → `no`, else `unknown`; absent `UEFICA2023Status` on Secure Boot-capable UEFI → `unknown`).
- **Tightened ESU and Windows 11 edge-case precedence:** checked `0xC004F014` (`SL_E_PRODUCT_KEY_NOT_FOUND`) before `ProductKeyChannel`; failed closed to `unknown` on unreadable/out-of-range `LicenseStatus` on a matched ESU row; expanded LTSC `EditionID` matching (`EnterpriseSN`, `EnterpriseSEval`, `EnterpriseSNEval`, `IoTEnterpriseSK`, `IoTEnterpriseSEval`); clarified `activation_id` as `Option<Id>` on the wire (always populated by the Windows collector on matched rows); scoped x86 `family`/`model` requirements away from Qualcomm ARM64 (`REG_QWORD` `CP 4030`); fixed `fail`-over-`unknown` precedence across all five Windows 11 checks, `i7-7820HQ` + system-model matching, missing OS metadata fallback, and exact-64-GiB disk-extent fallback (`volume >= 64 GiB` → `pass`, `< 64 GiB` when extent lookup failed → `unknown`).

## Independent reading · 2026-12-26 (`P1.6d`, Q-251)

The second reading of IN-12 (Q-87) covered both sources of service configuration and the separate local program lookup (PR-311). It clarified trimming and blank quoted paths, identified both ambiguous expectations in the existing test and called for comparing the canonical service record with a record whose path is absent. The local lookup keeps its own rules.

A further independent reading (Q-87) found that an executable suffix did not settle whether the next word was an argument. The revised rule omits such prefixes and retains the same names alone or with a clearly delimited argument. It distinguishes named options from dash separators and directory components, and checks for a trailing separator even after shortening the path. These conventions describe inventory reporting only.

The next reading (Q-87) showed that trimming a shortened path could leave only a directory. It also confirmed that an attached value can contain the same ambiguous relative path as a separate word. The rule now checks both forms before accepting a later delimiter.

### Independent reading · 2026-12-27 (`P1.6f`, `P2.6c`, Q-87)

The reader found that a lost acknowledgment after a changed reading could turn the next collection into a second observation in one daily pass. IN-9 now saves the first live reading time across restarts, requires the pass’s own collections and acknowledgments, and binds late replies to the original upload. IN-10 covers offline and interrupted reads even when their generation changes.
