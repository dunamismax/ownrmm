# Alerting and Incident Tracking

Numbered rules for OwnRMM's incident state machine, built-in monitors, site-level device-offline grouping, stable event identifiers, concurrency semantics, and operator alert API (`P2.6c`, `D-20`, `TM-21`, `TM-34`, `TM-37`, `TM-38`, `PR-59`, `PR-110`, `PR-149`, `MT-23`, `MT-84`, `MT-95`, `DF-41`, `DF-56`, `Q-50`).

**Status:** written 2026-12-21 for `P2.6c` (foundation Track `P, D`), extended 2026-12-21 for `P2.6d` (`AL-22` to `AL-30`, outbound delivery constraints and bounded delivery worker), each reviewed independently (`Q-87`) before coding. Paired with [multi-tenancy.md](multi-tenancy.md#incident-tracking-and-alerts--2026-12-21-p26c) (`MT-130` to `MT-137`), [defender-baseline.md](defender-baseline.md) (`DF-14`, `DF-34`, `DF-41`, `DF-43`, `DF-49`, `DF-56`, `DF-59`, `DF-62`, `DF-65`), [inventory.md](inventory.md) (`IN-1`, `IN-11`, `IN-13`), and [protocol.md](protocol.md) (`PR-51`, `PR-59`, `PR-60`, `PR-160`, `PR-173`).

**How to read it.** Every rule has an identifier (`AL-1`, `AL-2`, ...). An identifier never changes and is never reused: a new rule takes the next free number wherever it is placed, and a withdrawn rule keeps its number with the word *withdrawn*. A test that proves a rule names it.

---

## 1. Entities and Separation of Concerns

- **AL-1.** *Monitor state, incident, and immutable event log.* Incident tracking separates three tenant-owned concepts:
  1. **Monitor state (`app.monitor_states`)**: one row per monitored subject `(tenant_id, dedup_key)` holding the continuous evaluation state machine across restarts (`phase`, debounce/recovery counters and timestamps, sliding flap history, replay watermark `last_observed_at` / `last_observation_key`, active `alert_id`, most recent resolved `last_resolved_alert_id` / `last_resolved_at` / `last_resolved_reason`, and monotonic `incident_epoch`).
  2. **Incident (`app.alerts`)**: one row per incident lifecycle, deduplicated by `UNIQUE (tenant_id, dedup_key) WHERE state <> 'resolved'`. An incident carries lifecycle `state` (`open`, `acknowledged`, `resolved`), orthogonal `flapping` suppression (`flapping = true` while `state <> 'resolved'`), `observation_stale` staleness visibility (`Q-50`), `reopen_count`, `site_id`, `device_id`, bounded canonical `detail`, `last_event_seq`, `last_event_id`, `delivery_watermark_seq`, `version`, and notification scheduling (`notify_due_at`, `lease_until`).
  3. **Incident event (`app.alert_events`)**: an immutable, append-only row per state transition (`opened`, `reopened`, `acknowledged`, `flapping_suppressed`, `flap_cleared`, `authority_changed`, `recovered`, `resolved`, `stale_marked`, `stale_cleared`, `site_group_updated`), ordered per incident by strictly sequential `seq` (`1..=9007199254740991`, `UNIQUE (tenant_id, alert_id, seq)`). Outbound delivery (`P2.6d`, `P2.6e`) reads persisted `alert_events` with `seq > delivery_watermark_seq AND notify_eligible = true` and never invents an `event_id` on send.

- **AL-2.** *Untrusted endpoint text and secret hygiene (`TM-26`, `TM-34`, `TM-37`, `PR-66`, `PR-144`, `IN-13`).* Every string derived from an endpoint (hostname, mount path, service name, local administrator name/SID, exclusion value, event log provider/message excerpt) is untrusted data. Titles and detail objects are bounded, valid UTF-8 with no NUL (`\0`), rendered strictly as plain text in the console, escaped for every outbound channel (`P2.6e`), and never written into server logs, error messages, URLs, or pagination cursors. No credential, token, backup passphrase, or secret script parameter ever enters an alert `title`, `detail`, or `dedup_key`.

- **AL-3.** *Bounded deterministic `dedup_key` construction.* Every `dedup_key` is 1..=256 bytes of ASCII. When a key includes an endpoint-supplied discriminator (a disk mount point, service name, or event log rule identifier), the discriminator is encoded as `alert_dedup_hash(canonical_discriminator)` — the first 16 bytes (32 lowercase hex characters) of `SHA-256("ownrmm.v1.alert_key\0" || utf8_bytes)` — so arbitrary untrusted strings up to their field limit never overflow `dedup_key` or collide across delimiters. The raw bounded discriminator is stored in `detail` for display only.

- **AL-4.** *Deterministic, restart-stable Incident IDs and Event IDs (`P2.6c`, `P2.6e`).*
  1. **Incident ID (`alert_incident_id(tenant_id, dedup_key, incident_epoch)`):** for monitor-managed incidents, the incident UUID is the first 16 bytes of:
     `SHA-256("ownrmm.v1.alert_incident\0" || tenant_id_16B || (dedup_key_len_u32_be) || dedup_key_utf8 || incident_epoch_u64_be)`
     where `incident_epoch` (`1..=9007199254740991`) increments by 1 only when a **new** incident opens (never on deduplicated updates or in-place reopens). Because `tenant_id` is in the preimage, two tenants experiencing the exact same outage at the exact same millisecond always receive distinct `incident_id`s (`P2.6e`).
  2. **Event ID (`alert_event_id(tenant_id, alert_id, seq)`):** for every `app.alert_events` row (both monitor-managed and direct alerts such as `duplicate_identity`, `policy_compile_limit`, `device_journal_full`, and `job_secret_unreadable`), `id` is the first 16 bytes of:
     `SHA-256("ownrmm.v1.alert_event\0" || tenant_id_16B || alert_id_16B || seq_u64_be)`
     where `seq` (`1..=9007199254740991`) is the incident's strictly monotonic event sequence (`last_event_seq + 1`).
  3. **Replay stability across restarts:**
     - Replaying an already-applied observation (matching non-empty `last_observation_key`, or `observed_at_ms < last_observed_at_ms`, or `observed_at_ms == last_observed_at_ms` when `observation_key` is empty) is an idempotent no-op: zero rows inserted into `alert_events`, zero `occurrences` bump, and the existing `alert_id` and `last_event_id` are returned unchanged.
     - Replaying outbound delivery after a crash or restart reads the persisted `app.alert_events` row and transmits the exact same `(tenant_id, alert_id, event_id, seq, state_after)`.
     - Running the pure state machine (`ownrmm_policy::monitor`) twice on the same ordered fixture produces bit-for-bit identical `incident_id`s and `event_id`s.

---

## 2. Incident State Machine (`AL-5` to `AL-9`)

- **AL-5.** *Monitor phases and incident states.*
  - A `monitor_states` row occupies one of four phases:
    - `healthy`: no active incident and zero pending failing samples (`alert_id IS NULL`, `consecutive_fail = 0`, `first_fail_at IS NULL`, `consecutive_ok = 0`, `first_ok_at IS NULL`, `flapping = false`, `stale_due_at IS NULL`).
    - `debouncing`: failing observations received, below the debounce threshold (`alert_id IS NULL`, `consecutive_fail >= 1`, `first_fail_at IS NOT NULL`, `consecutive_ok = 0`, `first_ok_at IS NULL`, `flapping = false`). No new incident opens and no notification is scheduled while `debouncing`.
    - `open`: an active incident exists (`alert_id IS NOT NULL`, referencing an `app.alerts` row with `state IN ('open', 'acknowledged')`, `consecutive_fail = 0`, `first_fail_at IS NULL`, `consecutive_ok = 0`, `first_ok_at IS NULL`).
    - `recovering`: an active incident exists (`alert_id IS NOT NULL`, `flapping = false`) and healthy observations have started arriving, below the recovery threshold (`consecutive_ok >= 1`, `first_ok_at IS NOT NULL`, `consecutive_fail = 0`, `first_fail_at IS NULL`).
  - An `app.alerts` row occupies lifecycle `state IN ('open', 'acknowledged', 'resolved')`, with:
    - `flapping: bool` (never `true` when `state = 'resolved'`), representing the **flapping/suppressed** state when `true`. An operator may still acknowledge a flapping incident (`state = 'acknowledged', flapping = true`); acknowledging preserves flap suppression without losing acknowledgement history.
    - `observation_stale: bool` (never `true` when `state = 'resolved'`), indicating that fresh observations have stopped arriving past `stale_after_ms` (`Q-50`) without falsely resolving the incident.
    - `version` (`1..=9007199254740991`), incremented by 1 on every lifecycle/event transition (opening, reopening, acknowledging, flapping suppression/clear, authority change, recovery/resolution, stale mark/clear, site group membership update) and **not** on identical deduplicated occurrence bumps.
  - Derived operator-facing status (`AlertEffectiveStatus`) for UI/API filtering and display:
    - `resolved` when `state = 'resolved'`
    - `suppressed` when `state <> 'resolved'` and `flapping = true` (paired with `state` so `acknowledged + flapping` remains distinguishable)
    - `acknowledged` when `state = 'acknowledged'` and `flapping = false`
    - `open` when `state = 'open'` and `flapping = false`

- **AL-6.** *Exact threshold, debounce, recovery, and reopen rules.* Every timing comparison is pure integer millisecond arithmetic with server wall clock `now_ms` passed in (no system clock, no floats). Config validation requires `debounce_samples in 1..=60`, `debounce_ms <= 604_800_000`, `recovery_samples in 1..=60`, `recovery_ms <= 604_800_000`, `reopen_window_ms <= 604_800_000`, `flap_window_ms in 60_000..=604_800_000`, `flap_enter_transitions in 2..=32`, `flap_clear_ms in 60_000..=604_800_000`, and `stale_after_ms in 60_000..=604_800_000`.
  1. **Observation validation & staleness (`Q-50`, `DF-65`):**
     - `observed_at_ms > now_ms.saturating_add(300_000)` (more than 5 minutes ahead of `now_ms`; `+300,000` allowed, `+300,001` rejected) → ignored as stale (`EvalOutcome::IgnoredStale`).
     - `observed_at_ms <= now_ms` and `now_ms - observed_at_ms >= stale_after_ms` (stale at exact equality) → ignored as stale (`EvalOutcome::IgnoredStale`). A stale observation **never** resolves an active incident, **never** advances recovery debounce, and **never** advances failure debounce.
     - Replay / out-of-order check: if `observation_key` is non-empty and equals `last_observation_key`, **or** `observed_at_ms < last_observed_at_ms`, **or** (`observation_key` is empty and `observed_at_ms == last_observed_at_ms`) → ignored (`EvalOutcome::DuplicateOrOutOfOrder`).
     - A `MonitorEval::NoOpinion` verdict (e.g., `Unavailable`, `AccessDenied`, `Partial`, `NotAuditable`, `DF-55` corrupt-cache empty report) never mutates incident state, never resolves an active incident, and never clears `observation_stale`.
     - If `last_observed_at_ms` is present and `observed_at_ms.saturating_sub(last_observed_at_ms) >= stale_after_ms`:
       - If currently `debouncing`: stale partial debounce resets (`consecutive_fail = 0, first_fail_at = None, phase = healthy`) **before** counting the new observation, so two isolated failures separated by a stale gap cannot combine to trip debounce.
       - If currently `recovering`: stale partial recovery resets (`consecutive_ok = 0, first_ok_at = None, phase = open`) before counting the new observation.
       - If currently `flapping == true`: reset `flap_stable_since = now_ms` so unobserved silence during a stale gap can never satisfy `flap_clear_ms` (`Q-50`).
     - If `observation_stale == true` on an active incident and a fresh non-`NoOpinion` observation arrives: clear `observation_stale = false` (`observation_stale_at = NULL`), reset `flap_stable_since = now_ms` if `flapping == true`, emit `stale_cleared` (`notify_eligible = false`), and continue evaluating the fresh observation.
     - Every accepted non-`NoOpinion` observation updates `last_observed_at = observed_at_ms`, `last_observation_key = observation_key`, `last_sample_failing = sample_failing`, and sets `stale_due_at = min(now_ms, observed_at_ms).saturating_add(stale_after_ms)` iff `phase <> 'healthy'` (and `NULL` whenever `phase == 'healthy'`).
  2. **Failure debounce (opening or reopening):**
     - On a failing observation when `phase IN (healthy, debouncing)`:
       - If `phase == healthy` (or reset by stale gap): `consecutive_fail = 1`, `first_fail_at = observed_at_ms`, `phase = debouncing`.
       - Else: `consecutive_fail = consecutive_fail.saturating_add(1)`.
       - Debounce is satisfied iff **`consecutive_fail >= debounce_samples` AND `observed_at_ms.saturating_sub(first_fail_at) >= debounce_ms`** (exact equality triggers; one sample or one millisecond below stays `debouncing`).
       - When debounce is satisfied, `consecutive_fail` resets to `0` and `first_fail_at` resets to `None` as the state transitions to `phase = open`.
       - If a healthy observation arrives while `debouncing`: returns immediately to `healthy` (`consecutive_fail = 0, first_fail_at = None, stale_due_at = None`), zero incident opened and zero events written.
     - On a failing observation when `phase IN (open, recovering)`:
       - Any partial recovery (`recovering`) cancels back to `open` (`consecutive_ok = 0, first_ok_at = None`).
       - The active incident's `occurrences` saturates at `i32::MAX`, `last_seen_at = now_ms`, `detail` and `severity` update, and no duplicate `opened` event is emitted.
  3. **Reopen vs. new incident (`reopen_window_ms`):**
     - When failure debounce is satisfied, if `last_resolved_alert_id IS NOT NULL`, `last_resolved_at IS NOT NULL`, `last_resolved_reason` is NOT in `('device_revoked', 'tenant_archived')`, and **`now_ms.saturating_sub(last_resolved_at) <= reopen_window_ms`** (inclusive at exact equality; `reopen_window_ms + 1` opens a new incident):
       - **Reopen** `last_resolved_alert_id` in place (`state`: `resolved -> open`, `resolved_at = NULL`, `resolved_reason = NULL`, `acknowledged_by = NULL`, `acknowledged_at = NULL`, `acknowledged_note = NULL`, `reopen_count += 1`, `last_reopened_at = now_ms`, `occurrences += 1`, `last_seen_at = now_ms`, `notify_due_at = coalesce(notify_due_at, now_ms)`).
       - Clear `last_resolved_alert_id = NULL`, `last_resolved_at = NULL`, `last_resolved_reason = NULL` on `monitor_states` so the active incident is never simultaneously recorded as last-resolved.
       - Same `incident_id` (`incident_epoch` unchanged); appends `reopened` event at `seq = last_event_seq + 1`.
     - Otherwise:
       - Increment `incident_epoch += 1`, derive new `incident_id = alert_incident_id(tenant_id, dedup_key, incident_epoch)`, insert new `app.alerts` row (`state = 'open'`, `occurrences = 1`, `opened_at = now_ms`, `notify_due_at = now_ms`), append `opened` event at `seq = 1`.
  4. **Recovery debounce:**
     - On a healthy observation when `phase IN (open, recovering)` and `flapping == false`:
       - If `phase == open` (or reset by stale gap): `consecutive_ok = 1`, `first_ok_at = observed_at_ms`, `phase = recovering`.
       - Else: `consecutive_ok = consecutive_ok.saturating_add(1)`.
       - Recovery is satisfied iff **`consecutive_ok >= recovery_samples` AND `observed_at_ms.saturating_sub(first_ok_at) >= recovery_ms`** (exact equality triggers; one sample or one millisecond below stays `recovering`).
       - When recovery is satisfied (and does not trip flap entry under `AL-7`): clear `consecutive_ok = 0, first_ok_at = None`, transition incident `open|acknowledged -> resolved` (`resolved_at = now_ms`, `resolved_reason = 'recovered'`, `observation_stale = false`, `observation_stale_at = NULL`, preserving any `acknowledged_by`/`acknowledged_at`/`acknowledged_note`), transition `monitor_states` to `healthy` (`alert_id = NULL`, `stale_due_at = NULL`, `last_resolved_alert_id = alert_id`, `last_resolved_at = now_ms`, `last_resolved_reason = 'recovered'`), append `recovered` event (`notify_eligible = true`), and set `notify_due_at = coalesce(notify_due_at, now_ms)`.

- **AL-7.** *Flapping detection, suppression, and clearing.*
  1. Every completed transition (`opened`, `reopened`, or recovery eligibility) records its server timestamp `now_ms` into `flap_transitions_ms` after pruning entries strictly older than `now_ms.saturating_sub(flap_window_ms)` (boundary: entry at `now_ms - flap_window_ms` is **retained**; `now_ms - flap_window_ms - 1` is pruned; list bounded to newest 32 timestamps).
  2. **Entering flapping:** if `flapping == false` and `flap_transitions_ms.len() >= flap_enter_transitions` (exact boundary: `flap_enter_transitions - 1` does not flap; `flap_enter_transitions` enters flapping):
     - Set `flapping = true`, `flapping_since = now_ms`, `flap_stable_since = now_ms`.
     - If triggered during a recovery transition: **suppress the resolution** — clear `consecutive_ok = 0, first_ok_at = None`, keep the incident active (`state` unchanged, `flapping = true`, `phase = open`), set `notify_due_at = coalesce(notify_due_at, now_ms)`, and emit **one** `flapping_suppressed` event (`flapping = true, suppressed = true, notify_eligible = true`) so operators receive one notice that notifications are suppressed while flapping.
     - If triggered during a `reopened` (or `opened`) transition: open/reopen the incident with `flapping = true`, `flapping_since = now_ms`, `notify_due_at = coalesce(notify_due_at, now_ms)`, emit `reopened`/`opened` (`flapping = true, suppressed = true, notify_eligible = false`) followed immediately by `flapping_suppressed` (`flapping = true, suppressed = true, notify_eligible = true`) at the next `seq`.
  3. **While flapping (`flapping == true`):**
     - Whenever a fresh observation changes raw polarity (`sample_failing != last_sample_failing`), reset `flap_stable_since = now_ms`.
     - Failing observations update `last_seen_at`, `occurrences` (saturating at `i32::MAX`), and `detail` without emitting events or scheduling notifications.
     - Healthy observations do **not** resolve the incident and emit no events until stability holds.
  4. **Clearing flapping (`flap_clear_ms`):**
     - On any fresh observation while `flapping == true` (after any `AL-6.1` stale-gap reset of `flap_stable_since`) whose polarity equals `last_sample_failing` and **`now_ms.saturating_sub(flap_stable_since) >= flap_clear_ms`** (exact equality clears; `flap_clear_ms - 1` stays flapping):
       - Clear `flapping = false`, `flapping_since = NULL`, `flap_stable_since = NULL`, and **empty `flap_transitions_ms`** (`clear()`, so prior window transitions do not immediately re-trip flapping on the next single episode).
       - If the stable polarity is **healthy** (`sample_failing == false`): emit `flap_cleared` (`flapping = false, suppressed = false, notify_eligible = false`) at `seq`, immediately followed by `recovered` (`state_after = 'resolved', notify_eligible = true`, without appending to `flap_transitions_ms`) at `seq + 1`, resolving the incident (`resolved_reason = 'recovered'`, `notify_due_at = coalesce(notify_due_at, now_ms)`) with one clean recovery notification.
       - If the stable polarity is **failing** (`sample_failing == true`): emit `flap_cleared` (`flapping = false, suppressed = false, notify_eligible = true`) at `seq`, setting `notify_due_at = coalesce(notify_due_at, now_ms)`, keeping the incident `open` (or `acknowledged`) and resuming normal alerting.

- **AL-8.** *Stale expiry sweep (`expire_stale`).* `monitor_states.stale_due_at` is `NULL` whenever `phase == 'healthy'` or `observation_stale == true`. When `stale_due_at IS NOT NULL` and `now_ms >= stale_due_at`:
  1. If `phase == debouncing`: reset to `healthy` (`consecutive_fail = 0`, `first_fail_at = NULL`, `stale_due_at = NULL`). No incident opens.
  2. If `phase IN (open, recovering)`:
     - Reset any partial recovery (`phase = open`, `consecutive_ok = 0`, `first_ok_at = NULL`).
     - If `observation_stale == false`: mark the active incident `observation_stale = true`, `observation_stale_at = now_ms`, clear `stale_due_at = NULL`, and append `stale_marked` (`notify_eligible = false`). **Never** resolve a failing incident simply because the device stopped reporting (`Q-50`).
     - *Exception — event-log quiet window (`event_log_match`, `AL-12`):* an `event_log_match` incident resolves with `resolved_reason = 'stale_quiet_window'` **only** when the device has delivered fresh event-log checkpoints (`observed_at_ms` within `stale_after_ms`) showing `0` matching events for `>= quiet_recovery_ms`. If checkpoints themselves stop arriving, `stale_marked` applies instead (fail closed).

- **AL-9.** *Acknowledgement and ack-vs-recovery concurrency (`MT-95`, `MT-131`).*
  1. An operator with `Action::AcknowledgeAlert` (`super_admin`, `tenant_admin`, `technician`; never `auditor`) acknowledges an incident by `alert_id` in one tenant-scoped transaction locking `Place::Alert` (`FOR NO KEY UPDATE`, `MT-95`):
     - If `note` is provided, it must be `1..=512` valid UTF-8 bytes with no NUL or disallowed control characters (`\t` and `\n` allowed; empty string `Some("")` is rejected with `400 bad_request`).
     - If `state == 'open'`: transitions `open -> acknowledged`, sets `acknowledged_by = actor`, `acknowledged_at = now_ms`, `acknowledged_note = note`, bumps `last_event_seq` / `last_event_id` / `version`, appends `acknowledged` (`actor_kind = 'operator'`, `notify_eligible = false`), and appends `alert.acknowledge` to `app.audit_events` (`detail: { "alert_id", "event_id", "event_seq", "has_note", "kind" }`) in the same transaction (`MT-46`, `MT-72`). Returns `Acknowledged` (`200 OK`).
     - If `state == 'resolved'`: writes **nothing** (no state change, no `alert_events` row, no `audit_events` row) and returns `AlreadyResolved` (`409 Conflict`, code `alert_already_resolved`).
     - If `state == 'acknowledged'`: writes **nothing** and returns `AlreadyAcknowledged` (`409 Conflict`, code `alert_already_acknowledged`).
     - If missing or belonging to another tenant: returns `NotFound` (`404 Not Found`, `MT-65`).
  2. **Race serialization (`MT-131`):** Both acknowledgement and monitor recovery lock the `app.alerts` row exclusively with `FOR NO KEY UPDATE` (`Place::Alert`).
     - If acknowledgement commits first, recovery observes `state = 'acknowledged'`, resolves the incident cleanly (`acknowledged -> resolved`), preserves `acknowledged_by`/`acknowledged_at`/`acknowledged_note`, and assigns strictly monotonic `seq` (`opened: 1 -> acknowledged: 2 -> recovered: 3`).
     - If recovery commits first, acknowledgement observes `state = 'resolved'`, leaves the resolved incident untouched, writes zero audit/event rows, and returns `AlreadyResolved` (`409`).
     - Neither interleaving can deadlock, resurrect a resolved incident, skip an event `seq`, or lose an audit record.

---

## 3. Built-In Monitors and Pinned Thresholds (`AL-10` to `AL-18`)

Every monitor below is evaluated by a pure, deterministic function in `ownrmm_policy::monitor` with no I/O and no clock. Each threshold is tested at its exact boundary and one sample on either side (`P2.6c`).

- **AL-10.** *Disk space (`kind = "disk_space"`).*
  - **Source:** `heartbeat.disks` (`PR-60`: `mount`, `total_kib`, `free_kib`). Entries with empty `mount` or `total_kib == 0` are ignored. Duplicate `mount` entries in one heartbeat collapse to the entry with the lowest free ratio (`free_kib / total_kib`); `free_kib` is clamped to `free_kib.min(total_kib)` before computing thresholds and `detail`.
  - **Dedup key:** `disk_space:<device_id>:<alert_dedup_hash(mount)>`.
  - **Exact integer threshold (no floats):** Config requires `critical_free_permille <= warning_free_permille <= 1000`.
    - `warning`: `u128::from(free_kib) * 1000 <= u128::from(total_kib) * u128::from(warning_free_permille)` (default `warning_free_permille = 100`, i.e. `<= 10.0%` free).
    - `critical`: `u128::from(free_kib) * 1000 <= u128::from(total_kib) * u128::from(critical_free_permille)` (default `critical_free_permille = 50`, i.e. `<= 5.0%` free).
    - Boundary proof (`total_kib = 100_000`): `free_kib = 10_001` → healthy; `10_000` → warning; `9_999` → warning; `5_001` → warning; `5_000` → critical; `4_999` → critical.
    - While open, severity updates (`warning -> critical` or `critical -> warning`) update `alerts.severity` and `detail` without resetting debounce or emitting a duplicate `opened` event.
  - **Pinned state-machine defaults:** `debounce_samples = 3`, `debounce_ms = 120_000` (2 min), `recovery_samples = 2`, `recovery_ms = 60_000` (1 min), `reopen_window_ms = 1_800_000` (30 min), `flap_window_ms = 1_800_000` (30 min), `flap_enter_transitions = 4`, `flap_clear_ms = 900_000` (15 min), `stale_after_ms = 132_000` (`DF-65`).

- **AL-11.** *Service state (`kind = "service_state"`).*
  - **Source:** `inventory` section `services` (`ServicesInventory.services`, `IN-1`). Only evaluated when `services` has `ObservationStatus::Ok`; `Partial`, `NotApplicable`, `Unavailable`, and `AccessDenied` yield `MonitorEval::NoOpinion` (never falsely alerts or recovers).
  - **Dedup key:** `service_state:<device_id>:<alert_dedup_hash(service_name_ascii_lower)>`. If multiple entries collide after ASCII lowercasing, any non-`Running` state wins (fail-closed).
  - **Exact threshold:** For each watched service rule (`service_name`, `require_present: bool`, expected state `ServiceState::Running`):
    - Present with `state == Running` → healthy.
    - Present with `state != Running` (`Stopped`, `Paused`, `StartPending`, `StopPending`, `Unknown`) → failing (`severity = high`).
    - Absent: failing (`severity = high`) if `require_present == true`; `NoOpinion` if `require_present == false`.
  - **Pinned defaults:** `debounce_samples = 2`, `debounce_ms = 0`, `recovery_samples = 2`, `recovery_ms = 0`, `reopen_window_ms = 1_800_000` (30 min), `flap_window_ms = 3_600_000` (60 min), `flap_enter_transitions = 4`, `flap_clear_ms = 1_800_000` (30 min), `stale_after_ms = 190_080_000` (`2 × 1.1 × 24 h` inventory full refresh, `Q-50`).

- **AL-12.** *Event log matches (`kind = "event_log_match"`).*
  - **Source:** Bounded event log match observations delivered by the agent via feature `event-log.v1` (`event_log.report`, `PR-178` to `PR-181`, zero raw event message text on the wire per `AL-2`). Only `time_source == "server_estimate"` reports and `ObservationStatus::Ok` observations matching the server's configured rule `(rule_key, channel, match_window_ms)` evaluate; all other statuses/mismatches yield `MonitorEval::NoOpinion`.
  - **Dedup key:** `event_log_match:<device_id>:<alert_dedup_hash(rule_key)>`.
  - **Exact threshold:** Given a rule (`rule_key`, `channel`, `event_ids`, optional `providers`, `min_level`, `min_matches` in `1..=1_000`, `match_window_ms` in `1..=604_800_000`, `quiet_recovery_ms <= 604_800_000`, `severity`):
    - Match count inside `[observed_at_ms - match_window_ms, observed_at_ms]` is **`>= min_matches`** (exact `min_matches` triggers; `min_matches - 1` does not open; `min_matches + 1` triggers).
    - **Sub-threshold matches (`0 < match_count < min_matches`):** resets any partial failure debounce (`debouncing -> healthy`), resets any partial quiet-window recovery (`consecutive_ok = 0, first_ok_at = None, phase = open`) without opening a new alert or bumping `occurrences`, and while `flapping == true` resets `flap_stable_since = now_ms` and clears `last_sample_failing = NULL` so ongoing sub-threshold events break both failing-stability and healthy-stability streaks.
    - **Quiet-window recovery (`AL-8`):** while an incident is active and fresh checkpoints report **`match_count == 0`** continuously for `>= quiet_recovery_ms` (default `900_000` ms = 15 min) with `observed_at_ms` fresh within `stale_after_ms`, the incident resolves with `event_kind = 'resolved'`, `resolved_reason = 'stale_quiet_window'`, and `notify_eligible = true`. If checkpoints themselves stop arriving, `stale_marked` applies instead.
  - **Pinned defaults:** `min_matches = 1`, `match_window_ms = 900_000` (15 min), `quiet_recovery_ms = 900_000` (15 min), `debounce_samples = 1`, `debounce_ms = 0`, `recovery_samples = 1`, `recovery_ms = 900_000`, `reopen_window_ms = 1_800_000` (30 min), `flap_window_ms = 3_600_000` (60 min), `flap_enter_transitions = 4`, `flap_clear_ms = 1_800_000` (30 min), `stale_after_ms = 660_000` (`2 × 1.1 × 5 min` poll cadence).

- **AL-13.** *Unexpected local administrator (`kind = "unexpected_local_admin"`, `D-20`).*
  - **Source:** `inventory` section `accounts` (`AccountsInventory.local_administrators`, `IN-1`). Only evaluated when `ObservationStatus::Ok`; `Partial`, `NotApplicable`, `Unavailable`, and `AccessDenied` yield `MonitorEval::NoOpinion`.
  - **Dedup key:** `unexpected_local_admin:<device_id>` (bounded to 1 active incident per device; `detail` carries `total_unexpected_count` and at most 64 sorted unexpected principals with `name`, `sid`, `principal_type`, `source`).
  - **Exact threshold:** Each `LocalAdmin` is allowed iff:
    1. its `sid` is a canonical Windows domain/machine SID matching `S-1-5-21-<u32>-<u32>-<u32>-500` (built-in Administrator, when `allow_builtin_administrator = true`, default `true`) or `S-1-5-21-<u32>-<u32>-<u32>-512` (Domain Admins, when `allow_domain_admins = true`, default `true`), parsed strictly as ASCII decimal `u32` sub-authorities (never naive suffix matching); **or**
    2. its `sid` matches an allowlisted SID (ASCII case-insensitive); **or**
    3. its `(source, name.to_ascii_lowercase())` matches an allowlisted `(source, name)` entry.
    - `unexpected_count == 0` → healthy.
    - `unexpected_count >= 1` (exact `1` triggers; `0` healthy; `2` stays open with updated member list) → failing (`severity = high`).
  - **Pinned defaults:** `debounce_samples = 1`, `debounce_ms = 0` (immediate security alert), `recovery_samples = 1`, `recovery_ms = 0`, `reopen_window_ms = 1_800_000` (30 min), `flap_window_ms = 3_600_000` (60 min), `flap_enter_transitions = 4`, `flap_clear_ms = 1_800_000` (30 min), `stale_after_ms = 190_080_000`.

- **AL-14.** *Defender findings (`DF-14`, `DF-34`, `DF-41`, `DF-43`, `DF-49`, `DF-56`, `DF-59`, `DF-62`, `TM-21`).*
  All Defender monitors consume `policy.report` (`family = "defender"`, `PR-173`) and use `stale_after_ms = drift_interval_minutes * 132_000` (`DF-65`, `15 m -> 33 m`, `30 m -> 66 m`, `60 m -> 132 m`).
  1. **Signature age (`kind = "defender_signature_age"`, `DF-14`):**
     - Dedup key: `defender_signature_age:<device_id>`.
     - Server derives `active_or_passive_duration_ms` deterministically without extra wire fields by persisting `active_or_passive_since_ms` in `monitor_states.last_detail` (initialized to `min(observed_at_ms, boot_time_ms)` when `os.boot_time_ms` is known and Defender is active/passive on first report, else `observed_at_ms` on `Off -> Active/Passive` transition, cleared when `Off`).
     - Delegates directly to `ownrmm_policy::diff::signature_age_alert_due(age, max_age_hours, running_mode, active_or_passive_duration_ms)`:
       - `running_mode == Off` → healthy / not applicable.
       - `active_or_passive_duration_ms < 14_400_000` (4 h grace; `14_399_999` → healthy, `14_400_000` → evaluated).
       - `SignatureAge::NeverUpdated` → failing (`high`).
       - `SignatureAge::Hours(h)`: failing iff **`h > max_age_hours`** (default `max_age_hours = 48`: `48` → healthy, `49` → failing (`high`), `47` → healthy).
       - `signature_age_hours == None && !signature_never_updated` → `NoOpinion` (unknown, does not falsely clear).
     - Pinned defaults: `debounce_samples = 1`, `debounce_ms = 0`, `recovery_samples = 1`, `recovery_ms = 0`, `reopen_window_ms = 3_600_000`, `flap_window_ms = 7_200_000`, `flap_enter_transitions = 4`, `flap_clear_ms = 3_600_000`.
  2. **Unauthorized exclusions (`kind = "defender_unauthorized_exclusion"`, `TM-21`, `DF-34`, `DF-59`, `DF-62`):**
     - Evaluated per `ExclusionKind` (`path`, `extension`, `process`, `ip_address`, `asr_path`):
     - Dedup key: `defender_unauthorized_exclusion:<device_id>:<exclusion_kind>` (`DF-62`: at most one alert per `(device, kind)` in a cycle, even if the machine has 5,000 unlisted entries).
     - **Fail-closed auditability precondition (`DF-36`, `DF-46`, `DF-55`):** yields `NoOpinion` (never falsely resolving an open alert!) unless `policy_sha256.is_some()`, `!settings.is_empty()`, `defender.running_mode == Normal`, and the corresponding exclusion setting (`exclusion_paths`, `exclusion_extensions`, `exclusion_processes`, `exclusion_ip_addresses`, or `asr_exclusions`) is present in an auditable state (`Compliant`, `Repaired`, `Drift`, `ManagedElsewhere`, or `NotEnforced` with `observation_only` — never `NotAuditable`, `Error`, `DefenderOff`, or absent).
     - Exact threshold when auditable: `bucket.total_count >= 1` (`0` / absent → healthy; `1` → failing (`high`); `2+` → failing (`high`), updating `detail` with `total_count` and up to 64 sampled `{ value, owner }` entries).
     - Pinned defaults: `debounce_samples = 1`, `debounce_ms = 0`, `recovery_samples = 1`, `recovery_ms = 0`, `reopen_window_ms = 3_600_000`, `flap_window_ms = 7_200_000`, `flap_enter_transitions = 4`, `flap_clear_ms = 3_600_000`.
  3. **Managed elsewhere / authority change (`kind = "defender_managed_elsewhere"`, `DF-41`, `DF-39`, `DF-56`):**
     - Dedup key: `defender_managed_elsewhere:<device_id>`.
     - Yields `NoOpinion` when `policy_sha256.is_none() || settings.is_empty()` (`DF-55` corrupt/empty cache never falsely clears an open alert).
     - Collects every setting in `ComplianceState::ManagedElsewhere { owner }` into a canonical sorted map `(setting -> owner)` and computes `owners_digest = alert_dedup_hash(canonical_json(map))`.
     - Exact threshold: `managed_settings_count >= 1` (`0` → healthy; `1+` → failing (`warning`)).
     - **Once per state/owner change (`DF-41`):** notifies on initial open/reopen, and **only** emits `authority_changed` (`notify_eligible = !flapping`) on an already-open incident when `owners_digest` changed (a new setting became externally managed or an existing setting's `DF-39` owner changed, e.g., `group_policy -> tamper_protection`), updating `last_owners_digest` and never looping on identical reports. While `flapping == true`, `owners_digest` still updates while `notify_eligible = false` obeys flap suppression.
     - Pinned defaults: `debounce_samples = 1`, `debounce_ms = 0`, `recovery_samples = 1`, `recovery_ms = 0`, `reopen_window_ms = 3_600_000`, `flap_window_ms = 7_200_000`, `flap_enter_transitions = 4`, `flap_clear_ms = 3_600_000`.
  4. **Defender off with no other antivirus (`kind = "defender_off"`, `DF-49`, `DF-46`, `DF-56`):**
     - Dedup key: `defender_off:<device_id>`.
     - Yields `NoOpinion` when `policy_sha256.is_none() || settings.is_empty()` (`DF-55`).
     - Failing when any setting reports `ComplianceState::DefenderOff` (`DF-46`).
     - Pinned defaults: **`debounce_samples = 2`** (exact `DF-49` two consecutive cycles: `1` debounces, `2` opens `high`), `debounce_ms = 0`, `recovery_samples = 1`, `recovery_ms = 0`, `reopen_window_ms = 3_600_000`, `flap_window_ms = 7_200_000`, `flap_enter_transitions = 4`, `flap_clear_ms = 3_600_000`.
  5. **Tamper Protection off (`kind = "defender_tamper_protection"`, `DF-43`):**
     - Dedup key: `defender_tamper_protection:<device_id>`.
     - Server obtains `expect_tamper_protection` value and provenance from `compiled_policies.document` and `DeviceProfile` (`windows_role`, `windows_build`) from `inventory.os`.
     - If `expect_tamper_protection == On` and `defender.tamper_protected == None` (WMI read failure / unknown, `DF-13`), yields `NoOpinion` (never falsely resolves an open alert on a transient read error).
     - Otherwise delegates to `ownrmm_policy::diff::tamper_protection_alert_due(...)`; `DF-43`'s medium severity maps to `AlertSeverity::Warning` (matching `app.alerts`'s four-level scale `info | warning | high | critical`).
     - Pinned defaults: `debounce_samples = 1`, `debounce_ms = 0`, `recovery_samples = 1`, `recovery_ms = 0`, `reopen_window_ms = 3_600_000`, `flap_window_ms = 7_200_000`, `flap_enter_transitions = 4`, `flap_clear_ms = 3_600_000`.

- **AL-15.** *Pending reboot (`kind = "pending_reboot"`).*
  - **Source:** Canonical single source is `heartbeat.pending_reboot` (`PR-60`, server receipt time; `inventory.os.pending_reboot.reasons` is read only as optional display metadata in `detail`, never fed as a second timestamp stream into `monitor_states`).
  - **Dedup key:** `pending_reboot:<device_id>`.
  - **Exact threshold:** `pending_reboot == true` sustained continuously for **`>= pending_reboot_threshold_ms`** (default **`259_200_000` ms = 72 hours**):
    - `elapsed = threshold_ms - 1` (`259_199_999` ms) → `debouncing`.
    - `elapsed == threshold_ms` (`259_200_000` ms) → opens `warning`.
    - `elapsed = threshold_ms + 1` (`259_200_001` ms) → open.
    - `pending_reboot == false` → recovers after `recovery_samples = 2`, `recovery_ms = 60_000`.
  - **Pinned defaults:** `debounce_samples = 1`, `debounce_ms = 259_200_000` (72 h), `recovery_samples = 2`, `recovery_ms = 60_000`, `reopen_window_ms = 3_600_000` (60 min), `flap_window_ms = 7_200_000` (120 min), `flap_enter_transitions = 4`, `flap_clear_ms = 3_600_000` (60 min), **`stale_after_ms = 86_400_000` (24 hours)** so brief disconnects or overnight laptop sleep do not erase up to 71 hours of accumulated pending-reboot time while a machine offline for a full day resets cleanly.

- **AL-16.** *Missing 2023 Secure Boot certificates (`kind = "secure_boot_2023_missing"`, `IN-11`).*
  - **Source:** `inventory` section `readiness` (`ReadinessInventory.secure_boot_2023: SecureBoot2023Readiness`).
  - **Dedup key:** `secure_boot_2023_missing:<device_id>`.
  - **Exact threshold (`IN-11` separates `firmware_capable` and `certificates_present`):**
    - `firmware_capable` in `{No, NotApplicable}` → healthy (not applicable; resolves if previously open).
    - `firmware_capable == Unknown` or `certificates_present == Unknown` → `NoOpinion` (never falsely alerts or falsely resolves).
    - `firmware_capable == Yes && certificates_present == Yes` → healthy.
    - `firmware_capable == Yes && certificates_present == No` → failing (`warning`, escalating to `high` when `error_code.is_some_and(|c| c != 0)`).
    - `firmware_capable == Yes && certificates_present == NotApplicable` → `NoOpinion`.
  - **Pinned defaults:** `debounce_samples = 1`, `debounce_ms = 0`, `recovery_samples = 1`, `recovery_ms = 0`, `reopen_window_ms = 3_600_000`, `flap_window_ms = 86_400_000` (24 h), `flap_enter_transitions = 4`, `flap_clear_ms = 21_600_000` (6 h), `stale_after_ms = 190_080_000`.

- **AL-17.** *Site-grouped device-offline monitoring (`kind = "device_offline"`, `PR-59`, `PR-60`, `MT-40`, `P2.6c`, `P2.6f`).*
  1. **Per-device offline predicate (exact complement of online):** A device in `(tenant_id, site_id)` is considered **offline** at server wall clock `now_ms` iff:
     - `revoked_at IS NULL` and its tenant is not archived;
     - `last_seen_at IS NOT NULL` (an enrolled device that has never checked in is not yet monitored as having lost connectivity; `monitored_count` at a site is the count of non-revoked devices in that site with `last_seen_at IS NOT NULL`);
     - it is NOT marked `agent_removed` (`P2.6f` keeps agent removal as its own separate incident kind);
     - **`now_ms.saturating_sub(last_seen_at_ms) >= offline_threshold_ms`** (pinned default: **`180_000` ms = 3 minutes**; `179_999` ms is online/healthy, `180_000` ms is offline, `180_001` ms is offline; covers both closed connections and stalled half-open sockets uniformly).
  2. **Per-site incident grouping:**
     - Every `(tenant_id, site_id)` has **at most one** active `device_offline` incident in `app.alerts`, keyed by `dedup_key = "device_offline:site:<site_id>"` with `site_id = <site_id>` and `device_id = NULL` (every affected device is stored individually in `app.site_offline_members`, so all affected devices remain inspectable whether 1, 10, or 500 drop).
     - **Coalescing window (`site_offline_coalesce_ms = 60_000` ms = 60 seconds):** when a site transitions from `0` offline devices to `>= 1` offline devices (opening or reopening the site incident), `notify_due_at` is set to **`now_ms + site_offline_coalesce_ms`**. Additional devices at the same site that cross `offline_threshold_ms` during that window join the **same** site incident in `app.site_offline_members` without resetting `notify_due_at` earlier or creating extra notifications. When `notify_due_at` fires, delivery uses the incident's current `title`, `detail`, and `severity` with the stable `opened`/`reopened` `event_id` — sending **one** site notification covering all currently offline devices.
     - **Coalesced-away recovery (`delivery_watermark_seq`):** if all offline devices recover **before** `notify_due_at` is reached and no notification has been sent yet (`notify_due_at > now_ms` and `delivery_watermark_seq < opened_or_reopened_seq`), the incident resolves cleanly, emits `recovered` with `notify_eligible = false`, clears `notify_due_at = NULL`, and advances `delivery_watermark_seq = last_event_seq` so `P2.6d`/`P2.6e` never delivers the coalesced-away `opened` event even if the incident later reopens in place.
     - **Re-drop inside an open or reopened site incident:** `INSERT INTO app.site_offline_members ... ON CONFLICT (tenant_id, alert_id, device_id) DO UPDATE SET recovered_at = NULL, offline_since = EXCLUDED.offline_since, last_seen_at = EXCLUDED.last_seen_at, drop_count = CASE WHEN app.site_offline_members.drop_count < 2147483647 THEN app.site_offline_members.drop_count + 1 ELSE 2147483647 END`.
     - **Partial recovery:** When 9 of 10 offline devices reconnect, those 9 rows in `app.site_offline_members` receive `recovered_at = now_ms`, while the 1 remaining device keeps `recovered_at IS NULL`. Because `active_offline_count = 1 > 0`, the site incident stays **`open`** (or `acknowledged`), recomputes `title`, `severity`, and `detail` (`offline_device_count = 1`, `sample_device_ids` recomputed as up to 16 active member `device_id`s in ascending UUID order), appends `site_group_updated` (`notify_eligible = false`), and keeps the remaining device visibly inspectable.
     - **Full recovery:** Only when `active_offline_count` reaches **`0`** does the site incident transition (subject to `AL-7` flap rules) to **`resolved`** (`resolved_reason = 'recovered'`), emitting `recovered` and scheduling one recovery notification (unless coalesced away above).
     - **Exact integer severity scaling (no floats):** `high` when `offline_count >= 3 || (offline_count >= 2 && offline_count.saturating_mul(2) >= monitored_count)`; `warning` otherwise.
     - **Device site move or revocation:** Moving a device (`update_device_placement`) or revoking a device (`revoke_device`) synchronously closes any active `site_offline_members` row (`recovered_at = now_ms`) and clears `sites.site_offline_lease_until = NULL` on the affected site so `x_due_offline_sites` immediately reconciles the site incident if `0` active members remain.
  3. **Pinned state-machine defaults for `device_offline`:** `offline_threshold_ms = 180_000` (3 min), `site_offline_coalesce_ms = 60_000` (60 s), `debounce_samples = 1`, `debounce_ms = 0`, `recovery_samples = 1`, `recovery_ms = 0`, `reopen_window_ms = 1_800_000` (30 min), `flap_window_ms = 1_800_000` (30 min), `flap_enter_transitions = 4`, `flap_clear_ms = 900_000` (15 min), `stale_after_ms = 604_800_000` (server-driven via `x_due_offline_sites`, never marked observation-stale).
  4. **Observation-only wording invariant (`P2.6c`):**
     - The incident `title` and `detail` **strictly describe the observed loss of connectivity** and **never speculate about cause** (never mentioning power outage, ISP outage, router failure, network outage, crash, or reboot).
     - Canonical `title`: `"1 device lost connectivity at site"` or `"<N> devices lost connectivity at site"` (bounded, ASCII, no untrusted text in the title; site name is returned as a separate escaped field in API responses).
     - Canonical `detail`: `{ "first_offline_at_ms", "monitored_device_count", "observation": "loss_of_connectivity", "offline_device_count", "sample_device_ids": [... <= 16 ascending UUIDs], "site_id", "threshold_ms" }`.

- **AL-18.** *Direct/existing security & operational alerts (`duplicate_identity`, `policy_compile_limit`, `device_journal_full`, `job_secret_unreadable`).*
  - Existing direct alert writers (`PR-51`/`PR-160` `duplicate_identity`, `MT-123` `policy_compile_limit`, `PR-81` `device_journal_full`, `PR-148` `job_secret_unreadable`) remain 100% compatible, populate `site_id` from the device's site, and append `app.alert_events` rows using `AL-4`'s deterministic `alert_event_id(tenant_id, alert_id, seq)`:
    - Opening sets `last_event_seq = 1`, `last_event_id = alert_event_id(tenant_id, alert_id, 1)`, and inserts `seq = 1`, `event_kind = 'opened'`, `notify_eligible = true`.
    - Deduplicated repeat bumps `occurrences` (saturating at `i32::MAX`) and `last_seen_at` without duplicating `opened` events or re-notifying.
    - Resolving (`resolve_policy_compile_limit_alert`, `resolve_policy_compile_limit_alerts`, `revoke_device`) sets `resolved_reason` (`'recovered'` or `'device_revoked'`), clears `flapping`/`observation_stale`, bumps `last_event_seq`/`last_event_id`/`version`, and appends `alert_events` (`event_kind = 'recovered'` for `policy_compile_limit` with `notify_eligible = false` matching `MT-123.2`'s `notify_due_at = NULL`, or `'resolved'` for `device_revoked`).
    - Operator acknowledgement (`AL-9`) works identically on direct alerts and monitor-managed incidents alike.

---

## 4. Operator Alert API & Webhook Event Contract (`AL-19` to `AL-21`)

- **AL-19.** *Operator API wire types (`crates/ownrmm-proto/src/api.rs` -> `web/src/lib/api/types.ts`).*
  The operator API exposes typed, generated structures for:
  - `AlertSeverity`: `info | warning | high | critical`
  - `AlertState`: `open | acknowledged | resolved`
  - `AlertEffectiveStatus`: `open | acknowledged | suppressed | resolved`
  - `AlertEventKind`: `opened | reopened | acknowledged | flapping_suppressed | flap_cleared | authority_changed | recovered | resolved | stale_marked | stale_cleared | site_group_updated`
  - `AlertResolvedReason`: `recovered | device_revoked | tenant_archived | monitor_disabled | stale_quiet_window`
  - `AlertActorKind`: `system | operator | device | rule`
  - `AlertStatusCounts`: `{ open: u64, acknowledged: u64, suppressed: u64, resolved: u64 }` (scoped by `(tenant_id, site_id, device_id, severity, kind)` independent of `state`/`status` filter so tab counts remain exact).
  - `AlertSummary`: tenant/site/device identifiers and optional display names (`tenant_name`, `site_name`, `device_hostname`), `id`, `kind`, `severity`, `state`, `effective_status`, `flapping`, `flapping_since_ms`, `observation_stale`, `observation_stale_ms`, `title`, `occurrences`, `reopen_count`, `opened_ms`, `last_seen_ms`, `acknowledged_by`, `acknowledged_ms`, `resolved_ms`, `resolved_reason`, `last_event_id`, `last_event_seq`, `version`, `offline_member_count` (active `recovered_at IS NULL` count for `device_offline`, `0` otherwise).
  - `AlertEventInfo`: `id` (`event_id`), `alert_id`, `seq`, `event_kind`, `state_after`, `severity`, `flapping`, `suppressed`, `actor_kind`, `actor_id`, `detail`, `occurred_ms`, `notify_eligible`.
  - `SiteOfflineMemberInfo`: `device_id`, `hostname`, `site_id`, `offline_since_ms`, `last_seen_ms`, `recovered_ms`, `drop_count`.
  - `AlertDetailResponse`: `alert: AlertSummary`, `detail: JsonValue`, `acknowledged_note: Option<String>`, `events: Vec<AlertEventInfo>` (ordered `seq DESC`, up to `100` inline), `events_truncated: bool`, `offline_members: Vec<SiteOfflineMemberInfo>` (ordered active first `recovered_at IS NULL`, then `offline_since DESC, device_id ASC`, up to `200` inline), `offline_members_truncated: bool`.
  - `AlertListResponse`: `alerts: Vec<AlertSummary>` (ordered `opened_ms DESC, id DESC`), `next_cursor: Option<String>` (validated composite `<opened_ms>:<uuid>`, zero endpoint text per `AL-2`), `totals: AlertStatusCounts`.
  - `SiteOfflineMembersPage`: `members: Vec<SiteOfflineMemberInfo>`, `next_cursor: Option<String>` (validated composite `<active_flag>:<offline_since_ms>:<device_id>` where `active_flag` is `0` for active, `1` for recovered).
  - `AcknowledgeAlertRequest`: `{ note?: Option<String> }` (`1..=512` UTF-8 bytes when present, empty string `Some("")` refused `400`, no NUL or disallowed control chars; rejects unknown fields).
  - `AcknowledgeAlertResponse`: `{ alert: AlertSummary, event: AlertEventInfo }`.

- **AL-20.** *Routes & authorization (`MT-64`, `MT-65`, `MT-72`, `MT-134`, `P2.6c` Session 2).*
  - `GET /api/v1/fleet/alerts`: `Access::Session` (`super_admin` via `app.x_sa_alerts` + `app.x_sa_alert_totals` + `MT-94` `view = "alerts"`; non-`super_admin` sequential `TenantScope` over `<= 50` active tenants, `409` if `> 50`). Archived `tenant_id` returns `404` for all roles (matching `MT-128`).
  - `GET /api/v1/tenants/{tenant_id}/alerts`: `Action::SeeDevices` (all 4 roles, no step-up; filters: `state`, `status`, `severity`, `kind`, `site_id`, `device_id`, `after` `<opened_ms>:<uuid>`, `limit <= 200`; includes alerts for revoked devices). Archived tenant: `super_admin` `200`, tenant roles `404`.
  - `GET /api/v1/tenants/{tenant_id}/alerts/{alert_id}`: `Action::SeeDevices` (returns `AlertDetailResponse` including events and `site_offline_members`; `404` for foreign tenant/alert). Archived tenant: `super_admin` `200`, tenant roles `404`.
  - `GET /api/v1/tenants/{tenant_id}/alerts/{alert_id}/members`: `Action::SeeDevices` (paginated `SiteOfflineMembersPage`, `limit <= 200`, optional `active_only: bool`, `after` cursor, so a 500-device site drop can inspect every affected device). Archived tenant: `super_admin` `200`, tenant roles `404`.
  - `POST /api/v1/tenants/{tenant_id}/alerts/{alert_id}/acknowledge`: `Action::AcknowledgeAlert` (`super_admin`, `tenant_admin`, `technician`; `403` for `auditor`; `404` for foreign tenant/alert; `409` if already acknowledged, already resolved, or archived tenant for `super_admin`; `404` on archived tenant for tenant roles; writes `alert.acknowledge` audit entry in the same transaction).

- **AL-21.** *Forward compatibility with `P2.6d`, `P2.6e`, `P2.6f`, `P2.6`, `P2.7`, and `P3.2`.*
  - `P2.6d` / `P2.6e` outbound delivery attaches per-route delivery attempts to `(tenant_id, alert_event_id)` referencing `app.alert_events (tenant_id, id)` for events with `seq > delivery_watermark_seq AND notify_eligible = true`, and emits a versioned webhook payload carrying `tenant_id`, `incident_id` (`alert_id`), `event_id` (`alert_events.id`), `event_seq`, `event_kind`, `state`, `flapping`, `severity`, `kind`, `title`, and `detail`.
  - `P2.6f` adds `kind = "agent_removed"` as a distinct per-device incident and marks removed devices so `AL-17` never groups them into `device_offline`.
  - `P2.6` adds `kind = "unapproved_remote_access"` using the exact same `monitor_states` / `alerts` / `alert_events` pipeline.
  - `P2.7` uses `AlertActorKind::Rule` for rule-triggered events.
  - `P3.2` maintenance silencing suppresses `notify_eligible` / `notify_due_at` for availability alerts during an active maintenance window while still recording every `app.alert_events` transition verbatim.

---

## 5. Outbound Delivery Constraints and Bounded Delivery Worker (`AL-22` to `AL-30`, `P2.6d`)

Paired with [multi-tenancy.md](multi-tenancy.md#outbound-alert-delivery--2026-12-21-p26d) (`MT-135` to `MT-137`) and [threat-model.md](threat-model.md) (`TM-34`, `TM-37`, `TM-38`, `TM-56`).

- **AL-22.** *Single shared constrained outbound client and dialer (`TM-38`, `P2.6d`, `P2.6e`, `P4.2b`, `P5.4`).*
  Every operator-configured outbound network request — **both** synchronous test-sends and asynchronous real deliveries (alert webhooks/channels, future SMTP delivery in `P2.6e`, Backblaze B2 freshness checks in `P4.2b`, and OpenID Connect discovery/JWKS/token requests in `P5.4`) — **must** flow through one shared constrained transport (`ownrmm_server::outbound::OutboundClient`), layered cleanly as:
  1. A shared validated TCP/TLS dialer (`dial_checked_tcp` / `dial_checked_tls`) enforcing `AL-23.4`, `AL-24`, `AL-25`, and `AL-27.1` parameterized by an explicit port allowlist (e.g., `Bounds::outbound_https_ports` for HTTPS, or `465`/`587` for `P2.6e` SMTP).
  2. A constrained HTTP/1.1 client built directly on that dialer supporting explicit `GET` and `POST`, caller-supplied `Content-Type`, strict timeouts, redirect refusal, and response-size caps (`AL-26`, `AL-27`).
  No handler, adapter, or background worker may build an unconstrained HTTP/TCP client, consult proxy environment variables, or bypass post-resolution IP validation.

- **AL-23.** *Destination URL, scheme, port, and host validation (`TM-38`, `TM-34`).*
  Before any DNS lookup or socket connection, an outbound HTTP destination URL is parsed and validated strictly:
  1. **Length and characters:** valid UTF-8, `1..=2_048` bytes, containing zero ASCII control characters (`0x00..=0x1F`, `0x7F`), zero ASCII whitespace, zero backslashes (`\`) in the authority, and zero URL fragments (`#`).
  2. **Scheme:** lowercase `https` only for HTTP/webhook delivery (`invalid_destination` otherwise). Plaintext `http` is rejected fail-closed with zero automatic upgrade or downgrade.
  3. **No credentials in URL (`TM-34`):** authority is delimited strictly by the first `/`, `?`, or end-of-string (so `https://127.0.0.1?@example.com` parses authority as `127.0.0.1`, never `127.0.0.1?@example.com`). Any `@` inside the authority component (`https://user:pass@host/...` or `https://@host/...`) is rejected fail-closed (`credentials_in_url`).
  4. **Host validation:**
     - Must be non-empty, `<= 253` bytes, and ASCII only (no percent-encoding in the host, no trailing dot `.`, no empty or consecutive dots, no IPv6 zone identifier `%...`).
     - Bracketed IPv6 literals (`[addr]`) must be followed immediately by end-of-authority or `:<port>` (any trailing garbage after `]` fails `invalid_destination`), parsed strictly as canonical RFC 4291 IPv6 addresses (no zone IDs), and immediately checked against `AL-24`.
     - Ambiguous/non-canonical numeric IPv4 forms — single decimal integers (`2130706433`), hexadecimal (`0x7f000001`), mixed-base `inet_aton` forms (`127.0x1`, `0x7f.0x1`, `0177.0x0.0x0.0x1`), octal/leading-zero octets (`0177.0.0.1`, `127.0.0.01`), or shorthand (`127.1`) — are rejected fail-closed (`invalid_destination`). Canonical dotted-quad IPv4 literals (4 decimal octets `0..=255` with no leading zeros on multi-digit octets) are immediately checked against `AL-24`.
     - DNS hostnames must consist of valid RFC 1123 ASCII labels (`1..=63` chars, `[a-z0-9-]`, not starting or ending with `-`), lowercased before validation, with at least two labels (single-label unqualified names are rejected fail-closed so local search domains cannot resolve to internal hosts), and the final (TLD) label **must not start with an ASCII digit** (`0-9`, which blocks all decimal/octal/`0x`-hex `inet_aton` forms while permitting every valid ICANN and punycode `xn--` TLD).
     - Reserved local/internal DNS suffixes are rejected before DNS resolution (`destination_blocked`): `localhost`, `*.localhost`, `*.local`, `*.localdomain`, `*.internal`, `*.home.arpa`, and `*.arpa`.
  5. **Port:** default port is `443`. An explicit port must be ASCII digits with no leading zero in `1..=65535` and must be in the configured HTTPS destination port allowlist (`Bounds::outbound_https_ports`, default `&[443, 8443]`). Any other port (such as `22`, `25`, `80`, `4431`, `4432`, `5432`, `6379`) is rejected fail-closed (`destination_blocked`).
  6. **Path and query:** if the authority ends at `?`, the path is normalized to `/` followed by `?query`; if empty, normalized to `/`. Path and query must contain only visible ASCII characters (`0x21..=0x7E`, no `#`).

- **AL-24.** *Disallowed IPv4 and IPv6 address ranges (`TM-38`).*
  Every IP literal in a destination and **every** IPv4 and IPv6 address returned by DNS resolution must pass the address policy. There is no production flag or environment variable that disables this check.
  1. **Disallowed IPv4 ranges:**
     - `0.0.0.0/8` (unspecified / "this network", RFC 1122)
     - `10.0.0.0/8` (RFC 1918 private)
     - `100.64.0.0/10` (CGNAT / Shared Address Space & Tailscale tailnet, RFC 6598, `TM-38`)
     - `127.0.0.0/8` (loopback, RFC 1122)
     - `169.254.0.0/16` (link-local & cloud instance metadata `169.254.169.254`, RFC 3927)
     - `172.16.0.0/12` (RFC 1918 private)
     - `192.0.0.0/24` (IETF protocol assignments, RFC 6890)
     - `192.0.2.0/24` (TEST-NET-1 documentation, RFC 5737)
     - `192.88.99.0/24` (deprecated 6to4 relay anycast, RFC 7526)
     - `192.168.0.0/16` (RFC 1918 private)
     - `198.18.0.0/15` (benchmarking, RFC 2544)
     - `198.51.100.0/24` (TEST-NET-2 documentation, RFC 5737)
     - `203.0.113.0/24` (TEST-NET-3 documentation, RFC 5737)
     - `224.0.0.0/4` (multicast, RFC 5771)
     - `240.0.0.0/4` (reserved & limited broadcast `255.255.255.255/32`, RFC 1112 / RFC 919)
  2. **Disallowed IPv6 ranges (global-unicast allowlist + explicit exclusions):**
     - An IPv6 address is accepted **only** if it lies inside Global Unicast `2000::/3` **and** is not inside any of:
       - `2001::/23` (IETF protocol assignments including Teredo `2001::/32`, benchmarking `2001:2::/48`, ORCHID `2001:10::/28` / `2001:20::/28`, RFC 6890)
       - `2001:db8::/32` (documentation, RFC 3849)
       - `2002::/16` (6to4 embedding IPv4 addresses, RFC 3056)
       - `3fff::/20` (documentation, RFC 9637)
     - Everything outside `2000::/3` is automatically refused fail-closed, including `::/128` (unspecified), `::1/128` (loopback), `::ffff:0:0/96` (IPv4-mapped IPv6), `::ffff:0:0:0/96` (IPv4-translated), `::a.b.c.d` (deprecated IPv4-compatible), `64:ff9b::/96` and `64:ff9b:1::/48` (NAT64), `100::/64` (discard), `fc00::/7` (ULA including `fd00::/8` and Tailscale IPv6 `fd7a:115c:a1e0::/48`), `fe80::/10` (link-local), `fec0::/10` (deprecated site-local), and `ff00::/8` (multicast).

- **AL-25.** *Post-resolution pinning and DNS rebinding defense (`TM-38`).*
  1. **Bounded DNS resolution:** DNS lookup runs with `Bounds::outbound_dns_timeout` (`5 s`). An empty answer fails as `dns_failed` (transient). If the resolver returns more than `Bounds::outbound_dns_max_addresses` (`64`) addresses, the request fails closed as `destination_blocked` rather than validating only a prefix.
  2. **All-or-nothing validation:** **Every** returned A and AAAA address is validated against `AL-24` before any TCP socket is opened. If **any** returned address is disallowed (even when other returned addresses are public), the entire request fails closed immediately as `destination_blocked` (permanent) with **zero** socket connections attempted.
  3. **Direct connect to verified `SocketAddr` with dual-stack interleaving:** Validated addresses are deduplicated and interleaved across address families (alternating IPv6 and IPv4 while preserving family order) so an IPv4-only host is never starved by 3+ leading AAAA records. The transport connects strictly to the already-validated `SocketAddr` (trying at most `Bounds::outbound_max_connect_attempts` = `3` validated addresses within the total timeout) and never resolves the hostname a second time during that attempt, defeating DNS rebinding between resolution and connect. Fallback to the next validated `SocketAddr` occurs **only** on TCP connect failure or connect timeout — never after TLS handshake or HTTP request write has started.
  4. **Validated TLS peer identity and `Host` header:** For DNS hostnames, TLS uses `ServerName::DnsName(host)` (sending SNI); for IP literals, TLS uses `ServerName::IpAddress(ip)` (verifying IP SAN with no RFC 6066 SNI extension). The HTTP/1.1 `Host` header is derived strictly from the validated destination host and port (`host` or `[ipv6]` for port `443`, `host:port` or `[ipv6]:port` otherwise).
  5. **Fresh resolution per attempt:** Each delivery attempt or test-send resolves freshly without caching DNS results across attempts, so a hostname that later rebinds to a private/loopback address is blocked on the next attempt.

- **AL-26.** *Redirects, implicit proxies, ambient credentials, and HTTP hygiene (`TM-38`, `TM-34`).*
  1. **Refuse all redirects (fail-closed):** Any HTTP `3xx` status (`300..=399`, including `301`, `302`, `303`, `307`, `308`) is checked **immediately on receipt of response headers** (before checking `Content-Length` or reading any body) and refused without following `Location`, without resolving or connecting to the redirect target, and classified as `redirect_refused` (permanent failure). The `Location` header is never logged or echoed in diagnostics.
  2. **Zero implicit proxy use:** The transport connects directly to the validated `SocketAddr` and never reads `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` (upper or lower case) or OS proxy configuration.
  3. **Zero ambient credentials or cookies:** The transport keeps no cookie jar, ignores `Set-Cookie`, never reads `.netrc`, OS keychains, or ambient auth environment variables, and sends only explicit headers for that request. Caller headers are validated strictly (at most `32` headers; RFC 9110 `tchar` names `1..=128` B; visible ASCII + SP/HTAB values `0..=4,096` B with no CR/LF/NUL; total caller header bytes `<= 16 KiB`) and must not set (case-insensitively) `Host`, `Connection`, `Keep-Alive`, `Content-Length`, `Transfer-Encoding`, `Proxy-Authorization`, `Proxy-Connection`, `TE`, `Trailer`, `Upgrade`, or `Expect`.
  4. **Fresh HTTP/1.1 connection per request:** Sends `Connection: close` and never pools connections across requests or tenants.

- **AL-27.** *Strict TLS verification, timeouts, and payload ceilings (`TM-38`, `TM-34`).*
  1. **TLS verification:** Uses `rustls` (`aws-lc-rs`) with compiled-in Mozilla CA roots (`webpki-roots`), explicitly configured via `with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])` (no TLS 1.0/1.1), strict chain validation, certificate validity time checked against server `Wall` clock, and strict hostname/IP SAN verification. `[workspace.dependencies].rustls` stays **without** `tls12` so TLS 1.2 is never compiled into `ownrmm-agent` (`PR-2`); `tls12` is enabled **only** in `crates/ownrmm-server/Cargo.toml` (`rustls = { workspace = true, features = ["tls12"] }`). Zero options exist in production to disable certificate or hostname verification. Certificate, CA, expiry, or SAN/hostname failures fail closed as `tls_certificate_invalid` (permanent failure); non-certificate handshake transport failures fail as `tls_handshake_failed` (transient).
  2. **Timeouts (all fields of `Bounds`):**
     - `outbound_dns_timeout = 5 s`
     - `outbound_connect_timeout = 5 s`
     - `outbound_tls_handshake_timeout = 5 s`
     - `outbound_read_timeout = 10 s` (per response headers/body read operation)
     - `outbound_total_timeout = 15 s` (hard end-to-end deadline covering DNS, connect, TLS handshake, request write, response headers, and response body)
  3. **Payload and response-framing ceilings (all fields of `Bounds`):**
     - `outbound_request_body_max = 64 KiB` (`65,536` B): checked **before** DNS resolution or socket connect; exceeding it fails closed as `request_payload_too_large` (permanent).
     - `outbound_response_headers_max = 16 KiB` (`16,384` B): enforced on raw bytes received for the HTTP response head (status line, headers, and any `1xx` informational responses; unexpected final `1xx` such as `101` or `> 2` informational `1xx` responses fail closed as `http_protocol_error`, permanent). Exceeding the header byte budget fails closed as `response_headers_too_large` (permanent).
     - `outbound_response_body_max = 64 KiB` (`65,536` B) default, with optional bounded per-request override up to `outbound_response_body_hard_max = 512 KiB` (`524,288` B) for `P4.2b`/`P5.4`: checked against declared `Content-Length` before reading (after `3xx` redirect check) and enforced incrementally on both decoded body bytes **and** total raw wire bytes read for the body (bounding chunked framing/extensions/trailers to `limit + 16 KiB`), aborting and failing closed as `response_payload_too_large` (permanent).

- **AL-28.** *Secret and diagnostic redaction (`TM-34`, `TM-38`, `AL-2`).*
  - Every `OutboundError`, `TestSendOutcome`, persisted `alert_deliveries.last_error_code` / `last_error_summary`, and `alert_routes.last_error_code` / `last_error_summary` uses a closed, fixed vocabulary of error codes (`^[a-z][a-z0-9_]{0,63}$`) and short static ASCII summaries (`1..=256` bytes).
  - Diagnostics, error `Display`/`Debug`, and structured server logs **never** include:
    - request or response headers (`Authorization`, `Cookie`, `Set-Cookie`, `Location`, signing secrets, API tokens, SMTP passwords),
    - request or response body content or endpoint text,
    - destination URLs, paths, query strings, hostnames, resolved IP addresses, or proxy environment variable values.
  - Sensitive outbound headers (`OutboundHeader::secret`) redact their value in `Debug` (`PR-144`).

- **AL-29.** *Bounded delivery worker, queue, send rate, retries, and permanent failure visibility (`P2.6d`, `MT-23`, `MT-95`, `TM-56`, `MT-135`–`MT-137`).*
  1. **Active mode only and clean shutdown (`TM-56`):** The alert delivery worker runs only in `ServerMode::Active`. `ServerMode::Candidate` never claims `app.x_due_alert_delivery`, never claims `app.x_due_alert_delivery_attempts`, and makes zero outbound network connections. On `scheduler_stop`, in-flight outbound network I/O is cancelled promptly while any already-started Stage 3 DB commit completes cleanly inside the 5-second stop budget before `db.close()` and fence release.
  2. **Zero DB connections held during network I/O (`MT-23`):** Delivery separates database transactions from network I/O into three short steps, with `delivery_sweep_interval = 5 s` plus non-losing `Notify` wakeups for both Stage 1 (woken when monitor/direct alert writes schedule `notify_due_at`) and Stage 2 (woken when Stage 1 inserts pending deliveries):
     - **Stage 1 — Sequential Fan-out (`app.x_due_alert_delivery`):** Runs sequentially on one worker task (`delivery_fanout_batch_limit = 100` claimed per call, max `25` batches per pass). For each claimed `(tenant_id, alert_id)` in one short tenant-scoped transaction (`Tenant (8, S) -> Alert (13, E, FOR NO KEY UPDATE) -> AlertRoute (13, E, ascending id, FOR NO KEY UPDATE) -> AlertDelivery (13, E)`):
       - Checks `tenant.archived == false` and `alerts.notify_due_at IS NOT NULL`; if archived or already cleared (`AL-17.2`), clears `lease_until = NULL` (if not archived) and exits as a no-op without advancing `delivery_watermark_seq`.
       - If `alerts.notify_due_at > now_ms` (clock skew against DB `now()`), sets `lease_until = now_ms + 5_000` and exits without advancing `delivery_watermark_seq`.
       - Loads up to `64` eligible `app.alert_events` (`seq > delivery_watermark_seq AND notify_eligible = true`, `ORDER BY seq ASC`) and enabled `app.alert_routes` (`ORDER BY id ASC`, locked `FOR NO KEY UPDATE`).
       - Evaluates severity matching using explicit integer rank (`info = 0 < warning = 1 < high = 2 < critical = 3`), **never** SQL text comparison.
       - Counts current active (`status IN ('pending', 'retrying')`) rows in `app.alert_deliveries` for the tenant into local `active_count` and increments `active_count` per newly inserted `pending` row inside the transaction so one alert can never overshoot `delivery_queue_per_tenant = 1,000`.
       - Inserts deterministic `app.alert_deliveries` rows (`alert_delivery_id(tenant_id, alert_event_id, alert_route_id)` = first 16 bytes of `SHA-256("ownrmm.v1.alert_delivery\0" || tenant_id_16B || alert_event_id_16B || alert_route_id_16B)`, `ON CONFLICT DO NOTHING`):
         - If `active_count < delivery_queue_per_tenant`: inserts with `status = 'pending'`, `next_attempt_at = LEAST(now(), now_ms)` (so minor app-ahead-of-DB clock skew never delays initial dispatch); if `rows_affected == 1`, increments `active_count += 1`.
         - If `active_count >= delivery_queue_per_tenant`: inserts with `status = 'permanent_failure'`, `last_error_code = 'queue_overflow'`, `last_error_summary = 'outbound delivery queue limit exceeded'`, `completed_at = now_ms`; **only when `rows_affected == 1`** increments `alert_routes` permanent-failure counters (saturating at `i32::MAX`), increments `alerts.delivery_permanent_failures` (saturating at `i32::MAX`), and logs `alert_delivery_permanent_failure`.
       - Advances `alerts.delivery_watermark_seq = max_seq`, clears `lease_until = NULL`, and clears `notify_due_at = NULL` (or leaves `notify_due_at = now_ms` with `lease_until = NULL` when more than `64` eligible events remain so the next pass drains immediately).
     - **Stage 2 — Bounded Claim & Fair Concurrent Dispatch (`app.x_due_alert_delivery_attempts`):**
       - Maintains a bounded in-memory dispatch queue (`delivery_in_flight_queue_max = 256`), an in-memory deduplication set (`in_flight_ids: HashSet<Id>`) so one server never dispatches the same delivery concurrently, and bounded worker concurrency (`delivery_max_concurrency = 8` global, `delivery_max_concurrency_per_tenant = 2`).
       - Only calls `x_due_alert_delivery_attempts(min(delivery_dispatch_batch_limit, free_queue_slots))` (`delivery_dispatch_batch_limit = 64`), skipping any ID already in `in_flight_ids` so zero claimed rows are dropped behind a 5-minute lease.
       - To prevent head-of-line starvation across tenants, dispatch selects ready queued deliveries whose tenant currently holds `< delivery_max_concurrency_per_tenant` active sends before acquiring a global send slot (so one slow tenant can occupy at most `2` of the `8` global slots).
       - Each worker loads the delivery, event, alert, and route (recording `loaded_attempt_count` and `loaded_rate_limit_deferrals`, and unsealing `secret_sealed` if present) in a short `REPEATABLE READ, READ ONLY` transaction and drops the DB connection **before** any rate check or network I/O. If the delivery is no longer `pending`/`retrying` or tenant is archived, exits cleanly; if the route is now `enabled == false`, commits `status = 'cancelled'`, `completed_at = now_ms` without updating `alert_routes` health counters.
     - **Stage 3 — Guarded Outcome Commit (`MT-136.3`):**
       - Opens a short write transaction, acquires all locks in strict `MT-95` order **before any `UPDATE`**: `Tenant (8, S) -> [Alert (13, E, FOR NO KEY UPDATE, only on permanent failure)] -> AlertRoute (13, E, FOR NO KEY UPDATE) -> AlertDelivery (13, E, FOR NO KEY UPDATE)`.
       - Re-checks under lock: `tenant.archived == false`, `delivery.status IN ('pending', 'retrying')`, `delivery.attempt_count == loaded_attempt_count`, and `delivery.rate_limit_deferrals == loaded_rate_limit_deferrals`. If any check fails (expired-lease duplicate worker or concurrent archive/cancellation), writes **nothing** and returns cleanly without double-counting.
       - Otherwise updates `app.alert_deliveries` (always overwriting `last_http_status` with the latest attempt's status or `NULL`), updates `app.alert_routes` health columns (saturating `consecutive_failures` and `permanent_failure_count` at `i32::MAX`: `delivered` sets `last_delivery_status = 'delivered'`, `last_delivery_at = now_ms`, `consecutive_failures = 0`, clears `last_error_code`/`last_error_summary`; `retrying` after a failed send sets `last_delivery_status = 'retrying'`, `consecutive_failures += 1`, `last_error_*`; rate-limit deferral leaves `alert_routes` unchanged unless `rate_limit_exhausted`; `permanent_failure` sets `last_delivery_status = 'permanent_failure'`, `last_permanent_failure_at = now_ms`, `consecutive_failures += 1`, `permanent_failure_count += 1`, `last_error_*`), and on permanent failure increments `alerts.delivery_permanent_failures` (saturating at `i32::MAX`).
  3. **Atomic bounded send rate:**
     - Global rate: `delivery_global_rate` (`60` sends per `60 s`, monotonic clock).
     - Per-tenant rate: `delivery_tenant_rate` (`20` sends per `60 s`, monotonic clock, bounded to `limiter_keys = 65,536` tenants with shared overflow bucket).
     - Both limits are checked and updated **atomically under one mutex**: a send is admitted iff both have room; otherwise neither counter is incremented and the retry delay is `max(global_retry_after, tenant_retry_after)` clamped `>= 1 s`.
     - When rate-limited, Stage 3 reschedules without incrementing `attempt_count`: `status = 'retrying'`, `rate_limit_deferrals += 1`, `lease_until = NULL`, and `next_attempt_at = GREATEST(now() + ($delay_ms * interval '1 millisecond'), $target_ts)` so PostgreSQL `now()` skew can never trigger a tight re-claim loop. When `rate_limit_deferrals >= delivery_max_rate_deferrals` (`20`), it transitions to `status = 'permanent_failure'`, `last_error_code = 'rate_limit_exhausted'`, `last_error_summary = 'outbound delivery rate limit deferral budget exhausted'`, `completed_at = now_ms`.
  4. **Closed outcome classification, bounded retries, and deterministic backoff:**
     - HTTP `200..=299` is **delivered** (`status = 'delivered'`, `last_http_status = Some(code)`).
     - Maximum attempts: `delivery_max_attempts = 5` (clamped `1..=10`: 1 initial send + up to 4 retries).
     - Transient (retryable) error codes: `dns_failed`, `connect_failed`, `connect_timeout`, `tls_handshake_failed`, `request_write_failed`, `read_timeout`, `total_timeout`, `http_timeout` (`408`), `http_rate_limited` (`429`), `http_server_error` (`5xx`).
     - Permanent (non-retryable) error codes: `invalid_destination`, `credentials_in_url`, `destination_blocked`, `redirect_refused`, `tls_certificate_invalid`, `request_payload_too_large`, `response_headers_too_large`, `response_payload_too_large`, `http_protocol_error` (malformed HTTP or unexpected `1xx` final status), `http_client_error` (`4xx` other than `408`/`429`), `invalid_route_config`, `route_secret_unreadable`, `unsupported_channel`, `queue_overflow`, `rate_limit_exhausted`, and any transient error once `attempt_count >= max_attempts`.
     - Backoff for retry after failure `k` (`1 <= k < max_attempts`): integer arithmetic `base * 3^(k - 1)` clamped to `delivery_retry_max_backoff` (`base = 10 s`, `max = 300 s` → `10 s, 30 s, 90 s, 270 s`), plus deterministic bounded integer jitter `0..=25%` computed from the first 8 bytes of `SHA-256("ownrmm.v1.delivery_jitter\0" || delivery_id_16B || attempt_count_u32_be)` (`base_ms + (u64::from_be_bytes(...) % (base_ms / 4 + 1))`), clamped to `delivery_retry_max_backoff`. If HTTP `429` provides a strict ASCII-digit `Retry-After` header in seconds (`>= 1`, saturating overflow before multiplying by `1,000`), delay is clamped to `[computed_backoff, delivery_retry_max_backoff]` (non-integer or `0` values are ignored). In SQL, `next_attempt_at` uses `GREATEST(now() + delay, wall_target)` against clock skew.
  5. **Permanent failure visibility:**
     Every permanent failure is surfaced visibly in four places with strictly redacted diagnostics (`AL-28`):
     - `app.alert_deliveries`: `status = 'permanent_failure'`, `attempt_count`, `last_http_status`, `last_error_code`, `last_error_summary`, `completed_at`.
     - `app.alert_routes`: `last_delivery_status = 'permanent_failure'`, `last_permanent_failure_at = now_ms`, `consecutive_failures`, `permanent_failure_count`, `last_error_code`, `last_error_summary`.
     - `app.alerts`: `delivery_permanent_failures` (additive counter on the incident row, visible alongside alert status and queryable via `TenantTx::list_alert_deliveries`).
     - Structured server log event `alert_delivery_permanent_failure` carrying only fixed non-secret fields (`tenant_id`, `alert_id`, `route_id`, `delivery_id`, `error_code`, `attempts`, optional `http_status`; zero URLs, hostnames, IPs, secrets, or endpoint text).
  6. **Synchronous test-send path (`AL-22`):**
     The test-send entry point (`AlertDeliveryService::test_send_webhook` / `test_send_destination`) executes through the **exact same** `OutboundClient`, `DestinationPolicy`, timeouts, payload ceilings, redirect refusal, TLS verification, and diagnostic redaction as real delivery, enforces `Bounds::outbound_test_send_rate` (`10` per `60 s` per tenant) and `Bounds::outbound_test_send_concurrency` (`4` global), writes zero retry rows to `app.alert_deliveries`, and returns a redacted `TestSendOutcome`.

- **AL-30.** *Versioned webhook payload, route config/secret shape, and channel adapter readiness (`P2.6d` -> `P2.6e`).*
  1. **Webhook route config & secret format:** `alert_routes.config` for `channel = 'webhook'` is a JSON object carrying `{"url": "<https-url>"}` (missing/non-string/invalid fails `invalid_route_config` or `invalid_destination`/`credentials_in_url`/`destination_blocked`). Optional `alert_routes.secret_sealed` (sealed under `SealedPlace::AlertRouteSecret`) stores canonical UTF-8 JSON `{"signing_secret": "<non-empty secret>"}` so `P2.6e` multi-field channel secrets share one forward-compatible JSON envelope; secret bytes are zeroized after computing the HMAC.
  2. **Deterministic versioned webhook payload (`v: 1`):**
     - Carries `v: 1`, `test: bool`, `tenant_id`, `incident_id` (`alert_id`), `event_id` (`alert_events.id`), `event_seq` (`alert_events.seq`), `event_kind` (`alert_events.event_kind`), `state` (`alert_events.state_after`), `flapping` (`alert_events.flapping`), `severity`, `kind` (`alerts.kind`), `title`, `detail`, and `occurred_ms` (`alert_events.occurred_at`).
     - **Snapshot vs coalescing consistency (`AL-4.3`, `AL-17.2`):** `state`, `flapping`, `event_seq`, `event_kind`, and `occurred_ms` always come from immutable `app.alert_events` so retried `opened` events never mutate to `resolved` after recovery. For `kind == "device_offline"` on `opened`/`reopened`, `title`, `severity`, and `detail` come from live `app.alerts` so 60 s coalesced members are included (`AL-17.2`); for all other events, `severity` comes from `alert_events.severity`, `title` from `alerts.title`, and `detail` from `alert_events.detail` (falling back to `alerts.detail` when `alert_events.detail` is `{}`).
     - Test-send emits the same schema with `test: true`, `event_seq: 0`, synthetic zeroed `incident_id`/`event_id`, `event_kind: "test"`, `state: "open"`, `flapping: false`, `severity: "info"`, `kind: "test"`, `title: "OwnRMM test notification"`, `detail: {}`, and `occurred_ms: now_ms`.
     - Headers: `Content-Type: application/json`, `User-Agent: ownrmm-server/1`, and when a signing secret is present, `X-OwnRMM-Signature-256: sha256=<64 lowercase hex chars of HMAC-SHA256(signing_secret, exact_utf8_body_bytes)>` (marked secret so `Debug`/logs never expose it).
  3. **Channel adapter readiness (`P2.6e`):** Non-webhook channel adapters (`smtp`, `discord`, `slack`, `ntfy`, `pushover`) plug into the same `OutboundClient` / validated dialer and `AlertDeliveryWorker` in `P2.6e` (returning `unsupported_channel` permanent failure in `P2.6d` until their `P2.6e` session lands). Because `MT-16` forbids `ON DELETE CASCADE`, `P2.6e` route deletion refuses `409` if `alert_deliveries` rows reference the route (operators disable unused routes instead), and route rename/delete holds `Tenant (8, E)` per `MT-95`.

---

## Independent reading · 2026-12-21 (`P2.6d`)

Done inside the authoring session's run by a fresh-context reader (`Q-87`) across `docs/spec/alerting.md` (`AL-22`–`AL-30`) and `docs/spec/multi-tenancy.md` (`MT-9`, `MT-135`–`MT-137`) against `BUILD.md`, `threat-model.md`, migrations `0002`/`0014`, `authority.rs`, `catalog.rs`, `isolation.rs`, `tenants.rs`, `alerts.rs`, `credentials.rs`, `Cargo.toml`, `check-workspace.sh`, `state.rs`, `serve.rs`, and `ratelimit.rs` without author reasoning. Section 10's permission table was verified unchanged. All 15 findings were incorporated before coding:

- **Closed expired-lease race and agent TLS feature isolation (`AL-27.1`, `AL-29.2`, `MT-136`):** pinned Stage 3 post-lock optimistic guard (`status IN ('pending', 'retrying')`, `attempt_count`, `rate_limit_deferrals`) before any `UPDATE`, bounded Stage 2 claim by free queue slots + in-memory `in_flight_ids` deduplication, and kept `[workspace.dependencies].rustls` free of `tls12` (`PR-2`) while enabling `tls12` solely on `crates/ownrmm-server/Cargo.toml`.
- **Closed URL/IPv4/IPv6/TLS/HTTP SSRF & framing edge cases (`AL-23`, `AL-25`, `AL-26`, `AL-27`):** rejected hostnames whose final label starts with `0-9` (blocking mixed-base `127.0x1` `inet_aton` forms), pinned `?` as an authority terminator and strict IPv6 `]` syntax, separated `ServerName::IpAddress` (no SNI per RFC 6066) from bracketed HTTP `Host`, added dual-stack IPv6/IPv4 address interleaving with TCP-connect-only fallback, ordered `3xx` redirect refusal ahead of `Content-Length`/body reads, bounded `1xx` responses and raw chunked framing/trailers, completed forbidden/validated caller headers (`Keep-Alive`, `Expect`, `tchar`), and completed the closed error-code enum (`200..=299` delivered).
- **Closed worker lock-order, queue-cap, rate-limit, fairness, and snapshot bugs (`AL-29`, `AL-30`, `MT-135`, `MT-136`):** aligned Stage 1 (`Alert -> AlertRoute (E) -> AlertDelivery`) and Stage 3 (`[Alert (E)] -> AlertRoute (E) -> AlertDelivery`) lock orders, gated Stage 1 overflow counters on `rows_affected == 1` with in-tx `active_count` and `lease_until = NULL` on `> 64`-event truncation, pinned integer severity ranking (never SQL text order), unified global+tenant rate limiting under one atomic mutex with PostgreSQL `GREATEST(now() + delay, ...)` skew-proof rescheduling, added non-blocking per-tenant concurrency fairness (`2` of `8`), pinned webhook payload snapshot vs `AL-17.2` coalescing rules and sealed-secret JSON envelope, factored validated dialer + bounded response override (`<= 512 KiB`) for `P2.6e`/`P4.2b`/`P5.4`, added `alert_deliveries`/`alert_routes` CHECK constraints, saturating `i32::MAX` counters, `alert_events (tenant_id, alert_id, id)` composite FK binding, test-send bounds, and clean shutdown semantics.

---

## Independent reading · 2026-12-21 (`P2.6c`)

Done inside the authoring session's run by a fresh-context reader (`Q-87`) across `docs/spec/alerting.md` (`AL-1`–`AL-21`) and `docs/spec/multi-tenancy.md` (`MT-9`, `MT-130`–`MT-134`) against `BUILD.md`, `defender-baseline.md`, migrations `0002`/`0007`/`0013`, `authority.rs`, `devices.rs`, `policy.rs`, `jobs.rs`, `tenants.rs`, `catalog.rs`, `diff.rs`, and `inventory.rs` without author reasoning. Section 10's permission table was verified unchanged. All 18 findings were incorporated before coding:

- **Closed schema, CHECK, and FK defects (`AL-1`, `AL-19`, `MT-130`):** added `'authority_changed'` to `AlertEventKind` and `alert_events_kind`, added `'rule'` to `alert_events.actor_kind`, capped sequence/epoch/version counters to `PR-17` `MAX_INT` (`9007199254740991`), tightened `monitor_states` CHECK constraints (non-negative counters, `flapping = (flap_stable_since IS NOT NULL)`, `NOT (flapping AND phase <> 'open')`, 1-D non-null `flap_transitions_ms`, `kind`/`last_severity`/`last_resolved_*` checks), cleared `last_resolved_*` on reopen (`AL-6.3`), dropped clock-skew-sensitive `recovered_at >= offline_since` on `site_offline_members`, pinned re-drop `ON CONFLICT` updates, and extended `delete_site`'s `in_use` check to `alerts`, `monitor_states`, and `site_offline_members`.
- **Closed `MT-95` lock-order, lifecycle, and sweep lease bugs (`MT-131`, `MT-132`, `AL-17`):** required `Place::Site` `Exclusive` (`FOR NO KEY UPDATE`) in site-offline workers clearing `site_offline_lease_until` (with 5 s clock-skew backoff) so 5-minute leases cannot break the 60 s coalescing window; specified batch vs per-monitor locking for multi-monitor evaluations under `Tenant (8, S)`; specified synchronous cleanup on `revoke_device`, `update_device_placement`, and `archive_tenant`; aligned `x_due_offline_sites` Conditions 1 and 2 as exact complements matching `AL-17.1` plus a 3rd branch waking stuck flapping or 0-member site incidents; added `ORDER BY` and unified `(tenant_id, id)` return columns.
- **Closed state-machine and delivery edge cases (`AL-6`–`AL-9`, `AL-17`, `AL-18`):** reset `flap_stable_since = now_ms` on stale gaps so silence cannot falsely clear flapping; emptied `flap_transitions_ms` on flap clear (`AL-7.4`); pinned `stale_due_at = NULL` on `healthy`/`observation_stale`; added `delivery_watermark_seq` on `app.alerts` so coalesced-away `opened` events never resurrect on reopen; tightened same-timestamp empty-key replay and `saturating_add(300_000)` skew math; pinned `AcknowledgeAlertRequest` empty-note `400`, `alert.acknowledge` audit detail, `version` bump rules, and archived-tenant route statuses.
- **Closed monitor-specific fail-open and API pagination holes (`AL-10`–`AL-17`, `AL-19`, `MT-133`):** switched `AlertListResponse.next_cursor` to composite `<opened_ms>:<uuid>` plus `app.x_sa_alert_totals` for exact `totals`, clamped `p_limit` to `0..=201`, backfilled `alerts.site_id` with `COALESCE(a.site_id, d.site_id)` filtering and composite `(opened_at DESC, id DESC)` indexes; switched `pending_reboot` (`AL-15`) to single canonical heartbeat source with 24 h `stale_after_ms`; guarded all five `AL-14` Defender monitors against `DF-55` empty reports, `Off`/`Passive`/`Error` false exclusion clears, `is_tamper_protected == None` false clears, and derived `active_or_passive_since_ms`; tightened `AL-10`–`AL-13` and `AL-16` boundary/normalization/`Partial` rules and pinned full `AL-17` defaults and integer severity scaling.
