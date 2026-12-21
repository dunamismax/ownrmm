# Alerting and Incident Tracking

Numbered rules for OwnRMM's incident state machine, built-in monitors, site-level device-offline grouping, stable event identifiers, concurrency semantics, and operator alert API (`P2.6c`, `D-20`, `TM-21`, `TM-34`, `TM-37`, `TM-38`, `PR-59`, `PR-110`, `PR-149`, `MT-23`, `MT-84`, `MT-95`, `DF-41`, `DF-56`, `Q-50`).

**Status:** written 2026-12-21 for `P2.6c` (foundation Track `P, D`), reviewed independently (`Q-87`) before coding. Paired with [multi-tenancy.md](multi-tenancy.md#incident-tracking-and-alerts--2026-12-21-p26c) (`MT-130` to `MT-134`), [defender-baseline.md](defender-baseline.md) (`DF-14`, `DF-34`, `DF-41`, `DF-43`, `DF-49`, `DF-56`, `DF-59`, `DF-62`, `DF-65`), [inventory.md](inventory.md) (`IN-1`, `IN-11`, `IN-13`), and [protocol.md](protocol.md) (`PR-51`, `PR-59`, `PR-60`, `PR-160`, `PR-173`).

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

## Independent reading · 2026-12-21 (`P2.6c`)

Done inside the authoring session's run by a fresh-context reader (`Q-87`) across `docs/spec/alerting.md` (`AL-1`–`AL-21`) and `docs/spec/multi-tenancy.md` (`MT-9`, `MT-130`–`MT-134`) against `BUILD.md`, `defender-baseline.md`, migrations `0002`/`0007`/`0013`, `authority.rs`, `devices.rs`, `policy.rs`, `jobs.rs`, `tenants.rs`, `catalog.rs`, `diff.rs`, and `inventory.rs` without author reasoning. Section 10's permission table was verified unchanged. All 18 findings were incorporated before coding:

- **Closed schema, CHECK, and FK defects (`AL-1`, `AL-19`, `MT-130`):** added `'authority_changed'` to `AlertEventKind` and `alert_events_kind`, added `'rule'` to `alert_events.actor_kind`, capped sequence/epoch/version counters to `PR-17` `MAX_INT` (`9007199254740991`), tightened `monitor_states` CHECK constraints (non-negative counters, `flapping = (flap_stable_since IS NOT NULL)`, `NOT (flapping AND phase <> 'open')`, 1-D non-null `flap_transitions_ms`, `kind`/`last_severity`/`last_resolved_*` checks), cleared `last_resolved_*` on reopen (`AL-6.3`), dropped clock-skew-sensitive `recovered_at >= offline_since` on `site_offline_members`, pinned re-drop `ON CONFLICT` updates, and extended `delete_site`'s `in_use` check to `alerts`, `monitor_states`, and `site_offline_members`.
- **Closed `MT-95` lock-order, lifecycle, and sweep lease bugs (`MT-131`, `MT-132`, `AL-17`):** required `Place::Site` `Exclusive` (`FOR NO KEY UPDATE`) in site-offline workers clearing `site_offline_lease_until` (with 5 s clock-skew backoff) so 5-minute leases cannot break the 60 s coalescing window; specified batch vs per-monitor locking for multi-monitor evaluations under `Tenant (8, S)`; specified synchronous cleanup on `revoke_device`, `update_device_placement`, and `archive_tenant`; aligned `x_due_offline_sites` Conditions 1 and 2 as exact complements matching `AL-17.1` plus a 3rd branch waking stuck flapping or 0-member site incidents; added `ORDER BY` and unified `(tenant_id, id)` return columns.
- **Closed state-machine and delivery edge cases (`AL-6`–`AL-9`, `AL-17`, `AL-18`):** reset `flap_stable_since = now_ms` on stale gaps so silence cannot falsely clear flapping; emptied `flap_transitions_ms` on flap clear (`AL-7.4`); pinned `stale_due_at = NULL` on `healthy`/`observation_stale`; added `delivery_watermark_seq` on `app.alerts` so coalesced-away `opened` events never resurrect on reopen; tightened same-timestamp empty-key replay and `saturating_add(300_000)` skew math; pinned `AcknowledgeAlertRequest` empty-note `400`, `alert.acknowledge` audit detail, `version` bump rules, and archived-tenant route statuses.
- **Closed monitor-specific fail-open and API pagination holes (`AL-10`–`AL-17`, `AL-19`, `MT-133`):** switched `AlertListResponse.next_cursor` to composite `<opened_ms>:<uuid>` plus `app.x_sa_alert_totals` for exact `totals`, clamped `p_limit` to `0..=201`, backfilled `alerts.site_id` with `COALESCE(a.site_id, d.site_id)` filtering and composite `(opened_at DESC, id DESC)` indexes; switched `pending_reboot` (`AL-15`) to single canonical heartbeat source with 24 h `stale_after_ms`; guarded all five `AL-14` Defender monitors against `DF-55` empty reports, `Off`/`Passive`/`Error` false exclusion clears, `is_tamper_protected == None` false clears, and derived `active_or_passive_since_ms`; tightened `AL-10`–`AL-13` and `AL-16` boundary/normalization/`Partial` rules and pinned full `AL-17` defaults and integer severity scaling.
