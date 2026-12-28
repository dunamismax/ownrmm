//! Agent-side endpoint inventory persistence, change detection, coalescing, and chunked delivery
//! (`docs/spec/inventory.md`, IN-1 to IN-15; `docs/spec/protocol.md`, PR-163 to PR-167; `P1.6f`).
//!
//! Responsibilities:
//! - Persist per-section monotonic `generation`, canonical `section_sha256`, `collected_at_ms`,
//!   `time_source`, last server-acknowledged `(acked_generation, acked_sha256)`, and `force_send`
//!   state atomically inside `inventory.cache` (`TM-40`).
//! - Persist the latest unacknowledged canonical snapshot per section in `inventory/<section>.snap`
//!   so offline mutations coalesce to the newest complete snapshot and survive restarts without
//!   dropping lost-ack sections (`IN-9`, `P1.6f`).
//! - Send a section **only** when its canonical `section_sha256` changed compared to the last
//!   server-acknowledged hash, except for the full send after enrollment and once a day (24 hours
//!   on the injected monotonic clock, `P1.6f`, `IN-9`).
//! - Respect the server's one in-flight multi-chunk assembly per connection (`IN-9`), probe chunk 0
//!   first so multi-chunk `unchanged` refreshes stop after chunk 0 without sending chunks `1..N`,
//!   recover from dropped chunks (`missing_chunks`), 15-second lost `inventory.ack` timeouts, and
//!   `stale` cache-wipe responses (`accepted_generation + 1`), and pace sends within
//!   `frames_per_second_to_server`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use ownrmm_proto::channel::AgentFrame;
use ownrmm_proto::encoding::{Bytes, Sha256Hex, b64_decode, b64_encode};
use ownrmm_proto::inventory::{
    INVENTORY_ASSEMBLY_TIMEOUT_MS, INVENTORY_CHUNK_BYTES, INVENTORY_MAX_CHUNKS, INVENTORY_MAX_SECTION_BYTES,
    InventoryAck, InventoryAckStatus, InventoryChunk, InventoryDailyServices, InventoryRejectReason, InventorySection,
    InventorySectionData, InventoryTimeSource, section_hash,
};
use ownrmm_proto::json::{self, MAX_INT, Value};
use ownrmm_proto::limits::EffectiveLimits;

use crate::agent::ChannelSession;
use crate::clock::{RandomSource, ServerTimeEstimator};
use crate::os::{AgentDriver, InventoryClock, LogEvent, Storage, StorageError};
use crate::store::{
    AgentStore, AtomicWriteStage, StoreError, can_read, cleanup_stale_temps, open_record, seal_record, write_atomic,
    write_atomic_staged,
};
use crate::transport::TransportError;

/// Logical path for the atomic inventory sync metadata cache (`TM-40`).
pub const INVENTORY_STATE_PATH: &str = "inventory.cache";
/// Logical directory holding pending unacknowledged canonical section snapshots.
pub const INVENTORY_DIR: &str = "inventory";

/// Record kind tag for `inventory.cache`.
const KIND_INVENTORY_STATE: &str = "inventory_state";
/// Record kind tag for `inventory/<section>.snap`.
const KIND_INVENTORY_SNAPSHOT: &str = "inventory_snapshot";

/// Maximum encoded size of `inventory.cache` (at most 7 section metadata rows + integrity envelope).
const MAX_INVENTORY_STATE_RECORD_BYTES: usize = 32 * 1024;
/// Maximum encoded size of one `inventory/<section>.snap` (1 MiB canonical JSON -> ~1.37 MiB base64url + envelope).
const MAX_INVENTORY_SNAPSHOT_RECORD_BYTES: usize = 2 * 1024 * 1024;
/// Maximum inner payload size of `inventory/<section>.snap` before outer envelope base64url encoding.
const MAX_INVENTORY_SNAPSHOT_PAYLOAD_BYTES: usize = 1_500_000;

/// Default routine inventory change-detection interval: 15 minutes (`P1.6f`).
pub const DEFAULT_INVENTORY_COLLECT_INTERVAL_MS: u64 = 15 * 60 * 1_000;
/// Default full-refresh interval: once a day (24 hours on the monotonic clock, `P1.6f`, `IN-9`).
pub const DEFAULT_INVENTORY_FULL_REFRESH_INTERVAL_MS: u64 = 24 * 60 * 60 * 1_000;
/// Default lost-`inventory.ack` retry timeout: 15 seconds (`IN-9`).
pub const DEFAULT_INVENTORY_ACK_TIMEOUT_MS: u64 = 15_000;

/// Backoff after `inventory.ack` `rejected` (`assembly_busy`) before retrying chunk 0.
const ASSEMBLY_BUSY_BACKOFF_MS: u64 = 5_000;
/// Backoff after `inventory.ack` `rejected` (`inconsistent_chunk`) before restarting from chunk 0.
const INCONSISTENT_CHUNK_BACKOFF_MS: u64 = 1_000;
/// Backoff after `inventory.ack` `rejected` (`archived_tenant`).
const ARCHIVED_TENANT_BACKOFF_MS: u64 = 15 * 60 * 1_000;
/// Backoff after `inventory.ack` `rejected` (`hash_mismatch`/`size_mismatch`/`invalid_payload`) or server error.
const PAYLOAD_REJECTED_BACKOFF_MS: u64 = 60_000;
/// Margin below the server's 30-second assembly deadline (`IN-9`) at which an agent retry restarts from chunk 0.
const ASSEMBLY_RESTART_THRESHOLD_MS: u64 = INVENTORY_ASSEMBLY_TIMEOUT_MS.saturating_sub(5_000);
/// Poll interval while a non-blocking OS inventory collector thread is running.
const COLLECT_POLL_WAKE_MS: u64 = 100;

/// Logical path for a section's pending canonical snapshot file.
#[must_use]
pub fn inventory_snapshot_path(section: InventorySection) -> String {
    format!("{INVENTORY_DIR}/{}.snap", section.as_str())
}

// ---------------------------------------------------------------------------------------------------------
// Durable per-section state (`inventory.cache` + `inventory/<section>.snap`)
// ---------------------------------------------------------------------------------------------------------

/// Durable synchronization state for one of the seven `inventory.v1` sections (`IN-9`, `P1.6f`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionSyncState {
    /// Current monotonic generation counter (`>= 1`).
    pub generation: u64,
    /// Domain-separated SHA-256 of the latest collected canonical bytes (`IN-6`).
    pub section_sha256: Sha256Hex,
    /// Endpoint collection timestamp in Unix milliseconds (`IN-10`).
    pub collected_at_ms: u64,
    /// Source clock classification (`IN-10`).
    pub time_source: InventoryTimeSource,
    /// Canonical byte length of the latest collected section (`1..=1_048_576`).
    pub total_bytes: u32,
    /// Last generation acknowledged by the server (`accepted` or `unchanged`), if any.
    pub acked_generation: Option<u64>,
    /// Last canonical hash acknowledged by the server, if any.
    pub acked_sha256: Option<Sha256Hex>,
    /// Whether this section must be delivered even when `section_sha256 == acked_sha256`
    /// (initial post-enrollment send or 24-hour daily full refresh).
    pub force_send: bool,
    /// Whether `inventory/<section>.snap` is expected on disk for pending delivery.
    pub has_snapshot_file: bool,
}

impl SectionSyncState {
    /// Returns `true` if this section still needs to be delivered and acknowledged by the server.
    #[must_use]
    pub fn needs_delivery(&self) -> bool {
        self.force_send
            || self.acked_generation != Some(self.generation)
            || self.acked_sha256 != Some(self.section_sha256)
    }
}

/// Outcome of recording a newly collected inventory section into [`InventoryStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordOutcome {
    /// Hash matched the last acknowledged snapshot on a routine cycle: wrote nothing, sent nothing.
    UnchangedSkipped,
    /// Hash matched an already-pending unacknowledged snapshot with its file intact on disk.
    AlreadyPending {
        /// Existing generation retained.
        generation: u64,
    },
    /// Snapshot was persisted and queued for delivery (either a new hash or a forced full refresh).
    Queued {
        /// Generation assigned to the queued snapshot.
        generation: u64,
        /// `true` when the section hash changed (or was collected for the first time); `false` on an
        /// unchanged forced refresh or snapshot repair.
        changed: bool,
    },
}

/// IN-9. Absence means a read is still owed. A pending receipt belongs to the current
/// snapshot only. A receipt survives later routine changes until the whole pass finishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Progress {
    Pending,
    Received,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Refresh {
    progress: BTreeMap<InventorySection, Progress>,
    cycle_ms: Option<u64>,
}

impl Refresh {
    fn forget_pending(&mut self, section: InventorySection) {
        if self.progress.get(&section) == Some(&Progress::Pending) {
            self.progress.remove(&section);
        }
    }

    fn complete(&self) -> bool {
        InventorySection::ALL.iter().all(|s| self.progress.get(s) == Some(&Progress::Received))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CollectionKind {
    Routine,
    Force,
    Scheduled,
    Repair,
}

/// Durable inventory tracking store embedded inside [`AgentStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryStore {
    sections: BTreeMap<InventorySection, SectionSyncState>,
    needs_initial_full_send: bool,
    last_full_refresh_server_ms: Option<u64>,
    refresh: Option<Refresh>,
}

impl Default for InventoryStore {
    fn default() -> Self {
        Self::empty()
    }
}

impl InventoryStore {
    /// Creates an empty store awaiting initial post-enrollment full delivery of all 7 sections.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            sections: BTreeMap::new(),
            needs_initial_full_send: true,
            last_full_refresh_server_ms: None,
            refresh: None,
        }
    }

    /// Loads `inventory.cache` from `storage`, cleaning up any stale temporary files in `inventory/`.
    ///
    /// Returns `(store, corrupt, stale_temps_removed)`. A corrupt `inventory.cache` resets cleanly to
    /// [`Self::empty()`] so the next session sends full inventory and reconciles generations via `IN-9`'s
    /// `stale` recovery without ever affecting `policy.cache`, `results.spool`, or `job.journal`.
    #[must_use]
    pub fn open(storage: &dyn Storage) -> (Self, bool, usize) {
        let stale_temps = cleanup_stale_temps(storage, INVENTORY_DIR);
        match storage.read_file(INVENTORY_STATE_PATH, MAX_INVENTORY_STATE_RECORD_BYTES) {
            Ok(raw) => match decode_inventory_state(&raw) {
                Ok(store) => (store, false, stale_temps),
                Err(_) => (Self::empty(), true, stale_temps),
            },
            Err(StorageError::NotFound) => (Self::empty(), false, stale_temps),
            Err(_) => (Self::empty(), true, stale_temps),
        }
    }

    /// Per-section durable state table.
    #[must_use]
    pub const fn sections(&self) -> &BTreeMap<InventorySection, SectionSyncState> {
        &self.sections
    }

    /// Durable state for one section, if it has ever been collected.
    #[must_use]
    pub fn section(&self, section: InventorySection) -> Option<&SectionSyncState> {
        self.sections.get(&section)
    }

    /// Whether the agent still owes a full post-enrollment inventory send across all 7 sections.
    #[must_use]
    pub fn needs_initial_full_send(&self) -> bool {
        self.needs_initial_full_send || self.sections.len() < InventorySection::ALL.len()
    }

    /// Server timestamp (Unix ms) when the last full refresh completed across all 7 sections, if known.
    #[must_use]
    pub const fn last_full_refresh_server_ms(&self) -> Option<u64> {
        self.last_full_refresh_server_ms
    }

    /// Number of sections currently awaiting server acknowledgment.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.sections.values().filter(|s| s.needs_delivery()).count()
    }

    /// Returns the first section in fixed `InventorySection::ALL` order that needs delivery and is not
    /// currently backed off.
    #[must_use]
    pub fn next_pending_section(
        &self,
        mono_now_ms: u64,
        retry_after: &BTreeMap<InventorySection, u64>,
    ) -> Option<InventorySection> {
        for &sec in &InventorySection::ALL {
            if let Some(entry) = self.sections.get(&sec)
                && entry.needs_delivery()
                && retry_after.get(&sec).is_none_or(|&at| mono_now_ms >= at)
            {
                return Some(sec);
            }
        }
        None
    }

    /// Clears all persisted inventory sync state and snapshot files (called on `--reset-identity` or when
    /// re-enrollment assigns a brand-new `device_id`, `Q-55`, `PR-41`, `PR-133`, `MT-6`).
    pub fn reset(&mut self, storage: &dyn Storage) {
        self.sections.clear();
        self.needs_initial_full_send = true;
        self.last_full_refresh_server_ms = None;
        self.refresh = None;
        let _ = storage.remove_file(INVENTORY_STATE_PATH);
        let _ = storage.remove_dir(INVENTORY_DIR);
    }

    /// Canonicalises, hashes, and records one collected inventory section (`IN-5`, `IN-6`, `IN-9`, `P1.6f`).
    ///
    /// - When the hash matches the last acknowledged state and `force_full_refresh == false`, writes nothing
    ///   to disk and returns [`RecordOutcome::UnchangedSkipped`].
    /// - When the hash changed, increments `generation` by 1 and atomically replaces `inventory/<section>.snap`
    ///   (coalescing multiple offline mutations to the single newest complete snapshot).
    /// - When the hash is unchanged on a daily/initial full refresh (`force_full_refresh == true`), preserves
    ///   `generation` without incrementing (`IN-9`), writes the snapshot, and marks `force_send = true`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if `section_data` fails validation/bounds, `generation` would exceed `MAX_INT`,
    /// or atomic storage persistence fails.
    pub fn record_collected(
        &mut self,
        storage: &dyn Storage,
        section_data: &InventorySectionData,
        collected_at_ms: u64,
        time_source: InventoryTimeSource,
        force_full_refresh: bool,
        rng: &dyn RandomSource,
    ) -> Result<RecordOutcome, StoreError> {
        let kind = if force_full_refresh { CollectionKind::Force } else { CollectionKind::Routine };
        self.record(storage, section_data, collected_at_ms, time_source, kind, rng)
    }

    fn record(
        &mut self,
        storage: &dyn Storage,
        section_data: &InventorySectionData,
        collected_at_ms: u64,
        time_source: InventoryTimeSource,
        kind: CollectionKind,
        rng: &dyn RandomSource,
    ) -> Result<RecordOutcome, StoreError> {
        let force_full_refresh = matches!(kind, CollectionKind::Force | CollectionKind::Scheduled);
        const MAX_JSON_U64: u64 = MAX_INT as u64;
        let mut normalized = section_data.clone();
        normalized.canonicalize();
        let canonical_bytes = normalized.canonical_bytes().map_err(|_| StoreError::EncodeFailed)?;
        if canonical_bytes.is_empty() || canonical_bytes.len() > INVENTORY_MAX_SECTION_BYTES {
            return Err(StoreError::EncodeFailed);
        }
        let total_bytes = u32::try_from(canonical_bytes.len()).map_err(|_| StoreError::EncodeFailed)?;
        let section = normalized.section();
        let new_sha = section_hash(section, &canonical_bytes);
        let clamped_collected_at = collected_at_ms.min(MAX_JSON_U64);

        let (next_entry, changed) = match self.sections.get(&section) {
            None => (
                SectionSyncState {
                    generation: 1,
                    section_sha256: new_sha,
                    collected_at_ms: clamped_collected_at,
                    time_source,
                    total_bytes,
                    acked_generation: None,
                    acked_sha256: None,
                    force_send: true,
                    has_snapshot_file: true,
                },
                true,
            ),
            Some(existing) if existing.section_sha256 != new_sha => {
                let next_gen = existing
                    .generation
                    .checked_add(1)
                    .filter(|&g| g <= MAX_JSON_U64)
                    .ok_or(StoreError::EncodeFailed)?;
                (
                    SectionSyncState {
                        generation: next_gen,
                        section_sha256: new_sha,
                        collected_at_ms: clamped_collected_at,
                        time_source,
                        total_bytes,
                        acked_generation: existing.acked_generation,
                        acked_sha256: existing.acked_sha256,
                        force_send: existing.force_send || force_full_refresh,
                        has_snapshot_file: true,
                    },
                    true,
                )
            }
            Some(existing) => {
                // Hash is identical: NEVER increment `generation` (`IN-9`).
                if !force_full_refresh && !existing.needs_delivery() {
                    return Ok(RecordOutcome::UnchangedSkipped);
                }
                if !force_full_refresh && existing.has_snapshot_file {
                    return Ok(RecordOutcome::AlreadyPending { generation: existing.generation });
                }
                (
                    SectionSyncState {
                        generation: existing.generation,
                        section_sha256: existing.section_sha256,
                        collected_at_ms: clamped_collected_at,
                        time_source,
                        total_bytes,
                        acked_generation: existing.acked_generation,
                        acked_sha256: existing.acked_sha256,
                        force_send: existing.force_send || force_full_refresh,
                        has_snapshot_file: true,
                    },
                    false,
                )
            }
        };

        // 1. Write snapshot file atomically first so `inventory.cache` never points to a missing snapshot.
        let snap_path = inventory_snapshot_path(section);
        let snap_record = encode_snapshot(section, next_entry.generation, next_entry.section_sha256, &canonical_bytes)?;
        write_atomic(storage, &snap_path, &snap_record, rng)?;

        // 2. Atomically update `inventory.cache`.
        let mut refresh = self.refresh.clone();
        if kind == CollectionKind::Scheduled {
            let pass = refresh.get_or_insert_default();
            if section == InventorySection::Services
                && let Some(last) = self.last_full_refresh_server_ms
            {
                if time_source == InventoryTimeSource::ServerEstimate
                    && collected_at_ms > last
                    && pass.cycle_ms.is_none_or(|start| start <= collected_at_ms)
                {
                    pass.cycle_ms.get_or_insert(collected_at_ms);
                    pass.progress.insert(section, Progress::Pending);
                } else {
                    pass.forget_pending(section);
                }
            } else {
                pass.progress.insert(section, Progress::Pending);
            }
        } else if let Some(pass) = &mut refresh {
            pass.forget_pending(section);
        }
        let mut next_sections = self.sections.clone();
        let assigned_gen = next_entry.generation;
        next_sections.insert(section, next_entry);
        let encoded_state = encode_inventory_state(
            &next_sections,
            self.needs_initial_full_send,
            self.last_full_refresh_server_ms,
            refresh.as_ref(),
        )?;
        if let Err((stage, err)) = write_atomic_staged(storage, INVENTORY_STATE_PATH, &encoded_state, rng) {
            if stage == AtomicWriteStage::PreReplace && !self.sections.contains_key(&section) {
                let _ = storage.remove_file(&snap_path);
            }
            return Err(err);
        }

        self.sections = next_sections;
        self.refresh = refresh;
        Ok(RecordOutcome::Queued { generation: assigned_gen, changed })
    }

    /// Reads and verifies the pending canonical snapshot bytes for `section` against `inventory.cache`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the section has no state, the file is missing, or integrity/binding fails.
    pub fn read_snapshot(&self, storage: &dyn Storage, section: InventorySection) -> Result<Vec<u8>, StoreError> {
        let Some(entry) = self.sections.get(&section) else {
            return Err(StoreError::Storage(StorageError::NotFound));
        };
        let path = inventory_snapshot_path(section);
        let raw = storage.read_file(&path, MAX_INVENTORY_SNAPSHOT_RECORD_BYTES)?;
        decode_snapshot(&raw, section, entry.generation, entry.section_sha256, entry.total_bytes)
    }

    /// Marks `ack.section` as acknowledged (`accepted` or `unchanged`) if `ack` matches the currently tracked
    /// `(generation, section_sha256)`, persists `inventory.cache` atomically, and removes the now-delivered
    /// `.snap` file (`IN-9`).
    ///
    /// Returns `Ok(true)` if state advanced, or `Ok(false)` if `ack` belonged to an older generation.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if persisting `inventory.cache` fails (leaving prior state intact).
    pub fn mark_acknowledged(
        &mut self,
        storage: &dyn Storage,
        ack: &InventoryAck,
        server_now_ms: Option<u64>,
        completing_full_refresh: bool,
        rng: &dyn RandomSource,
    ) -> Result<bool, StoreError> {
        let Some(existing) = self.sections.get(&ack.section) else {
            return Ok(false);
        };
        if existing.generation != ack.generation || existing.section_sha256 != ack.section_sha256 {
            return Ok(false);
        }

        let mut next = self.clone();
        if let Some(entry) = next.sections.get_mut(&ack.section) {
            entry.acked_generation = Some(ack.generation);
            entry.acked_sha256 = Some(ack.section_sha256);
            entry.force_send = false;
            entry.has_snapshot_file = false;
        }
        if let Some(pass) = &mut next.refresh
            && let Some(progress) = pass.progress.get_mut(&ack.section)
        {
            *progress = Progress::Received;
        }
        if completing_full_refresh {
            next.finish_if_ready(server_now_ms);
        }
        next.save(storage, rng)?;
        *self = next;
        let _ = storage.remove_file(&inventory_snapshot_path(ack.section));
        Ok(true)
    }

    fn save(&self, storage: &dyn Storage, rng: &dyn RandomSource) -> Result<(), StoreError> {
        let encoded = encode_inventory_state(
            &self.sections,
            self.needs_initial_full_send,
            self.last_full_refresh_server_ms,
            self.refresh.as_ref(),
        )?;
        write_atomic(storage, INVENTORY_STATE_PATH, &encoded, rng)
    }

    fn finish_if_ready(&mut self, now: Option<u64>) -> bool {
        if let Some(now) = now
            && let Some(pass) = &self.refresh
            && pass.complete()
            && pass.cycle_ms.is_none_or(|cycle| cycle <= now)
            && self.last_full_refresh_server_ms.is_none_or(|last| last < now)
        {
            self.needs_initial_full_send = false;
            self.last_full_refresh_server_ms = Some(now);
            self.refresh = None;
            return true;
        }
        false
    }

    /// Advances a section's local generation to `accepted_generation + 1` after a `stale` server reply
    /// (`IN-9`: recovers cleanly when local `inventory.cache` was wiped or rewound).
    ///
    /// Returns `Ok(Some(new_generation))` if generation advanced, or `Ok(None)` if local generation was
    /// already strictly greater than `accepted_generation`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if `accepted_generation + 1` exceeds `MAX_INT` or persisting fails.
    pub fn bump_generation_after_stale(
        &mut self,
        storage: &dyn Storage,
        section: InventorySection,
        accepted_generation: u64,
        rng: &dyn RandomSource,
    ) -> Result<Option<u64>, StoreError> {
        const MAX_JSON_U64: u64 = MAX_INT as u64;
        let Some(existing) = self.sections.get(&section) else {
            return Ok(None);
        };
        if existing.generation > accepted_generation {
            return Ok(None);
        }
        let next_gen =
            accepted_generation.checked_add(1).filter(|&g| g <= MAX_JSON_U64).ok_or(StoreError::EncodeFailed)?;

        let existing_bytes = self.read_snapshot(storage, section).ok();
        let has_snapshot_file = if let Some(bytes) = existing_bytes {
            let snap_record = encode_snapshot(section, next_gen, existing.section_sha256, &bytes)?;
            write_atomic(storage, &inventory_snapshot_path(section), &snap_record, rng)?;
            true
        } else {
            false
        };

        let mut next_sections = self.sections.clone();
        if let Some(entry) = next_sections.get_mut(&section) {
            entry.generation = next_gen;
            entry.has_snapshot_file = has_snapshot_file;
        }
        let encoded = encode_inventory_state(
            &next_sections,
            self.needs_initial_full_send,
            self.last_full_refresh_server_ms,
            self.refresh.as_ref(),
        )?;
        write_atomic(storage, INVENTORY_STATE_PATH, &encoded, rng)?;

        self.sections = next_sections;
        Ok(Some(next_gen))
    }

    /// Marks `has_snapshot_file = false` for `section` when its on-disk `.snap` file was missing or corrupt,
    /// allowing the next collection pass to regenerate it without bumping `generation`.
    pub fn mark_snapshot_missing(&mut self, storage: &dyn Storage, section: InventorySection, rng: &dyn RandomSource) {
        let Some(existing) = self.sections.get(&section) else {
            return;
        };
        if !existing.has_snapshot_file {
            return;
        }
        let mut next_sections = self.sections.clone();
        if let Some(entry) = next_sections.get_mut(&section) {
            entry.has_snapshot_file = false;
        }
        if let Ok(encoded) = encode_inventory_state(
            &next_sections,
            self.needs_initial_full_send,
            self.last_full_refresh_server_ms,
            self.refresh.as_ref(),
        ) && write_atomic(storage, INVENTORY_STATE_PATH, &encoded, rng).is_ok()
        {
            self.sections = next_sections;
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// Canonical integrity-tagged encoding for `inventory.cache` and `inventory/<section>.snap`
// ---------------------------------------------------------------------------------------------------------

fn u64_to_json_int(v: u64) -> Result<Value, StoreError> {
    if v > MAX_INT as u64 {
        return Err(StoreError::EncodeFailed);
    }
    i64::try_from(v).map(Value::Int).map_err(|_| StoreError::EncodeFailed)
}

fn json_int_to_u64(v: Option<&Value>) -> Result<u64, StoreError> {
    match v {
        Some(Value::Int(n)) if *n >= 0 => Ok(n.unsigned_abs()),
        _ => Err(StoreError::Corrupt),
    }
}

fn encode_inventory_state(
    sections: &BTreeMap<InventorySection, SectionSyncState>,
    needs_initial_full_send: bool,
    last_full_refresh_server_ms: Option<u64>,
    refresh: Option<&Refresh>,
) -> Result<Vec<u8>, StoreError> {
    let mut sec_map = BTreeMap::new();
    for (&section, st) in sections {
        let mut obj = BTreeMap::new();
        obj.insert("generation".to_owned(), u64_to_json_int(st.generation)?);
        obj.insert("section_sha256".to_owned(), Value::Str(st.section_sha256.to_string()));
        obj.insert("collected_at_ms".to_owned(), u64_to_json_int(st.collected_at_ms)?);
        obj.insert("time_source".to_owned(), Value::Str(st.time_source.as_str().to_owned()));
        obj.insert("total_bytes".to_owned(), u64_to_json_int(u64::from(st.total_bytes))?);
        if let Some(ag) = st.acked_generation {
            obj.insert("acked_generation".to_owned(), u64_to_json_int(ag)?);
        }
        if let Some(asha) = st.acked_sha256 {
            obj.insert("acked_sha256".to_owned(), Value::Str(asha.to_string()));
        }
        obj.insert("force_send".to_owned(), Value::Bool(st.force_send));
        obj.insert("has_snapshot_file".to_owned(), Value::Bool(st.has_snapshot_file));
        sec_map.insert(section.as_str().to_owned(), Value::Object(obj));
    }

    let mut root = BTreeMap::new();
    root.insert("needs_initial_full_send".to_owned(), Value::Bool(needs_initial_full_send));
    if let Some(ts) = last_full_refresh_server_ms {
        root.insert("last_full_refresh_server_ms".to_owned(), u64_to_json_int(ts)?);
    }
    root.insert("sections".to_owned(), Value::Object(sec_map));
    if let Some(pass) = refresh {
        let progress = pass
            .progress
            .iter()
            .map(|(section, state)| (section.as_str().to_owned(), Value::Bool(*state == Progress::Received)))
            .collect();
        root.insert("refresh_receipts".to_owned(), Value::Object(progress));
        if let Some(cycle) = pass.cycle_ms {
            root.insert("cycle_ms".to_owned(), u64_to_json_int(cycle)?);
        }
    }

    let payload = json::to_canonical(&Value::Object(root));
    seal_record(KIND_INVENTORY_STATE, &payload, MAX_INVENTORY_STATE_RECORD_BYTES)
}

fn decode_inventory_state(raw: &[u8]) -> Result<InventoryStore, StoreError> {
    let payload =
        open_record(KIND_INVENTORY_STATE, raw, MAX_INVENTORY_STATE_RECORD_BYTES, MAX_INVENTORY_STATE_RECORD_BYTES)?;
    let Value::Object(root) =
        json::parse(&payload, MAX_INVENTORY_STATE_RECORD_BYTES).map_err(|_| StoreError::Corrupt)?
    else {
        return Err(StoreError::Corrupt);
    };
    let Some(Value::Bool(needs_initial_full_send)) = root.get("needs_initial_full_send") else {
        return Err(StoreError::Corrupt);
    };
    let last_full_refresh_server_ms = match root.get("last_full_refresh_server_ms") {
        None => None,
        Some(v) => Some(json_int_to_u64(Some(v))?),
    };
    let Some(Value::Object(sec_map)) = root.get("sections") else {
        return Err(StoreError::Corrupt);
    };
    if sec_map.len() > InventorySection::ALL.len() {
        return Err(StoreError::Corrupt);
    }

    let mut sections = BTreeMap::new();
    for (name, val) in sec_map {
        let section = InventorySection::parse(name).ok_or(StoreError::Corrupt)?;
        let Value::Object(obj) = val else {
            return Err(StoreError::Corrupt);
        };
        let generation = json_int_to_u64(obj.get("generation"))?;
        if generation < 1 {
            return Err(StoreError::Corrupt);
        }
        let Some(Value::Str(sha_str)) = obj.get("section_sha256") else {
            return Err(StoreError::Corrupt);
        };
        let section_sha256 = Sha256Hex::parse(sha_str).map_err(|_| StoreError::Corrupt)?;
        let collected_at_ms = json_int_to_u64(obj.get("collected_at_ms"))?;
        let Some(Value::Str(ts_str)) = obj.get("time_source") else {
            return Err(StoreError::Corrupt);
        };
        let time_source = InventoryTimeSource::parse(ts_str).ok_or(StoreError::Corrupt)?;
        let total_bytes_u64 = json_int_to_u64(obj.get("total_bytes"))?;
        if total_bytes_u64 == 0 || total_bytes_u64 > INVENTORY_MAX_SECTION_BYTES as u64 {
            return Err(StoreError::Corrupt);
        }
        let total_bytes = u32::try_from(total_bytes_u64).map_err(|_| StoreError::Corrupt)?;

        let acked_generation = match obj.get("acked_generation") {
            None => None,
            Some(v) => {
                let g = json_int_to_u64(Some(v))?;
                if g < 1 {
                    return Err(StoreError::Corrupt);
                }
                Some(g)
            }
        };
        let acked_sha256 = match obj.get("acked_sha256") {
            None => None,
            Some(Value::Str(s)) => Some(Sha256Hex::parse(s).map_err(|_| StoreError::Corrupt)?),
            Some(_) => return Err(StoreError::Corrupt),
        };
        if acked_generation.is_some() != acked_sha256.is_some() {
            return Err(StoreError::Corrupt);
        }
        let Some(Value::Bool(force_send)) = obj.get("force_send") else {
            return Err(StoreError::Corrupt);
        };
        let Some(Value::Bool(has_snapshot_file)) = obj.get("has_snapshot_file") else {
            return Err(StoreError::Corrupt);
        };
        sections.insert(
            section,
            SectionSyncState {
                generation,
                section_sha256,
                collected_at_ms,
                time_source,
                total_bytes,
                acked_generation,
                acked_sha256,
                force_send: *force_send,
                has_snapshot_file: *has_snapshot_file,
            },
        );
    }

    // Older records carry no pass evidence. Their previous completion, if present,
    // still sets the next deadline. Never infer a daily receipt from force_send.
    let refresh = match root.get("refresh_receipts") {
        None if !root.contains_key("cycle_ms") => None,
        Some(Value::Object(receipts)) if receipts.len() <= InventorySection::ALL.len() => {
            let mut pass = Refresh::default();
            for (name, received) in receipts {
                let section = InventorySection::parse(name).ok_or(StoreError::Corrupt)?;
                let entry = sections.get(&section).ok_or(StoreError::Corrupt)?;
                let progress = match received {
                    Value::Bool(true) if entry.acked_generation.is_some() => Progress::Received,
                    Value::Bool(false) if entry.needs_delivery() => Progress::Pending,
                    _ => return Err(StoreError::Corrupt),
                };
                pass.progress.insert(section, progress);
            }
            if let Some(value) = root.get("cycle_ms") {
                let cycle = json_int_to_u64(Some(value))?;
                if last_full_refresh_server_ms.is_none_or(|last| last >= cycle)
                    || !sections.contains_key(&InventorySection::Services)
                {
                    return Err(StoreError::Corrupt);
                }
                pass.cycle_ms = Some(cycle);
            }
            if last_full_refresh_server_ms.is_some()
                && pass.progress.contains_key(&InventorySection::Services)
                && pass.cycle_ms.is_none()
            {
                return Err(StoreError::Corrupt);
            }
            Some(pass)
        }
        _ => return Err(StoreError::Corrupt),
    };
    Ok(InventoryStore {
        sections,
        needs_initial_full_send: *needs_initial_full_send,
        last_full_refresh_server_ms,
        refresh,
    })
}

fn encode_snapshot(
    section: InventorySection,
    generation: u64,
    section_sha256: Sha256Hex,
    canonical_bytes: &[u8],
) -> Result<Vec<u8>, StoreError> {
    let mut obj = BTreeMap::new();
    obj.insert("data".to_owned(), Value::Str(b64_encode(canonical_bytes)));
    obj.insert("generation".to_owned(), u64_to_json_int(generation)?);
    obj.insert("section".to_owned(), Value::Str(section.as_str().to_owned()));
    obj.insert("section_sha256".to_owned(), Value::Str(section_sha256.to_string()));
    let payload = json::to_canonical(&Value::Object(obj));
    seal_record(KIND_INVENTORY_SNAPSHOT, &payload, MAX_INVENTORY_SNAPSHOT_RECORD_BYTES)
}

fn decode_snapshot(
    raw: &[u8],
    expected_section: InventorySection,
    expected_generation: u64,
    expected_sha256: Sha256Hex,
    expected_total_bytes: u32,
) -> Result<Vec<u8>, StoreError> {
    let payload = open_record(
        KIND_INVENTORY_SNAPSHOT,
        raw,
        MAX_INVENTORY_SNAPSHOT_RECORD_BYTES,
        MAX_INVENTORY_SNAPSHOT_PAYLOAD_BYTES,
    )?;
    let Value::Object(obj) =
        json::parse(&payload, MAX_INVENTORY_SNAPSHOT_PAYLOAD_BYTES).map_err(|_| StoreError::Corrupt)?
    else {
        return Err(StoreError::Corrupt);
    };
    let Some(Value::Str(sec_str)) = obj.get("section") else {
        return Err(StoreError::Corrupt);
    };
    if InventorySection::parse(sec_str) != Some(expected_section) {
        return Err(StoreError::KindMismatch);
    }
    let gen_val = json_int_to_u64(obj.get("generation"))?;
    if gen_val != expected_generation {
        return Err(StoreError::IntegrityMismatch);
    }
    let Some(Value::Str(sha_str)) = obj.get("section_sha256") else {
        return Err(StoreError::Corrupt);
    };
    let sha = Sha256Hex::parse(sha_str).map_err(|_| StoreError::Corrupt)?;
    if sha != expected_sha256 {
        return Err(StoreError::IntegrityMismatch);
    }
    let Some(Value::Str(data_b64)) = obj.get("data") else {
        return Err(StoreError::Corrupt);
    };
    let bytes = b64_decode(data_b64, INVENTORY_MAX_SECTION_BYTES).map_err(|_| StoreError::Corrupt)?;
    if bytes.len() != expected_total_bytes as usize {
        return Err(StoreError::IntegrityMismatch);
    }
    if section_hash(expected_section, &bytes) != expected_sha256 {
        return Err(StoreError::IntegrityMismatch);
    }
    Ok(bytes)
}

// ---------------------------------------------------------------------------------------------------------
// Session delivery engine (IN-8, IN-9, IN-10, IN-15, PR-163 to PR-167)
// ---------------------------------------------------------------------------------------------------------

/// Active per-connection section upload state (at most 1 section in flight at a time per `IN-9`).
struct InFlightSection {
    section: InventorySection,
    generation: u64,
    section_sha256: Sha256Hex,
    collected_at_ms: u64,
    time_source: InventoryTimeSource,
    total_bytes: u32,
    chunk_count: u16,
    daily_cycle: Option<u64>,
    chunks: Vec<Vec<u8>>,
    started_mono_ms: u64,
    last_send_mono_ms: u64,
    awaiting_chunk: Option<u16>,
    awaiting_seq: Option<u64>,
    next_missing: Vec<u16>,
}

impl fmt::Debug for InFlightSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // IN-13: omit raw canonical chunk bytes from Debug output.
        f.debug_struct("InFlightSection")
            .field("section", &self.section)
            .field("generation", &self.generation)
            .field("section_sha256", &self.section_sha256)
            .field("total_bytes", &self.total_bytes)
            .field("chunk_count", &self.chunk_count)
            .field("awaiting_chunk", &self.awaiting_chunk)
            .field("awaiting_seq", &self.awaiting_seq)
            .field("remaining_missing", &self.next_missing.len())
            .finish()
    }
}

impl InFlightSection {
    fn current(&self, store: &InventoryStore) -> bool {
        store.section(self.section).is_some_and(|s| {
            s.needs_delivery()
                && s.generation == self.generation
                && s.section_sha256 == self.section_sha256
                && s.collected_at_ms == self.collected_at_ms
                && s.time_source == self.time_source
                && s.total_bytes == self.total_bytes
        })
    }
}

#[derive(Debug)]
struct Collection {
    clock: InventoryClock,
    kind: CollectionKind,
    requested: BTreeSet<InventorySection>,
    live: bool,
    discard: bool,
}

const READ_RETRY_MS: u64 = 5_000;

/// Live session context passed into [`InventoryDeliveryEngine`] during an authenticated channel session.
pub(crate) struct InventorySessionCtx<'a> {
    pub driver: &'a mut dyn AgentDriver,
    pub store: &'a mut AgentStore,
    pub session: &'a mut dyn ChannelSession,
    pub limits: &'a EffectiveLimits,
    pub send_seq: &'a mut u64,
    pub time_estimator: &'a ServerTimeEstimator,
    pub has_inventory: bool,
    pub collect_interval_ms: u64,
    pub full_refresh_interval_ms: u64,
    pub ack_timeout_ms: u64,
}

/// Coordinates scheduled & forced inventory collection, hash-change suppression, offline coalescing,
/// chunked transmission, lost-ack retry, and stale-generation recovery (`P1.6f`, `IN-8` to `IN-15`).
#[derive(Debug)]
pub(crate) struct InventoryDeliveryEngine {
    next_collect_mono_ms: u64,
    next_full_refresh_mono_ms: u64,
    collection: Option<Collection>,
    read_retry_ms: u64,
    daily_negotiated: bool,
    daily_cycle: Option<u64>,
    recollect_sections: BTreeSet<InventorySection>,
    in_flight: Option<InFlightSection>,
    retry_after_mono_ms: BTreeMap<InventorySection, u64>,
    chunk_send_times: VecDeque<u64>,
}

impl InventoryDeliveryEngine {
    #[must_use]
    pub fn new(mono_now_ms: u64, collect_interval_ms: u64, full_refresh_interval_ms: u64) -> Self {
        Self {
            next_collect_mono_ms: mono_now_ms.saturating_add(collect_interval_ms.max(1)),
            next_full_refresh_mono_ms: mono_now_ms.saturating_add(full_refresh_interval_ms.max(1)),
            collection: None,
            read_retry_ms: 0,
            daily_negotiated: false,
            daily_cycle: None,
            recollect_sections: BTreeSet::new(),
            in_flight: None,
            retry_after_mono_ms: BTreeMap::new(),
            chunk_send_times: VecDeque::new(),
        }
    }

    pub fn reset(&mut self, mono_now_ms: u64, collect_interval_ms: u64, full_refresh_interval_ms: u64) {
        // Drain a worker from the previous identity without publishing its results.
        let mut old = self.collection.take();
        if let Some(worker) = &mut old {
            worker.discard = true;
            worker.live = false;
        }
        *self = Self::new(mono_now_ms, collect_interval_ms, full_refresh_interval_ms);
        self.collection = old;
    }

    #[must_use]
    pub const fn is_collecting(&self) -> bool {
        self.collection.is_some()
    }

    pub fn on_heartbeat(&self, anchor: ServerTimeEstimator) {
        if let Some(worker) = &self.collection
            && worker.live
        {
            worker.clock.update(anchor);
        }
    }

    pub fn on_session_ended(&mut self) {
        self.in_flight = None;
        self.chunk_send_times.clear();
        self.daily_cycle = None;
        self.daily_negotiated = false;
        if let Some(worker) = &mut self.collection {
            worker.live = false;
        }
    }

    pub fn on_session_started(
        &mut self,
        ctx: &mut InventorySessionCtx<'_>,
        mono_now_ms: u64,
        daily_negotiated: bool,
    ) -> Result<(), TransportError> {
        self.on_session_ended();
        self.retry_after_mono_ms.clear();
        self.daily_negotiated = daily_negotiated;
        self.read_retry_ms = 0;
        if ctx.has_inventory {
            let inventory = ctx.store.inventory_mut();
            // An unsent or unacknowledged service snapshot has lost its live privilege.
            // Keep it deliverable, but require a fresh scheduled read on this connection.
            if daily_negotiated
                && inventory.last_full_refresh_server_ms.is_some()
                && let Some(pass) = &mut inventory.refresh
            {
                pass.forget_pending(InventorySection::Services);
            }
            let elapsed = inventory
                .last_full_refresh_server_ms
                .zip(ctx.time_estimator.estimate_ms(mono_now_ms))
                .map_or(0, |(last, now)| now.saturating_sub(last));
            let remaining = ctx.full_refresh_interval_ms.max(1).saturating_sub(elapsed);
            self.next_full_refresh_mono_ms =
                if inventory.last_full_refresh_server_ms.is_none() || inventory.refresh.is_some() {
                    mono_now_ms
                } else {
                    self.next_full_refresh_mono_ms.min(mono_now_ms.saturating_add(remaining))
                };
        }
        self.on_session_tick(ctx, mono_now_ms)
    }

    pub fn on_session_tick(
        &mut self,
        ctx: &mut InventorySessionCtx<'_>,
        mono_now_ms: u64,
    ) -> Result<(), TransportError> {
        self.poll_collection_inner(ctx.driver, ctx.store, mono_now_ms);
        if ctx.has_inventory {
            self.maybe_start_scheduled_collection(ctx, mono_now_ms);
            self.drive_delivery(ctx, mono_now_ms)?;
        }
        Ok(())
    }

    pub fn on_offline_tick(
        &mut self,
        driver: &mut dyn AgentDriver,
        store: &mut AgentStore,
        time_estimator: &ServerTimeEstimator,
        mono_now_ms: u64,
        collect_interval_ms: u64,
        inventory_enabled: bool,
    ) {
        if !inventory_enabled {
            return;
        }
        self.poll_collection_inner(driver, store, mono_now_ms);
        // Offline reads coalesce changes but never stand in for a live refresh.
        if !self.is_collecting() && mono_now_ms >= self.next_collect_mono_ms {
            self.collect_now(driver, store, time_estimator, false, mono_now_ms, collect_interval_ms);
        }
    }

    pub fn poll_now(&mut self, driver: &mut dyn AgentDriver, store: &mut AgentStore, mono_now_ms: u64) -> bool {
        self.poll_collection_inner(driver, store, mono_now_ms);
        self.is_collecting()
    }

    pub fn collect_now(
        &mut self,
        driver: &mut dyn AgentDriver,
        store: &mut AgentStore,
        time_estimator: &ServerTimeEstimator,
        full_refresh: bool,
        mono_now_ms: u64,
        collect_interval_ms: u64,
    ) -> bool {
        if self.poll_now(driver, store, mono_now_ms) {
            return false;
        }
        let kind = if full_refresh { CollectionKind::Force } else { CollectionKind::Routine };
        let started = self.start_collection(driver, *time_estimator, &InventorySection::ALL, kind, false);
        self.next_collect_mono_ms =
            mono_now_ms.saturating_add(if started { collect_interval_ms.max(1) } else { READ_RETRY_MS });
        self.poll_collection_inner(driver, store, mono_now_ms);
        started
    }

    pub fn on_inventory_ack(
        &mut self,
        ctx: &mut InventorySessionCtx<'_>,
        ack: InventoryAck,
        re: Option<u64>,
        mono_now_ms: u64,
    ) -> Result<(), TransportError> {
        // PR-164. A generation and digest can be reused. A sequence cannot be
        // reused on this connection, even for a byte-identical replacement.
        let Some(active) = self.in_flight.as_mut() else {
            return Ok(());
        };
        if !ctx.has_inventory
            || re.is_none()
            || active.awaiting_seq != re
            || active.awaiting_chunk.is_none()
            || active.section != ack.section
            || active.generation != ack.generation
            || active.section_sha256 != ack.section_sha256
            || !active.current(ctx.store.inventory())
        {
            return Ok(());
        }

        match ack.status {
            InventoryAckStatus::ChunkReceived => {
                active.awaiting_chunk = None;
                active.awaiting_seq = None;
                active.next_missing = ack.missing_chunks;
            }
            InventoryAckStatus::Accepted | InventoryAckStatus::Unchanged => {
                let server_now_ms = ctx.time_estimator.estimate_ms(mono_now_ms);
                let completing_refresh = !self.is_collecting();
                let previous = ctx.store.inventory().last_full_refresh_server_ms;
                match ctx.store.inventory_mut().mark_acknowledged(
                    ctx.driver.storage(),
                    &ack,
                    server_now_ms,
                    completing_refresh,
                    ctx.driver.rng(),
                ) {
                    Ok(true) => {
                        self.retire(ack.section);
                        self.retry_after_mono_ms.remove(&ack.section);
                        if previous != ctx.store.inventory().last_full_refresh_server_ms {
                            self.next_full_refresh_mono_ms =
                                mono_now_ms.saturating_add(ctx.full_refresh_interval_ms.max(1));
                        }
                        ctx.driver.log().record(LogEvent::InventoryDelivered {
                            section: ack.section,
                            generation: ack.generation,
                            unchanged: ack.status == InventoryAckStatus::Unchanged,
                        });
                    }
                    Ok(false) => {
                        // Delayed ack for an older generation; ignore.
                    }
                    Err(StoreError::Storage(se)) => {
                        ctx.driver.log().record(LogEvent::StoreFailure { area: "inventory", error: se });
                    }
                    Err(_) => {}
                }
            }
            InventoryAckStatus::Stale => {
                if let Some(accepted_gen) = ack.accepted_generation {
                    match ctx.store.inventory_mut().bump_generation_after_stale(
                        ctx.driver.storage(),
                        ack.section,
                        accepted_gen,
                        ctx.driver.rng(),
                    ) {
                        Ok(Some(_new_gen)) => {
                            self.retire(ack.section);
                            if ctx.store.inventory().section(ack.section).is_some_and(|s| !s.has_snapshot_file) {
                                self.recollect_sections.insert(ack.section);
                            }
                        }
                        Ok(None) => {
                            // Local generation is already higher than `accepted_gen`; ignore delayed stale ack.
                        }
                        Err(StoreError::Storage(se)) => {
                            ctx.driver.log().record(LogEvent::StoreFailure { area: "inventory", error: se });
                            self.in_flight = None;
                            self.retry_after_mono_ms
                                .insert(ack.section, mono_now_ms.saturating_add(PAYLOAD_REJECTED_BACKOFF_MS));
                        }
                        Err(_) => {
                            if self.in_flight.as_ref().is_some_and(|a| a.section == ack.section) {
                                self.in_flight = None;
                            }
                            self.retry_after_mono_ms
                                .insert(ack.section, mono_now_ms.saturating_add(PAYLOAD_REJECTED_BACKOFF_MS));
                        }
                    }
                } else if self
                    .in_flight
                    .as_ref()
                    .is_some_and(|a| a.section == ack.section && a.generation == ack.generation)
                {
                    self.in_flight = None;
                    self.retry_after_mono_ms.insert(ack.section, mono_now_ms.saturating_add(ASSEMBLY_BUSY_BACKOFF_MS));
                }
            }
            InventoryAckStatus::Rejected => {
                let matches_current =
                    ctx.store.inventory().section(ack.section).is_some_and(|s| s.generation == ack.generation);
                if self.in_flight.as_ref().is_some_and(|a| a.section == ack.section && a.generation == ack.generation) {
                    self.in_flight = None;
                }
                if matches_current {
                    match ack.reason {
                        Some(InventoryRejectReason::AssemblyBusy) => {
                            self.retry_after_mono_ms
                                .insert(ack.section, mono_now_ms.saturating_add(ASSEMBLY_BUSY_BACKOFF_MS));
                        }
                        Some(InventoryRejectReason::InconsistentChunk) => {
                            self.retry_after_mono_ms
                                .insert(ack.section, mono_now_ms.saturating_add(INCONSISTENT_CHUNK_BACKOFF_MS));
                        }
                        Some(InventoryRejectReason::ArchivedTenant) => {
                            self.retry_after_mono_ms
                                .insert(ack.section, mono_now_ms.saturating_add(ARCHIVED_TENANT_BACKOFF_MS));
                        }
                        Some(
                            InventoryRejectReason::HashMismatch
                            | InventoryRejectReason::SizeMismatch
                            | InventoryRejectReason::InvalidPayload,
                        )
                        | None => {
                            self.retire(ack.section);
                            ctx.store.inventory_mut().mark_snapshot_missing(
                                ctx.driver.storage(),
                                ack.section,
                                ctx.driver.rng(),
                            );
                            self.recollect_sections.insert(ack.section);
                            self.retry_after_mono_ms
                                .insert(ack.section, mono_now_ms.saturating_add(PAYLOAD_REJECTED_BACKOFF_MS));
                        }
                    }
                }
            }
        }

        self.drive_delivery(ctx, mono_now_ms)
    }

    pub fn on_server_error(&mut self, re: Option<u64>, mono_now_ms: u64) {
        if let Some(re_seq) = re
            && let Some(active) = &self.in_flight
            && active.awaiting_seq == Some(re_seq)
        {
            let sec = active.section;
            self.in_flight = None;
            self.retry_after_mono_ms.insert(sec, mono_now_ms.saturating_add(PAYLOAD_REJECTED_BACKOFF_MS));
        }
    }

    pub fn next_offline_wake(&self, now: u64) -> u64 {
        if self.is_collecting() { now.saturating_add(COLLECT_POLL_WAKE_MS) } else { self.next_collect_mono_ms }
    }

    fn refresh_wake(&self, inventory: &InventoryStore) -> Option<u64> {
        match &inventory.refresh {
            Some(pass) if pass.progress.len() == InventorySection::ALL.len() && !pass.complete() => None,
            Some(_) => Some(self.read_retry_ms),
            None => Some(self.next_full_refresh_mono_ms.max(self.read_retry_ms)),
        }
    }

    #[must_use]
    pub fn next_wake_mono_ms(
        &self,
        mono_now_ms: u64,
        store: &AgentStore,
        has_inventory: bool,
        ack_timeout_ms: u64,
    ) -> Option<u64> {
        if !has_inventory {
            return self.is_collecting().then(|| self.next_offline_wake(mono_now_ms));
        }
        let mut wake = self.next_offline_wake(mono_now_ms);
        if !self.is_collecting() {
            if let Some(at) = self.refresh_wake(store.inventory()) {
                wake = wake.min(at);
            }
            for section in &self.recollect_sections {
                let retry = self.retry_after_mono_ms.get(section).copied().unwrap_or(mono_now_ms);
                wake = wake.min(retry.max(self.read_retry_ms));
            }
        }
        {
            if let Some(active) = &self.in_flight {
                if active.awaiting_chunk.is_some() {
                    let retry_at = active.last_send_mono_ms.saturating_add(ack_timeout_ms.max(1));
                    wake = wake.min(retry_at);
                } else if !active.next_missing.is_empty()
                    && let Some(&oldest) = self.chunk_send_times.front()
                {
                    wake = wake.min(oldest.saturating_add(1_000));
                }
            } else {
                for &sec in &InventorySection::ALL {
                    if let Some(entry) = store.inventory().section(sec)
                        && entry.needs_delivery()
                    {
                        if let Some(&retry_at) = self.retry_after_mono_ms.get(&sec) {
                            wake = wake.min(retry_at);
                        } else if let Some(&oldest) = self.chunk_send_times.front() {
                            wake = wake.min(oldest.saturating_add(1_000));
                        } else {
                            wake = wake.min(mono_now_ms.saturating_add(1));
                        }
                    }
                }
            }
        }
        Some(wake)
    }

    fn maybe_start_scheduled_collection(&mut self, ctx: &mut InventorySessionCtx<'_>, now: u64) {
        if self.is_collecting() {
            return;
        }
        let inventory = ctx.store.inventory();
        let (sections, kind) = if self.refresh_wake(inventory).is_some_and(|at| now >= at) {
            // The last receipt may have arrived while another worker was running.
            if inventory.refresh.as_ref().is_some_and(Refresh::complete) {
                let mut next = inventory.clone();
                if next.finish_if_ready(ctx.time_estimator.estimate_ms(now))
                    && next.save(ctx.driver.storage(), ctx.driver.rng()).is_ok()
                {
                    *ctx.store.inventory_mut() = next;
                    self.next_full_refresh_mono_ms = now.saturating_add(ctx.full_refresh_interval_ms.max(1));
                } else {
                    self.read_retry_ms = now.saturating_add(READ_RETRY_MS);
                }
                return;
            }
            let owed = InventorySection::ALL
                .into_iter()
                .filter(|s| inventory.refresh.as_ref().is_none_or(|p| !p.progress.contains_key(s)))
                .collect::<Vec<_>>();
            (owed, CollectionKind::Scheduled)
        } else if now >= self.next_collect_mono_ms {
            (InventorySection::ALL.to_vec(), CollectionKind::Routine)
        } else {
            let ready = self
                .recollect_sections
                .iter()
                .copied()
                .filter(|s| now >= self.read_retry_ms && self.retry_after_mono_ms.get(s).is_none_or(|at| now >= *at))
                .collect::<Vec<_>>();
            if ready.is_empty() {
                return;
            }
            (ready, CollectionKind::Repair)
        };
        let started = self.start_collection(ctx.driver, *ctx.time_estimator, &sections, kind, true);
        if !started {
            self.read_retry_ms = now.saturating_add(READ_RETRY_MS);
            if self.next_collect_mono_ms <= now {
                self.next_collect_mono_ms = self.read_retry_ms;
            }
            return;
        }
        if kind != CollectionKind::Repair && sections.len() == InventorySection::ALL.len() {
            self.next_collect_mono_ms = now.saturating_add(ctx.collect_interval_ms.max(1));
        }
        self.poll_collection_inner(ctx.driver, ctx.store, now);
    }

    fn start_collection(
        &mut self,
        driver: &mut dyn AgentDriver,
        anchor: ServerTimeEstimator,
        sections: &[InventorySection],
        kind: CollectionKind,
        online: bool,
    ) -> bool {
        let clock = InventoryClock::new(anchor);
        let live = online && anchor.estimate_ms(driver.mono_clock().now_ms()).is_some();
        if !driver.start_inventory_collection(sections, clock.clone()) {
            return false;
        }
        self.collection =
            Some(Collection { clock, kind, requested: sections.iter().copied().collect(), live, discard: false });
        true
    }

    fn retire(&mut self, section: InventorySection) {
        if self.in_flight.as_ref().is_some_and(|a| a.section == section) {
            self.in_flight = None;
        }
        if section == InventorySection::Services {
            self.daily_cycle = None;
        }
    }

    fn poll_collection_inner(&mut self, driver: &mut dyn AgentDriver, store: &mut AgentStore, now: u64) {
        if self.collection.is_none() {
            return;
        }
        let Some(readings) = driver.poll_inventory_collection() else {
            return;
        };
        let Some(mut work) = self.collection.take() else {
            return;
        };
        if work.discard {
            return;
        }
        for reading in readings {
            let section = reading.data.section();
            if !work.requested.contains(&section) {
                continue;
            }
            let services = section == InventorySection::Services;
            let (collected_at_ms, time_source) = match reading.time.server_ms {
                Some(ms) if !services || work.live => (ms, InventoryTimeSource::ServerEstimate),
                _ => (reading.time.wall_ms, InventoryTimeSource::DeviceWallClock),
            };
            match store.inventory_mut().record(
                driver.storage(),
                &reading.data,
                collected_at_ms,
                time_source,
                work.kind,
                driver.rng(),
            ) {
                Ok(outcome) => {
                    work.requested.remove(&section);
                    self.recollect_sections.remove(&section);
                    if let RecordOutcome::Queued { changed, .. } = outcome {
                        self.retire(section);
                        if services
                            && work.live
                            && work.kind == CollectionKind::Scheduled
                            && !changed
                            && self.daily_negotiated
                            && time_source == InventoryTimeSource::ServerEstimate
                            && let Some(pass) = &store.inventory().refresh
                            && pass.progress.get(&section) == Some(&Progress::Pending)
                        {
                            self.daily_cycle = pass.cycle_ms;
                        }
                    }
                }
                Err(StoreError::Storage(error)) => {
                    driver.log().record(LogEvent::StoreFailure { area: "inventory", error })
                }
                Err(_) => {}
            }
        }
        if work.requested.contains(&InventorySection::Services) {
            // IN-9: losing the live marker leaves the saved bytes deliverable, but
            // an ordinary receipt for them cannot satisfy this pass. Retry below.
            if self.daily_cycle.take().is_some()
                && let Some(pass) = &mut store.inventory_mut().refresh
            {
                pass.forget_pending(InventorySection::Services);
                if let Err(StoreError::Storage(error)) = store.inventory().save(driver.storage(), driver.rng()) {
                    driver.log().record(LogEvent::StoreFailure { area: "inventory", error });
                }
            }
            if let Some(active) = self.in_flight.as_mut() {
                active.daily_cycle = None;
            }
        }
        if !work.requested.is_empty()
            || (work.live
                && work.kind == CollectionKind::Scheduled
                && store.inventory().refresh.as_ref().is_some_and(|p| p.progress.len() < InventorySection::ALL.len()))
        {
            self.read_retry_ms = now.saturating_add(READ_RETRY_MS);
        }
    }

    fn can_send_chunk(&mut self, mono_now_ms: u64, limits: &EffectiveLimits) -> bool {
        while let Some(&oldest) = self.chunk_send_times.front() {
            if mono_now_ms.saturating_sub(oldest) >= 1_000 {
                let _ = self.chunk_send_times.pop_front();
            } else {
                break;
            }
        }
        let fps = usize::try_from(limits.frames_per_second_to_server).unwrap_or(20).max(1);
        // Server burst is 64 at default 20 fps; keep single-section uploads (<= 32 chunks) smooth on
        // default limits while strictly respecting lower server-advertised frame caps.
        let window_cap = if fps >= 20 { usize::from(INVENTORY_MAX_CHUNKS) } else { fps };
        self.chunk_send_times.len() < window_cap
    }

    fn drive_delivery(&mut self, ctx: &mut InventorySessionCtx<'_>, mono_now_ms: u64) -> Result<(), TransportError> {
        if !ctx.has_inventory {
            return Ok(());
        }

        // 1. If a section is already in flight, handle either 15s lost-ack retry or sending the next missing chunk.
        if let Some(active) = self.in_flight.as_mut() {
            if !active.current(ctx.store.inventory()) {
                self.in_flight = None;
            } else if let Some(waiting_idx) = active.awaiting_chunk {
                let elapsed = mono_now_ms.saturating_sub(active.last_send_mono_ms);
                if elapsed < ctx.ack_timeout_ms.max(1) {
                    return Ok(());
                }
                if !self.can_send_chunk(mono_now_ms, ctx.limits) {
                    return Ok(());
                }
                // IN-9: on lost ack after 15 s, retransmit the unacked chunk (or restart from chunk 0 if
                // approaching/past the server's 30 s multi-chunk assembly deadline).
                let active = match self.in_flight.as_mut() {
                    Some(a) => a,
                    None => return Ok(()),
                };
                let retry_idx = if active.chunk_count > 1
                    && mono_now_ms.saturating_sub(active.started_mono_ms) >= ASSEMBLY_RESTART_THRESHOLD_MS
                {
                    active.started_mono_ms = mono_now_ms;
                    active.next_missing = (1..active.chunk_count).collect();
                    0
                } else {
                    waiting_idx
                };
                let seq = send_inventory_chunk(active, retry_idx, ctx)?;
                active.last_send_mono_ms = mono_now_ms;
                active.awaiting_chunk = Some(retry_idx);
                active.awaiting_seq = Some(seq);
                self.chunk_send_times.push_back(mono_now_ms);
                return Ok(());
            } else {
                // Previous chunk was acknowledged with `chunk_received`; send the next missing chunk.
                let next_idx = active.next_missing.first().copied();
                if let Some(idx) = next_idx {
                    if !self.can_send_chunk(mono_now_ms, ctx.limits) {
                        return Ok(());
                    }
                    let active = match self.in_flight.as_mut() {
                        Some(a) => a,
                        None => return Ok(()),
                    };
                    let seq = send_inventory_chunk(active, idx, ctx)?;
                    active.last_send_mono_ms = mono_now_ms;
                    active.awaiting_chunk = Some(idx);
                    active.awaiting_seq = Some(seq);
                    self.chunk_send_times.push_back(mono_now_ms);
                    return Ok(());
                }
                // No missing chunks left; wait for completion ack or clear on timeout.
                return Ok(());
            }
        }

        // 2. No section currently in flight: pick the next pending section and probe chunk 0 first (`IN-9`).
        while let Some(sec) = ctx.store.inventory().next_pending_section(mono_now_ms, &self.retry_after_mono_ms) {
            if !self.can_send_chunk(mono_now_ms, ctx.limits) {
                return Ok(());
            }
            let Some(entry) = ctx.store.inventory().section(sec).cloned() else {
                break;
            };
            let canonical_bytes = match ctx.store.inventory().read_snapshot(ctx.driver.storage(), sec) {
                Ok(bytes) => bytes,
                Err(_) => {
                    // Snapshot file missing or corrupt on disk: self-heal by triggering re-collection without
                    // spinning on the wire.
                    self.retire(sec);
                    ctx.store.inventory_mut().mark_snapshot_missing(ctx.driver.storage(), sec, ctx.driver.rng());
                    self.recollect_sections.insert(sec);
                    self.retry_after_mono_ms.insert(sec, mono_now_ms.saturating_add(1_000));
                    continue;
                }
            };

            let max_raw_chunk = max_raw_chunk_bytes(ctx.limits);
            if max_raw_chunk == 0 {
                self.retry_after_mono_ms.insert(sec, mono_now_ms.saturating_add(PAYLOAD_REJECTED_BACKOFF_MS));
                continue;
            }
            let chunks: Vec<Vec<u8>> = canonical_bytes.chunks(max_raw_chunk).map(<[u8]>::to_vec).collect();
            let Ok(chunk_count) = u16::try_from(chunks.len()) else {
                self.retry_after_mono_ms.insert(sec, mono_now_ms.saturating_add(PAYLOAD_REJECTED_BACKOFF_MS));
                continue;
            };
            if chunk_count == 0 || chunk_count > INVENTORY_MAX_CHUNKS {
                self.retry_after_mono_ms.insert(sec, mono_now_ms.saturating_add(PAYLOAD_REJECTED_BACKOFF_MS));
                continue;
            }

            // `InventoryDailyServices::validate` requires standard `INVENTORY_CHUNK_BYTES` slicing when
            // multi-chunk; keep the daily marker whenever chunk 0 satisfies it, otherwise fall back to
            // ordinary `inventory.chunk` frames so reduced `frame_bytes_to_server` never kills the session.
            let daily_cycle = if sec == InventorySection::Services
                && (max_raw_chunk == INVENTORY_CHUNK_BYTES || canonical_bytes.len() <= max_raw_chunk)
            {
                self.daily_cycle
            } else {
                None
            };

            let mut active = InFlightSection {
                section: sec,
                generation: entry.generation,
                section_sha256: entry.section_sha256,
                collected_at_ms: entry.collected_at_ms,
                time_source: entry.time_source,
                total_bytes: entry.total_bytes,
                chunk_count,
                daily_cycle,
                chunks,
                started_mono_ms: mono_now_ms,
                last_send_mono_ms: mono_now_ms,
                awaiting_chunk: None,
                awaiting_seq: None,
                next_missing: (1..chunk_count).collect(),
            };
            let seq = send_inventory_chunk(&active, 0, ctx)?;
            active.awaiting_chunk = Some(0);
            active.awaiting_seq = Some(seq);
            self.chunk_send_times.push_back(mono_now_ms);
            self.in_flight = Some(active);
            return Ok(());
        }

        Ok(())
    }
}

/// Conservative upper bound on JSON envelope bytes surrounding `data` in `InventoryChunk` and
/// `InventoryDailyServices` frames (worst-case serialized envelope is ~356 bytes).
const INVENTORY_CHUNK_ENVELOPE_OVERHEAD_BYTES: usize = 512;

/// Computes the maximum raw chunk size whose base64url-encoded `InventoryChunk` / `InventoryDailyServices`
/// frame fits inside `limits.frame_bytes_to_server`, capped at [`INVENTORY_CHUNK_BYTES`] (`PR-140`, `IN-9`, `F097`).
fn max_raw_chunk_bytes(limits: &EffectiveLimits) -> usize {
    let budget = usize::try_from(limits.frame_bytes_to_server)
        .unwrap_or(usize::MAX)
        .saturating_sub(INVENTORY_CHUNK_ENVELOPE_OVERHEAD_BYTES);
    (budget / 4).saturating_mul(3).min(INVENTORY_CHUNK_BYTES)
}

fn send_inventory_chunk(
    active: &InFlightSection,
    chunk_index: u16,
    ctx: &mut InventorySessionCtx<'_>,
) -> Result<u64, TransportError> {
    let Some(data) = active.chunks.get(usize::from(chunk_index)) else {
        return Err(TransportError::ProtocolEncode);
    };
    let chunk = InventoryChunk {
        section: active.section,
        generation: active.generation,
        section_sha256: active.section_sha256,
        total_bytes: active.total_bytes,
        chunk_count: active.chunk_count,
        chunk_index,
        collected_at_ms: active.collected_at_ms,
        time_source: active.time_source,
        data: Bytes(data.clone()),
    };
    let seq = *ctx.send_seq;
    let frame = match active.daily_cycle {
        Some(cycle_ms) if chunk_index == 0 => {
            AgentFrame::InventoryDailyServices(InventoryDailyServices { chunk, cycle_ms })
        }
        _ => AgentFrame::InventoryChunk(chunk),
    };
    let encoded = ownrmm_proto::channel::Framed { seq, re: None, frame }
        .encode(ctx.limits)
        .map_err(|_| TransportError::ProtocolEncode)?;
    ctx.session.send_text(&encoded, ctx.driver.rng())?;
    *ctx.send_seq = seq.saturating_add(1);
    Ok(seq)
}

pub(crate) fn can_read_inventory(storage: &dyn Storage) -> Result<(), StoreError> {
    can_read(storage, INVENTORY_STATE_PATH, MAX_INVENTORY_STATE_RECORD_BYTES, decode_inventory_state)
}
