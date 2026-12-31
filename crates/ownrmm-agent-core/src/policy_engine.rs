//! Offline policy state persistence (`DF-55`), monotonic-clock enforcement scheduling (`DF-47`, `DF-49`,
//! `DF-50`), observation-only execution (`DF-64`), and bounded `policy.report.v1` spooling/upload (`PR-149`,
//! `PR-173` to `PR-177`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, sync_channel};
use std::thread;
use std::time::Duration;

use ownrmm_policy::floor::{Floor, Setting, SettingName, Values};
use ownrmm_policy::{DefenderRunningMode, DeviceProfile};
use ownrmm_proto::channel::{AgentFrame, Capability, ErrorFrame, Framed, OsInfo};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::error::DecodeError;
use ownrmm_proto::intent::Clocks;
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::{self, MAX_INT, Value};
use ownrmm_proto::limits::{EffectiveLimits, FRAME_BYTES_TO_SERVER};
use ownrmm_proto::policy::{
    ASR_RULES, AsrRuleMode, CloudBlockLevel, CompiledDefenderSettings, DEFENDER_BUILTIN_VERSION, DEFENDER_FAMILY,
    DEFENDER_SCHEMA_V1_0, EnforcementMode, MergedScalar, MergedSet, PolicyValue, ProtectionMode, ProvenanceSource,
    SampleSubmission, ServerPrimaryAntivirus, SetMember, Toggle,
};
use ownrmm_proto::policy_report::{PolicyReport, PolicyReportAck, PolicyReportAckStatus, PolicyReportRejectReason};

use crate::agent::ChannelSession;
use crate::clock::{MonotonicClock, RandomSource, ServerTimeEstimator};
use crate::defender::{
    AntivirusOwnership, DefenderEnforcementOutcome, DefenderEnforcementScope, DefenderEnforcementState,
    DefenderObservationContext, DefenderObservationSnapshot, Df49NoAntivirusTracker, MAX_ENFORCEMENT_STATE_BYTES,
    enforce_defender_cycle_with_floor, evaluate_defender_observation, fit_report_to_limits, is_other_antivirus_active,
    parse_gpo_registry_snapshot,
};
use crate::os::{AgentDriver, DefenderBackend, LogEvent, Storage, StorageError};
use crate::store::{AgentStore, StoragePolicyCache, StoreError, can_read, open_record, seal_record, write_atomic};
use crate::transport::TransportError;

/// Relative storage path for persisted `DF-55` Defender enforcement state (`DF-41`, `DF-53`, `DF-63`).
pub const DEFENDER_STATE_PATH: &str = "defender_state.cache";

/// Relative storage path for the bounded `policy.report` offline spool + `DF-55` last report + sequences.
pub const POLICY_REPORTS_SPOOL_PATH: &str = "policy_reports.spool";

const KIND_DEFENDER_STATE: &str = "defender_state.v1";
const KIND_POLICY_REPORTS: &str = "policy_reports.v1";

/// Maximum record envelope size for `defender_state.cache` (`128 KiB`).
const MAX_DEFENDER_STATE_RECORD_BYTES: usize = 128 * 1024;

/// Maximum unacknowledged `policy.report` entries retained in the offline spool (`DF-50`, `DF-55`).
pub const MAX_POLICY_REPORT_SPOOL_ENTRIES: usize = 64;

/// Maximum combined canonical JSON bytes of queued `policy.report` entries (`4 MiB`, `DF-50`, `DF-55`).
pub const MAX_POLICY_REPORT_SPOOL_BYTES: usize = 4 * 1024 * 1024;

/// Maximum on-disk sealed envelope size for `policy_reports.spool` (`6 MiB` headroom over 4 MiB + `last_report`
/// after base64 expansion in `seal_record`, `H03-02`).
const MAX_POLICY_REPORTS_RECORD_BYTES: usize = 6 * 1024 * 1024;

/// Backoff before retrying a failed local spool settlement (`DF-50`, `DF-55`, `PR-174`, `F559`).
const SPOOL_SETTLEMENT_RETRY_MS: u64 = 30_000;

/// Default Defender drift interval in milliseconds (`30 min`, `DF-50`).
pub const DEFAULT_DRIFT_INTERVAL_MS: u64 = 30 * 60 * 1_000;

/// Default `DF-49` startup grace period waiting for Defender's service on first cycle (`5 min`).
pub const DEFAULT_STARTUP_GRACE_MS: u64 = 5 * 60 * 1_000;

/// Non-blocking poll interval while waiting out `DF-49`'s startup grace (`10 s`).
const STARTUP_GRACE_POLL_INTERVAL_MS: u64 = 10_000;

/// Default timeout waiting for `policy.report_ack` before retransmitting (`30 s`).
pub const DEFAULT_POLICY_REPORT_ACK_TIMEOUT_MS: u64 = 30_000;

// ---------------------------------------------------------------------------------------------------------
// Durable `DF-55` Defender State & Bounded Offline `PolicyReport` Spool
// ---------------------------------------------------------------------------------------------------------

/// Diagnostics returned when loading [`PolicyStore`] from disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PolicyStoreLoadReport {
    /// `true` if `defender_state.cache` existed but failed integrity/parse checks and was reset (`DF-55`).
    pub defender_state_corrupt: bool,
    /// `true` if `policy_reports.spool` existed but failed integrity/parse checks and was reset (`DF-55`).
    pub policy_reports_corrupt: bool,
}

/// Durable `DF-55` state (Defender repair/suppression/exclusion history, per-family monotonic report sequence,
/// last emitted report, and bounded queue of unacknowledged offline `policy.report` frames).
#[derive(Debug, Clone, Default)]
pub struct PolicyStore {
    defender_state: DefenderEnforcementState,
    next_sequence: BTreeMap<String, u64>,
    last_report: Option<PolicyReport>,
    queued_reports: Vec<PolicyReport>,
    queued_bytes: usize,
    max_spool_entries: usize,
    max_spool_bytes: usize,
}

impl PolicyStore {
    /// Opens persisted `DF-55` Defender enforcement state and queued `policy.report` spool from `storage`.
    ///
    /// Corruption of either file resets only that file's in-memory state and never blocks loading a valid
    /// `policy.cache` (`DF-55`, `DF-63`).
    #[must_use]
    pub fn open(storage: &dyn Storage) -> (Self, PolicyStoreLoadReport) {
        let mut report = PolicyStoreLoadReport::default();

        let defender_state = match storage.read_file(DEFENDER_STATE_PATH, MAX_DEFENDER_STATE_RECORD_BYTES) {
            Ok(raw) => match decode_defender_state_record(&raw) {
                Ok(state) => state,
                Err(_) => {
                    report.defender_state_corrupt = true;
                    DefenderEnforcementState::default()
                }
            },
            Err(StorageError::NotFound) => DefenderEnforcementState::default(),
            Err(_) => {
                report.defender_state_corrupt = true;
                DefenderEnforcementState::default()
            }
        };

        let decoded_reports = match storage.read_file(POLICY_REPORTS_SPOOL_PATH, MAX_POLICY_REPORTS_RECORD_BYTES) {
            Ok(raw) => match decode_policy_reports_record(&raw) {
                Ok(decoded) => decoded,
                Err(_) => {
                    report.policy_reports_corrupt = true;
                    DecodedPolicyReports::default()
                }
            },
            Err(StorageError::NotFound) => DecodedPolicyReports::default(),
            Err(_) => {
                report.policy_reports_corrupt = true;
                DecodedPolicyReports::default()
            }
        };

        (
            Self {
                defender_state,
                next_sequence: decoded_reports.next_sequence,
                last_report: decoded_reports.last_report,
                queued_reports: decoded_reports.queued_reports,
                queued_bytes: decoded_reports.queued_bytes,
                max_spool_entries: MAX_POLICY_REPORT_SPOOL_ENTRIES,
                max_spool_bytes: MAX_POLICY_REPORT_SPOOL_BYTES,
            },
            report,
        )
    }

    /// Overrides bounded spool limits for deterministic overflow tests.
    pub fn set_spool_limits_for_test(&mut self, max_entries: usize, max_bytes: usize) {
        self.max_spool_entries = max_entries.max(1);
        self.max_spool_bytes = max_bytes.max(1);
    }

    /// Persisted `DF-55` Defender enforcement state.
    #[must_use]
    pub const fn defender_state(&self) -> &DefenderEnforcementState {
        &self.defender_state
    }

    /// Mutably borrows persisted `DF-55` Defender enforcement state.
    pub fn defender_state_mut(&mut self) -> &mut DefenderEnforcementState {
        &mut self.defender_state
    }

    /// Last completed `policy.report` emitted on this device (`DF-55`).
    #[must_use]
    pub const fn last_report(&self) -> Option<&PolicyReport> {
        self.last_report.as_ref()
    }

    /// All currently queued unacknowledged `policy.report` frames in ascending `(family, sequence)` order.
    #[must_use]
    pub fn queued_reports(&self) -> &[PolicyReport] {
        &self.queued_reports
    }

    /// Number of queued unacknowledged `policy.report` frames.
    #[must_use]
    pub fn queued_len(&self) -> usize {
        self.queued_reports.len()
    }

    /// Total canonical bytes of queued `policy.report` frames.
    #[must_use]
    pub const fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    /// Earliest queued report to transmit next (strictly ascending `sequence` per family, `PR-174`).
    #[must_use]
    pub fn next_queued_report(&self) -> Option<&PolicyReport> {
        self.queued_reports.first()
    }

    /// Next monotonic sequence number that will be assigned for `family` (`>= 1`, `PR-173`).
    #[must_use]
    pub fn peek_next_sequence(&self, family: &str) -> u64 {
        self.next_sequence.get(family).copied().unwrap_or(1).clamp(1, MAX_INT as u64)
    }

    /// Atomically persists the current `DefenderEnforcementState` to `defender_state.cache` (`DF-55`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if encoding or atomic storage write fails.
    pub fn save_defender_state(&self, storage: &dyn Storage, rng: &dyn RandomSource) -> Result<(), StoreError> {
        let encoded = encode_defender_state_record(&self.defender_state)?;
        write_atomic(storage, DEFENDER_STATE_PATH, &encoded, rng)
    }

    /// Records `report` as the latest report (`DF-55`), advances `next_sequence`, appends it to the bounded
    /// offline queue (evicting oldest entries on overflow), and atomically persists `policy_reports.spool`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if `report` fails `PR-173` validation or atomic storage write fails.
    pub fn enqueue_report(
        &mut self,
        storage: &dyn Storage,
        report: PolicyReport,
        rng: &dyn RandomSource,
    ) -> Result<(), StoreError> {
        let report_bytes = measure_report_bytes(&report)?;
        let mut next_seq_map = self.next_sequence.clone();
        let seq_next = report.sequence.saturating_add(1).min(MAX_INT as u64);
        let cur_next = next_seq_map.get(&report.family).copied().unwrap_or(1);
        next_seq_map.insert(report.family.clone(), cur_next.max(seq_next));

        let mut next_queued = self.queued_reports.clone();
        // Avoid duplicates for the same (family, sequence).
        next_queued.retain(|r| !(r.family == report.family && r.sequence == report.sequence));
        next_queued.push(report.clone());
        next_queued.sort_by(|a, b| a.family.cmp(&b.family).then_with(|| a.sequence.cmp(&b.sequence)));

        let mut total_bytes = next_queued
            .iter()
            .try_fold(0usize, |acc, r| Ok::<usize, StoreError>(acc.saturating_add(measure_report_bytes(r)?)))?;

        // Evict oldest unacknowledged reports while keeping the newly produced report whenever it fits on its own.
        while next_queued.len() > 1
            && (next_queued.len() > self.max_spool_entries || total_bytes > self.max_spool_bytes)
        {
            // Evict the entry with the lowest `sequence` (oldest) that is not the report we just added.
            let evict_idx = next_queued
                .iter()
                .enumerate()
                .filter(|(_, r)| !(r.family == report.family && r.sequence == report.sequence))
                .min_by_key(|(_, r)| (r.sequence, r.collected_at_ms))
                .map(|(idx, _)| idx);
            let Some(idx) = evict_idx else {
                break;
            };
            let removed = next_queued.remove(idx);
            let removed_len = measure_report_bytes(&removed).unwrap_or(0);
            total_bytes = total_bytes.saturating_sub(removed_len);
        }
        let _ = report_bytes;

        let next_last = Some(report);
        let encoded = loop {
            match encode_policy_reports_record(&next_seq_map, next_last.as_ref(), &next_queued) {
                Ok(bytes) => break bytes,
                Err(StoreError::EncodeFailed) if next_queued.len() > 1 => {
                    let newest = next_last.as_ref();
                    let evict_idx = next_queued
                        .iter()
                        .enumerate()
                        .filter(|(_, r)| newest.is_none_or(|n| !(r.family == n.family && r.sequence == n.sequence)))
                        .min_by_key(|(_, r)| (r.sequence, r.collected_at_ms))
                        .map(|(idx, _)| idx);
                    let Some(idx) = evict_idx else {
                        return Err(StoreError::EncodeFailed);
                    };
                    let removed = next_queued.remove(idx);
                    let removed_len = measure_report_bytes(&removed).unwrap_or(0);
                    total_bytes = total_bytes.saturating_sub(removed_len);
                }
                Err(err) => return Err(err),
            }
        };
        write_atomic(storage, POLICY_REPORTS_SPOOL_PATH, &encoded, rng)?;

        self.next_sequence = next_seq_map;
        self.last_report = next_last;
        self.queued_reports = next_queued;
        self.queued_bytes = total_bytes;
        Ok(())
    }

    /// Removes one acknowledged or permanently rejected report `(family, sequence)` from the spool atomically.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if persisting the updated spool fails.
    pub fn remove_queued_report(
        &mut self,
        storage: &dyn Storage,
        family: &str,
        sequence: u64,
        rng: &dyn RandomSource,
    ) -> Result<bool, StoreError> {
        let mut next_queued = self.queued_reports.clone();
        let before_len = next_queued.len();
        next_queued.retain(|r| !(r.family == family && r.sequence == sequence));
        if next_queued.len() == before_len {
            return Ok(false);
        }
        let total_bytes = next_queued
            .iter()
            .try_fold(0usize, |acc, r| Ok::<usize, StoreError>(acc.saturating_add(measure_report_bytes(r)?)))?;
        let encoded = encode_policy_reports_record(&self.next_sequence, self.last_report.as_ref(), &next_queued)?;
        write_atomic(storage, POLICY_REPORTS_SPOOL_PATH, &encoded, rng)?;

        self.queued_reports = next_queued;
        self.queued_bytes = total_bytes;
        Ok(true)
    }

    /// Applies `PR-174` item 5 on `stale`: drops every queued report for `family` with `sequence <=
    /// accepted_sequence`, advances `next_sequence[family]` to at least `accepted_sequence + 1` (bounded by
    /// `MAX_INT`), persists atomically, and returns `true` if `family` now has zero queued reports.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if persisting the updated spool fails.
    pub fn apply_stale_ack(
        &mut self,
        storage: &dyn Storage,
        family: &str,
        accepted_sequence: u64,
        rng: &dyn RandomSource,
    ) -> Result<bool, StoreError> {
        let mut next_seq_map = self.next_sequence.clone();
        let bumped = accepted_sequence.saturating_add(1).min(MAX_INT as u64);
        let cur = next_seq_map.get(family).copied().unwrap_or(1);
        next_seq_map.insert(family.to_owned(), cur.max(bumped));

        let mut next_queued = self.queued_reports.clone();
        next_queued.retain(|r| !(r.family == family && r.sequence <= accepted_sequence));
        let total_bytes = next_queued
            .iter()
            .try_fold(0usize, |acc, r| Ok::<usize, StoreError>(acc.saturating_add(measure_report_bytes(r)?)))?;

        let encoded = encode_policy_reports_record(&next_seq_map, self.last_report.as_ref(), &next_queued)?;
        write_atomic(storage, POLICY_REPORTS_SPOOL_PATH, &encoded, rng)?;

        self.next_sequence = next_seq_map;
        self.queued_reports = next_queued;
        self.queued_bytes = total_bytes;
        Ok(!self.queued_reports.iter().any(|r| r.family == family))
    }

    /// Clears all Defender enforcement state, report sequences, last report, and queued reports on device
    /// re-enrollment or local identity reset (`PR-41`, `MT-6`, `DF-55`).
    pub fn reset(&mut self, storage: &dyn Storage) {
        self.defender_state = DefenderEnforcementState::default();
        self.next_sequence.clear();
        self.last_report = None;
        self.queued_reports.clear();
        self.queued_bytes = 0;
        let _ = storage.remove_file(DEFENDER_STATE_PATH);
        let _ = storage.remove_file(POLICY_REPORTS_SPOOL_PATH);
    }
}

fn measure_report_bytes(report: &PolicyReport) -> Result<usize, StoreError> {
    let val = report.to_value().map_err(|_| StoreError::EncodeFailed)?;
    Ok(json::to_canonical(&val).len())
}

fn encode_defender_state_record(state: &DefenderEnforcementState) -> Result<Vec<u8>, StoreError> {
    let inner = state.to_canonical_bytes().map_err(|_| StoreError::EncodeFailed)?;
    seal_record(KIND_DEFENDER_STATE, &inner, MAX_DEFENDER_STATE_RECORD_BYTES)
}

fn decode_defender_state_record(raw: &[u8]) -> Result<DefenderEnforcementState, StoreError> {
    let inner = open_record(KIND_DEFENDER_STATE, raw, MAX_DEFENDER_STATE_RECORD_BYTES, MAX_ENFORCEMENT_STATE_BYTES)?;
    DefenderEnforcementState::from_bytes(&inner).map_err(|_| StoreError::Corrupt)
}

fn encode_policy_reports_record(
    next_sequence: &BTreeMap<String, u64>,
    last_report: Option<&PolicyReport>,
    queued_reports: &[PolicyReport],
) -> Result<Vec<u8>, StoreError> {
    let mut seq_map = BTreeMap::new();
    for (fam, &seq) in next_sequence {
        let clamped = seq.clamp(1, MAX_INT as u64);
        seq_map.insert(fam.clone(), Value::Int(clamped as i64));
    }
    let mut queued_arr = Vec::with_capacity(queued_reports.len());
    for rep in queued_reports {
        queued_arr.push(rep.to_value().map_err(|_| StoreError::EncodeFailed)?);
    }
    let mut root = BTreeMap::new();
    root.insert("schema_version".to_owned(), Value::Int(1));
    root.insert("next_sequence".to_owned(), Value::Object(seq_map));
    if let Some(last) = last_report {
        root.insert("last_report".to_owned(), last.to_value().map_err(|_| StoreError::EncodeFailed)?);
    }
    root.insert("queued_reports".to_owned(), Value::Array(queued_arr));
    let inner = json::to_canonical(&Value::Object(root));
    seal_record(KIND_POLICY_REPORTS, &inner, MAX_POLICY_REPORTS_RECORD_BYTES)
}

#[derive(Default)]
struct DecodedPolicyReports {
    next_sequence: BTreeMap<String, u64>,
    last_report: Option<PolicyReport>,
    queued_reports: Vec<PolicyReport>,
    queued_bytes: usize,
}

fn decode_policy_reports_record(raw: &[u8]) -> Result<DecodedPolicyReports, StoreError> {
    let inner =
        open_record(KIND_POLICY_REPORTS, raw, MAX_POLICY_REPORTS_RECORD_BYTES, MAX_POLICY_REPORTS_RECORD_BYTES)?;
    let Value::Object(map) = json::parse(&inner, MAX_POLICY_REPORTS_RECORD_BYTES).map_err(|_| StoreError::Corrupt)?
    else {
        return Err(StoreError::Corrupt);
    };
    if map.get("schema_version") != Some(&Value::Int(1)) {
        return Err(StoreError::Corrupt);
    }
    let Some(Value::Object(seq_obj)) = map.get("next_sequence") else {
        return Err(StoreError::Corrupt);
    };
    let mut next_sequence = BTreeMap::new();
    for (fam, val) in seq_obj {
        let Value::Int(n) = val else {
            return Err(StoreError::Corrupt);
        };
        if *n < 1 || *n > MAX_INT {
            return Err(StoreError::Corrupt);
        }
        next_sequence.insert(fam.clone(), *n as u64);
    }
    let last_report = match map.get("last_report") {
        None => None,
        Some(val) => Some(PolicyReport::from_value(val.clone()).map_err(|_| StoreError::Corrupt)?),
    };
    let Some(Value::Array(items)) = map.get("queued_reports") else {
        return Err(StoreError::Corrupt);
    };
    if items.len() > MAX_POLICY_REPORT_SPOOL_ENTRIES {
        return Err(StoreError::Corrupt);
    }
    let mut queued = Vec::with_capacity(items.len());
    let mut total_bytes = 0usize;
    for item in items {
        let rep = PolicyReport::from_value(item.clone()).map_err(|_| StoreError::Corrupt)?;
        total_bytes = total_bytes.saturating_add(measure_report_bytes(&rep)?);
        queued.push(rep);
    }
    queued.sort_by(|a, b| a.family.cmp(&b.family).then_with(|| a.sequence.cmp(&b.sequence)));
    Ok(DecodedPolicyReports { next_sequence, last_report, queued_reports: queued, queued_bytes: total_bytes })
}

// ---------------------------------------------------------------------------------------------------------
// Pure Monotonic-Clock Scheduling with `DF-50` ±10% Jitter & `DF-47` Handover Deadline Clamp
// ---------------------------------------------------------------------------------------------------------

/// Computes the next Defender enforcement cycle deadline strictly on the monotonic clock (`DF-47`, `DF-50`).
///
/// - When `defender_was_active` is `true`, applies uniform `DF-50` ±10% jitter around `drift_interval_ms` from
///   `cycle_end_mono_ms`: `[cycle_end + 0.9 * interval, cycle_end + 1.1 * interval]`.
/// - When `defender_was_active` is `false` (Defender was `Passive` or `Off`, so a handover may occur at any
///   moment without a WSC event, including on Windows Server), `DF-47`'s deadline of one drift interval after the
///   transition wins: jitter is restricted to `[-10%, 0%]` anchored at `status_read_mono_ms`, guaranteeing
///   `next_deadline <= status_read_mono_ms + drift_interval_ms` (clamped at least to `cycle_end_mono_ms`).
#[must_use]
pub fn compute_next_cycle_deadline_mono_ms(
    status_read_mono_ms: u64,
    cycle_end_mono_ms: u64,
    drift_interval_ms: u64,
    defender_was_active: bool,
    rng: &dyn RandomSource,
) -> u64 {
    let interval = drift_interval_ms.max(1);
    let jitter = interval / 10;
    let mut raw = [0u8; 8];
    let rand_u64 = if rng.fill_bytes(&mut raw).is_ok() { u64::from_le_bytes(raw) } else { 0 };

    if defender_was_active {
        let span = jitter.saturating_mul(2).saturating_add(1);
        let offset = rand_u64 % span;
        let delay = interval.saturating_sub(jitter).saturating_add(offset);
        cycle_end_mono_ms.saturating_add(delay)
    } else {
        // `DF-47` deadline wins over `DF-50` jitter: never exceed `status_read_mono_ms + drift_interval_ms`.
        let span = jitter.saturating_add(1);
        let offset = rand_u64 % span;
        let delay = interval.saturating_sub(offset);
        let deadline_cap = status_read_mono_ms.saturating_add(interval);
        status_read_mono_ms.saturating_add(delay).min(deadline_cap).max(cycle_end_mono_ms)
    }
}

// ---------------------------------------------------------------------------------------------------------
// Online/Offline Policy Enforcement & Report Delivery Engine
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct InFlightPolicyReport {
    frame_seq: u64,
    family: String,
    sequence: u64,
    report_id: Id,
    sent_mono_ms: u64,
}

/// Active authenticated session context passed into [`PolicyEnforcementEngine`] during online uploads.
#[derive(Debug)]
pub struct PolicySessionCtx<'a> {
    /// OS driver for storage, clocks, RNG, logging, and Defender backend.
    pub driver: &'a mut dyn AgentDriver,
    /// Durable offline store holding policy cache, `DF-55` state, and report spool.
    pub store: &'a mut AgentStore,
    /// Live authenticated channel session.
    pub session: &'a mut dyn ChannelSession,
    /// Negotiated session limits (`PR-140`).
    pub limits: &'a EffectiveLimits,
    /// Outbound sequence counter.
    pub send_seq: &'a mut u64,
    /// Server-time estimator (`PR-53`, `PR-146`).
    pub time_estimator: &'a ServerTimeEstimator,
    /// `true` iff both peers negotiated `policy.report.v1` (`PR-149`, `PR-177`).
    pub has_policy_report: bool,
    /// Timeout waiting for `policy.report_ack` before retransmitting.
    pub ack_timeout_ms: u64,
}

// ---------------------------------------------------------------------------------------------------------
// What Windows is asked, apart from the loop (`RT-51`)
// ---------------------------------------------------------------------------------------------------------

/// The part of the operating system that a policy cycle asks. Each call can take many seconds: they go through interfaces
/// of Windows that wait for other programs. So a driver gives one that can leave the loop's thread
/// ([`AgentDriver::detached_machine`]).
pub trait PolicyMachine {
    /// See [`AgentDriver::os_info`].
    fn os_info(&self) -> OsInfo;
    /// See [`AgentDriver::capabilities`].
    fn capabilities(&self) -> BTreeMap<String, Capability>;
    /// See [`AgentDriver::observe_defender`].
    fn observe_defender(&mut self) -> DefenderObservationSnapshot;
    /// See [`AgentDriver::defender_backend`].
    fn defender_backend(&mut self) -> Option<&mut dyn DefenderBackend>;
    /// See [`AgentDriver::clone_mono_clock`].
    fn clone_mono_clock(&self) -> Option<Box<dyn MonotonicClock>>;
}

/// The driver itself, for one that has no such part.
struct OnTheLoop<'a>(&'a mut dyn AgentDriver);

impl PolicyMachine for OnTheLoop<'_> {
    fn os_info(&self) -> OsInfo {
        self.0.os_info()
    }

    fn capabilities(&self) -> BTreeMap<String, Capability> {
        self.0.capabilities()
    }

    fn observe_defender(&mut self) -> DefenderObservationSnapshot {
        if let Some(backend) = self.0.defender_backend() {
            return backend.observe_defender();
        }
        self.0.observe_defender()
    }

    fn defender_backend(&mut self) -> Option<&mut dyn DefenderBackend> {
        self.0.defender_backend()
    }

    fn clone_mono_clock(&self) -> Option<Box<dyn MonotonicClock>> {
        self.0.clone_mono_clock()
    }
}

/// How often the loop looks for an answer, in the time in which nothing else wakes it.
const ANSWER_POLL_MS: u64 = 250;
/// How long a stop waits for the answer of a cycle that was told to write no more. Whoever stops the service waits longer.
const FINISH_WITHIN: Duration = Duration::from_secs(25);
/// How long after the end of its writes a cycle may still read, before it counts as lost.
const ANSWERS_WITHIN_MS: u64 = 10 * 60 * 1_000;
/// Most threads that are there at once: the one that asks, and lost ones that Windows still keeps.
const MOST_THREADS: usize = 3;

/// The clock of a cycle's write deadline (`DF-50`). Once the cycle has to stand down it is past every deadline.
#[derive(Debug)]
struct UntilStandDown {
    clock: Option<Box<dyn MonotonicClock>>,
    stands_down: Arc<AtomicBool>,
}

impl MonotonicClock for UntilStandDown {
    fn now_ms(&self) -> u64 {
        if self.stands_down.load(Ordering::SeqCst) {
            return u64::MAX;
        }
        self.clock.as_ref().map_or(0, |clock| clock.now_ms())
    }

    fn counts_sleep(&self) -> bool {
        self.clock.as_ref().is_some_and(|clock| clock.counts_sleep())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    CorruptCache,
    Grace,
    Cycle,
    FloorOnly,
}

#[derive(Debug)]
struct CycleInput {
    policy: crate::store::VerifiedPolicy,
    state: DefenderEnforcementState,
    floor_ctx: Option<(Floor, Clocks)>,
}

#[derive(Debug)]
enum Question {
    /// What Defender is like, for the report on a cache that was damaged (`DF-55`).
    CorruptCache,
    /// Whether Defender is ready, or will not be (`DF-49`). `None` covers `PF-3` floor-only enforcement without a cached policy.
    Grace(Option<Box<crate::store::VerifiedPolicy>>),
    /// One whole cycle. The state goes with it and comes back changed.
    Cycle(Box<CycleInput>),
    /// Active protection floor while holding no cached policy: hold Defender to the floor (`PF-3`, `TM-19`, `TM-60`).
    FloorOnly(Box<(Floor, Clocks, DefenderEnforcementState)>),
}

impl Question {
    const fn what(&self) -> What {
        match self {
            Self::CorruptCache => What::CorruptCache,
            Self::Grace(_) => What::Grace,
            Self::Cycle(_) => What::Cycle,
            Self::FloorOnly(_) => What::FloorOnly,
        }
    }
}

/// A question with all that the loop knew when it was asked.
#[derive(Debug)]
struct Asked {
    began_mono_ms: u64,
    began_session: Option<u64>,
    now_utc_ms: i64,
    time_source: InventoryTimeSource,
    report_id: Id,
    sequence: u64,
    active_or_passive_ms: u64,
    question: Question,
}

#[derive(Debug)]
enum Said {
    Report(Option<Box<PolicyReport>>),
    IsReady(bool),
    /// `None` without a `DefenderBackend`.
    Cycle(Option<Result<Box<DefenderEnforcementOutcome>, String>>),
}

#[derive(Debug)]
struct Answer {
    asked: Asked,
    said: Said,
}

/// A thread that is asking.
#[derive(Debug)]
struct Asking {
    answers: Receiver<Answer>,
    what: What,
    began_mono_ms: u64,
    began_session: Option<u64>,
    /// In awake time: a PC that slept in the middle of a cycle has lost nothing.
    lost_at_awake_ms: u64,
    /// Tells the cycle to write no more.
    stands_down: Arc<AtomicBool>,
}

impl Asked {
    /// Asks Windows. It touches nothing of the agent's own.
    fn ask(mut self, machine: &mut dyn PolicyMachine, stands_down: Arc<AtomicBool>) -> Answer {
        let profile = DeviceProfile::from_hello(&machine.os_info(), &machine.capabilities());
        let base = DefenderObservationContext::read_only(
            self.report_id.clone(),
            self.sequence,
            self.now_utc_ms,
            self.time_source,
            self.active_or_passive_ms,
        );
        let said = match &mut self.question {
            Question::CorruptCache => {
                // A live `policy.report` with `policy_sha256: None, settings: {}` (`PR-173`, `DF-55`, `TM-52`).
                let snapshot = machine.observe_defender();
                let ctx = DefenderObservationContext { active_or_passive_duration_ms: 0, ..base };
                let judged = evaluate_defender_observation(&snapshot, None, None, DEFENDER_SCHEMA_V1_0, &profile, &ctx);
                Said::Report(judged.ok().map(|judged| Box::new(judged.report)))
            }
            Question::Grace(policy) => Said::IsReady(is_ready(machine, policy.as_deref(), profile)),
            Question::Cycle(cycle) => {
                let CycleInput { policy, state, floor_ctx } = &mut **cycle;
                let ctx = DefenderObservationContext { max_frame_bytes: FRAME_BYTES_TO_SERVER, ..base };
                let drift_interval_ms = policy.defender_drift_interval_ms().unwrap_or(DEFAULT_DRIFT_INTERVAL_MS);
                let write_deadline_mono_ms = self.began_mono_ms.saturating_add(drift_interval_ms / 2);
                let clock = UntilStandDown { clock: machine.clone_mono_clock(), stands_down };
                let settings = policy.defender_policy();
                let outcome = settings.zip(machine.defender_backend()).map(|((schema_version, settings), backend)| {
                    let floor_ref = floor_ctx.as_ref().map(|(floor, clocks)| (floor, clocks));
                    enforce_defender_cycle_with_floor(
                        backend,
                        settings,
                        Some(policy.sha256),
                        schema_version,
                        &profile,
                        &ctx,
                        state,
                        DefenderEnforcementScope::All,
                        Some((&clock, write_deadline_mono_ms)),
                        floor_ref,
                    )
                    .map(Box::new)
                });
                Said::Cycle(outcome)
            }
            Question::FloorOnly(floor_only) => {
                let (floor, clocks, state) = &mut **floor_only;
                let ctx = DefenderObservationContext { max_frame_bytes: FRAME_BYTES_TO_SERVER, ..base };
                // `DF-64`, `PF-3`, `PF-17`: build desired Defender settings directly from `floor.now(clocks)` so
                // every active signed exception (including `enforcement_mode = observe`, scalar lowerings, and
                // permanent or live timed exclusions) is honored while holding Defender to its floor.
                let desired = floor_only_defender_settings(floor, clocks);
                let drift_interval_ms = match desired.drift_interval_minutes.value {
                    PolicyValue::Known(m) => m.saturating_mul(60_000).max(60_000),
                    PolicyValue::Unknown(_) => DEFAULT_DRIFT_INTERVAL_MS,
                };
                let write_deadline_mono_ms = self.began_mono_ms.saturating_add(drift_interval_ms / 2);
                let clock = UntilStandDown { clock: machine.clone_mono_clock(), stands_down };
                let outcome = machine.defender_backend().map(|backend| {
                    enforce_defender_cycle_with_floor(
                        backend,
                        &desired,
                        None,
                        DEFENDER_SCHEMA_V1_0,
                        &profile,
                        &ctx,
                        state,
                        DefenderEnforcementScope::All,
                        Some((&clock, write_deadline_mono_ms)),
                        Some((floor, clocks)),
                    )
                    .map(Box::new)
                });
                Said::Cycle(outcome)
            }
        };
        Answer { asked: self, said }
    }
}

/// Whether the startup grace of `DF-49` is over: Defender is active, or it is clear that it will not be.
fn is_ready(
    machine: &mut dyn PolicyMachine,
    policy: Option<&crate::store::VerifiedPolicy>,
    mut effective_profile: DeviceProfile,
) -> bool {
    let Some(backend) = machine.defender_backend() else {
        return true;
    };
    let snapshot = backend.observe_defender();
    if !snapshot.defender_modern_available {
        return true;
    }
    if let Some(sc_avail) = snapshot.security_center_available {
        effective_profile.security_center2_available = sc_avail;
    }
    let parsed_reg = parse_gpo_registry_snapshot(&snapshot.registry);
    if parsed_reg.disable_antispyware_gpo == Some(true) {
        return true;
    }
    let mode = snapshot.status.as_ref().map_or(DefenderRunningMode::Off, |st| {
        ownrmm_policy::classify_running_mode(
            st.am_service_enabled.unwrap_or(false),
            st.am_running_mode.as_deref(),
            parsed_reg.force_defender_passive_mode,
        )
    });
    if mode == DefenderRunningMode::Active {
        return true;
    }
    // Exit early if another AV is visibly active in WSC (`DF-48`, `DF-49`).
    if snapshot.security_center_available != Some(false) && is_other_antivirus_active(&snapshot.registered_antivirus) {
        return true;
    }
    // Exit early on Windows Server (or client without WSC) when policy declares `third_party` (`DF-48`,
    // `DF-49`, `DF-60`). Never exit early on a WSC-capable client merely because an inherited tenant policy
    // sets `server_primary_antivirus = third_party` (which is `not_applicable(server_only)` there).
    if effective_profile.requires_server_primary_av_declaration()
        && let Some((_, settings)) = policy.and_then(crate::store::VerifiedPolicy::defender_policy)
        && matches!(settings.server_primary_antivirus.value, PolicyValue::Known(ServerPrimaryAntivirus::ThirdParty))
    {
        return true;
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PostRemoveAction {
    AcceptedOrDuplicate,
    Rejected,
    DropOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PendingSpoolSettlement {
    Remove { family: String, sequence: u64, post_action: PostRemoveAction },
    Stale { family: String, accepted_sequence: u64 },
}

/// Manages monotonic-clock policy enforcement scheduling, `DF-49` startup grace, corrupt-cache reporting,
/// offline `DF-55` persistence, and `policy.report.v1` upload/acknowledgement (`P2.4b`).
#[derive(Debug)]
pub struct PolicyEnforcementEngine {
    agent_start_mono_ms: u64,
    startup_grace_ms: u64,
    startup_grace_done: bool,
    startup_grace_next_poll_mono_ms: u64,
    fallback_enforce_interval_ms: u64,
    corrupt_cache_report_pending: bool,
    /// True whenever the PC holds a durable protection floor so `next_wake_mono_ms` schedules `PF-3` floor-only
    /// cycles even without a cached policy (across restarts, corrupt cache, re-enrollment, or withheld `policy.set`).
    floor_only_active: bool,
    /// Not before this, after a try that came to nothing.
    corrupt_cache_next_mono_ms: u64,
    next_cycle_mono_ms: Option<u64>,
    pending_immediate_rerun: bool,
    /// What a thread is asking Windows now, and what the answer is for (`RT-51`).
    asking: Option<Asking>,
    /// Every thread holds a copy, so the count says how many are there.
    threads: Arc<()>,
    last_observed_active: Option<bool>,
    last_antivirus_ownership: Option<AntivirusOwnership>,
    df49_tracker: Df49NoAntivirusTracker,
    active_or_passive_since_mono_ms: Option<u64>,
    active_session: Option<u64>,
    pending_online_refresh: bool,
    in_flight_report: Option<InFlightPolicyReport>,
    pending_settlement: Option<PendingSpoolSettlement>,
    settlement_retry_mono_ms: Option<u64>,
    session_upload_paused: bool,
    enforced_count: u64,
}

impl PolicyEnforcementEngine {
    /// Creates a new engine anchored at `agent_start_mono_ms`.
    #[must_use]
    pub fn new(
        agent_start_mono_ms: u64,
        startup_grace_ms: u64,
        fallback_enforce_interval_ms: u64,
        policy_corrupt_on_open: bool,
    ) -> Self {
        Self {
            agent_start_mono_ms,
            startup_grace_ms,
            startup_grace_done: startup_grace_ms == 0,
            startup_grace_next_poll_mono_ms: agent_start_mono_ms,
            fallback_enforce_interval_ms,
            corrupt_cache_report_pending: policy_corrupt_on_open,
            floor_only_active: false,
            corrupt_cache_next_mono_ms: 0,
            next_cycle_mono_ms: Some(agent_start_mono_ms),
            pending_immediate_rerun: false,
            asking: None,
            threads: Arc::default(),
            last_observed_active: None,
            last_antivirus_ownership: None,
            df49_tracker: Df49NoAntivirusTracker::new(),
            active_or_passive_since_mono_ms: None,
            active_session: None,
            pending_online_refresh: false,
            in_flight_report: None,
            pending_settlement: None,
            settlement_retry_mono_ms: None,
            session_upload_paused: false,
            enforced_count: 0,
        }
    }

    /// Total number of enforcement cycles executed since startup.
    #[must_use]
    pub const fn enforced_count(&self) -> u64 {
        self.enforced_count
    }

    /// Next scheduled monotonic deadline for a drift cycle, if any.
    #[must_use]
    pub const fn next_cycle_mono_ms(&self) -> Option<u64> {
        self.next_cycle_mono_ms
    }

    /// Whether a corrupt-cache report is still pending durable spooling and file erasure.
    #[must_use]
    pub const fn is_corrupt_cache_report_pending(&self) -> bool {
        self.corrupt_cache_report_pending
    }

    /// Last classified [`AntivirusOwnership`] observed on a completed Defender cycle (`P2.3a`).
    #[must_use]
    pub const fn last_antivirus_ownership(&self) -> Option<AntivirusOwnership> {
        self.last_antivirus_ownership
    }

    /// Number of consecutive post-grace cycles currently confirmed unprotected under `DF-49`.
    #[must_use]
    pub const fn df49_consecutive_unprotected_cycles(&self) -> u32 {
        self.df49_tracker.consecutive_unprotected_cycles()
    }

    /// Whether `DF-49`'s two-consecutive-cycles-without-protection alert condition holds.
    #[must_use]
    pub const fn df49_no_antivirus_alert(&self) -> bool {
        self.df49_tracker.alert_due()
    }

    /// Called after `hello` (`PR-58`) is sent on a new authenticated channel session (`PR-174`, `DF-50`, `Q-264`).
    ///
    /// Records the active session identity and triggers an immediate non-overlapping online Defender cycle when
    /// `policy.report.v1` is negotiated, a verified cached policy is held, and any queued Defender report,
    /// persisted `last_report` for Defender, or in-flight Defender cycle originated outside this session.
    pub fn on_session_started(&mut self, session_id: u64, has_policy_report: bool, store: &AgentStore, mono_now: u64) {
        self.active_session = Some(session_id);
        self.in_flight_report = None;
        self.session_upload_paused = false;
        self.pending_online_refresh = false;

        if has_policy_report && store.policy().is_some() {
            let has_offline_queued = store
                .policy_store()
                .queued_reports()
                .iter()
                .any(|r| r.family == DEFENDER_FAMILY && r.collected_offline);
            let last_report_offline =
                store.policy_store().last_report().is_some_and(|r| r.family == DEFENDER_FAMILY && r.collected_offline);
            let in_flight_pre_session_cycle =
                self.asking.as_ref().is_some_and(|a| a.what == What::Cycle && a.began_session != Some(session_id));
            if in_flight_pre_session_cycle {
                self.trigger_immediate(mono_now);
            } else if has_offline_queued {
                // Flush queued offline reports in strict ascending sequence order first (`PR-174`);
                // once drained via accepted/duplicate ack, trigger the immediate connected refresh (`DF-50`, `Q-264`).
                self.pending_online_refresh = true;
            } else if last_report_offline {
                self.trigger_immediate(mono_now);
            }
        }
    }

    /// Called when an authenticated channel session ends (`DF-50`, `Q-264`).
    pub fn on_session_ended(&mut self) {
        self.active_session = None;
        self.pending_online_refresh = false;
        self.in_flight_report = None;
        self.session_upload_paused = false;
    }

    /// Called after a valid `policy.set` is atomically stored (`PR-94`, `DF-50`).
    ///
    /// Clears any pending corrupt-cache erasure so the newly stored valid policy is never deleted, and triggers
    /// an immediate enforcement cycle (non-overlapping).
    pub fn on_policy_accepted(&mut self, mono_now: u64) {
        self.corrupt_cache_report_pending = false;
        // The old policy writes nothing more, so that an acknowledged change to observation only holds (`DF-64`).
        self.stand_down();
        self.trigger_immediate(mono_now);
    }

    /// Updates whether the PC currently holds an active protection floor (`PF-3`, `TM-19`, `TM-60`).
    /// When disabled (for example after leaving signed-script mode), stands down any in-flight `FloorOnly` cycle.
    pub fn set_floor_active(&mut self, active: bool) {
        self.floor_only_active = active;
        if !active && self.asking.as_ref().is_some_and(|asking| asking.what == What::FloorOnly) {
            self.stand_down();
        }
    }

    /// Marks that a policy was refused by the protection floor while holding no cached policy, so Defender is held to
    /// the floor immediately until a policy is accepted (`PF-3`).
    pub fn on_floor_refused_without_policy(&mut self, mono_now: u64) {
        self.floor_only_active = true;
        self.startup_grace_done = true;
        self.trigger_immediate(mono_now);
    }

    /// Called on OS resume from sleep/hibernate (`DF-50`, `PR-53`) or Windows Security Center provider change
    /// (`DF-47`).
    pub fn on_immediate_event(&mut self, mono_now: u64) {
        self.trigger_immediate(mono_now);
    }

    fn trigger_immediate(&mut self, mono_now: u64) {
        if !self.startup_grace_done {
            self.startup_grace_next_poll_mono_ms = self.startup_grace_next_poll_mono_ms.min(mono_now);
        }
        if self.asking.is_some() {
            self.pending_immediate_rerun = true;
        } else {
            self.next_cycle_mono_ms = Some(mono_now);
        }
    }

    /// Resets transient scheduling state after a device re-enrollment or local identity reset (`PR-41`). Whoever calls this
    /// has called [`Self::finish`] before the old identity went.
    pub fn reset(&mut self, mono_now: u64) {
        self.stand_down();
        self.agent_start_mono_ms = mono_now;
        self.startup_grace_done = self.startup_grace_ms == 0;
        self.startup_grace_next_poll_mono_ms = mono_now;
        self.corrupt_cache_report_pending = false;
        self.floor_only_active = false;
        self.next_cycle_mono_ms = Some(mono_now);
        self.pending_immediate_rerun = false;
        self.asking = None;
        self.last_observed_active = None;
        self.last_antivirus_ownership = None;
        self.df49_tracker.reset();
        self.active_or_passive_since_mono_ms = None;
        self.active_session = None;
        self.pending_online_refresh = false;
        self.in_flight_report = None;
        self.pending_settlement = None;
        self.settlement_retry_mono_ms = None;
        self.session_upload_paused = false;
    }

    /// Computes the next monotonic wake timestamp needed by this engine (for offline waits and session polls).
    #[must_use]
    pub fn next_wake_mono_ms(
        &self,
        mono_now: u64,
        store: &AgentStore,
        has_policy_report: bool,
        ack_timeout_ms: u64,
    ) -> Option<u64> {
        let mut wake: Option<u64> = None;
        let mut consider = |ts: u64| {
            wake = Some(match wake {
                Some(prev) => prev.min(ts),
                None => ts,
            });
        };

        if self.asking.is_some() {
            // The answer settles what comes next.
            consider(mono_now.saturating_add(ANSWER_POLL_MS));
        } else if self.corrupt_cache_report_pending {
            consider(self.corrupt_cache_next_mono_ms.max(mono_now));
        }

        if self.asking.is_none() && (store.policy().is_some() || self.floor_only_active) {
            if self.pending_immediate_rerun {
                consider(mono_now);
            } else if !self.startup_grace_done {
                let grace_end = self.agent_start_mono_ms.saturating_add(self.startup_grace_ms);
                consider(self.startup_grace_next_poll_mono_ms.min(grace_end));
            } else if let Some(next) = self.next_cycle_mono_ms {
                consider(next);
            }
        }

        if has_policy_report && !self.session_upload_paused && store.policy_store().queued_len() > 0 {
            if let Some(retry_at) = self.settlement_retry_mono_ms {
                consider(retry_at);
            } else if let Some(inflight) = &self.in_flight_report {
                consider(inflight.sent_mono_ms.saturating_add(ack_timeout_ms.max(1)));
            } else {
                consider(mono_now);
            }
        }

        wake
    }

    /// Whether a thread is asking Windows, and may be changing Defender's settings (`RT-51`, `UP-13`).
    #[must_use]
    pub const fn is_asking(&self) -> bool {
        self.asking.is_some()
    }

    /// Runs one tick of local policy enforcement (offline or online): handles corrupt-cache reporting,
    /// WSC provider-change events, `DF-49` non-blocking startup grace, and due enforcement cycles.
    ///
    /// Everything that Windows is asked for is asked on a thread of its own, where the driver has one for it (`RT-51`).
    pub fn tick_local(
        &mut self,
        driver: &mut dyn AgentDriver,
        store: &mut AgentStore,
        time_estimator: &ServerTimeEstimator,
        online: bool,
        floor_ctx: Option<(Floor, Clocks)>,
        floor_engaged: bool,
    ) {
        // Check Windows Security Center provider-change notification (`DF-47`, `DF-50`). Beside a running cycle it asks for
        // another one.
        if driver.take_wsc_change_event() {
            self.on_immediate_event(driver.mono_clock().now_ms());
        }

        if let Some(asking) = &self.asking {
            match asking.answers.try_recv() {
                Ok(answer) => self.settle(driver, store, answer, online),
                Err(TryRecvError::Empty) if driver.awake_ms() < asking.lost_at_awake_ms => return,
                Err(_) => self.give_up(driver, store),
            }
        }

        let mono_now = driver.mono_clock().now_ms();

        // Corrupt cached policy found on open (`DF-55`, `PR-108`, `PR-173`, `TM-52`): durably spool `policy_sha256: None,
        // settings: {}` with live Defender observation BEFORE erasing the corrupt cache file so a crash cannot lose the
        // report and leave stale green compliance on the server.
        if self.corrupt_cache_report_pending && mono_now >= self.corrupt_cache_next_mono_ms {
            driver.log().record(LogEvent::PolicyCacheCorrupt);
            self.ask(driver, store, Question::CorruptCache, time_estimator, online);
            if self.asking.is_some() {
                return;
            }
        }

        // Enforce verified policy if one is held (`PR-93`: a PC that holds no policy and was sent nothing changes
        // nothing; `PF-3` floor-only applies only once the protection floor has been engaged via refusal, prior
        // accepted/joined policy, or corrupt `policy.cache`).
        let Some(policy) = store.policy().cloned() else {
            if (floor_engaged || self.corrupt_cache_report_pending)
                && let Some((floor, clocks)) = floor_ctx
            {
                self.floor_only_active = true;
                let due =
                    self.pending_immediate_rerun || self.next_cycle_mono_ms.is_none_or(|deadline| mono_now >= deadline);
                if due {
                    if !self.startup_grace_done {
                        let grace_end = self.agent_start_mono_ms.saturating_add(self.startup_grace_ms);
                        if mono_now >= grace_end || floor_defender_is_observe(&floor, &clocks) {
                            self.startup_grace_done = true;
                        } else {
                            if mono_now < self.startup_grace_next_poll_mono_ms {
                                return;
                            }
                            self.ask(driver, store, Question::Grace(None), time_estimator, online);
                            if !self.startup_grace_done {
                                return;
                            }
                        }
                    }
                    self.pending_immediate_rerun = false;
                    let state = store.policy_store().defender_state().clone();
                    self.ask(
                        driver,
                        store,
                        Question::FloorOnly(Box::new((floor, clocks, state))),
                        time_estimator,
                        online,
                    );
                }
            } else {
                self.floor_only_active = false;
            }
            return;
        };

        let due = self.pending_immediate_rerun || self.next_cycle_mono_ms.is_none_or(|deadline| mono_now >= deadline);
        if !due {
            return;
        }

        // `DF-49` non-blocking startup grace (up to 5 minutes from agent start when Defender is not yet active).
        // Applies only when a real DefenderBackend is attached and policy is not observation-only.
        if !self.startup_grace_done && policy.defender_policy().is_some() {
            let grace_end = self.agent_start_mono_ms.saturating_add(self.startup_grace_ms);
            if mono_now >= grace_end || policy.is_defender_observation_only() {
                self.startup_grace_done = true;
            } else {
                if mono_now < self.startup_grace_next_poll_mono_ms {
                    return;
                }
                self.ask(driver, store, Question::Grace(Some(Box::new(policy.clone()))), time_estimator, online);
                if !self.startup_grace_done {
                    return;
                }
            }
        }

        self.pending_immediate_rerun = false;
        if policy.defender_policy().is_none() {
            // Policy has no Defender family (e.g. non-Defender family in future schema).
            self.enforce_the_plain_way(driver, &policy, online);
            return;
        }
        let state = store.policy_store().defender_state().clone();
        self.ask(
            driver,
            store,
            Question::Cycle(Box::new(CycleInput { policy, state, floor_ctx })),
            time_estimator,
            online,
        );
    }

    /// Tells a running cycle to write no more. A write that has begun is still finished and read back.
    pub fn stand_down(&self) {
        if let Some(asking) = &self.asking {
            asking.stands_down.store(true, Ordering::SeqCst);
        }
    }

    /// Lets a running cycle stand down, waits for its answer and settles that. It may have added exclusions whose record
    /// (`DF-63`) is only in its answer, so nothing that ends the agent or its identity goes ahead of it (`RT-51`). Past
    /// [`FINISH_WITHIN`] that record is lost, as with a crash.
    pub fn finish(&mut self, driver: &mut dyn AgentDriver, store: &mut AgentStore) {
        self.stand_down();
        if let Some(asking) = &self.asking {
            match asking.answers.recv_timeout(FINISH_WITHIN) {
                Ok(answer) => self.settle(driver, store, answer, false),
                Err(_) => self.give_up(driver, store),
            }
        }
    }

    /// Asks Windows, on a thread where the driver has a part of itself for it, and otherwise here and now.
    fn ask(
        &mut self,
        driver: &mut dyn AgentDriver,
        store: &mut AgentStore,
        question: Question,
        time_estimator: &ServerTimeEstimator,
        online: bool,
    ) {
        let began_mono_ms = driver.mono_clock().now_ms();
        let began_session = if online { self.active_session } else { None };
        let (now_utc_ms, time_source) = current_utc_and_source(driver, time_estimator, began_mono_ms);
        let asked = Asked {
            began_mono_ms,
            began_session,
            now_utc_ms,
            time_source,
            report_id: random_id(driver.rng()),
            sequence: store.policy_store().peek_next_sequence(DEFENDER_FAMILY),
            active_or_passive_ms: self
                .active_or_passive_since_mono_ms
                .map_or(0, |since| began_mono_ms.saturating_sub(since)),
            question,
        };
        if let Some(machine) = driver.detached_machine() {
            let what = asked.question.what();
            let interval_ms = store
                .policy()
                .and_then(crate::store::VerifiedPolicy::defender_drift_interval_ms)
                .unwrap_or(DEFAULT_DRIFT_INTERVAL_MS);
            let (sender, answers) = sync_channel(1);
            let stands_down = Arc::new(AtomicBool::new(false));
            self.asking = Some(Asking {
                answers,
                what,
                began_mono_ms,
                began_session,
                lost_at_awake_ms: driver.awake_ms().saturating_add(interval_ms / 2).saturating_add(ANSWERS_WITHIN_MS),
                stands_down: Arc::clone(&stands_down),
            });
            let is_there = Arc::clone(&self.threads);
            let asks = move || {
                // Its part of the driver is gone before anybody has the answer, and before anybody learns that the thread died:
                // whoever goes on then may ask the next question, or forget the identity that this one was for.
                let mut machine = machine;
                let answer = asked.ask(&mut *machine, stands_down);
                drop(machine);
                let _ = sender.send(answer);
                drop(is_there);
            };
            if Arc::strong_count(&self.threads) > MOST_THREADS + 1
                || thread::Builder::new().name("ownrmm-policy".to_owned()).spawn(asks).is_err()
            {
                self.give_up(driver, store);
            }
        } else {
            let answer = asked.ask(&mut OnTheLoop(driver), Arc::default());
            self.settle(driver, store, answer, online);
        }
    }

    /// The thread could not be started, it ended without an answer, or it has had more than enough time. What it was to do is
    /// tried again in its time.
    fn give_up(&mut self, driver: &dyn AgentDriver, store: &AgentStore) {
        self.stand_down();
        let Some(asking) = self.asking.take() else { return };
        self.pending_immediate_rerun = false;
        let now = driver.mono_clock().now_ms();
        driver.log().record(LogEvent::PolicyCheckLost);
        match asking.what {
            What::Grace => self.look_for_defender_again(now),
            What::CorruptCache => self.corrupt_cache_next_mono_ms = now.saturating_add(STARTUP_GRACE_POLL_INTERVAL_MS),
            What::Cycle | What::FloorOnly => {
                let interval = store
                    .policy()
                    .and_then(crate::store::VerifiedPolicy::defender_drift_interval_ms)
                    .unwrap_or(DEFAULT_DRIFT_INTERVAL_MS);
                self.schedule_next(driver, asking.began_mono_ms, interval, self.last_observed_active.unwrap_or(true));
            }
        }
    }

    /// The next look of the startup grace (`DF-49`).
    fn look_for_defender_again(&mut self, last_mono_ms: u64) {
        let grace_end = self.agent_start_mono_ms.saturating_add(self.startup_grace_ms);
        self.startup_grace_next_poll_mono_ms =
            last_mono_ms.saturating_add(STARTUP_GRACE_POLL_INTERVAL_MS).min(grace_end);
    }

    fn schedule_next(&mut self, driver: &dyn AgentDriver, began_mono_ms: u64, interval_ms: u64, was_active: bool) {
        let now = driver.mono_clock().now_ms();
        let next = compute_next_cycle_deadline_mono_ms(began_mono_ms, now, interval_ms, was_active, driver.rng());
        self.next_cycle_mono_ms = Some(next);
    }

    /// Takes an answer in. All that is written to the agent's own files is written here, on the loop.
    fn settle(&mut self, driver: &mut dyn AgentDriver, store: &mut AgentStore, answer: Answer, online: bool) {
        let stood_down = self.asking.take().is_some_and(|asking| asking.stands_down.load(Ordering::SeqCst));
        let Answer { asked, said } = answer;
        // `DF-50`, `PR-173`, `Q-50`, `Q-264`: a report is online-collected iff the cycle both began and settled
        // on the same active authenticated channel session.
        let collected_offline =
            !(online && asked.began_session.is_some() && asked.began_session == self.active_session);
        match (asked.question, said) {
            (Question::CorruptCache, Said::Report(report)) => {
                self.settle_corrupt_cache(driver, store, report, collected_offline);
            }
            (Question::Grace(policy), Said::IsReady(is_ready)) => {
                // Whether Defender will come at all also depends on the policy, so an answer counts for that one alone.
                let still_matches = match policy {
                    Some(policy) => store.policy().is_some_and(|now| now.sha256 == policy.sha256),
                    None => store.policy().is_none(),
                };
                if is_ready && still_matches {
                    self.startup_grace_done = true;
                } else {
                    self.look_for_defender_again(asked.began_mono_ms);
                }
            }
            (Question::Cycle(cycle), Said::Cycle(outcome)) => {
                let CycleInput { policy, state, floor_ctx: _ } = *cycle;
                self.settle_cycle(
                    driver,
                    store,
                    &policy,
                    state,
                    outcome,
                    asked.began_mono_ms,
                    online,
                    collected_offline,
                );
                if stood_down {
                    // What it stood down for may come to nothing, and the policy is then still to be enforced.
                    let soon = driver.mono_clock().now_ms().saturating_add(STARTUP_GRACE_POLL_INTERVAL_MS);
                    self.next_cycle_mono_ms = self.next_cycle_mono_ms.map(|next| next.min(soon));
                }
            }
            (Question::FloorOnly(floor_only), Said::Cycle(outcome)) => {
                let (floor, clocks, state) = *floor_only;
                Self::remember(driver, store, state);
                let was_active =
                    outcome.and_then(Result::ok).map_or(self.last_observed_active.unwrap_or(true), |out| {
                        let active = out.evaluation.actual.running_mode == DefenderRunningMode::Active;
                        self.last_observed_active = Some(active);
                        active
                    });
                let drift_interval_ms = floor_drift_interval_ms(&floor, &clocks);
                self.enforced_count = self.enforced_count.saturating_add(1);
                self.schedule_next(driver, asked.began_mono_ms, drift_interval_ms, was_active);
            }
            // Each question has its own answer (`Asked::ask`).
            _ => {}
        }
        if std::mem::take(&mut self.pending_immediate_rerun) {
            let now = driver.mono_clock().now_ms();
            self.next_cycle_mono_ms = Some(now);
            if !self.startup_grace_done {
                self.startup_grace_next_poll_mono_ms = now;
            }
        }
    }

    fn settle_corrupt_cache(
        &mut self,
        driver: &mut dyn AgentDriver,
        store: &mut AgentStore,
        report: Option<Box<PolicyReport>>,
        collected_offline: bool,
    ) {
        if !self.corrupt_cache_report_pending {
            // A new policy was stored meanwhile. The file that was damaged is gone, and the new one must not be erased.
            return;
        }
        // Even if observation cannot assemble, never leave a corrupt cache file behind.
        if let Some(mut report) = report {
            // The server may have moved the number on meanwhile (`PR-174`), and would refuse an older one.
            report.sequence = store.policy_store().peek_next_sequence(DEFENDER_FAMILY);
            report.collected_offline = collected_offline;
            match store.policy_store_mut().enqueue_report(driver.storage(), *report, driver.rng()) {
                // Only erase the corrupt cache file AFTER the report is durably spooled!
                Ok(()) => {}
                Err(StoreError::Storage(se)) => {
                    driver.log().record(LogEvent::StoreFailure { area: "policy_reports", error: se });
                    let now = driver.mono_clock().now_ms();
                    self.corrupt_cache_next_mono_ms = now.saturating_add(STARTUP_GRACE_POLL_INTERVAL_MS);
                    return;
                }
                Err(_) => {
                    self.corrupt_cache_report_pending = false;
                    return;
                }
            }
        }
        if let Some(custody) = driver.policy_cache() {
            let _ = store.erase_policy_cache_with_custody(custody);
        } else {
            let fallback = StoragePolicyCache(driver.storage());
            let _ = store.erase_policy_cache_with_custody(&fallback);
        }
        self.corrupt_cache_report_pending = false;
    }

    /// No `DefenderBackend`, or no Defender family: the legacy `enforce_policy` hook and the configured fallback interval.
    fn enforce_the_plain_way(
        &mut self,
        driver: &mut dyn AgentDriver,
        policy: &crate::store::VerifiedPolicy,
        online: bool,
    ) {
        let _report = driver.enforce_policy(policy);
        self.enforced_count = self.enforced_count.saturating_add(1);
        driver.log().record(LogEvent::PolicyEnforced { sha256: policy.sha256, online });
        let interval = self.fallback_enforce_interval_ms.max(1);
        self.next_cycle_mono_ms = Some(driver.mono_clock().now_ms().saturating_add(interval));
    }

    /// Takes over and saves what a cycle has to remember (`DF-55`, `DF-63`).
    fn remember(driver: &dyn AgentDriver, store: &mut AgentStore, state: DefenderEnforcementState) {
        *store.policy_store_mut().defender_state_mut() = state;
        if let Err(StoreError::Storage(se)) = store.policy_store().save_defender_state(driver.storage(), driver.rng()) {
            driver.log().record(LogEvent::StoreFailure { area: "defender_state", error: se });
        }
    }

    #[expect(clippy::too_many_arguments, reason = "what a cycle was for and what came of it, taken apart once")]
    fn settle_cycle(
        &mut self,
        driver: &mut dyn AgentDriver,
        store: &mut AgentStore,
        policy: &crate::store::VerifiedPolicy,
        state: DefenderEnforcementState,
        outcome: Option<Result<Box<DefenderEnforcementOutcome>, String>>,
        began_mono_ms: u64,
        online: bool,
        collected_offline: bool,
    ) {
        let drift_interval_ms = policy.defender_drift_interval_ms().unwrap_or(DEFAULT_DRIFT_INTERVAL_MS);
        match outcome {
            Some(Ok(outcome)) => {
                let running_mode = outcome.evaluation.actual.running_mode;
                let defender_was_active = running_mode == DefenderRunningMode::Active;
                self.last_observed_active = Some(defender_was_active);
                let ownership = outcome.evaluation.antivirus_ownership;
                self.last_antivirus_ownership = Some(ownership);
                self.df49_tracker.record_cycle(ownership);
                match running_mode {
                    DefenderRunningMode::Active | DefenderRunningMode::Passive => {
                        if self.active_or_passive_since_mono_ms.is_none() {
                            self.active_or_passive_since_mono_ms = Some(began_mono_ms);
                        }
                    }
                    DefenderRunningMode::Off => {
                        self.active_or_passive_since_mono_ms = None;
                    }
                }

                // Persist `DF-55` state (`defender_state.cache`) and queue `policy.report` atomically.
                Self::remember(driver, store, state);
                // A cycle that stood down for another policy would only report what that one is about to change.
                if store.policy().is_none_or(|now| now.sha256 == policy.sha256) {
                    let mut report = outcome.evaluation.report;
                    // The server may have moved the number on meanwhile (`PR-174`), and would refuse an older one.
                    report.sequence = store.policy_store().peek_next_sequence(DEFENDER_FAMILY);
                    report.collected_offline = collected_offline;
                    if !collected_offline {
                        self.pending_online_refresh = false;
                    }
                    match store.policy_store_mut().enqueue_report(driver.storage(), report, driver.rng()) {
                        Ok(()) => {}
                        Err(StoreError::Storage(se)) => {
                            driver.log().record(LogEvent::StoreFailure { area: "policy_reports", error: se });
                        }
                        Err(_) => {
                            driver.log().record(LogEvent::StoreFailure {
                                area: "policy_reports",
                                error: StorageError::Io(std::io::ErrorKind::InvalidData),
                            });
                        }
                    }
                }

                self.enforced_count = self.enforced_count.saturating_add(1);
                driver.log().record(LogEvent::PolicyEnforced { sha256: policy.sha256, online });
                self.schedule_next(driver, began_mono_ms, drift_interval_ms, defender_was_active);
            }
            Some(Err(_)) => {
                // Report validation failed unexpectedly; retry on the normal schedule without crashing. What was written
                // to Defender is remembered all the same.
                Self::remember(driver, store, state);
                let was_active = self.last_observed_active.unwrap_or(true);
                self.schedule_next(driver, began_mono_ms, drift_interval_ms, was_active);
            }
            None => self.enforce_the_plain_way(driver, policy, online),
        }
    }

    fn apply_post_remove(&mut self, store: &AgentStore, family: &str, post_action: &PostRemoveAction, mono_now: u64) {
        if family != DEFENDER_FAMILY
            || store.policy_store().queued_reports().iter().any(|r| r.family == DEFENDER_FAMILY)
        {
            return;
        }
        match post_action {
            PostRemoveAction::AcceptedOrDuplicate => {
                if self.pending_online_refresh && store.policy().is_some() {
                    self.pending_online_refresh = false;
                    self.trigger_immediate(mono_now);
                }
            }
            PostRemoveAction::Rejected => {
                self.pending_online_refresh = false;
            }
            PostRemoveAction::DropOnly => {}
        }
    }

    fn settle_remove(
        &mut self,
        driver: &dyn AgentDriver,
        store: &mut AgentStore,
        family: String,
        sequence: u64,
        post_action: PostRemoveAction,
        mono_now: u64,
    ) -> bool {
        match store.policy_store_mut().remove_queued_report(driver.storage(), &family, sequence, driver.rng()) {
            Ok(_) => {
                self.pending_settlement = None;
                self.settlement_retry_mono_ms = None;
                self.apply_post_remove(store, &family, &post_action, mono_now);
                true
            }
            Err(StoreError::Storage(se)) => {
                driver.log().record(LogEvent::StoreFailure { area: "policy_reports", error: se });
                self.pending_settlement = Some(PendingSpoolSettlement::Remove { family, sequence, post_action });
                self.settlement_retry_mono_ms = Some(mono_now.saturating_add(SPOOL_SETTLEMENT_RETRY_MS));
                false
            }
            Err(_) => {
                self.pending_settlement = None;
                self.settlement_retry_mono_ms = None;
                true
            }
        }
    }

    fn settle_stale(
        &mut self,
        driver: &dyn AgentDriver,
        store: &mut AgentStore,
        family: String,
        accepted_sequence: u64,
        mono_now: u64,
    ) -> bool {
        match store.policy_store_mut().apply_stale_ack(driver.storage(), &family, accepted_sequence, driver.rng()) {
            Ok(queue_now_empty) => {
                self.pending_settlement = None;
                self.settlement_retry_mono_ms = None;
                driver.log().record(LogEvent::PolicyReportStale { family, accepted_sequence });
                if queue_now_empty && store.policy().is_some() {
                    // `PR-174` item 5: trigger an immediate fresh cycle so the server gets current
                    // post-reset state without waiting a full drift interval.
                    self.pending_online_refresh = false;
                    self.trigger_immediate(mono_now);
                }
                true
            }
            Err(StoreError::Storage(se)) => {
                driver.log().record(LogEvent::StoreFailure { area: "policy_reports", error: se });
                self.pending_settlement = Some(PendingSpoolSettlement::Stale { family, accepted_sequence });
                self.settlement_retry_mono_ms = Some(mono_now.saturating_add(SPOOL_SETTLEMENT_RETRY_MS));
                false
            }
            Err(_) => {
                self.pending_settlement = None;
                self.settlement_retry_mono_ms = None;
                true
            }
        }
    }

    /// Uploads queued `policy.report` frames in strict ascending `sequence` order when `policy.report.v1` is
    /// negotiated (`PR-149`, `PR-173`, `PR-174`, `PR-177`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if sending a frame over the channel fails.
    pub fn flush_reports(&mut self, ctx: &mut PolicySessionCtx<'_>, mono_now: u64) -> Result<(), TransportError> {
        if !ctx.has_policy_report || self.session_upload_paused {
            return Ok(());
        }

        // `F559`: retry deferred local spool settlement before any wire send; back off without flooding or spinning.
        if let Some(retry_at) = self.settlement_retry_mono_ms {
            if mono_now < retry_at {
                return Ok(());
            }
            if let Some(pending) = self.pending_settlement.clone() {
                let settled = match pending {
                    PendingSpoolSettlement::Remove { family, sequence, post_action } => {
                        self.settle_remove(ctx.driver, ctx.store, family, sequence, post_action, mono_now)
                    }
                    PendingSpoolSettlement::Stale { family, accepted_sequence } => {
                        self.settle_stale(ctx.driver, ctx.store, family, accepted_sequence, mono_now)
                    }
                };
                if !settled {
                    return Ok(());
                }
            } else {
                self.settlement_retry_mono_ms = None;
            }
        }

        if let Some(inflight) = &self.in_flight_report {
            let elapsed = mono_now.saturating_sub(inflight.sent_mono_ms);
            if elapsed < ctx.ack_timeout_ms.max(1) {
                return Ok(());
            }
            // Timed out waiting for `policy.report_ack`: clear and retransmit the head report.
            self.in_flight_report = None;
        }

        let Some(report) = ctx.store.policy_store().next_queued_report().cloned() else {
            return Ok(());
        };

        let seq = *ctx.send_seq;
        let framed = Framed { seq, re: None, frame: AgentFrame::PolicyReport(Box::new(report.clone())) };
        let bytes = match framed.encode(ctx.limits) {
            Ok(bytes) => bytes,
            Err(ownrmm_proto::error::EncodeError(ownrmm_proto::DecodeError::TooLarge)) => {
                // `F558`: trim sampled unlisted exclusions to negotiated `frame_bytes_to_server` while preserving
                // `report_id`, `sequence`, all `settings`, and exact `unlisted_exclusions.*.total_count`.
                let mut trimmed = report.clone();
                fit_report_to_limits(&mut trimmed, ctx.limits);
                let retry = trimmed.validate().ok().and_then(|()| {
                    Framed { seq, re: None, frame: AgentFrame::PolicyReport(Box::new(trimmed)) }.encode(ctx.limits).ok()
                });
                if let Some(bytes) = retry {
                    bytes
                } else {
                    // Still unencodable after maximal trimming: drop via bounded settlement path (`PR-140`, `PR-174`).
                    let _ = self.settle_remove(
                        ctx.driver,
                        ctx.store,
                        report.family,
                        report.sequence,
                        PostRemoveAction::DropOnly,
                        mono_now,
                    );
                    return Ok(());
                }
            }
            Err(_) => {
                let _ = self.settle_remove(
                    ctx.driver,
                    ctx.store,
                    report.family,
                    report.sequence,
                    PostRemoveAction::DropOnly,
                    mono_now,
                );
                return Ok(());
            }
        };
        *ctx.send_seq = seq.saturating_add(1);
        ctx.session.send_text(&bytes, ctx.driver.rng())?;
        self.in_flight_report = Some(InFlightPolicyReport {
            frame_seq: seq,
            family: report.family,
            sequence: report.sequence,
            report_id: report.report_id,
            sent_mono_ms: mono_now,
        });
        Ok(())
    }

    /// Processes a `policy.report_ack` frame from the server (`PR-174`) and flushes the next queued report.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if flushing the next queued report fails on the socket.
    pub fn on_policy_report_ack(
        &mut self,
        ctx: &mut PolicySessionCtx<'_>,
        ack: PolicyReportAck,
        re: Option<u64>,
        mono_now: u64,
    ) -> Result<(), TransportError> {
        // Clear matching in-flight tracker if this ack matches our current in-flight report.
        if let Some(inflight) = &self.in_flight_report
            && (re == Some(inflight.frame_seq) || (inflight.family == ack.family && inflight.sequence == ack.sequence))
        {
            self.in_flight_report = None;
        }

        match ack.status {
            PolicyReportAckStatus::Accepted | PolicyReportAckStatus::Duplicate => {
                ctx.driver.log().record(LogEvent::PolicyReportDelivered {
                    family: ack.family.clone(),
                    sequence: ack.sequence,
                    duplicate: ack.status == PolicyReportAckStatus::Duplicate,
                });
                if !self.settle_remove(
                    ctx.driver,
                    ctx.store,
                    ack.family,
                    ack.sequence,
                    PostRemoveAction::AcceptedOrDuplicate,
                    mono_now,
                ) {
                    return Ok(());
                }
            }
            PolicyReportAckStatus::Stale => {
                if let Some(accepted_seq) = ack.accepted_sequence
                    && !self.settle_stale(ctx.driver, ctx.store, ack.family, accepted_seq, mono_now)
                {
                    return Ok(());
                }
            }
            PolicyReportAckStatus::Rejected => {
                let reason = ack.reason.unwrap_or(PolicyReportRejectReason::InvalidReport);
                ctx.driver.log().record(LogEvent::PolicyReportRejected {
                    family: ack.family.clone(),
                    sequence: ack.sequence,
                    reason,
                });
                match reason {
                    PolicyReportRejectReason::ArchivedTenant => {
                        // Retain report and back off uploads for this session (`PR-174` item 6).
                        self.session_upload_paused = true;
                        self.pending_online_refresh = false;
                    }
                    PolicyReportRejectReason::UnsupportedFamily
                    | PolicyReportRejectReason::UnsupportedSchema
                    | PolicyReportRejectReason::InvalidReport => {
                        // Drop permanently rejected report so it cannot head-of-line block newer reports
                        // or trigger `PR-118` disconnect (`PR-174` item 6).
                        if !self.settle_remove(
                            ctx.driver,
                            ctx.store,
                            ack.family,
                            ack.sequence,
                            PostRemoveAction::Rejected,
                            mono_now,
                        ) {
                            return Ok(());
                        }
                    }
                }
            }
        }

        self.flush_reports(ctx, mono_now)
    }

    /// Handles a server `error` frame referencing an in-flight `policy.report` (`PR-118`, `PR-174` item 6).
    pub fn on_server_error(
        &mut self,
        driver: &dyn AgentDriver,
        store: &mut AgentStore,
        code: &str,
        re: Option<u64>,
        mono_now: u64,
    ) {
        let Some(re_seq) = re else {
            return;
        };
        let Some(inflight) = self.in_flight_report.as_ref() else {
            return;
        };
        if inflight.frame_seq != re_seq {
            return;
        }
        let inflight = self.in_flight_report.take();
        if let Some(item) = inflight {
            if code == ErrorFrame::INVALID {
                let _ =
                    self.settle_remove(driver, store, item.family, item.sequence, PostRemoveAction::DropOnly, mono_now);
            } else {
                // Transient `internal` or `not_allowed`: keep queued and pause uploads for this session.
                self.session_upload_paused = true;
            }
        }
    }
}

fn floor_defender_is_observe(floor: &Floor, clocks: &Clocks) -> bool {
    matches!(
        floor.now(clocks).get(&SettingName::new(DEFENDER_FAMILY, "enforcement_mode")),
        Some(Setting::One { value: Value::Str(mode), .. }) if mode == EnforcementMode::Observe.as_str()
    )
}

fn floor_drift_interval_ms(floor: &Floor, clocks: &Clocks) -> u64 {
    match floor.now(clocks).get(&SettingName::new(DEFENDER_FAMILY, "drift_interval_minutes")) {
        Some(Setting::One { value: Value::Int(m), .. }) if *m > 0 => {
            u64::try_from(*m).unwrap_or(30).saturating_mul(60_000).max(60_000)
        }
        _ => DEFAULT_DRIFT_INTERVAL_MS,
    }
}

fn floor_only_defender_settings(floor: &Floor, clocks: &Clocks) -> CompiledDefenderSettings {
    let floor_now = floor.now(clocks);
    let mut desired = floor.floor_only_defender(clocks);

    apply_floor_only_scalar("realtime_protection", &mut desired.realtime_protection, &floor_now, parse_toggle);
    apply_floor_only_scalar("behavior_monitoring", &mut desired.behavior_monitoring, &floor_now, parse_toggle);
    apply_floor_only_scalar("ioav_protection", &mut desired.ioav_protection, &floor_now, parse_toggle);
    apply_floor_only_scalar("script_scanning", &mut desired.script_scanning, &floor_now, parse_toggle);
    apply_floor_only_scalar("network_protection", &mut desired.network_protection, &floor_now, parse_protection_mode);
    apply_floor_only_scalar("pua_protection", &mut desired.pua_protection, &floor_now, parse_protection_mode);
    apply_floor_only_scalar("cloud_protection", &mut desired.cloud_protection, &floor_now, parse_toggle);
    apply_floor_only_scalar("block_at_first_sight", &mut desired.block_at_first_sight, &floor_now, parse_toggle);
    apply_floor_only_scalar("sample_submission", &mut desired.sample_submission, &floor_now, parse_sample_submission);
    apply_floor_only_scalar("cloud_block_level", &mut desired.cloud_block_level, &floor_now, parse_cloud_block_level);
    apply_floor_only_scalar("cloud_extended_timeout_s", &mut desired.cloud_extended_timeout_s, &floor_now, parse_u64);
    for (guid, merged) in &mut desired.asr_rules {
        apply_floor_only_scalar(&format!("asr_rules.{guid}"), merged, &floor_now, parse_asr_rule_mode);
    }
    apply_floor_only_list("exclusion_paths", &mut desired.exclusion_paths, &floor_now);
    apply_floor_only_list("exclusion_extensions", &mut desired.exclusion_extensions, &floor_now);
    apply_floor_only_list("exclusion_processes", &mut desired.exclusion_processes, &floor_now);
    apply_floor_only_list("exclusion_ip_addresses", &mut desired.exclusion_ip_addresses, &floor_now);
    apply_floor_only_list("asr_exclusions", &mut desired.asr_exclusions, &floor_now);
    desired.asr_rule_exclusions.clear();
    for rule in ASR_RULES {
        let setting = format!("asr_rule_exclusions.{}", rule.guid);
        let name = SettingName::new(DEFENDER_FAMILY, &setting);
        if let Some(Setting::List(allowed)) = floor_now.get(&name)
            && !allowed.is_empty()
            && let Ok(guid) = Id::parse(rule.guid)
        {
            let mut set = MergedSet::default();
            apply_floor_only_list(&setting, &mut set, &floor_now);
            desired.asr_rule_exclusions.insert(guid, set);
        }
    }
    apply_floor_only_scalar(
        "remove_unlisted_exclusions",
        &mut desired.remove_unlisted_exclusions,
        &floor_now,
        parse_toggle,
    );
    apply_floor_only_scalar(
        "server_primary_antivirus",
        &mut desired.server_primary_antivirus,
        &floor_now,
        parse_server_primary_av,
    );
    apply_floor_only_scalar("enforcement_mode", &mut desired.enforcement_mode, &floor_now, parse_enforcement_mode);
    apply_floor_only_scalar(
        "expect_tamper_protection",
        &mut desired.expect_tamper_protection,
        &floor_now,
        parse_toggle,
    );
    apply_floor_only_scalar("signature_max_age_hours", &mut desired.signature_max_age_hours, &floor_now, parse_u64);
    apply_floor_only_scalar("drift_interval_minutes", &mut desired.drift_interval_minutes, &floor_now, parse_u64);

    desired
}

fn apply_floor_only_scalar<T>(
    setting: &str,
    merged: &mut MergedScalar<PolicyValue<T>>,
    floor_now: &Values,
    parse: fn(&Value) -> Option<T>,
) {
    let name = SettingName::new(DEFENDER_FAMILY, setting);
    let Some(Setting::One { value, operator_set }) = floor_now.get(&name) else {
        return;
    };
    if let Some(known) = parse(value) {
        merged.value = PolicyValue::Known(known);
        merged.lock = None;
        merged.refused.clear();
        merged.source = if *operator_set {
            ProvenanceSource::global(Id::from_bytes([0; 16]), 1)
        } else {
            ProvenanceSource::builtin(DEFENDER_BUILTIN_VERSION)
        };
    }
}

fn apply_floor_only_list(setting: &str, set: &mut MergedSet, floor_now: &Values) {
    let name = SettingName::new(DEFENDER_FAMILY, setting);
    let Some(Setting::List(allowed)) = floor_now.get(&name) else {
        return;
    };
    let source = ProvenanceSource::global(Id::from_bytes([0; 16]), 1);
    set.members =
        allowed.iter().map(|member| SetMember { value: member.clone(), sources: vec![source.clone()] }).collect();
    set.lock = None;
    set.refused.clear();
}

fn parse_str_enum<T>(value: &Value, parse: fn(&str) -> Result<T, DecodeError>) -> Option<T> {
    match value {
        Value::Str(text) => parse(text).ok(),
        _ => None,
    }
}

fn parse_u64(value: &Value) -> Option<u64> {
    match value {
        Value::Int(number) => u64::try_from(*number).ok(),
        _ => None,
    }
}

fn parse_toggle(value: &Value) -> Option<Toggle> {
    parse_str_enum(value, Toggle::parse)
}

fn parse_protection_mode(value: &Value) -> Option<ProtectionMode> {
    parse_str_enum(value, ProtectionMode::parse)
}

fn parse_sample_submission(value: &Value) -> Option<SampleSubmission> {
    parse_str_enum(value, SampleSubmission::parse)
}

fn parse_cloud_block_level(value: &Value) -> Option<CloudBlockLevel> {
    parse_str_enum(value, CloudBlockLevel::parse)
}

fn parse_asr_rule_mode(value: &Value) -> Option<AsrRuleMode> {
    parse_str_enum(value, AsrRuleMode::parse)
}

fn parse_server_primary_av(value: &Value) -> Option<ServerPrimaryAntivirus> {
    parse_str_enum(value, ServerPrimaryAntivirus::parse)
}

fn parse_enforcement_mode(value: &Value) -> Option<EnforcementMode> {
    parse_str_enum(value, EnforcementMode::parse)
}

fn current_utc_and_source(
    driver: &dyn AgentDriver,
    time_estimator: &ServerTimeEstimator,
    mono_now: u64,
) -> (i64, InventoryTimeSource) {
    if let Some(server_ms) = time_estimator.estimate_ms(mono_now) {
        (i64::try_from(server_ms).unwrap_or(MAX_INT).min(MAX_INT), InventoryTimeSource::ServerEstimate)
    } else {
        let wall_ms = driver.wall_clock().unix_ms();
        (i64::try_from(wall_ms).unwrap_or(MAX_INT).min(MAX_INT), InventoryTimeSource::DeviceWallClock)
    }
}

fn random_id(rng: &dyn RandomSource) -> Id {
    let mut bytes = [0u8; 16];
    let _ = rng.fill_bytes(&mut bytes);
    // Set UUIDv4 variant/version bits cleanly.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Id::from_bytes(bytes)
}

pub(crate) fn can_read_defender_state(storage: &dyn Storage) -> Result<(), StoreError> {
    can_read(storage, DEFENDER_STATE_PATH, MAX_DEFENDER_STATE_RECORD_BYTES, decode_defender_state_record)
}

pub(crate) fn can_read_policy_reports(storage: &dyn Storage) -> Result<(), StoreError> {
    can_read(storage, POLICY_REPORTS_SPOOL_PATH, MAX_POLICY_REPORTS_RECORD_BYTES, decode_policy_reports_record)
}
