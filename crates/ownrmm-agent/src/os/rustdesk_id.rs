//! When the agent asks the installed RustDesk for its ID, how it caches the non-secret answer across
//! restarts, and what it takes for an answer (`docs/spec/protocol.md`, `PR-310`, `PR-312`; `P4.1a`,
//! `Q-243`, `Q-265`).
//!
//! All of that is decided here and tested on every system. `os/windows/rustdesk_ask.rs` checks the program,
//! commits the pre-launch cache record, and starts it. Nothing that a server says comes here.

#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::BTreeMap;
use std::fmt;

#[cfg(test)]
use ownrmm_agent_core::clock::RandomSource;
use ownrmm_agent_core::os::{Storage, StorageError};
#[cfg(test)]
use ownrmm_agent_core::store::write_atomic;
use ownrmm_agent_core::store::{RUSTDESK_ID_CACHE_PATH, StoreError, open_record, seal_record};
use ownrmm_proto::json::{self, MAX_INT, Value};
use ownrmm_proto::remote_access::{RustDeskIdProblem, RustDeskServiceState, is_valid_rustdesk_client_id};

use super::rustdesk_service::{Program, RustDeskService};
use super::service_path::validate_windows_local_path;

/// Whether the agent starts RustDesk's program at all. The one switch for it.
pub const ASKS_FOR_THE_ID: bool = true;
/// The program's only argument.
pub const ARGUMENT: &str = "--get-id";
/// The same program is asked again after this long (6 hours), whether it answered, failed, or was cut off.
pub const ASK_AGAIN_MS: u64 = 6 * 60 * 60 * 1_000;
/// Unbroken monotonic awake running window required before asking (`PR-312.6`, 1 minute).
pub const MIN_RUNNING_MS: u64 = 60_000;
/// Monotonic awake cooldown after `not_ready` or a failed pre-launch cache write (`PR-312.6`, 1 minute).
pub const RETRY_COOLDOWN_MS: u64 = 60_000;
/// The program is ended after this long.
pub const ANSWER_MS: u64 = 10_000;
/// More than this is no answer.
pub const MAX_ANSWER_BYTES: usize = 1_024;
/// Maximum encoded size of `rustdesk-id.cache` (`4 KiB`).
pub const MAX_RUSTDESK_ID_CACHE_BYTES: usize = 4 * 1024;

/// Domain kind tag for `rustdesk-id.cache` integrity envelopes (`store.rs`).
const KIND_RUSTDESK_ID_CACHE: &str = "rustdesk_id_cache";
/// Current inner payload version for `rustdesk-id.cache`.
const CACHE_PAYLOAD_VERSION: i64 = 1;
/// Maximum accepted length of a persisted wall-clock-independent `boot_id`.
const MAX_BOOT_ID_LEN: usize = 128;

const MAX_INT_U64: u64 = MAX_INT as u64;

/// The ID, or why there is none.
pub type Said = Result<String, RustDeskIdProblem>;

/// Normalizes a local Windows executable path to its canonical lowercase form for cache key comparison
/// (`PR-312.6`, matching `PK-9`).
#[must_use]
pub fn normalized_program_path(path: &str) -> String {
    path.trim_end_matches('\\').to_lowercase()
}

/// Reads what the program wrote before it ended with `code`: one line, which is the ID.
pub fn read_answer(code: u32, written: &[u8]) -> Said {
    if code != 0 || written.len() > MAX_ANSWER_BYTES {
        return Err(RustDeskIdProblem::NoAnswer);
    }
    let text = std::str::from_utf8(written).map_err(|_| RustDeskIdProblem::NoAnswer)?;
    let line = text.strip_suffix('\n').map_or(text, |line| line.strip_suffix('\r').unwrap_or(line));
    if line.is_empty() || line.contains(['\n', '\r']) {
        return Err(RustDeskIdProblem::NoAnswer);
    }
    if is_valid_rustdesk_client_id(line) { Ok(line.to_owned()) } else { Err(RustDeskIdProblem::NotCanonical) }
}

/// Canonical trusted program identity bound to `rustdesk-id.cache` (`PR-312.6`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProgramIdentity {
    path_lower: String,
    stamp: [u64; 4],
}

impl ProgramIdentity {
    fn from_program(program: &Program) -> Self {
        Self { path_lower: normalized_program_path(&program.path), stamp: program.stamp }
    }
}

/// Non-secret outcome stored in `rustdesk-id.cache` (`PR-310`, `PR-312.6`, `MT-271`).
#[derive(Clone, PartialEq, Eq)]
pub enum CachedOutcome {
    /// Canonical 6..=16 ASCII-digit RustDesk ID returned by `PR-312`.
    ClientId(String),
    /// `no_answer` returned by `PR-312`.
    NoAnswer,
    /// `not_canonical` returned by `PR-312`.
    NotCanonical,
}

/// Never writes a cached `client_id` into `Debug` or logs (`MT-271`).
impl fmt::Debug for CachedOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClientId(_) => f.write_str("ClientId(<redacted>)"),
            Self::NoAnswer => f.write_str("NoAnswer"),
            Self::NotCanonical => f.write_str("NotCanonical"),
        }
    }
}

impl CachedOutcome {
    fn from_said(said: &Said) -> Option<Self> {
        match said {
            Ok(id) if is_valid_rustdesk_client_id(id) => Some(Self::ClientId(id.clone())),
            Ok(_) | Err(RustDeskIdProblem::NoAnswer) => Some(Self::NoAnswer),
            Err(RustDeskIdProblem::NotCanonical) => Some(Self::NotCanonical),
            // `not_trusted` and `no_service` are never persisted as a 6-hour cache hold (`PR-312.6`).
            Err(RustDeskIdProblem::NotTrusted | RustDeskIdProblem::NoService) => None,
        }
    }

    fn to_said(&self) -> Said {
        match self {
            Self::ClientId(id) => Ok(id.clone()),
            Self::NoAnswer => Err(RustDeskIdProblem::NoAnswer),
            Self::NotCanonical => Err(RustDeskIdProblem::NotCanonical),
        }
    }
}

/// Timing metadata for a committed `rustdesk.exe` launch (`PR-312.6`, `Q-243`, `Q-265`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastAsked {
    /// Wall-clock-independent boot identifier (volatile HKLM boot key per `WU-114`, never wall clock minus uptime).
    pub boot_id: Option<String>,
    /// Monotonic awake milliseconds (`QueryUnbiasedInterruptTime`) when the launch was committed.
    pub asked_awake_ms: u64,
    /// UTC wall-clock milliseconds when the launch was committed.
    pub asked_wall_ms: u64,
    /// Monotonic awake timestamp when a persisted record was loaded in the current process (`None` if asked in this process).
    loaded_at_awake_ms: Option<u64>,
}

impl LastAsked {
    /// Whether `Q-243`'s 6-hour per-program-identity launch cap is still active at `(current_boot_id, now_awake_ms, now_wall_ms)`.
    #[must_use]
    pub fn is_cap_active(&self, current_boot_id: Option<&str>, now_awake_ms: u64, now_wall_ms: u64) -> bool {
        let same_boot_by_id = current_boot_id.is_some() && self.boot_id.as_deref() == current_boot_id;
        let same_process = self.loaded_at_awake_ms.is_none();

        // Same boot with non-decreasing monotonic awake time: immune to wall-clock jumps (`PR-312.6`).
        if (same_boot_by_id || same_process) && now_awake_ms >= self.asked_awake_ms {
            return now_awake_ms - self.asked_awake_ms < ASK_AGAIN_MS;
        }
        // Within the same process, a clock that stands still or moves backward fails closed.
        if same_process {
            return true;
        }

        // Cross-reboot, unavailable boot_id, or awake_ms moved backward across restart:
        // If 6 hours of monotonic awake time have elapsed since loading the cache in this process,
        // strictly more than 6 hours have elapsed since the prior launch regardless of wall clock.
        if let Some(loaded_at) = self.loaded_at_awake_ms
            && now_awake_ms >= loaded_at
            && now_awake_ms - loaded_at >= ASK_AGAIN_MS
        {
            return false;
        }
        // Otherwise use UTC wall clock; a backward wall-clock jump (`now_wall_ms < asked_wall_ms`) fails closed.
        if now_wall_ms >= self.asked_wall_ms {
            return now_wall_ms - self.asked_wall_ms < ASK_AGAIN_MS;
        }
        true
    }
}

/// Prepared pre-launch cache bytes written atomically before spawning `rustdesk.exe` (`PR-312.6`).
pub struct PreLaunchWrite {
    /// Launch timestamp metadata to commit once the atomic write succeeds.
    pub last_asked: LastAsked,
    /// Sealed `store.rs` integrity-tagged cache record bytes.
    pub sealed_bytes: Vec<u8>,
}

/// Never writes any sealed ID bytes into `Debug` (`MT-271`).
impl fmt::Debug for PreLaunchWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreLaunchWrite")
            .field("last_asked", &self.last_asked)
            .field("sealed_len", &self.sealed_bytes.len())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheRecord {
    identity: ProgramIdentity,
    last_asked: LastAsked,
    outcome: Option<CachedOutcome>,
}

/// A scheduled ask paired with its monotonic era token so late callbacks from before a service removal,
/// untrusted look, or program change are ignored (`PR-312.7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskTicket {
    /// Trusted program to check and ask.
    pub program: Program,
    generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AskHold {
    /// Background check/launch is currently in progress for `generation`.
    InFlight { generation: u64, launched: Option<LastAsked> },
    /// `rustdesk.exe` was committed to `rustdesk-id.cache` and launched (or interrupted); 6-hour cap applies.
    Launched(LastAsked),
    /// Item 2 trust/signature checks failed before pre-launch write; no disk hold, 6-hour in-memory cadence.
    NotTrusted { at_awake_ms: u64 },
    /// `not_ready` or pre-launch cache write failure; 60-second monotonic awake cooldown, no 6-hour cap.
    RetryCooldown { at_awake_ms: u64 },
}

struct Asked {
    identity: ProgramIdentity,
    /// `None` only while the first answer for a program without a valid cached answer is still to come.
    said: Option<Said>,
    hold: AskHold,
}

/// What was asked, what came of it, and what rate limits apply (`PR-312.6`, `PR-312.7`, `Q-243`, `Q-265`).
#[derive(Default)]
pub struct Ids {
    asked: Option<Asked>,
    /// The program whose service has been running continuously since `first_running_awake_ms`.
    ran: Option<(ProgramIdentity, u64)>,
    /// Set when `rustdesk-id.cache` existed on disk at startup but was invalid/unreadable (6h fail-closed hold).
    invalid_cache_since_awake_ms: Option<u64>,
    /// Monotonic era counter tagging each in-flight ask (`PR-312.7`).
    next_generation: u64,
}

/// The ID is never written (`MT-271`).
impl fmt::Debug for Ids {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ids")
            .field("was_asked", &self.asked.is_some())
            .field("invalid_cache_hold", &self.invalid_cache_since_awake_ms.is_some())
            .finish_non_exhaustive()
    }
}

impl Ids {
    /// Loads `rustdesk-id.cache` from `storage` at agent startup (`PR-312.6`, `Q-265`).
    ///
    /// - Missing file: starts empty with no hold.
    /// - Corrupt, oversized, bad-tag, bad-format, invalid-canonical-ID, or unreadable file: fails closed by
    ///   reporting no cached ID (`no_answer`) and withholding launches for 6 hours of monotonic awake time.
    /// - Valid file whose 6-hour cap already elapsed on startup: discarded as expired (never reused).
    /// - Valid file within the 6-hour cap with absent `cached_outcome` (crash after pre-launch write): loaded
    ///   as `no_answer` rather than pending while honoring the 6-hour cap.
    #[must_use]
    pub fn open(storage: &dyn Storage, boot_id: Option<&str>, now_awake_ms: u64, now_wall_ms: u64) -> Self {
        let raw = match storage.read_file(RUSTDESK_ID_CACHE_PATH, MAX_RUSTDESK_ID_CACHE_BYTES) {
            Ok(bytes) => bytes,
            Err(StorageError::NotFound) => return Self::default(),
            Err(_) => {
                return Self { invalid_cache_since_awake_ms: Some(now_awake_ms), ..Self::default() };
            }
        };
        let Ok(record) = decode_cache_record(&raw, now_awake_ms) else {
            return Self { invalid_cache_since_awake_ms: Some(now_awake_ms), ..Self::default() };
        };
        // Expired cache on startup is never reused (`PR-312.6`).
        if !record.last_asked.is_cap_active(boot_id, now_awake_ms, now_wall_ms) {
            return Self::default();
        }
        // Absent `cached_outcome` means a prior first launch was cut off after pre-launch write -> `no_answer`.
        let said = match record.outcome {
            Some(outcome) => Some(outcome.to_said()),
            None => Some(Err(RustDeskIdProblem::NoAnswer)),
        };
        Self {
            asked: Some(Asked { identity: record.identity, said, hold: AskHold::Launched(record.last_asked) }),
            ..Self::default()
        }
    }

    /// Invalidates any cached answer or in-flight ask when the service disappears (`NotRegistered`) or its
    /// registered program is no longer trusted (`program == None && state != Unknown`), while preserving
    /// `Q-243`'s 6-hour launch cap for a committed launch (`PR-312.7`).
    fn invalidate_for_disappearance(&mut self) {
        self.ran = None;
        let Some(asked) = self.asked.take() else {
            return;
        };
        match asked.hold {
            AskHold::Launched(last) | AskHold::InFlight { launched: Some(last), .. } => {
                self.asked = Some(Asked {
                    identity: asked.identity,
                    said: Some(Err(RustDeskIdProblem::NoAnswer)),
                    hold: AskHold::Launched(last),
                });
            }
            AskHold::InFlight { launched: None, .. } | AskHold::NotTrusted { .. } | AskHold::RetryCooldown { .. } => {
                self.asked = None;
            }
        }
    }

    fn in_flight(&self, ask: &AskTicket) -> Option<&Asked> {
        let ident = ProgramIdentity::from_program(&ask.program);
        self.asked.as_ref().filter(|asked| {
            asked.identity == ident
                && matches!(asked.hold, AskHold::InFlight { generation, .. } if generation == ask.generation)
        })
    }

    fn in_flight_mut(&mut self, ask: &AskTicket) -> Option<&mut Asked> {
        let ident = ProgramIdentity::from_program(&ask.program);
        self.asked.as_mut().filter(|asked| {
            asked.identity == ident
                && matches!(asked.hold, AskHold::InFlight { generation, .. } if generation == ask.generation)
        })
    }

    /// Returns the program and era token to check/ask now, if all `PR-312.6` running-window and rate-limit
    /// rules allow it.
    ///
    /// Callers must finish each returned ticket via one of:
    /// - [`Self::not_ready`] (pipe or `RustDesk.toml` missing/untrusted before launch),
    /// - [`Self::not_trusted`] (item 2 program custody or signature failure before pre-launch write),
    /// - [`Self::prepare_pre_launch`] + `write_atomic` + [`Self::mark_launched`] + [`Self::finish_launched`],
    /// - [`Self::pre_launch_write_failed`] (if encoding or `write_atomic` failed before spawn).
    pub fn due(
        &mut self,
        service: &RustDeskService,
        boot_id: Option<&str>,
        now_awake_ms: u64,
        now_wall_ms: u64,
    ) -> Option<AskTicket> {
        if service.state == RustDeskServiceState::NotRegistered
            || (service.program.is_none() && service.state != RustDeskServiceState::Unknown)
        {
            self.invalidate_for_disappearance();
            return None;
        }

        if let Some(program) = service.program.as_ref() {
            let ident = ProgramIdentity::from_program(program);
            if self.asked.as_ref().is_some_and(|asked| asked.identity != ident) {
                self.asked = None;
                self.ran = None;
            }
        }

        let runs = service.program.as_ref().filter(|_| service.state == RustDeskServiceState::Running);
        let Some(program) = runs else {
            self.ran = None;
            return None;
        };

        let ident = ProgramIdentity::from_program(program);
        let first_running_ms = match &self.ran {
            Some((prev_ident, since_ms)) if *prev_ident == ident && now_awake_ms >= *since_ms => *since_ms,
            _ => now_awake_ms,
        };
        self.ran = Some((ident.clone(), first_running_ms));
        if now_awake_ms.saturating_sub(first_running_ms) < MIN_RUNNING_MS {
            return None;
        }

        // Fail-closed 6-hour hold when `rustdesk-id.cache` on disk was corrupt or unreadable on startup.
        if let Some(loaded_at) = self.invalid_cache_since_awake_ms {
            if now_awake_ms < loaded_at || now_awake_ms - loaded_at < ASK_AGAIN_MS {
                return None;
            }
            self.invalid_cache_since_awake_ms = None;
        }

        if let Some(asked) = &self.asked {
            let blocked = match &asked.hold {
                AskHold::InFlight { .. } => true,
                AskHold::Launched(last) => last.is_cap_active(boot_id, now_awake_ms, now_wall_ms),
                AskHold::NotTrusted { at_awake_ms } => {
                    now_awake_ms < *at_awake_ms || now_awake_ms - *at_awake_ms < ASK_AGAIN_MS
                }
                AskHold::RetryCooldown { at_awake_ms } => {
                    now_awake_ms < *at_awake_ms || now_awake_ms - *at_awake_ms < RETRY_COOLDOWN_MS
                }
            };
            if blocked {
                return None;
            }
        }

        let standing_said = self.asked.take().and_then(|asked| asked.said);
        self.next_generation = self.next_generation.wrapping_add(1);
        let generation = self.next_generation;
        self.asked = Some(Asked {
            identity: ident,
            said: standing_said,
            hold: AskHold::InFlight { generation, launched: None },
        });
        Some(AskTicket { program: program.clone(), generation })
    }

    /// Prepares the sealed pre-launch `rustdesk-id.cache` record right before spawning `rustdesk.exe` (`PR-312.6`).
    ///
    /// Returns `Ok(None)` if `ask` is no longer the current in-flight ask (program changed, service disappeared,
    /// or became untrusted while checks ran), `Ok(Some(write))` with the exact bytes to persist via `write_atomic`,
    /// or `Err(StoreError)` if encoding failed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::EncodeFailed`] if timestamps or path cannot be encoded within bounds.
    pub fn prepare_pre_launch(
        &self,
        ask: &AskTicket,
        boot_id: Option<String>,
        now_awake_ms: u64,
        now_wall_ms: u64,
    ) -> Result<Option<PreLaunchWrite>, StoreError> {
        let Some(asked) = self.in_flight(ask) else {
            return Ok(None);
        };
        let standing_outcome = asked.said.as_ref().and_then(CachedOutcome::from_said);
        let last_asked =
            LastAsked { boot_id, asked_awake_ms: now_awake_ms, asked_wall_ms: now_wall_ms, loaded_at_awake_ms: None };
        let record =
            CacheRecord { identity: asked.identity.clone(), last_asked: last_asked.clone(), outcome: standing_outcome };
        let sealed_bytes = encode_cache_record(&record)?;
        Ok(Some(PreLaunchWrite { last_asked, sealed_bytes }))
    }

    /// Records that the pre-launch atomic write succeeded and `rustdesk.exe` is about to spawn.
    ///
    /// Returns `false` if `ask` is no longer current (caller must not spawn `rustdesk.exe`).
    pub fn mark_launched(&mut self, ask: &AskTicket, last_asked: LastAsked) -> bool {
        let Some(asked) = self.in_flight_mut(ask) else {
            return false;
        };
        asked.hold = AskHold::InFlight { generation: ask.generation, launched: Some(last_asked) };
        true
    }

    /// Convenience synchronous helper for committing the pre-launch write atomically (`PR-312.6`).
    ///
    /// On failure, transitions the program via [`Self::pre_launch_write_failed`] and returns `Err`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if encoding or `write_atomic` fails.
    #[cfg(test)]
    pub fn commit_pre_launch(
        &mut self,
        ask: &AskTicket,
        storage: &dyn Storage,
        rng: &dyn RandomSource,
        boot_id: Option<String>,
        now_awake_ms: u64,
        now_wall_ms: u64,
    ) -> Result<Option<LastAsked>, StoreError> {
        let pre = match self.prepare_pre_launch(ask, boot_id, now_awake_ms, now_wall_ms) {
            Ok(Some(pre)) => pre,
            Ok(None) => return Ok(None),
            Err(err) => {
                self.pre_launch_write_failed(ask, now_awake_ms);
                return Err(err);
            }
        };
        if let Err(err) = write_atomic(storage, RUSTDESK_ID_CACHE_PATH, &pre.sealed_bytes, rng) {
            self.pre_launch_write_failed(ask, now_awake_ms);
            return Err(err);
        }
        if !self.mark_launched(ask, pre.last_asked.clone()) {
            return Ok(None);
        }
        Ok(Some(pre.last_asked))
    }

    /// Records a pre-launch cache write failure (`PR-312.6`): fails closed, replaces any prior outcome with
    /// `no_answer`, and waits [`RETRY_COOLDOWN_MS`] without consuming the 6-hour launch cap.
    pub fn pre_launch_write_failed(&mut self, ask: &AskTicket, now_awake_ms: u64) {
        if let Some(asked) = self.in_flight_mut(ask) {
            asked.said = Some(Err(RustDeskIdProblem::NoAnswer));
            asked.hold = AskHold::RetryCooldown { at_awake_ms: now_awake_ms };
        }
    }

    /// Records the outcome after `rustdesk.exe` finished and returns the sealed post-launch `rustdesk-id.cache`
    /// bytes to write atomically (if `ask` is still the current in-flight ask).
    pub fn finish_launched(&mut self, ask: &AskTicket, said: Said, last_asked: LastAsked) -> Option<Vec<u8>> {
        let asked = self.in_flight_mut(ask)?;
        let ident = asked.identity.clone();
        let outcome = CachedOutcome::from_said(&said);
        asked.said = Some(said);
        asked.hold = AskHold::Launched(last_asked.clone());
        let record = CacheRecord { identity: ident, last_asked, outcome };
        encode_cache_record(&record).ok()
    }

    /// Convenience synchronous helper that records `said` and atomically updates `rustdesk-id.cache`.
    #[cfg(test)]
    pub fn heard_and_persist(
        &mut self,
        ask: &AskTicket,
        said: Said,
        last_asked: LastAsked,
        storage: &dyn Storage,
        rng: &dyn RandomSource,
    ) {
        if let Some(bytes) = self.finish_launched(ask, said, last_asked) {
            let _ = write_atomic(storage, RUSTDESK_ID_CACHE_PATH, &bytes, rng);
        }
    }

    /// `ask` was not started because RustDesk's pipe or `RustDesk.toml` was not ready (`PR-312.6`).
    /// Does not write a 6-hour hold and waits [`RETRY_COOLDOWN_MS`] of monotonic awake time before retrying.
    pub fn not_ready(&mut self, ask: &AskTicket, now_awake_ms: u64) {
        if let Some(asked) = self.in_flight_mut(ask) {
            asked.said = Some(Err(RustDeskIdProblem::NoAnswer));
            asked.hold = AskHold::RetryCooldown { at_awake_ms: now_awake_ms };
        }
    }

    /// `ask` failed item 2's custody or signature checks before the pre-launch write (`PR-312.6`).
    /// Replaces any prior answer with `not_trusted`, writes no disk hold, and waits 6 hours in memory until
    /// the program changes.
    pub fn not_trusted(&mut self, ask: &AskTicket, now_awake_ms: u64) {
        if let Some(asked) = self.in_flight_mut(ask) {
            asked.said = Some(Err(RustDeskIdProblem::NotTrusted));
            asked.hold = AskHold::NotTrusted { at_awake_ms: now_awake_ms };
        }
    }

    /// What can be said of the ID now. `None` while the first answer for a running program without a valid
    /// cached answer or invalid-cache hold is still to come (`PR-312.7`).
    #[must_use]
    pub fn say(&self, service: &RustDeskService) -> Option<Said> {
        match (service.state, &service.program) {
            (RustDeskServiceState::NotRegistered, _) => Some(Err(RustDeskIdProblem::NoService)),
            (RustDeskServiceState::Unknown, _) => Some(Err(RustDeskIdProblem::NoAnswer)),
            (_, None) => Some(Err(RustDeskIdProblem::NotTrusted)),
            (state, Some(program)) => {
                let ident = ProgramIdentity::from_program(program);
                match self.asked.as_ref().filter(|asked| asked.identity == ident) {
                    Some(asked) => asked.said.clone(),
                    None if self.invalid_cache_since_awake_ms.is_some() => Some(Err(RustDeskIdProblem::NoAnswer)),
                    None if state == RustDeskServiceState::Running => None,
                    None => Some(Err(RustDeskIdProblem::NoAnswer)),
                }
            }
        }
    }
}

fn is_valid_boot_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_BOOT_ID_LEN && s.bytes().all(|b| b.is_ascii_graphic())
}

fn encode_cache_record(record: &CacheRecord) -> Result<Vec<u8>, StoreError> {
    if validate_windows_local_path(&record.identity.path_lower).is_err()
        || record.identity.path_lower != normalized_program_path(&record.identity.path_lower)
    {
        return Err(StoreError::EncodeFailed);
    }
    if record.last_asked.asked_awake_ms > MAX_INT_U64 || record.last_asked.asked_wall_ms > MAX_INT_U64 {
        return Err(StoreError::EncodeFailed);
    }
    let awake_i64 = i64::try_from(record.last_asked.asked_awake_ms).map_err(|_| StoreError::EncodeFailed)?;
    let wall_i64 = i64::try_from(record.last_asked.asked_wall_ms).map_err(|_| StoreError::EncodeFailed)?;

    let mut obj = BTreeMap::new();
    obj.insert("asked_awake_ms".to_owned(), Value::Int(awake_i64));
    obj.insert("asked_wall_ms".to_owned(), Value::Int(wall_i64));
    if let Some(boot_id) = &record.last_asked.boot_id {
        if !is_valid_boot_id(boot_id) {
            return Err(StoreError::EncodeFailed);
        }
        obj.insert("boot_id".to_owned(), Value::Str(boot_id.clone()));
    }
    if let Some(outcome) = &record.outcome {
        let mut out = BTreeMap::new();
        match outcome {
            CachedOutcome::ClientId(id) => {
                if !is_valid_rustdesk_client_id(id) {
                    return Err(StoreError::EncodeFailed);
                }
                out.insert("id".to_owned(), Value::Str(id.clone()));
                out.insert("kind".to_owned(), Value::Str("client_id".to_owned()));
            }
            CachedOutcome::NoAnswer => {
                out.insert("kind".to_owned(), Value::Str("problem".to_owned()));
                out.insert("problem".to_owned(), Value::Str("no_answer".to_owned()));
            }
            CachedOutcome::NotCanonical => {
                out.insert("kind".to_owned(), Value::Str("problem".to_owned()));
                out.insert("problem".to_owned(), Value::Str("not_canonical".to_owned()));
            }
        }
        obj.insert("outcome".to_owned(), Value::Object(out));
    }
    obj.insert("path".to_owned(), Value::Str(record.identity.path_lower.clone()));
    let stamp = record.identity.stamp.iter().map(|part| Value::Str(format!("{part:016x}"))).collect();
    obj.insert("stamp".to_owned(), Value::Array(stamp));
    obj.insert("v".to_owned(), Value::Int(CACHE_PAYLOAD_VERSION));

    let inner = json::to_canonical(&Value::Object(obj));
    seal_record(KIND_RUSTDESK_ID_CACHE, &inner, MAX_RUSTDESK_ID_CACHE_BYTES)
}

fn decode_cache_record(raw: &[u8], loaded_at_awake_ms: u64) -> Result<CacheRecord, StoreError> {
    let inner = open_record(KIND_RUSTDESK_ID_CACHE, raw, MAX_RUSTDESK_ID_CACHE_BYTES, MAX_RUSTDESK_ID_CACHE_BYTES)?;
    let Value::Object(mut members) =
        json::parse(&inner, MAX_RUSTDESK_ID_CACHE_BYTES).map_err(|_| StoreError::Corrupt)?
    else {
        return Err(StoreError::Corrupt);
    };

    let version = match members.remove("v") {
        Some(Value::Int(v)) => v,
        _ => return Err(StoreError::Corrupt),
    };
    if version != CACHE_PAYLOAD_VERSION {
        return Err(StoreError::UnsupportedFormat);
    }

    let Some(Value::Str(path)) = members.remove("path") else {
        return Err(StoreError::Corrupt);
    };
    if validate_windows_local_path(&path).is_err() || path != normalized_program_path(&path) {
        return Err(StoreError::Corrupt);
    }

    let Some(Value::Array(stamp_vals)) = members.remove("stamp") else {
        return Err(StoreError::Corrupt);
    };
    if stamp_vals.len() != 4 {
        return Err(StoreError::Corrupt);
    }
    let mut stamp = [0u64; 4];
    for (idx, val) in stamp_vals.into_iter().enumerate() {
        let Value::Str(hex) = val else {
            return Err(StoreError::Corrupt);
        };
        if hex.len() != 16 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err(StoreError::Corrupt);
        }
        stamp[idx] = u64::from_str_radix(&hex, 16).map_err(|_| StoreError::Corrupt)?;
    }

    let asked_awake_ms = match members.remove("asked_awake_ms") {
        Some(Value::Int(v)) if (0..=MAX_INT).contains(&v) => v.unsigned_abs(),
        _ => return Err(StoreError::Corrupt),
    };
    let asked_wall_ms = match members.remove("asked_wall_ms") {
        Some(Value::Int(v)) if (0..=MAX_INT).contains(&v) => v.unsigned_abs(),
        _ => return Err(StoreError::Corrupt),
    };

    let boot_id = match members.remove("boot_id") {
        None => None,
        Some(Value::Str(s)) if is_valid_boot_id(&s) => Some(s),
        Some(_) => return Err(StoreError::Corrupt),
    };

    let outcome = match members.remove("outcome") {
        None => None,
        Some(Value::Object(mut out)) => {
            let Some(Value::Str(kind)) = out.remove("kind") else {
                return Err(StoreError::Corrupt);
            };
            let parsed = match kind.as_str() {
                "client_id" => {
                    let Some(Value::Str(id)) = out.remove("id") else {
                        return Err(StoreError::Corrupt);
                    };
                    if !is_valid_rustdesk_client_id(&id) {
                        return Err(StoreError::Corrupt);
                    }
                    CachedOutcome::ClientId(id)
                }
                "problem" => {
                    let Some(Value::Str(problem)) = out.remove("problem") else {
                        return Err(StoreError::Corrupt);
                    };
                    match problem.as_str() {
                        "no_answer" => CachedOutcome::NoAnswer,
                        "not_canonical" => CachedOutcome::NotCanonical,
                        _ => return Err(StoreError::Corrupt),
                    }
                }
                _ => return Err(StoreError::Corrupt),
            };
            if !out.is_empty() {
                return Err(StoreError::Corrupt);
            }
            Some(parsed)
        }
        Some(_) => return Err(StoreError::Corrupt),
    };

    if !members.is_empty() {
        return Err(StoreError::Corrupt);
    }

    Ok(CacheRecord {
        identity: ProgramIdentity { path_lower: path, stamp },
        last_asked: LastAsked { boot_id, asked_awake_ms, asked_wall_ms, loaded_at_awake_ms: Some(loaded_at_awake_ms) },
        outcome,
    })
}

#[cfg(test)]
mod tests {
    use ownrmm_agent_core::os::TempWriteHandle;
    use ownrmm_agent_core::sim::{FaultRule, SimulatedRandom, SimulatedStorage, WriteFault};

    #[derive(Debug)]
    struct UnreadableStorage;

    impl Storage for UnreadableStorage {
        fn ensure_dir(&self, _dir: &str) -> Result<(), StorageError> {
            Err(StorageError::PermissionDenied)
        }

        fn read_file(&self, _path: &str, _max_bytes: usize) -> Result<Vec<u8>, StorageError> {
            Err(StorageError::PermissionDenied)
        }

        fn create_temp(&self, _temp_path: &str) -> Result<Box<dyn TempWriteHandle>, StorageError> {
            Err(StorageError::PermissionDenied)
        }

        fn replace_file(&self, _temp_path: &str, _target_path: &str) -> Result<(), StorageError> {
            Err(StorageError::PermissionDenied)
        }

        fn sync_dir(&self, _dir: &str) -> Result<(), StorageError> {
            Err(StorageError::PermissionDenied)
        }

        fn remove_file(&self, _path: &str) -> Result<(), StorageError> {
            Err(StorageError::PermissionDenied)
        }

        fn remove_dir(&self, _dir: &str) -> Result<(), StorageError> {
            Err(StorageError::PermissionDenied)
        }

        fn list_dir(&self, _dir: &str) -> Result<Vec<String>, StorageError> {
            Err(StorageError::PermissionDenied)
        }
    }

    use super::*;

    const BOOT_1: &str = "boot-0001";
    const BOOT_2: &str = "boot-0002";
    const WALL_BASE: u64 = 1_760_000_000_000;

    fn installed(stamp: u64) -> RustDeskService {
        installed_at(r"C:\Program Files\RustDesk\RustDesk.exe", stamp)
    }

    fn installed_at(path: &str, stamp: u64) -> RustDeskService {
        let program = Program { path: path.to_owned(), stamp: [stamp; 4] };
        RustDeskService { state: RustDeskServiceState::Running, version: Some([1, 5, 5, 0]), program: Some(program) }
    }

    fn run_successful_ask(
        ids: &mut Ids,
        ask: &AskTicket,
        said: Said,
        storage: &SimulatedStorage,
        rng: &SimulatedRandom,
        at: (Option<&str>, u64, u64),
    ) {
        let (boot_id, awake_ms, wall_ms) = at;
        let last = ids
            .commit_pre_launch(ask, storage, rng, boot_id.map(str::to_owned), awake_ms, wall_ms)
            .expect("pre-launch write succeeds")
            .expect("program still current");
        ids.heard_and_persist(ask, said, last, storage, rng);
    }

    #[test]
    fn pr_312_an_answer_is_one_line_with_an_id() {
        for written in ["123456789", "123456789\n", "123456789\r\n", "123456", "1234567890123456"] {
            assert_eq!(read_answer(0, written.as_bytes()), Ok(written.trim_end().to_owned()), "{written:?}");
        }
        // RustDesk can have a name as its ID.
        for written in
            ["frontdesk1\n", "12345\n", "12345678901234567", " 123456789", "123 456 789", "123456789\0", "١٢٣٤٥٦"]
        {
            assert_eq!(read_answer(0, written.as_bytes()), Err(RustDeskIdProblem::NotCanonical), "{written:?}");
        }
        for written in ["", "\n", "\r\n", "123456789\n\n", "123456789\n987654321\n", "a warning\n123456789\n"] {
            assert_eq!(read_answer(0, written.as_bytes()), Err(RustDeskIdProblem::NoAnswer), "{written:?}");
        }
        assert_eq!(read_answer(1, b"123456789\n"), Err(RustDeskIdProblem::NoAnswer));
        assert_eq!(read_answer(0, &[0xFF, 0xFE]), Err(RustDeskIdProblem::NoAnswer));
        assert_eq!(read_answer(0, &[b'1'; MAX_ANSWER_BYTES]), Err(RustDeskIdProblem::NotCanonical));
        assert_eq!(read_answer(0, &[b'1'; MAX_ANSWER_BYTES + 1]), Err(RustDeskIdProblem::NoAnswer));
    }

    #[test]
    fn pr_312_it_is_asked_once_and_again_after_six_hours_or_when_the_program_changed() {
        let storage = SimulatedStorage::new();
        let rng = SimulatedRandom::new(1);
        let (mut ids, service) = (Ids::default(), installed(1));

        assert_eq!((ids.due(&service, Some(BOOT_1), 0, WALL_BASE), ids.say(&service)), (None, None));
        let program =
            ids.due(&service, Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS).expect("asked at 60s");
        assert_eq!(
            (ids.due(&service, Some(BOOT_1), MIN_RUNNING_MS + 1, WALL_BASE + MIN_RUNNING_MS + 1), ids.say(&service)),
            (None, None)
        );
        // Also after six hours nobody asks a second time while the first answer is still to come.
        assert_eq!(
            ids.due(&service, Some(BOOT_1), MIN_RUNNING_MS + ASK_AGAIN_MS, WALL_BASE + MIN_RUNNING_MS + ASK_AGAIN_MS),
            None
        );

        run_successful_ask(
            &mut ids,
            &program,
            Ok("123456789".to_owned()),
            &storage,
            &rng,
            (Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS),
        );
        assert_eq!(ids.say(&service), Some(Ok("123456789".to_owned())));
        assert_eq!(
            ids.due(
                &service,
                Some(BOOT_1),
                MIN_RUNNING_MS + ASK_AGAIN_MS - 1,
                WALL_BASE + MIN_RUNNING_MS + ASK_AGAIN_MS - 1
            ),
            None
        );

        let t2 = MIN_RUNNING_MS + ASK_AGAIN_MS;
        let refresh = ids.due(&service, Some(BOOT_1), t2, WALL_BASE + t2).expect("asked at 6h");
        assert_eq!(refresh.program, program.program);
        // The answer from before stands until there is a new one. A failure replaces it, and waits as long.
        assert_eq!(ids.say(&service), Some(Ok("123456789".to_owned())));
        run_successful_ask(
            &mut ids,
            &refresh,
            Err(RustDeskIdProblem::NoAnswer),
            &storage,
            &rng,
            (Some(BOOT_1), t2, WALL_BASE + t2),
        );
        assert_eq!(ids.say(&service), Some(Err(RustDeskIdProblem::NoAnswer)));
        assert_eq!(ids.due(&service, Some(BOOT_1), t2 + ASK_AGAIN_MS - 1, WALL_BASE + t2 + ASK_AGAIN_MS - 1), None);

        // Another program invalidates immediately and does not inherit the old 6-hour hold,
        // waiting only its own 60,000 ms unbroken running window.
        let newer = installed(2);
        let t3 = t2 + 1_000;
        assert_eq!(ids.say(&newer), None);
        assert_eq!(ids.due(&newer, Some(BOOT_1), t3, WALL_BASE + t3), None);
        assert_eq!(ids.due(&newer, Some(BOOT_1), t3 + MIN_RUNNING_MS - 1, WALL_BASE + t3 + MIN_RUNNING_MS - 1), None);
        let second =
            ids.due(&newer, Some(BOOT_1), t3 + MIN_RUNNING_MS, WALL_BASE + t3 + MIN_RUNNING_MS).expect("asked at 60s");
        // Late finish for old program does not affect the newer program.
        let stale_last = LastAsked {
            boot_id: Some(BOOT_1.to_owned()),
            asked_awake_ms: t2,
            asked_wall_ms: WALL_BASE + t2,
            loaded_at_awake_ms: None,
        };
        ids.heard_and_persist(&program, Ok("999999999".to_owned()), stale_last, &storage, &rng);
        assert_eq!(ids.say(&newer), None);

        run_successful_ask(
            &mut ids,
            &second,
            Ok("987654321".to_owned()),
            &storage,
            &rng,
            (Some(BOOT_1), t3 + MIN_RUNNING_MS, WALL_BASE + t3 + MIN_RUNNING_MS),
        );
        assert_eq!(ids.say(&newer), Some(Ok("987654321".to_owned())));
        // A clock that stands still or goes back asks nobody.
        assert_eq!(ids.due(&newer, Some(BOOT_1), 0, WALL_BASE), None);
    }

    #[test]
    fn pr_312_a_rustdesk_that_was_not_ready_waits_one_minute_without_consuming_six_hour_cap() {
        let storage = SimulatedStorage::new();
        let rng = SimulatedRandom::new(2);
        let (mut ids, service) = (Ids::default(), installed(1));

        assert_eq!(ids.due(&service, Some(BOOT_1), 0, WALL_BASE), None);
        let program = ids.due(&service, Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS).expect("tried");
        ids.not_ready(&program, MIN_RUNNING_MS);
        assert_eq!(ids.say(&service), Some(Err(RustDeskIdProblem::NoAnswer)));
        // `not_ready` must never write `rustdesk-id.cache`.
        assert_eq!(storage.read_file(RUSTDESK_ID_CACHE_PATH, MAX_RUSTDESK_ID_CACHE_BYTES), Err(StorageError::NotFound));
        // Sub-minute polls do not retry early.
        assert_eq!(ids.due(&service, Some(BOOT_1), MIN_RUNNING_MS + 1_000, WALL_BASE + MIN_RUNNING_MS + 1_000), None);
        assert_eq!(
            ids.due(
                &service,
                Some(BOOT_1),
                MIN_RUNNING_MS + RETRY_COOLDOWN_MS - 1,
                WALL_BASE + MIN_RUNNING_MS + RETRY_COOLDOWN_MS - 1
            ),
            None
        );
        // After 60,000 ms awake while still running, retry succeeds without waiting 6 hours.
        let t_retry = MIN_RUNNING_MS + RETRY_COOLDOWN_MS;
        let retry = ids.due(&service, Some(BOOT_1), t_retry, WALL_BASE + t_retry).expect("retried at 60s");
        assert_eq!(retry.program, program.program);
        run_successful_ask(
            &mut ids,
            &retry,
            Ok("123456789".to_owned()),
            &storage,
            &rng,
            (Some(BOOT_1), t_retry, WALL_BASE + t_retry),
        );
        assert_eq!(
            (ids.due(&service, Some(BOOT_1), t_retry + 60_000, WALL_BASE + t_retry + 60_000), ids.say(&service)),
            (None, Some(Ok("123456789".to_owned())))
        );

        // An ID from before does not outlive an expired 6-hour refresh that finds RustDesk not ready.
        let t_refresh = t_retry + ASK_AGAIN_MS;
        let again = ids.due(&service, Some(BOOT_1), t_refresh, WALL_BASE + t_refresh).expect("refresh");
        ids.not_ready(&again, t_refresh);
        assert_eq!(ids.say(&service), Some(Err(RustDeskIdProblem::NoAnswer)));
        assert_eq!(
            ids.due(&service, Some(BOOT_1), t_refresh + RETRY_COOLDOWN_MS - 1, WALL_BASE + t_refresh + 59_999),
            None
        );
        assert_eq!(
            ids.due(&service, Some(BOOT_1), t_refresh + RETRY_COOLDOWN_MS, WALL_BASE + t_refresh + RETRY_COOLDOWN_MS)
                .map(|ask| ask.program),
            Some(program.program)
        );
    }

    #[test]
    fn pr_312_only_the_running_program_that_is_trusted_is_asked() {
        let storage = SimulatedStorage::new();
        let rng = SimulatedRandom::new(3);
        let mut ids = Ids::default();

        for state in RustDeskServiceState::ALL.into_iter().filter(|state| *state != RustDeskServiceState::Running) {
            assert_eq!(
                ids.due(&RustDeskService { state, ..installed(1) }, Some(BOOT_1), 0, WALL_BASE),
                None,
                "{state:?}"
            );
        }
        let untrusted = RustDeskService { program: None, ..installed(1) };
        assert_eq!(ids.due(&untrusted, Some(BOOT_1), 0, WALL_BASE), None);
        assert_eq!(ids.say(&untrusted), Some(Err(RustDeskIdProblem::NotTrusted)));
        let stopped = RustDeskService { state: RustDeskServiceState::Stopped, ..installed(1) };
        assert_eq!(ids.say(&stopped), Some(Err(RustDeskIdProblem::NoAnswer)));

        // A stop between two looks resets the 60,000 ms unbroken running window.
        assert_eq!(ids.due(&installed(1), Some(BOOT_1), 0, WALL_BASE), None);
        assert_eq!(ids.due(&stopped, Some(BOOT_1), 30_000, WALL_BASE + 30_000), None);
        assert_eq!(ids.due(&installed(1), Some(BOOT_1), 40_000, WALL_BASE + 40_000), None);
        assert_eq!(ids.due(&installed(1), Some(BOOT_1), 99_999, WALL_BASE + 99_999), None);
        let program = ids.due(&installed(1), Some(BOOT_1), 100_000, WALL_BASE + 100_000).expect("asked at 60s");
        run_successful_ask(
            &mut ids,
            &program,
            Ok("123456789".to_owned()),
            &storage,
            &rng,
            (Some(BOOT_1), 100_000, WALL_BASE + 100_000),
        );
        assert_eq!(ids.say(&stopped), Some(Ok("123456789".to_owned())));

        // Once the service is NotRegistered, it reports NoService and does not repeat the old ID even if seen Stopped again.
        let gone = RustDeskService::only(RustDeskServiceState::NotRegistered);
        assert_eq!(ids.due(&gone, Some(BOOT_1), 120_000, WALL_BASE + 120_000), None);
        assert_eq!(ids.say(&gone), Some(Err(RustDeskIdProblem::NoService)));
        assert_eq!(ids.say(&stopped), Some(Err(RustDeskIdProblem::NoAnswer)));

        // Debug must never reveal the cached client ID (`MT-271`).
        assert!(!format!("{ids:?}").contains("123456789"));
        assert!(!format!("{:?}", CachedOutcome::ClientId("123456789".to_owned())).contains("123456789"));
    }

    #[test]
    fn pr_312_6_q_265_unbroken_running_window_and_sub_minute_reconnect_non_reset() {
        let (mut ids, service) = (Ids::default(), installed(1));
        assert_eq!(ids.due(&service, Some(BOOT_1), 10_000, WALL_BASE + 10_000), None);
        // Rapid sub-minute reconnect polls neither trigger early nor reset the anchor at 10_000 ms.
        for t in [10_000, 11_000, 15_000, 40_000, 69_999] {
            assert_eq!(ids.due(&service, Some(BOOT_1), t, WALL_BASE + t), None, "early at {t}");
        }
        // Exactly 60,000 ms after 10_000 ms satisfies the unbroken window.
        let lower_case = installed_at(r"c:\program files\rustdesk\rustdesk.exe", 1);
        assert!(
            ids.due(&lower_case, Some(BOOT_1), 70_000, WALL_BASE + 70_000).is_some(),
            "canonical lowercase path matches the same unbroken running window"
        );
    }

    #[test]
    fn pr_312_6_q_265_cross_restart_reuses_cached_outcome_and_enforces_six_hour_cap() {
        let storage = SimulatedStorage::new();
        let rng = SimulatedRandom::new(4);
        let service = installed(1);

        // Process 1: runs, waits 60s, commits pre-launch and persists ID.
        let mut p1 = Ids::open(&storage, Some(BOOT_1), 0, WALL_BASE);
        assert_eq!(p1.due(&service, Some(BOOT_1), 0, WALL_BASE), None);
        let program = p1.due(&service, Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS).expect("p1 asks");
        run_successful_ask(
            &mut p1,
            &program,
            Ok("123456789".to_owned()),
            &storage,
            &rng,
            (Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS),
        );
        drop(p1);

        // Process 2 (same boot, restarted 1 minute later): reuses cached ID immediately (prevents MT-270 blanking)
        // and enforces the 6-hour cap with zero process-start exception.
        let mut p2 = Ids::open(&storage, Some(BOOT_1), 120_000, WALL_BASE + 120_000);
        let upper_case_service = installed_at(r"C:\PROGRAM FILES\RUSTDESK\RUSTDESK.EXE", 1);
        assert_eq!(p2.say(&upper_case_service), Some(Ok("123456789".to_owned())));
        let stopped = RustDeskService { state: RustDeskServiceState::Stopped, ..service.clone() };
        assert_eq!(p2.say(&stopped), Some(Ok("123456789".to_owned())));
        assert!(!format!("{p2:?}").contains("123456789"));

        assert_eq!(p2.due(&service, Some(BOOT_1), 120_000, WALL_BASE + 120_000), None);
        assert_eq!(p2.due(&service, Some(BOOT_1), 180_000, WALL_BASE + 180_000), None);
        assert_eq!(
            p2.due(
                &service,
                Some(BOOT_1),
                MIN_RUNNING_MS + ASK_AGAIN_MS - 1,
                WALL_BASE + MIN_RUNNING_MS + ASK_AGAIN_MS - 1
            ),
            None
        );
        assert_eq!(
            p2.due(&service, Some(BOOT_1), MIN_RUNNING_MS + ASK_AGAIN_MS, WALL_BASE + MIN_RUNNING_MS + ASK_AGAIN_MS)
                .map(|ask| ask.program),
            Some(program.program)
        );
    }

    #[test]
    fn pr_312_6_q_265_same_boot_wall_clock_forward_and_backward_immunity() {
        let storage = SimulatedStorage::new();
        let rng = SimulatedRandom::new(5);
        let service = installed(1);

        let mut p1 = Ids::open(&storage, Some(BOOT_1), 0, WALL_BASE);
        assert_eq!(p1.due(&service, Some(BOOT_1), 0, WALL_BASE), None);
        let program = p1.due(&service, Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS).expect("p1 asks");
        run_successful_ask(
            &mut p1,
            &program,
            Ok("222333444".to_owned()),
            &storage,
            &rng,
            (Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS),
        );
        drop(p1);

        // Same boot restart, but wall clock jumped forward +24 hours: monotonic awake elapsed is only 60s -> STILL blocked.
        let wall_plus_24h = WALL_BASE + 24 * 60 * 60 * 1_000;
        let mut p2 = Ids::open(&storage, Some(BOOT_1), 120_000, wall_plus_24h);
        assert_eq!(p2.say(&service), Some(Ok("222333444".to_owned())));
        assert_eq!(p2.due(&service, Some(BOOT_1), 120_000, wall_plus_24h), None);
        assert_eq!(p2.due(&service, Some(BOOT_1), 180_000, wall_plus_24h + 60_000), None);
        assert_eq!(
            p2.due(&service, Some(BOOT_1), MIN_RUNNING_MS + ASK_AGAIN_MS - 1, wall_plus_24h + ASK_AGAIN_MS),
            None
        );

        // Same boot, wall clock jumped backward -24 hours, but awake time reached exact 6h -> allowed!
        let wall_minus_24h = WALL_BASE - 24 * 60 * 60 * 1_000;
        assert_eq!(
            p2.due(&service, Some(BOOT_1), MIN_RUNNING_MS + ASK_AGAIN_MS, wall_minus_24h).map(|ask| ask.program),
            Some(program.program)
        );
    }

    #[test]
    fn pr_312_6_q_265_cross_reboot_utc_and_backward_wall_clock_fail_closed() {
        let storage = SimulatedStorage::new();
        let rng = SimulatedRandom::new(6);
        let service = installed(1);

        // Ask on boot 1.
        let mut p1 = Ids::open(&storage, Some(BOOT_1), 0, WALL_BASE);
        assert_eq!(p1.due(&service, Some(BOOT_1), 0, WALL_BASE), None);
        let program = p1.due(&service, Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS).expect("p1 asks");
        run_successful_ask(
            &mut p1,
            &program,
            Ok("555666777".to_owned()),
            &storage,
            &rng,
            (Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS),
        );
        drop(p1);

        // Reboot to boot 2 after 2 hours UTC (awake clock reset to 5_000 ms): cap still active, ID reused.
        let wall_2h = WALL_BASE + MIN_RUNNING_MS + 2 * 60 * 60 * 1_000;
        let mut p2 = Ids::open(&storage, Some(BOOT_2), 5_000, wall_2h);
        assert_eq!(p2.say(&service), Some(Ok("555666777".to_owned())));
        assert_eq!(p2.due(&service, Some(BOOT_2), 5_000, wall_2h), None);
        assert_eq!(p2.due(&service, Some(BOOT_2), 65_000, wall_2h + 60_000), None);
        // Once UTC reaches asked_wall_ms + 6h, eligible!
        let wall_6h = WALL_BASE + MIN_RUNNING_MS + ASK_AGAIN_MS;
        assert_eq!(p2.due(&service, Some(BOOT_2), 70_000, wall_6h - 1), None);
        assert_eq!(
            p2.due(&service, Some(BOOT_2), 70_001, wall_6h).map(|ask| ask.program),
            Some(program.program.clone())
        );

        // Reboot to boot 2 with backward wall-clock jump (1 hour earlier than asked_wall_ms): fail closed!
        let wall_back = WALL_BASE - 3_600_000;
        let mut p3 = Ids::open(&storage, Some(BOOT_2), 10_000, wall_back);
        assert_eq!(p3.say(&service), Some(Ok("555666777".to_owned())));
        assert_eq!(p3.due(&service, Some(BOOT_2), 10_000, wall_back), None);
        assert_eq!(p3.due(&service, Some(BOOT_2), 10_000 + ASK_AGAIN_MS - 1, wall_back + ASK_AGAIN_MS - 1), None);
        // Released after 6 hours of awake time since loading the cache in this process.
        assert_eq!(
            p3.due(&service, Some(BOOT_2), 10_000 + ASK_AGAIN_MS, wall_back + ASK_AGAIN_MS).map(|ask| ask.program),
            Some(program.program.clone())
        );

        // Unavailable boot_id across restart also uses UTC + backward fail-closed.
        let mut p4 = Ids::open(&storage, None, 10_000, wall_back);
        assert_eq!(p4.due(&service, None, 10_000, wall_back), None);
        assert_eq!(p4.due(&service, None, 10_000 + ASK_AGAIN_MS - 1, wall_back + 60_000), None);
        // Or released early if wall clock jumps forward past asked_wall_ms + 6h.
        assert_eq!(p4.due(&service, None, 70_000, wall_6h).map(|ask| ask.program), Some(program.program));
    }

    #[test]
    fn pr_312_6_q_265_interrupted_first_launch_reports_no_answer_and_honors_cap() {
        let storage = SimulatedStorage::new();
        let rng = SimulatedRandom::new(7);
        let service = installed(1);

        // Process 1 writes pre-launch cache (outcome = None) and crashes before rustdesk.exe finishes.
        let mut p1 = Ids::open(&storage, Some(BOOT_1), 0, WALL_BASE);
        assert_eq!(p1.due(&service, Some(BOOT_1), 0, WALL_BASE), None);
        let program = p1.due(&service, Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS).expect("p1 asks");
        let _last = p1
            .commit_pre_launch(
                &program,
                &storage,
                &rng,
                Some(BOOT_1.to_owned()),
                MIN_RUNNING_MS,
                WALL_BASE + MIN_RUNNING_MS,
            )
            .expect("pre-launch write")
            .expect("still current");
        // Crash before finish_launched!
        drop(p1);

        // Process 2 restarts within 6h: must report `no_answer` (NOT pending/`None`) and honor the 6-hour cap.
        let mut p2 = Ids::open(&storage, Some(BOOT_1), 120_000, WALL_BASE + 120_000);
        assert_eq!(p2.say(&service), Some(Err(RustDeskIdProblem::NoAnswer)));
        assert_eq!(p2.due(&service, Some(BOOT_1), 120_000, WALL_BASE + 120_000), None);
        assert_eq!(
            p2.due(
                &service,
                Some(BOOT_1),
                MIN_RUNNING_MS + ASK_AGAIN_MS - 1,
                WALL_BASE + MIN_RUNNING_MS + ASK_AGAIN_MS - 1
            ),
            None
        );
        assert_eq!(
            p2.due(&service, Some(BOOT_1), MIN_RUNNING_MS + ASK_AGAIN_MS, WALL_BASE + MIN_RUNNING_MS + ASK_AGAIN_MS)
                .map(|ask| ask.program),
            Some(program.program)
        );
    }

    #[test]
    fn pr_312_6_q_265_pre_launch_write_failure_replaces_outcome_and_retries_after_one_minute() {
        let storage = SimulatedStorage::new();
        let rng = SimulatedRandom::new(8);
        let service = installed(1);

        let mut ids = Ids::open(&storage, Some(BOOT_1), 0, WALL_BASE);
        assert_eq!(ids.due(&service, Some(BOOT_1), 0, WALL_BASE), None);
        let program = ids.due(&service, Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS).expect("first due");

        // Inject full-disk fault on pre-launch write: must fail closed, report no_answer, and retry in 60s (not 6h).
        storage.inject_fault(FaultRule::once("", WriteFault::CreateTemp(StorageError::NoSpace)));
        let err = ids.commit_pre_launch(
            &program,
            &storage,
            &rng,
            Some(BOOT_1.to_owned()),
            MIN_RUNNING_MS,
            WALL_BASE + MIN_RUNNING_MS,
        );
        assert!(err.is_err());
        assert_eq!(ids.say(&service), Some(Err(RustDeskIdProblem::NoAnswer)));
        assert_eq!(storage.read_file(RUSTDESK_ID_CACHE_PATH, MAX_RUSTDESK_ID_CACHE_BYTES), Err(StorageError::NotFound));

        storage.clear_faults();
        assert_eq!(
            ids.due(
                &service,
                Some(BOOT_1),
                MIN_RUNNING_MS + RETRY_COOLDOWN_MS - 1,
                WALL_BASE + MIN_RUNNING_MS + RETRY_COOLDOWN_MS - 1
            ),
            None
        );
        let t_retry = MIN_RUNNING_MS + RETRY_COOLDOWN_MS;
        let retry_prog = ids.due(&service, Some(BOOT_1), t_retry, WALL_BASE + t_retry).expect("retry after 60s");
        run_successful_ask(
            &mut ids,
            &retry_prog,
            Ok("111222333".to_owned()),
            &storage,
            &rng,
            (Some(BOOT_1), t_retry, WALL_BASE + t_retry),
        );
        assert_eq!(ids.say(&service), Some(Ok("111222333".to_owned())));

        // On expired 6h refresh, a pre-launch write failure must replace the standing ID with `no_answer`
        // and wait 60s without consuming the 6-hour cap.
        let t_refresh = t_retry + ASK_AGAIN_MS;
        let refresh_prog = ids.due(&service, Some(BOOT_1), t_refresh, WALL_BASE + t_refresh).expect("6h refresh");
        storage.inject_fault(FaultRule::once("", WriteFault::CreateTemp(StorageError::NoSpace)));
        assert!(
            ids.commit_pre_launch(
                &refresh_prog,
                &storage,
                &rng,
                Some(BOOT_1.to_owned()),
                t_refresh,
                WALL_BASE + t_refresh,
            )
            .is_err()
        );
        assert_eq!(ids.say(&service), Some(Err(RustDeskIdProblem::NoAnswer)));
        storage.clear_faults();
        assert_eq!(
            ids.due(&service, Some(BOOT_1), t_refresh + RETRY_COOLDOWN_MS - 1, WALL_BASE + t_refresh + 59_999),
            None
        );
        assert_eq!(
            ids.due(&service, Some(BOOT_1), t_refresh + RETRY_COOLDOWN_MS, WALL_BASE + t_refresh + RETRY_COOLDOWN_MS)
                .map(|ask| ask.program),
            Some(refresh_prog.program)
        );
    }

    #[test]
    fn pr_312_6_q_265_expired_cache_on_startup_is_not_reused() {
        let storage = SimulatedStorage::new();
        let rng = SimulatedRandom::new(9);
        let service = installed(1);

        let mut p1 = Ids::open(&storage, Some(BOOT_1), 0, WALL_BASE);
        assert_eq!(p1.due(&service, Some(BOOT_1), 0, WALL_BASE), None);
        let program = p1.due(&service, Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS).expect("p1 asks");
        run_successful_ask(
            &mut p1,
            &program,
            Ok("444555666".to_owned()),
            &storage,
            &rng,
            (Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS),
        );
        drop(p1);

        // Restart once >= 6 hours have already elapsed: cached outcome must NOT be reused.
        let t_late = MIN_RUNNING_MS + ASK_AGAIN_MS;
        let mut p2 = Ids::open(&storage, Some(BOOT_1), t_late, WALL_BASE + t_late);
        let stopped = RustDeskService { state: RustDeskServiceState::Stopped, ..service.clone() };
        assert_eq!(p2.say(&stopped), Some(Err(RustDeskIdProblem::NoAnswer)));
        assert_eq!(p2.say(&service), None);
        assert_eq!(p2.due(&service, Some(BOOT_1), t_late, WALL_BASE + t_late), None);
        assert_eq!(p2.due(&service, Some(BOOT_1), t_late + MIN_RUNNING_MS - 1, WALL_BASE + t_late + 59_999), None);
        assert_eq!(
            p2.due(&service, Some(BOOT_1), t_late + MIN_RUNNING_MS, WALL_BASE + t_late + MIN_RUNNING_MS)
                .map(|ask| ask.program),
            Some(program.program)
        );
    }

    #[test]
    fn pr_312_6_q_265_not_trusted_writes_no_disk_hold_and_waits_six_hours_in_memory() {
        let storage = SimulatedStorage::new();
        let service = installed(1);

        let mut ids = Ids::open(&storage, Some(BOOT_1), 0, WALL_BASE);
        assert_eq!(ids.due(&service, Some(BOOT_1), 0, WALL_BASE), None);
        let program = ids.due(&service, Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS).expect("due");
        ids.not_trusted(&program, MIN_RUNNING_MS);

        assert_eq!(ids.say(&service), Some(Err(RustDeskIdProblem::NotTrusted)));
        assert_eq!(storage.read_file(RUSTDESK_ID_CACHE_PATH, MAX_RUSTDESK_ID_CACHE_BYTES), Err(StorageError::NotFound));
        // Waits 6 hours in memory before re-checking the unchanged program.
        assert_eq!(
            ids.due(
                &service,
                Some(BOOT_1),
                MIN_RUNNING_MS + ASK_AGAIN_MS - 1,
                WALL_BASE + MIN_RUNNING_MS + ASK_AGAIN_MS - 1
            ),
            None
        );
        assert_eq!(
            ids.due(&service, Some(BOOT_1), MIN_RUNNING_MS + ASK_AGAIN_MS, WALL_BASE + MIN_RUNNING_MS + ASK_AGAIN_MS)
                .map(|ask| ask.program),
            Some(program.program)
        );

        // Changing the program clears the in-memory `not_trusted` hold immediately.
        let newer = installed(2);
        let t_change = MIN_RUNNING_MS + ASK_AGAIN_MS + 1_000;
        assert_eq!(ids.due(&newer, Some(BOOT_1), t_change, WALL_BASE + t_change), None);
        assert_eq!(
            ids.due(&newer, Some(BOOT_1), t_change + MIN_RUNNING_MS, WALL_BASE + t_change + MIN_RUNNING_MS)
                .map(|ask| ask.program),
            newer.program
        );
    }

    #[test]
    fn pr_312_6_q_265_corrupt_oversized_bad_tag_invalid_id_or_unreadable_cache_holds_six_hours() {
        let service = installed(1);
        let rng = SimulatedRandom::new(10);

        // Build a valid record first so we can tamper with its tag cleanly.
        let valid_record = CacheRecord {
            identity: ProgramIdentity::from_program(service.program.as_ref().expect("program")),
            last_asked: LastAsked {
                boot_id: Some(BOOT_1.to_owned()),
                asked_awake_ms: 60_000,
                asked_wall_ms: WALL_BASE + 60_000,
                loaded_at_awake_ms: None,
            },
            outcome: Some(CachedOutcome::ClientId("123456789".to_owned())),
        };
        let mut tampered_tag = encode_cache_record(&valid_record).expect("encode valid");
        let last = tampered_tag.len() - 4;
        tampered_tag[last] = if tampered_tag[last] == b'a' { b'b' } else { b'a' };

        let wrong_kind = seal_record("policy", br#"{"v":1}"#, MAX_RUSTDESK_ID_CACHE_BYTES).expect("wrong kind");
        let non_canonical_id = seal_record(
            KIND_RUSTDESK_ID_CACHE,
            br#"{"asked_awake_ms":60000,"asked_wall_ms":1760000060000,"outcome":{"id":"frontdesk1","kind":"client_id"},"path":"c:\\program files\\rustdesk\\rustdesk.exe","stamp":["0000000000000001","0000000000000001","0000000000000001","0000000000000001"],"v":1}"#,
            MAX_RUSTDESK_ID_CACHE_BYTES,
        )
        .expect("non-canonical sealed");
        let disallowed_problem = seal_record(
            KIND_RUSTDESK_ID_CACHE,
            br#"{"asked_awake_ms":60000,"asked_wall_ms":1760000060000,"outcome":{"kind":"problem","problem":"not_trusted"},"path":"c:\\program files\\rustdesk\\rustdesk.exe","stamp":["0000000000000001","0000000000000001","0000000000000001","0000000000000001"],"v":1}"#,
            MAX_RUSTDESK_ID_CACHE_BYTES,
        )
        .expect("disallowed problem sealed");

        let cases: [(&str, Vec<u8>); 5] = [
            ("corrupt_json", b"not-json".to_vec()),
            ("tampered_tag", tampered_tag),
            ("wrong_kind", wrong_kind),
            ("oversized", vec![b'x'; MAX_RUSTDESK_ID_CACHE_BYTES + 1]),
            ("non_canonical_id", non_canonical_id),
        ];

        for (label, raw) in cases.into_iter().chain(std::iter::once(("disallowed_problem", disallowed_problem))) {
            let storage = SimulatedStorage::new();
            storage.overwrite_raw(RUSTDESK_ID_CACHE_PATH, raw);

            let mut ids = Ids::open(&storage, Some(BOOT_1), 5_000, WALL_BASE + 5_000);
            assert_eq!(ids.say(&service), Some(Err(RustDeskIdProblem::NoAnswer)), "{label}");
            assert_eq!(ids.due(&service, Some(BOOT_1), 5_000, WALL_BASE + 5_000), None, "{label}");
            assert_eq!(
                ids.due(&service, Some(BOOT_1), 5_000 + ASK_AGAIN_MS - 1, WALL_BASE + 5_000 + ASK_AGAIN_MS - 1),
                None,
                "{label}"
            );
            // After 6 hours of awake time, eligible to atomically replace pre-launch and ask fresh.
            let t_ready = 5_000 + ASK_AGAIN_MS;
            let program = ids.due(&service, Some(BOOT_1), t_ready, WALL_BASE + t_ready).expect("asks after 6h");
            run_successful_ask(
                &mut ids,
                &program,
                Ok("777888999".to_owned()),
                &storage,
                &rng,
                (Some(BOOT_1), t_ready, WALL_BASE + t_ready),
            );
            assert_eq!(ids.say(&service), Some(Ok("777888999".to_owned())), "{label}");
        }

        // Unreadable storage on startup also triggers the 6-hour fail-closed hold.
        let mut ids = Ids::open(&UnreadableStorage, Some(BOOT_1), 2_000, WALL_BASE + 2_000);
        assert_eq!(ids.say(&service), Some(Err(RustDeskIdProblem::NoAnswer)));
        assert_eq!(ids.due(&service, Some(BOOT_1), 2_000, WALL_BASE + 2_000), None);
        assert_eq!(
            ids.due(&service, Some(BOOT_1), 2_000 + ASK_AGAIN_MS - 1, WALL_BASE + 2_000 + ASK_AGAIN_MS - 1),
            None
        );
        assert_eq!(
            ids.due(&service, Some(BOOT_1), 2_000 + ASK_AGAIN_MS, WALL_BASE + 2_000 + ASK_AGAIN_MS)
                .map(|ask| ask.program),
            service.program
        );
    }

    #[test]
    fn pr_312_6_q_265_program_change_invalidates_cached_outcome_and_hold() {
        let storage = SimulatedStorage::new();
        let rng = SimulatedRandom::new(12);
        let old_service = installed(1);

        let mut p1 = Ids::open(&storage, Some(BOOT_1), 0, WALL_BASE);
        assert_eq!(p1.due(&old_service, Some(BOOT_1), 0, WALL_BASE), None);
        let old_prog =
            p1.due(&old_service, Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS).expect("old asks");
        run_successful_ask(
            &mut p1,
            &old_prog,
            Ok("123456789".to_owned()),
            &storage,
            &rng,
            (Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS),
        );
        drop(p1);

        // Restart with a different file stamp: cached ID is NOT reported and old 6h hold does NOT carry over.
        let new_service = installed(2);
        let mut p2 = Ids::open(&storage, Some(BOOT_1), 120_000, WALL_BASE + 120_000);
        assert_eq!(p2.say(&new_service), None);
        assert_eq!(p2.due(&new_service, Some(BOOT_1), 120_000, WALL_BASE + 120_000), None);
        assert_eq!(p2.due(&new_service, Some(BOOT_1), 120_000 + MIN_RUNNING_MS - 1, WALL_BASE + 179_999), None);
        assert_eq!(
            p2.due(&new_service, Some(BOOT_1), 120_000 + MIN_RUNNING_MS, WALL_BASE + 180_000).map(|ask| ask.program),
            new_service.program
        );
    }

    #[test]
    fn pr_312_6_q_265_interrupted_refresh_and_same_boot_backward_awake_and_not_trusted_replacement() {
        let storage = SimulatedStorage::new();
        let rng = SimulatedRandom::new(13);
        let service = installed(1);

        // 1. Initial successful ask at t = 60_000.
        let mut p1 = Ids::open(&storage, Some(BOOT_1), 0, WALL_BASE);
        assert_eq!(p1.due(&service, Some(BOOT_1), 0, WALL_BASE), None);
        let prog = p1.due(&service, Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS).expect("initial");
        run_successful_ask(
            &mut p1,
            &prog,
            Ok("321654987".to_owned()),
            &storage,
            &rng,
            (Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS),
        );

        // 2. At t = 60_000 + 6h, start refresh, commit pre-launch (preserves standing ID), and crash before finish.
        let t_refresh = MIN_RUNNING_MS + ASK_AGAIN_MS;
        let prog2 = p1.due(&service, Some(BOOT_1), t_refresh, WALL_BASE + t_refresh).expect("refresh");
        let _last = p1
            .commit_pre_launch(&prog2, &storage, &rng, Some(BOOT_1.to_owned()), t_refresh, WALL_BASE + t_refresh)
            .expect("pre-launch refresh")
            .expect("still current");
        drop(p1);

        // Restarted process within new 6h window reuses preserved standing ID and honors the new 6h cap.
        let mut p2 = Ids::open(&storage, Some(BOOT_1), t_refresh + 10_000, WALL_BASE + t_refresh + 10_000);
        assert_eq!(p2.say(&service), Some(Ok("321654987".to_owned())));
        assert_eq!(p2.due(&service, Some(BOOT_1), t_refresh + 10_000, WALL_BASE + t_refresh + 10_000), None);
        assert_eq!(
            p2.due(&service, Some(BOOT_1), t_refresh + ASK_AGAIN_MS - 1, WALL_BASE + t_refresh + ASK_AGAIN_MS - 1),
            None
        );

        // 3. Expired refresh whose item-2 trust check fails replaces standing ID with `not_trusted` and writes no new hold.
        let t_refresh2 = t_refresh + ASK_AGAIN_MS;
        let prog3 = p2.due(&service, Some(BOOT_1), t_refresh2, WALL_BASE + t_refresh2).expect("refresh2");
        p2.not_trusted(&prog3, t_refresh2);
        assert_eq!(p2.say(&service), Some(Err(RustDeskIdProblem::NotTrusted)));
        assert_eq!(
            p2.due(&service, Some(BOOT_1), t_refresh2 + ASK_AGAIN_MS - 1, WALL_BASE + t_refresh2 + ASK_AGAIN_MS - 1),
            None
        );

        // 4. Same boot_id restart where awake_ms moved backward (< asked_awake_ms) falls back to UTC wall clock.
        let mut p3 = Ids::open(&storage, Some(BOOT_1), 5_000, WALL_BASE + t_refresh + 30_000);
        assert_eq!(p3.say(&service), Some(Ok("321654987".to_owned())));
        assert_eq!(p3.due(&service, Some(BOOT_1), 5_000, WALL_BASE + t_refresh + 30_000), None);
        assert_eq!(p3.due(&service, Some(BOOT_1), 65_000, WALL_BASE + t_refresh + ASK_AGAIN_MS - 1), None);
        assert_eq!(
            p3.due(&service, Some(BOOT_1), 70_000, WALL_BASE + t_refresh + ASK_AGAIN_MS).map(|ask| ask.program),
            Some(prog.program)
        );
    }

    #[test]
    fn f437_pr_312_7_stale_id_invalidated_on_removal_program_change_untrusted_and_late_reply() {
        let storage = SimulatedStorage::new();
        let rng = SimulatedRandom::new(14);
        let service1 = installed(1);
        let service2 = installed(2);

        // 1. Removal (`NotRegistered`) and return of same Program: never repeats stale ID, respects Q-243 6h cap.
        {
            let mut ids = Ids::default();
            assert_eq!(ids.due(&service1, Some(BOOT_1), 0, WALL_BASE), None);
            let p1 = ids.due(&service1, Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS).expect("ask 1");
            run_successful_ask(
                &mut ids,
                &p1,
                Ok("123456789".to_owned()),
                &storage,
                &rng,
                (Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS),
            );
            assert_eq!(ids.say(&service1), Some(Ok("123456789".to_owned())));

            let gone = RustDeskService::only(RustDeskServiceState::NotRegistered);
            assert_eq!(ids.due(&gone, Some(BOOT_1), 120_000, WALL_BASE + 120_000), None);
            assert_eq!(ids.say(&gone), Some(Err(RustDeskIdProblem::NoService)));
            // Same Program returns: must NOT repeat stale ID, and Q-243 6-hour cap still applies.
            assert_eq!(ids.due(&service1, Some(BOOT_1), 130_000, WALL_BASE + 130_000), None);
            assert_eq!(ids.say(&service1), Some(Err(RustDeskIdProblem::NoAnswer)));
            assert_eq!(
                ids.due(
                    &service1,
                    Some(BOOT_1),
                    MIN_RUNNING_MS + ASK_AGAIN_MS - 1,
                    WALL_BASE + MIN_RUNNING_MS + ASK_AGAIN_MS - 1
                ),
                None
            );
            let t_fresh = MIN_RUNNING_MS + ASK_AGAIN_MS;
            let p1_fresh = ids.due(&service1, Some(BOOT_1), t_fresh, WALL_BASE + t_fresh).expect("fresh ask at 6h");
            assert_eq!(ids.say(&service1), Some(Err(RustDeskIdProblem::NoAnswer)));
            run_successful_ask(
                &mut ids,
                &p1_fresh,
                Ok("222222222".to_owned()),
                &storage,
                &rng,
                (Some(BOOT_1), t_fresh, WALL_BASE + t_fresh),
            );
            assert_eq!(ids.say(&service1), Some(Ok("222222222".to_owned())));
        }

        // 2. Single intervening look of a different Program (running or stopped) clears stale ID on return.
        for other_state in [RustDeskServiceState::Running, RustDeskServiceState::Stopped] {
            let mut ids = Ids::default();
            assert_eq!(ids.due(&service1, Some(BOOT_1), 0, WALL_BASE), None);
            let p1 = ids.due(&service1, Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS).expect("ask 1");
            run_successful_ask(
                &mut ids,
                &p1,
                Ok("123456789".to_owned()),
                &storage,
                &rng,
                (Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS),
            );
            let other = RustDeskService { state: other_state, ..service2.clone() };
            assert_eq!(ids.due(&other, Some(BOOT_1), 120_000, WALL_BASE + 120_000), None);
            assert_eq!(ids.due(&service1, Some(BOOT_1), 130_000, WALL_BASE + 130_000), None);
            assert_eq!(ids.say(&service1), None, "other_state={other_state:?}");
        }

        // 3. `program == None && state != Unknown` clears stale ID when trusted Program returns, while `Unknown` preserves it.
        for untrusted_state in [RustDeskServiceState::Running, RustDeskServiceState::Stopped] {
            let mut ids = Ids::default();
            assert_eq!(ids.due(&service1, Some(BOOT_1), 0, WALL_BASE), None);
            let p1 = ids.due(&service1, Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS).expect("ask 1");
            run_successful_ask(
                &mut ids,
                &p1,
                Ok("123456789".to_owned()),
                &storage,
                &rng,
                (Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS),
            );
            // Transient Unknown (SCM error) must NOT clear a valid cached ID.
            let unknown = RustDeskService::only(RustDeskServiceState::Unknown);
            assert_eq!(ids.due(&unknown, Some(BOOT_1), 90_000, WALL_BASE + 90_000), None);
            assert_eq!(ids.say(&service1), Some(Ok("123456789".to_owned())));

            // Untrusted program (`program == None && state != Unknown`) MUST invalidate the cached ID.
            let untrusted = RustDeskService { state: untrusted_state, program: None, version: None };
            assert_eq!(ids.due(&untrusted, Some(BOOT_1), 120_000, WALL_BASE + 120_000), None);
            assert_eq!(ids.say(&untrusted), Some(Err(RustDeskIdProblem::NotTrusted)));
            assert_eq!(ids.due(&service1, Some(BOOT_1), 130_000, WALL_BASE + 130_000), None);
            assert_eq!(
                ids.say(&service1),
                Some(Err(RustDeskIdProblem::NoAnswer)),
                "untrusted_state={untrusted_state:?}: must NOT repeat stale ID"
            );
        }

        // 5. Control: Stopped (same Program) -> Running (same Program) keeps returning the cached ID cleanly.
        {
            let mut ids = Ids::default();
            assert_eq!(ids.due(&service1, Some(BOOT_1), 0, WALL_BASE), None);
            let p1 = ids.due(&service1, Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS).expect("ask 1");
            run_successful_ask(
                &mut ids,
                &p1,
                Ok("123456789".to_owned()),
                &storage,
                &rng,
                (Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS),
            );
            let stopped = RustDeskService { state: RustDeskServiceState::Stopped, ..service1.clone() };
            assert_eq!(ids.due(&stopped, Some(BOOT_1), 120_000, WALL_BASE + 120_000), None);
            assert_eq!(ids.say(&stopped), Some(Ok("123456789".to_owned())));
            assert_eq!(ids.due(&service1, Some(BOOT_1), 130_000, WALL_BASE + 130_000), None);
            assert_eq!(ids.say(&service1), Some(Ok("123456789".to_owned())));
        }
    }

    #[test]
    fn f437_pr_312_7_late_inflight_reply_ignored_after_removal_program_change_or_untrusted() {
        let storage = SimulatedStorage::new();
        let rng = SimulatedRandom::new(15);
        let service1 = installed(1);
        let service2 = installed(2);

        // 4a. Late reply from an in-flight ask started before `NotRegistered` removal must be ignored.
        {
            let mut ids = Ids::default();
            assert_eq!(ids.due(&service1, Some(BOOT_1), 0, WALL_BASE), None);
            let p1 = ids.due(&service1, Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS).expect("ask 1");
            let last1 = ids
                .commit_pre_launch(
                    &p1,
                    &storage,
                    &rng,
                    Some(BOOT_1.to_owned()),
                    MIN_RUNNING_MS,
                    WALL_BASE + MIN_RUNNING_MS,
                )
                .expect("pre-launch")
                .expect("current");
            let gone = RustDeskService::only(RustDeskServiceState::NotRegistered);
            assert_eq!(ids.due(&gone, Some(BOOT_1), 70_000, WALL_BASE + 70_000), None);
            assert_eq!(ids.due(&service1, Some(BOOT_1), 80_000, WALL_BASE + 80_000), None);
            assert_eq!(ids.finish_launched(&p1, Ok("111111111".to_owned()), last1), None);
            assert_eq!(ids.say(&service1), Some(Err(RustDeskIdProblem::NoAnswer)));
        }

        // 4b. Late reply from ask 1 started before P1 -> P2 -> P1 program change while ask 2 is in flight must be ignored.
        {
            let mut ids = Ids::default();
            assert_eq!(ids.due(&service1, Some(BOOT_1), 0, WALL_BASE), None);
            let p1_first = ids.due(&service1, Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS).expect("ask 1");
            let last1 = ids
                .commit_pre_launch(
                    &p1_first,
                    &storage,
                    &rng,
                    Some(BOOT_1.to_owned()),
                    MIN_RUNNING_MS,
                    WALL_BASE + MIN_RUNNING_MS,
                )
                .expect("pre-launch 1")
                .expect("current");
            assert_eq!(ids.due(&service2, Some(BOOT_1), 70_000, WALL_BASE + 70_000), None);
            assert_eq!(ids.due(&service1, Some(BOOT_1), 80_000, WALL_BASE + 80_000), None);
            let p1_second = ids
                .due(&service1, Some(BOOT_1), 80_000 + MIN_RUNNING_MS, WALL_BASE + 80_000 + MIN_RUNNING_MS)
                .expect("ask 2");
            assert_eq!(ids.finish_launched(&p1_first, Ok("111111111".to_owned()), last1), None);
            assert_eq!(ids.say(&service1), None);
            run_successful_ask(
                &mut ids,
                &p1_second,
                Ok("222222222".to_owned()),
                &storage,
                &rng,
                (Some(BOOT_1), 80_000 + MIN_RUNNING_MS, WALL_BASE + 80_000 + MIN_RUNNING_MS),
            );
            assert_eq!(ids.say(&service1), Some(Ok("222222222".to_owned())));
        }

        // 4c. Late reply from an unlaunched in-flight ask started before untrusted look (`program == None && state != Unknown`)
        //     must be ignored and must not block a fresh ask when the trusted program returns.
        {
            let mut ids = Ids::default();
            assert_eq!(ids.due(&service1, Some(BOOT_1), 0, WALL_BASE), None);
            let p1_first = ids.due(&service1, Some(BOOT_1), MIN_RUNNING_MS, WALL_BASE + MIN_RUNNING_MS).expect("ask 1");
            let untrusted = RustDeskService { state: RustDeskServiceState::Running, program: None, version: None };
            assert_eq!(ids.due(&untrusted, Some(BOOT_1), 70_000, WALL_BASE + 70_000), None);
            assert_eq!(ids.due(&service1, Some(BOOT_1), 80_000, WALL_BASE + 80_000), None);
            let p1_second = ids
                .due(&service1, Some(BOOT_1), 80_000 + MIN_RUNNING_MS, WALL_BASE + 80_000 + MIN_RUNNING_MS)
                .expect("ask 2");
            // Stale worker 1 tries prepare_pre_launch / not_ready / not_trusted: all must be ignored!
            assert!(
                ids.prepare_pre_launch(&p1_first, Some(BOOT_1.to_owned()), 145_000, WALL_BASE + 145_000)
                    .expect("ok")
                    .is_none()
            );
            ids.not_ready(&p1_first, 145_000);
            ids.not_trusted(&p1_first, 145_000);
            assert_eq!(ids.say(&service1), None);
            run_successful_ask(
                &mut ids,
                &p1_second,
                Ok("333333333".to_owned()),
                &storage,
                &rng,
                (Some(BOOT_1), 80_000 + MIN_RUNNING_MS, WALL_BASE + 80_000 + MIN_RUNNING_MS),
            );
            assert_eq!(ids.say(&service1), Some(Ok("333333333".to_owned())));
        }
    }
}
