//! Durable job execution engine and `PR-153`/`PR-154` start-grant state machine (`TM-15`, `PR-73` to `PR-89`,
//! `PR-112`, `PR-129`, `PR-130`, `PR-135` to `PR-138`, `PR-140`, `PR-141`, `PR-144` to `PR-157`).
//!
//! Guarantees at-most-once execution across disconnects, lost acknowledgments, agent crashes, corrupt
//! journals, missing parameter files, and rewound journals:
//! - No job process is ever created while offline or without a live, single-use `job.start_grant` bound to
//!   an in-memory 32-byte nonce, the current authenticated connection, and the exact `job.start_request`
//!   sequence number (`PR-147`, `PR-153`).
//! - `journal.cache` durably records `running` before process creation, and every start-grant condition is
//!   rechecked immediately after that durable write with nothing awaited before `spawn` (`PR-141`, `PR-153`).
//! - In signed-script mode no process is created without a [`Leave`], which only the keeper of the PC's trust gives, for a
//!   script that an operator signed and that is in the ledger (`SI-28`, `SI-69`, `SI-70`).
//! - Parameter files (`jobs/<job_id>/params.bin`) are durable before `accepted` is acknowledged and deleted
//!   immediately upon process creation or finalization without starting (`PR-144` item 4).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use ownrmm_proto::channel::{AgentFrame, ErrorFrame};
use ownrmm_proto::encoding::{Bytes, FixedBytes, Id, Sha256Hex};
use ownrmm_proto::install::{InstallAnswer, InstallOffer};
use ownrmm_proto::intent::{Over, Refusal, Started, TrustRefusal, WALL_CLOCK_MS, Withdrawn, WithdrawnRule};
use ownrmm_proto::job::{
    AckReason, AgentJobState, CheckRefusal, FullOffer, JobAck, JobOutput, JobResult, JobStatus, StartGrant, StartNonce,
    StartRefusal, StartRefusalReason, StartRequest, expired_at, start_answer_in_time,
};
use ownrmm_proto::json::MAX_INT;
use ownrmm_proto::limits::{EffectiveLimits, JOURNAL_ENTRIES, OUTPUT_CAP_BYTES, START_ANSWER_MS};
use ownrmm_proto::policy::AwaySessions;
use ownrmm_proto::restart::{RestartEnd, RestartOffer, RestartReason};
use sha2::{Digest, Sha256};

use crate::agent::{JobFlushState, JobOfferHandler, JobSessionCtx};
use crate::journal::{
    JournalEntry, KeptJob, KeptSignature, MAX_RESULT_RECORD_BYTES, came_unsigned, delete_params_file,
    delete_script_file, job_script_path, read_and_verify_job_inputs, read_install_names, read_takes_back,
    sweep_orphan_job_files_preserving,
};
use crate::os::{AgentDriver, LogEvent, ProcessError, ProcessExit, ProcessHandle, ProcessSpec, StorageError};
use crate::patch::InstallRequest;
use crate::restart::{RequestOutcome, RestartRequest};
use crate::store::{
    AgentStore, MIN_RESULT_RESERVATION_BYTES, SpooledOutputChunk, StoreError, read_raw_output_spool,
    write_live_output_spool,
};
use crate::transport::TransportError;
use crate::trust::{Leave, Trust, TrustKeeper};

/// Maximum JSON integer representable as `u64` (`PR-11`, `PR-15`).
const MAX_JSON_U64: u64 = MAX_INT as u64;

/// Active binding of a [`StartAttempt`] to one in-flight `job.start_request` on one connection (`PR-153`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RequestBinding {
    connection_id: u64,
    request_seq: u64,
    sent_mono_ms: u64,
}

/// In-memory start attempt for one accepted job (`PR-147`, `PR-153` item 1).
///
/// The 32-byte `nonce` lives exclusively in this process's memory: never persisted, never logged.
struct StartAttempt {
    nonce: StartNonce,
    spent: bool,
    binding: Option<RequestBinding>,
    /// `(connection_id, sent_mono_ms)` of the most recent `job.start_request`, enforcing `PR-153` item 5's
    /// "at most one request for one job in 30 seconds on one connection".
    last_request: Option<(u64, u64)>,
    /// The entry that this attempt has made in the ledger (`SI-28`, item 1). It lives and dies with the attempt.
    started: Option<Started>,
    /// It met a refusal that can pass, and has no running place until it asks again (`SI-68`).
    parked: bool,
    /// It is a request to install updates or to restart, and no script (`WU-144`).
    for_request: bool,
}

impl fmt::Debug for StartAttempt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartAttempt")
            .field("nonce", &self.nonce)
            .field("spent", &self.spent)
            .field("binding", &self.binding)
            .field("last_request", &self.last_request)
            .field("started", &self.started.is_some())
            .field("parked", &self.parked)
            .finish()
    }
}

/// Live contained child process tracked by [`JobEngine`] (`PR-77`, `PR-79`, `PR-85` to `PR-89`, `PR-129`).
struct RunningProcess {
    handle: ProcessHandle,
    /// What takes it back, when it is the script of a signed rule (`SI-86`).
    rule: Option<WithdrawnRule>,
    started_ms: u64,
    started_mono_ms: u64,
    timeout_ms: u64,
    effective_output_cap: u64,
    output_bytes: u64,
    output_kept_bytes: u64,
    kept_chunks: Vec<SpooledOutputChunk>,
    hasher: Sha256,
    status_sent: bool,
    sent_offset: u64,
    acked_offset: u64,
    /// End offsets of in-flight `job.output` pieces on the current connection, for `PR-87` overlap rewind.
    in_flight_ends: VecDeque<u64>,
}

impl fmt::Debug for RunningProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunningProcess")
            .field("handle", &self.handle)
            .field("started_ms", &self.started_ms)
            .field("started_mono_ms", &self.started_mono_ms)
            .field("timeout_ms", &self.timeout_ms)
            .field("output_bytes", &self.output_bytes)
            .field("output_kept_bytes", &self.output_kept_bytes)
            .field("status_sent", &self.status_sent)
            .field("sent_offset", &self.sent_offset)
            .field("acked_offset", &self.acked_offset)
            .finish()
    }
}

impl RunningProcess {
    fn new(
        handle: ProcessHandle,
        rule: Option<WithdrawnRule>,
        started_ms: u64,
        started_mono_ms: u64,
        timeout_s: u32,
        output_cap_bytes: u64,
    ) -> Self {
        Self {
            handle,
            rule,
            started_ms,
            started_mono_ms,
            timeout_ms: u64::from(timeout_s).saturating_mul(1_000),
            effective_output_cap: output_cap_bytes.min(OUTPUT_CAP_BYTES),
            output_bytes: 0,
            output_kept_bytes: 0,
            kept_chunks: Vec::new(),
            hasher: Sha256::new(),
            status_sent: false,
            sent_offset: 0,
            acked_offset: 0,
            in_flight_ends: VecDeque::new(),
        }
    }

    fn ingest_chunks(&mut self, chunks: Vec<SpooledOutputChunk>) -> bool {
        let mut kept_changed = false;
        for chunk in chunks {
            if chunk.data.is_empty() {
                continue;
            }
            self.output_bytes = self.output_bytes.saturating_add(chunk.data.len() as u64);
            let remaining = self.effective_output_cap.saturating_sub(self.output_kept_bytes);
            if remaining == 0 {
                // PR-85: past the cap, keep draining and counting dropped bytes without storing.
                continue;
            }
            let take = usize::try_from(remaining).unwrap_or(chunk.data.len()).min(chunk.data.len());
            if take == 0 {
                continue;
            }
            let slice = &chunk.data[..take];
            self.hasher.update(slice);
            self.output_kept_bytes = self.output_kept_bytes.saturating_add(take as u64);
            if let Some(last) = self.kept_chunks.last_mut()
                && last.stream == chunk.stream
            {
                last.data.extend_from_slice(slice);
            } else {
                self.kept_chunks.push(SpooledOutputChunk { stream: chunk.stream, data: slice.to_vec() });
            }
            kept_changed = true;
        }
        kept_changed
    }

    fn build_result(&self, job_id: Id, state: AgentJobState, exit_code: Option<i64>, finished_ms: u64) -> JobResult {
        let digest: [u8; 32] = self.hasher.clone().finalize().into();
        JobResult {
            job_id,
            state,
            exit_code,
            started_ms: Some(self.started_ms),
            finished_ms,
            output_bytes: self.output_bytes,
            output_kept_bytes: self.output_kept_bytes,
            output_sha256: Sha256Hex(digest),
            check: None,
            updates: None,
            restart: None,
        }
    }

    const fn deadline_mono_ms(&self) -> u64 {
        self.started_mono_ms.saturating_add(self.timeout_ms)
    }
}

/// How long a job that has asked for its start keeps its place without a connection (`WU-39`). Most breaks are shorter.
const PLACE_KEPT_OFFLINE_MS: u64 = 15 * 60_000;

/// A request to install updates that the agent has taken up (`PR-231`). The update engine carries it out.
#[derive(Debug)]
struct RunningInstall {
    request: InstallRequest,
    started_ms: u64,
    status_sent: bool,
}

/// A request to restart that the agent has taken up (`PR-301`). The restart engine carries it out.
#[derive(Debug)]
struct RunningRestart {
    request: RestartRequest,
    /// `None` for one that an earlier process took up.
    started_ms: Option<u64>,
    status_sent: bool,
}

/// The end of a job that is not written yet.
#[derive(Debug, Clone)]
enum Ending {
    /// The ledger does not have it, so nobody is told (`SI-71`, item 2). The job never began.
    Ledger { state: AgentJobState, check: Option<CheckRefusal> },
    /// This is how it ended, and it stays so. Only the journal does not have it yet, which still says that the job waits or
    /// runs. What it wrote stays here until the spool has it or the server has the result: a spool that has no room keeps no
    /// output either.
    Journal { result: Box<JobResult>, output: Vec<SpooledOutputChunk>, acked: bool },
}

/// Per-job unwritten end with its own retry deadline (`H14-01`, `PR-231.7`, `SI-71.2`).
#[derive(Debug, Clone)]
struct PendingEnding {
    next_try_mono_ms: u64,
    kind: Ending,
}

/// How long an end that could not be written waits until it is tried again: into the ledger (`SI-71`, item 2), or into the
/// journal (`PR-141`).
const END_AGAIN_MS: u64 = 30_000;

/// How long a job waits after a refusal that can pass until it is judged again.
const JUDGE_AGAIN_MS: u64 = 5_000;

/// Core job engine combining the durable journal, parameter custody, live output spooling, and the
/// `PR-153`/`PR-154` start-grant state machine.
#[derive(Debug, Default)]
pub struct JobEngine {
    /// Active in-memory start attempts (never persisted to disk, `PR-153` item 1).
    attempts: BTreeMap<Id, StartAttempt>,
    /// Currently running contained child processes.
    running: BTreeMap<Id, RunningProcess>,
    /// The request to install updates that runs. One at a time (`WU-144`).
    install: Option<RunningInstall>,
    /// The request to restart that runs. Never beside the other kind.
    restart: Option<RunningRestart>,
    /// Whether this agent installs updates by name (`PR-230`).
    takes_installs: bool,
    /// Whether it restarts the machine by request (`PR-300`).
    takes_restarts: bool,
    /// Final unacknowledged journal results that were not in `results.spool` and have already been sent on
    /// the current connection (cleared on session end so they retry on reconnect).
    unspooled_sent: BTreeSet<Id>,
    /// Monotonic timestamp of the last unspooled `job.result` send per job, enforcing `PR-231` item 7's
    /// 30-second cross-reconnect floor (`END_AGAIN_MS`) until acknowledged, spooled/finalized, or reset.
    unspooled_sent_at_mono_ms: BTreeMap<Id, u64>,
    /// An update is being installed: nothing new starts (`WU-39`).
    held: bool,
    /// The same for requests to install updates, also while the agent's own update is not over (`UP-19`).
    held_installs: bool,
    /// Since when there has been no connection, and whether that is long enough for a job that has asked for its start to
    /// give its place up to an update (`WU-39`).
    offline_since_ms: Option<u64>,
    cut_off: bool,
    /// Jobs that are over, but for something that could not be written: the ledger, which could not be read either
    /// (`SI-71`, item 2), or the journal. Each carries its own retry deadline (`H14-01`). At most as many as the agent
    /// holds (`PR-76`).
    ending: BTreeMap<Id, PendingEnding>,
    /// Orphan job IDs whose `params.bin` failed transiently during journal-loss recovery and must be
    /// preserved from startup deletion (`F012`).
    preserve_orphan_params: BTreeSet<Id>,
    /// Until when a job that met a refusal that can pass is not judged again (`SI-68`): its files and its signature are read
    /// anew each time. A change of the PC's trust ends the wait.
    judge_again: BTreeMap<Id, u64>,
}

impl JobEngine {
    /// Creates a new empty [`JobEngine`]. Startup recovery runs when [`crate::agent::AgentLoop::open`] invokes
    /// [`JobOfferHandler::on_startup`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently running jobs (`PR-60`).
    #[must_use]
    pub fn running_count(&self) -> u32 {
        u32::try_from(self.started_count()).unwrap_or(u32::MAX)
    }

    /// Whether a request of either kind runs. There is one at a time (`WU-144`).
    const fn has_request(&self) -> bool {
        self.install.is_some() || self.restart.is_some()
    }

    /// Everything that was started and has not ended.
    fn started_count(&self) -> usize {
        self.running.len().saturating_add(usize::from(self.has_request()))
    }

    /// Number of unspent in-memory start attempts currently holding a running place (`PR-76`, `PR-153`).
    #[must_use]
    pub fn active_attempt_count(&self) -> usize {
        self.attempts.values().filter(|a| !a.spent && !a.parked).count()
    }

    /// Returns `true` if `job_id` currently has an unspent start attempt in memory.
    #[must_use]
    pub fn has_unspent_attempt(&self, job_id: &Id) -> bool {
        self.attempts.get(job_id).is_some_and(|a| !a.spent)
    }

    /// Returns `true` if `job_id` currently has a live child process.
    #[must_use]
    pub fn is_process_running(&self, job_id: &Id) -> bool {
        self.running.contains_key(job_id)
    }

    /// Whether the job was started and has not ended: it has a process, or its updates are being installed.
    fn is_live(&self, job_id: &Id) -> bool {
        self.running.contains_key(job_id)
            || self.install.as_ref().is_some_and(|install| install.request.job_id == *job_id)
            || self.restart.as_ref().is_some_and(|restart| restart.request.job_id == *job_id)
    }

    /// Whether a script has a process, or has asked for its start and may get it (`WU-39`). A request to install updates is
    /// none (`WU-144`).
    fn has_script_at_work(&self) -> bool {
        let may_start = |attempt: &StartAttempt| !attempt.spent && !attempt.parked && !attempt.for_request;
        !self.running.is_empty() || (!self.cut_off && self.attempts.values().any(may_start))
    }

    /// Total running places occupied (`running` processes + unspent `StartAttempt`s, `PR-76`, `PR-153`).
    fn running_places_used(&self) -> usize {
        self.started_count().saturating_add(self.active_attempt_count())
    }

    /// Runs `PR-153` item 4's exact start-grant verification check.
    ///
    /// Called twice: once when `job.start_grant` is read, and once immediately after `journal.cache` durably
    /// records `running` with nothing awaited before `spawn`.
    #[expect(clippy::too_many_arguments, reason = "pure predicate verifying every PR-153 item 4 condition")]
    fn check_start_grant(
        attempt: Option<&StartAttempt>,
        grant: &StartGrant,
        grant_re: Option<u64>,
        conn_id: u64,
        conn_alive: bool,
        mono_now_ms: u64,
        server_now_ms: Option<u64>,
        expires_ms: u64,
    ) -> bool {
        let Some(attempt) = attempt else {
            return false;
        };
        if attempt.spent {
            return false;
        }
        let Some(binding) = attempt.binding else {
            return false;
        };
        if grant.nonce != attempt.nonce {
            return false;
        }
        if binding.connection_id != conn_id || grant_re != Some(binding.request_seq) {
            return false;
        }
        if !conn_alive {
            return false;
        }
        if !start_answer_in_time(binding.sent_mono_ms, mono_now_ms) {
            return false;
        }
        let Some(now_ms) = server_now_ms else {
            return false;
        };
        if expired_at(expires_ms, now_ms) {
            return false;
        }
        true
    }

    /// Startup recovery (`PR-78`, `PR-138`, `PR-141`, `PR-144` item 4):
    /// - marks every `Running` entry in the journal as `Interrupted` (`started_ms: None`), recovering any
    ///   valid pre-crash `jobs/<id>/output.spool` (`PR-85`);
    /// - deletes orphan `params.bin`, `script`, and stale `jobs/<id>` directories;
    /// - NEVER starts any `Accepted` job (`PR-78`, `TM-15`).
    fn recover_on_startup(&mut self, driver: &dyn AgentDriver, store: &mut AgentStore) {
        let storage = driver.storage();
        let rng = driver.rng();
        let finished_ms = driver.wall_clock().unix_ms().min(MAX_JSON_U64);

        let running_at_boot = store.journal().running_entries();
        let mut interrupted_jobs = 0usize;

        for entry in running_at_boot {
            if let Some(away_sessions) = entry.restart().filter(|_| self.takes_restarts && self.restart.is_none()) {
                // `WU-177`: whether Windows was asked is in the other journal, and the restart engine says what came of it.
                let request = RestartRequest {
                    job_id: entry.job_id,
                    expires_ms: entry.expires_ms,
                    away_sessions,
                    is_cancelled: false,
                    is_recovered: true,
                };
                self.restart = Some(RunningRestart { request, started_ms: None, status_sent: true });
                continue;
            }
            let job_id = entry.job_id;
            delete_params_file(storage, &job_id);
            delete_script_file(storage, &job_id);

            // PR-85: recover any valid output chunks spooled before the crash.
            let (chunks, output_bytes, output_kept_bytes, output_sha256) = match read_raw_output_spool(storage, &job_id)
            {
                Ok((chunks, total_bytes)) => {
                    let mut kept = 0u64;
                    let mut hasher = Sha256::new();
                    for c in &chunks {
                        kept = kept.saturating_add(c.data.len() as u64);
                        hasher.update(&c.data);
                    }
                    let digest: [u8; 32] = hasher.finalize().into();
                    (chunks, total_bytes.max(kept), kept, Sha256Hex(digest))
                }
                Err(_) => (Vec::new(), 0, 0, Sha256Hex::of(b"")),
            };

            let result = JobResult {
                job_id: job_id.clone(),
                state: AgentJobState::Interrupted,
                exit_code: None,
                started_ms: None,
                finished_ms,
                output_bytes,
                output_kept_bytes,
                output_sha256,
                check: None,
                updates: None,
                restart: None,
            };

            // F666: route startup recovery through `keep_end` so a failed `mark_final` registers
            // `Ending::Journal` in `self.ending`, retries offline/online every 30 s, and cannot be
            // overwritten by `expire_unstarted_jobs`.
            let _ = self.keep_end(driver, store, &result, &chunks);
            if store.journal().get(&job_id).is_some_and(|e| e.state.is_final()) {
                interrupted_jobs = interrupted_jobs.saturating_add(1);
            }
        }

        // Re-spool any unacknowledged final journal entries missing from `results.spool` (e.g., if a prior
        // boot crashed between `journal.mark_final` and `store.spool_result`), preserving surviving `output.spool`.
        let unacked_missing: Vec<JobResult> = store
            .journal()
            .unacked_final_entries()
            .into_iter()
            .filter(|e| store.spooled_result(&e.job_id).is_none())
            .filter_map(|e| e.result.clone())
            .collect();
        for res in unacked_missing {
            let chunks = if res.output_kept_bytes > 0 {
                match read_raw_output_spool(storage, &res.job_id) {
                    Ok((c, _)) => c,
                    Err(_) => continue,
                }
            } else {
                Vec::new()
            };
            let _ = store.spool_result(storage, res, &chunks, rng);
        }

        let spooled_ids: BTreeSet<Id> =
            store.spooled_results_fifo().into_iter().map(|e| e.result.job_id.clone()).collect();
        let cleaned_orphans =
            sweep_orphan_job_files_preserving(storage, store.journal(), &spooled_ids, &self.preserve_orphan_params);
        self.preserve_orphan_params.clear();

        if interrupted_jobs > 0 || cleaned_orphans > 0 {
            driver.log().record(LogEvent::JournalRecovered { interrupted_jobs, cleaned_orphans });
        }
    }

    /// Whether an unsolicited unspooled `job.result` may be sent for `job_id` now (`PR-231`, item 7):
    /// at most once on the current connection and at most once every 30 seconds across rapid reconnects.
    fn can_send_unspooled(&self, job_id: &Id, mono_now: u64) -> bool {
        !self.unspooled_sent.contains(job_id)
            && self
                .unspooled_sent_at_mono_ms
                .get(job_id)
                .is_none_or(|&sent_at| mono_now.saturating_sub(sent_at) >= END_AGAIN_MS)
    }

    /// Records that an unspooled `job.result` was sent for `job_id` at `mono_now`.
    fn record_unspooled_sent(&mut self, job_id: Id, mono_now: u64) {
        self.unspooled_sent.insert(job_id.clone());
        self.unspooled_sent_at_mono_ms.insert(job_id, mono_now);
    }

    /// Prunes `unspooled_sent_at_mono_ms` so it only retains jobs still waiting on an unspooled result
    /// acknowledgment (bounded by active unwritten ends and unacked final journal entries).
    fn prune_unspooled_sent_times(&mut self, store: &AgentStore) {
        self.unspooled_sent_at_mono_ms.retain(|job_id, _| {
            store.spooled_result(job_id).is_none()
                && (matches!(
                    self.ending.get(job_id),
                    Some(PendingEnding { kind: Ending::Journal { acked: false, .. }, .. })
                ) || store.journal().get(job_id).is_some_and(|e| e.state.is_final() && !e.result_acked))
        });
    }

    /// Transitions an unstarted job (`Accepted`, or `Running` with an unspent attempt) to a final state
    /// (`Expired`, `Cancelled`, `FailedToStart`, `Interrupted`) with `started_ms: None`, deletes its
    /// parameter and script files, persists to journal + spool, and sends `job.result` on the live session.
    fn finish_unstarted_online(
        &mut self,
        ctx: &mut JobSessionCtx<'_>,
        job_id: &Id,
        final_state: AgentJobState,
        check: Option<CheckRefusal>,
    ) -> Result<(), TransportError> {
        let result = self.record_unstarted_final(ctx.driver, ctx.store, ctx.trust, job_id, final_state, check);
        let mono_now = ctx.driver.mono_clock().now_ms();
        if let Some(res) = result
            && ctx.store.spooled_result(job_id).is_none()
            && self.can_send_unspooled(job_id, mono_now)
        {
            let _ = ctx.send_frame(None, AgentFrame::JobResult(res))?;
            self.record_unspooled_sent(job_id.clone(), mono_now);
        }
        Ok(())
    }

    /// Does with a waiting job what the check of its signature decided (`SI-41`): it ends, or it goes on waiting, and an
    /// attempt that it has gives its place up meanwhile (`SI-68`).
    fn refuse(
        &mut self,
        ctx: &mut JobSessionCtx<'_>,
        job_id: &Id,
        refusal: TrustRefusal,
    ) -> Result<(), TransportError> {
        let Some(state) = refusal.outcome() else {
            let again_ms = ctx.driver.mono_clock().now_ms().saturating_add(JUDGE_AGAIN_MS);
            self.judge_again.insert(job_id.clone(), again_ms);
            if let Some(attempt) = self.attempts.get_mut(job_id) {
                attempt.binding = None;
                attempt.parked = true;
            }
            return Ok(());
        };
        ctx.driver.log().record(LogEvent::TrustRefused { what: "script", reason: refusal.reason() });
        self.finish_unstarted_online(ctx, job_id, state, Some(refusal.into()))
    }

    /// Ends a job that has no process. In signed-script mode its statement is over first, durably (`SI-71`): `None` when that
    /// could not be written, and the job then only waits for its end.
    fn record_unstarted_final(
        &mut self,
        driver: &dyn AgentDriver,
        store: &mut AgentStore,
        trust: &mut TrustKeeper,
        job_id: &Id,
        final_state: AgentJobState,
        check: Option<CheckRefusal>,
    ) -> Option<JobResult> {
        // How it ended is settled already, and only waits for the journal.
        if matches!(self.ending.get(job_id), Some(PendingEnding { kind: Ending::Journal { .. }, .. })) {
            return None;
        }
        let storage = driver.storage();
        let _ = self.judge_again.remove(job_id);
        let attempt = self.attempts.remove(job_id);
        // `SI-86`: a start that has recorded its run of a rule is not counted twice.
        let counted = attempt.and_then(|attempt| attempt.started).is_some_and(|started| started.is_of_rule());
        // Whatever the outcome: what was kept may be unreadable only now, or say nothing because the PC joined later.
        // A request has no statement and nothing in the ledger (`WU-140`).
        let is_request = store.journal().get(job_id).is_some_and(JournalEntry::is_request);
        let takes_back = read_takes_back(storage, job_id).or_else(|| {
            let entry = store.journal().get(job_id)?;
            // No signature that a PC accepts is dated later (`SI-25`).
            let latest_ms = driver.wall_clock().unix_ms().saturating_add(WALL_CLOCK_MS);
            Some(Over::Statement(Withdrawn {
                statement_id: job_id.clone(),
                signed_ms: latest_ms.min(entry.expires_ms.saturating_sub(1)),
                expires_ms: entry.expires_ms,
            }))
        });
        self.ending.remove(job_id);
        if let Some(over) = takes_back.filter(|_| !counted && !is_request)
            && trust.over(&over, driver).is_err()
        {
            self.end_later(driver, job_id, Ending::Ledger { state: final_state, check });
            return None;
        }
        delete_params_file(storage, job_id);
        delete_script_file(storage, job_id);

        let finished_ms = driver.wall_clock().unix_ms().min(MAX_JSON_U64);
        let result = JobResult {
            job_id: job_id.clone(),
            state: final_state,
            exit_code: None,
            started_ms: None,
            finished_ms,
            output_bytes: 0,
            output_kept_bytes: 0,
            output_sha256: Sha256Hex::of(b""),
            check,
            updates: None,
            restart: None,
        };
        self.keep_end(driver, store, &result, &[]);
        Some(result)
    }

    /// Tries to end a job again in a while with its own per-job deadline (`H14-01`).
    fn end_later(&mut self, driver: &dyn AgentDriver, job_id: &Id, kind: Ending) {
        let next_try_mono_ms = driver.mono_clock().now_ms().saturating_add(END_AGAIN_MS);
        self.ending.insert(job_id.clone(), PendingEnding { next_try_mono_ms, kind });
    }

    /// Writes how a job ended into the journal and the spool, and gives whether the spool has it. **While the journal does not
    /// have it, the job is over all the same:** nothing decides about it again, and the journal is tried again. The spool alone
    /// is not enough, because it forgets the result when the server has it.
    fn keep_end(
        &mut self,
        driver: &dyn AgentDriver,
        store: &mut AgentStore,
        result: &JobResult,
        output: &[SpooledOutputChunk],
    ) -> bool {
        if let Err(error) = store.journal_mut().mark_final(driver.storage(), result.clone(), driver.rng()) {
            if let StoreError::Storage(error) = error {
                driver.log().record(LogEvent::StoreFailure { area: "journal", error });
            }
            if store.journal().get(&result.job_id).is_some_and(|entry| !entry.state.is_final()) {
                let ending =
                    Ending::Journal { result: Box::new(result.clone()), output: output.to_vec(), acked: false };
                self.end_later(driver, &result.job_id, ending);
            }
        }
        Self::spool(driver, store, result, output)
    }

    /// Puts a result into the spool, and gives whether that has it.
    fn spool(
        driver: &dyn AgentDriver,
        store: &mut AgentStore,
        result: &JobResult,
        output: &[SpooledOutputChunk],
    ) -> bool {
        match store.spool_result(driver.storage(), result.clone(), output, driver.rng()) {
            Ok(()) => return true,
            Err(StoreError::SpoolFull(_)) => {
                driver.log().record(LogEvent::SpoolFull { entries: store.spool_len(), bytes: store.spool_bytes() });
            }
            Err(StoreError::Storage(error)) => {
                driver.log().record(LogEvent::StoreFailure { area: "spool", error });
            }
            Err(StoreError::EncodeFailed) => {
                driver.log().record(LogEvent::StoreFailure {
                    area: "spool",
                    error: StorageError::Io(std::io::ErrorKind::InvalidData),
                });
            }
            Err(_) => {}
        }
        false
    }

    /// Tries again to write the ends that the journal does not have, also without a connection.
    fn write_ends(&mut self, driver: &dyn AgentDriver, store: &mut AgentStore) {
        if self.ending.is_empty() {
            return;
        }
        let now = driver.mono_clock().now_ms();
        let (storage, rng) = (driver.storage(), driver.rng());
        self.ending.retain(|job_id, pending| {
            let Ending::Journal { result, output, acked } = &mut pending.kind else { return true };
            if now < pending.next_try_mono_ms {
                return true;
            }
            if !*acked && store.spooled_result(job_id).is_none() {
                Self::spool(driver, store, result, output);
            }
            if let Err(error) = store.journal_mut().mark_final(storage, (**result).clone(), rng) {
                if let StoreError::Storage(error) = error {
                    driver.log().record(LogEvent::StoreFailure { area: "journal", error });
                }
                // One that is gone from the journal, or over there, has nothing to wait for.
                let waits = store.journal().get(job_id).is_some_and(|entry| !entry.state.is_final());
                if waits {
                    pending.next_try_mono_ms = now.saturating_add(END_AGAIN_MS);
                }
                return waits;
            }
            if *acked {
                let _ = store.journal_mut().mark_result_acked(storage, job_id, None, true, rng);
            }
            false
        });
        self.prune_unspooled_sent_times(store);
    }

    /// Whether the end of this job waits for the journal, and how it ended.
    fn unwritten_end(&self, job_id: &Id) -> Option<&JobResult> {
        match &self.ending.get(job_id)?.kind {
            Ending::Journal { result, .. } => Some(result),
            Ending::Ledger { .. } => None,
        }
    }

    /// Finalizes a live running process, cleaning up `script` (and any stray `params.bin`), persisting its
    /// final `JobResult` to `journal.cache` + `results.spool`, and preserving its output ack progress.
    fn record_running_final(
        &mut self,
        driver: &dyn AgentDriver,
        store: &mut AgentStore,
        flush_states: Option<&mut BTreeMap<Id, JobFlushState>>,
        job_id: &Id,
        proc: &RunningProcess,
        (final_state, exit_code): (AgentJobState, Option<i64>),
    ) -> JobResult {
        let storage = driver.storage();
        delete_params_file(storage, job_id);
        delete_script_file(storage, job_id);

        let finished_ms = driver.wall_clock().unix_ms().min(MAX_JSON_U64);
        let result = proc.build_result(job_id.clone(), final_state, exit_code, finished_ms);

        if self.keep_end(driver, store, &result, &proc.kept_chunks)
            && let Some(states) = flush_states
        {
            states.insert(
                job_id.clone(),
                JobFlushState {
                    sent_offset: proc.sent_offset.min(result.output_kept_bytes),
                    acked_offset: proc.acked_offset.min(result.output_kept_bytes),
                    result_sent: false,
                    in_flight_ends: proc.in_flight_ends.clone(),
                    read_retry_after_mono_ms: None,
                },
            );
        }
        result
    }

    fn log_live_output_spool_error(driver: &dyn AgentDriver, err: StoreError) {
        let error = match err {
            StoreError::Storage(se) => se,
            _ => StorageError::Io(std::io::ErrorKind::InvalidData),
        };
        driver.log().record(LogEvent::StoreFailure { area: "spool", error });
    }

    fn drain_process_output(
        driver: &mut dyn AgentDriver,
        job_id: &Id,
        handle: ProcessHandle,
        running: &mut BTreeMap<Id, RunningProcess>,
    ) {
        let mut dirty = false;
        if let Ok(chunks) = driver.processes().drain_output(handle)
            && !chunks.is_empty()
            && let Some(proc) = running.get_mut(job_id)
            && proc.ingest_chunks(chunks)
        {
            dirty = true;
        }
        let discarded = driver.processes().drain_discarded_bytes(handle);
        if discarded > 0
            && let Some(proc) = running.get_mut(job_id)
        {
            proc.output_bytes = proc.output_bytes.saturating_add(discarded);
            dirty = true;
        }
        if dirty
            && let Some(proc) = running.get(job_id)
            && let Err(err) =
                write_live_output_spool(driver.storage(), job_id, &proc.kept_chunks, proc.output_bytes, driver.rng())
        {
            Self::log_live_output_spool_error(driver, err);
        }
    }

    /// Polls all currently running child processes: drains output into `jobs/<id>/output.spool` (`PR-85`),
    /// enforces monotonic `timeout_s` (`PR-77`, `PR-146`), and reaps exited processes.
    ///
    /// Runs both online and offline (`PR-108`). Never starts any new process.
    fn poll_running_processes(
        &mut self,
        driver: &mut dyn AgentDriver,
        store: &mut AgentStore,
        mut flush_states: Option<&mut BTreeMap<Id, JobFlushState>>,
    ) {
        self.write_ends(driver, store);
        let mono_now = driver.mono_clock().now_ms();
        let job_ids: Vec<Id> = self.running.keys().cloned().collect();

        for job_id in job_ids {
            let Some(handle) = self.running.get(&job_id).map(|p| p.handle) else {
                continue;
            };

            // 1. Drain any available output BEFORE checking timeout or exit (`PR-85`).
            Self::drain_process_output(driver, &job_id, handle, &mut self.running);

            // 2. Enforce monotonic timeout (`PR-77`, `PR-146`, `PR-157`: denies at equality).
            let timed_out = self.running.get(&job_id).is_some_and(|p| mono_now >= p.deadline_mono_ms());
            if timed_out {
                let _ = driver.processes().kill_tree(handle);
                Self::drain_process_output(driver, &job_id, handle, &mut self.running);
                if let Some(proc) = self.running.remove(&job_id) {
                    let _ = self.record_running_final(
                        driver,
                        store,
                        flush_states.as_deref_mut(),
                        &job_id,
                        &proc,
                        (AgentJobState::TimedOut, None),
                    );
                }
                continue;
            }

            // 3. Check if process exited normally or was killed.
            if let Ok(Some(exit)) = driver.processes().try_wait(handle) {
                Self::drain_process_output(driver, &job_id, handle, &mut self.running);
                let (final_state, exit_code) = match exit {
                    ProcessExit::Exited(code) => (AgentJobState::Finished, Some(code)),
                    ProcessExit::TimedOut => (AgentJobState::TimedOut, None),
                    ProcessExit::Killed => (AgentJobState::Cancelled, None),
                };
                if let Some(proc) = self.running.remove(&job_id) {
                    let _ = self.record_running_final(
                        driver,
                        store,
                        flush_states.as_deref_mut(),
                        &job_id,
                        &proc,
                        (final_state, exit_code),
                    );
                }
            }
        }
    }

    /// Streams `job.status` (if not yet sent) and bounded `job.output` pieces (`PR-86`, `PR-88`, `PR-129`)
    /// for every currently running child process.
    fn stream_live_outputs(&mut self, ctx: &mut JobSessionCtx<'_>) -> Result<(), TransportError> {
        let piece_cap = usize::try_from(ctx.limits.output_piece_bytes).unwrap_or(16_384).max(1);
        let window_cap = ctx.limits.output_window_bytes.max(1);
        let job_ids: Vec<Id> = self.running.keys().cloned().collect();

        for job_id in job_ids {
            // Ensure `job.status` is sent before any `job.output` (`PR-129`).
            let need_status = self.running.get(&job_id).filter(|p| !p.status_sent).map(|p| p.started_ms);
            if let Some(started_ms) = need_status {
                let frame = AgentFrame::JobStatus(JobStatus {
                    job_id: job_id.clone(),
                    state: AgentJobState::Running,
                    started_ms,
                });
                let _ = ctx.send_frame(None, frame)?;
                if let Some(proc) = self.running.get_mut(&job_id) {
                    proc.status_sent = true;
                }
            }

            // Stream bounded output pieces inside the 64 KiB `PR-88` unacknowledged window.
            loop {
                let next_piece = {
                    let Some(proc) = self.running.get(&job_id) else {
                        break;
                    };
                    next_output_piece(&proc.kept_chunks, proc.sent_offset, proc.acked_offset, piece_cap, window_cap)
                };
                let Some((stream, offset, data)) = next_piece else {
                    break;
                };
                let len = data.len() as u64;
                let frame =
                    AgentFrame::JobOutput(JobOutput { job_id: job_id.clone(), stream, offset, data: Bytes(data) });
                let _ = ctx.send_frame(None, frame)?;
                if let Some(proc) = self.running.get_mut(&job_id) {
                    proc.sent_offset = proc.sent_offset.saturating_add(len);
                    proc.in_flight_ends.push_back(proc.sent_offset);
                }
            }
        }
        Ok(())
    }

    /// Expires any unstarted job (`Accepted`, or `Running` with an unspent attempt) whose `expires_ms` has
    /// been reached by the agent's `PR-53` server-time estimate (`PR-78`, `PR-146`, `PR-153` item 6).
    fn expire_unstarted_jobs(&mut self, ctx: &mut JobSessionCtx<'_>, server_now_ms: u64) -> Result<(), TransportError> {
        let expired_ids: Vec<Id> = ctx
            .store
            .journal()
            .entries()
            .values()
            .filter(|e| {
                !e.state.is_final()
                    && !self.is_live(&e.job_id)
                    && !self.ending.contains_key(&e.job_id)
                    && expired_at(e.expires_ms, server_now_ms)
            })
            .map(|e| e.job_id.clone())
            .collect();

        for job_id in expired_ids {
            self.finish_unstarted_online(ctx, &job_id, AgentJobState::Expired, None)?;
        }
        Ok(())
    }

    /// Tells the server how the jobs ended whose end neither the journal nor the spool has, at most once on a
    /// connection and at most once in 30 seconds across rapid reconnects (`PR-231`, item 7).
    fn tell_unwritten_ends(&mut self, ctx: &mut JobSessionCtx<'_>) -> Result<(), TransportError> {
        let mono_now = ctx.driver.mono_clock().now_ms();
        let untold = self.ending.iter().filter_map(|(job_id, pending)| match &pending.kind {
            Ending::Journal { result, acked: false, .. }
                if ctx.store.spooled_result(job_id).is_none() && self.can_send_unspooled(job_id, mono_now) =>
            {
                Some((**result).clone())
            }
            _ => None,
        });
        for result in untold.collect::<Vec<_>>() {
            let job_id = result.job_id.clone();
            let _ = ctx.send_frame(None, AgentFrame::JobResult(result))?;
            self.record_unspooled_sent(job_id, mono_now);
        }
        Ok(())
    }

    /// Releases expired 30-second start-request bindings and sends `job.start_request` for eligible unbound
    /// attempts and waiting `Accepted` jobs (`PR-153` items 1, 2, 5).
    fn drive_start_requests(&mut self, ctx: &mut JobSessionCtx<'_>) -> Result<(), TransportError> {
        let mono_now = ctx.driver.mono_clock().now_ms();
        if !ctx.is_connection_alive(mono_now) {
            return Ok(());
        }
        let Some(server_now_ms) = ctx.server_now_ms(mono_now) else {
            return Ok(());
        };

        // 0. End what could not be ended before (`H14-01`: independent per-job deadlines for Journal and Ledger).
        self.write_ends(ctx.driver, ctx.store);
        let due_ledger: Vec<(Id, AgentJobState, Option<CheckRefusal>)> = self
            .ending
            .iter()
            .filter_map(|(job_id, pending)| match &pending.kind {
                Ending::Ledger { state, check } if mono_now >= pending.next_try_mono_ms => {
                    Some((job_id.clone(), *state, check.clone()))
                }
                _ => None,
            })
            .collect();
        for (job_id, state, check) in due_ledger {
            self.finish_unstarted_online(ctx, &job_id, state, check)?;
        }
        self.tell_unwritten_ends(ctx)?;

        // 1. Expire any unstarted jobs that have reached `expires_ms` (`PR-78`, `PR-153` item 6), even on a
        //    connection without `job.start-grant`.
        self.expire_unstarted_jobs(ctx, server_now_ms)?;

        // `WU-39`: no script starts while an update is being installed. The jobs wait and may expire.
        if !ctx.has_start_grant || self.held {
            return Ok(());
        }

        // 2. Unbind any in-flight `job.start_request` whose 30-second answer window elapsed (`PR-153` item 5).
        for attempt in self.attempts.values_mut() {
            if let Some(binding) = attempt.binding
                && !start_answer_in_time(binding.sent_mono_ms, mono_now)
            {
                attempt.binding = None;
            }
        }

        // `SI-68`: with no list, no time or no record nothing can be judged, and nothing is asked for. The jobs wait.
        // That is about scripts, and no request to install updates waits for it (`WU-140`).
        let may_judge = ctx.with_own(|trust, own, driver, time| trust.can_judge(own, driver, time)).is_ok();
        if !may_judge {
            let of_scripts = |attempt: &&mut StartAttempt| attempt.binding.is_none() && !attempt.for_request;
            for attempt in self.attempts.values_mut().filter(of_scripts) {
                attempt.parked = true;
            }
        }

        // PR-76, PR-140: respect effective `jobs_running` ceiling for both resumed attempts and new attempts.
        let max_running = usize::try_from(ctx.limits.jobs_running).unwrap_or(2).min(2);

        // 3. Re-ask for any existing unbound unspent attempt (`PR-153` item 5: same nonce, at most once in
        //    30 s on one connection, immediately on a fresh connection, only while it could start at once).
        let is_due = |a: &StartAttempt| !a.spent && a.binding.is_none() && (may_judge || a.for_request);
        let existing_unbound: Vec<Id> =
            self.attempts.iter().filter(|(_, a)| is_due(a)).map(|(id, _)| id.clone()).collect();

        for job_id in existing_unbound {
            let Some(entry) = ctx.store.journal().get(&job_id).cloned() else {
                self.attempts.remove(&job_id);
                continue;
            };
            if entry.state.is_final() || self.is_live(&job_id) {
                self.attempts.remove(&job_id);
                continue;
            }
            if expired_at(entry.expires_ms, server_now_ms) {
                self.finish_unstarted_online(ctx, &job_id, AgentJobState::Expired, None)?;
                continue;
            }

            // PR-153 item 5: check capacity with this attempt's own running place counted as free.
            let other_bound =
                self.attempts.iter().filter(|(id, a)| *id != &job_id && !a.spent && a.binding.is_some()).count();
            let started = self.started_count();
            if started.saturating_add(other_bound) >= max_running {
                continue;
            }

            let can_ask_now = self.attempts.get(&job_id).is_some_and(|a| match a.last_request {
                None => true,
                Some((last_conn, last_sent)) => {
                    last_conn != ctx.connection_id
                        || mono_now.checked_sub(last_sent).is_some_and(|waited| waited >= START_ANSWER_MS)
                }
            });
            if !can_ask_now {
                continue;
            }

            if !self.may_ask(ctx, &entry)? {
                continue;
            }

            let Some(nonce) = self.attempts.get(&job_id).map(|a| a.nonce) else {
                continue;
            };
            let seq =
                ctx.send_frame(None, AgentFrame::JobStartRequest(StartRequest { job_id: job_id.clone(), nonce }))?;
            if let Some(attempt) = self.attempts.get_mut(&job_id) {
                attempt.binding =
                    Some(RequestBinding { connection_id: ctx.connection_id, request_seq: seq, sent_mono_ms: mono_now });
                attempt.last_request = Some((ctx.connection_id, mono_now));
                attempt.parked = false;
            }
        }

        // 4. Create new attempts for waiting `Accepted` jobs while a running place is free (`PR-76`, `PR-153` item 1).
        let accepted_entries: Vec<_> = ctx.store.journal().accepted_fifo().into_iter().cloned().collect();

        for entry in accepted_entries {
            if self.running_places_used() >= max_running {
                break;
            }
            let job_id = entry.job_id.clone();
            if !may_judge && !entry.is_request() {
                continue;
            }
            if self.attempts.contains_key(&job_id) || self.is_live(&job_id) || self.ending.contains_key(&job_id) {
                continue;
            }
            if expired_at(entry.expires_ms, server_now_ms) {
                self.finish_unstarted_online(ctx, &job_id, AgentJobState::Expired, None)?;
                continue;
            }
            if !self.may_ask(ctx, &entry)? {
                continue;
            }

            let mut raw_nonce = [0u8; 32];
            if ctx.driver.rng().fill_bytes(&mut raw_nonce).is_err() {
                break;
            }
            let nonce = StartNonce(FixedBytes(raw_nonce));
            let seq =
                ctx.send_frame(None, AgentFrame::JobStartRequest(StartRequest { job_id: job_id.clone(), nonce }))?;
            self.attempts.insert(
                job_id,
                StartAttempt {
                    nonce,
                    spent: false,
                    binding: Some(RequestBinding {
                        connection_id: ctx.connection_id,
                        request_seq: seq,
                        sent_mono_ms: mono_now,
                    }),
                    last_request: Some((ctx.connection_id, mono_now)),
                    started: None,
                    parked: false,
                    for_request: entry.is_request(),
                },
            );
        }

        Ok(())
    }

    /// Whether a start may be asked for this waiting job (`PR-144`, item 4; `SI-68`): its files are there, and in
    /// signed-script mode it is judged. A job that never can start ends here.
    fn may_ask(&mut self, ctx: &mut JobSessionCtx<'_>, entry: &JournalEntry) -> Result<bool, TransportError> {
        if entry.is_request() {
            // `PR-231`, item 5: a build without the feature ends what another one has accepted.
            let is_ours = if entry.restart().is_some() {
                self.takes_restarts
            } else {
                self.takes_installs && read_install_names(ctx.driver.storage(), entry).is_ok()
            };
            if !is_ours {
                self.finish_unstarted_online(ctx, &entry.job_id, AgentJobState::FailedToStart, None)?;
                return Ok(false);
            }
            if self.held_installs {
                return Ok(false);
            }
            // One at a time (`WU-144`).
            let other = self.attempts.iter().any(|(id, attempt)| attempt.for_request && *id != entry.job_id);
            return Ok(!other && !self.has_request());
        }
        if self.judge_again.get(&entry.job_id).is_some_and(|again_ms| ctx.driver.mono_clock().now_ms() < *again_ms) {
            return Ok(false);
        }
        let _ = self.judge_again.remove(&entry.job_id);
        let Ok(job) = read_and_verify_job_inputs(ctx.driver.storage(), entry) else {
            self.finish_unstarted_online(ctx, &entry.job_id, AgentJobState::FailedToStart, None)?;
            return Ok(false);
        };
        let started = self.attempts.get(&entry.job_id).and_then(|attempt| attempt.started.as_ref());
        match ctx.with_own(|trust, own, driver, time| trust.judge(&job.asked(), started, own, driver, time)) {
            Ok(_) => Ok(true),
            Err(refusal) => {
                self.refuse(ctx, &entry.job_id, refusal)?;
                Ok(false)
            }
        }
    }

    /// Lets an attempt live on without its binding: it asks again later with the same nonce (`PR-153`, item 5).
    fn unbind(&mut self, job_id: &Id) {
        if let Some(attempt) = self.attempts.get_mut(job_id) {
            attempt.binding = None;
        }
    }

    /// Uses up the statement of a job that is about to start, or judges it again if this attempt has done that already
    /// (`SI-28`; `SI-69`, items 2 and 3).
    fn use_statement(&mut self, ctx: &mut JobSessionCtx<'_>, job_id: &Id, job: &KeptJob) -> Result<(), TrustRefusal> {
        let Some(attempt) = self.attempts.get_mut(job_id) else { return Err(TrustRefusal::NotStored) };
        if attempt.started.is_some() {
            let started = attempt.started.as_ref();
            ctx.with_own(|trust, own, driver, time| trust.judge(&job.asked(), started, own, driver, time)).map(|_| ())
        } else {
            attempt.started = ctx.with_own(|trust, own, driver, time| trust.use_up(&job.asked(), own, driver, time))?;
            Ok(())
        }
    }

    /// Creates the process of a job, and nothing else does (`SI-70`). It is made of the value that was judged (`SI-65`).
    fn create_process(
        driver: &mut dyn AgentDriver,
        _used_up: Leave,
        job: FullOffer,
        output_cap_bytes: u64,
    ) -> Result<ProcessHandle, ProcessError> {
        driver.processes().spawn(ProcessSpec {
            script_rel_path: job_script_path(&job.job_id),
            body: job.script.body,
            job_id: job.job_id,
            interpreter: job.script.interpreter,
            args: job.script.args,
            env: job.script.env,
            stdin: job.script.stdin.map(|stdin| stdin.0),
            timeout_s: job.timeout_s,
            output_cap_bytes,
        })
    }

    /// Takes a request to install updates up (`PR-231`, item 1): the journal says `running` first, and the nonce is used up
    /// before anything is done, as for a script.
    fn start_install(
        &mut self,
        ctx: &mut JobSessionCtx<'_>,
        grant: &StartGrant,
        re: Option<u64>,
        entry: &JournalEntry,
    ) -> Result<(), TransportError> {
        if self.has_request() {
            self.unbind(&grant.job_id);
            return Ok(());
        }
        let updates = match read_install_names(ctx.driver.storage(), entry) {
            Ok(updates) if self.takes_installs => updates,
            _ => return self.finish_unstarted_online(ctx, &grant.job_id, AgentJobState::FailedToStart, None),
        };
        if !self.journal_says_running(ctx, &grant.job_id) || !self.is_still_granted(ctx, grant, re, entry)? {
            return Ok(());
        }
        let _ = self.attempts.remove(&grant.job_id);
        delete_script_file(ctx.driver.storage(), &grant.job_id);
        let request =
            InstallRequest { job_id: grant.job_id.clone(), updates, expires_ms: entry.expires_ms, cancelled: false };
        let started_ms = ctx.driver.wall_clock().unix_ms().min(MAX_JSON_U64);
        self.install = Some(RunningInstall { request, started_ms, status_sent: false });
        self.send_request_status(ctx)
    }

    /// Takes a request to restart up, in the same order (`PR-301`). Nobody sees anything of it yet.
    fn start_restart(
        &mut self,
        ctx: &mut JobSessionCtx<'_>,
        grant: &StartGrant,
        re: Option<u64>,
        entry: &JournalEntry,
        away_sessions: AwaySessions,
    ) -> Result<(), TransportError> {
        if self.has_request() {
            self.unbind(&grant.job_id);
            return Ok(());
        }
        if !self.takes_restarts {
            return self.finish_unstarted_online(ctx, &grant.job_id, AgentJobState::FailedToStart, None);
        }
        if !self.journal_says_running(ctx, &grant.job_id) || !self.is_still_granted(ctx, grant, re, entry)? {
            return Ok(());
        }
        let _ = self.attempts.remove(&grant.job_id);
        let request = RestartRequest {
            job_id: grant.job_id.clone(),
            expires_ms: entry.expires_ms,
            away_sessions,
            is_cancelled: false,
            is_recovered: false,
        };
        let started_ms = Some(ctx.driver.wall_clock().unix_ms().min(MAX_JSON_U64));
        self.restart = Some(RunningRestart { request, started_ms, status_sent: false });
        self.send_request_status(ctx)
    }

    /// Ends the request to restart that runs.
    fn end_restart(
        &mut self,
        state: AgentJobState,
        end: Option<RestartEnd>,
        driver: &dyn AgentDriver,
        store: &mut AgentStore,
    ) {
        let Some(restart) = self.restart.take() else { return };
        let result = JobResult {
            job_id: restart.request.job_id,
            state,
            exit_code: None,
            started_ms: restart.started_ms,
            finished_ms: driver.wall_clock().unix_ms().min(MAX_JSON_U64),
            output_bytes: 0,
            output_kept_bytes: 0,
            output_sha256: Sha256Hex::of(b""),
            check: None,
            updates: None,
            restart: end,
        };
        self.keep_end(driver, store, &result, &[]);
    }

    /// Writes `running` into the journal, durably (`PR-141`). Without that nothing starts, and the attempt asks again.
    fn journal_says_running(&mut self, ctx: &mut JobSessionCtx<'_>, job_id: &Id) -> bool {
        let written = ctx.store.journal_mut().mark_running(ctx.driver.storage(), job_id, ctx.driver.rng());
        if let Err(StoreError::Storage(error)) = &written {
            ctx.driver.log().record(LogEvent::StoreFailure { area: "journal", error: *error });
        }
        if written.is_err() {
            self.unbind(job_id);
        }
        written.is_ok()
    }

    /// `PR-153`, item 4, the second check, right after the journal was written. If it fails the job starts nothing: it is
    /// over, or its attempt asks again.
    fn is_still_granted(
        &mut self,
        ctx: &mut JobSessionCtx<'_>,
        grant: &StartGrant,
        re: Option<u64>,
        entry: &JournalEntry,
    ) -> Result<bool, TransportError> {
        let mono_ms = ctx.driver.mono_clock().now_ms();
        let _ = ctx.poll_resume(mono_ms);
        let server_now_ms = ctx.server_now_ms(mono_ms);
        let alive = ctx.is_connection_alive(mono_ms);
        let attempt = self.attempts.get(&grant.job_id);
        let (connection_id, expires_ms) = (ctx.connection_id, entry.expires_ms);
        if Self::check_start_grant(attempt, grant, re, connection_id, alive, mono_ms, server_now_ms, expires_ms) {
            return Ok(true);
        }
        if server_now_ms.is_some_and(|now| expired_at(expires_ms, now)) {
            self.finish_unstarted_online(ctx, &grant.job_id, AgentJobState::Expired, None)?;
        } else {
            self.unbind(&grant.job_id);
        }
        Ok(false)
    }

    /// Says that the request runs, once (`PR-79`).
    fn send_request_status(&mut self, ctx: &mut JobSessionCtx<'_>) -> Result<(), TransportError> {
        let install = self.install.as_mut().filter(|install| !install.status_sent);
        let restart = self.restart.as_mut().filter(|restart| !restart.status_sent);
        let (job_id, started_ms, sent) = match (install, restart) {
            (Some(install), _) => (&install.request.job_id, install.started_ms, &mut install.status_sent),
            (None, Some(restart)) => {
                (&restart.request.job_id, restart.started_ms.unwrap_or_default(), &mut restart.status_sent)
            }
            (None, None) => return Ok(()),
        };
        let status = JobStatus { job_id: job_id.clone(), state: AgentJobState::Running, started_ms };
        let _ = ctx.send_frame(None, AgentFrame::JobStatus(status))?;
        *sent = true;
        Ok(())
    }

    /// Ends the request that runs.
    fn end_install(
        &mut self,
        state: AgentJobState,
        answers: Option<Vec<InstallAnswer>>,
        driver: &dyn AgentDriver,
        store: &mut AgentStore,
    ) {
        let Some(install) = self.install.take() else { return };
        let result = JobResult {
            job_id: install.request.job_id,
            state,
            exit_code: None,
            started_ms: Some(install.started_ms),
            finished_ms: driver.wall_clock().unix_ms().min(MAX_JSON_U64),
            output_bytes: 0,
            output_kept_bytes: 0,
            output_sha256: Sha256Hex::of(b""),
            check: None,
            updates: answers,
            restart: None,
        };
        self.keep_end(driver, store, &result, &[]);
    }

    /// Whether the agent has room for one more job whose result can take `reserved` bytes (`PR-76`, `PR-81`, `Q-98`).
    fn has_room(
        reserved: usize,
        server_now_ms: u64,
        limits: &EffectiveLimits,
        driver: &dyn AgentDriver,
        store: &mut AgentStore,
    ) -> Result<(), AckReason> {
        // PR-81: prune any already-acked expired entries before checking journal capacity.
        let _ = store.journal_mut().prune_expired(driver.storage(), server_now_ms, driver.rng());

        // PR-76, PR-140: enforce maximum held unfinished jobs (`<= 4`).
        let max_held = usize::try_from(limits.jobs_held).unwrap_or(4).min(4);
        if store.journal().active_count() >= max_held {
            return Err(AckReason::Busy);
        }

        // PR-81: enforce 4,096-entry journal ceiling; never evict an existing entry.
        if store.journal().len() >= JOURNAL_ENTRIES {
            return Err(AckReason::JournalFull);
        }

        // Q-98 / P1.5c: ensure offline spool has room for all already-active jobs PLUS this offer.
        let (active, active_bytes) = (store.journal().active_count(), store.journal().active_reserved_bytes());
        let needed_bytes = MIN_RESULT_RESERVATION_BYTES.saturating_add(reserved);
        if store.can_accept_new_work_with_reserved(active, active_bytes, needed_bytes) {
            return Ok(());
        }
        driver.log().record(LogEvent::SpoolFull { entries: store.spool_len(), bytes: store.spool_bytes() });
        Err(AckReason::JournalFull)
    }

    /// Sends any unacknowledged final journal result that is not held in `results.spool` (fallback if spool
    /// was full when the job finished), at most once on a connection and at most once in 30 seconds across rapid
    /// reconnects (`PR-231`, item 7).
    fn flush_unspooled_journal_results(&mut self, ctx: &mut JobSessionCtx<'_>) -> Result<(), TransportError> {
        let mono_now = ctx.driver.mono_clock().now_ms();
        let unacked: Vec<JobResult> = ctx
            .store
            .journal()
            .unacked_final_entries()
            .into_iter()
            .filter(|e| ctx.store.spooled_result(&e.job_id).is_none() && self.can_send_unspooled(&e.job_id, mono_now))
            .filter_map(|e| e.result.clone())
            .collect();

        for res in unacked {
            let id = res.job_id.clone();
            // F605: if `output.spool` survived a transient `results.spool` write failure, try re-spooling
            // it now so `flush_spooled_results` streams `JobOutput` before `JobResult` (`PR-85`, `PR-129`).
            if res.output_kept_bytes > 0
                && let Ok((chunks, _)) = read_raw_output_spool(ctx.driver.storage(), &id)
                && Self::spool(ctx.driver, ctx.store, &res, &chunks)
            {
                continue;
            }
            let _ = ctx.send_frame(None, AgentFrame::JobResult(res))?;
            self.record_unspooled_sent(id, mono_now);
        }
        Ok(())
    }

    fn apply_refusal(
        &mut self,
        ctx: &mut JobSessionCtx<'_>,
        job_id: &Id,
        reason: StartRefusalReason,
    ) -> Result<(), TransportError> {
        // PR-154: act on a refusal ONLY while the job has an attempt whose nonce is not spent.
        if !self.has_unspent_attempt(job_id) {
            return Ok(());
        }
        self.finish_unstarted_online(ctx, job_id, reason.outcome(), None)
    }
}

impl JobOfferHandler for JobEngine {
    fn preserve_orphan_params(&mut self, job_ids: &BTreeSet<Id>) {
        self.preserve_orphan_params = job_ids.clone();
    }

    fn on_startup(&mut self, driver: &dyn AgentDriver, store: &mut AgentStore) {
        self.recover_on_startup(driver, store);
    }

    fn lookup_known_job(&self, store: &AgentStore, job_id: &Id) -> Option<AgentJobState> {
        self.unwritten_end(job_id).map(|result| result.state).or_else(|| store.journal().get(job_id).map(|e| e.state))
    }

    fn active_job_count(&self, store: &AgentStore) -> usize {
        store.journal().active_count()
    }

    fn active_reserved_bytes(&self, store: &AgentStore) -> usize {
        store.journal().active_reserved_bytes()
    }

    fn on_valid_offer(&mut self, offer: FullOffer, _server_now_ms: u64) -> JobAck {
        JobAck::Refused { job_id: offer.job_id, reason: AckReason::Busy }
    }

    fn on_offer_checked(
        &mut self,
        offer: FullOffer,
        signed: Option<KeptSignature>,
        server_now_ms: u64,
        limits: &EffectiveLimits,
        driver: &mut dyn AgentDriver,
        store: &mut AgentStore,
    ) -> JobAck {
        let effective_cap = offer.output_cap_bytes.min(limits.output_cap_bytes).min(OUTPUT_CAP_BYTES);
        let reserved = usize::try_from(effective_cap).unwrap_or(usize::MAX);
        if let Err(reason) = Self::has_room(reserved, server_now_ms, limits, driver, store) {
            return JobAck::Refused { job_id: offer.job_id, reason };
        }

        // PR-74 rule 4, PR-135, PR-138, PR-144 item 4: durably write script -> params.bin -> journal.cache.
        let os_family = driver.os_info().family;
        let journal = store.journal_mut();
        match journal.accept_offer(driver.storage(), &offer, signed.as_ref(), os_family, effective_cap, driver.rng()) {
            Ok(()) => JobAck::Accepted { job_id: offer.job_id },
            Err(StoreError::Storage(se)) => {
                driver.log().record(LogEvent::StoreFailure { area: "journal", error: se });
                JobAck::Refused { job_id: offer.job_id, reason: AckReason::JournalFull }
            }
            // It fits no file of this agent, and never will: a statement larger than any that a check would take.
            Err(StoreError::EncodeFailed) => JobAck::Refused { job_id: offer.job_id, reason: AckReason::Invalid },
            Err(_) => JobAck::Refused { job_id: offer.job_id, reason: AckReason::JournalFull },
        }
    }

    fn on_install_offer(
        &mut self,
        offer: InstallOffer,
        server_now_ms: u64,
        limits: &EffectiveLimits,
        driver: &mut dyn AgentDriver,
        store: &mut AgentStore,
    ) -> JobAck {
        let job_id = offer.job_id.clone();
        let refused = |reason| JobAck::Refused { job_id: job_id.clone(), reason };
        if !self.takes_installs {
            return refused(AckReason::Unsupported);
        }
        if let Err(reason) = Self::has_room(MAX_RESULT_RECORD_BYTES, server_now_ms, limits, driver, store) {
            return refused(reason);
        }
        match store.journal_mut().accept_install(driver.storage(), &offer, driver.rng()) {
            Ok(()) => JobAck::Accepted { job_id },
            Err(error) => {
                if let StoreError::Storage(error) = error {
                    driver.log().record(LogEvent::StoreFailure { area: "journal", error });
                }
                refused(AckReason::JournalFull)
            }
        }
    }

    fn take_installs(&mut self, takes: bool) {
        self.takes_installs = takes;
    }

    fn on_restart_offer(
        &mut self,
        offer: RestartOffer,
        server_now_ms: u64,
        limits: &EffectiveLimits,
        driver: &mut dyn AgentDriver,
        store: &mut AgentStore,
    ) -> JobAck {
        let job_id = offer.job_id.clone();
        let refused = |reason| JobAck::Refused { job_id: job_id.clone(), reason };
        if !self.takes_restarts {
            return refused(AckReason::Unsupported);
        }
        if let Err(reason) = Self::has_room(0, server_now_ms, limits, driver, store) {
            return refused(reason);
        }
        match store.journal_mut().accept_restart(driver.storage(), &offer, driver.rng()) {
            Ok(()) => JobAck::Accepted { job_id },
            Err(error) => {
                if let StoreError::Storage(error) = error {
                    driver.log().record(LogEvent::StoreFailure { area: "journal", error });
                }
                refused(AckReason::JournalFull)
            }
        }
    }

    fn take_restarts(&mut self, takes: bool) {
        self.takes_restarts = takes;
    }

    fn restart_request(&self) -> Option<&RestartRequest> {
        self.restart.as_ref().map(|restart| &restart.request)
    }

    fn on_restart_ended(&mut self, outcome: RequestOutcome, driver: &dyn AgentDriver, store: &mut AgentStore) {
        let (state, end) = match outcome {
            RequestOutcome::Interrupted => (AgentJobState::Interrupted, None),
            // What came of it says more than that somebody cancelled it: after the call a cancel changes nothing.
            RequestOutcome::Ended(end) if end == RestartEnd::not_restarted(RestartReason::Cancelled) => {
                (AgentJobState::Cancelled, Some(end))
            }
            RequestOutcome::Ended(end) => (AgentJobState::Finished, Some(end)),
        };
        self.end_restart(state, end, driver, store);
    }

    fn works_beside_restart(&self) -> bool {
        let is_other = |(job_id, attempt): (&Id, &StartAttempt)| {
            !attempt.spent && !attempt.parked && self.restart.as_ref().is_none_or(|own| own.request.job_id != *job_id)
        };
        !self.running.is_empty() || self.install.is_some() || self.attempts.iter().any(is_other)
    }

    fn install_request(&self) -> Option<&InstallRequest> {
        self.install.as_ref().map(|install| &install.request)
    }

    fn on_install_ended(&mut self, answers: Vec<InstallAnswer>, driver: &dyn AgentDriver, store: &mut AgentStore) {
        let cancelled = self.install.as_ref().is_some_and(|install| install.request.cancelled);
        let state = if cancelled { AgentJobState::Cancelled } else { AgentJobState::Finished };
        self.end_install(state, Some(answers), driver, store);
    }

    fn on_known_offer(
        &mut self,
        job_id: &Id,
        reminder_received: Option<u64>,
        ctx: &mut JobSessionCtx<'_>,
    ) -> Result<(), TransportError> {
        // The server asks for an end that the journal does not have yet (`PR-89`, `PR-136`, `PR-148`, `PR-231` item 7).
        if let Some(PendingEnding { kind: Ending::Journal { result, acked, .. }, .. }) = self.ending.get_mut(job_id) {
            if ctx.store.spooled_result(job_id).is_some() {
                apply_spooled_reminder(ctx.flush_states, job_id, result.output_kept_bytes, reminder_received);
            } else {
                *acked = false;
                let result = (**result).clone();
                let _ = ctx.send_frame(None, AgentFrame::JobResult(result))?;
                self.record_unspooled_sent(job_id.clone(), ctx.driver.mono_clock().now_ms());
            }
            return Ok(());
        }
        if let Some(entry) = ctx.store.journal().get(job_id).cloned() {
            if entry.state.is_final() {
                if let Some(result) = entry.result {
                    if ctx.store.spooled_result(job_id).is_some() {
                        // Still in `results.spool`: update flush offset so `flush_spooled_results` continues
                        // from `reminder.received` (`PR-89`) and resends `job.result`.
                        apply_spooled_reminder(ctx.flush_states, job_id, result.output_kept_bytes, reminder_received);
                    } else {
                        // PR-148: already acknowledged once (spool gone, server forgot after restore) or
                        // unspooled fallback — resend `job.result` directly, waiving PR-129 output check.
                        let _ = ctx.send_frame(None, AgentFrame::JobResult(result))?;
                        if !entry.result_acked {
                            self.record_unspooled_sent(job_id.clone(), ctx.driver.mono_clock().now_ms());
                        }
                    }
                }
                return Ok(());
            }

            if let Some(proc) = self.running.get_mut(job_id)
                && let Some(received) = reminder_received
            {
                // PR-89: resume live output streaming from the server's `received` offset.
                let acked = received.min(proc.output_kept_bytes);
                proc.acked_offset = acked;
                proc.sent_offset = acked;
                proc.in_flight_ends.clear();
                self.stream_live_outputs(ctx)?;
            }
        }
        Ok(())
    }

    fn on_session_started(&mut self, ctx: &mut JobSessionCtx<'_>) -> Result<(), TransportError> {
        (self.offline_since_ms, self.cut_off) = (None, false);
        // Reset live streaming send offsets to last acknowledged offsets for the new connection.
        for proc in self.running.values_mut() {
            proc.sent_offset = proc.acked_offset;
            proc.in_flight_ends.clear();
        }
        let mono_now = ctx.driver.mono_clock().now_ms();
        if let Some(server_now_ms) = ctx.server_now_ms(mono_now) {
            let _ = ctx.store.journal_mut().prune_expired(ctx.driver.storage(), server_now_ms, ctx.driver.rng());
        }
        self.poll_running_processes(ctx.driver, ctx.store, Some(ctx.flush_states));
        self.prune_unspooled_sent_times(ctx.store);
        self.stream_live_outputs(ctx)?;
        self.send_request_status(ctx)?;
        self.flush_unspooled_journal_results(ctx)?;
        self.drive_start_requests(ctx)?;
        Ok(())
    }

    fn on_session_tick(&mut self, ctx: &mut JobSessionCtx<'_>) -> Result<(), TransportError> {
        let mono_now = ctx.driver.mono_clock().now_ms();
        if let Some(server_now_ms) = ctx.server_now_ms(mono_now) {
            let _ = ctx.store.journal_mut().prune_expired(ctx.driver.storage(), server_now_ms, ctx.driver.rng());
        }
        self.poll_running_processes(ctx.driver, ctx.store, Some(ctx.flush_states));
        self.prune_unspooled_sent_times(ctx.store);
        self.stream_live_outputs(ctx)?;
        self.flush_unspooled_journal_results(ctx)?;
        self.drive_start_requests(ctx)?;
        Ok(())
    }

    fn on_session_ended(&mut self, _driver: &mut dyn AgentDriver, store: &mut AgentStore) {
        // PR-147, PR-153 item 5: disconnect invalidates every connection binding while preserving the
        // in-memory attempt nonces so this still-waiting process can resume its grant on reconnect.
        for attempt in self.attempts.values_mut() {
            attempt.binding = None;
        }
        self.unspooled_sent.clear();
        self.prune_unspooled_sent_times(store);
    }

    fn on_offline_tick(&mut self, driver: &mut dyn AgentDriver, store: &mut AgentStore) {
        // PR-108, PR-78, TM-15: finish already-running jobs offline, NEVER start any waiting job!
        self.poll_running_processes(driver, store, None);
        let now = driver.mono_clock().now_ms();
        let since = *self.offline_since_ms.get_or_insert(now);
        self.cut_off = now.saturating_sub(since) >= PLACE_KEPT_OFFLINE_MS;
    }

    fn on_job_start_grant(
        &mut self,
        grant: StartGrant,
        re: Option<u64>,
        ctx: &mut JobSessionCtx<'_>,
    ) -> Result<(), TransportError> {
        let Some(entry_snapshot) = ctx.store.journal().get(&grant.job_id).cloned() else {
            // PR-153 item 7: grant for unknown job does nothing and sends no error.
            return Ok(());
        };
        if entry_snapshot.state.is_final() || self.is_live(&grant.job_id) {
            return Ok(());
        }

        // PR-153 item 4, CHECK 1 (when the grant is read).
        let mono_1 = ctx.driver.mono_clock().now_ms();
        let ok_1 = Self::check_start_grant(
            self.attempts.get(&grant.job_id),
            &grant,
            re,
            ctx.connection_id,
            ctx.is_connection_alive(mono_1),
            mono_1,
            ctx.server_now_ms(mono_1),
            entry_snapshot.expires_ms,
        );
        if !ok_1 {
            // PR-153 item 5 & 7: a frame failing the first check changes nothing (does not unbind!).
            return Ok(());
        }
        if self.held || (entry_snapshot.is_request() && self.held_installs) {
            // `WU-39`: an update is being installed. The attempt keeps its nonce and asks again afterwards.
            self.unbind(&grant.job_id);
            return Ok(());
        }

        if entry_snapshot.is_install() {
            return self.start_install(ctx, &grant, re, &entry_snapshot);
        }
        if let Some(away_sessions) = entry_snapshot.restart() {
            return self.start_restart(ctx, &grant, re, &entry_snapshot, away_sessions);
        }

        // PR-144 item 4: verify parameter file & script file integrity before committing `running`. They are read once:
        // what is judged below is what runs (`SI-65`).
        let Ok(job) = read_and_verify_job_inputs(ctx.driver.storage(), &entry_snapshot) else {
            return self.finish_unstarted_online(ctx, &grant.job_id, AgentJobState::FailedToStart, None);
        };

        // `SI-69`, items 2 and 3: the statement is used up, durably, before the journal says `running`.
        if let Err(refusal) = self.use_statement(ctx, &grant.job_id, &job) {
            return self.refuse(ctx, &grant.job_id, refusal);
        }

        // PR-141, PR-153 item 4: durably write `running` to `journal.cache` BEFORE creating the process
        // (unless the journal already says `running`).
        if let Err(err) = ctx.store.journal_mut().mark_running(ctx.driver.storage(), &grant.job_id, ctx.driver.rng()) {
            if let StoreError::Storage(se) = err {
                ctx.driver.log().record(LogEvent::StoreFailure { area: "journal", error: se });
            }
            self.unbind(&grant.job_id);
            return Ok(());
        }

        // PR-153 item 4, CHECK 2 (immediately after durable journal write, with NOTHING awaited before spawn).
        // Also re-check for any machine resume event that occurred during the durable write (`PR-53`, `TM-52`).
        let mono_2 = ctx.driver.mono_clock().now_ms();
        let _ = ctx.poll_resume(mono_2);
        let conn_alive_2 = ctx.is_connection_alive(mono_2);
        let server_now_2 = ctx.server_now_ms(mono_2);
        let ok_2 = Self::check_start_grant(
            self.attempts.get(&grant.job_id),
            &grant,
            re,
            ctx.connection_id,
            conn_alive_2,
            mono_2,
            server_now_2,
            entry_snapshot.expires_ms,
        );
        if !ok_2 {
            // Do NOT create a process!
            if server_now_2.is_some_and(|now| expired_at(entry_snapshot.expires_ms, now)) {
                return self.finish_unstarted_online(ctx, &grant.job_id, AgentJobState::Expired, None);
            }
            self.unbind(&grant.job_id);
            return Ok(());
        }

        // `SI-69`, item 5: the last judgement, by the clocks, the name, the list and the ledger of this moment.
        let started = self.attempts.get(&grant.job_id).and_then(|attempt| attempt.started.as_ref());
        let leave = match ctx.with_own(|trust, own, driver, time| trust.leave(&job.asked(), started, own, driver, time))
        {
            Ok(leave) => leave,
            Err(refusal) => return self.refuse(ctx, &grant.job_id, refusal),
        };

        // Consume (spend) the nonce atomically BEFORE spawning (`PR-147`, `PR-153` item 4).
        if let Some(attempt) = self.attempts.get_mut(&grant.job_id) {
            attempt.spent = true;
            attempt.binding = None;
        }

        let timeout_s = job.offer.timeout_s;
        let rule = leave.rule();
        match Self::create_process(ctx.driver, leave, job.offer, entry_snapshot.reserved_bytes()) {
            Ok(handle) => {
                let started_ms = ctx.driver.wall_clock().unix_ms().min(MAX_JSON_U64);
                let started_mono_ms = ctx.driver.mono_clock().now_ms();

                // PR-144 item 4: delete parameter file as soon as the process is created.
                delete_params_file(ctx.driver.storage(), &grant.job_id);
                let _ = self.attempts.remove(&grant.job_id);

                let proc = RunningProcess::new(
                    handle,
                    rule,
                    started_ms,
                    started_mono_ms,
                    timeout_s,
                    entry_snapshot.reserved_bytes(),
                );
                self.running.insert(grant.job_id.clone(), proc);

                // PR-79, PR-129: send `job.status` when the process starts (before any `job.output`).
                let status = JobStatus { job_id: grant.job_id.clone(), state: AgentJobState::Running, started_ms };
                let _ = ctx.send_frame(None, AgentFrame::JobStatus(status))?;
                if let Some(running) = self.running.get_mut(&grant.job_id) {
                    running.status_sent = true;
                }
                Ok(())
            }
            // The attempt goes with the end, which asks it whether its run is counted already (`SI-86`).
            Err(_) => self.finish_unstarted_online(ctx, &grant.job_id, AgentJobState::FailedToStart, None),
        }
    }

    fn on_job_start_refusal(
        &mut self,
        refusal: StartRefusal,
        _re: Option<u64>,
        ctx: &mut JobSessionCtx<'_>,
    ) -> Result<(), TransportError> {
        self.apply_refusal(ctx, &refusal.job_id, refusal.reason)
    }

    fn on_job_cancel(&mut self, job_id: &Id, ctx: &mut JobSessionCtx<'_>) -> Result<(), TransportError> {
        // Case 1: process is currently running (`PR-82`, `PR-156` item 5).
        if let Some(mut proc) = self.running.remove(job_id) {
            let mut spool_dirty = false;
            if let Ok(chunks) = ctx.driver.processes().drain_output(proc.handle)
                && !chunks.is_empty()
                && proc.ingest_chunks(chunks)
            {
                spool_dirty = true;
            }
            let discarded_before = ctx.driver.processes().drain_discarded_bytes(proc.handle);
            if discarded_before > 0 {
                proc.output_bytes = proc.output_bytes.saturating_add(discarded_before);
                spool_dirty = true;
            }
            let _ = ctx.driver.processes().kill_tree(proc.handle);
            if let Ok(chunks) = ctx.driver.processes().drain_output(proc.handle)
                && !chunks.is_empty()
                && proc.ingest_chunks(chunks)
            {
                spool_dirty = true;
            }
            let discarded_after = ctx.driver.processes().drain_discarded_bytes(proc.handle);
            if discarded_after > 0 {
                proc.output_bytes = proc.output_bytes.saturating_add(discarded_after);
                spool_dirty = true;
            }
            if spool_dirty
                && let Err(err) = write_live_output_spool(
                    ctx.driver.storage(),
                    job_id,
                    &proc.kept_chunks,
                    proc.output_bytes,
                    ctx.driver.rng(),
                )
            {
                Self::log_live_output_spool_error(ctx.driver, err);
            }
            let res = self.record_running_final(
                ctx.driver,
                ctx.store,
                Some(ctx.flush_states),
                job_id,
                &proc,
                (AgentJobState::Cancelled, None),
            );
            let mono_now = ctx.driver.mono_clock().now_ms();
            if ctx.store.spooled_result(job_id).is_none() && self.can_send_unspooled(job_id, mono_now) {
                let _ = ctx.send_frame(None, AgentFrame::JobResult(res))?;
                self.record_unspooled_sent(job_id.clone(), mono_now);
            }
            return Ok(());
        }

        // `PR-231`, item 3: the update engine ends the request with its next tick, and says what became of each name.
        if let Some(install) = self.install.as_mut().filter(|install| install.request.job_id == *job_id) {
            install.request.cancelled = true;
            return Ok(());
        }
        if let Some(restart) = self.restart.as_mut().filter(|restart| restart.request.job_id == *job_id) {
            restart.request.is_cancelled = true;
            return Ok(());
        }

        // Case 2: job is in journal and non-final with no process created yet (`PR-156` items 5 & 6).
        if let Some(entry) = ctx.store.journal().get(job_id)
            && !entry.state.is_final()
        {
            return self.finish_unstarted_online(ctx, job_id, AgentJobState::Cancelled, None);
        }

        // Case 3: final or unknown job -> no-op (`PR-82`, `PR-156` item 5).
        Ok(())
    }

    fn on_job_output_ack(
        &mut self,
        job_id: &Id,
        received: u64,
        ctx: &mut JobSessionCtx<'_>,
    ) -> Result<(), TransportError> {
        if let Some(proc) = self.running.get_mut(job_id) {
            let clamped = received.min(proc.output_kept_bytes);
            let matched_boundary = proc.in_flight_ends.iter().any(|&end| end == clamped);
            while let Some(&front) = proc.in_flight_ends.front() {
                if front <= clamped {
                    let _ = proc.in_flight_ends.pop_front();
                } else {
                    break;
                }
            }
            if clamped > proc.acked_offset {
                proc.acked_offset = clamped;
            }
            if proc.acked_offset > proc.sent_offset {
                proc.sent_offset = proc.acked_offset;
            } else if clamped < proc.sent_offset && !matched_boundary {
                // PR-87: server rejected an overlapping lower-offset piece and reported its current total;
                // rewind `sent_offset` to `clamped` so the unacknowledged tail is retransmitted cleanly.
                proc.sent_offset = clamped;
                proc.in_flight_ends.clear();
            }
            self.stream_live_outputs(ctx)?;
        }
        Ok(())
    }

    fn on_job_result_ack(
        &mut self,
        job_id: &Id,
        server_now_ms: Option<u64>,
        driver: &mut dyn AgentDriver,
        store: &mut AgentStore,
    ) {
        self.unspooled_sent.remove(job_id);
        self.unspooled_sent_at_mono_ms.remove(job_id);
        if let Some(PendingEnding { kind: Ending::Journal { output, acked, .. }, .. }) = self.ending.get_mut(job_id) {
            *acked = true;
            output.clear();
        }
        let remove_job_dir = store.spooled_result(job_id).is_none();
        if let Err(StoreError::Storage(se)) =
            store.journal_mut().mark_result_acked(driver.storage(), job_id, server_now_ms, remove_job_dir, driver.rng())
        {
            driver.log().record(LogEvent::StoreFailure { area: "journal", error: se });
        }
    }

    fn on_server_error(
        &mut self,
        code: &str,
        re: Option<u64>,
        ctx: &mut JobSessionCtx<'_>,
    ) -> Result<(), TransportError> {
        let Some(re_seq) = re else {
            return Ok(());
        };

        // Find any unspent attempt bound to `(ctx.connection_id, re_seq)` (`PR-154`).
        let matched_job_id = self
            .attempts
            .iter()
            .find(|(_, a)| {
                !a.spent
                    && matches!(
                        a.binding,
                        Some(b) if b.connection_id == ctx.connection_id && b.request_seq == re_seq
                    )
            })
            .map(|(id, _)| id.clone());

        let Some(job_id) = matched_job_id else {
            return Ok(());
        };

        if code == ErrorFrame::NOT_ALLOWED {
            // PR-154: `error` with `not_allowed` naming the bound request is treated as `ended` (`Cancelled`).
            self.apply_refusal(ctx, &job_id, StartRefusalReason::Ended)
        } else {
            // PR-154: any other `error` in answer to a request is item 5 of PR-153 (unbind; ask again after 30 s
            // or on reconnect, starting nothing meanwhile).
            if let Some(attempt) = self.attempts.get_mut(&job_id) {
                attempt.binding = None;
                // `WU-144`: a request that is told "not now" holds no place until it asks again.
                attempt.parked = attempt.for_request;
            }
            Ok(())
        }
    }

    fn on_device_revoked(&mut self, driver: &mut dyn AgentDriver, store: &mut AgentStore, trust: &mut TrustKeeper) {
        // PR-112: `AgentLoop::handle_revoked` has already killed all running process trees; discard all
        // attempts and mark every running & accepted job `cancelled` so none ever starts.
        self.attempts.clear();
        self.unspooled_sent.clear();
        self.unspooled_sent_at_mono_ms.clear();

        let running_jobs = std::mem::take(&mut self.running);
        for (job_id, proc) in running_jobs {
            let _ = self.record_running_final(driver, store, None, &job_id, &proc, (AgentJobState::Cancelled, None));
        }

        self.end_install(AgentJobState::Cancelled, None, driver, store);
        // `WU-177`, item 6. What Windows has accepted by then is not reported.
        self.end_restart(AgentJobState::Cancelled, None, driver, store);

        let unstarted_ids: Vec<Id> =
            store.journal().entries().values().filter(|e| !e.state.is_final()).map(|e| e.job_id.clone()).collect();
        for job_id in unstarted_ids {
            let _ = self.record_unstarted_final(driver, store, trust, &job_id, AgentJobState::Cancelled, None);
        }
    }

    fn on_new_device_reset(&mut self) {
        self.attempts.clear();
        self.running.clear();
        (self.install, self.restart) = (None, None);
        self.ending.clear();
        self.unspooled_sent.clear();
        self.unspooled_sent_at_mono_ms.clear();
    }

    fn next_wake_mono_ms(&self, mono_now_ms: u64, server_now_ms: Option<u64>, store: &AgentStore) -> Option<u64> {
        let mut earliest: Option<u64> = None;
        let mut consider = |t: u64| {
            earliest = Some(match earliest {
                Some(cur) => cur.min(t),
                None => t,
            });
        };

        for proc in self.running.values() {
            consider(proc.deadline_mono_ms());
            // Poll running processes frequently (every 50 ms at most) to drain output and reap exits promptly.
            consider(mono_now_ms.saturating_add(50));
        }

        // H14-01: schedule wakeups for per-job unwritten journal/ledger retry deadlines.
        for pending in self.ending.values() {
            match pending.kind {
                Ending::Journal { .. } => consider(pending.next_try_mono_ms),
                Ending::Ledger { .. } => {
                    if server_now_ms.is_some() {
                        consider(pending.next_try_mono_ms);
                    }
                }
            }
        }

        // Only consider start-request timers and expiry deadlines when online with a valid server-time estimate
        // (`TM-41`: prevents 1 ms busy-spinning while offline or when an attempt cannot currently ask).
        if let Some(now_ms) = server_now_ms {
            for attempt in self.attempts.values() {
                if attempt.spent {
                    continue;
                }
                if let Some(binding) = attempt.binding {
                    let due = binding.sent_mono_ms.saturating_add(START_ANSWER_MS);
                    if due > mono_now_ms {
                        consider(due);
                    }
                } else if let Some((_, last_sent)) = attempt.last_request {
                    let due = last_sent.saturating_add(START_ANSWER_MS);
                    if due > mono_now_ms {
                        consider(due);
                    }
                }
            }

            for entry in store.journal().entries().values() {
                if !entry.state.is_final() && !self.is_live(&entry.job_id) {
                    let rem = entry.expires_ms.saturating_sub(now_ms);
                    if rem > 0 {
                        consider(mono_now_ms.saturating_add(rem));
                    }
                }
            }

            for (job_id, &sent_at) in &self.unspooled_sent_at_mono_ms {
                if !self.unspooled_sent.contains(job_id) {
                    let due = sent_at.saturating_add(END_AGAIN_MS);
                    if due > mono_now_ms {
                        consider(due);
                    }
                }
            }
        }

        earliest
    }

    fn jobs_running(&self) -> u32 {
        self.running_count()
    }

    fn is_busy_for_update(&self) -> bool {
        // PR-130, PR-153 item 1: a job with an attempt counts as running for PR-130 so no update installs
        // between a grant and its process.
        !self.running.is_empty() || self.has_request() || self.active_attempt_count() > 0
    }

    fn holds_machine(&self) -> bool {
        self.has_script_at_work()
    }

    fn hold_starts(&mut self, held: bool, held_installs: bool) {
        self.held = held;
        self.held_installs = held_installs;
    }

    fn running_of_rule(&self, withdrawn: &WithdrawnRule) -> Vec<Id> {
        let is_of = |rule: &WithdrawnRule| rule.rule_id == withdrawn.rule_id && rule.signed_ms <= withdrawn.signed_ms;
        let of_rule = self.running.iter().filter(|(_, proc)| proc.rule.as_ref().is_some_and(is_of));
        of_rule.map(|(job_id, _)| job_id.clone()).collect()
    }

    fn on_trust_changed(&mut self, driver: &dyn AgentDriver, store: &mut AgentStore, trust: &mut TrustKeeper) -> usize {
        for pending in self.ending.values_mut() {
            if matches!(pending.kind, Ending::Ledger { .. }) {
                pending.next_try_mono_ms = 0;
            }
        }
        self.judge_again.clear();
        // `SI-72`: while the record cannot be read, the PC may have left the mode.
        if !matches!(trust.trust(), Trust::In(_)) {
            return 0;
        }
        // An entry that says `running` without a process is one whose start was cut off.
        let waiting: Vec<Id> = store
            .journal()
            .entries()
            .values()
            .filter(|entry| !entry.state.is_final() && !self.is_live(&entry.job_id))
            .map(|entry| entry.job_id.clone())
            .filter(|job_id| came_unsigned(driver.storage(), job_id))
            .collect();
        for job_id in &waiting {
            let check = Some(Refusal::Unsigned.into());
            let _ = self.record_unstarted_final(driver, store, trust, job_id, AgentJobState::FailedToStart, check);
        }
        waiting.len()
    }
}

/// Updates the per-connection flush state for an already-spooled job result on a duplicate offer or `PR-136`
/// reminder so `flush_spooled_results` resumes from `reminder.received` (`PR-89`) and resends `job.result`.
fn apply_spooled_reminder(
    flush_states: &mut BTreeMap<Id, JobFlushState>,
    job_id: &Id,
    output_kept_bytes: u64,
    reminder_received: Option<u64>,
) {
    if let Some(received) = reminder_received {
        let acked = received.min(output_kept_bytes);
        flush_states.insert(
            job_id.clone(),
            JobFlushState {
                sent_offset: acked,
                acked_offset: acked,
                result_sent: false,
                in_flight_ends: VecDeque::new(),
                read_retry_after_mono_ms: None,
            },
        );
    } else {
        flush_states.entry(job_id.clone()).or_default().result_sent = false;
    }
}

/// Computes the next bounded output piece `(stream, offset, bytes)` to send for a live running process
/// without exceeding `piece_cap` or `window_cap` (`PR-86`, `PR-88`).
fn next_output_piece(
    chunks: &[SpooledOutputChunk],
    sent_offset: u64,
    acked_offset: u64,
    piece_cap: usize,
    window_cap: u64,
) -> Option<(ownrmm_proto::job::Stream, u64, Vec<u8>)> {
    let in_flight = sent_offset.saturating_sub(acked_offset);
    if in_flight >= window_cap {
        return None;
    }
    let room = usize::try_from(window_cap - in_flight).unwrap_or(piece_cap);
    let mut cursor: u64 = 0;
    for chunk in chunks {
        let chunk_len = chunk.data.len() as u64;
        let chunk_end = cursor.saturating_add(chunk_len);
        if chunk_end <= sent_offset {
            cursor = chunk_end;
            continue;
        }
        let local_start = usize::try_from(sent_offset.saturating_sub(cursor)).unwrap_or(chunk.data.len());
        let avail = chunk.data.len().saturating_sub(local_start);
        let take = avail.min(piece_cap).min(room);
        if take == 0 {
            return None;
        }
        return Some((chunk.stream, sent_offset, chunk.data[local_start..local_start + take].to_vec()));
    }
    None
}
