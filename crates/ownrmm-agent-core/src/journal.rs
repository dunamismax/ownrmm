//! Durable job journal and parameter/script file custody (`PR-72` to `PR-74`, `PR-78`, `PR-81`, `PR-135`,
//! `PR-137`, `PR-138`, `PR-141`, `PR-144`, `TM-15`, `TM-40`).
//!
//! The journal stores `journal_id` and up to 4,096 job entries together in one integrity-tagged,
//! atomically-replaced file (`journal.cache`), so an unreadable or corrupt journal can never keep an old
//! `journal_id` with empty entries (`PR-137`).
//!
//! Secret and non-secret script parameters (`args`, `env`, `stdin`) never enter `journal.cache` or logs
//! (`PR-144` item 4): they live exclusively in `jobs/<job_id>/params.bin`, written durably before the
//! journal's `accepted` record and deleted as soon as the process is created or the job reaches a final
//! state without starting.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ownrmm_proto::encoding::{Bytes, Id, OsFamily, Sha256Hex, b64_decode, b64_encode};
use ownrmm_proto::install::{InstallOffer, are_install_names};
use ownrmm_proto::intent::{Asked, KEPT_STATEMENT_BYTES, KeptStatement, Over};
use ownrmm_proto::job::{AgentJobState, FullOffer, Interpreter, JobResult, JobSignature, Script, expired_at};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::limits::{JOURNAL_ENTRIES, OUTPUT_CAP_BYTES, SCRIPT_BODY_BYTES, SCRIPT_STDIN_BYTES};
use ownrmm_proto::patch::UpdateIdentity;
use ownrmm_proto::policy::AwaySessions;
use ownrmm_proto::restart::RestartOffer;

use crate::clock::RandomSource;
use crate::os::{Storage, StorageError};
use crate::store::{
    AtomicWriteStage, MIN_RESULT_RESERVATION_BYTES, StoreError, can_read, open_record, seal_record, write_atomic,
    write_atomic_staged,
};

/// Logical path for the single atomic, integrity-tagged job journal (`PR-73`, `PR-137`).
pub const JOURNAL_PATH: &str = "journal.cache";

/// Record kind tag for `journal.cache`.
const KIND_JOURNAL: &str = "journal";
/// Record kind tag for `jobs/<job_id>/params.bin`.
const KIND_JOB_PARAMS: &str = "job_params";

/// Maximum encoded size of `journal.cache` (4,096 compact entries + base64url integrity envelope).
const MAX_JOURNAL_RECORD_BYTES: usize = 8 * 1024 * 1024;
/// Maximum encoded size of `jobs/<job_id>/params.bin` (args + env + stdin + JSON escaping + base64url envelope,
/// safely accommodating any valid 1 MiB `job.offer` frame under `PR-70` and `PR-71`).
const MAX_JOB_PARAMS_RECORD_BYTES: usize = 2 * 1024 * 1024;
/// Maximum size of `jobs/<job_id>/script` (`SCRIPT_BODY_BYTES` + optional 3-byte UTF-8 BOM).
const MAX_SCRIPT_FILE_BYTES: usize = SCRIPT_BODY_BYTES + 3;
/// Largest `jobs/<job_id>/install`: 64 names.
const MAX_NAMES_FILE_BYTES: usize = 16 * 1024;
/// Largest result that is stored, with an answer for each of 64 names (`PR-232`).
pub(crate) const MAX_RESULT_RECORD_BYTES: usize = 16 * 1024;

/// UTF-8 byte-order mark prepended to PowerShell script files on Windows (`PR-135`).
const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// Relative path of a job's working directory (`PR-138`, `PR-144` item 4).
#[must_use]
pub fn job_dir_path(job_id: &Id) -> String {
    format!("jobs/{job_id}")
}

/// Relative path of a job's script file (`PR-72`, `PR-138`).
#[must_use]
pub fn job_script_path(job_id: &Id) -> String {
    format!("jobs/{job_id}/script")
}

/// Relative path of a job's sealed parameter file (`PR-144` item 4).
#[must_use]
pub fn job_params_path(job_id: &Id) -> String {
    format!("jobs/{job_id}/params.bin")
}

/// Relative path of the names that a request to install updates has (`PR-231`).
#[must_use]
pub fn job_install_path(job_id: &Id) -> String {
    format!("jobs/{job_id}/install")
}

/// What a job is about, as far as the journal keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryWork {
    /// A script.
    Script {
        /// Execution timeout in seconds (`PR-70`, `PR-146`).
        timeout_s: u32,
        /// Maximum output bytes kept (`PR-70`, `PR-85`, clamped to effective limits).
        output_cap_bytes: u64,
        /// Interpreter to invoke (`PR-71`, `PR-138`).
        interpreter: Interpreter,
        /// SHA-256 of the UTF-8 script body (`PR-71`), re-verified before launch (`TM-40`).
        body_sha256: Sha256Hex,
        /// Whether a 3-byte UTF-8 BOM was prepended when writing `jobs/<job_id>/script` (`PR-135`).
        bom_prepended: bool,
    },
    /// Windows updates by name (`PR-230`).
    Install {
        /// SHA-256 of the names in `jobs/<job_id>/install`.
        names_sha256: Sha256Hex,
    },
    /// A restart of the machine (`PR-300`).
    Restart {
        /// What somebody who is away does to it.
        away_sessions: AwaySessions,
    },
}

/// One durable job entry stored in `journal.cache` (`PR-73`, `PR-81`, `PR-144`).
///
/// Never holds script text, arguments, environment values, stdin, or start-grant nonces (`PR-144`, `PR-153`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    /// The job identifier.
    pub job_id: Id,
    /// Current durable state (`Accepted`, `Running`, or a final state of `PR-77`).
    pub state: AgentJobState,
    /// Server creation timestamp (`PR-70`).
    pub created_ms: u64,
    /// Server expiry timestamp (`PR-73`, `PR-81`, `PR-146`).
    pub expires_ms: u64,
    /// What it is about.
    pub work: EntryWork,
    /// Final result once the job has ended (`PR-73`).
    pub result: Option<JobResult>,
    /// Whether the server has acknowledged the final result via `job.result_ack` (`PR-80`, `PR-81`).
    pub result_acked: bool,
    /// Monotonic acceptance sequence for deterministic FIFO start ordering.
    pub accepted_seq: u64,
}

impl JournalEntry {
    /// The most that its result can take in the spool beside the result itself (`Q-98`): a script's output, or the answers
    /// of a request to install updates.
    #[must_use]
    pub const fn reserved_bytes(&self) -> u64 {
        match self.work {
            EntryWork::Script { output_cap_bytes, .. } => output_cap_bytes,
            EntryWork::Install { .. } => MAX_RESULT_RECORD_BYTES as u64,
            EntryWork::Restart { .. } => 0,
        }
    }

    /// Whether it asks for updates to be installed.
    #[must_use]
    pub const fn is_install(&self) -> bool {
        matches!(self.work, EntryWork::Install { .. })
    }

    /// Whether it asks for a restart, and what becomes of somebody who is away.
    #[must_use]
    pub const fn restart(&self) -> Option<AwaySessions> {
        if let EntryWork::Restart { away_sessions } = self.work { Some(away_sessions) } else { None }
    }

    /// Whether it is a request to the agent itself, and no script (`WU-144`).
    #[must_use]
    pub const fn is_request(&self) -> bool {
        !matches!(self.work, EntryWork::Script { .. })
    }
}

/// Parameters held in `jobs/<job_id>/params.bin` until process creation (`PR-144` item 4).
///
/// `Debug` omits all values (`args`, `env`, `stdin`) so no secret or parameter value can reach logs.
#[derive(Clone, PartialEq, Eq)]
pub struct JobParams {
    /// Owning job identifier (checked on load to prevent cross-job file swaps).
    pub job_id: Id,
    /// Positional arguments.
    pub args: Vec<String>,
    /// Environment variables (both public and secret).
    pub env: BTreeMap<String, String>,
    /// Optional standard input bytes.
    pub stdin: Option<Vec<u8>>,
    /// What was signed, and what the journal does not keep as it was offered (`SI-66`). Only when there was a statement.
    signed: Option<KeptStatement>,
}

/// What an operator signed for a job that the agent accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptSignature {
    /// The statement and its salt, as they came.
    pub signature: JobSignature,
    /// What the job uses up should it end without a process, once the check has passed (`SI-22`, `SI-86`). `None` on a PC
    /// outside signed-script mode, which judges nothing.
    pub takes_back: Option<Over>,
}

/// A job as it was offered, put together again from what the agent keeps of it (`SI-65`, `SI-66`). `Debug` shows no value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptJob {
    /// The offer, with every member as it came. For a job without a statement the output limit is the lowered one, and no
    /// parameter is marked as secret: nothing is judged by them there.
    pub offer: FullOffer,
    /// What was signed for it.
    pub signed: Option<KeptSignature>,
}

impl KeptJob {
    /// What the check of its signature is asked.
    #[must_use]
    pub fn asked(&self) -> Asked<'_> {
        let signature = self.signed.as_ref().map(|signed| &signed.signature);
        Asked {
            offer: &self.offer,
            statement: signature.map(|signature| &signature.statement),
            salt: signature.and_then(|signature| signature.salt.as_ref()),
            accepted: match self.signed.as_ref().and_then(|signed| signed.takes_back.as_ref()) {
                Some(Over::Run(run)) => Some(run),
                Some(Over::Statement(_)) | None => None,
            },
        }
    }
}

impl fmt::Debug for JobParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobParams")
            .field("job_id", &self.job_id)
            .field("args_count", &self.args.len())
            .field("env_keys", &self.env.keys().collect::<Vec<_>>())
            .field("stdin_bytes", &self.stdin.as_ref().map(Vec::len))
            .field("signed", &self.signed.is_some())
            .finish()
    }
}

/// Diagnostic summary returned when opening [`JobJournal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct JournalLoadReport {
    /// Whether `journal.cache` was missing or corrupt and a brand-new `journal_id` was generated (`PR-137`).
    pub regenerated: bool,
    /// Whether `journal.cache` existed on disk but failed integrity or structural validation (`PR-137`).
    pub corrupt: bool,
}

/// Durable, bounded, integrity-tagged job journal (`PR-73`, `PR-81`, `PR-137`, `PR-141`, `TM-15`).
#[derive(Debug, Clone)]
pub struct JobJournal {
    journal_id: Id,
    next_accepted_seq: u64,
    entries: BTreeMap<Id, JournalEntry>,
}

impl JobJournal {
    /// Opens `journal.cache` from `storage` and verifies its integrity tag and invariants (`PR-137`).
    ///
    /// If the journal is missing or unreadable/corrupt, never treats it as empty under an old identifier:
    /// generates a brand-new random `journal_id` with empty entries and persists it atomically (best-effort
    /// if storage is temporarily unwritable).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Random`] if generating a fresh `journal_id` fails.
    pub fn open(storage: &dyn Storage, rng: &dyn RandomSource) -> Result<(Self, JournalLoadReport), StoreError> {
        match storage.read_file(JOURNAL_PATH, MAX_JOURNAL_RECORD_BYTES) {
            Ok(raw) => match decode_journal(&raw) {
                Ok(journal) => Ok((journal, JournalLoadReport { regenerated: false, corrupt: false })),
                Err(_) => {
                    let fresh = create_fresh_journal(storage, rng)?;
                    Ok((fresh, JournalLoadReport { regenerated: true, corrupt: true }))
                }
            },
            Err(StorageError::NotFound) => {
                let fresh = create_fresh_journal(storage, rng)?;
                Ok((fresh, JournalLoadReport { regenerated: true, corrupt: false }))
            }
            Err(_) => {
                let fresh = create_fresh_journal(storage, rng)?;
                Ok((fresh, JournalLoadReport { regenerated: true, corrupt: true }))
            }
        }
    }

    /// Current `journal_id` advertised in `hello` (`PR-65`, `PR-137`).
    #[must_use]
    pub const fn journal_id(&self) -> &Id {
        &self.journal_id
    }

    /// Total number of entries currently in the journal (`<= JOURNAL_ENTRIES`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the journal holds no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up a job entry by `job_id`.
    #[must_use]
    pub fn get(&self, job_id: &Id) -> Option<&JournalEntry> {
        self.entries.get(job_id)
    }

    /// All entries in the journal.
    #[must_use]
    pub const fn entries(&self) -> &BTreeMap<Id, JournalEntry> {
        &self.entries
    }

    /// Number of non-final (`Accepted` or `Running`) jobs currently held (`PR-76`).
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.entries.values().filter(|e| !e.state.is_final()).count()
    }

    /// Worst-case offline spool bytes reserved for currently active (`Accepted` or `Running`) jobs.
    #[must_use]
    pub fn active_reserved_bytes(&self) -> usize {
        self.entries.values().filter(|e| !e.state.is_final()).fold(0usize, |acc, e| {
            let cap = usize::try_from(e.reserved_bytes()).unwrap_or(usize::MAX);
            acc.saturating_add(MIN_RESULT_RESERVATION_BYTES.saturating_add(cap))
        })
    }

    /// Returns all entries currently in state `Accepted`, ordered by `accepted_seq` (FIFO).
    #[must_use]
    pub fn accepted_fifo(&self) -> Vec<&JournalEntry> {
        let mut list: Vec<&JournalEntry> =
            self.entries.values().filter(|e| e.state == AgentJobState::Accepted).collect();
        list.sort_by_key(|e| e.accepted_seq);
        list
    }

    /// Returns all entries currently in state `Running` (used at startup recovery, `PR-78`, `PR-141`).
    #[must_use]
    pub fn running_entries(&self) -> Vec<JournalEntry> {
        let mut list: Vec<JournalEntry> =
            self.entries.values().filter(|e| e.state == AgentJobState::Running).cloned().collect();
        list.sort_by_key(|e| e.accepted_seq);
        list
    }

    /// Returns all final entries whose results have not yet received `job.result_ack`, ordered FIFO.
    #[must_use]
    pub fn unacked_final_entries(&self) -> Vec<&JournalEntry> {
        let mut list: Vec<&JournalEntry> =
            self.entries.values().filter(|e| e.state.is_final() && !e.result_acked).collect();
        list.sort_by_key(|e| e.accepted_seq);
        list
    }

    /// Durably writes a job's script file, sealed parameter file, and `Accepted` journal entry in strict
    /// durability order (`PR-74` rule 4, `PR-135`, `PR-138`, `PR-144` item 4, `TM-40`).
    ///
    /// Order:
    /// 1. `jobs/<job_id>/script` (atomic write + sync),
    /// 2. `jobs/<job_id>/params.bin` (atomic sealed write + sync),
    /// 3. `journal.cache` with `state = Accepted` (atomic sealed write + sync).
    ///
    /// Only when all three succeed is the in-memory journal updated and `Ok(())` returned.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the journal is full, the job already exists, or any durable write fails.
    pub fn accept_offer(
        &mut self,
        storage: &dyn Storage,
        offer: &FullOffer,
        signed: Option<&KeptSignature>,
        os_family: OsFamily,
        effective_output_cap: u64,
        rng: &dyn RandomSource,
    ) -> Result<(), StoreError> {
        if self.entries.contains_key(&offer.job_id) {
            return Err(StoreError::Corrupt);
        }
        if self.entries.len() >= JOURNAL_ENTRIES {
            return Err(StoreError::SpoolFull(crate::store::SpoolFullReason::MaxEntries));
        }

        let job_id = &offer.job_id;
        let script_path = job_script_path(job_id);
        let params_path = job_params_path(job_id);

        // PR-135: Windows PowerShell 5.1 needs a UTF-8 BOM to read UTF-8 scripts accurately.
        let bom_prepended = os_family == OsFamily::Windows && offer.script.interpreter == Interpreter::Powershell;
        let script_bytes = if bom_prepended {
            let mut buf = Vec::with_capacity(UTF8_BOM.len().saturating_add(offer.script.body.len()));
            buf.extend_from_slice(&UTF8_BOM);
            buf.extend_from_slice(offer.script.body.as_bytes());
            buf
        } else {
            offer.script.body.as_bytes().to_vec()
        };

        // What does not fit leaves nothing behind: the parameters are encoded before the first write.
        let params = JobParams {
            job_id: job_id.clone(),
            args: offer.script.args.clone(),
            env: offer.script.env.clone(),
            stdin: offer.script.stdin.as_ref().map(|b| b.0.clone()),
            signed: signed.map(|kept| KeptStatement {
                statement: kept.signature.statement.clone(),
                salt: kept.signature.salt.clone(),
                secret_env: offer.script.secret_env.clone(),
                output_cap_bytes: offer.output_cap_bytes,
                takes_back: kept.takes_back.clone(),
            }),
        };
        let encoded_params = encode_job_params(&params)?;
        let accepted_seq = self.next_accepted_seq;
        let next_seq = accepted_seq.checked_add(1).ok_or(StoreError::Corrupt)?;
        let entry = JournalEntry {
            job_id: job_id.clone(),
            state: AgentJobState::Accepted,
            created_ms: offer.created_ms,
            expires_ms: offer.expires_ms,
            work: EntryWork::Script {
                timeout_s: offer.timeout_s,
                output_cap_bytes: effective_output_cap.min(OUTPUT_CAP_BYTES),
                interpreter: offer.script.interpreter,
                body_sha256: offer.script.body_sha256,
                bom_prepended,
            },
            result: None,
            result_acked: false,
            accepted_seq,
        };
        let mut next_entries = self.entries.clone();
        next_entries.insert(job_id.clone(), entry);
        let encoded_journal = encode_journal(&self.journal_id, next_seq, &next_entries)
            .map_err(|_| StoreError::SpoolFull(crate::store::SpoolFullReason::MaxEntries))?;

        // Step 1: durably write script file.
        write_atomic(storage, &script_path, &script_bytes, rng)?;

        // Step 2: durably write sealed parameter file (`PR-144` item 4) before the journal write.
        if let Err(err) = write_atomic(storage, &params_path, &encoded_params, rng) {
            let _ = storage.remove_file(&script_path);
            let _ = storage.remove_dir(&job_dir_path(job_id));
            return Err(err);
        }

        // Step 3: durably write journal entry (`Accepted`).
        if let Err((stage, err)) = write_atomic_staged(storage, JOURNAL_PATH, &encoded_journal, rng) {
            // Only remove script/params if `journal.cache` was NOT yet replaced; if replace succeeded and
            // only sync_dir failed, leaving them avoids orphaning a committed Accepted entry on reboot.
            if stage == AtomicWriteStage::PreReplace {
                let _ = storage.remove_file(&params_path);
                let _ = storage.remove_file(&script_path);
                let _ = storage.remove_dir(&job_dir_path(job_id));
            }
            return Err(err);
        }

        self.next_accepted_seq = next_seq;
        self.entries = next_entries;
        Ok(())
    }

    /// Durably takes a request to restart (`PR-301`): the journal alone, because there is nothing else to keep.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the journal is full, the job already exists, or the write fails.
    pub fn accept_restart(
        &mut self,
        storage: &dyn Storage,
        offer: &RestartOffer,
        rng: &dyn RandomSource,
    ) -> Result<(), StoreError> {
        if self.entries.contains_key(&offer.job_id) {
            return Err(StoreError::Corrupt);
        }
        if self.entries.len() >= JOURNAL_ENTRIES {
            return Err(StoreError::SpoolFull(crate::store::SpoolFullReason::MaxEntries));
        }
        let accepted_seq = self.next_accepted_seq;
        let next_seq = accepted_seq.checked_add(1).ok_or(StoreError::Corrupt)?;
        let entry = JournalEntry {
            job_id: offer.job_id.clone(),
            state: AgentJobState::Accepted,
            created_ms: offer.created_ms,
            expires_ms: offer.expires_ms,
            work: EntryWork::Restart { away_sessions: offer.away_sessions },
            result: None,
            result_acked: false,
            accepted_seq,
        };
        let mut next_entries = self.entries.clone();
        next_entries.insert(offer.job_id.clone(), entry);
        let encoded = encode_journal(&self.journal_id, next_seq, &next_entries)
            .map_err(|_| StoreError::SpoolFull(crate::store::SpoolFullReason::MaxEntries))?;
        write_atomic(storage, JOURNAL_PATH, &encoded, rng)?;
        self.next_accepted_seq = next_seq;
        self.entries = next_entries;
        Ok(())
    }

    /// Durably writes the names of a request to install updates and its `Accepted` entry, in this order (`PR-231`, item 1).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the journal is full, the job already exists, or a write fails.
    pub fn accept_install(
        &mut self,
        storage: &dyn Storage,
        offer: &InstallOffer,
        rng: &dyn RandomSource,
    ) -> Result<(), StoreError> {
        if self.entries.contains_key(&offer.job_id) {
            return Err(StoreError::Corrupt);
        }
        if self.entries.len() >= JOURNAL_ENTRIES {
            return Err(StoreError::SpoolFull(crate::store::SpoolFullReason::MaxEntries));
        }
        let job_id = &offer.job_id;
        let names = encode_names(&offer.updates);
        let accepted_seq = self.next_accepted_seq;
        let next_seq = accepted_seq.checked_add(1).ok_or(StoreError::Corrupt)?;
        let entry = JournalEntry {
            job_id: job_id.clone(),
            state: AgentJobState::Accepted,
            created_ms: offer.created_ms,
            expires_ms: offer.expires_ms,
            work: EntryWork::Install { names_sha256: Sha256Hex::of(&names) },
            result: None,
            result_acked: false,
            accepted_seq,
        };
        let mut next_entries = self.entries.clone();
        next_entries.insert(job_id.clone(), entry);
        let encoded = encode_journal(&self.journal_id, next_seq, &next_entries)
            .map_err(|_| StoreError::SpoolFull(crate::store::SpoolFullReason::MaxEntries))?;
        write_atomic(storage, &job_install_path(job_id), &names, rng)?;
        if let Err((stage, error)) = write_atomic_staged(storage, JOURNAL_PATH, &encoded, rng) {
            // As for a script: once the journal may have been replaced, its file stays.
            if stage == AtomicWriteStage::PreReplace {
                let _ = storage.remove_dir(&job_dir_path(job_id));
            }
            return Err(error);
        }
        self.next_accepted_seq = next_seq;
        self.entries = next_entries;
        Ok(())
    }

    /// Durably transitions an `Accepted` job to `Running` before process creation (`PR-141`, `PR-153` item 4).
    ///
    /// If the journal already records `Running` (e.g., resuming an unbound attempt after an earlier second-check
    /// failure in the same process), returns `Ok(())` without a redundant disk write.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the entry is missing, already final, or atomic persistence fails.
    pub fn mark_running(
        &mut self,
        storage: &dyn Storage,
        job_id: &Id,
        rng: &dyn RandomSource,
    ) -> Result<(), StoreError> {
        let Some(existing) = self.entries.get(job_id) else {
            return Err(StoreError::Storage(StorageError::NotFound));
        };
        match existing.state {
            AgentJobState::Running => return Ok(()),
            AgentJobState::Accepted => {}
            _ => return Err(StoreError::Corrupt),
        }

        let mut next_entries = self.entries.clone();
        if let Some(entry) = next_entries.get_mut(job_id) {
            entry.state = AgentJobState::Running;
        }
        let encoded = encode_journal(&self.journal_id, self.next_accepted_seq, &next_entries)?;
        write_atomic(storage, JOURNAL_PATH, &encoded, rng)?;
        self.entries = next_entries;
        Ok(())
    }

    /// Durably transitions a non-final job to its final state with `result` (`PR-73`, `PR-77`, `PR-78`).
    ///
    /// What became of each name of an install is not kept here but in the spool: 4,096 entries have to fit one file. A
    /// result that is sent again after it was acknowledged comes without it (`PR-232`, item 4).
    ///
    /// Idempotent if the journal already holds the exact same final `result`. Refuses to overwrite a
    /// different existing final result.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if `result` is not final, the entry is missing/conflicting, or persistence fails.
    pub fn mark_final(
        &mut self,
        storage: &dyn Storage,
        result: JobResult,
        rng: &dyn RandomSource,
    ) -> Result<(), StoreError> {
        let result = JobResult { updates: None, ..result };
        if !result.state.is_final() {
            return Err(StoreError::Corrupt);
        }
        let job_id = &result.job_id;
        let Some(existing) = self.entries.get(job_id) else {
            return Err(StoreError::Storage(StorageError::NotFound));
        };
        if existing.state.is_final() {
            if existing.result.as_ref() == Some(&result) {
                return Ok(());
            }
            return Err(StoreError::Corrupt);
        }

        let mut next_entries = self.entries.clone();
        if let Some(entry) = next_entries.get_mut(job_id) {
            entry.state = result.state;
            entry.result = Some(result);
            entry.result_acked = false;
        }
        let encoded = encode_journal(&self.journal_id, self.next_accepted_seq, &next_entries)?;
        write_atomic(storage, JOURNAL_PATH, &encoded, rng)?;
        self.entries = next_entries;
        Ok(())
    }

    /// Marks a final job's result as acknowledged upon `job.result_ack` (`PR-80`, `PR-81`, `PR-144` item 4).
    ///
    /// If `server_now_ms` is present and has already reached `expires_ms`, prunes the entry immediately
    /// (`PR-81`); otherwise retains the entry with `result_acked = true` until `expires_ms` is reached.
    /// Removes the job's working directory `jobs/<job_id>` once the journal update is durable (`PR-144`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if atomic persistence of `journal.cache` fails.
    pub fn mark_result_acked(
        &mut self,
        storage: &dyn Storage,
        job_id: &Id,
        server_now_ms: Option<u64>,
        remove_job_dir: bool,
        rng: &dyn RandomSource,
    ) -> Result<bool, StoreError> {
        let Some(existing) = self.entries.get(job_id) else {
            return Ok(false);
        };
        if !existing.state.is_final() {
            return Ok(false);
        }

        let should_prune = server_now_ms.is_some_and(|now| expired_at(existing.expires_ms, now));
        if existing.result_acked && !should_prune {
            // Still ensure directory cleanup if a prior crash interrupted it and spool no longer needs it.
            if remove_job_dir {
                let _ = storage.remove_dir(&job_dir_path(job_id));
            }
            return Ok(true);
        }

        let mut next_entries = self.entries.clone();
        if should_prune {
            next_entries.remove(job_id);
        } else if let Some(entry) = next_entries.get_mut(job_id) {
            entry.result_acked = true;
        }

        let encoded = encode_journal(&self.journal_id, self.next_accepted_seq, &next_entries)?;
        write_atomic(storage, JOURNAL_PATH, &encoded, rng)?;
        self.entries = next_entries;

        // PR-144 item 4: the job directory lives until `job.result_ack` (and only removed once `results.spool`
        // no longer references its `output.spool`).
        if remove_job_dir {
            let _ = storage.remove_dir(&job_dir_path(job_id));
        }
        Ok(true)
    }

    /// Prunes final entries that have BOTH received `job.result_ack` AND reached `expires_ms` (`PR-81`).
    ///
    /// Never removes an unacknowledged entry or an entry whose `expires_ms` has not been reached.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if atomic persistence of `journal.cache` fails.
    pub fn prune_expired(
        &mut self,
        storage: &dyn Storage,
        server_now_ms: u64,
        rng: &dyn RandomSource,
    ) -> Result<usize, StoreError> {
        let to_remove: Vec<Id> = self
            .entries
            .iter()
            .filter(|(_, e)| e.state.is_final() && e.result_acked && expired_at(e.expires_ms, server_now_ms))
            .map(|(id, _)| id.clone())
            .collect();
        if to_remove.is_empty() {
            return Ok(0);
        }

        let mut next_entries = self.entries.clone();
        for id in &to_remove {
            next_entries.remove(id);
        }
        let encoded = encode_journal(&self.journal_id, self.next_accepted_seq, &next_entries)?;
        write_atomic(storage, JOURNAL_PATH, &encoded, rng)?;
        self.entries = next_entries;

        for id in &to_remove {
            let _ = storage.remove_dir(&job_dir_path(id));
        }
        Ok(to_remove.len())
    }

    /// Resets the journal with a fresh `journal_id` and removes old job directories when re-enrollment
    /// assigns a brand-new `device_id` (`PR-41`, `MT-6`).
    pub fn reset_for_new_device(&mut self, storage: &dyn Storage, rng: &dyn RandomSource) {
        let old_ids: Vec<Id> = self.entries.keys().cloned().collect();
        if let Ok(fresh) = create_fresh_journal(storage, rng) {
            *self = fresh;
        } else {
            self.entries.clear();
            self.next_accepted_seq = 1;
        }
        for id in old_ids {
            let _ = storage.remove_dir(&job_dir_path(&id));
        }
    }
}

/// Reads and verifies both `jobs/<job_id>/params.bin` and `jobs/<job_id>/script` before process creation
/// (`PR-144` item 4, `PR-135`, `TM-40`).
///
/// Gives the job as it was offered: what is judged, and what the process is made of, is this one value (`SI-65`).
///
/// Verifies:
/// 1. `params.bin` exists, passes its `seal_record` integrity tag, belongs to `entry.job_id`, and obeys `PR-71`
///    limits;
/// 2. `script` exists, fits within `MAX_SCRIPT_FILE_BYTES`, retains its prepended BOM if `entry.bom_prepended`,
///    and matches `entry.body_sha256` exactly.
///
/// # Errors
///
/// Returns [`StoreError`] if either file is missing, unreadable, tampered, or fails integrity checks.
pub fn read_and_verify_job_inputs(storage: &dyn Storage, entry: &JournalEntry) -> Result<KeptJob, StoreError> {
    let EntryWork::Script { timeout_s, output_cap_bytes: kept_cap_bytes, interpreter, body_sha256, bom_prepended } =
        entry.work
    else {
        return Err(StoreError::Corrupt);
    };
    let params_raw = storage.read_file(&job_params_path(&entry.job_id), MAX_JOB_PARAMS_RECORD_BYTES)?;
    let params = decode_job_params(&entry.job_id, &params_raw)?;

    let script_raw = storage.read_file(&job_script_path(&entry.job_id), MAX_SCRIPT_FILE_BYTES)?;
    let body_bytes = if bom_prepended {
        script_raw.strip_prefix(&UTF8_BOM).ok_or(StoreError::IntegrityMismatch)?
    } else {
        script_raw.as_slice()
    };
    if body_bytes.len() > SCRIPT_BODY_BYTES || body_bytes.contains(&0) {
        return Err(StoreError::Corrupt);
    }
    if Sha256Hex::of(body_bytes) != body_sha256 {
        return Err(StoreError::IntegrityMismatch);
    }
    let body = String::from_utf8(body_bytes.to_vec()).map_err(|_| StoreError::Corrupt)?;

    let JobParams { job_id, args, env, stdin, signed } = params;
    let (secret_env, output_cap_bytes) =
        signed.as_ref().map_or((Vec::new(), kept_cap_bytes), |part| (part.secret_env.clone(), part.output_cap_bytes));
    let offer = FullOffer {
        job_id,
        created_ms: entry.created_ms,
        expires_ms: entry.expires_ms,
        timeout_s,
        output_cap_bytes,
        script: Script { interpreter, body, body_sha256, args, env, stdin: stdin.map(Bytes), secret_env },
    };
    let signed = signed.map(|part| KeptSignature {
        signature: JobSignature { statement: part.statement, salt: part.salt },
        takes_back: part.takes_back,
    });
    Ok(KeptJob { offer, signed })
}

fn encode_names(updates: &[UpdateIdentity]) -> Vec<u8> {
    let name = |update: &UpdateIdentity| {
        Value::Array(vec![Value::Str(update.update_id().as_str().to_owned()), Value::Int(i64::from(update.revision()))])
    };
    json::to_canonical(&Value::Object(BTreeMap::from([(
        "updates".to_owned(),
        Value::Array(updates.iter().map(name).collect()),
    )])))
}

/// The names of a request to install updates, as they were offered (`PR-231`, item 1).
///
/// # Errors
///
/// [`StoreError`] if this is no such job, or its file is missing, damaged or another one.
pub fn read_install_names(storage: &dyn Storage, entry: &JournalEntry) -> Result<Vec<UpdateIdentity>, StoreError> {
    let EntryWork::Install { names_sha256 } = entry.work else { return Err(StoreError::Corrupt) };
    let raw = storage.read_file(&job_install_path(&entry.job_id), MAX_NAMES_FILE_BYTES)?;
    if Sha256Hex::of(&raw) != names_sha256 {
        return Err(StoreError::IntegrityMismatch);
    }
    let read = |value: &Value| {
        let Value::Array(name) = value else { return None };
        let [Value::Str(update_id), Value::Int(revision)] = name.as_slice() else { return None };
        UpdateIdentity::new(Id::parse(update_id).ok()?, u32::try_from(*revision).ok()?).ok()
    };
    let Ok(Value::Object(members)) = json::parse(&raw, MAX_NAMES_FILE_BYTES) else { return Err(StoreError::Corrupt) };
    let Some(Value::Array(names)) = members.get("updates") else { return Err(StoreError::Corrupt) };
    let updates = names.iter().map(read).collect::<Option<Vec<_>>>().ok_or(StoreError::Corrupt)?;
    if are_install_names(&updates) { Ok(updates) } else { Err(StoreError::Corrupt) }
}

/// Outcome of inspecting surviving `jobs/<id>/params.bin` files after journal loss (`PR-137`, `SI-71` item 3).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OrphanedStatements {
    /// Readable statements extracted from orphaned `params.bin` files to withdraw into the ledger.
    pub statements: Vec<Over>,
    /// Orphan job IDs whose `params.bin` failed to read with a transient storage error and must be
    /// preserved from startup deletion until readable/withdrawn or permanently gone (`F012`).
    pub unreadable_jobs: BTreeSet<Id>,
}

/// Reads what a waiting job uses up when it ends without a process (`SI-71`), distinguishing absent
/// (`Ok(None)`) and permanent format/size errors from transient [`StorageError`]s (`F012`).
///
/// # Errors
///
/// Returns [`StoreError`] when `params.bin` cannot be read or decoded (except [`StorageError::NotFound`],
/// which returns `Ok(None)`).
pub fn read_takes_back_result(storage: &dyn Storage, job_id: &Id) -> Result<Option<Over>, StoreError> {
    let raw = match storage.read_file(&job_params_path(job_id), MAX_JOB_PARAMS_RECORD_BYTES) {
        Ok(raw) => raw,
        Err(StorageError::NotFound) => return Ok(None),
        Err(err) => return Err(StoreError::Storage(err)),
    };
    let params = decode_job_params(job_id, &raw)?;
    Ok(params.signed.and_then(|signed| signed.takes_back))
}

/// What a waiting job uses up when it ends without a process (`SI-71`). `None` when that was not kept, or cannot be read.
#[must_use]
pub fn read_takes_back(storage: &dyn Storage, job_id: &Id) -> Option<Over> {
    read_takes_back_result(storage, job_id).ok().flatten()
}

/// What the jobs use up of which the journal knows nothing. That is every job that waited
/// when the journal was lost (`PR-137`, `SI-71`). Transiently unreadable `params.bin` files are
/// returned in [`OrphanedStatements::unreadable_jobs`] so cleanup preserves them for retry (`F012`).
#[must_use]
pub fn orphaned_statements(storage: &dyn Storage, journal: &JobJournal) -> OrphanedStatements {
    let dirs = storage.list_dir("jobs").unwrap_or_default();
    let mut out = OrphanedStatements::default();
    for job_id in dirs.iter().filter_map(|name| Id::parse(name).ok()).filter(|job_id| journal.get(job_id).is_none()) {
        match read_takes_back_result(storage, &job_id) {
            Ok(Some(over)) => out.statements.push(over),
            Ok(None) => {}
            Err(err) if err.is_permanent_output_read_error() => {}
            Err(_) => {
                out.unreadable_jobs.insert(job_id);
            }
        }
    }
    out
}

/// Whether a waiting job is known to have been offered without a statement (`SI-72`). A file that cannot be read says
/// nothing about it: that job ends when it would start.
#[must_use]
pub fn came_unsigned(storage: &dyn Storage, job_id: &Id) -> bool {
    storage
        .read_file(&job_params_path(job_id), MAX_JOB_PARAMS_RECORD_BYTES)
        .ok()
        .and_then(|raw| decode_job_params(job_id, &raw).ok())
        .is_some_and(|params| params.signed.is_none())
}

/// Best-effort deletion of `jobs/<job_id>/params.bin` (`PR-144` item 4).
pub fn delete_params_file(storage: &dyn Storage, job_id: &Id) {
    let _ = storage.remove_file(&job_params_path(job_id));
}

/// Best-effort deletion of `jobs/<job_id>/script` and any backend-staged execution copies (`PR-138`).
pub fn delete_script_file(storage: &dyn Storage, job_id: &Id) {
    let dir = job_dir_path(job_id);
    let _ = storage.remove_file(&job_script_path(job_id));
    let _ = storage.remove_file(&job_install_path(job_id));
    let _ = storage.remove_file(&format!("{dir}/run.ps1"));
    let _ = storage.remove_file(&format!("{dir}/run.cmd"));
    let _ = storage.remove_dir(&format!("{dir}/tmp"));
}

/// Sweeps `jobs/*` at startup (`PR-138`, `PR-144` item 4):
/// - deletes `params.bin` and `script` for every directory whose job is NOT `Accepted` in `journal`;
/// - removes any `jobs/<dir>` whose identifier is in neither `journal` nor `spooled_job_ids`.
pub fn sweep_orphan_job_files(storage: &dyn Storage, journal: &JobJournal, spooled_job_ids: &BTreeSet<Id>) -> usize {
    sweep_orphan_job_files_preserving(storage, journal, spooled_job_ids, &BTreeSet::new())
}

/// Like [`sweep_orphan_job_files`], while preserving `params.bin` (and its job directory) for every job ID
/// in `preserve_params` whose `params.bin` was transiently unreadable during journal-loss recovery (`F012`).
pub fn sweep_orphan_job_files_preserving(
    storage: &dyn Storage,
    journal: &JobJournal,
    spooled_job_ids: &BTreeSet<Id>,
    preserve_params: &BTreeSet<Id>,
) -> usize {
    let Ok(dirs) = storage.list_dir("jobs") else {
        return 0;
    };
    let mut cleaned = 0usize;
    for dir_name in dirs {
        let dir_rel = format!("jobs/{dir_name}");
        let parsed_id = Id::parse(&dir_name).ok();
        let in_journal = parsed_id.as_ref().and_then(|id| journal.get(id));
        let in_spool = parsed_id.as_ref().is_some_and(|id| spooled_job_ids.contains(id));
        let keep_params = parsed_id.as_ref().is_some_and(|id| preserve_params.contains(id));

        let is_accepted = matches!(in_journal, Some(e) if e.state == AgentJobState::Accepted);
        if !is_accepted {
            if !keep_params && storage.remove_file(&format!("{dir_rel}/params.bin")).is_ok() {
                cleaned = cleaned.saturating_add(1);
            }
            if storage.remove_file(&format!("{dir_rel}/script")).is_ok() {
                cleaned = cleaned.saturating_add(1);
            }
            if storage.remove_file(&format!("{dir_rel}/install")).is_ok() {
                cleaned = cleaned.saturating_add(1);
            }
            if storage.remove_file(&format!("{dir_rel}/run.ps1")).is_ok() {
                cleaned = cleaned.saturating_add(1);
            }
            if storage.remove_file(&format!("{dir_rel}/run.cmd")).is_ok() {
                cleaned = cleaned.saturating_add(1);
            }
            if storage.remove_dir(&format!("{dir_rel}/tmp")).is_ok() {
                cleaned = cleaned.saturating_add(1);
            }
        }

        let keep_dir =
            keep_params || in_spool || matches!(in_journal, Some(e) if !e.state.is_final() || !e.result_acked);
        if !keep_dir && storage.remove_dir(&dir_rel).is_ok() {
            cleaned = cleaned.saturating_add(1);
        }
    }
    cleaned
}

// ---------------------------------------------------------------------------------------------------------
// Encoding / Decoding
// ---------------------------------------------------------------------------------------------------------

fn create_fresh_journal(storage: &dyn Storage, rng: &dyn RandomSource) -> Result<JobJournal, StoreError> {
    let mut raw = [0u8; 16];
    rng.fill_bytes(&mut raw).map_err(|_| StoreError::Random)?;
    let journal_id = Id::from_bytes(raw);
    let entries = BTreeMap::new();
    let encoded = encode_journal(&journal_id, 1, &entries)?;
    // Best-effort persistence: even on a read-only/full disk at startup, the agent holds a fresh
    // random `journal_id` in memory so it never claims a stale journal (`PR-137`).
    let _ = write_atomic(storage, JOURNAL_PATH, &encoded, rng);
    Ok(JobJournal { journal_id, next_accepted_seq: 1, entries })
}

fn interpreter_to_str(interpreter: Interpreter) -> &'static str {
    match interpreter {
        Interpreter::Powershell => "powershell",
        Interpreter::Cmd => "cmd",
        Interpreter::Bash => "bash",
        Interpreter::Sh => "sh",
        Interpreter::Zsh => "zsh",
        Interpreter::Python3 => "python3",
        Interpreter::Osascript => "osascript",
    }
}

fn interpreter_from_str(s: &str) -> Result<Interpreter, StoreError> {
    match s {
        "powershell" => Ok(Interpreter::Powershell),
        "cmd" => Ok(Interpreter::Cmd),
        "bash" => Ok(Interpreter::Bash),
        "sh" => Ok(Interpreter::Sh),
        "zsh" => Ok(Interpreter::Zsh),
        "python3" => Ok(Interpreter::Python3),
        "osascript" => Ok(Interpreter::Osascript),
        _ => Err(StoreError::Corrupt),
    }
}

fn state_to_str(state: AgentJobState) -> &'static str {
    match state {
        AgentJobState::Accepted => "accepted",
        AgentJobState::Running => "running",
        AgentJobState::Finished => "finished",
        AgentJobState::TimedOut => "timed_out",
        AgentJobState::Cancelled => "cancelled",
        AgentJobState::FailedToStart => "failed_to_start",
        AgentJobState::Interrupted => "interrupted",
        AgentJobState::Expired => "expired",
    }
}

fn state_from_str(s: &str) -> Result<AgentJobState, StoreError> {
    match s {
        "accepted" => Ok(AgentJobState::Accepted),
        "running" => Ok(AgentJobState::Running),
        "finished" => Ok(AgentJobState::Finished),
        "timed_out" => Ok(AgentJobState::TimedOut),
        "cancelled" => Ok(AgentJobState::Cancelled),
        "failed_to_start" => Ok(AgentJobState::FailedToStart),
        "interrupted" => Ok(AgentJobState::Interrupted),
        "expired" => Ok(AgentJobState::Expired),
        _ => Err(StoreError::Corrupt),
    }
}

fn encode_journal(
    journal_id: &Id,
    next_accepted_seq: u64,
    entries: &BTreeMap<Id, JournalEntry>,
) -> Result<Vec<u8>, StoreError> {
    let mut arr = Vec::with_capacity(entries.len());
    for entry in entries.values() {
        let mut item = BTreeMap::new();
        item.insert(
            "accepted_seq".to_owned(),
            Value::Int(i64::try_from(entry.accepted_seq).map_err(|_| StoreError::EncodeFailed)?),
        );
        item.insert(
            "created_ms".to_owned(),
            Value::Int(i64::try_from(entry.created_ms).map_err(|_| StoreError::EncodeFailed)?),
        );
        item.insert(
            "expires_ms".to_owned(),
            Value::Int(i64::try_from(entry.expires_ms).map_err(|_| StoreError::EncodeFailed)?),
        );
        item.insert("job_id".to_owned(), Value::Str(entry.job_id.to_string()));
        match &entry.work {
            EntryWork::Script { timeout_s, output_cap_bytes, interpreter, body_sha256, bom_prepended } => {
                item.insert("body_sha256".to_owned(), Value::Str(body_sha256.to_string()));
                item.insert("bom_prepended".to_owned(), Value::Bool(*bom_prepended));
                item.insert("interpreter".to_owned(), Value::Str(interpreter_to_str(*interpreter).to_owned()));
                item.insert(
                    "output_cap_bytes".to_owned(),
                    Value::Int(i64::try_from(*output_cap_bytes).map_err(|_| StoreError::EncodeFailed)?),
                );
                item.insert("timeout_s".to_owned(), Value::Int(i64::from(*timeout_s)));
            }
            // Only an entry of this kind has the member: a script's looks as it always did.
            EntryWork::Install { names_sha256 } => {
                item.insert("install_sha256".to_owned(), Value::Str(names_sha256.to_string()));
            }
            EntryWork::Restart { away_sessions } => {
                item.insert("restart_away".to_owned(), Value::Str(away_sessions.as_str().to_owned()));
            }
        }
        if let Some(res) = &entry.result {
            let res_bytes = json::encode(res, 4096).map_err(|_| StoreError::EncodeFailed)?;
            let res_val = json::parse(&res_bytes, 4096).map_err(|_| StoreError::EncodeFailed)?;
            item.insert("result".to_owned(), res_val);
        }
        item.insert("result_acked".to_owned(), Value::Bool(entry.result_acked));
        item.insert("state".to_owned(), Value::Str(state_to_str(entry.state).to_owned()));
        arr.push(Value::Object(item));
    }

    let mut obj = BTreeMap::new();
    obj.insert("entries".to_owned(), Value::Array(arr));
    obj.insert("journal_id".to_owned(), Value::Str(journal_id.to_string()));
    obj.insert(
        "next_accepted_seq".to_owned(),
        Value::Int(i64::try_from(next_accepted_seq).map_err(|_| StoreError::EncodeFailed)?),
    );
    let inner = json::to_canonical(&Value::Object(obj));
    seal_record(KIND_JOURNAL, &inner, MAX_JOURNAL_RECORD_BYTES)
}

fn decode_script_work(c: &mut BTreeMap<String, Value>) -> Result<EntryWork, StoreError> {
    let timeout_s = match c.remove("timeout_s") {
        Some(Value::Int(v)) if (1..=86_400).contains(&v) => u32::try_from(v).map_err(|_| StoreError::Corrupt)?,
        _ => return Err(StoreError::Corrupt),
    };
    let output_cap_bytes = match c.remove("output_cap_bytes") {
        Some(Value::Int(v)) if v >= 0 && v.unsigned_abs() <= OUTPUT_CAP_BYTES => v.unsigned_abs(),
        _ => return Err(StoreError::Corrupt),
    };
    let Some(Value::Str(interp_str)) = c.remove("interpreter") else {
        return Err(StoreError::Corrupt);
    };
    let interpreter = interpreter_from_str(&interp_str)?;
    let Some(Value::Str(sha_str)) = c.remove("body_sha256") else {
        return Err(StoreError::Corrupt);
    };
    let body_sha256 = Sha256Hex::parse(&sha_str).map_err(|_| StoreError::Corrupt)?;
    let Some(Value::Bool(bom_prepended)) = c.remove("bom_prepended") else {
        return Err(StoreError::Corrupt);
    };
    Ok(EntryWork::Script { timeout_s, output_cap_bytes, interpreter, body_sha256, bom_prepended })
}

fn decode_journal(raw: &[u8]) -> Result<JobJournal, StoreError> {
    let inner = open_record(KIND_JOURNAL, raw, MAX_JOURNAL_RECORD_BYTES, MAX_JOURNAL_RECORD_BYTES)?;
    let Value::Object(mut members) = json::parse(&inner, MAX_JOURNAL_RECORD_BYTES).map_err(|_| StoreError::Corrupt)?
    else {
        return Err(StoreError::Corrupt);
    };
    let Some(Value::Str(jid_str)) = members.remove("journal_id") else {
        return Err(StoreError::Corrupt);
    };
    let journal_id = Id::parse(&jid_str).map_err(|_| StoreError::Corrupt)?;
    let next_accepted_seq = match members.remove("next_accepted_seq") {
        Some(Value::Int(v)) if v >= 1 => v.unsigned_abs(),
        _ => return Err(StoreError::Corrupt),
    };
    let Some(Value::Array(items)) = members.remove("entries") else {
        return Err(StoreError::Corrupt);
    };
    if !members.is_empty() || items.len() > JOURNAL_ENTRIES {
        return Err(StoreError::Corrupt);
    }

    let mut entries = BTreeMap::new();
    for item in items {
        let Value::Object(mut c) = item else {
            return Err(StoreError::Corrupt);
        };
        let Some(Value::Str(id_str)) = c.remove("job_id") else {
            return Err(StoreError::Corrupt);
        };
        let job_id = Id::parse(&id_str).map_err(|_| StoreError::Corrupt)?;
        let Some(Value::Str(state_str)) = c.remove("state") else {
            return Err(StoreError::Corrupt);
        };
        let state = state_from_str(&state_str)?;
        let created_ms = match c.remove("created_ms") {
            Some(Value::Int(v)) if v >= 0 => v.unsigned_abs(),
            _ => return Err(StoreError::Corrupt),
        };
        let expires_ms = match c.remove("expires_ms") {
            Some(Value::Int(v)) if v >= 0 => v.unsigned_abs(),
            _ => return Err(StoreError::Corrupt),
        };
        if expires_ms <= created_ms {
            return Err(StoreError::Corrupt);
        }
        let work = match (c.remove("install_sha256"), c.remove("restart_away")) {
            (Some(Value::Str(sha)), None) => {
                EntryWork::Install { names_sha256: Sha256Hex::parse(&sha).map_err(|_| StoreError::Corrupt)? }
            }
            (None, Some(Value::Str(away))) => {
                EntryWork::Restart { away_sessions: AwaySessions::parse(&away).map_err(|_| StoreError::Corrupt)? }
            }
            (None, None) => decode_script_work(&mut c)?,
            _ => return Err(StoreError::Corrupt),
        };
        let Some(Value::Bool(result_acked)) = c.remove("result_acked") else {
            return Err(StoreError::Corrupt);
        };
        let accepted_seq = match c.remove("accepted_seq") {
            Some(Value::Int(v)) if v >= 1 => v.unsigned_abs(),
            _ => return Err(StoreError::Corrupt),
        };
        if accepted_seq >= next_accepted_seq {
            return Err(StoreError::Corrupt);
        }
        let result = match c.remove("result") {
            None => None,
            Some(res_val) => {
                let res: JobResult = json::from_value(res_val).map_err(|_| StoreError::Corrupt)?;
                if res.job_id != job_id
                    || res.state != state
                    || !res.state.is_final()
                    || res.exit_code.is_some_and(|code| !(-2_147_483_648..=4_294_967_295).contains(&code))
                    || res.output_kept_bytes > res.output_bytes
                    || res.output_kept_bytes > OUTPUT_CAP_BYTES
                {
                    return Err(StoreError::Corrupt);
                }
                Some(res)
            }
        };
        if !c.is_empty() {
            return Err(StoreError::Corrupt);
        }
        // Invariants: final entries must hold a matching result; non-final entries hold none and cannot be acked.
        if state.is_final() != result.is_some() {
            return Err(StoreError::Corrupt);
        }
        if !state.is_final() && result_acked {
            return Err(StoreError::Corrupt);
        }
        if entries.contains_key(&job_id) {
            return Err(StoreError::Corrupt);
        }
        entries.insert(
            job_id.clone(),
            JournalEntry { job_id, state, created_ms, expires_ms, work, result, result_acked, accepted_seq },
        );
    }

    Ok(JobJournal { journal_id, next_accepted_seq, entries })
}

fn encode_job_params(params: &JobParams) -> Result<Vec<u8>, StoreError> {
    let mut obj = BTreeMap::new();
    obj.insert("args".to_owned(), Value::Array(params.args.iter().cloned().map(Value::Str).collect()));
    let env_map: BTreeMap<String, Value> = params.env.iter().map(|(k, v)| (k.clone(), Value::Str(v.clone()))).collect();
    obj.insert("env".to_owned(), Value::Object(env_map));
    obj.insert("job_id".to_owned(), Value::Str(params.job_id.to_string()));
    if let Some(stdin) = &params.stdin {
        obj.insert("stdin".to_owned(), Value::Str(b64_encode(stdin)));
    }
    if let Some(signed) = &params.signed {
        let bytes = json::encode(signed, KEPT_STATEMENT_BYTES).map_err(|_| StoreError::EncodeFailed)?;
        let value = json::parse(&bytes, KEPT_STATEMENT_BYTES).map_err(|_| StoreError::EncodeFailed)?;
        obj.insert("signed".to_owned(), value);
    }
    let inner = json::to_canonical(&Value::Object(obj));
    seal_record(KIND_JOB_PARAMS, &inner, MAX_JOB_PARAMS_RECORD_BYTES)
}

fn decode_job_params(expected_job_id: &Id, raw: &[u8]) -> Result<JobParams, StoreError> {
    let inner = open_record(KIND_JOB_PARAMS, raw, MAX_JOB_PARAMS_RECORD_BYTES, MAX_JOB_PARAMS_RECORD_BYTES)?;
    let Value::Object(mut members) =
        json::parse(&inner, MAX_JOB_PARAMS_RECORD_BYTES).map_err(|_| StoreError::Corrupt)?
    else {
        return Err(StoreError::Corrupt);
    };
    let Some(Value::Str(id_str)) = members.remove("job_id") else {
        return Err(StoreError::Corrupt);
    };
    let job_id = Id::parse(&id_str).map_err(|_| StoreError::Corrupt)?;
    if &job_id != expected_job_id {
        return Err(StoreError::Corrupt);
    }

    let Some(Value::Array(raw_args)) = members.remove("args") else {
        return Err(StoreError::Corrupt);
    };
    if raw_args.len() > 64 {
        return Err(StoreError::Corrupt);
    }
    let mut args = Vec::with_capacity(raw_args.len());
    let mut total_args_bytes = 0usize;
    for item in raw_args {
        let Value::Str(s) = item else {
            return Err(StoreError::Corrupt);
        };
        if s.len() > 4096 || s.contains('\0') {
            return Err(StoreError::Corrupt);
        }
        total_args_bytes = total_args_bytes.checked_add(s.len()).ok_or(StoreError::Corrupt)?;
        if total_args_bytes > 16_384 {
            return Err(StoreError::Corrupt);
        }
        args.push(s);
    }

    let Some(Value::Object(raw_env)) = members.remove("env") else {
        return Err(StoreError::Corrupt);
    };
    if raw_env.len() > 64 {
        return Err(StoreError::Corrupt);
    }
    let mut env = BTreeMap::new();
    for (k, v) in raw_env {
        let Value::Str(val) = v else {
            return Err(StoreError::Corrupt);
        };
        if k.is_empty() || k.len() > 128 || val.len() > 4096 || val.contains('\0') {
            return Err(StoreError::Corrupt);
        }
        env.insert(k, val);
    }

    let stdin = match members.remove("stdin") {
        None => None,
        Some(Value::Str(b64)) => Some(b64_decode(&b64, SCRIPT_STDIN_BYTES).map_err(|_| StoreError::Corrupt)?),
        Some(_) => return Err(StoreError::Corrupt),
    };
    let signed: Option<KeptStatement> = match members.remove("signed") {
        None => None,
        Some(value) => Some(json::from_value(value).map_err(|_| StoreError::Corrupt)?),
    };
    if signed.as_ref().is_some_and(|part| part.output_cap_bytes > OUTPUT_CAP_BYTES) {
        return Err(StoreError::Corrupt);
    }
    if !members.is_empty() {
        return Err(StoreError::Corrupt);
    }

    Ok(JobParams { job_id, args, env, stdin, signed })
}

pub(crate) fn can_read_journal(storage: &dyn Storage) -> Result<(), StoreError> {
    can_read(storage, JOURNAL_PATH, MAX_JOURNAL_RECORD_BYTES, decode_journal)
}

pub(crate) fn can_read_params(storage: &dyn Storage, job_id: &Id) -> Result<(), StoreError> {
    can_read(storage, &job_params_path(job_id), MAX_JOB_PARAMS_RECORD_BYTES, |raw| decode_job_params(job_id, raw))
}
