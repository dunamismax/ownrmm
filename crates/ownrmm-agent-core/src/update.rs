//! What the agent does with an offered release before anything is replaced (`docs/spec/self-update.md`, `UP-3` to `UP-13`):
//! it judges the offer, fetches the file, waits for a quiet moment, and has the candidate say what it can read.
//!
//! `ownrmm_proto::update` decides. This module keeps the record on the disk and drives the steps, and the operating
//! system is behind [`UpdateBackend`]. Nothing here waits: the download runs on a thread of its own.

pub mod handover;
mod record;
pub mod recovery;
mod state;
pub mod transaction;

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use ownrmm_proto::channel::{UpdateState, UpdateStatus};
use ownrmm_proto::encoding::{Id, Sha256Hex, Version};
use ownrmm_proto::manifest::ReleaseManifest;
use ownrmm_proto::sign::{Envelope, PublicKey};
use ownrmm_proto::update::{
    DOWNLOAD_MS, DOWNLOAD_WINDOW_MS, DOWNLOADS, FRESH_ACK_MS, IDLE_WAIT_MS, Phase, RefusedOffer, SELF_CHECK_MS,
    SelfCheckAnswer, SelfCheckNeeds, UpdateFailure, UpdateRecord, UpdateRefusal,
};
use sha2::{Digest, Sha256};

use crate::os::{AgentDriver, LogEvent};
use crate::retry::DEFAULT_RATE_LIMIT_RETRY_S;
use crate::transport::TransportError;

pub use record::{Kept, UPDATE_RECORD_PATH, read_record, write_record};
#[cfg(test)]
pub(crate) use state::needs;
pub use state::{FILES, can_read_within, knows, unreadable_state};
pub use transaction::Stage;

/// How long a version has to run, beside an acknowledged heartbeat, before it counts as proven (`UP-3`).
const PROVEN_AFTER_MS: u64 = 60_000;
/// How often a record that could not be read is looked at again, and one that could not be written is written again.
const AGAIN_MS: u64 = 60_000;
/// How often a health mark that could not be written is written again (`UP-18`), and what is left in the folder is deleted again.
const HEALTH_AGAIN_MS: u64 = 1_000;
const CLEAN_AGAIN_MS: u64 = 10_000;
/// How long a server that is full is left alone at least, if it says nothing, and at most (`UP-7`).
const FULL_S: (u64, u64, u64) = (30, DEFAULT_RATE_LIMIT_RETRY_S, 600);
/// How often an agent beside an open update looks whether it is over (`UP-19`).
pub const PHASE_LOOK_MS: u64 = 10_000;

/// The candidate's file while it is written. It lies where only `SYSTEM` and Administrators can reach it (`UP-8`).
pub trait CandidateFile: Write + Send + fmt::Debug {
    /// Puts everything on the disk, closes the file, and opens it again for reading.
    ///
    /// # Errors
    ///
    /// The [`io::Error`]. The file is worth nothing then.
    fn close_and_reopen(self: Box<Self>) -> io::Result<Box<dyn Read + Send>>;
}

/// What the operating system does for an update. An agent without it announces no `update.v1` (`PR-209`).
pub trait UpdateBackend: fmt::Debug {
    /// Whether the drive has room for a candidate of this size, two copies of this program and 64 MiB (`UP-6`).
    fn has_room(&self, candidate_bytes: u64) -> bool;

    /// Makes the candidate's file, in the place of one that is left from before.
    ///
    /// # Errors
    ///
    /// The [`io::Error`].
    fn create_candidate(&mut self) -> io::Result<Box<dyn CandidateFile>>;

    /// Deletes what an update that did not begin has left. It never touches an open one. Answers whether nothing is left.
    fn discard(&mut self) -> bool;

    /// Whether Windows Installer is at work (`UP-13`).
    fn installer_at_work(&self) -> bool;

    /// Starts the candidate for its self-check, with fixed arguments (`UP-9`).
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::PermissionDenied`] if a policy or a security product did not allow the program to start, or another
    /// [`io::Error`].
    fn start_self_check(&mut self) -> io::Result<()>;

    /// What the candidate printed, once it has ended well. `None` while it runs.
    ///
    /// Must never block the caller (`UP-9`).
    fn poll_self_check(&mut self) -> Option<io::Result<Vec<u8>>>;

    /// Ends a self-check that takes too long.
    ///
    /// Must return promptly without waiting for child or descendant teardown (`UP-9`).
    fn stop_self_check(&mut self);

    /// The state files that this program cannot read either, by the same names. Asked only when a candidate names one.
    fn unreadable_here(&mut self) -> Vec<String>;

    /// Lays the two copies of this program beside the candidate, on a thread (`UP-10`).
    fn start_copies(&mut self);

    /// Whether both lie there. `None` while they are made.
    fn poll_copies(&mut self) -> Option<Result<(), UpdateFailure>>;

    /// The transaction that is known on this PC, open or not (`UP-3`).
    fn known_transaction(&self) -> Option<Id>;

    /// Writes how far this candidate has come, and when (`UP-18`). Answers whether it is on the disk.
    fn write_health(&mut self, stage: Stage, at_ms: u64) -> bool;

    /// Looks after an open update: starts its recovery service if that does not run, and ends the update if the service is dead
    /// (`UP-24`).
    fn tend(&mut self);

    /// Prepares the swap and hands over to the recovery service (`UP-10` to `UP-12`). From then on [`AgentDriver::update_phase`]
    /// says that an update is open.
    ///
    /// # Errors
    ///
    /// Why nothing was handed over. Nothing was replaced. An update that ends after its transaction record was written is no
    /// error here: how it ended stands in the update record.
    fn hand_over(&mut self, manifest: &ReleaseManifest) -> Result<(), UpdateFailure>;
}

/// What the loop and the thread that fetches have in common.
#[derive(Debug, Default)]
struct Link {
    stop: AtomicBool,
    end: Mutex<Option<Result<(), NotFetched>>>,
}

/// Why a release did not come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotFetched {
    Failed(UpdateFailure),
    /// The server has no room at the moment, and has sent nothing (`UP-7`).
    Full {
        retry_after_s: Option<u64>,
    },
    /// No byte came, and nobody has said why.
    NotReached,
}

impl Link {
    fn end_with(&self, end: Result<(), NotFetched>) {
        let mut slot = self.end.lock().unwrap_or_else(PoisonError::into_inner);
        slot.get_or_insert(end);
    }

    fn take_end(&self) -> Option<Result<(), NotFetched>> {
        self.end.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

/// An order to fetch a release. Whoever takes it calls [`Self::carry_out`]. One that is dropped has failed.
#[derive(Debug)]
pub struct FetchOrder {
    sha256: Sha256Hex,
    size_bytes: u64,
    file: Option<Box<dyn CandidateFile>>,
    link: Arc<Link>,
}

/// The candidate's file, as whoever fetches sees it: it takes nothing more once the agent has given up.
#[derive(Debug)]
struct Stoppable<'a> {
    file: &'a mut dyn CandidateFile,
    has_begun: bool,
    link: &'a Link,
}

impl Write for Stoppable<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.link.stop.load(Ordering::SeqCst) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.has_begun = true;
        self.file.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl FetchOrder {
    /// Fetches with `fetch`, which gets the file's hash and size, where to write, and whether to give up.
    /// Then it reads the file again from the disk (`UP-8`).
    pub fn carry_out(
        mut self,
        fetch: impl FnOnce(&Sha256Hex, u64, &mut dyn Write, &dyn Fn() -> bool) -> Result<u64, TransportError>,
    ) {
        let Some(mut file) = self.file.take() else { return };
        let link = Arc::clone(&self.link);
        let gives_up = || link.stop.load(Ordering::SeqCst);
        let mut sink = Stoppable { file: file.as_mut(), has_begun: false, link: &link };
        let fetched = fetch(&self.sha256, self.size_bytes, &mut sink, &gives_up);
        let has_begun = sink.has_begun;
        let end = match fetched {
            Ok(_) => file
                .close_and_reopen()
                .map_err(|error| of_disk(error.kind()))
                .and_then(|file| self.read_again(file))
                .map_err(NotFetched::Failed),
            Err(error) => {
                // Closed before anybody hears of it, so that it can be deleted.
                drop(file);
                Err(why(&error, has_begun))
            }
        };
        self.link.end_with(end);
    }

    fn read_again(&self, file: Box<dyn Read + Send>) -> Result<(), UpdateFailure> {
        // One byte more than there may be, so that a longer file is seen.
        let mut file = file.take(self.size_bytes.saturating_add(1));
        let (mut hasher, mut size, mut piece) = (Sha256::new(), 0_u64, vec![0_u8; 64 * 1024]);
        loop {
            match file.read(&mut piece) {
                Ok(0) => break,
                Ok(read) => {
                    hasher.update(piece.get(..read).unwrap_or_default());
                    size = size.saturating_add(read as u64);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(UpdateFailure::NotPrepared),
            }
        }
        if size != self.size_bytes {
            Err(UpdateFailure::SizeMismatch)
        } else if Sha256Hex(hasher.finalize().into()) != self.sha256 {
            Err(UpdateFailure::HashMismatch)
        } else {
            Ok(())
        }
    }
}

impl Drop for FetchOrder {
    fn drop(&mut self) {
        // Also when the thread panicked: an update never waits for one that is gone.
        self.link.end_with(Err(NotFetched::Failed(UpdateFailure::Download)));
    }
}

const fn of_disk(kind: io::ErrorKind) -> UpdateFailure {
    match kind {
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => UpdateFailure::DiskFull,
        _ => UpdateFailure::NotPrepared,
    }
}

const fn why(error: &TransportError, has_begun: bool) -> NotFetched {
    let failure = match error {
        TransportError::RateLimited { retry_after_s } => {
            return NotFetched::Full { retry_after_s: *retry_after_s };
        }
        TransportError::BodyTooLarge | TransportError::ReleaseSizeMismatch => UpdateFailure::SizeMismatch,
        TransportError::ReleaseIntegrityMismatch => UpdateFailure::HashMismatch,
        // The agent gave up. Why is known where it did.
        TransportError::SinkIo(io::ErrorKind::TimedOut) => UpdateFailure::Download,
        TransportError::SinkIo(kind) => of_disk(*kind),
        // The server has an answer, and it will not change soon (`UP-7`, `PR-7`).
        TransportError::UnexpectedHttpStatus { status: ..500 }
        | TransportError::RedirectRefused { .. }
        | TransportError::CaptivePortal { .. }
        | TransportError::UnsupportedContentEncoding => UpdateFailure::Download,
        _ if !has_begun => return NotFetched::NotReached,
        _ => UpdateFailure::Download,
    };
    NotFetched::Failed(failure)
}

/// What the agent is doing, as far as an update has to know (`UP-13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moment {
    /// A job runs or has an attempt, Windows updates are being installed, or a removal waits.
    pub at_work: bool,
    /// This connection is alive (`PR-62`).
    pub connected: bool,
    /// How long ago the server acknowledged a heartbeat of this connection, in the agent's own clock.
    pub acknowledged_ago_ms: Option<u64>,
}

impl Moment {
    /// No connection.
    #[must_use]
    pub const fn offline(at_work: bool) -> Self {
        Self { at_work, connected: false, acknowledged_ago_ms: None }
    }

    /// Whether the agent may stop now, once more after the self-check (`UP-12`, item 3). The server has to have acknowledged a
    /// heartbeat of this connection, however long ago: one that only lets agents in is just the outage that a candidate would
    /// not survive.
    pub(crate) const fn still_quiet(self, installer_at_work: bool) -> bool {
        !self.at_work && self.connected && self.acknowledged_ago_ms.is_some() && !installer_at_work
    }

    /// Whether this is the quiet moment of `UP-13`.
    pub(crate) const fn is_quiet(self, installer_at_work: bool) -> bool {
        let fresh = matches!(self.acknowledged_ago_ms, Some(ago) if ago <= FRESH_ACK_MS);
        fresh && self.still_quiet(installer_at_work)
    }
}

/// What this build is and trusts.
#[derive(Debug, Clone, Copy)]
pub struct Own<'a> {
    /// The version of the program that runs, never a value from a file (`UP-6`).
    pub version: Version,
    /// The release keys that are compiled in.
    pub trusted: &'a [PublicKey],
}

/// How far an update is.
#[derive(Debug)]
enum Work {
    Idle,
    /// Accepted. The next tick with a connection fetches it.
    Accepted(Box<ReleaseManifest>),
    /// The server was full. The first tick with a connection after `again_ms` asks once more. It is the same try, and its hour
    /// goes on (`UP-7`).
    AskingAgain {
        manifest: Box<ReleaseManifest>,
        since_ms: u64,
        again_ms: u64,
    },
    Fetching {
        manifest: Box<ReleaseManifest>,
        link: Arc<Link>,
        since_ms: u64,
        /// The server has been full before.
        was_full: bool,
    },
    /// The file is good, and the agent waits for the copies of its own program and for a quiet moment.
    Waiting {
        manifest: Box<ReleaseManifest>,
        since_ms: u64,
        has_copies: bool,
    },
    Checking {
        manifest: Box<ReleaseManifest>,
        since_ms: u64,
        started_ms: u64,
    },
    /// The recovery service has it.
    HandedOver,
}

/// Drives one update at a time (`PR-130`).
#[derive(Debug)]
pub struct UpdateEngine {
    kept: Kept,
    work: Work,
    phase: Phase,
    /// The last outcome is one of the identity that this PC had before (`UP-3`).
    outcome_is_anothers: bool,
    /// An open update ended while the update record was unreadable; emit its outcome once readable on this connection (`UP-30`).
    pending_outcome_report: bool,
    /// The folder may still hold what an earlier process fetched.
    has_leftovers: bool,
    /// When each download of the last 24 hours began, in awake time. A restart begins a new count (`UP-7`).
    downloads: VecDeque<u64>,
    reports: VecDeque<UpdateStatus>,
    opened_ms: u64,
    acknowledged: bool,
    again_ms: u64,
    looked_ms: u64,
    clean_ms: u64,
    /// How far this candidate has come, and when. The second is when it is written next, or `None` once it is on the disk.
    health: Option<((Stage, u64), Option<u64>)>,
}

impl UpdateEngine {
    /// Reads what this PC remembers, and what an update is about to become.
    #[must_use]
    pub fn open(driver: &dyn AgentDriver) -> Self {
        let now_ms = driver.awake_ms();
        // The phase first: if the update ends between the two, the record that is read has its outcome and its bar.
        let phase = driver.update_phase();
        let kept = Kept::read(driver.storage());
        if matches!(kept, Kept::Unreadable) {
            driver.log().record(LogEvent::UpdateRecordUnreadable);
        }
        Self {
            kept,
            work: Work::Idle,
            phase,
            outcome_is_anothers: false,
            pending_outcome_report: false,
            has_leftovers: true,
            downloads: VecDeque::with_capacity(DOWNLOADS),
            reports: VecDeque::new(),
            opened_ms: now_ms,
            acknowledged: false,
            again_ms: now_ms.saturating_add(AGAIN_MS),
            looked_ms: now_ms,
            clean_ms: now_ms,
            health: None,
        }
    }

    /// What this agent is beside an open update (`UP-26`).
    #[must_use]
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    /// What this PC remembers.
    #[must_use]
    pub const fn kept(&self) -> &Kept {
        &self.kept
    }

    /// Whether no work may begin: on probation, and from the quiet moment on (`UP-12`, `UP-19`).
    #[must_use]
    pub const fn holds_work(&self) -> bool {
        self.phase.holds_work() || matches!(self.work, Work::Checking { .. } | Work::HandedOver)
    }

    /// Whether a policy waits, unanswered: until the update is over, and from the self-check on, because the candidate has said
    /// that it can read what is there now (`UP-2`, `UP-19`).
    #[must_use]
    pub const fn holds_policy(&self) -> bool {
        self.holds_trust()
    }

    /// Whether nobody may join signed-script mode (`UP-5`).
    #[must_use]
    pub const fn holds_trust(&self) -> bool {
        self.phase.on_probation() || matches!(self.work, Work::Checking { .. } | Work::HandedOver)
    }

    /// Whether it has to be asked again soon.
    #[must_use]
    pub const fn is_working(&self) -> bool {
        !matches!(self.work, Work::Idle) || !matches!(self.phase, Phase::NoUpdate)
    }

    /// How soon it has to be asked again without a connection. What an update has left is deleted then too.
    #[must_use]
    pub fn looks_again_in(&self, poll_ms: u64) -> Option<u64> {
        if self.is_working() { Some(poll_ms) } else { self.has_leftovers.then_some(CLEAN_AGAIN_MS) }
    }

    /// Begins a connection: the last outcome is said once more, and what was not said on the last one is old. Not while an
    /// update is under way: the server would take it for the outcome of that one, which comes when it is over (`UP-30`).
    pub fn on_session_start(&mut self) {
        self.reports.clear();
        self.pending_outcome_report = false;
        if !self.is_working() {
            self.reports.extend(self.last_outcome());
        }
    }

    fn last_outcome(&self) -> Option<UpdateStatus> {
        self.kept.record().and_then(|record| record.last_outcome().cloned()).filter(|_| !self.outcome_is_anothers)
    }

    /// This PC has a new identity: what became of an update before that is not said in its name (`UP-3`).
    pub fn on_new_identity(&mut self, driver: &dyn AgentDriver) {
        self.reports.clear();
        self.pending_outcome_report = false;
        self.outcome_is_anothers = true;
        self.forget_outcome(driver);
    }

    /// Takes the old identity's outcome out of the record, as soon as the record is this process's to write.
    fn forget_outcome(&mut self, driver: &dyn AgentDriver) {
        if !self.outcome_is_anothers || !self.may_write() {
            return;
        }
        let Some(mut record) = self.kept.record().cloned() else { return };
        self.outcome_is_anothers = record.last_outcome().is_some() && {
            record.forget_outcome();
            !self.kept.write(driver, record)
        };
    }

    /// The next report for the server.
    pub fn next_report(&mut self) -> Option<UpdateStatus> {
        self.reports.pop_front()
    }

    /// The server acknowledged a heartbeat.
    pub fn on_heartbeat_acknowledged(&mut self, awake_ms: u64) {
        self.acknowledged = true;
        self.has_come(Stage::Acknowledged, awake_ms);
    }

    /// This agent has come so far with its server. Only a candidate on probation says so to its recovery service (`UP-18`), and
    /// only the first time counts.
    pub fn has_come(&mut self, stage: Stage, awake_ms: u64) {
        if self.phase == Phase::Probation && self.health.is_none_or(|((before, _), _)| before < stage) {
            self.health = Some(((stage, awake_ms), Some(awake_ms)));
        }
    }

    fn write_health(&mut self, driver: &mut dyn AgentDriver, now_ms: u64) {
        self.has_come(Stage::Started, now_ms);
        if let Some(((stage, at_ms), Some(due_ms))) = self.health
            && now_ms >= due_ms
        {
            let is_written = driver.update_backend().is_some_and(|backend| backend.write_health(stage, at_ms));
            let due_ms = (!is_written).then(|| now_ms.saturating_add(HEALTH_AGAIN_MS));
            self.health = Some(((stage, at_ms), due_ms));
        }
    }

    fn report(&mut self, driver: &dyn AgentDriver, status: UpdateStatus) {
        driver.log().record(LogEvent::Update(status.clone()));
        self.reports.push_back(status);
    }

    /// Judges an offer, in the order of `UP-6`, and reports a refusal.
    pub fn on_offer(&mut self, envelope: &Envelope, own: Own<'_>, driver: &mut dyn AgentDriver) {
        match self.judge(envelope, own, driver) {
            Ok(manifest) => self.work = Work::Accepted(Box::new(manifest)),
            Err(refused) => self.report(driver, refused.status()),
        }
    }

    fn judge(
        &mut self,
        envelope: &Envelope,
        own: Own<'_>,
        driver: &mut dyn AgentDriver,
    ) -> Result<ReleaseManifest, RefusedOffer> {
        self.read_again(driver);
        let unnamed = |refusal: UpdateRefusal| RefusedOffer::unnamed(refusal.reason());
        let record = self.kept.record().ok_or(unnamed(UpdateRefusal::RecordUnreadable))?;
        if self.is_working() {
            return Err(unnamed(UpdateRefusal::Busy));
        }
        let manifest = record.check(envelope, own.trusted, own.version, &driver.agent_target())?;
        let named = |refusal: UpdateRefusal| RefusedOffer { version: manifest.version, reason: refusal.reason() };
        // Whether the connection is metered is not asked: a release goes over every one, so that it arrives on time (`Q-170`).
        let now_ms = driver.awake_ms();
        self.downloads.retain(|began_ms| now_ms.saturating_sub(*began_ms) < DOWNLOAD_WINDOW_MS);
        if self.downloads.len() >= DOWNLOADS {
            return Err(named(UpdateRefusal::TooOften));
        }
        let has_room = driver.update_backend().is_some_and(|backend| backend.has_room(manifest.size_bytes));
        if has_room { Ok(manifest) } else { Err(named(UpdateRefusal::DiskFull)) }
    }

    /// Reads a record again that could not be read. Another program may only have held it open.
    fn read_again(&mut self, driver: &dyn AgentDriver) {
        if matches!(self.kept, Kept::Unreadable) {
            self.kept = Kept::read(driver.storage());
            if self.kept.record().is_some() && self.pending_outcome_report && !self.is_working() {
                self.pending_outcome_report = false;
                if let Some(outcome) = self.last_outcome() {
                    self.report(driver, outcome);
                }
            }
        }
    }

    /// Whether the record is this process's to write. From the start of the recovery service until the update is over it is
    /// not (`UP-3`).
    fn may_write(&self) -> bool {
        self.phase == Phase::NoUpdate && !matches!(self.work, Work::HandedOver)
    }

    /// Ends an update that was never prepared. Its outcome stays for the next connection, if the disk takes it.
    fn fail(&mut self, driver: &mut dyn AgentDriver, version: Version, why: UpdateFailure) {
        self.has_leftovers = driver.update_backend().is_some_and(|backend| !backend.discard());
        self.work = Work::Idle;
        self.pending_outcome_report = false;
        if let Some(mut record) = self.kept.record().cloned() {
            record.never_prepared(version, why);
            if self.kept.write(driver, record) {
                self.outcome_is_anothers = false;
            }
        }
        let status = UpdateStatus { version, state: UpdateState::Failed, reason: Some(why.reason().to_owned()) };
        self.report(driver, status);
    }

    /// Does what is due. `start` takes an order to fetch, and is there only while there is a connection. Answers whether
    /// [`Self::phase`] has changed.
    pub fn tick(
        &mut self,
        driver: &mut dyn AgentDriver,
        own: Own<'_>,
        moment: Moment,
        start: Option<&mut dyn FnMut(FetchOrder)>,
    ) -> bool {
        let now_ms = driver.awake_ms();
        let changed = self.look(driver, now_ms);
        self.write_health(driver, now_ms);
        if self.has_leftovers
            && now_ms >= self.clean_ms
            && self.phase == Phase::NoUpdate
            && matches!(self.work, Work::Idle | Work::Accepted(_))
        {
            // A download that was given up can hold its file for a while, and the recovery service runs from the folder.
            self.clean_ms = now_ms.saturating_add(CLEAN_AGAIN_MS);
            self.has_leftovers = driver.update_backend().is_some_and(|backend| !backend.discard());
        }
        self.keep_up(driver, own.version, now_ms);
        self.work = match std::mem::replace(&mut self.work, Work::Idle) {
            Work::Accepted(manifest) => match start {
                Some(start) => {
                    self.downloads.push_back(now_ms);
                    let version = manifest.version;
                    let work = self.fetch(driver, manifest, start, (now_ms, false));
                    if matches!(work, Work::Fetching { .. }) {
                        self.report(driver, UpdateStatus { version, state: UpdateState::Downloading, reason: None });
                    }
                    work
                }
                None => Work::Accepted(manifest),
            },
            Work::AskingAgain { manifest, since_ms, again_ms } => match start {
                _ if now_ms.saturating_sub(since_ms) >= DOWNLOAD_MS => {
                    self.fail(driver, manifest.version, UpdateFailure::Download);
                    Work::Idle
                }
                Some(start) if now_ms >= again_ms => self.fetch(driver, manifest, start, (since_ms, true)),
                _ => Work::AskingAgain { manifest, since_ms, again_ms },
            },
            Work::Fetching { manifest, link, since_ms, was_full } => {
                self.fetching(driver, manifest, link, (since_ms, was_full), now_ms)
            }
            Work::Waiting { manifest, since_ms, has_copies } => {
                self.waiting(driver, manifest, (since_ms, has_copies), moment, now_ms)
            }
            Work::Checking { manifest, since_ms, started_ms } => {
                self.checking(driver, manifest, (since_ms, started_ms), moment, now_ms)
            }
            work @ (Work::Idle | Work::HandedOver) => work,
        };
        changed
    }

    /// Looks whether an open update is over (`UP-19`, `UP-24`).
    fn look(&mut self, driver: &mut dyn AgentDriver, now_ms: u64) -> bool {
        let is_open = self.phase != Phase::NoUpdate || matches!(self.work, Work::HandedOver);
        let is_woken = driver.take_update_wake();
        if !is_open && !(is_woken && self.has_missed_one(driver)) {
            return false;
        }
        if !is_woken && now_ms.saturating_sub(self.looked_ms) < PHASE_LOOK_MS {
            return false;
        }
        self.looked_ms = now_ms;
        if let Some(backend) = driver.update_backend() {
            backend.tend();
        }
        let phase = driver.update_phase();
        if phase == self.phase && phase != Phase::NoUpdate {
            return false;
        }
        self.phase = phase;
        if phase == Phase::NoUpdate {
            // The recovery service has written what became of it.
            self.work = Work::Idle;
            self.kept = Kept::read(driver.storage());
            // An update that the new identity has seen the end of is its own.
            self.outcome_is_anothers = false;
            if let Some(outcome) = self.last_outcome() {
                self.pending_outcome_report = false;
                self.report(driver, outcome);
            } else {
                self.pending_outcome_report = matches!(self.kept, Kept::Unreadable);
            }
            (self.has_leftovers, self.clean_ms, self.health) = (true, now_ms, None);
            // `UP-3`: 60 seconds outside an update.
            self.opened_ms = now_ms;
        } else {
            self.pending_outcome_report = false;
        }
        true
    }

    /// Whether the record tells of the end of an update that this process has not known of. The same wake comes for an
    /// administrator's request.
    fn has_missed_one(&self, driver: &dyn AgentDriver) -> bool {
        let last = |kept: &Kept| kept.record().and_then(UpdateRecord::last_transaction).cloned();
        let now = last(&Kept::read(driver.storage()));
        matches!(self.work, Work::Idle) && now.is_some() && now != last(&self.kept)
    }

    /// Notes that this version works here (`UP-3`), and looks after a record that could not be read.
    fn keep_up(&mut self, driver: &dyn AgentDriver, own: Version, now_ms: u64) {
        if now_ms < self.again_ms || !self.may_write() {
            return;
        }
        self.again_ms = now_ms.saturating_add(AGAIN_MS);
        self.read_again(driver);
        self.forget_outcome(driver);
        let worked = self.acknowledged && now_ms.saturating_sub(self.opened_ms) >= PROVEN_AFTER_MS;
        if worked
            && let Some(record) = self.kept.record()
            && record.proven().is_none_or(|proven| proven < own)
        {
            let mut record = record.clone();
            record.prove(own);
            self.kept.write(driver, record);
        }
    }

    fn fetch(
        &mut self,
        driver: &mut dyn AgentDriver,
        manifest: Box<ReleaseManifest>,
        start: &mut dyn FnMut(FetchOrder),
        (since_ms, was_full): (u64, bool),
    ) -> Work {
        let created = driver.update_backend().map(UpdateBackend::create_candidate);
        let file = match created {
            Some(Ok(file)) => file,
            Some(Err(error)) => {
                self.fail(driver, manifest.version, of_disk(error.kind()));
                return Work::Idle;
            }
            None => return Work::Idle,
        };
        let link = Arc::new(Link::default());
        start(FetchOrder {
            sha256: manifest.sha256,
            size_bytes: manifest.size_bytes,
            file: Some(file),
            link: Arc::clone(&link),
        });
        Work::Fetching { manifest, link, since_ms, was_full }
    }

    fn fetching(
        &mut self,
        driver: &mut dyn AgentDriver,
        manifest: Box<ReleaseManifest>,
        link: Arc<Link>,
        (since_ms, was_full): (u64, bool),
        now_ms: u64,
    ) -> Work {
        match link.take_end() {
            None if now_ms.saturating_sub(since_ms) >= DOWNLOAD_MS => {
                // Whoever fetches ends at the next piece, or when the network gives up. Nobody waits for it.
                link.stop.store(true, Ordering::SeqCst);
                self.fail(driver, manifest.version, UpdateFailure::Download);
                Work::Idle
            }
            None => Work::Fetching { manifest, link, since_ms, was_full },
            Some(Ok(())) => {
                let status = UpdateStatus { version: manifest.version, state: UpdateState::Verified, reason: None };
                self.report(driver, status);
                if let Some(backend) = driver.update_backend() {
                    backend.start_copies();
                }
                Work::Waiting { manifest, since_ms: now_ms, has_copies: false }
            }
            Some(Err(NotFetched::NotReached)) if !was_full => {
                self.fail(driver, manifest.version, UpdateFailure::Download);
                Work::Idle
            }
            Some(Err(end @ (NotFetched::Full { .. } | NotFetched::NotReached))) => {
                let retry_after_s = if let NotFetched::Full { retry_after_s } = end { retry_after_s } else { None };
                let (least, unsaid, most) = FULL_S;
                let wait_ms = retry_after_s.unwrap_or(unsaid).clamp(least, most) * 1_000;
                // Up to a quarter more, so that not all PCs of one address come back together.
                let wait_ms = driver.rng().uniform_u64(wait_ms, wait_ms + wait_ms / 4).unwrap_or(wait_ms);
                Work::AskingAgain { manifest, since_ms, again_ms: now_ms.saturating_add(wait_ms) }
            }
            Some(Err(NotFetched::Failed(why))) => {
                self.fail(driver, manifest.version, why);
                Work::Idle
            }
        }
    }

    fn waiting(
        &mut self,
        driver: &mut dyn AgentDriver,
        manifest: Box<ReleaseManifest>,
        (since_ms, mut has_copies): (u64, bool),
        moment: Moment,
        now_ms: u64,
    ) -> Work {
        if now_ms.saturating_sub(since_ms) >= IDLE_WAIT_MS {
            self.fail(driver, manifest.version, UpdateFailure::NeverIdle);
            return Work::Idle;
        }
        let Some(backend) = driver.update_backend() else { return Work::Idle };
        if !has_copies {
            match backend.poll_copies() {
                None => {}
                Some(Ok(())) => has_copies = true,
                Some(Err(why)) => {
                    self.fail(driver, manifest.version, why);
                    return Work::Idle;
                }
            }
        }
        // The cheap question first: the installer is asked only in a moment that would do.
        if !has_copies || !moment.is_quiet(false) || backend.installer_at_work() {
            return Work::Waiting { manifest, since_ms, has_copies };
        }
        if let Err(error) = backend.start_self_check() {
            let is_denied = error.kind() == io::ErrorKind::PermissionDenied;
            let why = if is_denied { UpdateFailure::NotAllowed } else { UpdateFailure::SelfCheck };
            self.fail(driver, manifest.version, why);
            return Work::Idle;
        }
        Work::Checking { manifest, since_ms, started_ms: now_ms }
    }

    fn checking(
        &mut self,
        driver: &mut dyn AgentDriver,
        manifest: Box<ReleaseManifest>,
        (since_ms, started_ms): (u64, u64),
        moment: Moment,
        now_ms: u64,
    ) -> Work {
        let needs = state::needs(driver);
        let is_late = now_ms.saturating_sub(started_ms) >= SELF_CHECK_MS;
        let Some(backend) = driver.update_backend() else { return Work::Idle };
        let judged = match backend.poll_self_check() {
            None if !is_late => return Work::Checking { manifest, since_ms, started_ms },
            None => {
                backend.stop_self_check();
                Err(UpdateFailure::SelfCheck)
            }
            // The agent itself was away for long, in an attempt to connect. What was read then may not be what is there now.
            Some(_) if is_late => return Work::Waiting { manifest, since_ms, has_copies: true },
            Some(printed) => self.judge_answer(driver, &manifest, needs, printed),
        };
        let Some(backend) = driver.update_backend() else { return Work::Idle };
        if judged.is_ok() && !moment.still_quiet(backend.installer_at_work()) {
            // The agent takes work again, and waits for the next moment within the same 6 hours.
            return Work::Waiting { manifest, since_ms, has_copies: true };
        }
        match judged.and_then(|()| self.prepare(driver, &manifest)) {
            Ok(()) => {
                self.looked_ms = now_ms;
                Work::HandedOver
            }
            Err(why) => {
                self.fail(driver, manifest.version, why);
                Work::Idle
            }
        }
    }

    fn judge_answer(
        &self,
        driver: &mut dyn AgentDriver,
        manifest: &ReleaseManifest,
        needs: SelfCheckNeeds,
        printed: io::Result<Vec<u8>>,
    ) -> Result<(), UpdateFailure> {
        let answer = printed.ok().and_then(|printed| SelfCheckAnswer::from_bytes(&printed).ok());
        let answer = answer.ok_or(UpdateFailure::SelfCheck)?;
        let mut unreadable_here = Vec::new();
        if !answer.unreadable.is_empty() {
            unreadable_here = driver.update_backend().map(UpdateBackend::unreadable_here).unwrap_or_default();
            // A candidate's own words never reach the log.
            for name in state::FILES.iter().filter(|name| answer.unreadable.iter().any(|said| said == *name)) {
                driver.log().record(LogEvent::CandidateCannotRead { file: name });
            }
        }
        let retired = self.kept.record().map(UpdateRecord::retired_keys).ok_or(UpdateFailure::NotPrepared)?;
        answer.judge(manifest, needs, retired, &unreadable_here)
    }

    /// The retired keys first (`UP-4`): they stay retired whatever becomes of the update.
    fn prepare(&mut self, driver: &mut dyn AgentDriver, manifest: &ReleaseManifest) -> Result<(), UpdateFailure> {
        let mut record = self.kept.record().cloned().ok_or(UpdateFailure::NotPrepared)?;
        record.retire(&manifest.retired_keys).map_err(|_| UpdateFailure::NotPrepared)?;
        // In any case, also when nothing has changed: from here on a record that is gone counts as damaged (`UP-3`).
        if !self.kept.write(driver, record) {
            return Err(UpdateFailure::NotPrepared);
        }
        driver.update_backend().ok_or(UpdateFailure::NotPrepared)?.hand_over(manifest)
    }

    /// Starts a new record, because an administrator asked for it on this PC (`UP-3`).
    pub fn new_record(
        &mut self,
        driver: &mut dyn AgentDriver,
        retired_keys: &[String],
        own: Version,
    ) -> NewRecordOutcome {
        self.read_again(driver);
        if self.is_working() {
            return NewRecordOutcome::UpdateOpen;
        }
        if self.kept.record().is_some() {
            return NewRecordOutcome::Readable;
        }
        // What is left of the last update would look like an open one to a record that does not know it.
        let known = driver.update_backend().and_then(|backend| backend.known_transaction());
        let Ok(record) = UpdateRecord::started_anew(retired_keys, own, known) else {
            return NewRecordOutcome::TooManyKeys;
        };
        if !self.kept.write(driver, record) {
            return NewRecordOutcome::NotStored;
        }
        self.pending_outcome_report = false;
        self.has_leftovers = true;
        NewRecordOutcome::Done
    }
}

impl Drop for UpdateEngine {
    fn drop(&mut self) {
        if let Work::Fetching { link, .. } = &self.work {
            link.stop.store(true, Ordering::SeqCst);
        }
    }
}

/// A request for a new update record, which an administrator left for the service (`UP-3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRecordRequest {
    /// Names the request, so that its answer is not taken for another's.
    pub request_id: Id,
    /// The identifiers of the release keys that are retired. The administrator said so if there are none.
    pub retired_keys: Vec<String>,
}

/// What became of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewRecordOutcome {
    /// There is a new record on the disk.
    Done,
    /// The record can be read, and nothing lifts a bar (`UP-21`).
    Readable,
    /// An update is not over.
    UpdateOpen,
    /// More than 32 keys, or something that is not a key's identifier.
    TooManyKeys,
    /// It could not be written.
    NotStored,
}
