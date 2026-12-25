//! What the agent does with an offered release before anything is replaced (`docs/spec/self-update.md`, `UP-3` to `UP-13`):
//! it judges the offer, fetches the file, waits for a quiet moment, and has the candidate say what it can read.
//!
//! `ownrmm_proto::update` decides. This module keeps the record on the disk and drives the steps, and the operating
//! system is behind [`UpdateBackend`]. Nothing here waits: the download runs on a thread of its own.

mod record;
mod state;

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
use crate::transport::TransportError;

pub use record::{Kept, UPDATE_RECORD_PATH, read_record, write_record};
pub use state::{FILES, can_read_within, knows, unreadable_state};

/// How long a version has to run, beside an acknowledged heartbeat, before it counts as proven (`UP-3`).
const PROVEN_AFTER_MS: u64 = 60_000;
/// How often a record that could not be read is looked at again, and one that could not be written is written again.
const AGAIN_MS: u64 = 60_000;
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
    /// The [`io::Error`].
    fn start_self_check(&mut self) -> io::Result<()>;

    /// What the candidate printed, once it has ended well. `None` while it runs.
    fn poll_self_check(&mut self) -> Option<io::Result<Vec<u8>>>;

    /// Ends a self-check that takes too long.
    fn stop_self_check(&mut self);

    /// The state files that this program cannot read either, by the same names. Asked only when a candidate names one.
    fn unreadable_here(&mut self) -> Vec<String>;

    /// Prepares the swap and hands over to the recovery service (`UP-10` to `UP-12`). From then on [`AgentDriver::update_phase`]
    /// says that an update is open.
    ///
    /// # Errors
    ///
    /// Why nothing was handed over. Nothing was replaced.
    fn hand_over(&mut self, manifest: &ReleaseManifest) -> Result<(), UpdateFailure>;
}

/// What the loop and the thread that fetches have in common.
#[derive(Debug, Default)]
struct Link {
    stop: AtomicBool,
    end: Mutex<Option<Result<(), UpdateFailure>>>,
}

impl Link {
    fn end_with(&self, end: Result<(), UpdateFailure>) {
        let mut slot = self.end.lock().unwrap_or_else(PoisonError::into_inner);
        slot.get_or_insert(end);
    }

    fn take_end(&self) -> Option<Result<(), UpdateFailure>> {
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
    link: &'a Link,
}

impl Write for Stoppable<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.link.stop.load(Ordering::SeqCst) {
            return Err(io::ErrorKind::TimedOut.into());
        }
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
        let fetched =
            fetch(&self.sha256, self.size_bytes, &mut Stoppable { file: file.as_mut(), link: &link }, &gives_up);
        let end = match fetched {
            Ok(_) => {
                file.close_and_reopen().map_err(|error| of_disk(error.kind())).and_then(|file| self.read_again(file))
            }
            Err(error) => {
                // Closed before anybody hears of it, so that it can be deleted.
                drop(file);
                Err(why(&error))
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
        self.link.end_with(Err(UpdateFailure::Download));
    }
}

const fn of_disk(kind: io::ErrorKind) -> UpdateFailure {
    match kind {
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => UpdateFailure::DiskFull,
        _ => UpdateFailure::NotPrepared,
    }
}

const fn why(error: &TransportError) -> UpdateFailure {
    match error {
        TransportError::BodyTooLarge | TransportError::ReleaseSizeMismatch => UpdateFailure::SizeMismatch,
        TransportError::ReleaseIntegrityMismatch => UpdateFailure::HashMismatch,
        // The agent gave up. Why is known where it did.
        TransportError::SinkIo(io::ErrorKind::TimedOut) => UpdateFailure::Download,
        TransportError::SinkIo(kind) => of_disk(*kind),
        _ => UpdateFailure::Download,
    }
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
    Fetching {
        manifest: Box<ReleaseManifest>,
        link: Arc<Link>,
        since_ms: u64,
    },
    /// The file is good, and the agent waits for a quiet moment.
    Waiting {
        manifest: Box<ReleaseManifest>,
        since_ms: u64,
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
    /// The folder may still hold what an earlier process fetched.
    has_leftovers: bool,
    /// When each download of the last 24 hours began, in awake time. A restart begins a new count (`UP-7`).
    downloads: VecDeque<u64>,
    reports: VecDeque<UpdateStatus>,
    opened_ms: u64,
    acknowledged: bool,
    again_ms: u64,
    looked_ms: u64,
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
            has_leftovers: true,
            downloads: VecDeque::with_capacity(DOWNLOADS),
            reports: VecDeque::new(),
            opened_ms: now_ms,
            acknowledged: false,
            again_ms: now_ms.saturating_add(AGAIN_MS),
            looked_ms: now_ms,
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

    /// Begins a connection: the last outcome is said once more, and what was not said on the last one is old (`UP-30`).
    pub fn on_session_start(&mut self) {
        self.reports.clear();
        self.reports.extend(self.last_outcome());
    }

    fn last_outcome(&self) -> Option<UpdateStatus> {
        self.kept.record().and_then(|record| record.last_outcome().cloned()).filter(|_| !self.outcome_is_anothers)
    }

    /// This PC has a new identity: what became of an update before that is not said in its name (`UP-3`).
    pub fn on_new_identity(&mut self, driver: &dyn AgentDriver) {
        self.reports.clear();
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
    pub const fn on_heartbeat_acknowledged(&mut self) {
        self.acknowledged = true;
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
        if self.has_leftovers && self.phase == Phase::NoUpdate && matches!(self.work, Work::Idle | Work::Accepted(_)) {
            // A download that was given up can hold its file for a while. It is asked again at the next turn.
            self.has_leftovers = driver.update_backend().is_some_and(|backend| !backend.discard());
        }
        self.keep_up(driver, own.version, now_ms);
        self.work = match std::mem::replace(&mut self.work, Work::Idle) {
            Work::Accepted(manifest) => match start {
                Some(start) => self.fetch(driver, manifest, start, now_ms),
                None => Work::Accepted(manifest),
            },
            Work::Fetching { manifest, link, since_ms } => self.fetching(driver, manifest, link, since_ms, now_ms),
            Work::Waiting { manifest, since_ms } => self.waiting(driver, manifest, since_ms, moment, now_ms),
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
        if !is_open || now_ms.saturating_sub(self.looked_ms) < PHASE_LOOK_MS {
            return false;
        }
        self.looked_ms = now_ms;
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
                self.report(driver, outcome);
            }
            self.has_leftovers = true;
            // `UP-3`: 60 seconds outside an update.
            self.opened_ms = now_ms;
        }
        true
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
        now_ms: u64,
    ) -> Work {
        self.downloads.push_back(now_ms);
        let created = driver.update_backend().map(UpdateBackend::create_candidate);
        let file = match created {
            Some(Ok(file)) => file,
            Some(Err(error)) => {
                self.fail(driver, manifest.version, of_disk(error.kind()));
                return Work::Idle;
            }
            None => return Work::Idle,
        };
        self.report(driver, UpdateStatus { version: manifest.version, state: UpdateState::Downloading, reason: None });
        let link = Arc::new(Link::default());
        start(FetchOrder {
            sha256: manifest.sha256,
            size_bytes: manifest.size_bytes,
            file: Some(file),
            link: Arc::clone(&link),
        });
        Work::Fetching { manifest, link, since_ms: now_ms }
    }

    fn fetching(
        &mut self,
        driver: &mut dyn AgentDriver,
        manifest: Box<ReleaseManifest>,
        link: Arc<Link>,
        since_ms: u64,
        now_ms: u64,
    ) -> Work {
        if now_ms.saturating_sub(since_ms) >= DOWNLOAD_MS {
            // Whoever fetches ends at the next piece, or when the network gives up. Nobody waits for it.
            link.stop.store(true, Ordering::SeqCst);
            self.fail(driver, manifest.version, UpdateFailure::Download);
            return Work::Idle;
        }
        match link.take_end() {
            None => Work::Fetching { manifest, link, since_ms },
            Some(Ok(())) => {
                let status = UpdateStatus { version: manifest.version, state: UpdateState::Verified, reason: None };
                self.report(driver, status);
                Work::Waiting { manifest, since_ms: now_ms }
            }
            Some(Err(why)) => {
                self.fail(driver, manifest.version, why);
                Work::Idle
            }
        }
    }

    fn waiting(
        &mut self,
        driver: &mut dyn AgentDriver,
        manifest: Box<ReleaseManifest>,
        since_ms: u64,
        moment: Moment,
        now_ms: u64,
    ) -> Work {
        if now_ms.saturating_sub(since_ms) >= IDLE_WAIT_MS {
            self.fail(driver, manifest.version, UpdateFailure::NeverIdle);
            return Work::Idle;
        }
        let Some(backend) = driver.update_backend() else { return Work::Idle };
        // The cheap question first: the installer is asked only in a moment that would do.
        if !moment.is_quiet(false) || backend.installer_at_work() {
            return Work::Waiting { manifest, since_ms };
        }
        if backend.start_self_check().is_err() {
            self.fail(driver, manifest.version, UpdateFailure::SelfCheck);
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
            Some(_) if is_late => return Work::Waiting { manifest, since_ms },
            Some(printed) => self.judge_answer(driver, &manifest, needs, printed),
        };
        let Some(backend) = driver.update_backend() else { return Work::Idle };
        if judged.is_ok() && !moment.still_quiet(backend.installer_at_work()) {
            // The agent takes work again, and waits for the next moment within the same 6 hours.
            return Work::Waiting { manifest, since_ms };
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
        if self.kept.record() != Some(&record) && !self.kept.write(driver, record) {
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
        let Ok(record) = UpdateRecord::started_anew(retired_keys, own, None) else {
            return NewRecordOutcome::TooManyKeys;
        };
        if !self.kept.write(driver, record) {
            return NewRecordOutcome::NotStored;
        }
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
