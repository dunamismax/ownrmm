//! Backup results: one look at a PC, and the engine that reports it (`docs/spec/backup-monitoring.md`;
//! `docs/spec/protocol.md`, `PR-260` to `PR-262`).
//!
//! The files belong to another program and partly to users, so they are read on a thread of its own (`BK-16`), and
//! nothing of them reaches a log.

use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::thread;
use std::time::{Duration, Instant};

use ownrmm_proto::backup::{
    BackupAckStatus, BackupError, BackupInstallation, BackupJob, BackupPlace, BackupRejectReason, BackupReport,
    BackupReportAck, BackupState, BackupUnknown, JobName, error_text, fit, job_name,
};
use ownrmm_proto::channel::{AgentFrame, ErrorFrame, Framed};
use ownrmm_proto::encoding::{Id, hex_encode, sha256};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::MAX_INT;
use ownrmm_proto::limits::EffectiveLimits;

use crate::agent::ChannelSession;
use crate::clock::ServerTimeEstimator;
use crate::os::AgentDriver;
use crate::transport::TransportError;

pub mod duplicati;
#[doc(hidden)]
pub mod fuzz;
pub mod sqlite;

use duplicati::{AHEAD_MS, database_name, judge, read_jobs, read_results};
use sqlite::{Folder, Pace};

/// How often the PC is looked at (`BK-17`).
pub const LOOK_EVERY_MS: u64 = 5 * 60_000;
/// How often a report is sent although nothing changed.
pub const REPORT_EVERY_MS: u64 = 60 * 60_000;
/// How long an answer may take before the report says so (`BK-16`).
pub const PATIENCE_MS: u64 = 10 * 60_000;
/// How long the server has to answer before the report is sent again.
pub const ACK_TIMEOUT_MS: u64 = 30_000;
/// How long one installation of the machine may take (`BK-5`).
const MACHINE_LIMIT: Duration = Duration::from_secs(10);
/// How long those of all users may take together, so that none of them can use up the time of the machine's own.
const USERS_LIMIT: Duration = Duration::from_secs(20);

const MAX_INT_U64: u64 = MAX_INT.unsigned_abs();

/// A folder that could hold an installation.
pub struct FoundFolder {
    /// The kind of folder.
    pub place: BackupPlace,
    /// Its path, which stays on the PC.
    pub path: String,
    /// The open folder, or why it is not read.
    pub folder: Result<Box<dyn Folder>, BackupUnknown>,
}

impl fmt::Debug for FoundFolder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FoundFolder").field("place", &self.place).finish_non_exhaustive()
    }
}

/// What the operating system knows about Duplicati (`BK-2`, `BK-3`).
pub trait BackupMachine: Send {
    /// Whether its programs are installed.
    fn program_present(&self) -> bool;

    /// The folders of `BK-2` that exist, and whether some could not be looked for.
    fn folders(&self) -> (Vec<FoundFolder>, bool);
}

/// What a look found, without the times and the numbers of a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    /// Whether there is a Duplicati.
    pub state: BackupState,
    /// Whether its programs are installed.
    pub program_present: bool,
    /// Whether something could not be looked for.
    pub incomplete: bool,
    /// What was found.
    pub installations: Vec<BackupInstallation>,
}

impl Observation {
    /// A PC that could not be looked at (`BK-16`).
    const UNAVAILABLE: Self =
        Self { state: BackupState::Unavailable, program_present: false, incomplete: false, installations: Vec::new() };
}

/// The end of the last run that made a backup, as it was seen since the agent started (`BK-10`): by installation, job and
/// the name of the job's database. A job that was made again under the same number has another one.
pub type Completed = BTreeMap<(String, u64, String), u64>;

/// The time for each place (`BK-5`).
pub trait Paces {
    /// The time for an installation there.
    fn of(&self, place: BackupPlace) -> &dyn Pace;
}

/// Which installation it is, the same in each report and without a name in it (`BK-11`).
fn source_id(device: &Id, place: BackupPlace, path: &str) -> String {
    let text = format!("ownrmm-backup-source\n{}\n{place:?}\n{}", device.as_str(), path.to_lowercase());
    hex_encode(&sha256(text.as_bytes())[..8])
}

/// Reads one installation. `None` if the folder has none.
fn look_into(
    found: FoundFolder,
    device: &Id,
    now_ms: u64,
    pace: &dyn Pace,
    before: &Completed,
    seen: &mut Completed,
) -> Option<BackupInstallation> {
    let source_id = source_id(device, found.place, &found.path);
    let mut installation = BackupInstallation {
        source_id: source_id.clone(),
        place: found.place,
        unreadable: None,
        database_version: None,
        jobs: Vec::new(),
        jobs_omitted: 0,
    };
    let (folder, jobs) = match found.folder.and_then(|folder| Ok(read_jobs(&*folder, pace)?.map(|jobs| (folder, jobs))))
    {
        Ok(None) => return None,
        Ok(Some(read)) => read,
        Err(why) => {
            installation.unreadable = Some(why);
            let its_own = before.iter().filter(|((source, ..), _)| *source == source_id);
            seen.extend(its_own.map(|(key, at)| (key.clone(), *at)));
            return Some(installation);
        }
    };
    installation.database_version = Some(jobs.version);
    let names: Vec<_> =
        jobs.jobs.iter().map(|job| job.database.as_deref().map(|path| database_name(path, &found.path))).collect();
    for (job, name) in jobs.jobs.iter().zip(&names) {
        let is_shared = |name: &str| {
            let same = |other: &&Option<Result<String, _>>| matches!(other, Some(Ok(other)) if other.eq_ignore_ascii_case(name));
            names.iter().filter(same).count() > 1
        };
        let results = match name {
            None => Ok(None),
            Some(Err(why)) => Err(*why),
            Some(Ok(name)) if is_shared(name) => Err(BackupUnknown::Shared),
            Some(Ok(name)) => read_results(&*folder, name, pace),
        };
        let verdict = judge(job, &results, now_ms);
        let key = match name {
            Some(Ok(name)) if results != Err(BackupUnknown::Shared) => {
                Some((source_id.clone(), job.id, name.to_ascii_lowercase()))
            }
            _ => None,
        };
        // What was seen before counts only while the database cannot be read.
        let last_completed_ms = match &results {
            Ok(results) => results.as_ref().and_then(|results| results.completed_ms),
            Err(_) => key.as_ref().and_then(|key| before.get(key).copied()),
        };
        let last_completed_ms = last_completed_ms.filter(|&at| at <= now_ms.saturating_add(AHEAD_MS).min(MAX_INT_U64));
        if let (Some(key), Some(at)) = (key, last_completed_ms) {
            seen.insert(key, at);
        }
        let (name, name_withheld) = match job_name(&job.name) {
            JobName::Plain(name) => (Some(name), false),
            JobName::Withheld => (None, true),
            JobName::None => (None, false),
        };
        installation.jobs.push(BackupJob {
            job_id: job.id,
            name,
            name_withheld,
            last_run: verdict.run,
            last_completed_ms,
            last_error: verdict
                .error_at_ms
                .map(|at_ms| BackupError { at_ms, text: error_text(job.error_text.as_deref().unwrap_or_default()) }),
        });
    }
    Some(installation)
}

/// Looks at a PC once. `so_far` hears what was found after each installation, in case that a later one never answers.
pub fn look(
    machine: &dyn BackupMachine,
    device: &Id,
    now_ms: u64,
    paces: &dyn Paces,
    completed: &mut Completed,
    so_far: &mut dyn FnMut(Observation),
) -> Observation {
    let program_present = machine.program_present();
    let (mut folders, incomplete) = machine.folders();
    folders.sort_by_key(|found| found.place);
    let observation = |mut installations: Vec<BackupInstallation>, incomplete: bool| {
        let left_out = fit(&mut installations);
        Observation {
            state: if installations.is_empty() { BackupState::NotFound } else { BackupState::Found },
            program_present,
            incomplete: incomplete || left_out,
            installations,
        }
    };
    let mut seen = Completed::new();
    let mut installations = Vec::new();
    for found in folders {
        let pace = paces.of(found.place);
        if let Some(one) = look_into(found, device, now_ms, pace, completed, &mut seen) {
            installations.push(one);
            so_far(observation(installations.clone(), true));
        }
    }
    *completed = seen;
    observation(installations, incomplete)
}

/// Real time that is over at some moment.
struct Until(Instant);

impl Pace for Until {
    fn is_over(&self) -> bool {
        Instant::now() >= self.0
    }

    fn pause(&self) {
        thread::sleep(Duration::from_millis(300));
    }
}

/// The time of a look that runs on a thread of its own. Each begins when it is first asked for.
#[derive(Default)]
struct RealPaces {
    program_data: OnceCell<Until>,
    system_profile: OnceCell<Until>,
    users: OnceCell<Until>,
}

impl Paces for RealPaces {
    fn of(&self, place: BackupPlace) -> &dyn Pace {
        let (cell, limit) = match place {
            BackupPlace::ProgramData => (&self.program_data, MACHINE_LIMIT),
            BackupPlace::SystemProfile => (&self.system_profile, MACHINE_LIMIT),
            BackupPlace::UserLocal | BackupPlace::UserRoaming => (&self.users, USERS_LIMIT),
        };
        cell.get_or_init(|| Until(Instant::now() + limit))
    }
}

/// What the engine needs of the running session.
pub struct BackupSessionCtx<'a> {
    /// The system.
    pub driver: &'a dyn AgentDriver,
    /// The connection.
    pub session: &'a mut dyn ChannelSession,
    /// Its limits.
    pub limits: &'a EffectiveLimits,
    /// The number of the next frame.
    pub send_seq: &'a mut u64,
    /// The server's clock, as far as it is known.
    pub time_estimator: &'a ServerTimeEstimator,
    /// This PC.
    pub device: &'a Id,
}

impl fmt::Debug for BackupSessionCtx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupSessionCtx").finish_non_exhaustive()
    }
}

/// The clocks at one moment.
#[derive(Debug, Clone, Copy)]
struct Moment {
    collected_at_ms: u64,
    time_source: InventoryTimeSource,
    device_now_ms: u64,
}

impl Moment {
    fn now(ctx: &BackupSessionCtx<'_>, now_ms: u64) -> Self {
        let device_now_ms = ctx.driver.wall_clock().unix_ms().min(MAX_INT_U64);
        let (collected_at_ms, time_source) = match ctx.time_estimator.estimate_ms(now_ms) {
            Some(at) => (at.min(MAX_INT_U64), InventoryTimeSource::ServerEstimate),
            None => (device_now_ms, InventoryTimeSource::DeviceWallClock),
        };
        Self { collected_at_ms, time_source, device_now_ms }
    }
}

/// What the thread says: what it has so far, or everything with what it remembers.
type Said = (Observation, Option<Completed>);

/// A look that a thread is taking.
#[derive(Debug)]
struct Looking {
    said: Receiver<Said>,
    since_ms: u64,
    /// The clocks when it began. What it finds is at least that old, and may be no older than it says.
    moment: Moment,
    so_far: Option<Observation>,
    /// It took too long, or began for another identity, and what it says is not used.
    is_stale: bool,
}

/// Looks at the PC and reports what it found while `backup.v1` is in force (`BK-16`, `BK-17`). It keeps the newest
/// report alone: an older one says nothing that the newer does not say better.
#[derive(Default)]
pub struct BackupEngine {
    looking: Option<Looking>,
    looked_ms: Option<u64>,
    completed: Completed,
    last: Option<Observation>,
    reported_ms: Option<u64>,
    sequence: u64,
    pending: Option<BackupReport>,
    /// The frame that carries it, and when it left.
    sent: Option<(u64, u64)>,
    paused: bool,
}

impl fmt::Debug for BackupEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Not what it remembers: that has the names of files.
        f.debug_struct("BackupEngine")
            .field("looking", &self.looking)
            .field("last", &self.last)
            .field("pending", &self.pending)
            .field("paused", &self.paused)
            .finish_non_exhaustive()
    }
}

impl BackupEngine {
    /// An engine that knows nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A connection begins. The PC is looked at, and what is found is reported to this server.
    pub fn on_session_start(&mut self) {
        self.sent = None;
        // What was not delivered is old. A look that still runs may go on: what it finds has its own clocks, and is thrown
        // away if it took too long.
        self.pending = None;
        self.paused = false;
        self.looked_ms = None;
        self.reported_ms = None;
    }

    /// The PC gets another identity.
    pub fn reset(&mut self) {
        // A thread that hangs is remembered, so that it stays the only one.
        *self = Self { looking: self.looking.take(), ..Self::default() };
        if let Some(looking) = &mut self.looking {
            looking.is_stale = true;
        }
    }

    /// One turn of the agent's loop.
    ///
    /// # Errors
    ///
    /// If a frame cannot be sent.
    pub fn on_session_tick(&mut self, ctx: &mut BackupSessionCtx<'_>, now_ms: u64) -> Result<(), TransportError> {
        self.hear(ctx, now_ms);
        let is_due = self.looked_ms.is_none_or(|at| now_ms.saturating_sub(at) >= LOOK_EVERY_MS);
        if self.looking.is_none() && is_due {
            self.looked_ms = Some(now_ms);
            if let Some(machine) = ctx.driver.backup_machine() {
                self.begin(ctx, machine, now_ms);
            }
        }
        self.flush(ctx, now_ms)
    }

    fn begin(&mut self, ctx: &BackupSessionCtx<'_>, machine: Box<dyn BackupMachine>, now_ms: u64) {
        let (says, said) = channel();
        let (device, moment) = (ctx.device.clone(), Moment::now(ctx, now_ms));
        let mut completed = self.completed.clone();
        let work = move || {
            let mut so_far = |found| drop(says.send((found, None)));
            let paces = RealPaces::default();
            let found = look(&*machine, &device, moment.device_now_ms, &paces, &mut completed, &mut so_far);
            drop(says.send((found, Some(completed))));
        };
        if thread::Builder::new().name("ownrmm-backups".to_owned()).spawn(work).is_ok() {
            self.looking = Some(Looking { said, since_ms: now_ms, moment, so_far: None, is_stale: false });
        }
    }

    /// Takes what the thread has said.
    fn hear(&mut self, ctx: &BackupSessionCtx<'_>, now_ms: u64) {
        let Some(looking) = &mut self.looking else { return };
        loop {
            match looking.said.try_recv() {
                Ok((found, None)) => looking.so_far = Some(found),
                Ok((found, Some(completed))) => {
                    // It can have been ready for hours, while the PC was offline.
                    let is_old = now_ms.saturating_sub(looking.since_ms) >= PATIENCE_MS;
                    let (is_stale, moment) = (looking.is_stale || is_old, looking.moment);
                    self.looking = None;
                    if is_stale {
                        self.looked_ms = None;
                    } else {
                        self.completed = completed;
                        self.take(ctx, found, moment, now_ms);
                    }
                    return;
                }
                Err(TryRecvError::Empty) if now_ms.saturating_sub(looking.since_ms) < PATIENCE_MS => return,
                Err(why) => {
                    // It hangs, or it is gone. What it found until then is said once, and that it is not everything. From
                    // then on nothing is known: said again, it would look new while its clock stands still. And whatever
                    // still comes is too old.
                    let so_far = looking.so_far.take().filter(|_| !looking.is_stale);
                    let moment = if so_far.is_some() { looking.moment } else { Moment::now(ctx, now_ms) };
                    looking.is_stale = true;
                    if why == TryRecvError::Disconnected {
                        self.looking = None;
                    }
                    if so_far.is_some() || self.is_time(now_ms) {
                        self.take(ctx, so_far.unwrap_or(Observation::UNAVAILABLE), moment, now_ms);
                    }
                    return;
                }
            }
        }
    }

    /// Whether it is an hour since the last report, or there was none on this connection.
    fn is_time(&self, now_ms: u64) -> bool {
        self.reported_ms.is_none_or(|at| now_ms.saturating_sub(at) >= REPORT_EVERY_MS)
    }

    /// Makes a report of what was found, if it says something new or it is time.
    fn take(&mut self, ctx: &BackupSessionCtx<'_>, found: Observation, moment: Moment, now_ms: u64) {
        if !self.is_time(now_ms) && self.last.as_ref() == Some(&found) {
            return;
        }
        let mut id = [0; 16];
        if ctx.driver.rng().fill_bytes(&mut id).is_err() {
            return;
        }
        self.sequence = self.sequence.saturating_add(1).min(MAX_INT_U64);
        let mut report = BackupReport {
            report_id: Id::from_bytes(id),
            sequence: self.sequence,
            collected_at_ms: moment.collected_at_ms,
            time_source: moment.time_source,
            device_now_ms: moment.device_now_ms,
            state: found.state,
            program_present: found.program_present,
            incomplete: found.incomplete,
            installations: found.installations.clone(),
        };
        if report.validate().is_err() {
            // Nothing that this program makes should get here. If it does, the server hears that nothing is known.
            report.state = BackupState::Unavailable;
            report.installations.clear();
        }
        self.last = Some(found);
        self.reported_ms = Some(now_ms);
        self.pending = Some(report);
        self.sent = None;
    }

    fn flush(&mut self, ctx: &mut BackupSessionCtx<'_>, now_ms: u64) -> Result<(), TransportError> {
        let is_waiting = self.sent.is_some_and(|(_, at)| now_ms.saturating_sub(at) < ACK_TIMEOUT_MS);
        let Some(report) = self.pending.as_ref().filter(|_| !self.paused && !is_waiting) else { return Ok(()) };
        let seq = *ctx.send_seq;
        let framed = Framed { seq, re: None, frame: AgentFrame::BackupReport(Box::new(report.clone())) };
        let Ok(encoded) = framed.encode(ctx.limits) else {
            // The server takes only smaller frames than this one. It hears of the next look.
            self.pending = None;
            return Ok(());
        };
        *ctx.send_seq = seq.saturating_add(1);
        ctx.session.send_text(&encoded, ctx.driver.rng())?;
        self.sent = Some((seq, now_ms));
        Ok(())
    }

    /// The server answers a report (`PR-262`).
    pub fn on_report_ack(&mut self, ack: &BackupReportAck) {
        if self.pending.as_ref().is_none_or(|report| report.report_id != ack.report_id) {
            return;
        }
        self.sent = None;
        if ack.status == BackupAckStatus::Rejected && ack.reason == Some(BackupRejectReason::ArchivedTenant) {
            self.paused = true;
        } else {
            self.pending = None;
        }
    }

    /// The server answers a frame with an error.
    pub fn on_server_error(&mut self, code: &str, re: Option<u64>) {
        if self.sent.is_none_or(|(seq, _)| Some(seq) != re) {
            return;
        }
        self.sent = None;
        if code == ErrorFrame::INVALID {
            self.pending = None;
        } else {
            self.paused = true;
        }
    }

    /// When the loop has to come back.
    #[must_use]
    pub fn next_wake_mono_ms(&self, now_ms: u64) -> u64 {
        let look = match &self.looking {
            // The loop comes back twice a second for the answer. To one that hangs it comes back as if it looked again.
            Some(looking) if now_ms.saturating_sub(looking.since_ms) < PATIENCE_MS => now_ms.saturating_add(500),
            Some(_) => now_ms.saturating_add(LOOK_EVERY_MS),
            None => self.looked_ms.map_or(now_ms, |at| at.saturating_add(LOOK_EVERY_MS)),
        };
        let send = match (&self.pending, self.sent) {
            (Some(_), Some((_, at))) if !self.paused => at.saturating_add(ACK_TIMEOUT_MS),
            (Some(_), None) if !self.paused => now_ms,
            _ => u64::MAX,
        };
        look.min(send)
    }
}
