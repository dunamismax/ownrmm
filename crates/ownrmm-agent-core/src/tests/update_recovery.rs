//! The swap, the probation and the way back (`docs/spec/self-update.md`, `UP-10` to `UP-26`) on a simulated PC that can lose
//! its power, or its recovery service, at every single step.
//!
//! The PC knows two programs that differ in one thing: what the candidate does when it runs. Windows is played by [`World`]:
//! it starts services at boot, starts an agent again that crashed, and refuses to replace a program that runs or is held open.

use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::{Arc, Mutex};

use ownrmm_proto::encoding::{Id, Sha256Hex, Version};
use ownrmm_proto::manifest::ReleaseManifest;
use ownrmm_proto::update::{
    ABANDONED_MS, HEALTH_DEADLINE_MS, Outcome, Phase, RollbackReason, TransactionState, UpdateFailure, UpdateRecord,
};

use crate::clock::RandomSource;
use crate::os::{Storage, StorageError, TempWriteHandle};
use crate::sim::{SimulatedRandom, SimulatedStorage};
use crate::update::handover::{
    AbolishOutcome, Beside, Predecessor, abolish, beside, clean_up, hand_over, lowest_for_package, phase_of, tend,
};
use crate::update::recovery::{AgentService, Doing, End, File, Hashed, Notice, Place, Registration, run};
use crate::update::transaction::{
    HealthMark, Order, PackageNote, Process, ProgramInfo, Stage, TRANSACTION_FILE, Transaction,
};
use crate::update::{Kept, UPDATE_RECORD_PATH, read_record, write_record};

const SECOND: u64 = 1_000;
const MINUTE: u64 = 60 * SECOND;
const OLD: Version = Version::new(1, 5, 0);
const NEW: Version = Version::new(1, 6, 0);
/// Files of the state folder that no update may touch (`UP-1`).
const KEPT: [&str; 4] = ["journal.cache", "trust.cache", "config.json", "identity.cache"];

/// The programs that can lie somewhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Code {
    Old,
    New,
    /// A package's program, of another version.
    Package,
    /// Half a file.
    Torn,
}

fn hash_of(code: Code) -> Sha256Hex {
    Sha256Hex::of(format!("{code:?}").as_bytes())
}

/// What the candidate does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Candidate {
    /// The server acknowledges its heartbeat after so long.
    Healthy(u64),
    ExitsAtStart,
    NeverConnects,
    NeverAcknowledged,
    /// Windows cannot start it.
    DoesNotStart,
    /// It works, and does not stop when it is told to.
    HealthyButDeaf,
    /// It never connects, and does not stop either.
    NeverConnectsAndDeaf,
}

/// What a power cut makes of an exchange that was not on the disk yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Torn {
    Old,
    New,
    Nothing,
    Half,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    Nobody,
    Until(u64),
    /// By a user, until the PC restarts.
    UntilRestart,
}

#[derive(Debug, Clone, Copy)]
struct Running {
    process: Process,
    code: Code,
    since_ms: u64,
    stopping: bool,
}

/// What somebody else does, and when.
type Event = (u64, fn(&mut World));

#[derive(Debug, Clone)]
struct World {
    now_ms: u64,
    /// The PC does something, one number for each. At this one it loses its power, or the service its life.
    steps: usize,
    cut_at: Option<usize>,
    /// Or as soon as the transaction record says this.
    cut_in: Option<TransactionState>,
    torn: Torn,
    installed: Option<Code>,
    /// What Windows Installer has saved of it.
    saved: Option<Code>,
    candidate: Option<Code>,
    second: Option<Code>,
    own: Option<Code>,
    protected: bool,
    scheduled: bool,
    held: Held,
    behaves: Candidate,
    old_is_deaf: bool,
    agent_is_there: bool,
    disabled: bool,
    running: Option<Running>,
    /// Windows starts the agent again then, after a crash.
    again_ms: Option<u64>,
    created: u64,
    marks: Vec<Id>,
    life_ms: Option<u64>,
    starts: Vec<u64>,
    asked_to_start: usize,
    registered: Option<Order>,
    registration_stays: bool,
    end_recovery_fails: bool,
    deregister_calls: usize,
    busy_update_files: Vec<String>,
    /// Windows does not allow the program of the recovery service to start.
    copy_is_banned: bool,
    recovery_enabled: bool,
    installer_until_ms: u64,
    shuts_down_at_ms: Option<u64>,
    /// Windows starts no agent until then.
    refuses_until_ms: u64,
    /// Nobody can read the program in place until then, nor the two copies.
    unreadable_until_ms: u64,
    copies_unreadable_until_ms: u64,
    /// There is no room for a copy of the program while something of this is there.
    no_room_beside: Vec<File>,
    /// A rename that passes a program that runs.
    passes_running: bool,
    /// Windows starts the agent by itself right before a rename.
    starts_before_exchange: bool,
    /// The registry's memory outlives the next restart, as it does when Windows only pretends to shut down.
    keeps_marks: bool,
    /// The new agent ends at every start from now on.
    is_broken: bool,
    /// A security product keeps the recovery service from starting.
    is_blocked: bool,
    /// Somebody has a handle to the recovery service, so that its entry stays until then although it was deleted.
    entry_held_until_ms: u64,
    is_marked: bool,
    /// So often Windows does not disable the agent's service, or set the program's access list.
    refusals: usize,
    /// `drop_scheduled` fails until this awake time after `drop_scheduled_allow_first` calls succeed.
    drop_scheduled_fail_until_ms: u64,
    drop_scheduled_allow_first: usize,
    drop_scheduled_calls: usize,
    /// `protect` fails until this awake time.
    protect_fail_until_ms: u64,
    protect_calls: usize,
    /// `agent()` reports `AgentService::Unknown` during `[from, until)`.
    agent_unknown_window: Option<(u64, u64)>,
    /// `agent()` reports `Doing::Starting` (while running) during `[from, until)`.
    agent_starting_window: Option<(u64, u64)>,
    notices: usize,
    woken: usize,
    /// What others do at their time.
    events: Vec<Event>,
    /// A package of ours has stopped the agent and is not done. So often somebody started it or moved a program meanwhile.
    package_works: bool,
    disturbed: usize,
    /// Scripted answers for `File::Second` hashes, popped before falling back to `second`.
    second_hash_script: VecDeque<Hashed>,
    /// Counts `hash()` calls for `File::Second` and `File::Own`.
    second_hash_calls: usize,
    own_hash_calls: usize,
    /// When `enable_agent(false)` runs, records whether `Transaction::read` already had `disabled == true`.
    disabled_recorded_before_disable: Vec<bool>,
    /// How long no agent ran, at the longest.
    without_agent_since_ms: Option<u64>,
    longest_gap_ms: u64,
}

/// The power is gone, or the process of the recovery service.
struct Cut;

type Shared = Arc<Mutex<World>>;

fn step(world: &Shared) {
    let mut world = world.lock().expect("the world");
    world.steps += 1;
    if world.cut_at == Some(world.steps) {
        drop(world);
        resume_unwind(Box::new(Cut));
    }
}

/// A folder that counts what is done to it.
#[derive(Debug, Clone)]
struct Folder {
    files: SimulatedStorage,
    world: Shared,
}

impl Storage for Folder {
    fn ensure_dir(&self, dir: &str) -> Result<(), StorageError> {
        self.files.ensure_dir(dir)
    }
    fn read_file(&self, path: &str, max_bytes: usize) -> Result<Vec<u8>, StorageError> {
        self.files.read_file(path, max_bytes)
    }
    fn create_temp(&self, temp_path: &str) -> Result<Box<dyn TempWriteHandle>, StorageError> {
        step(&self.world);
        self.files.create_temp(temp_path)
    }
    fn replace_file(&self, temp_path: &str, target_path: &str) -> Result<(), StorageError> {
        step(&self.world);
        self.files.replace_file(temp_path, target_path)
    }
    fn sync_dir(&self, dir: &str) -> Result<(), StorageError> {
        step(&self.world);
        self.files.sync_dir(dir)?;
        if let Ok(Some(record)) = Transaction::read(&self.files) {
            let is_there = record.state != TransactionState::Probation || record.started.is_some();
            let mut world = self.world.lock().expect("the world");
            if is_there && world.cut_in == Some(record.state) {
                world.cut_in = None;
                drop(world);
                resume_unwind(Box::new(Cut));
            }
        }
        Ok(())
    }
    fn remove_file(&self, path: &str) -> Result<(), StorageError> {
        step(&self.world);
        if self.world.lock().expect("the world").busy_update_files.iter().any(|busy| busy == path) {
            return Err(StorageError::InterruptedReplace);
        }
        self.files.remove_file(path)
    }
    fn remove_dir(&self, dir: &str) -> Result<(), StorageError> {
        self.files.remove_dir(dir)
    }
    fn list_dir(&self, dir: &str) -> Result<Vec<String>, StorageError> {
        self.files.list_dir(dir)
    }
}

#[derive(Debug)]
struct Pc {
    world: Shared,
    state: Folder,
    updates: Folder,
    rng: SimulatedRandom,
}

fn id() -> Id {
    Id::from_bytes([7; 16])
}

impl World {
    fn is_held(&self) -> bool {
        match self.held {
            Held::Nobody => false,
            Held::Until(until_ms) => self.now_ms < until_ms,
            Held::UntilRestart => true,
        }
    }

    fn start(&mut self) -> bool {
        if !self.agent_is_there
            || self.disabled
            || self.now_ms < self.refuses_until_ms
            || self.shuts_down_at_ms.is_some_and(|at| self.now_ms >= at)
        {
            return false;
        }
        if self.running.is_some() {
            return true;
        }
        let Some(code @ (Code::Old | Code::New | Code::Package)) = self.installed else { return false };
        if code == Code::New && self.behaves == Candidate::DoesNotStart {
            return false;
        }
        self.created += 1;
        // Numbers are used again. Only the time of its creation tells one process from the next.
        let process = Process { pid: 40, created: self.created };
        self.running = Some(Running { process, code, since_ms: self.now_ms, stopping: false });
        true
    }

    /// A process that ended without a word: Windows starts its service again after 5 seconds.
    fn crash(&mut self) {
        self.running = None;
        self.again_ms = Some(self.now_ms + 5 * SECOND);
    }
}

impl Pc {
    fn new(behaves: Candidate) -> Self {
        let world = Arc::new(Mutex::new(World {
            now_ms: 10 * MINUTE,
            steps: 0,
            cut_at: None,
            cut_in: None,
            torn: Torn::New,
            installed: Some(Code::Old),
            saved: None,
            candidate: Some(Code::New),
            second: Some(Code::Old),
            own: Some(Code::Old),
            protected: true,
            scheduled: false,
            held: Held::Nobody,
            behaves,
            old_is_deaf: false,
            agent_is_there: true,
            disabled: false,
            running: None,
            again_ms: None,
            created: 100,
            marks: Vec::new(),
            life_ms: None,
            starts: Vec::new(),
            asked_to_start: 0,
            registered: None,
            registration_stays: false,
            end_recovery_fails: false,
            deregister_calls: 0,
            busy_update_files: Vec::new(),
            copy_is_banned: false,
            recovery_enabled: false,
            installer_until_ms: 0,
            events: Vec::new(),
            package_works: false,
            disturbed: 0,
            shuts_down_at_ms: None,
            refuses_until_ms: 0,
            unreadable_until_ms: 0,
            copies_unreadable_until_ms: 0,
            no_room_beside: Vec::new(),
            passes_running: false,
            starts_before_exchange: false,
            keeps_marks: false,
            is_broken: false,
            is_blocked: false,
            entry_held_until_ms: 0,
            is_marked: false,
            refusals: 0,
            drop_scheduled_fail_until_ms: 0,
            drop_scheduled_allow_first: 0,
            drop_scheduled_calls: 0,
            protect_fail_until_ms: 0,
            protect_calls: 0,
            agent_unknown_window: None,
            agent_starting_window: None,
            notices: 0,
            woken: 0,
            second_hash_script: VecDeque::new(),
            second_hash_calls: 0,
            own_hash_calls: 0,
            disabled_recorded_before_disable: Vec::new(),
            without_agent_since_ms: None,
            longest_gap_ms: 0,
        }));
        world.lock().expect("the world").start();
        let folder = || Folder { files: SimulatedStorage::new(), world: Arc::clone(&world) };
        let pc = Self { state: folder(), updates: folder(), rng: SimulatedRandom::new(5), world: Arc::clone(&world) };
        for name in KEPT {
            pc.state.files.overwrite_raw(name, name.as_bytes().to_vec());
        }
        let mut record = UpdateRecord::default();
        record.retire(&["0123456789abcdef".to_owned()]).expect("room");
        write_record(&pc.state.files, &pc.rng, &record).expect("written");
        pc
    }

    fn change<T>(&self, change: impl FnOnce(&mut World) -> T) -> T {
        change(&mut self.world.lock().expect("the world"))
    }

    fn info(code: Code, version: Version) -> ProgramInfo {
        ProgramInfo { version, sha256: hash_of(code), size_bytes: 10 }
    }

    fn hand_over(&mut self) -> Result<(), UpdateFailure> {
        let manifest = ReleaseManifest {
            format: 1,
            version: NEW,
            target_triple: "x86_64-pc-windows-msvc".to_owned(),
            sha256: hash_of(Code::New),
            size_bytes: 10,
            min_version: Version::new(0, 0, 0),
            created_ms: 1,
            retired_keys: Vec::new(),
        };
        let process = self.change(|world| world.running.expect("the agent runs").process);
        hand_over(self, id(), &manifest, &Predecessor { program: Self::info(Code::Old, OLD), process })
    }

    /// Time passes, and everybody else does what is due.
    fn let_pass(&self, ms: u64) {
        let mut mark = None;
        self.change(|world| {
            world.now_ms += ms;
            let now_ms = world.now_ms;
            let (due, later) = std::mem::take(&mut world.events).into_iter().partition(|(at_ms, _)| *at_ms <= now_ms);
            world.events = later;
            for (_, happens) in due as Vec<Event> {
                happens(world);
            }
            if world.is_marked && world.now_ms >= world.entry_held_until_ms {
                (world.is_marked, world.registered) = (false, None);
            }
            let now_ms = world.now_ms;
            if let Some(running) = world.running {
                let deaf = match running.code {
                    Code::Old => world.old_is_deaf,
                    Code::New => {
                        matches!(world.behaves, Candidate::HealthyButDeaf | Candidate::NeverConnectsAndDeaf)
                    }
                    _ => false,
                };
                if running.stopping && !deaf {
                    world.running = None;
                    world.again_ms = None;
                } else if running.code == Code::New && world.is_broken {
                    world.crash();
                } else if running.code == Code::New {
                    let ran_ms = now_ms - running.since_ms;
                    let stage = match world.behaves {
                        Candidate::Healthy(after_ms) if ran_ms >= after_ms => Some(Stage::Acknowledged),
                        Candidate::HealthyButDeaf if ran_ms >= 3 * SECOND => Some(Stage::Acknowledged),
                        Candidate::NeverAcknowledged if ran_ms >= 3 * SECOND => Some(Stage::Welcomed),
                        Candidate::ExitsAtStart => {
                            world.crash();
                            None
                        }
                        _ => None,
                    };
                    mark = stage.map(|stage| HealthMark { id: id(), process: running.process, stage, at_ms: now_ms });
                }
            }
            if world.again_ms.is_some_and(|again_ms| now_ms >= again_ms) {
                world.again_ms = None;
                world.start();
            }
            match (world.running, world.without_agent_since_ms) {
                (Some(_), Some(since)) => {
                    world.longest_gap_ms = world.longest_gap_ms.max(now_ms - since);
                    world.without_agent_since_ms = None;
                }
                (None, None) => world.without_agent_since_ms = Some(now_ms),
                _ => {}
            }
        });
        // The first mark of a stage counts.
        if let Some(mark) = mark
            && HealthMark::read(&self.updates.files)
                .is_none_or(|old| old.process != mark.process || old.stage != mark.stage)
        {
            let _ = mark.write(&self.updates.files, &self.rng);
        }
    }

    /// The power comes back. Windows starts both services, the agent first: the worse order (`UP-26`).
    fn boot(&self) {
        self.change(|world| {
            world.now_ms = 20 * SECOND;
            (world.running, world.again_ms, world.shuts_down_at_ms) = (None, None, None);
            (world.life_ms, world.without_agent_since_ms) = (None, None);
            if !world.keeps_marks {
                world.marks.clear();
            }
            world.starts.clear();
            world.installer_until_ms = 0;
            if world.held == Held::UntilRestart {
                world.held = Held::Nobody;
            }
            if std::mem::take(&mut world.scheduled) {
                world.installed = Some(Code::Package);
            }
            world.start();
        });
    }

    fn record(&self) -> UpdateRecord {
        read_record(&self.state.files).expect("readable").expect("a record")
    }

    fn transaction_state(&self) -> Option<TransactionState> {
        Transaction::read(&self.updates.files).ok().flatten().map(|record| record.state)
    }

    /// What the process of the agent does beside the update, until nothing is open any more.
    fn settle(&mut self) {
        for _ in 0..400 {
            let registered =
                self.change(|world| world.registered.clone().filter(|_| world.recovery_enabled && !world.is_blocked));
            if let Some(order) = registered {
                assert_eq!(run(self, &order), End::Over);
                continue;
            }
            let Some(running) = self.change(|world| world.running) else {
                self.let_pass(10 * SECOND);
                continue;
            };
            let own = hash_of(running.code);
            if phase_of(self, own) == Phase::NoUpdate {
                assert!(clean_up(self, own), "nothing of a finished update stays");
                return;
            }
            tend(self, own, running.since_ms);
            self.let_pass(10 * SECOND);
        }
        panic!("the update never ends: {:?}", self.world);
    }

    /// Runs the service. Answers whether it was cut off.
    fn run_until_cut(&mut self) -> bool {
        let Some(order) =
            self.change(|world| world.registered.clone().filter(|_| world.recovery_enabled && !world.is_blocked))
        else {
            return false;
        };
        catch_unwind(AssertUnwindSafe(|| run(self, &order))).is_err_and(|cut| cut.is::<Cut>())
    }

    /// Exactly one healthy agent service, and nothing of the PC's memory touched (criterion 2 of `P4.5c`).
    fn assert_sound(&self, when: &str) {
        let world = self.world.lock().expect("the world").clone();
        let running = world.running.unwrap_or_else(|| panic!("{when}: no agent runs"));
        assert_eq!(Some(running.code), world.installed, "{when}: the program that runs is the one in place");
        assert!(matches!(running.code, Code::Old | Code::New), "{when}: {:?}", running.code);
        assert!(!world.disabled && world.agent_is_there, "{when}: the service is enabled");
        assert!(world.protected, "{when}: the program has its access list");
        assert!(!world.scheduled, "{when}: nothing waits for the next restart");
        assert_eq!(world.registered, None, "{when}: no recovery service is left");
        assert_eq!(self.updates.files.all_paths(), Vec::<String>::new(), "{when}: the folder is empty");
        for name in KEPT {
            assert_eq!(self.state.files.raw_file(name).as_deref(), Some(name.as_bytes()), "{when}: {name}");
        }
        let record = self.record();
        assert_eq!(record.retired_keys(), ["0123456789abcdef"], "{when}: a retired key stays retired");
        assert_eq!(record.last_transaction(), Some(&id()), "{when}: the outcome is known");
        let last = record.last_outcome().expect("an outcome").clone();
        let is_new = running.code == Code::New;
        assert_eq!(last.version, NEW);
        assert_eq!(is_new, last.state == Outcome::Installed.state(), "{when}: {last:?} and {:?}", running.code);
        let is_barred = last.state == Outcome::RolledBack(RollbackReason::Exited).state();
        assert_eq!(record.barred(), is_barred.then_some(NEW), "{when}: {last:?}");
    }
}

impl Place for Pc {
    fn state(&self) -> &dyn Storage {
        &self.state
    }
    fn updates(&self) -> &dyn Storage {
        &self.updates
    }
    fn rng(&self) -> &dyn RandomSource {
        &self.rng
    }
    fn awake_ms(&self) -> u64 {
        self.change(|world| world.now_ms)
    }
    fn pause(&mut self, ms: u64) {
        assert!(ms > 0, "a wait without time would never end");
        self.let_pass(ms);
    }
    fn is_shutting_down(&self) -> bool {
        self.change(|world| world.shuts_down_at_ms.is_some_and(|at| world.now_ms >= at))
    }
    fn hash(&self, file: File) -> Hashed {
        self.change(|world| {
            match file {
                File::Second => {
                    world.second_hash_calls += 1;
                    if let Some(scripted) = world.second_hash_script.pop_front() {
                        return scripted;
                    }
                }
                File::Own => {
                    world.own_hash_calls += 1;
                }
                File::Installed | File::Candidate => {}
            }
            let (code, unreadable_until_ms) = match file {
                File::Installed => (world.installed, world.unreadable_until_ms),
                File::Candidate => (world.candidate, 0),
                File::Second => (world.second, world.copies_unreadable_until_ms),
                File::Own => (world.own, world.copies_unreadable_until_ms),
            };
            if world.now_ms < unreadable_until_ms {
                return Hashed::Unreadable;
            }
            code.map_or(Hashed::Nothing, |code| Hashed::Is(hash_of(code)))
        })
    }
    fn exchange(&mut self, from: File) -> Result<(), StorageError> {
        step(&self.world);
        let old = self.change(|world| {
            if std::mem::take(&mut world.starts_before_exchange) {
                world.start();
            }
            let is_held = world.is_held();
            let source = match from {
                File::Candidate => &mut world.candidate,
                _ => &mut world.second,
            };
            if source.is_none() {
                return Err(StorageError::NotFound);
            }
            if is_held || (world.running.is_some() && !world.passes_running) {
                return Err(StorageError::InterruptedReplace);
            }
            let old = world.installed;
            world.disturbed += usize::from(world.package_works);
            world.installed = source.take();
            world.protected = false;
            Ok(old)
        })?;
        let cut = catch_unwind(AssertUnwindSafe(|| step(&self.world)));
        if let Err(cut) = cut {
            self.change(|world| {
                world.installed = match world.torn {
                    Torn::Old => old,
                    Torn::New => world.installed,
                    Torn::Nothing => None,
                    Torn::Half => Some(Code::Torn),
                };
            });
            resume_unwind(cut);
        }
        Ok(())
    }
    fn copy(&mut self, from: File, to: File) -> Result<(), StorageError> {
        step(&self.world);
        let is_there = |file| match file {
            File::Installed => self.hash(File::Installed) != Hashed::Nothing,
            _ => self.hash(File::Candidate) != Hashed::Nothing,
        };
        let is_full = self.change(|world| world.no_room_beside.clone()).into_iter().any(is_there);
        self.change(|world| {
            let code = if from == File::Own { world.own } else { world.second };
            let to = if to == File::Own { &mut world.own } else { &mut world.second };
            *to = if is_full { None } else { code };
        });
        if is_full { Err(StorageError::NoSpace) } else { Ok(()) }
    }
    fn discard(&mut self, file: File) {
        step(&self.world);
        self.change(|world| {
            *(if file == File::Installed { &mut world.installed } else { &mut world.candidate }) = None
        });
    }
    fn close_program(&mut self) -> Result<(), StorageError> {
        step(&self.world);
        self.change(|world| {
            world.protected = false;
            if world.is_held() { Err(StorageError::InterruptedReplace) } else { Ok(()) }
        })
    }
    fn protect(&mut self) -> bool {
        step(&self.world);
        self.change(|world| {
            world.protect_calls += 1;
            if world.now_ms < world.protect_fail_until_ms {
                return false;
            }
            let is_refused = world.refusals > 0;
            world.refusals = world.refusals.saturating_sub(1);
            world.protected |= !is_refused;
            !is_refused
        })
    }
    fn drop_scheduled(&mut self) -> bool {
        step(&self.world);
        self.change(|world| {
            world.drop_scheduled_calls += 1;
            if world.drop_scheduled_allow_first > 0 {
                world.drop_scheduled_allow_first -= 1;
                world.scheduled = false;
                return true;
            }
            if world.now_ms < world.drop_scheduled_fail_until_ms {
                return false;
            }
            world.scheduled = false;
            true
        })
    }
    fn agent(&self) -> AgentService {
        self.change(|world| {
            if world.agent_unknown_window.is_some_and(|(from, until)| (from..until).contains(&world.now_ms)) {
                return AgentService::Unknown;
            }
            match (world.agent_is_there, world.running) {
                (false, _) => AgentService::Gone,
                (true, running) => AgentService::There {
                    doing: match running {
                        None => Doing::Stopped,
                        Some(running) if running.stopping => Doing::Stopping,
                        Some(_)
                            if world
                                .agent_starting_window
                                .is_some_and(|(from, until)| (from..until).contains(&world.now_ms)) =>
                        {
                            Doing::Starting
                        }
                        Some(_) => Doing::Running,
                    },
                    process: running.map(|running| running.process),
                    disabled: world.disabled,
                },
            }
        })
    }
    fn stop_agent(&mut self) {
        step(&self.world);
        self.change(|world| {
            if let Some(running) = &mut world.running {
                running.stopping = true;
            }
        });
    }
    fn start_agent(&mut self) -> bool {
        step(&self.world);
        self.change(|world| {
            world.disturbed += usize::from(world.package_works);
            world.start()
        })
    }
    fn enable_agent(&mut self, enabled: bool) -> bool {
        step(&self.world);
        let persisted_disabled = Transaction::read(&self.updates.files).ok().flatten().is_some_and(|tx| tx.disabled);
        self.change(|world| {
            if !enabled {
                world.disabled_recorded_before_disable.push(persisted_disabled);
            }
            let is_refused = world.refusals > 0;
            world.refusals = world.refusals.saturating_sub(1);
            if !is_refused {
                world.disabled = !enabled;
            }
            !is_refused
        })
    }
    fn wake_agent(&mut self) {
        self.change(|world| world.woken += 1);
    }
    fn runs(&self, process: Process) -> bool {
        self.change(|world| world.running.is_some_and(|running| running.process == process))
    }
    fn end_process(&mut self, process: Process) {
        step(&self.world);
        self.change(|world| {
            if world.running.is_some_and(|running| running.process == process) {
                world.crash();
            }
        });
    }
    fn installer_at_work(&self) -> bool {
        self.change(|world| world.now_ms < world.installer_until_ms)
    }
    fn has_boot_mark(&self, id: &Id) -> bool {
        self.change(|world| world.marks.contains(id))
    }
    fn give_sign_of_life(&mut self) {
        self.change(|world| world.life_ms = Some(world.now_ms));
    }
    fn last_sign_of_life(&self) -> Option<u64> {
        self.change(|world| world.life_ms)
    }
    fn count_start(&mut self) -> u32 {
        self.change(|world| {
            let now_ms = world.now_ms;
            world.starts.retain(|start| now_ms - start < 10 * MINUTE);
            world.starts.push(now_ms);
            u32::try_from(world.starts.len()).expect("few")
        })
    }
    fn make_boot_mark(&mut self, id: &Id) -> bool {
        step(&self.world);
        self.change(|world| world.marks.push(id.clone()));
        true
    }
    fn registration(&self) -> Registration {
        self.change(|world| {
            world.registered.clone().map_or(Registration::Nothing, |order| Registration::There(Some(order)))
        })
    }
    fn register(&mut self, order: &Order) -> Result<(), UpdateFailure> {
        step(&self.world);
        self.change(|world| {
            if world.registration_stays || world.is_marked {
                return Err(UpdateFailure::NotPrepared);
            }
            (world.registered, world.recovery_enabled) = (Some(order.clone()), true);
            if world.copy_is_banned { Err(UpdateFailure::NotAllowed) } else { Ok(()) }
        })
    }
    fn start_recovery(&mut self) {
        self.change(|world| world.asked_to_start += 1);
    }
    fn end_recovery(&mut self) -> bool {
        step(&self.world);
        self.change(|world| {
            if world.end_recovery_fails {
                return false;
            }
            world.recovery_enabled = false;
            true
        })
    }
    fn deregister(&mut self) -> bool {
        step(&self.world);
        self.change(|world| {
            world.deregister_calls += 1;
            if world.registration_stays {
                return world.registered.is_none();
            }
            world.marks.clear();
            // As Windows does: the entry is marked, and goes with the last handle to it.
            world.is_marked = world.registered.is_some() && world.now_ms < world.entry_held_until_ms;
            if !world.is_marked {
                world.registered = None;
            }
            true
        })
    }
    fn notice(&mut self, _notice: Notice) {
        self.change(|world| world.notices += 1);
    }
}

fn outcome(pc: &Pc) -> (String, String) {
    let record = pc.record();
    let last = record.last_outcome().expect("an outcome");
    (format!("{:?}", last.state), last.reason.clone().unwrap_or_default())
}

fn said(state: &str, reason: &str) -> (String, String) {
    (state.to_owned(), reason.to_owned())
}

const EVERY: [(Candidate, &str, &str); 7] = [
    (Candidate::Healthy(5 * SECOND), "Installed", ""),
    (Candidate::ExitsAtStart, "RolledBack", "exited"),
    (Candidate::NeverConnects, "RolledBack", "timeout_connect"),
    (Candidate::NeverAcknowledged, "RolledBack", "timeout_ack"),
    (Candidate::DoesNotStart, "RolledBack", "not_started"),
    (Candidate::HealthyButDeaf, "Installed", ""),
    (Candidate::NeverConnectsAndDeaf, "RolledBack", "timeout_connect"),
];

#[test]
fn up_14_up_18_up_20_each_candidate_ends_as_it_deserves() {
    for (behaves, state, reason) in EVERY {
        let mut pc = Pc::new(behaves);
        pc.hand_over().expect("handed over");
        pc.settle();
        assert_eq!(outcome(&pc), said(state, reason), "{behaves:?}");
        pc.assert_sound(&format!("{behaves:?}"));
        let world = pc.world.lock().expect("the world");
        assert!(world.woken >= 1, "the agent hears of it");
        assert!(world.longest_gap_ms <= 40 * SECOND, "{behaves:?}: {} ms without an agent", world.longest_gap_ms);
    }
}

#[test]
fn up_15_up_25_a_power_cut_at_every_step_leaves_one_healthy_agent() {
    let mut cuts = 0;
    for (behaves, _, _) in EVERY {
        for torn in [Torn::Old, Torn::New, Torn::Nothing, Torn::Half] {
            for cut_at in 1.. {
                let mut pc = Pc::new(behaves);
                let when = format!("{behaves:?}, {torn:?}, cut at {cut_at}");
                pc.change(|world| (world.cut_at, world.torn) = (Some(cut_at), torn));
                let is_cut = catch_unwind(AssertUnwindSafe(|| pc.hand_over())).is_err() || pc.run_until_cut();
                pc.change(|world| world.cut_at = None);
                if !is_cut {
                    // There was no such step any more.
                    break;
                }
                cuts += 1;
                pc.boot();
                pc.let_pass(SECOND);
                if pc.updates.files.raw_file(TRANSACTION_FILE).is_none()
                    && pc.change(|world| world.registered.is_none())
                {
                    // Cut off before anything was handed over, or after everything was over.
                    pc.settle();
                    assert!(pc.change(|world| world.running.is_some()), "{when}");
                    continue;
                }
                pc.settle();
                pc.assert_sound(&when);
            }
        }
    }
    assert!(cuts > 500, "{cuts}");
}

#[test]
fn up_11_up_25_a_crash_of_the_recovery_service_at_every_step_leaves_one_healthy_agent() {
    let mut crashes = 0;
    for (behaves, state, _) in EVERY {
        for cut_at in 1.. {
            let mut pc = Pc::new(behaves);
            pc.hand_over().expect("handed over");
            let when = format!("{behaves:?}, crash at {cut_at}");
            pc.change(|world| world.cut_at = Some(world.steps + cut_at));
            let is_cut = pc.run_until_cut();
            pc.change(|world| world.cut_at = None);
            if !is_cut {
                break;
            }
            crashes += 1;
            // Windows starts it again after a second.
            pc.let_pass(SECOND);
            pc.settle();
            pc.assert_sound(&when);
            if state == "RolledBack" {
                assert_ne!(outcome(&pc).0, "Installed", "{when}");
            }
        }
    }
    assert!(crashes > 150, "{crashes}");
}

#[test]
fn tm_55_a_second_cut_while_the_first_is_repaired_changes_nothing() {
    for behaves in [Candidate::Healthy(5 * SECOND), Candidate::NeverConnects] {
        let mut cuts = 0;
        for first in 1.. {
            let mut done = false;
            for second in 1.. {
                let mut pc = Pc::new(behaves);
                pc.hand_over().expect("handed over");
                pc.change(|world| (world.cut_at, world.torn) = (Some(world.steps + first), Torn::Nothing));
                if !pc.run_until_cut() {
                    done = true;
                    break;
                }
                pc.boot();
                pc.change(|world| (world.cut_at, world.torn) = (Some(world.steps + second), Torn::Half));
                let is_cut = pc.run_until_cut();
                pc.change(|world| world.cut_at = None);
                if !is_cut {
                    break;
                }
                cuts += 1;
                pc.boot();
                pc.settle();
                pc.assert_sound(&format!("{behaves:?}, cuts at {first} and {second}"));
            }
            if done {
                break;
            }
        }
        assert!(cuts > 250, "{cuts}");
    }
}

#[test]
fn up_15_a_program_that_is_held_open_is_not_swapped_and_nothing_is_barred() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    pc.change(|world| world.held = Held::UntilRestart);
    pc.settle();
    assert_eq!(outcome(&pc), said("Failed", "swap_denied"));
    pc.assert_sound("held");
    // A scanner is done within the 20 seconds.
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    pc.change(|world| world.held = Held::Until(world.now_ms + 15 * SECOND));
    pc.settle();
    assert_eq!(outcome(&pc), said("Installed", ""));
}

/// Runs the service until the record says this, and ends its process there.
fn until(pc: &mut Pc, state: TransactionState) {
    pc.change(|world| world.cut_in = Some(state));
    assert!(pc.run_until_cut(), "the service ends before {state:?}");
    assert_eq!(pc.transaction_state(), Some(state));
}

#[test]
fn up_20_a_user_who_holds_the_new_program_open_leaves_the_pc_with_an_agent_until_the_next_restart() {
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| {
        world.held = Held::UntilRestart;
        world.shuts_down_at_ms = Some(world.now_ms + 60 * MINUTE);
        world.longest_gap_ms = 0;
    });
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(&mut pc, &order), End::ShutDown);
    pc.change(|world| {
        assert_eq!(world.running.map(|running| running.code), Some(Code::New), "better this one than none");
        assert!(world.longest_gap_ms <= 40 * SECOND, "{}", world.longest_gap_ms);
    });
    assert_eq!(phase_of(&pc, hash_of(Code::New)), Phase::Restoring, "an operator can restart the PC");
    assert_eq!(pc.record().barred(), Some(NEW), "the bar comes first");
    pc.boot();
    pc.settle();
    assert_eq!(outcome(&pc), said("RolledBack", "timeout_connect"));
    pc.assert_sound("after the restart");
}

#[test]
fn up_22_a_restart_during_the_probation_goes_back_and_a_shutdown_is_not_taken_for_a_crash() {
    for (behaves, at_ms) in [
        (Candidate::Healthy(5 * SECOND), 20 * SECOND),
        (Candidate::NeverConnects, 50 * SECOND),
        (Candidate::ExitsAtStart, 6 * SECOND),
    ] {
        let mut pc = Pc::new(behaves);
        pc.hand_over().expect("handed over");
        until(&mut pc, TransactionState::Probation);
        pc.change(|world| world.shuts_down_at_ms = Some(world.now_ms + at_ms));
        let order = pc.change(|world| world.registered.clone()).expect("registered");
        if behaves != Candidate::ExitsAtStart {
            assert_eq!(run(&mut pc, &order), End::ShutDown);
            assert_eq!(pc.transaction_state(), Some(TransactionState::Probation), "nothing was moved");
        }
        pc.boot();
        pc.settle();
        pc.assert_sound("after the restart");
        assert_eq!(outcome(&pc), said("RolledBack", "restarted"), "{behaves:?}");
    }
}

#[test]
fn up_12_up_15_a_full_disk_stops_an_update_and_never_the_agent() {
    // No room for the record, and then no room at all from each state on.
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.updates.files.set_quota_bytes(Some(1_000));
    assert_eq!(pc.hand_over(), Err(UpdateFailure::DiskFull));
    pc.updates.files.set_quota_bytes(None);
    assert!(clean_up(&mut pc, hash_of(Code::Old)));
    assert!(pc.change(|world| world.running.is_some() && world.registered.is_none()));

    let full = |pc: &Pc| {
        for folder in [&pc.updates, &pc.state] {
            folder.files.set_quota_bytes(Some(0));
        }
    };
    for (state, behaves, expected) in [
        (None, Candidate::Healthy(5 * SECOND), said("Failed", "interrupted")),
        (Some(TransactionState::Swapping), Candidate::Healthy(5 * SECOND), said("Failed", "interrupted")),
        (Some(TransactionState::Probation), Candidate::Healthy(5 * SECOND), said("RolledBack", "restarted")),
        (Some(TransactionState::Restoring), Candidate::NeverConnects, said("RolledBack", "timeout_connect")),
        (Some(TransactionState::Committed), Candidate::Healthy(5 * SECOND), said("Installed", "")),
    ] {
        let mut pc = Pc::new(behaves);
        pc.hand_over().expect("handed over");
        if let Some(state) = state {
            until(&mut pc, state);
        }
        full(&pc);
        // Nobody can write an outcome. The agent runs all the same, and it is written as soon as there is room.
        pc.change(|world| world.cut_at = None);
        let order = pc.change(|world| world.registered.clone()).expect("registered");
        pc.change(|world| world.shuts_down_at_ms = Some(world.now_ms + 20 * MINUTE));
        assert_eq!(run(&mut pc, &order), End::ShutDown, "{state:?}: the service keeps trying");
        assert!(pc.change(|world| world.running.is_some()), "{state:?}: an agent runs meanwhile");
        for folder in [&pc.updates, &pc.state] {
            folder.files.set_quota_bytes(None);
        }
        pc.boot();
        pc.settle();
        pc.assert_sound(&format!("full from {state:?} on"));
        assert_eq!(outcome(&pc), expected, "{state:?}");
    }
}

#[test]
fn up_15_a_state_that_cannot_be_written_begins_nothing() {
    for (state, expected) in [(None, "disk_full"), (Some(TransactionState::Swapping), "interrupted")] {
        let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
        pc.hand_over().expect("handed over");
        if let Some(state) = state {
            until(&mut pc, state);
        }
        pc.updates.files.set_quota_bytes(Some(0));
        pc.settle();
        assert_eq!(outcome(&pc), said("Failed", expected));
        pc.assert_sound("no room in the update folder");
    }
    // Room for `swapping` and for nothing after it: the candidate lies in place and is not started.
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    let folder = pc.updates.files.clone();
    let full = move || folder.set_quota_bytes(Some(0));
    pc.updates.files.on_commit_once(TRANSACTION_FILE, full);
    pc.settle();
    assert_eq!(outcome(&pc), said("Failed", "disk_full"));
    pc.assert_sound("no room for the probation");
}

#[test]
fn up_12_the_space_that_was_kept_free_is_enough_for_a_swap_on_a_disk_that_is_full() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    let taken: usize = pc
        .updates
        .files
        .all_paths()
        .iter()
        .filter_map(|path| pc.updates.files.raw_file(path))
        .map(|file| file.len())
        .sum();
    pc.updates.files.set_quota_bytes(Some(taken));
    pc.settle();
    assert_eq!(outcome(&pc), said("Installed", ""));
    pc.assert_sound("a full disk with the spare file");
}

#[test]
fn up_25_a_damaged_record_goes_back_and_bars() {
    for (state, is_gone) in [
        (TransactionState::Swapping, false),
        (TransactionState::Probation, false),
        (TransactionState::Probation, true),
        (TransactionState::Restoring, false),
    ] {
        let mut pc = Pc::new(Candidate::NeverConnects);
        pc.hand_over().expect("handed over");
        until(&mut pc, state);
        if is_gone {
            pc.updates.files.remove_file(TRANSACTION_FILE).expect("removed");
        } else {
            assert!(pc.updates.files.corrupt_byte(TRANSACTION_FILE, 50));
        }
        let begun_ms = pc.change(|world| world.now_ms);
        pc.settle();
        pc.assert_sound(&format!("{state:?}, gone: {is_gone}"));
        assert_eq!(outcome(&pc), said("RolledBack", "record_unreadable"), "{state:?}");
        // The damaged record is no open update to the agent afterwards, which would keep the outcome to itself for 10 minutes.
        let took_ms = pc.change(|world| world.now_ms) - begun_ms;
        assert!(took_ms < 3 * MINUTE, "{state:?}: {took_ms}");
    }
}

#[test]
fn up_3_up_24_a_damaged_update_record_comes_back_from_the_copy_and_without_one_every_update_is_refused() {
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    assert!(pc.state.files.corrupt_byte(UPDATE_RECORD_PATH, 50));
    pc.settle();
    pc.assert_sound("a damaged update record");

    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    assert!(pc.state.files.corrupt_byte(UPDATE_RECORD_PATH, 50));
    assert!(pc.updates.files.corrupt_byte(TRANSACTION_FILE, 50));
    pc.settle();
    assert!(read_record(&pc.state.files).is_err(), "nobody but an administrator begins a new one");
    pc.change(|world| {
        assert_eq!(world.running.map(|running| running.code), Some(Code::Old));
        assert_eq!((world.installed, world.registered.is_none()), (Some(Code::Old), true));
    });
    assert_eq!(pc.updates.files.all_paths(), Vec::<String>::new());
}

#[test]
fn up_10_up_23_without_a_good_copy_the_candidate_stays_and_without_any_program_the_service_is_disabled() {
    // One of the two copies is enough.
    for (second, own) in [(None, Some(Code::Old)), (Some(Code::Torn), Some(Code::Old)), (Some(Code::Old), None)] {
        let mut pc = Pc::new(Candidate::NeverConnects);
        pc.hand_over().expect("handed over");
        until(&mut pc, TransactionState::Probation);
        pc.change(|world| (world.second, world.own) = (second, own));
        pc.settle();
        pc.assert_sound("one good copy");
        assert_eq!(outcome(&pc), said("RolledBack", "timeout_connect"));
    }
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| (world.second, world.own) = (Some(Code::Torn), Some(Code::Torn)));
    pc.settle();
    assert_eq!(outcome(&pc), said("Installed", "no_predecessor"));
    let record = pc.record();
    assert_eq!(
        (record.barred(), record.proven()),
        (Some(NEW), None),
        "a bar that is written stays, and nothing is proven"
    );
    assert_eq!(pc.change(|world| world.running.map(|running| running.code)), Some(Code::New));

    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| {
        (world.second, world.own, world.installed) = (Some(Code::Torn), Some(Code::Torn), Some(Code::Torn));
        world.shuts_down_at_ms = Some(world.now_ms + 30 * MINUTE);
    });
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(&mut pc, &order), End::ShutDown);
    pc.change(|world| {
        assert!(world.disabled && world.running.is_none(), "Windows starts that file never again");
        assert_eq!(world.notices, 1, "an administrator is told once");
    });
    assert_eq!(pc.transaction_state(), Some(TransactionState::Quarantined));
    // The package has been installed again: that is the cure (PK-26).
    pc.boot();
    pc.change(|world| (world.installed, world.disabled) = (Some(Code::Package), false));
    PackageNote { finished: true, ..PackageNote::begin(None, id(), hash_of(Code::Package)) }
        .write(&pc.updates.files, &pc.rng)
        .expect("written");
    pc.settle();
    assert_eq!(outcome(&pc), said("Failed", "superseded"));
    assert_eq!(pc.change(|world| world.running.map(|running| running.code)), Some(Code::Package));
}

/// The service waits in quarantine.
fn quarantined() -> Pc {
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| {
        (world.second, world.own, world.installed) = (Some(Code::Torn), Some(Code::Torn), Some(Code::Torn))
    });
    run_for(&mut pc, MINUTE);
    assert_eq!(pc.transaction_state(), Some(TransactionState::Quarantined));
    pc
}

/// The service runs for so long, and then Windows shuts down.
fn run_for(pc: &mut Pc, ms: u64) {
    pc.change(|world| world.shuts_down_at_ms = Some(world.now_ms + ms));
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(pc, &order), End::ShutDown);
    pc.change(|world| world.shuts_down_at_ms = None);
}

#[test]
fn up_25_pk_26_in_quarantine_the_service_leaves_every_installation_alone() {
    // The package holds a new program, or the very one that was there before.
    for code in [Code::Package, Code::Old] {
        let mut pc = quarantined();
        // Other installations have used up what it waits for one.
        pc.change(|world| world.installer_until_ms = u64::MAX);
        run_for(&mut pc, 12 * MINUTE);
        let note = PackageNote::begin(None, id(), hash_of(code));
        pc.change(|world| (world.installed, world.disabled) = (Some(code), false));
        run_for(&mut pc, MINUTE);
        pc.change(|world| assert!(world.running.is_none(), "{code:?}: the package starts it, nobody else"));
        note.write(&pc.updates.files, &pc.rng).expect("written");
        pc.change(World::start);
        run_for(&mut pc, MINUTE);
        pc.change(|world| {
            assert!(!world.disabled, "{code:?}");
            assert_eq!(world.running.map(|running| running.code), Some(code));
        });
        assert_eq!(pc.record().last_transaction(), None, "{code:?}: it can still be taken back");
        PackageNote { finished: true, ..note }.write(&pc.updates.files, &pc.rng).expect("written");
        pc.change(|world| world.installer_until_ms = 0);
        pc.settle();
        assert_eq!(outcome(&pc), said("Failed", "superseded"), "{code:?}");
        assert_eq!(pc.change(|world| world.running.map(|running| running.code)), Some(code));
    }
    // The same when nothing says any more that this is a quarantine.
    let mut pc = quarantined();
    assert!(pc.updates.files.corrupt_byte(TRANSACTION_FILE, 50));
    pc.change(|world| {
        world.installer_until_ms = u64::MAX;
        world.events.push((world.now_ms + 12 * MINUTE, |world| world.disabled = false));
    });
    run_for(&mut pc, 14 * MINUTE);
    pc.change(|world| assert!(!world.disabled, "an installation is at work"));
    // One that is taken back leaves the quarantine as it was.
    let mut pc = quarantined();
    pc.change(|world| (world.installer_until_ms, world.disabled) = (0, false));
    run_for(&mut pc, MINUTE);
    pc.change(|world| assert!(world.disabled && world.running.is_none()));
}

#[test]
fn up_25_pk_26_a_package_that_carries_the_old_program_is_waited_for_too() {
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Restoring);
    // It has put the predecessor in place itself, and has not started it.
    let note = PackageNote::begin(None, id(), hash_of(Code::Old));
    note.write(&pc.updates.files, &pc.rng).expect("written");
    pc.change(|world| (world.installed, world.running, world.installer_until_ms) = (Some(Code::Old), None, u64::MAX));
    run_for(&mut pc, MINUTE);
    pc.change(|world| assert!(world.running.is_none(), "the package starts it"));
    PackageNote { finished: true, ..note }.write(&pc.updates.files, &pc.rng).expect("written");
    pc.change(|world| {
        world.start();
        world.installer_until_ms = 0;
    });
    pc.settle();
    assert_eq!(outcome(&pc), said("Failed", "superseded"));
}

#[test]
fn pk_25_the_candidate_counts_as_long_as_it_may_stay() {
    use TransactionState::{Committed, Prepared, Probation, Restored, Restoring, Swapping};
    let proven = Version::new(1, 0, 0);
    for (state, counts) in [
        (Prepared, true),
        (Swapping, true),
        (Probation, true),
        (Committed, true),
        (Restoring, false),
        (Restored, false),
    ] {
        let behaves = if counts { Candidate::Healthy(5 * SECOND) } else { Candidate::NeverConnects };
        let mut pc = Pc::new(behaves);
        let mut record = pc.record();
        record.prove(proven);
        write_record(&pc.state.files, &pc.rng, &record).expect("written");
        pc.hand_over().expect("handed over");
        if state != Prepared {
            until(&mut pc, state);
        }
        let candidate = counts.then_some(NEW);
        assert_eq!(beside(&pc), Some(Beside { id: id(), candidate }), "{state:?}");
        let lowest = Some(if counts { NEW } else { proven });
        assert_eq!(lowest_for_package(&pc.state.files, Some(&pc)), Ok(lowest), "{state:?}");
        // The copy stands in for a record that was damaged meanwhile.
        assert!(pc.state.files.corrupt_byte(UPDATE_RECORD_PATH, 50));
        assert_eq!(lowest_for_package(&pc.state.files, Some(&pc)), Ok(lowest), "{state:?}, damaged");
        pc.settle();
        assert_eq!(beside(&pc), None, "{state:?}: it is over");
        assert_eq!(lowest_for_package(&pc.state.files, Some(&pc)), Ok(pc.record().proven()));
    }
    // One whose record says nothing goes back, whatever it was.
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, Probation);
    assert!(pc.updates.files.corrupt_byte(TRANSACTION_FILE, 50));
    assert_eq!(beside(&pc), Some(Beside { id: id(), candidate: None }));
    assert_eq!(lowest_for_package(&pc.state.files, Some(&pc)), Ok(None));
    // Without an update there is no copy.
    let pc = Pc::new(Candidate::NeverConnects);
    assert_eq!(lowest_for_package(&pc.state.files, None), Ok(None));
    assert!(pc.state.files.corrupt_byte(UPDATE_RECORD_PATH, 50));
    assert!(lowest_for_package(&pc.state.files, None).is_err());
    assert!(lowest_for_package(&pc.state.files, Some(&pc)).is_err());
    pc.state.files.remove_file(UPDATE_RECORD_PATH).expect("removed");
    assert_eq!(lowest_for_package(&pc.state.files, None), Ok(None));
}

#[test]
fn pk_27_a_removal_clears_an_open_update_away() {
    for state in [TransactionState::Probation, TransactionState::Restoring] {
        let mut pc = Pc::new(Candidate::NeverConnects);
        pc.hand_over().expect("handed over");
        until(&mut pc, state);
        pc.change(|world| (world.agent_is_there, world.running) = (false, None));
        assert_eq!(abolish(&mut pc), AbolishOutcome::Cleared, "{state:?}");
        assert_eq!(pc.updates.files.all_paths(), Vec::<String>::new());
        assert_eq!(pc.change(|world| world.registered.clone()), None);
    }
    // Somebody has a handle to the recovery service. Its entry stays marked for deletion, and the next installation
    // finds no update.
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| {
        (world.agent_is_there, world.running) = (false, None);
        world.entry_held_until_ms = u64::MAX;
    });
    assert_eq!(abolish(&mut pc), AbolishOutcome::Cleared);
    assert!(pc.change(|world| world.registered.is_some()));
    assert_eq!(pc.updates.files.all_paths(), Vec::<String>::new());
    pc.state.files.remove_file(UPDATE_RECORD_PATH).expect("removed");
    pc.change(|world| (world.second, world.own, world.candidate) = (None, None, None));
    assert_eq!(beside(&pc), None);
    assert_eq!(lowest_for_package(&pc.state.files, Some(&pc)), Ok(None));
}

#[test]
fn f585_pk_27_abolish_requires_stop_then_deregister_and_separates_busy_leftovers() {
    // Case 1: end_recovery() returns false -> RecoveryUnconfirmed, deregister() is NOT called, all update files stay.
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    let before = pc.updates.files.all_paths();
    assert!(!before.is_empty());
    pc.change(|world| {
        world.end_recovery_fails = true;
        world.deregister_calls = 0;
    });
    assert_eq!(abolish(&mut pc), AbolishOutcome::RecoveryUnconfirmed);
    assert_eq!(pc.change(|world| world.deregister_calls), 0, "must not deregister while recovery may still run");
    assert_eq!(pc.updates.files.all_paths(), before, "must preserve update files when stop is unconfirmed");

    // Case 2: end_recovery() returns true, deregister() returns false -> RecoveryUnconfirmed, all update files stay.
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    let before = pc.updates.files.all_paths();
    pc.change(|world| {
        world.registration_stays = true;
        world.deregister_calls = 0;
    });
    assert_eq!(abolish(&mut pc), AbolishOutcome::RecoveryUnconfirmed);
    assert_eq!(pc.change(|world| world.deregister_calls), 1);
    assert_eq!(pc.updates.files.all_paths(), before, "must preserve update files when deregister is unconfirmed");

    // Case 3: both confirmations succeed with held marked-for-deletion entry -> Cleared and files deleted.
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| {
        (world.agent_is_there, world.running) = (false, None);
        world.entry_held_until_ms = u64::MAX;
    });
    assert_eq!(abolish(&mut pc), AbolishOutcome::Cleared);
    assert!(pc.change(|world| world.is_marked && world.registered.is_some()));
    assert_eq!(pc.updates.files.all_paths(), Vec::<String>::new());

    // Case 4: prerequisites confirmed, but one leftover file is busy -> LeftoversRemain (distinct from
    // RecoveryUnconfirmed so ordinary key/state erasure proceeds under PK-27/PK-28), non-busy files still deleted.
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| {
        (world.agent_is_there, world.running) = (false, None);
        world.busy_update_files = vec![TRANSACTION_FILE.to_owned()];
    });
    assert_eq!(abolish(&mut pc), AbolishOutcome::LeftoversRemain);
    assert_eq!(pc.change(|world| world.registered.clone()), None);
    assert_eq!(pc.updates.files.all_paths(), vec![TRANSACTION_FILE.to_owned()]);
}

#[test]
fn up_3_reenrollment_keeps_update_trust_cache_while_fresh_install_after_removal_clears_it() {
    use crate::sim::SimulatedDriver;
    use crate::update::UpdateEngine;

    let driver = SimulatedDriver::new(11);
    let mut record = UpdateRecord::default();
    let proven = Version::new(2, 0, 0);
    let barred = Version::new(2, 1, 0);
    record.prove(proven);
    record.bar(barred);
    record.retire(&["0123456789abcdef".to_owned()]).expect("retire");
    record.end(&id(), barred, Outcome::RolledBack(RollbackReason::Exited));
    write_record(&driver.storage, driver.rng.as_ref(), &record).expect("write record");

    // Re-enrollment without removal (`on_new_identity`): keeps proven version, bar, and retired keys; clears only last_outcome.
    let mut engine = UpdateEngine::open(&driver);
    engine.on_new_identity(&driver);
    let after_reenroll = read_record(&driver.storage).expect("read").expect("record kept");
    assert_eq!(after_reenroll.proven(), Some(proven));
    assert_eq!(after_reenroll.barred(), Some(barred));
    assert_eq!(after_reenroll.retired_keys(), ["0123456789abcdef"]);
    assert_eq!(after_reenroll.last_outcome(), None);

    // Contrast: fresh install after removal removes `update-trust.cache`, imposing no prior proven/bar/retired constraint.
    driver.storage.remove_file(UPDATE_RECORD_PATH).expect("wipe record");
    assert_eq!(read_record(&driver.storage), Ok(None));
    assert_eq!(lowest_for_package(&driver.storage, None), Ok(None));
}

/// A package of ours begins while the service is in this state. It stops the agent, writes its program after `writes_ms`, and
/// is done after a minute.
fn package_begins(state: TransactionState, behaves: Candidate, writes_ms: u64) -> Pc {
    let mut pc = Pc::new(behaves);
    pc.hand_over().expect("handed over");
    until(&mut pc, state);
    pc.change(|world| (world.installer_until_ms, world.running, world.again_ms) = (u64::MAX, None, None));
    run_for(&mut pc, writes_ms);
    pc.change(|world| assert!(world.running.is_none(), "{state:?}: nobody starts the agent beside the package"));
    let before = pc.change(|world| world.installed);
    pc.change(|world| world.installed = Some(Code::Package));
    let note = PackageNote::begin(None, id(), hash_of(Code::Package));
    note.write(&pc.updates.files, &pc.rng).expect("written");
    run_for(&mut pc, MINUTE);
    pc.change(|world| {
        assert_eq!(world.installed, Some(Code::Package), "{state:?}: nobody moves anything over it, before {before:?}");
        assert!(world.running.is_none());
    });
    PackageNote { finished: true, ..note }.write(&pc.updates.files, &pc.rng).expect("written");
    pc.change(|world| {
        world.start();
        world.installer_until_ms = 0;
    });
    pc.settle();
    pc
}

#[test]
fn up_25_pk_26_a_package_that_begins_in_any_state_is_not_disturbed() {
    use TransactionState::{Committed, Probation, Restored, Restoring, Swapping};
    for state in [Swapping, Probation, Restoring, Restored, Committed] {
        let behaves = if state == Committed { Candidate::Healthy(5 * SECOND) } else { Candidate::NeverConnects };
        let pc = package_begins(state, behaves, 10 * SECOND);
        assert_eq!(outcome(&pc), said("Failed", "superseded"), "{state:?}");
        assert_eq!(pc.change(|world| world.running.map(|running| running.code)), Some(Code::Package));
    }
}

#[test]
fn up_25_a_package_that_begins_at_any_moment_and_is_taken_back_is_never_disturbed() {
    // It stops the agent, writes its program 3 seconds later, and puts everything back after 20 seconds.
    for behaves in [Candidate::NeverConnects, Candidate::Healthy(5 * SECOND), Candidate::ExitsAtStart] {
        for at_ms in (0..135_000).step_by(730) {
            let mut pc = Pc::new(behaves);
            pc.hand_over().expect("handed over");
            pc.change(|world| {
                let begun_ms = world.now_ms + at_ms;
                world.events.push((begun_ms, |world| {
                    (world.installer_until_ms, world.package_works) = (u64::MAX, true);
                    (world.running, world.again_ms, world.saved) = (None, None, world.installed);
                }));
                world.events.push((begun_ms + 3 * SECOND, |world| world.installed = Some(Code::Package)));
                world.events.push((begun_ms + 20 * SECOND, |world| {
                    (world.installer_until_ms, world.package_works, world.installed) = (0, false, world.saved);
                    world.start();
                }));
            });
            pc.settle();
            pc.assert_sound(&format!("{behaves:?} at {at_ms}"));
            assert_eq!(pc.change(|world| world.disturbed), 0, "{behaves:?} at {at_ms}");
        }
    }
}

#[test]
fn up_15_up_25_repairs_again_and_again_do_not_count_against_a_committed_candidate() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Committed);
    pc.change(|world| {
        for turn in 0..40 {
            let begun_ms = world.now_ms + turn * 6 * SECOND;
            world.events.push((begun_ms, |world| {
                (world.installer_until_ms, world.running) = (world.now_ms + 5 * SECOND, None);
            }));
        }
    });
    pc.settle();
    assert_eq!(outcome(&pc), said("Installed", ""));
}

#[test]
fn up_25_an_installation_of_something_else_costs_the_pc_no_more_than_half_a_minute_each_time() {
    for state in [TransactionState::Swapping, TransactionState::Restoring, TransactionState::Restored] {
        let mut pc = Pc::new(Candidate::NeverConnects);
        pc.hand_over().expect("handed over");
        until(&mut pc, state);
        pc.change(|world| (world.installer_until_ms, world.longest_gap_ms) = (world.now_ms + 9 * MINUTE, 0));
        run_for(&mut pc, 2 * MINUTE);
        pc.change(|world| {
            assert!(world.running.is_some(), "{state:?}");
            assert!(world.longest_gap_ms <= 90 * SECOND, "{state:?}: {}", world.longest_gap_ms);
        });
        pc.settle();
        pc.assert_sound(&format!("{state:?}"));
    }
}

#[test]
fn up_25_pk_18_what_a_package_has_scheduled_does_not_undo_the_way_back() {
    for state in [TransactionState::Swapping, TransactionState::Probation, TransactionState::Restoring] {
        let mut pc = Pc::new(Candidate::NeverConnects);
        pc.hand_over().expect("handed over");
        until(&mut pc, state);
        // A package that was refused: its program is still in place, and what was there comes at the next restart.
        pc.change(|world| (world.installed, world.scheduled, world.running) = (Some(Code::Package), true, None));
        pc.settle();
        pc.assert_sound(&format!("{state:?}"));
        assert_eq!(pc.change(|world| world.installed), Some(Code::Old));
        pc.boot();
        assert_eq!(pc.change(|world| world.installed), Some(Code::Old), "{state:?}: the restart changes nothing");
    }
}

#[test]
fn up_25_an_installation_is_waited_for_and_not_for_ever() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    let begun_ms = pc.change(|world| {
        world.installer_until_ms = u64::MAX;
        (world.installed, world.running) = (Some(Code::Package), None);
        world.now_ms
    });
    pc.settle();
    pc.assert_sound("an installation without an end");
    let waited_ms = pc.change(|world| world.now_ms) - begun_ms;
    assert!((10 * MINUTE..14 * MINUTE).contains(&waited_ms), "{waited_ms}");
    // One that has not touched the agent holds nothing up.
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    let begun_ms = pc.change(|world| {
        world.installer_until_ms = world.now_ms + 60 * SECOND;
        world.now_ms
    });
    pc.settle();
    assert_eq!(outcome(&pc), said("Installed", ""));
    let waited_ms = pc.change(|world| world.now_ms) - begun_ms;
    assert!(waited_ms < 2 * MINUTE, "{waited_ms}");
}

#[test]
fn up_14_a_swap_that_comes_too_late_or_without_its_agent_does_not_begin() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    pc.let_pass(61 * SECOND);
    pc.settle();
    assert_eq!(outcome(&pc), said("Failed", "interrupted"));
    pc.assert_sound("too late");
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    pc.change(|world| world.candidate = Some(Code::Torn));
    pc.settle();
    assert_eq!(outcome(&pc), said("Failed", "not_prepared"));
    pc.assert_sound("another candidate");
}

#[test]
fn up_15_an_agent_that_does_not_stop_is_ended_and_started_again() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.change(|world| world.old_is_deaf = true);
    pc.hand_over().expect("handed over");
    pc.settle();
    assert_eq!(outcome(&pc), said("Failed", "stop_timeout"));
    pc.assert_sound("a deaf agent");
}

#[test]
fn up_17_up_18_the_deadline_is_one_and_the_time_of_the_mark_counts() {
    for (after_ms, is_installed) in [(HEALTH_DEADLINE_MS - 2 * SECOND, true), (HEALTH_DEADLINE_MS + 2 * SECOND, false)]
    {
        let mut pc = Pc::new(Candidate::Healthy(after_ms));
        pc.hand_over().expect("handed over");
        until(&mut pc, TransactionState::Probation);
        let began_ms = pc.change(|world| world.now_ms);
        // The service is away over the deadline.
        for _ in 0..200 {
            pc.let_pass(500);
        }
        assert!(pc.change(|world| world.now_ms) > began_ms + HEALTH_DEADLINE_MS);
        pc.settle();
        assert_eq!(outcome(&pc).0 == "Installed", is_installed, "{after_ms}");
        pc.assert_sound("a service that was away");
    }
}

#[test]
fn up_24_a_dead_recovery_service_is_replaced_by_the_agent_in_every_state() {
    for (behaves, state, expected) in [
        (Candidate::Healthy(5 * SECOND), None, said("Failed", "interrupted")),
        (Candidate::Healthy(5 * SECOND), Some(TransactionState::Swapping), said("Failed", "interrupted")),
        (Candidate::Healthy(5 * SECOND), Some(TransactionState::Probation), said("Installed", "")),
        (Candidate::NeverConnects, Some(TransactionState::Probation), said("RolledBack", "timeout_connect")),
        (Candidate::NeverAcknowledged, Some(TransactionState::Probation), said("RolledBack", "timeout_ack")),
        (Candidate::Healthy(5 * SECOND), Some(TransactionState::Committed), said("Installed", "")),
        (Candidate::NeverConnects, Some(TransactionState::Restored), said("RolledBack", "timeout_connect")),
    ] {
        let mut pc = Pc::new(behaves);
        pc.hand_over().expect("handed over");
        if let Some(state) = state {
            until(&mut pc, state);
        }
        // Something keeps it from starting. If the agent was stopped at that moment, somebody starts it.
        pc.change(|world| {
            world.recovery_enabled = false;
            world.start();
        });
        let begun_ms = pc.change(|world| world.now_ms);
        let own = hash_of(pc.change(|world| world.running).expect("an agent").code);
        for _ in 0..50 {
            pc.let_pass(10 * SECOND);
            tend(&mut pc, own, begun_ms);
        }
        assert_ne!(phase_of(&pc, own), Phase::NoUpdate, "{state:?}: not before 10 minutes");
        pc.settle();
        assert!(pc.change(|world| world.now_ms) - begun_ms >= ABANDONED_MS);
        pc.assert_sound(&format!("{behaves:?}, dead in {state:?}"));
        assert_eq!(outcome(&pc), expected, "{state:?}");
    }
}

#[test]
fn up_24_a_cut_at_every_step_of_the_takeover_changes_nothing() {
    for (behaves, state) in [
        (Candidate::NeverConnects, TransactionState::Probation),
        (Candidate::Healthy(5 * SECOND), TransactionState::Committed),
        (Candidate::NeverConnects, TransactionState::Restored),
    ] {
        for cut_at in 1.. {
            let mut pc = Pc::new(behaves);
            pc.hand_over().expect("handed over");
            until(&mut pc, state);
            pc.change(|world| {
                world.recovery_enabled = false;
                world.start();
            });
            let running = pc.change(|world| world.running).expect("an agent");
            for _ in 0..61 {
                pc.let_pass(10 * SECOND);
            }
            pc.change(|world| world.cut_at = Some(world.steps + cut_at));
            let cut = catch_unwind(AssertUnwindSafe(|| tend(&mut pc, hash_of(running.code), running.since_ms)));
            pc.change(|world| world.cut_at = None);
            if cut.is_ok() {
                break;
            }
            pc.boot();
            pc.settle();
            pc.assert_sound(&format!("{behaves:?}, {state:?}, cut at {cut_at}"));
        }
    }
}

#[test]
fn up_11_an_entry_that_cannot_be_removed_belongs_to_no_open_update_and_stops_the_next_one() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    pc.change(|world| world.registration_stays = true);
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(&mut pc, &order), End::Over);
    let own = hash_of(Code::New);
    assert_eq!(phase_of(&pc, own), Phase::NoUpdate, "the outcome is written");
    assert!(!clean_up(&mut pc, own));
    assert!(pc.updates.files.raw_file(TRANSACTION_FILE).is_some(), "the record goes after the registration");
    pc.change(|world| world.registration_stays = false);
    assert!(clean_up(&mut pc, own));
    pc.assert_sound("it could be removed later");
}

#[test]
fn up_24_an_agent_that_was_removed_ends_the_update() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| (world.agent_is_there, world.running) = (false, None));
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(&mut pc, &order), End::Over);
    assert!(pc.change(|world| world.registered.is_none() && world.running.is_none()));
}

#[test]
fn up_15_an_agent_that_windows_refuses_to_start_is_not_given_up() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.change(|world| world.old_is_deaf = true);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Swapping);
    pc.change(|world| world.refuses_until_ms = world.now_ms + 60 * MINUTE);
    pc.settle();
    assert_eq!(outcome(&pc), said("Failed", "interrupted"));
    pc.assert_sound("an hour later");
}

#[test]
fn up_25_for_a_program_that_cannot_be_read_nothing_is_stopped_or_moved() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    let process = pc.change(|world| {
        world.unreadable_until_ms = world.now_ms + 30 * MINUTE;
        world.shuts_down_at_ms = Some(world.now_ms + 20 * MINUTE);
        world.running.expect("an agent").process
    });
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(&mut pc, &order), End::ShutDown);
    let running = pc.change(|world| world.running).expect("an agent");
    assert!(running.process == process && !running.stopping, "the agent never stopped");
}

#[test]
fn up_3_nothing_is_handed_over_without_an_update_record() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.state.files.remove_file(UPDATE_RECORD_PATH).expect("removed");
    assert_eq!(pc.hand_over(), Err(UpdateFailure::NotPrepared));
    assert!(pc.change(|world| world.registered.is_none()));
}

#[test]
fn up_3_an_update_record_that_is_gone_makes_no_retired_key_good_again() {
    for behaves in [Candidate::Healthy(5 * SECOND), Candidate::NeverConnects] {
        let mut pc = Pc::new(behaves);
        pc.hand_over().expect("handed over");
        until(&mut pc, TransactionState::Probation);
        pc.state.files.remove_file(UPDATE_RECORD_PATH).expect("removed");
        pc.settle();
        pc.assert_sound("the copy had it");
    }
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.state.files.remove_file(UPDATE_RECORD_PATH).expect("removed");
    pc.updates.files.remove_file(TRANSACTION_FILE).expect("removed");
    pc.settle();
    assert!(read_record(&pc.state.files).is_err(), "the agent refuses, and does not begin afresh");
}

#[test]
fn up_23_a_quarantine_ends_with_a_good_copy_and_only_its_own_disabling_is_taken_back() {
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| {
        (world.second, world.own, world.installed) = (Some(Code::Torn), Some(Code::Torn), Some(Code::Torn));
        world.shuts_down_at_ms = Some(world.now_ms + 30 * MINUTE);
    });
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(&mut pc, &order), End::ShutDown);
    assert!(pc.change(|world| world.disabled));
    pc.boot();
    pc.change(|world| world.second = Some(Code::Old));
    pc.settle();
    pc.assert_sound("a good copy turned up");

    // An administrator has disabled the agent: it gets its right program, and stays as they wanted it.
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| world.disabled = true);
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(&mut pc, &order), End::Over);
    pc.change(|world| {
        assert_eq!((world.installed, world.disabled, world.running.is_none()), (Some(Code::Old), true, true))
    });
    assert_eq!(outcome(&pc), said("RolledBack", "timeout_connect"));
}

#[test]
fn up_23_a_copy_that_cannot_be_read_is_not_a_bad_one_and_room_is_made_for_a_new_one() {
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| world.copies_unreadable_until_ms = world.now_ms + 20 * MINUTE);
    pc.settle();
    pc.assert_sound("a scanner had both");
    assert_eq!(outcome(&pc), said("RolledBack", "timeout_connect"), "a candidate that never connects does not stay");

    for full in [vec![File::Candidate], vec![File::Installed]] {
        let mut pc = Pc::new(Candidate::NeverConnects);
        pc.hand_over().expect("handed over");
        until(&mut pc, TransactionState::Swapping);
        pc.change(|world| {
            (world.second, world.installed, world.running) = (None, Some(Code::Torn), None);
            world.no_room_beside = full;
        });
        pc.settle();
        pc.assert_sound("no quarantine with a good program at hand");
        assert_eq!(pc.change(|world| world.notices), 0);
    }
}

#[test]
fn up_24_a_recovery_service_that_is_blocked_for_good_does_not_keep_the_pc_on_probation() {
    for (behaves, damaged) in [(Candidate::NeverConnects, false), (Candidate::NeverConnects, true)] {
        let mut pc = Pc::new(behaves);
        pc.hand_over().expect("handed over");
        until(&mut pc, TransactionState::Probation);
        let begun_ms = pc.change(|world| {
            world.is_blocked = true;
            world.now_ms
        });
        if damaged {
            assert!(pc.updates.files.corrupt_byte(TRANSACTION_FILE, 50));
        }
        pc.settle();
        assert_eq!(outcome(&pc), said("Installed", "no_predecessor"));
        assert_eq!(pc.change(|world| world.running.map(|running| running.code)), Some(Code::New));
        assert_eq!(
            pc.record().barred(),
            Some(NEW),
            "UP-24: the bar stays after takeovers and unreadable transaction.cache"
        );
        let took_ms = pc.change(|world| world.now_ms) - begun_ms;
        let times = if damaged { 1 } else { 4 };
        let limit_ms = times * ABANDONED_MS + 15 * SECOND;
        assert!((times * ABANDONED_MS..limit_ms).contains(&took_ms), "{took_ms}");
        assert!(pc.change(|world| world.asked_to_start) > 50, "the agent keeps starting it");
    }
}

#[test]
fn up_24_what_is_left_of_an_update_that_is_over_goes_with_its_dead_service_also_when_the_record_is_damaged() {
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Restored);
    let mut record = pc.record();
    record.end(&id(), NEW, Outcome::RolledBack(RollbackReason::TimeoutConnect));
    write_record(&pc.state, &pc.rng, &record).expect("written");
    assert!(pc.updates.files.corrupt_byte(TRANSACTION_FILE, 50));
    pc.change(|world| world.is_blocked = true);
    let own = hash_of(Code::Old);
    assert_eq!(phase_of(&pc, own), Phase::NoUpdate, "the service's order says which update it was");
    assert!(clean_up(&mut pc, own));
    assert_eq!(pc.updates.files.all_paths(), Vec::<String>::new());
}

#[test]
fn up_11_a_service_that_crashes_at_the_same_point_again_and_again_leaves_an_agent_that_takes_over() {
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Restoring);
    // It crashes there each time, with the agent stopped.
    for _ in 0..2 {
        pc.let_pass(SECOND);
        pc.change(|world| world.cut_at = Some(world.steps + 8));
        assert!(pc.run_until_cut());
    }
    pc.change(|world| {
        world.cut_at = None;
        world.running = None;
        world.starts = vec![world.now_ms; 4];
        world.shuts_down_at_ms = Some(world.now_ms + 10 * MINUTE + 30 * SECOND);
    });
    let life_ms = pc.change(|world| world.life_ms);
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(&mut pc, &order), End::ShutDown);
    pc.change(|world| {
        assert!(world.running.is_some(), "an agent runs meanwhile");
        assert_eq!(world.life_ms, life_ms, "and hears nothing, so that it takes over");
    });
}

#[test]
fn up_25_a_removal_that_is_taken_back_finds_the_recovery_service_still_there() {
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| {
        (world.agent_is_there, world.running) = (false, None);
        world.installer_until_ms = world.now_ms + 60 * MINUTE;
        world.shuts_down_at_ms = Some(world.now_ms + 2 * MINUTE);
    });
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(&mut pc, &order), End::ShutDown);
    pc.change(|world| {
        assert!(world.registered.is_some(), "the removal can still fail");
        (world.agent_is_there, world.installer_until_ms, world.shuts_down_at_ms) = (true, 0, None);
        world.start();
    });
    pc.settle();
    pc.assert_sound("a removal that was taken back");
}

#[test]
fn up_15_an_agent_that_windows_started_by_itself_is_never_taken_for_the_candidate() {
    // The old agent has crashed a moment ago, and the rename passes a program that runs.
    for at_ms in 0..40 {
        let mut pc = Pc::new(Candidate::NeverConnects);
        pc.hand_over().expect("handed over");
        pc.change(|world| {
            world.passes_running = true;
            world.again_ms = Some(world.now_ms + at_ms * 50);
        });
        pc.settle();
        pc.assert_sound(&format!("{at_ms}"));
        assert_ne!(outcome(&pc).0, "Installed", "{at_ms}");
    }
}

#[test]
fn up_24_a_candidate_that_is_committed_and_does_not_stay_up_goes_back() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Committed);
    pc.change(|world| world.is_broken = true);
    pc.settle();
    pc.assert_sound("broken after committed");
    assert_eq!(outcome(&pc), said("RolledBack", "exited"));
}

#[test]
fn up_25_pk_26_the_note_of_a_package_that_was_cut_off_means_nothing() {
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    // The package carries the very release that is on probation.
    PackageNote::begin(None, id(), hash_of(Code::New)).write(&pc.updates.files, &pc.rng).expect("written");
    pc.boot();
    pc.settle();
    pc.assert_sound("an installation that was cut off");
    assert_eq!(outcome(&pc), said("RolledBack", "restarted"));
}

#[test]
fn up_12_a_service_that_cannot_be_registered_ends_the_update_and_counts() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.change(|world| world.registration_stays = true);
    pc.hand_over().expect("how it ended stands in the record");
    pc.change(|world| world.registration_stays = false);
    assert_eq!(phase_of(&pc, hash_of(Code::Old)), Phase::NoUpdate);
    pc.settle();
    pc.assert_sound("never registered");
    assert_eq!(outcome(&pc), said("Failed", "not_prepared"));
    assert_eq!(pc.record().failed_swaps(), 1, "UP-7");
}

#[test]
fn up_12_a_recovery_service_that_windows_does_not_allow_ends_the_update_before_the_swap() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.change(|world| world.copy_is_banned = true);
    pc.hand_over().expect("how it ended stands in the record");
    assert_eq!(outcome(&pc), said("Failed", "not_allowed"));
    assert_eq!(phase_of(&pc, hash_of(Code::Old)), Phase::NoUpdate);
    pc.settle();
    pc.assert_sound("a copy of the old program would not have started either");
    assert_eq!((outcome(&pc), pc.record().barred()), (said("Failed", "not_allowed"), None));
}

#[test]
fn up_15_the_process_of_the_old_program_is_stopped_after_an_exchange_that_it_outlived() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    pc.change(|world| (world.passes_running, world.starts_before_exchange) = (true, true));
    pc.settle();
    pc.assert_sound("the old agent ran on");
    assert_eq!(outcome(&pc), said("Installed", ""), "the new one was started and has proved itself");

    // And the other way round: the predecessor is in place already, and the candidate runs.
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| (world.installed, world.second) = (Some(Code::Old), None));
    pc.settle();
    pc.assert_sound("the candidate ran on");
    assert_eq!(outcome(&pc), said("RolledBack", "program_changed"));
}

#[test]
fn up_16_a_restart_is_one_whatever_the_clock_or_the_mark_says() {
    // The PC had run for a few seconds only, so the time after the restart is later than the one in the record.
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.change(|world| world.now_ms = 5 * SECOND);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.boot();
    pc.settle();
    assert_eq!(outcome(&pc), said("RolledBack", "restarted"));
    // The mark is there, and time has gone back.
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| world.keeps_marks = true);
    pc.boot();
    pc.settle();
    assert_eq!(outcome(&pc), said("RolledBack", "restarted"));
}

#[test]
fn up_18_the_word_of_another_process_counts_for_nothing() {
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    let process = pc.change(|world| world.running.expect("the candidate").process);
    let other = Process { created: process.created + 1, ..process };
    let at_ms = pc.change(|world| world.now_ms);
    HealthMark { id: id(), process: other, stage: Stage::Acknowledged, at_ms }
        .write(&pc.updates.files, &pc.rng)
        .expect("written");
    pc.settle();
    assert_eq!(outcome(&pc).0, "RolledBack");
}

#[test]
fn up_18_a_candidate_that_ends_a_moment_before_windows_does_has_not_failed() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| {
        world.running = None;
        world.shuts_down_at_ms = Some(world.now_ms + 1_500);
    });
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(&mut pc, &order), End::ShutDown);
    assert_eq!(pc.transaction_state(), Some(TransactionState::Probation));
}

#[test]
fn up_15_what_is_scheduled_goes_before_an_update_ends_over_any_program() {
    for behaves in [Candidate::Healthy(5 * SECOND), Candidate::NeverConnects] {
        let state =
            if behaves == Candidate::NeverConnects { TransactionState::Restored } else { TransactionState::Committed };
        let mut pc = Pc::new(behaves);
        pc.hand_over().expect("handed over");
        until(&mut pc, state);
        pc.change(|world| world.scheduled = true);
        pc.settle();
        pc.assert_sound(&format!("{state:?}"));
    }
}

#[test]
fn up_20_the_bar_comes_first_also_when_the_transaction_record_is_damaged() {
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    assert!(pc.updates.files.corrupt_byte(TRANSACTION_FILE, 50));
    pc.change(|world| {
        world.held = Held::UntilRestart;
        world.shuts_down_at_ms = Some(world.now_ms + 8 * SECOND);
    });
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(&mut pc, &order), End::ShutDown);
    assert_eq!(pc.record().barred(), Some(NEW));
}

#[test]
fn up_24_nothing_of_an_open_update_is_ever_cleaned_away() {
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    let before = pc.updates.files.all_paths();
    for code in [Code::Old, Code::New] {
        assert!(!clean_up(&mut pc, hash_of(code)));
    }
    assert!(pc.change(|world| world.registered.is_some() && world.recovery_enabled));
    assert_eq!(pc.updates.files.all_paths(), before);
}

#[test]
fn up_11_the_record_of_another_transaction_is_none() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Committed);
    // The command line speaks of another update than the record. What it says counts.
    let mut other = Transaction::read(&pc.updates.files).expect("readable").expect("a record");
    other.id = Id::from_bytes([8; 16]);
    other.write(&pc.updates.files, &pc.rng).expect("written");
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(&mut pc, &order), End::Over);
    assert_eq!(outcome(&pc), said("RolledBack", "record_unreadable"));
    assert_eq!(pc.change(|world| world.running.map(|running| running.code)), Some(Code::Old));
}

#[test]
fn up_11_an_entry_that_is_only_marked_for_deletion_stops_the_next_update_and_harms_nothing() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    pc.change(|world| world.entry_held_until_ms = world.now_ms + 60 * MINUTE);
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(&mut pc, &order), End::Over);
    let own = hash_of(Code::New);
    assert!(!clean_up(&mut pc, own), "somebody still has the entry open");
    let before = pc.record();
    pc.change(|world| {
        (world.candidate, world.second, world.own) = (Some(Code::New), Some(Code::Old), Some(Code::Old));
        world.installed = Some(Code::Old);
    });
    assert_eq!(pc.hand_over(), Err(UpdateFailure::NotPrepared), "nothing was written");
    assert_eq!(pc.record(), before);
    pc.change(|world| world.installed = Some(Code::New));
    assert_eq!(phase_of(&pc, own), Phase::NoUpdate, "the agent goes on");
    pc.let_pass(61 * MINUTE);
    assert!(clean_up(&mut pc, own));
    pc.assert_sound("the entry could go later");
}

#[test]
fn up_15_a_user_who_keeps_the_program_for_themselves_does_not_hold_the_agents_work_up() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    let process = pc.change(|world| {
        world.unreadable_until_ms = u64::MAX;
        world.held = Held::UntilRestart;
        world.shuts_down_at_ms = Some(world.now_ms + 5 * MINUTE);
        world.running.expect("an agent").process
    });
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(&mut pc, &order), End::Over, "the update ends");
    assert_eq!(outcome(&pc), said("Failed", "swap_denied"));
    let running = pc.change(|world| world.running).expect("an agent");
    assert!(running.process == process && !running.stopping, "it never stopped");
}

#[test]
fn up_24_a_takeover_that_cannot_begin_is_not_counted_and_an_unreadable_copy_decides_nothing() {
    // There is no room for the service's program, or the copy cannot be read, for 20 minutes.
    for unreadable in [false, true] {
        let mut pc = Pc::new(Candidate::NeverConnects);
        pc.hand_over().expect("handed over");
        until(&mut pc, TransactionState::Probation);
        let running = pc.change(|world| {
            world.recovery_enabled = false;
            world.own = None;
            if unreadable {
                world.copies_unreadable_until_ms = world.now_ms + 20 * MINUTE;
            } else {
                world.no_room_beside = vec![File::Installed];
            }
            world.running.expect("the candidate")
        });
        for _ in 0..110 {
            pc.let_pass(10 * SECOND);
            tend(&mut pc, hash_of(Code::New), running.since_ms);
        }
        assert!(phase_of(&pc, hash_of(Code::New)).on_probation(), "{unreadable}");
        assert_eq!(pc.record().last_transaction(), None, "{unreadable}: nothing is over");
        pc.change(|world| (world.no_room_beside, world.copies_unreadable_until_ms) = (Vec::new(), 0));
        pc.settle();
        pc.assert_sound("the old program went back in the end");
        assert_eq!(outcome(&pc), said("RolledBack", "timeout_connect"));
    }
}

#[test]
fn up_11_the_rest_after_many_crashes_sees_to_it_that_an_agent_runs() {
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| {
        world.starts = vec![world.now_ms; 4];
        // It is still stopping when the service comes back.
        world.running.as_mut().expect("the candidate").stopping = true;
        world.shuts_down_at_ms = Some(world.now_ms + 5 * MINUTE);
    });
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(&mut pc, &order), End::ShutDown);
    assert!(pc.change(|world| world.running.is_some()));
}

#[test]
fn up_20_a_candidate_that_does_not_run_is_no_reason_to_wait() {
    let mut pc = Pc::new(Candidate::DoesNotStart);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Restoring);
    let begun_ms = pc.change(|world| {
        world.held = Held::Until(world.now_ms + 60 * SECOND);
        world.now_ms
    });
    pc.settle();
    pc.assert_sound("held for a minute");
    let took_ms = pc.change(|world| world.now_ms) - begun_ms;
    assert!(took_ms < 2 * MINUTE + 30 * SECOND, "{took_ms}");
}

#[test]
fn up_23_up_24_what_windows_refuses_once_is_done_again() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    pc.change(|world| world.refusals = 3);
    pc.settle();
    pc.assert_sound("the access list at the fourth try");

    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| {
        (world.second, world.own, world.installed) = (Some(Code::Torn), Some(Code::Torn), Some(Code::Torn));
        world.refusals = 3;
        world.shuts_down_at_ms = Some(world.now_ms + 5 * MINUTE);
    });
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(&mut pc, &order), End::ShutDown);
    assert!(pc.change(|world| world.disabled && world.running.is_none() && world.notices == 1));
}

#[test]
fn up_24_a_candidate_whose_program_is_not_in_place_any_more_ends_so_that_the_right_one_starts() {
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| {
        world.recovery_enabled = false;
        (world.installed, world.second) = (Some(Code::Old), None);
    });
    pc.settle();
    pc.let_pass(10 * SECOND);
    pc.settle();
    pc.assert_sound("the predecessor was in place");
    assert_eq!(outcome(&pc), said("RolledBack", "program_changed"));
}

#[test]
fn up_24_an_update_that_was_cut_off_before_its_service_was_there_ends_at_once() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    pc.change(|world| world.registered = None);
    pc.boot();
    let begun_ms = pc.change(|world| world.now_ms);
    pc.settle();
    pc.assert_sound("no service");
    assert_eq!(outcome(&pc), said("Failed", "interrupted"));
    assert!(pc.change(|world| world.now_ms) - begun_ms < MINUTE);
}

#[test]
fn up_15_up_24_pk_18_failed_drop_scheduled_blocks_completion_without_blocking_service_start() {
    for (behaves, state, expected_code, expected_outcome) in [
        (Candidate::Healthy(5 * SECOND), TransactionState::Committed, Code::New, said("Installed", "")),
        (Candidate::NeverConnects, TransactionState::Restored, Code::Old, said("RolledBack", "timeout_connect")),
    ] {
        let mut pc = Pc::new(behaves);
        pc.hand_over().expect("handed over");
        until(&mut pc, state);
        pc.change(|world| {
            world.scheduled = true;
            world.drop_scheduled_fail_until_ms = world.now_ms + 60 * SECOND;
            world.longest_gap_ms = 0;
        });
        run_for(&mut pc, 45 * SECOND);
        pc.change(|world| {
            assert_eq!(world.running.map(|running| running.code), Some(expected_code), "{state:?}: service runs");
            assert!(world.longest_gap_ms <= 40 * SECOND, "{state:?}: gap {}", world.longest_gap_ms);
            assert!(world.scheduled, "{state:?}: still scheduled while drop fails");
            assert!(world.registered.is_some(), "{state:?}: recovery stays registered while drop fails");
        });
        assert_eq!(pc.record().last_transaction(), None, "{state:?}: no durable final outcome before drop_scheduled");
        pc.settle();
        assert_eq!(outcome(&pc), expected_outcome, "{state:?}");
        pc.assert_sound(&format!("{state:?}: settled after drop_scheduled recovered"));
        pc.boot();
        assert_eq!(pc.change(|world| world.installed), Some(expected_code), "{state:?}: reboot preserves program");
    }
}

#[test]
fn up_15_pk_18_late_drop_scheduled_failure_stops_candidate_swap_but_not_rollback_restore() {
    // Forward swap (continuous run): pre-swap drop_scheduled succeeds, then exchange(File::Candidate) fails past 20 s.
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    let begun_ms = pc.change(|world| {
        world.scheduled = true;
        world.drop_scheduled_allow_first = 1;
        world.drop_scheduled_fail_until_ms = world.now_ms + 40 * SECOND;
        let at_ms = world.now_ms;
        world.events.push((at_ms, |world| world.scheduled = true));
        at_ms
    });
    pc.settle();
    assert!(
        pc.change(|world| world.now_ms) >= begun_ms + 40 * SECOND,
        "end must wait for drop_scheduled to recover before completing"
    );
    assert_eq!(outcome(&pc), said("Failed", "not_prepared"));
    assert_eq!(pc.record().barred(), None, "failed pre-swap does not bar");
    pc.assert_sound("forward swap stopped by late drop_scheduled failure");
    pc.boot();
    assert_eq!(pc.change(|world| world.installed), Some(Code::Old));

    // Forward swap (inspected mid-failure across shutdown): candidate is never placed and recovery stays registered.
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    pc.change(|world| {
        world.scheduled = true;
        world.drop_scheduled_allow_first = 1;
        world.drop_scheduled_fail_until_ms = world.now_ms + 90 * SECOND;
        let at_ms = world.now_ms;
        world.events.push((at_ms, |world| world.scheduled = true));
    });
    run_for(&mut pc, 45 * SECOND);
    pc.change(|world| {
        assert_eq!(
            world.installed,
            Some(Code::Old),
            "candidate must not replace predecessor while drop_scheduled fails"
        );
        assert_eq!(world.running.map(|running| running.code), Some(Code::Old), "predecessor runs promptly");
        assert!(world.registered.is_some(), "recovery stays registered while drop_scheduled fails");
    });
    assert_eq!(pc.record().last_transaction(), None, "no final outcome before drop_scheduled succeeds");
    pc.settle();
    // Restarting recovery in Swapping with Predecessor in place ends as Interrupted per UP-25.
    assert_eq!(outcome(&pc), said("Failed", "interrupted"));
    assert_eq!(pc.record().barred(), None, "interrupted pre-swap does not bar");
    pc.assert_sound("forward swap stopped across shutdown by late drop_scheduled failure");
    pc.boot();
    assert_eq!(pc.change(|world| world.installed), Some(Code::Old));

    // Rollback: drop_scheduled fails throughout put_back, yet exchange(File::Second) restores predecessor promptly.
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| {
        world.scheduled = true;
        world.drop_scheduled_fail_until_ms = world.now_ms + 3 * MINUTE;
        world.longest_gap_ms = 0;
    });
    run_for(&mut pc, HEALTH_DEADLINE_MS + 25 * SECOND);
    pc.change(|world| {
        assert_eq!(world.installed, Some(Code::Old), "rollback still restores predecessor promptly");
        assert_eq!(world.running.map(|running| running.code), Some(Code::Old), "restored agent runs promptly");
        assert!(world.longest_gap_ms <= 40 * SECOND, "rollback service gap {}", world.longest_gap_ms);
        assert!(world.scheduled, "scheduled entry still present while drop fails");
        assert!(world.registered.is_some(), "recovery stays registered until drop_scheduled succeeds");
    });
    assert_eq!(pc.record().last_transaction(), None, "no final outcome before drop_scheduled succeeds");
    pc.settle();
    assert_eq!(outcome(&pc), said("RolledBack", "timeout_connect"));
    pc.assert_sound("rollback finished after drop_scheduled recovered");
    pc.boot();
    assert_eq!(pc.change(|world| world.installed), Some(Code::Old));
}

#[test]
fn up_24_sustained_protect_failure_past_patience_blocks_completion() {
    for (behaves, state, expected_code, expected_outcome) in [
        (Candidate::Healthy(5 * SECOND), TransactionState::Committed, Code::New, said("Installed", "")),
        (Candidate::NeverConnects, TransactionState::Restored, Code::Old, said("RolledBack", "timeout_connect")),
    ] {
        let mut pc = Pc::new(behaves);
        pc.hand_over().expect("handed over");
        until(&mut pc, state);
        pc.change(|world| {
            world.protected = false;
            world.protect_fail_until_ms = world.now_ms + 50 * SECOND;
        });
        run_for(&mut pc, 35 * SECOND);
        pc.change(|world| {
            assert_eq!(world.running.map(|running| running.code), Some(expected_code), "{state:?}: agent runs");
            assert!(!world.protected, "{state:?}: still unprotected while protect fails");
            assert!(world.registered.is_some(), "{state:?}: stays registered past 20 s patience");
        });
        assert_eq!(pc.record().last_transaction(), None, "{state:?}: no durable outcome while unprotected");
        pc.settle();
        assert_eq!(outcome(&pc), expected_outcome, "{state:?}");
        pc.assert_sound(&format!("{state:?}: protected and completed"));
    }
}

#[test]
fn up_15_up_24_take_over_requires_drop_scheduled_and_protect_before_ending() {
    for fail_drop in [true, false] {
        let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
        pc.hand_over().expect("handed over");
        until(&mut pc, TransactionState::Committed);
        let running = pc.change(|world| {
            world.recovery_enabled = false;
            world.scheduled = true;
            world.protected = false;
            if fail_drop {
                world.drop_scheduled_fail_until_ms = u64::MAX;
            } else {
                world.protect_fail_until_ms = u64::MAX;
            }
            world.running.expect("candidate runs")
        });
        let own = hash_of(running.code);
        for _ in 0..65 {
            pc.let_pass(10 * SECOND);
            tend(&mut pc, own, running.since_ms);
        }
        assert_ne!(phase_of(&pc, own), Phase::NoUpdate, "fail_drop={fail_drop}: update stays open");
        assert_eq!(pc.record().last_transaction(), None, "fail_drop={fail_drop}: outcome not written");
        assert!(pc.change(|world| world.registered.is_some()), "fail_drop={fail_drop}: stays registered");
        pc.change(|world| {
            world.drop_scheduled_fail_until_ms = 0;
            world.protect_fail_until_ms = 0;
        });
        pc.settle();
        assert_eq!(outcome(&pc), said("Installed", ""), "fail_drop={fail_drop}");
        pc.assert_sound(&format!("take_over recovered after fail_drop={fail_drop}"));
    }

    // Ledger::Lost path in take_over also enforces drop_scheduled and protect when not superseded.
    for fail_drop in [true, false] {
        let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
        pc.hand_over().expect("handed over");
        until(&mut pc, TransactionState::Committed);
        pc.state.files.remove_file(UPDATE_RECORD_PATH).expect("removed");
        pc.updates.files.remove_file(TRANSACTION_FILE).expect("removed");
        let running = pc.change(|world| {
            world.recovery_enabled = false;
            world.scheduled = true;
            world.protected = false;
            if fail_drop {
                world.drop_scheduled_fail_until_ms = u64::MAX;
            } else {
                world.protect_fail_until_ms = u64::MAX;
            }
            world.running.expect("candidate runs")
        });
        let own = hash_of(running.code);
        for _ in 0..65 {
            pc.let_pass(10 * SECOND);
            tend(&mut pc, own, running.since_ms);
        }
        assert!(pc.change(|world| world.registered.is_some()), "lost fail_drop={fail_drop}: stays registered");
        pc.change(|world| {
            world.drop_scheduled_fail_until_ms = 0;
            world.protect_fail_until_ms = 0;
        });
        pc.settle();
        assert_eq!(Kept::read(&pc.state.files), Kept::Unreadable);
        pc.change(|world| {
            assert!(world.protected && !world.scheduled && world.registered.is_none(), "lost fail_drop={fail_drop}");
        });
    }
}

#[test]
fn up_15_pk_26_superseded_skips_drop_scheduled_and_protect() {
    // Recovery::end superseded path.
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    let note = PackageNote { finished: true, ..PackageNote::begin(None, id(), hash_of(Code::Package)) };
    note.write(&pc.updates.files, &pc.rng).expect("written");
    pc.change(|world| {
        world.installed = Some(Code::Package);
        world.running = None;
        world.start();
        world.scheduled = true;
        world.protected = false;
        world.drop_scheduled_calls = 0;
        world.protect_calls = 0;
        world.drop_scheduled_fail_until_ms = u64::MAX;
        world.protect_fail_until_ms = u64::MAX;
    });
    pc.settle();
    assert_eq!(outcome(&pc), said("Failed", "superseded"));
    pc.change(|world| {
        assert_eq!(world.drop_scheduled_calls, 0, "superseded end must not call drop_scheduled");
        assert_eq!(world.protect_calls, 0, "superseded end must not call protect");
        assert!(world.scheduled, "package keeps its own scheduled work");
    });

    // handover::take_over superseded path.
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| {
        world.recovery_enabled = false;
        world.installed = Some(Code::Package);
        world.running = None;
        world.start();
        world.scheduled = true;
        world.protected = false;
        world.drop_scheduled_calls = 0;
        world.protect_calls = 0;
        world.drop_scheduled_fail_until_ms = u64::MAX;
        world.protect_fail_until_ms = u64::MAX;
    });
    pc.settle();
    assert_eq!(outcome(&pc), said("Failed", "superseded"));
    pc.change(|world| {
        assert_eq!(world.drop_scheduled_calls, 0, "superseded take_over must not call drop_scheduled");
        assert_eq!(world.protect_calls, 0, "superseded take_over must not call protect");
        assert!(world.scheduled, "package keeps its own scheduled work");
    });
}

#[test]
fn pr_151_up_18_unknown_or_starting_service_does_not_commit_until_running() {
    for unknown in [true, false] {
        let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
        pc.hand_over().expect("handed over");
        until(&mut pc, TransactionState::Probation);
        let began_ms = pc.change(|world| {
            let now = world.now_ms;
            if unknown {
                world.agent_unknown_window = Some((now + 25 * SECOND, now + 40 * SECOND));
            } else {
                world.agent_starting_window = Some((now + 25 * SECOND, now + 40 * SECOND));
            }
            now
        });
        run_for(&mut pc, 35 * SECOND);
        assert_eq!(
            pc.transaction_state(),
            Some(TransactionState::Probation),
            "unknown={unknown}: must not write Committed at 30 s without positive Running"
        );
        assert_eq!(pc.record().last_transaction(), None, "unknown={unknown}: not installed at 35 s");
        pc.settle();
        assert!(pc.change(|world| world.now_ms) >= began_ms + 40 * SECOND, "unknown={unknown}: waited for Running");
        assert_eq!(outcome(&pc), said("Installed", ""), "unknown={unknown}");
        pc.assert_sound(&format!("unknown={unknown}: committed once Running"));
    }
}

#[test]
fn pr_151_up_18_sustained_unknown_past_deadline_rolls_back_timeout_ack() {
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| {
        let now = world.now_ms;
        // Covers the 30 s commit point through the single 90 s probation deadline, then clears for rollback end.
        world.agent_unknown_window = Some((now + 25 * SECOND, now + HEALTH_DEADLINE_MS + 5 * SECOND));
    });
    run_for(&mut pc, 35 * SECOND);
    assert_eq!(pc.transaction_state(), Some(TransactionState::Probation), "must not commit at 30 s while Unknown");
    pc.settle();
    assert_eq!(outcome(&pc), said("RolledBack", "timeout_ack"));
    assert_eq!(pc.record().barred(), Some(NEW), "rolled back version is barred");
    pc.assert_sound("sustained Unknown rolled back at deadline");
}

#[test]
fn pr_151_up_18_stopping_candidate_at_commit_gate_never_commits() {
    let mut pc = Pc::new(Candidate::HealthyButDeaf);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| {
        let now = world.now_ms;
        world.events.push((now + 29 * SECOND, |world| {
            if let Some(running) = &mut world.running {
                running.stopping = true;
            }
        }));
        world.events.push((now + 35 * SECOND, |world| {
            world.running = None;
            world.again_ms = None;
        }));
    });
    run_for(&mut pc, 33 * SECOND);
    assert_eq!(pc.transaction_state(), Some(TransactionState::Probation), "must not commit at 30 s while Stopping");
    pc.settle();
    assert_eq!(outcome(&pc), said("RolledBack", "exited"));
    assert_eq!(pc.record().barred(), Some(NEW));
    pc.assert_sound("stopping candidate rolled back on exit");
}

#[test]
fn pr_151_up_18_candidate_exit_while_unknown_rolls_back_immediately() {
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    let began_ms = pc.change(|world| {
        let now = world.now_ms;
        world.agent_unknown_window = Some((now + 5 * SECOND, now + 20 * SECOND));
        world.events.push((now + 10 * SECOND, |world| {
            world.running = None;
            world.again_ms = None;
        }));
        now
    });
    pc.settle();
    assert_eq!(outcome(&pc), said("RolledBack", "exited"));
    let took_ms = pc.change(|world| world.now_ms) - began_ms;
    assert!(took_ms < HEALTH_DEADLINE_MS, "exited while Unknown must not wait until 90 s deadline ({took_ms} ms)");
    pc.assert_sound("exited while Unknown");
}

#[test]
fn pr_151_up_18_late_ack_waits_for_30s_only_with_positive_running() {
    for unknown_at_30s in [false, true] {
        let mut pc = Pc::new(Candidate::NeverConnects);
        pc.hand_over().expect("handed over");
        until(&mut pc, TransactionState::Probation);
        let mut tx = Transaction::read(&pc.updates.files).expect("readable").expect("transaction");
        let began_ms = tx.began_ms.expect("began_ms");
        let (process, _) = tx.started.expect("started");
        // Candidate process was seen at began_ms + 75 s, so 30 s of run completes at began_ms + 105 s (past 90 s).
        tx.started = Some((process, began_ms + 75 * SECOND));
        tx.write(&pc.updates.files, &pc.rng).expect("written");
        // Heartbeat acknowledged in time at began_ms + 88 s (< began_ms + 90 s).
        HealthMark { id: id(), process, stage: Stage::Acknowledged, at_ms: began_ms + 88 * SECOND }
            .write(&pc.updates.files, &pc.rng)
            .expect("written");
        if unknown_at_30s {
            pc.change(|world| {
                world.agent_unknown_window = Some((began_ms + 100 * SECOND, began_ms + 110 * SECOND));
            });
        }
        pc.settle();
        if unknown_at_30s {
            assert_eq!(outcome(&pc), said("RolledBack", "timeout_ack"), "Unknown at 30 s past deadline rolls back");
            assert_eq!(pc.record().barred(), Some(NEW));
        } else {
            assert_eq!(outcome(&pc), said("Installed", ""), "Running at 30 s past deadline commits");
            assert!(pc.change(|world| world.now_ms) >= began_ms + 105 * SECOND);
        }
        pc.assert_sound(&format!("late ack unknown_at_30s={unknown_at_30s}"));
    }
}

#[test]
fn up_3_up_12_up_24_say_lost_failure_keeps_recovery_open_until_unreadable_record_is_durable() {
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.state.files.remove_file(UPDATE_RECORD_PATH).expect("removed");
    pc.updates.files.remove_file(TRANSACTION_FILE).expect("removed");
    pc.state.files.set_quota_bytes(Some(0));

    run_for(&mut pc, 60 * SECOND);
    pc.change(|world| {
        assert_eq!(world.installed, Some(Code::Old), "predecessor restored despite full state storage");
        assert_eq!(world.running.map(|running| running.code), Some(Code::Old), "predecessor runs");
        assert!(world.registered.is_some(), "recovery must not deregister when say_lost fails");
    });
    assert_ne!(phase_of(&pc, hash_of(Code::Old)), Phase::NoUpdate, "update stays open while say_lost fails");

    // Even across a reboot while storage remains full, recovery stays open rather than resetting update-trust.cache.
    pc.boot();
    run_for(&mut pc, 30 * SECOND);
    assert!(pc.change(|world| world.registered.is_some()), "stays registered across reboot while state is full");
    assert_ne!(phase_of(&pc, hash_of(Code::Old)), Phase::NoUpdate, "still open across reboot while state is full");

    // Once storage recovers, say_lost writes the unreadable marker and recovery completes.
    pc.state.files.set_quota_bytes(None);
    pc.settle();
    assert!(read_record(&pc.state.files).is_err(), "unreadable record is durably on disk");
    assert_eq!(Kept::read(&pc.state.files), Kept::Unreadable, "next open refuses updates instead of fresh default");
    pc.change(|world| {
        assert_eq!(world.running.map(|running| running.code), Some(Code::Old));
        assert!(world.registered.is_none());
    });
    assert_eq!(pc.updates.files.all_paths(), Vec::<String>::new());
}

#[test]
fn up_3_up_12_up_24_take_over_say_lost_failure_keeps_registration_and_transaction_until_durable() {
    for corrupt_tx in [true, false] {
        let mut pc = Pc::new(Candidate::NeverConnects);
        pc.hand_over().expect("handed over");
        until(&mut pc, TransactionState::Probation);
        pc.state.files.remove_file(UPDATE_RECORD_PATH).expect("removed");
        if corrupt_tx {
            assert!(pc.updates.files.corrupt_byte(TRANSACTION_FILE, 50));
        } else {
            pc.updates.files.remove_file(TRANSACTION_FILE).expect("removed");
        }
        pc.state.files.set_quota_bytes(Some(0));
        let running = pc.change(|world| {
            world.recovery_enabled = false;
            world.running.expect("candidate runs")
        });
        let own = hash_of(running.code);
        for _ in 0..65 {
            pc.let_pass(10 * SECOND);
            tend(&mut pc, own, running.since_ms);
        }
        assert!(pc.change(|world| world.registered.is_some()), "corrupt_tx={corrupt_tx}: registration kept");
        if corrupt_tx {
            assert!(
                pc.updates.files.raw_file(TRANSACTION_FILE).is_some(),
                "corrupt transaction file stays until say_lost succeeds"
            );
        }
        assert_ne!(phase_of(&pc, own), Phase::NoUpdate, "corrupt_tx={corrupt_tx}: update stays open");

        pc.state.files.set_quota_bytes(None);
        pc.settle();
        assert!(read_record(&pc.state.files).is_err(), "corrupt_tx={corrupt_tx}: record unreadable");
        assert_eq!(Kept::read(&pc.state.files), Kept::Unreadable, "corrupt_tx={corrupt_tx}: kept unreadable");
        assert!(pc.change(|world| world.registered.is_none()), "corrupt_tx={corrupt_tx}: deregistered once durable");
        assert_eq!(pc.updates.files.all_paths(), Vec::<String>::new(), "corrupt_tx={corrupt_tx}: leftovers cleaned");
    }
}

#[test]
fn up_3_up_24_already_corrupt_update_record_allows_completion_when_disk_is_full() {
    // Recovery::end path: corrupt update-trust.cache already exists on disk while state storage is full.
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    assert!(pc.state.files.corrupt_byte(UPDATE_RECORD_PATH, 50));
    pc.updates.files.remove_file(TRANSACTION_FILE).expect("removed");
    pc.state.files.set_quota_bytes(Some(0));
    pc.settle();
    assert_eq!(Kept::read(&pc.state.files), Kept::Unreadable);
    assert!(pc.change(|world| world.registered.is_none()));
    assert_eq!(pc.updates.files.all_paths(), Vec::<String>::new());

    // handover::take_over path: corrupt update-trust.cache already exists on disk while state storage is full.
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    assert!(pc.state.files.corrupt_byte(UPDATE_RECORD_PATH, 50));
    pc.updates.files.remove_file(TRANSACTION_FILE).expect("removed");
    pc.state.files.set_quota_bytes(Some(0));
    pc.change(|world| world.recovery_enabled = false);
    pc.settle();
    assert_eq!(Kept::read(&pc.state.files), Kept::Unreadable);
    assert!(pc.change(|world| world.registered.is_none()));
    assert_eq!(pc.updates.files.all_paths(), Vec::<String>::new());
}

#[test]
fn f182_up_23_quarantine_preserves_admin_disabled_and_reenables_own_disable() {
    // Case 1: Administrator disabled the service before quarantine entered.
    // Quarantine must leave `record.disabled == false` so restoring a good copy keeps the service disabled.
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| {
        world.disabled = true;
        (world.second, world.own, world.installed) = (Some(Code::Torn), Some(Code::Torn), Some(Code::Torn));
        world.shuts_down_at_ms = Some(world.now_ms + 30 * MINUTE);
    });
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(&mut pc, &order), End::ShutDown);
    let tx = Transaction::read(&pc.updates.files).expect("readable").expect("transaction");
    assert_eq!(tx.state, TransactionState::Quarantined);
    assert!(!tx.disabled, "admin-disabled service must not be marked disabled by quarantine");
    assert!(pc.change(|world| world.disabled_recorded_before_disable.is_empty()), "no enable_agent(false) needed");

    pc.boot();
    pc.change(|world| world.second = Some(Code::Old));
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(&mut pc, &order), End::Over);
    pc.change(|world| {
        assert_eq!(world.installed, Some(Code::Old), "good predecessor copy restored");
        assert!(world.disabled, "admin-disabled service stays disabled after recovery");
        assert!(world.running.is_none(), "admin-disabled service is not started");
        assert!(world.registered.is_none(), "recovery service deregistered");
    });

    // Case 2 (control): Service was enabled when entering quarantine; recovery persists `record.disabled = true`
    // BEFORE calling `enable_agent(false)` (`UP-23`) and re-enables it once a good copy returns.
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| {
        (world.second, world.own, world.installed) = (Some(Code::Torn), Some(Code::Torn), Some(Code::Torn));
        world.shuts_down_at_ms = Some(world.now_ms + 30 * MINUTE);
    });
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(&mut pc, &order), End::ShutDown);
    let tx = Transaction::read(&pc.updates.files).expect("readable").expect("transaction");
    assert_eq!(tx.state, TransactionState::Quarantined);
    assert!(tx.disabled, "quarantine recorded that it disabled the enabled service");
    assert_eq!(
        pc.change(|world| world.disabled_recorded_before_disable.clone()),
        vec![true],
        "UP-23: record.disabled must be persisted before enable_agent(false)"
    );
    assert!(pc.change(|world| world.disabled));

    pc.boot();
    pc.change(|world| world.second = Some(Code::Old));
    pc.settle();
    pc.assert_sound("enabled service disabled by quarantine is re-enabled when good copy returns");
}

#[test]
fn f183_up_23_up_25_look_hashes_each_backup_copy_once_and_keeps_transient_unreadable() {
    // Part 1: A single `look()` hashes each backup copy strictly once (never twice).
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.change(|world| {
        world.second = None;
        world.own = Some(Code::Old);
        world.installed = Some(Code::Torn);
        world.installer_until_ms = world.now_ms + 5 * MINUTE;
        world.shuts_down_at_ms = Some(world.now_ms + 500);
        world.second_hash_calls = 0;
        world.own_hash_calls = 0;
    });
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    assert_eq!(run(&mut pc, &order), End::ShutDown);
    pc.change(|world| {
        assert_eq!(world.second_hash_calls, 1, "look() must hash File::Second at most once");
        assert_eq!(world.own_hash_calls, 1, "look() must hash File::Own at most once");
    });

    // Part 2: During rollback with `File::Own` absent, scripting `File::Second` to return `Is(predecessor)`
    // on call 1 and transient `Unreadable` on call 2 (then `Is(predecessor)` thereafter) must NOT evaluate
    // `has_a_copy == false` and falsely end with `InstalledWithoutPredecessor`.
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    until(&mut pc, TransactionState::Probation);
    pc.boot();
    pc.change(|world| {
        world.own = None;
        world.second = Some(Code::Old);
        world.installed = Some(Code::New);
        world.second_hash_script = VecDeque::from([Hashed::Is(hash_of(Code::Old)), Hashed::Unreadable]);
        world.second_hash_calls = 0;
    });
    pc.settle();
    assert_eq!(
        outcome(&pc),
        said("RolledBack", "restarted"),
        "transient Unreadable after Is(predecessor) must keep has_a_copy true and roll back"
    );
    pc.assert_sound("rollback completed after transient Unreadable on File::Second");
}

#[test]
fn f590_up_11_up_16_early_open_failures_count_rest_and_never_double_count() {
    use crate::update::recovery::{EarlyPlace, REST_MS, ServiceRun, run_service_start};

    struct SimEarly {
        world: Shared,
        order: Order,
        count_fails: bool,
        start_agent_calls: usize,
    }

    impl SimEarly {
        fn new(pc: &Pc, order: &Order, count_fails: bool) -> Self {
            Self { world: Arc::clone(&pc.world), order: order.clone(), count_fails, start_agent_calls: 0 }
        }
    }

    impl EarlyPlace for SimEarly {
        fn awake_ms(&self) -> u64 {
            self.world.lock().expect("the world").now_ms
        }

        fn pause(&mut self, ms: u64) {
            assert!(ms > 0, "a wait without time would never end");
            self.world.lock().expect("the world").now_ms += ms;
        }

        fn is_shutting_down(&self) -> bool {
            let world = self.world.lock().expect("the world");
            world.shuts_down_at_ms.is_some_and(|at| world.now_ms >= at)
        }

        fn count_start(&mut self) -> Option<u32> {
            if self.count_fails {
                return None;
            }
            let mut world = self.world.lock().expect("the world");
            let now_ms = world.now_ms;
            world.starts.retain(|start| now_ms.saturating_sub(*start) < 10 * MINUTE);
            world.starts.push(now_ms);
            Some(u32::try_from(world.starts.len()).expect("few"))
        }

        fn start_matching_agent(&mut self) {
            self.start_agent_calls += 1;
            let mut world = self.world.lock().expect("the world");
            let installed =
                (world.now_ms >= world.unreadable_until_ms).then_some(world.installed).flatten().map(hash_of);
            if installed == Some(self.order.predecessor) || installed == Some(self.order.candidate) {
                let _ = world.start();
            }
        }
    }

    let reopen = |pc: &Pc| Pc {
        world: Arc::clone(&pc.world),
        state: pc.state.clone(),
        updates: pc.updates.clone(),
        rng: SimulatedRandom::new(99),
    };

    // (a) & (b): Starts 1–4 with early open failure exit promptly without resting;
    // start 5 rests for full REST_MS (11 min) with NO sign of life, and starts the matching agent.
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    let order = pc
        .change(|world| {
            world.running = None;
            world.registered.clone()
        })
        .expect("registered");
    let initial_life = pc.change(|world| world.life_ms);

    for attempt in 1..=4 {
        let before = pc.change(|world| world.now_ms);
        let mut early = SimEarly::new(&pc, &order, false);
        let res = run_service_start(&mut early, &order, || Err::<Pc, _>("open failed"));
        assert_eq!(res, ServiceRun::OpenFailed { error: "open failed", rested: false, shut_down: false });
        assert_eq!(early.start_agent_calls, 1, "attempt {attempt} tries to start matching agent");
        let after = pc.change(|world| world.now_ms);
        assert_eq!(after - before, 0, "attempt {attempt} (1..=4) must exit promptly without resting");
        assert_eq!(pc.change(|world| world.starts.len()), attempt);
        assert!(pc.change(|world| world.running.is_some()), "matching agent started");
        pc.change(|world| world.running = None);
    }

    let before_5th = pc.change(|world| world.now_ms);
    {
        let mut early = SimEarly::new(&pc, &order, false);
        let res = run_service_start(&mut early, &order, || Err::<Pc, _>("open failed"));
        assert_eq!(res, ServiceRun::OpenFailed { error: "open failed", rested: true, shut_down: false });
        assert_eq!(early.start_agent_calls, 1);
    }
    let elapsed_5th = pc.change(|world| world.now_ms) - before_5th;
    assert_eq!(elapsed_5th, REST_MS, "5th consecutive early-open failure must rest for full 11 min");
    assert_eq!(pc.change(|world| world.life_ms), initial_life, "must give NO sign of life during early rest");
    assert!(pc.change(|world| world.running.is_some()), "matching agent running during 11-min rest");

    // (a2) Shutdown signal during the 5th-start rest interrupts promptly without giving a sign of life.
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    let order = pc
        .change(|world| {
            world.starts = vec![world.now_ms; 4];
            world.running = None;
            world.shuts_down_at_ms = Some(world.now_ms + 30 * SECOND);
            world.registered.clone()
        })
        .expect("registered");
    let initial_life = pc.change(|world| world.life_ms);
    let before = pc.change(|world| world.now_ms);
    {
        let mut early = SimEarly::new(&pc, &order, false);
        let res = run_service_start(&mut early, &order, || Err::<Pc, _>("open failed"));
        assert_eq!(res, ServiceRun::OpenFailed { error: "open failed", rested: true, shut_down: true });
    }
    let elapsed = pc.change(|world| world.now_ms) - before;
    assert_eq!(elapsed, 30 * SECOND, "shutdown must interrupt early rest promptly");
    assert_eq!(pc.change(|world| world.life_ms), initial_life, "no sign of life when interrupted by shutdown");

    // (a3) Start-counter write failure fails safe to resting rather than spinning in a tight loop.
    let mut pc = Pc::new(Candidate::NeverConnects);
    pc.hand_over().expect("handed over");
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    let before = pc.change(|world| world.now_ms);
    {
        let mut early = SimEarly::new(&pc, &order, true);
        let res = run_service_start(&mut early, &order, || Err::<Pc, _>("open failed"));
        assert_eq!(res, ServiceRun::OpenFailed { error: "open failed", rested: true, shut_down: false });
    }
    assert_eq!(pc.change(|world| world.now_ms) - before, REST_MS, "counter write failure fails safe to resting");

    // (c) A normal start through `run_service_start` is counted strictly ONCE (never double-counted).
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    let opened = reopen(&pc);
    {
        let mut early = SimEarly::new(&pc, &order, false);
        let res = run_service_start(&mut early, &order, move || Ok::<Pc, &'static str>(opened));
        assert_eq!(res, ServiceRun::Ran(End::Over));
    }
    assert_eq!(pc.change(|world| world.starts.len()), 1, "normal start must be counted strictly once");
    assert_eq!(outcome(&pc), said("Installed", ""));
    assert!(clean_up(&mut pc, hash_of(Code::New)));
    pc.assert_sound("normal start via run_service_start");

    // (d) Recovery resumes normally once `open` succeeds after earlier failures (3 failures then success).
    let mut pc = Pc::new(Candidate::Healthy(5 * SECOND));
    pc.hand_over().expect("handed over");
    let order = pc.change(|world| world.registered.clone()).expect("registered");
    for _ in 0..3 {
        let mut early = SimEarly::new(&pc, &order, false);
        let res = run_service_start(&mut early, &order, || Err::<Pc, _>("transient open failure"));
        assert_eq!(res, ServiceRun::OpenFailed { error: "transient open failure", rested: false, shut_down: false });
    }
    assert_eq!(pc.change(|world| world.starts.len()), 3);
    let opened = reopen(&pc);
    {
        let mut early = SimEarly::new(&pc, &order, false);
        let res = run_service_start(&mut early, &order, move || Ok::<Pc, &'static str>(opened));
        assert_eq!(res, ServiceRun::Ran(End::Over));
    }
    assert_eq!(pc.change(|world| world.starts.len()), 4, "3 failures + 1 normal open = 4 starts (no double count)");
    assert_eq!(outcome(&pc), said("Installed", ""));
    assert!(clean_up(&mut pc, hash_of(Code::New)));
    pc.assert_sound("recovery resumed after 3 early open failures");
}

#[test]
fn up_23_up_24_up_10_take_over_quarantines_corrupt_or_missing_binary_uses_own_copy_and_bars_unreadable_tx() {
    // 1. `UP-23`: when `in_place` is corrupted (`Program::Other`) or missing (`Program::Nothing`) and no
    // predecessor copy exists, `take_over` must quarantine `OwnRMMAgent` (disable service, emit Notice::Quarantined,
    // bar version, never report `InstalledWithoutPredecessor`, never leave service enabled on corrupt binary).
    for missing in [false, true] {
        let mut pc = Pc::new(Candidate::NeverConnects);
        pc.hand_over().expect("handed over");
        until(&mut pc, TransactionState::Probation);
        let running = pc.change(|world| {
            world.recovery_enabled = false;
            world.installed = if missing { None } else { Some(Code::Torn) };
            world.second = None;
            world.own = None;
            world.running.expect("the candidate")
        });
        pc.let_pass(ABANDONED_MS + MINUTE);
        tend(&mut pc, hash_of(Code::New), running.since_ms);

        assert!(
            pc.change(|world| world.disabled),
            "UP-23 (missing={missing}): take_over must disable OwnRMMAgent when in_place is corrupt/missing"
        );
        assert!(
            pc.change(|world| world.notices >= 1),
            "UP-23 (missing={missing}): take_over must emit Notice::Quarantined"
        );
        assert_eq!(pc.record().barred(), Some(NEW), "UP-23 (missing={missing}): must bar failing version");
        assert_ne!(
            outcome(&pc),
            said("Installed", "no_predecessor"),
            "UP-23 (missing={missing}): must never report InstalledWithoutPredecessor for corrupt/missing binary"
        );
    }

    // 2. `UP-10`: when `File::Second` is damaged/missing while `File::Own` (`recovery.exe`) is intact,
    // `take_over` must hand back using `File::Own` instead of giving up.
    {
        let mut pc = Pc::new(Candidate::NeverConnects);
        pc.hand_over().expect("handed over");
        until(&mut pc, TransactionState::Probation);
        let running = pc.change(|world| {
            world.recovery_enabled = false;
            world.second = None;
            // `world.own` remains `Some(Code::Old)`!
            world.running.expect("the candidate")
        });
        pc.let_pass(ABANDONED_MS + MINUTE);
        tend(&mut pc, hash_of(Code::New), running.since_ms);
        assert!(
            pc.change(|world| world.recovery_enabled),
            "UP-10: take_over must hand back when File::Own is intact even if File::Second is damaged"
        );
        pc.settle();
        pc.assert_sound("UP-10: rolled back to predecessor via intact File::Own");
        assert_eq!(outcome(&pc), said("RolledBack", "timeout_connect"));
    }

    // 3. `UP-24`: when `transaction.cache` is unreadable on the first takeover of an unhealthy candidate,
    // the candidate stays as `InstalledWithoutPredecessor` AND `kept.barred` MUST bar `order.version`.
    {
        let mut pc = Pc::new(Candidate::NeverConnects);
        pc.hand_over().expect("handed over");
        until(&mut pc, TransactionState::Probation);
        pc.updates.files.overwrite_raw(TRANSACTION_FILE, b"{corrupt".to_vec());
        let running = pc.change(|world| {
            world.recovery_enabled = false;
            world.running.expect("the candidate")
        });
        pc.let_pass(ABANDONED_MS + MINUTE);
        tend(&mut pc, hash_of(Code::New), running.since_ms);
        assert_eq!(outcome(&pc), said("Installed", "no_predecessor"));
        assert_eq!(
            pc.record().barred(),
            Some(NEW),
            "UP-24: unreadable transaction.cache on takeover must bar the candidate version"
        );
    }
}
