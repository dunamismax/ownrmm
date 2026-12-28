//! Backup results from Duplicati's own files to the frame (`docs/spec/backup-monitoring.md`; `PR-260` to `PR-262`).
//!
//! The databases in `fixtures/duplicati` were written by SQLite, with invented jobs. Every secret, path and address in
//! them holds one of [`SECRETS`].

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ownrmm_proto::backup::{
    BACKUP_FEATURE, BackupAckStatus, BackupErrorCategory, BackupOutcome, BackupPlace, BackupRejectReason, BackupReport,
    BackupReportAck, BackupState, BackupUnknown,
};
use ownrmm_proto::channel::{AgentFrame, ErrorFrame, Framed, ServerFrame, decode_agent_frame};
use ownrmm_proto::encoding::{Id, b64_encode, hex_encode};
use ownrmm_proto::limits::EffectiveLimits;

use super::patch::{Loop, enrolled, wait};
use crate::agent::{ChannelEvent, ChannelSession};
use crate::backup::duplicati::{read_jobs, read_results};
use crate::backup::fuzz::read_everything;
use crate::backup::sqlite::{Folder, Pace, ReadAt, Value, read};
use crate::backup::{
    ACK_TIMEOUT_MS, BackupEngine, BackupMachine, BackupSessionCtx, Completed, FoundFolder, LOOK_EVERY_MS, Observation,
    PATIENCE_MS, Paces, REPORT_EVERY_MS, look,
};
use crate::clock::{RandomSource, ServerTimeEstimator};
use crate::sim::{ScriptedRecv, SimulatedDriver};
use crate::transport::TransportError;

const SECRETS: &[&str] =
    &["zebra", "hunter", "payroll", "b2:", "users", r"programdata\", ".sqlite", "documents", "horse"];
const FOLDER: &str = r"C:\ProgramData\Duplicati";
/// 2026-12-21, 00:00.
const NOW: u64 = 1_797_811_200_000;
const HOUR: u64 = 3_600_000;

type Files = BTreeMap<String, Vec<u8>>;
/// Changes the files after a number of reads.
type Change = Box<dyn FnMut(&mut Files, usize) + Send>;

#[derive(Default)]
struct Disk {
    files: Files,
    reads: usize,
    change: Option<Change>,
    refused: Option<BackupUnknown>,
}

/// A folder in memory. An open file shows what is written to it meanwhile, as a real one does.
#[derive(Clone, Default)]
struct Memory(Arc<Mutex<Disk>>);

struct Opened(Memory, String);

impl Memory {
    fn with(names: &[&str]) -> Self {
        let out = Self::default();
        out.0.lock().expect("disk").files = names.iter().map(|name| ((*name).to_owned(), fixture(name))).collect();
        out
    }

    fn set(&self, name: &str, bytes: Vec<u8>) {
        self.0.lock().expect("disk").files.insert(name.to_owned(), bytes);
    }

    /// Every use of the disk counts, and something else can happen between two of them.
    fn turn(&self) -> std::sync::MutexGuard<'_, Disk> {
        let mut disk = self.0.lock().expect("disk");
        disk.reads += 1;
        let reads = disk.reads;
        if let Some(mut change) = disk.change.take() {
            change(&mut disk.files, reads);
            disk.change = Some(change);
        }
        disk
    }
}

impl Folder for Memory {
    fn open(&self, name: &str) -> Result<Option<Box<dyn ReadAt>>, BackupUnknown> {
        let disk = self.turn();
        if let Some(why) = disk.refused {
            return Err(why);
        }
        let there = disk.files.contains_key(name);
        Ok(there.then(|| Box::new(Opened(self.clone(), name.to_owned())) as Box<dyn ReadAt>))
    }
}

impl ReadAt for Opened {
    fn size(&self) -> std::io::Result<u64> {
        let disk = self.0.turn();
        Ok(disk.files.get(&self.1).map_or(0, |bytes| bytes.len() as u64))
    }

    fn read_at(&self, at: u64, buffer: &mut [u8]) -> std::io::Result<usize> {
        let disk = self.0.turn();
        let bytes = disk.files.get(&self.1).map_or(&[][..], Vec::as_slice);
        let rest = usize::try_from(at).ok().and_then(|at| bytes.get(at..)).unwrap_or_default();
        let count = rest.len().min(buffer.len());
        buffer[..count].copy_from_slice(&rest[..count]);
        Ok(count)
    }
}

struct Free;

impl Pace for Free {
    fn is_over(&self) -> bool {
        false
    }
    fn pause(&self) {}
}

impl Paces for Free {
    fn of(&self, _: BackupPlace) -> &dyn Pace {
        self
    }
}

struct Over;

impl Pace for Over {
    fn is_over(&self) -> bool {
        true
    }
    fn pause(&self) {}
}

struct Machine(Vec<(BackupPlace, String, Result<Memory, BackupUnknown>)>);

impl BackupMachine for Machine {
    fn program_present(&self) -> bool {
        true
    }

    fn folders(&self) -> (Vec<FoundFolder>, bool) {
        let open = |(place, path, folder): &(BackupPlace, String, Result<Memory, BackupUnknown>)| FoundFolder {
            place: *place,
            path: path.clone(),
            folder: folder.clone().map(|folder| Box::new(folder) as Box<dyn Folder>),
        };
        (self.0.iter().map(open).collect(), false)
    }
}

fn fixture(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/duplicati").join(name);
    std::fs::read(path).expect("a fixture")
}

const ALL: &[&str] =
    &["Duplicati-server.sqlite", "GOODGOOD.sqlite", "FAILFAIL.sqlite", "LOGGED.sqlite", "LOGGED.sqlite-wal"];

fn device() -> Id {
    Id::from_bytes([0x42; 16])
}

fn look_at(disk: &Memory, completed: &mut Completed) -> Observation {
    let machine = Machine(vec![(BackupPlace::ProgramData, FOLDER.to_owned(), Ok(disk.clone()))]);
    look(&machine, &device(), NOW, &Free, completed, &mut |_| ())
}

fn has_no_secret(what: &str) {
    let lower = what.to_lowercase();
    for secret in SECRETS {
        assert!(!lower.contains(secret), "`{secret}` is in {what}");
    }
}

#[test]
fn bk_8_a_look_at_five_jobs() {
    let found = look_at(&Memory::with(ALL), &mut Completed::new());
    assert_eq!((found.state, found.program_present, found.installations.len()), (BackupState::Found, true, 1));
    let one = &found.installations[0];
    assert_eq!((one.unreadable, one.database_version, one.jobs.len()), (None, Some(12), 5));
    let day = NOW - 24 * HOUR;
    let of = |id: u64| one.jobs.iter().find(|job| job.job_id == id).expect("the job");

    let good = of(1);
    assert_eq!((good.last_run.outcome, good.last_run.reason), (BackupOutcome::Success, None));
    assert_eq!(good.last_run.started_ms, Some(day + HOUR + 100));
    assert_eq!(good.last_run.ended_ms, Some(day + HOUR + 187_483));
    assert_eq!(good.last_run.duration_ms, Some(187_383));
    assert_eq!(good.last_completed_ms, good.last_run.ended_ms, "the restore after it is passed over");
    assert_eq!(good.last_error.as_ref().map(|e| e.category), Some(BackupErrorCategory::CancelledOrTimeout));

    let failed = of(2);
    assert_eq!(failed.last_run.outcome, BackupOutcome::Failed);
    assert_eq!(failed.last_run.ended_ms, Some(day + HOUR + 10_000));
    assert_eq!(failed.last_completed_ms, Some(day - 48 * HOUR + HOUR + 300_000));
    assert_eq!(failed.last_error.as_ref().map(|e| e.category), Some(BackupErrorCategory::Configuration));

    let elsewhere = of(3);
    assert_eq!(
        (elsewhere.last_run.outcome, elsewhere.last_run.reason),
        (BackupOutcome::Unknown, Some(BackupUnknown::Elsewhere))
    );
    assert_eq!(elsewhere.last_run.ended_ms, Some(day + 2 * HOUR + 60_000));
    assert_eq!(elsewhere.last_completed_ms, None, "nothing is made up from the metadata");
    assert_eq!(of(4).last_run.outcome, BackupOutcome::Never);

    let logged = of(5);
    assert_eq!(logged.last_run.outcome, BackupOutcome::Error, "the newest result is in the write-ahead log alone");
    assert_eq!(logged.last_completed_ms, Some(day - 24 * HOUR + 3 * HOUR + 120_000));
}

#[test]
fn bk_4_a_log_with_rubbish_after_its_last_commit_and_one_that_was_cut() {
    let results = |disk: &Memory| read_results(disk, "LOGGED.sqlite", &Free).map(|r| r.and_then(|r| r.newest));
    let outcome = |disk: &Memory| results(disk).expect("reads").expect("a result").expect("understood").outcome;
    let disk = Memory::with(ALL);
    let log = fixture("LOGGED.sqlite-wal");
    assert_eq!(outcome(&disk), BackupOutcome::Error);
    let mut longer = log.clone();
    longer.extend_from_slice(&log[32..32 + 1048]);
    disk.set("LOGGED.sqlite-wal", longer);
    assert_eq!(outcome(&disk), BackupOutcome::Error, "a frame out of its order does not count");
    // A commit that is not whole is none: every shorter log gives the state before.
    for length in 0..log.len() {
        if length % 131 != 0 && length + 3 < log.len() {
            continue;
        }
        disk.set("LOGGED.sqlite-wal", log[..length].to_vec());
        assert_eq!(outcome(&disk), BackupOutcome::Success, "{length} bytes");
    }
    disk.0.lock().expect("disk").files.remove("LOGGED.sqlite-wal");
    assert_eq!(outcome(&disk), BackupOutcome::Success);
    let mut other = log.clone();
    other[10] ^= 4;
    disk.set("LOGGED.sqlite-wal", other);
    assert_eq!(outcome(&disk), BackupOutcome::Success, "a header that does not add up is no log");
}

#[test]
fn bk_4_a_writer_at_any_moment_gives_the_old_state_or_the_new_one() {
    let new = |name: &str| {
        // The same database after one more transaction: another counter, and another local database name.
        let mut bytes = fixture(name);
        bytes[27] = bytes[27].wrapping_add(1);
        bytes[95] = bytes[27];
        let at = bytes.windows(15).position(|w| w == b"GOODGOOD.sqlite").expect("the database name");
        bytes[at..at + 15].copy_from_slice(b"GOODGOO2.sqlite");
        bytes
    };
    let db_name = |disk: &Memory| {
        read_jobs(disk, &Free).map(|jobs| jobs.expect("jobs").jobs[0].database.clone().expect("db path"))
    };
    let quiet = Memory::with(ALL);
    assert_eq!(db_name(&quiet), Ok("GOODGOOD.sqlite".to_owned()));
    let reads = quiet.0.lock().expect("disk").reads;
    let mut seen = BTreeMap::new();
    for moment in 1..=reads + 2 {
        // The journal is there, then the pages change, then the journal goes: as SQLite does it.
        for length in 0..4 {
            let disk = Memory::with(ALL);
            let after = new("Duplicati-server.sqlite");
            disk.0.lock().expect("disk").change = Some(Box::new(move |files, now| {
                let journal = "Duplicati-server.sqlite-journal".to_owned();
                if now == moment {
                    files.insert(journal.clone(), b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7".to_vec());
                }
                if now == moment + length {
                    files.insert("Duplicati-server.sqlite".to_owned(), after.clone());
                    files.remove(&journal);
                }
            }));
            let name = db_name(&disk);
            assert!(
                matches!(name.as_deref(), Ok("GOODGOOD.sqlite" | "GOODGOO2.sqlite")),
                "{moment} {length}: {name:?}"
            );
            *seen.entry(name.expect("just looked")).or_insert(0) += 1;
        }
    }
    assert_eq!(seen.len(), 2, "both states were seen");

    // A writer that never rests, and a journal that somebody left behind.
    let disk = Memory::with(ALL);
    disk.0.lock().expect("disk").change = Some(Box::new(|files, now| {
        files.get_mut("Duplicati-server.sqlite").expect("the file")[27] = u8::try_from(now % 251).expect("a byte");
    }));
    assert_eq!(db_name(&disk), Err(BackupUnknown::Busy));
    let disk = Memory::with(ALL);
    disk.set("Duplicati-server.sqlite-journal", vec![0; 512]);
    assert_eq!(db_name(&disk), Ok("GOODGOOD.sqlite".to_owned()), "a journal that was used up");
    disk.set("Duplicati-server.sqlite-journal", vec![0xd9; 512]);
    assert_eq!(db_name(&disk), Err(BackupUnknown::Busy));
}

#[test]
fn bk_4_a_log_that_grows_or_starts_again_meanwhile_is_noticed() {
    let quiet = Memory::with(ALL);
    let of = |disk: &Memory| {
        let results = read_results(disk, "LOGGED.sqlite", &Free).expect("reads").expect("there");
        results.newest.expect("a result").expect("understood").outcome
    };
    of(&quiet);
    let reads = quiet.0.lock().expect("disk").reads;
    let log = fixture("LOGGED.sqlite-wal");
    let mut seen = Vec::new();
    for moment in 1..=reads + 2 {
        // The log is there from this moment on: before it, the last checkpoint was the newest state.
        let disk = Memory::with(&["LOGGED.sqlite"]);
        let whole = log.clone();
        disk.0.lock().expect("disk").change = Some(Box::new(move |files, now| {
            if now == moment {
                files.insert("LOGGED.sqlite-wal".to_owned(), whole.clone());
            }
        }));
        seen.push(of(&disk));
    }
    let old = BackupOutcome::Success;
    let turns = seen.windows(2).filter(|pair| pair[0] != pair[1]).count();
    assert!(seen.first() == Some(&BackupOutcome::Error) && seen.last() == Some(&old), "{seen:?}");
    assert_eq!(turns, 1, "from the moment that it was seen, and never a mixture: {seen:?}");
}

/// SQLite writes the header of a frame first and its page after it. A look between the two sees a commit that does not
/// count yet, and the header is the same once it does. A live writer showed this.
#[test]
fn bk_4_a_commit_whose_last_page_was_still_missing_is_noticed() {
    let log = fixture("LOGGED.sqlite-wal");
    let frames = (log.len() - 32) / 1048;
    // What a checkpoint makes of the file: each page of the log goes to its place.
    let mut after = fixture("LOGGED.sqlite");
    for frame in 0..frames {
        let at = 32 + frame * 1048;
        let number = usize::try_from(u32::from_be_bytes(log[at..at + 4].try_into().expect("four"))).expect("a page");
        after.resize(after.len().max(number * 1024), 0);
        after[(number - 1) * 1024..number * 1024].copy_from_slice(&log[at + 24..at + 1048]);
    }
    let half = |frame: usize| {
        let mut bytes = log[..32 + frame * 1048 + 24].to_vec();
        bytes.resize(bytes.len() + 1024, 0);
        bytes
    };
    for frame in 0..frames {
        let quiet = Memory::with(&["LOGGED.sqlite"]);
        quiet.set("LOGGED.sqlite-wal", half(frame));
        let old = read_results(&quiet, "LOGGED.sqlite", &Free).expect("reads").expect("there");
        let reads = quiet.0.lock().expect("disk").reads;
        let whole = Memory::with(&["LOGGED.sqlite", "LOGGED.sqlite-wal"]);
        let new = read_results(&whole, "LOGGED.sqlite", &Free).expect("reads").expect("there");
        assert_ne!(old, new);
        for moment in 1..=reads + 1 {
            let disk = Memory::with(&["LOGGED.sqlite"]);
            disk.set("LOGGED.sqlite-wal", half(frame));
            let (log, after) = (log.clone(), after.clone());
            disk.0.lock().expect("disk").change = Some(Box::new(move |files, now| {
                if now == moment {
                    files.insert("LOGGED.sqlite-wal".to_owned(), log.clone());
                    files.insert("LOGGED.sqlite".to_owned(), after.clone());
                }
            }));
            let seen = read_results(&disk, "LOGGED.sqlite", &Free).expect("reads").expect("there");
            // Never a mixture, which would be neither of the two or `damaged`.
            assert!(seen == old || seen == new, "frame {frame}, read {moment}");
            assert!(seen == new || moment > 1, "it was there from the beginning");
        }
    }
}

/// A large change goes into the file before its commit. If it is taken back, the counter, the size and the journal are as
/// before, and only the pages were others for a while.
#[test]
fn bk_4_pages_of_a_change_that_was_taken_back_are_not_believed() {
    let db_name = |disk: &Memory| {
        read_jobs(disk, &Free).map(|jobs| jobs.expect("jobs").jobs[0].database.clone().expect("db path"))
    };
    let quiet = Memory::with(ALL);
    db_name(&quiet).expect("reads");
    let reads = quiet.0.lock().expect("disk").reads;
    let old = fixture("Duplicati-server.sqlite");
    let mut spilled = old.clone();
    let at = spilled.windows(15).position(|w| w == b"GOODGOOD.sqlite").expect("the database name");
    spilled[at..at + 15].copy_from_slice(b"UNCOMMIT.sqlite");
    for from in 1..=reads {
        for to in from + 1..=reads + 1 {
            let disk = Memory::with(ALL);
            let (old, spilled) = (old.clone(), spilled.clone());
            disk.0.lock().expect("disk").change = Some(Box::new(move |files, now| {
                if now == from {
                    files.insert("Duplicati-server.sqlite-journal".to_owned(), vec![0xd9; 512]);
                    files.insert("Duplicati-server.sqlite".to_owned(), spilled.clone());
                }
                if now == to {
                    files.insert("Duplicati-server.sqlite".to_owned(), old.clone());
                    files.remove("Duplicati-server.sqlite-journal");
                }
            }));
            let seen = db_name(&disk);
            let is_old = seen.as_deref() == Ok("GOODGOOD.sqlite");
            assert!(is_old || seen == Err(BackupUnknown::Busy), "from {from} to {to}: {seen:?}");
        }
    }
}

/// The log is empty before the read and after it. In between it was filled, brought into the file and emptied again, as
/// the last connection does when it closes. Counter and size of the file stay the same.
#[test]
fn bk_4_a_checkpoint_behind_an_empty_log_is_noticed() {
    let log = fixture("LOGGED.sqlite-wal");
    let mut after = fixture("LOGGED.sqlite");
    let mut pages = Vec::new();
    for frame in 0..(log.len() - 32) / 1048 {
        let at = 32 + frame * 1048;
        let number = usize::try_from(u32::from_be_bytes(log[at..at + 4].try_into().expect("four"))).expect("a page");
        after.resize(after.len().max(number * 1024), 0);
        after[(number - 1) * 1024..number * 1024].copy_from_slice(&log[at + 24..at + 1048]);
        pages.push(number);
    }
    let of = |disk: &Memory| read_results(disk, "LOGGED.sqlite", &Free).expect("reads").expect("there");
    for empty in [None, Some(Vec::new())] {
        let make = || {
            let disk = Memory::with(&["LOGGED.sqlite"]);
            if let Some(empty) = &empty {
                disk.set("LOGGED.sqlite-wal", empty.clone());
            }
            disk
        };
        let quiet = make();
        let old = of(&quiet);
        let reads = quiet.0.lock().expect("disk").reads;
        let whole = Memory::default();
        whole.set("LOGGED.sqlite", after.clone());
        let new = of(&whole);
        assert_ne!(old, new);
        // The pages go into the file one after the other.
        for moment in 1..=reads {
            for pause in 0..3 {
                let disk = make();
                let (after, pages) = (after.clone(), pages.clone());
                disk.0.lock().expect("disk").change = Some(Box::new(move |files, now| {
                    let file = files.get_mut("LOGGED.sqlite").expect("the file");
                    for (index, page) in pages.iter().enumerate() {
                        if now == moment + index * pause {
                            file.resize(file.len().max(page * 1024), 0);
                            file[(page - 1) * 1024..page * 1024]
                                .copy_from_slice(&after[(page - 1) * 1024..page * 1024]);
                        }
                    }
                }));
                let seen = read_results(&disk, "LOGGED.sqlite", &Free);
                // While pages are on their way the simple disk of this test has no log that says so, and a real one has.
                let fits = matches!(&seen, Ok(Some(seen)) if *seen == old || *seen == new);
                assert!(fits || pause > 0 && seen.is_err(), "read {moment}, pause {pause}: {seen:?}");
            }
        }
    }
}

/// Messages of another kind do not hide a result, however many come after it.
#[test]
fn bk_5_only_results_count_among_the_newest_rows() {
    let results = |name: &str| read_results(&Memory::with(&[name]), name, &Free).expect("reads").expect("there");
    let many = results("MESSAGES.sqlite");
    assert_eq!(many.newest.expect("a result").expect("understood").outcome, BackupOutcome::Success);
    // More results of other operations than are looked at: nobody knows, and it is not said that nothing ran.
    let restores = results("RESTORES.sqlite");
    assert_eq!((restores.newest, restores.is_all), (None, false));
}

/// The same metadata, of a run from 01:00:00 to 01:03:07, beside three databases.
#[test]
fn bk_8_what_the_metadata_do_not_say_is_in_the_operations() {
    let mut server = fixture("Duplicati-server.sqlite");
    let at = server.windows(15).position(|window| window == b"GOODGOOD.sqlite").expect("the name");
    let mut with = |name: &str| {
        server[at..at + 15].copy_from_slice(format!("{name}.sqlite").replace("..", ".").as_bytes());
        let disk = Memory::with(&["BEGUN.sqlite", "BEGUN.sqlite-wal", "GOODGOOD.sqlite"]);
        for end in ["", "-wal"] {
            let bytes = disk.0.lock().expect("disk").files.get(&format!("BEGUN.sqlite{end}")).cloned();
            disk.set(&format!("BEGUNxxx.sqlite{end}"), bytes.expect("a fixture"));
        }
        disk.set("DRYDRYxx.sqlite", fixture("DRYDRY.sqlite"));
        disk.set("MISLEDxx.sqlite", fixture("MISLED.sqlite"));
        disk.set("Duplicati-server.sqlite", server.clone());
        look_at(&disk, &mut Completed::new()).installations.remove(0).jobs.remove(0)
    };
    assert_eq!(with("GOODGOOD").last_run.outcome, BackupOutcome::Success);
    let begun = with("BEGUNxxx");
    assert_eq!(
        (begun.last_run.outcome, begun.last_run.reason),
        (BackupOutcome::Unknown, Some(BackupUnknown::NotFinished))
    );
    assert_eq!(begun.last_run.started_ms, Some(NOW - 22 * HOUR));
    assert!(begun.last_completed_ms.is_some(), "the good one before it is still known");
    let misled = with("MISLEDxx").last_run;
    assert_eq!((misled.outcome, misled.reason), (BackupOutcome::Unknown, Some(BackupUnknown::NotFinished)));
    let dry = with("DRYDRYxx");
    assert_eq!(
        (dry.last_run.outcome, dry.last_run.reason),
        (BackupOutcome::Unknown, Some(BackupUnknown::ResultMissing))
    );
}

#[test]
fn bk_5_a_journal_that_somebody_left_costs_no_time_that_is_over() {
    struct Count(std::cell::Cell<u32>, u32);
    impl Pace for Count {
        fn is_over(&self) -> bool {
            self.0.get() >= self.1
        }
        fn pause(&self) {
            self.0.set(self.0.get() + 1);
        }
    }
    let disk = Memory::with(ALL);
    disk.set("GOODGOOD.sqlite-journal", vec![1; 8]);
    let pace = Count(std::cell::Cell::new(0), 5);
    let words: Vec<_> =
        (0..100).map(|_| read_results(&disk, "GOODGOOD.sqlite", &pace).expect_err("no result")).collect();
    assert_eq!((words[0], words[99], pace.0.get()), (BackupUnknown::Busy, BackupUnknown::TooLarge, 5));
}

#[test]
fn bk_5_a_tree_of_small_pages_reads_as_sqlite_wrote_it() {
    let disk = Memory::with(&["TREE.sqlite"]);
    let rows = read(&disk, "TREE.sqlite", &Free, |database| {
        let table = database.table("rows", ["C", "a", "B", "d"])?;
        let mut rows = Vec::new();
        database.each(&table, |row| {
            rows.push((row.get(1)?, row.get(2)?, row.get(0)?, row.get(3)?));
            Ok(())
        })?;
        let mut last = Vec::new();
        let is_all = database.newest(&table, 700, |row| {
            last.push(row.get(1)?);
            Ok(true)
        })?;
        assert!(is_all);
        last.reverse();
        assert_eq!(last, rows.iter().map(|row| row.0.clone()).collect::<Vec<_>>(), "backwards is the same");
        assert!(!database.newest(&table, 10, |_| Ok(true))?, "there are more");
        Ok(rows)
    });
    let rows = rows.expect("reads").expect("there");
    assert_eq!(rows.len(), 601);
    for (row, n) in rows.iter().zip(1i64..=600) {
        let length = usize::try_from(if n % 97 == 0 { 2000 } else { n % 40 }).expect("a length");
        let power = 7i64.pow(u32::try_from(n % 12).expect("a power"));
        let expected = (Value::Int(n * 3), Value::Text("r".repeat(length)), Value::Int((n - 300) * power), Value::Null);
        assert!(*row == expected, "row {n}");
    }
    assert_eq!(rows[600].3, Value::Text("later".to_owned()));
}

#[test]
fn bk_7_another_version_or_no_table_is_said_and_no_job_is_named() {
    let why = |bytes: Vec<u8>| {
        let disk = Memory::default();
        disk.set("Duplicati-server.sqlite", bytes);
        let found = look_at(&disk, &mut Completed::new());
        assert!(found.installations[0].jobs.is_empty());
        found.installations[0].unreadable
    };
    let good = fixture("Duplicati-server.sqlite");
    let with = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut bytes = good.clone();
        change(&mut bytes);
        why(bytes)
    };
    let rename = |from: &'static [u8], to: &'static [u8]| {
        with(&move |b| {
            let at = b.windows(from.len()).position(|w| w == from).expect("the text");
            b[at..at + to.len()].copy_from_slice(to);
        })
    };
    assert_eq!(rename(b"\"DBPath\"", b"\"DBPeth\""), Some(BackupUnknown::UnsupportedVersion));
    // BK-6, BK-12 (withdrawn): Backup.Name is neither required nor decoded.
    {
        let mut without_name = good.clone();
        let needle = b"AUTOINCREMENT, \"Name\"";
        let at = without_name.windows(needle.len()).position(|w| w == needle).expect("Backup.Name DDL");
        without_name[at..at + needle.len()].copy_from_slice(b"AUTOINCREMENT, \"Neme\"");
        let disk = Memory::default();
        disk.set("Duplicati-server.sqlite", without_name);
        let found = look_at(&disk, &mut Completed::new());
        assert_eq!((found.installations[0].unreadable, found.installations[0].jobs.len()), (None, 5));
    }
    assert_eq!(why(fixture("TREE.sqlite")), Some(BackupUnknown::UnsupportedVersion));
    assert_eq!(with(&|b| b[56..60].copy_from_slice(&[0, 0, 0, 2])), Some(BackupUnknown::UnsupportedVersion));
    assert_eq!(with(&|b| b[18] = 3), Some(BackupUnknown::UnsupportedVersion));
    assert_eq!(with(&|b| b[0] = b'x'), Some(BackupUnknown::Damaged));
    assert_eq!(with(&|b| b.truncate(4096)), Some(BackupUnknown::Damaged));
    assert_eq!(why(Vec::new()), Some(BackupUnknown::Damaged));
}

/// Numbers that look like chance and are the same in each run.
struct Chance(u64);

impl Chance {
    fn below(&mut self, most: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % most as u64).expect("a number")
    }
}

#[test]
fn bk_5_no_file_can_stop_the_agent() {
    let mut chance = Chance(0x9e37_79b9_7f4a_7c15);
    let started = Instant::now();
    let mut words = BTreeMap::new();
    for round in 0..2_000 {
        let disk = Memory::with(ALL);
        {
            let mut disk = disk.0.lock().expect("disk");
            let name = ALL[round % ALL.len()];
            let bytes = disk.files.get_mut(name).expect("the file");
            for _ in 0..=chance.below(4) {
                // Most of them where the numbers are: in the headers and at the beginning of a page.
                let page = if name.starts_with("Dup") || name.starts_with("FAIL") { 4096 } else { 1024 };
                let at = if chance.below(3) == 0 {
                    chance.below(bytes.len())
                } else {
                    (chance.below(bytes.len()) / page * page + chance.below(40)).min(bytes.len() - 1)
                };
                bytes[at] = [0, 1, 0x7f, 0x80, 0xff, 5, 13][chance.below(7)];
            }
            if chance.below(8) == 0 {
                let length = chance.below(bytes.len());
                bytes.truncate(length);
            }
        }
        let (main, log) =
            (disk.0.lock().expect("disk").files.get(ALL[round % ALL.len()]).cloned(), fixture("LOGGED.sqlite-wal"));
        // The same bytes through the entry of the fuzzer, alone and with a log that fits one of them.
        let mut whole = main.unwrap_or_default();
        read_everything(&whole);
        whole.extend(log);
        read_everything(&whole);
        let found = look_at(&disk, &mut Completed::new());
        for why in found.installations.iter().filter_map(|one| one.unreadable) {
            *words.entry(why.as_str()).or_insert(0) += 1;
        }
        for name in ["GOODGOOD.sqlite", "TREE.sqlite"] {
            let _ = read_results(&disk, name, &Free);
        }
    }
    assert!(words.contains_key("damaged"), "{words:?}");
    assert!(started.elapsed() < Duration::from_secs(300), "it took {:?}", started.elapsed());
}

#[test]
fn bk_5_the_files_of_the_tests_go_through_the_entry_of_the_fuzzer() {
    for name in ["TREE.sqlite", "MESSAGES.sqlite", "RESTORES.sqlite"] {
        read_everything(&fixture(name));
    }
    read_everything(b"");
}

#[test]
fn bk_5_a_tree_that_runs_in_a_circle_costs_its_budget_and_no_more() {
    let good = fixture("TREE.sqlite");
    // Every child of every inner page becomes the table's own first page.
    let root = good.chunks(512).position(|page| page[0] == 5).expect("an inner page");
    let own = u32::try_from(root + 1).expect("a number").to_be_bytes();
    let mut bytes = good.clone();
    let cells = usize::from(u16::from_be_bytes([bytes[root * 512 + 3], bytes[root * 512 + 4]]));
    for cell in 0..cells {
        let at = root * 512 + 12 + 2 * cell;
        let place = root * 512 + usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]));
        bytes[place..place + 4].copy_from_slice(&own);
    }
    bytes[root * 512 + 8..root * 512 + 12].copy_from_slice(&own);
    let disk = Memory::default();
    disk.set("TREE.sqlite", bytes);
    let answer = read(&disk, "TREE.sqlite", &Free, |database| {
        let table = database.table("Rows", ["a"])?;
        database.each(&table, |_| Ok(()))
    });
    assert!(matches!(answer, Err(BackupUnknown::Damaged | BackupUnknown::TooLarge)), "{answer:?}");
    assert!(disk.0.lock().expect("disk").reads < 5_000);

    let disk = Memory::with(ALL);
    assert_eq!(read_jobs(&disk, &Over).err(), Some(BackupUnknown::TooLarge), "the time is over");
}

#[test]
fn bk_10_what_was_seen_before_stays_while_a_database_cannot_be_read() {
    let disk = Memory::with(ALL);
    let mut completed = Completed::new();
    let before = look_at(&disk, &mut completed);
    let seen = before.installations[0].jobs[0].last_completed_ms;
    assert!(seen.is_some());
    disk.set("GOODGOOD.sqlite-journal", vec![1; 512]);
    let job = look_at(&disk, &mut completed).installations.remove(0).jobs.remove(0);
    assert_eq!((job.last_run.outcome, job.last_run.reason), (BackupOutcome::Unknown, Some(BackupUnknown::Busy)));
    assert_eq!(job.last_completed_ms, seen);
    // Also when the whole installation could not be read in between.
    disk.set("Duplicati-server.sqlite-journal", vec![1; 512]);
    assert_eq!(look_at(&disk, &mut completed).installations[0].unreadable, Some(BackupUnknown::Busy));
    disk.0.lock().expect("disk").files.remove("Duplicati-server.sqlite-journal");
    assert_eq!(look_at(&disk, &mut completed).installations[0].jobs[0].last_completed_ms, seen);
    // An agent that has just started knows nothing, and says nothing.
    assert_eq!(look_at(&disk, &mut Completed::new()).installations[0].jobs[0].last_completed_ms, None);
}

/// Takes the metadata of all jobs away, as if none had ever run.
fn without_metadata(mut server: Vec<u8>) -> Vec<u8> {
    for name in ["LastBackupStarted", "LastBackupFinished", "LastErrorDate"] {
        while let Some(at) = server.windows(name.len()).position(|window| window == name.as_bytes()) {
            server[at] = b'X';
        }
    }
    server
}

#[test]
fn bk_10_a_job_that_was_made_again_does_not_inherit() {
    let disk = Memory::with(ALL);
    let mut completed = Completed::new();
    assert!(look_at(&disk, &mut completed).installations[0].jobs[0].last_completed_ms.is_some());
    disk.0.lock().expect("disk").files.remove("GOODGOOD.sqlite");
    disk.set("Duplicati-server.sqlite", without_metadata(fixture("Duplicati-server.sqlite")));
    let job = look_at(&disk, &mut completed).installations.remove(0).jobs.remove(0);
    assert_eq!((job.last_run.outcome, job.last_completed_ms), (BackupOutcome::Never, None));
    // Nor does one that has another database, also when that cannot be read.
    let mut completed = Completed::new();
    disk.set("GOODGOOD.sqlite", fixture("GOODGOOD.sqlite"));
    disk.set("Duplicati-server.sqlite", fixture("Duplicati-server.sqlite"));
    look_at(&disk, &mut completed);
    let mut server = fixture("Duplicati-server.sqlite");
    let at = server.windows(8).position(|window| window == b"GOODGOOD").expect("the name");
    server[at..at + 8].copy_from_slice(b"NEWERONE");
    disk.set("Duplicati-server.sqlite", server);
    disk.set("NEWERONE.sqlite", b"rubbish".to_vec());
    let job = look_at(&disk, &mut completed).installations.remove(0).jobs.remove(0);
    assert_eq!((job.last_run.reason, job.last_completed_ms), (Some(BackupUnknown::Damaged), None));
}

#[test]
fn bk_6_two_jobs_with_one_database_are_both_unknown() {
    let disk = Memory::with(ALL);
    let mut server = fixture("Duplicati-server.sqlite");
    let at = server.windows(8).position(|window| window == b"NOTTHERE").expect("the name");
    server[at..at + 8].copy_from_slice(b"goodGOOD");
    disk.set("Duplicati-server.sqlite", server);
    let jobs = look_at(&disk, &mut Completed::new()).installations.remove(0).jobs;
    for job in [&jobs[0], &jobs[3]] {
        assert_eq!((job.last_run.reason, job.last_completed_ms), (Some(BackupUnknown::Shared), None), "{}", job.job_id);
    }
}

#[test]
fn bk_10_a_completed_run_is_never_in_the_future() {
    let disk = Memory::with(ALL);
    let machine = Machine(vec![(BackupPlace::ProgramData, FOLDER.to_owned(), Ok(disk))]);
    // The clock was set back to before everything that the databases have.
    let found = look(&machine, &device(), NOW - 400 * 24 * HOUR, &Free, &mut Completed::new(), &mut |_| ());
    for job in &found.installations[0].jobs {
        assert_ne!(job.last_run.outcome, BackupOutcome::Success);
        assert_eq!((job.last_completed_ms, &job.last_error), (None, &None));
    }
}

#[test]
fn bk_11_an_installation_has_a_number_that_names_nobody() {
    let folders = |device: Id, user: &str| {
        let path = format!(r"C:\Users\{user}\AppData\Local\Duplicati");
        let machine = Machine(vec![(BackupPlace::UserLocal, path, Ok(Memory::with(ALL)))]);
        look(&machine, &device, NOW, &Free, &mut Completed::new(), &mut |_| ()).installations.remove(0).source_id
    };
    let one = folders(device(), "jane");
    assert_eq!(one, folders(device(), "JANE"), "Windows does not tell them apart");
    assert_ne!(one, folders(device(), "john"));
    assert_ne!(one, folders(Id::from_bytes([1; 16]), "jane"), "two PCs cannot be compared");
}

#[test]
fn bk_3_a_folder_that_may_not_be_read_is_named_with_its_reason() {
    let machine = Machine(vec![
        (BackupPlace::ProgramData, FOLDER.to_owned(), Err(BackupUnknown::UntrustedPlace)),
        (BackupPlace::UserLocal, r"C:\Users\a\AppData\Local\Duplicati".to_owned(), Ok(Memory::default())),
    ]);
    let found = look(&machine, &device(), NOW, &Free, &mut Completed::new(), &mut |_| ());
    assert_eq!(found.installations.len(), 1, "a folder without a database is no installation");
    assert_eq!(found.installations[0].unreadable, Some(BackupUnknown::UntrustedPlace));
    let none = look(&Machine(Vec::new()), &device(), NOW, &Free, &mut Completed::new(), &mut |_| ());
    assert_eq!((none.state, none.program_present), (BackupState::NotFound, true));
}

// ---------------------------------------------------------------------------------------------------------
// Through the agent's loop
// ---------------------------------------------------------------------------------------------------------

fn rig(disk: &Memory) -> Loop {
    let mut rig = enrolled(Err(None));
    rig.driver.clock.set_wall_ms(NOW);
    let disk = disk.clone();
    rig.driver.backups = Some(Arc::new(move || {
        Box::new(Machine(vec![(BackupPlace::ProgramData, FOLDER.to_owned(), Ok(disk.clone()))]))
    }));
    rig
}

fn reports(frames: &[Framed<AgentFrame>]) -> Vec<(u64, BackupReport)> {
    let report = |f: &Framed<AgentFrame>| match &f.frame {
        AgentFrame::BackupReport(report) => Some((f.seq, (**report).clone())),
        _ => None,
    };
    frames.iter().filter_map(report).collect()
}

/// A server's side of a connection that keeps every byte.
#[derive(Debug, Default)]
struct Wire(Vec<Vec<u8>>);

impl ChannelSession for Wire {
    fn send_text(&mut self, text: &[u8], _: &dyn RandomSource) -> Result<(), TransportError> {
        self.0.push(text.to_vec());
        Ok(())
    }
    fn recv_timeout(&mut self, _: Duration, _: &dyn RandomSource) -> Result<ChannelEvent, TransportError> {
        Ok(ChannelEvent::Timeout)
    }
    fn send_close(&mut self, _: u16, _: &str, _: &dyn RandomSource) -> Result<(), TransportError> {
        Ok(())
    }
    fn send_ping(&mut self, _: &[u8], _: &dyn RandomSource) -> Result<(), TransportError> {
        Ok(())
    }
}

/// The engine alone, with a clock that the test moves.
struct Desk {
    engine: BackupEngine,
    driver: SimulatedDriver,
    wire: Wire,
    seq: u64,
}

impl Desk {
    fn new(disk: &Memory) -> Self {
        let mut desk = Self { engine: BackupEngine::new(), driver: rig(disk).driver, wire: Wire::default(), seq: 1 };
        desk.engine.on_session_start();
        desk
    }

    fn tick(&mut self, now: u64) {
        let mut ctx = BackupSessionCtx {
            driver: &self.driver,
            session: &mut self.wire,
            limits: &EffectiveLimits::BUILT_IN,
            send_seq: &mut self.seq,
            time_estimator: &ServerTimeEstimator::new(),
            device: &device(),
        };
        self.engine.on_session_tick(&mut ctx, now).expect("the connection is there");
    }

    /// Whether a thread looks and somebody waits for it.
    fn is_looking(&self, now: u64) -> bool {
        self.engine.next_wake_mono_ms(now) == now + 500
    }

    /// Lets the clock stand until the thread has answered.
    fn settle(&mut self, now: u64) {
        let end = Instant::now() + Duration::from_secs(60);
        self.tick(now);
        while self.is_looking(now) {
            assert!(Instant::now() < end, "the thread never answered");
            std::thread::sleep(Duration::from_millis(1));
            self.tick(now);
        }
    }

    /// The reports that left since the last time.
    fn sent(&mut self) -> Vec<(u64, BackupReport)> {
        let frames = std::mem::take(&mut self.wire.0);
        let read = |bytes: Vec<u8>| decode_agent_frame(&bytes, &EffectiveLimits::BUILT_IN).expect("a valid frame");
        reports(&frames.into_iter().map(read).collect::<Vec<_>>())
    }

    fn answer(&mut self, report: &BackupReport, status: BackupAckStatus, reason: Option<BackupRejectReason>) {
        self.engine.on_report_ack(&BackupReportAck { report_id: report.report_id.clone(), status, reason });
    }
}

#[test]
fn bk_17_a_change_is_reported_at_once_and_silence_after_an_hour() {
    let disk = Memory::with(ALL);
    let mut desk = Desk::new(&disk);
    desk.settle(1_000);
    let first = desk.sent();
    assert_eq!(first.len(), 1);
    let (_, report) = &first[0];
    assert_eq!((report.sequence, report.device_now_ms, report.installations[0].jobs.len()), (1, NOW, 5));
    desk.answer(report, BackupAckStatus::Accepted, None);

    let mut now = 1_000;
    for _ in 0..11 {
        assert_eq!(desk.engine.next_wake_mono_ms(now), now + LOOK_EVERY_MS);
        now += LOOK_EVERY_MS;
        desk.settle(now);
        assert!(desk.sent().is_empty(), "nothing changed");
    }
    now += LOOK_EVERY_MS;
    assert_eq!(now, 1_000 + REPORT_EVERY_MS);
    desk.settle(now);
    let again = desk.sent();
    assert_eq!((again.len(), again[0].1.sequence), (1, 2), "the server hears once in an hour that all is as it was");
    desk.answer(&again[0].1, BackupAckStatus::Accepted, None);

    disk.set("GOODGOOD.sqlite", b"rubbish".to_vec());
    desk.settle(now + LOOK_EVERY_MS - 1);
    assert!(desk.sent().is_empty());
    desk.settle(now + LOOK_EVERY_MS);
    let changed = desk.sent();
    assert_eq!(changed[0].1.installations[0].jobs[0].last_run.reason, Some(BackupUnknown::Damaged));
}

#[test]
fn pr_262_a_report_is_sent_until_it_is_answered_and_a_newer_one_takes_its_place() {
    let disk = Memory::with(ALL);
    let mut desk = Desk::new(&disk);
    desk.settle(0);
    let first = desk.sent().remove(0).1;
    desk.tick(ACK_TIMEOUT_MS - 1);
    assert!(desk.sent().is_empty());
    desk.tick(ACK_TIMEOUT_MS);
    assert_eq!(desk.sent().remove(0).1, first, "the same one");
    disk.set("GOODGOOD.sqlite", Vec::new());
    desk.settle(LOOK_EVERY_MS);
    let second = desk.sent().pop().expect("a report").1;
    assert_ne!(second.report_id, first.report_id);
    desk.answer(&first, BackupAckStatus::Accepted, None);
    desk.tick(LOOK_EVERY_MS + ACK_TIMEOUT_MS);
    assert_eq!(desk.sent().remove(0).1, second, "an answer to the old one says nothing about the new one");
    desk.answer(&second, BackupAckStatus::Duplicate, None);
    desk.tick(LOOK_EVERY_MS + 3 * ACK_TIMEOUT_MS);
    assert!(desk.sent().is_empty());

    // An archived tenant: silence until the next connection.
    let mut desk = Desk::new(&disk);
    desk.settle(0);
    let report = desk.sent().remove(0).1;
    desk.answer(&report, BackupAckStatus::Rejected, Some(BackupRejectReason::ArchivedTenant));
    disk.set("GOODGOOD.sqlite", fixture("GOODGOOD.sqlite"));
    desk.settle(LOOK_EVERY_MS);
    assert!(desk.sent().is_empty());
    desk.engine.on_session_start();
    desk.settle(LOOK_EVERY_MS + 1);
    assert_eq!(desk.sent().len(), 1);

    // An error that names the frame. One that names another frame changes nothing.
    let mut desk = Desk::new(&disk);
    desk.settle(0);
    let (seq, _) = desk.sent().remove(0);
    desk.engine.on_server_error(ErrorFrame::INVALID, Some(seq + 1));
    desk.tick(ACK_TIMEOUT_MS);
    let (seq, _) = desk.sent().remove(0);
    desk.engine.on_server_error(ErrorFrame::INVALID, Some(seq));
    desk.tick(3 * ACK_TIMEOUT_MS);
    assert!(desk.sent().is_empty(), "it would be refused each time");
}

/// A folder that does not open before the test lets it, as one whose file a user holds.
struct Held(Memory, Arc<Mutex<Receiver<()>>>, Arc<AtomicU32>);

impl Folder for Held {
    fn open(&self, name: &str) -> Result<Option<Box<dyn ReadAt>>, BackupUnknown> {
        if name == "Duplicati-server.sqlite" {
            self.2.fetch_add(1, Ordering::SeqCst);
            let _ = self.1.lock().expect("the test").recv();
        }
        self.0.open(name)
    }
}

struct HeldMachine(Memory, Arc<Mutex<Receiver<()>>>, Arc<AtomicU32>);

impl BackupMachine for HeldMachine {
    fn program_present(&self) -> bool {
        true
    }
    fn folders(&self) -> (Vec<FoundFolder>, bool) {
        let folder = Held(self.0.clone(), Arc::clone(&self.1), Arc::clone(&self.2));
        let place = BackupPlace::UserLocal;
        (vec![FoundFolder { place, path: FOLDER.to_owned(), folder: Ok(Box::new(folder)) }], false)
    }
}

#[test]
fn bk_16_a_file_that_does_not_open_stops_nothing_and_is_said() {
    let disk = Memory::with(ALL);
    let mut desk = Desk::new(&disk);
    let (lets_go, waits) = channel();
    let (waits, opened) = (Arc::new(Mutex::new(waits)), Arc::new(AtomicU32::new(0)));
    let begun = Arc::clone(&opened);
    desk.driver.backups =
        Some(Arc::new(move || Box::new(HeldMachine(disk.clone(), Arc::clone(&waits), Arc::clone(&opened)))));
    desk.tick(0);
    let end = Instant::now() + Duration::from_secs(60);
    while begun.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < end, "the thread never began");
        std::thread::sleep(Duration::from_millis(1));
    }
    desk.tick(PATIENCE_MS - 1);
    assert!(desk.sent().is_empty());
    desk.tick(PATIENCE_MS);
    let (_, report) = desk.sent().remove(0);
    assert_eq!((report.state, report.installations.len()), (BackupState::Unavailable, 0));
    desk.answer(&report, BackupAckStatus::Accepted, None);
    // Said again every hour, and with no other thread.
    for turn in 1..12 {
        desk.tick(PATIENCE_MS + turn * LOOK_EVERY_MS);
        assert!(desk.sent().is_empty());
    }
    desk.tick(PATIENCE_MS + REPORT_EVERY_MS);
    let (_, report) = desk.sent().remove(0);
    assert_eq!((report.state, begun.load(Ordering::SeqCst)), (BackupState::Unavailable, 1));
    desk.answer(&report, BackupAckStatus::Accepted, None);
    // The server of the next connection hears it too.
    desk.engine.on_session_start();
    desk.tick(PATIENCE_MS + 20 * LOOK_EVERY_MS + 1);
    let (_, report) = desk.sent().remove(0);
    assert_eq!(report.state, BackupState::Unavailable);
    desk.answer(&report, BackupAckStatus::Accepted, None);
    // It answers after all. What it saw is old, so the PC is looked at once more.
    let now = PATIENCE_MS + 21 * LOOK_EVERY_MS;
    drop(lets_go);
    let end = Instant::now() + Duration::from_secs(60);
    let found = loop {
        assert!(Instant::now() < end, "the second look never came");
        desk.tick(now);
        if let Some((_, report)) = desk.sent().pop() {
            break report;
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    // A look opens the file at its beginning and once more at its end.
    assert_eq!((found.state, begun.load(Ordering::SeqCst)), (BackupState::Found, 4));
}

/// A connection that ends again and again before a look does must not keep the PC silent.
#[test]
fn bk_16_a_look_may_outlast_a_connection() {
    let mut desk = Desk::new(&Memory::with(ALL));
    desk.tick(0);
    let end = Instant::now() + Duration::from_secs(60);
    let mut now = 0;
    let report = loop {
        assert!(Instant::now() < end, "no report came");
        now += 1;
        desk.driver.clock.set_wall_ms(NOW + now);
        desk.engine.on_session_start();
        desk.tick(now);
        if let Some((_, report)) = desk.sent().pop() {
            break report;
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(report.device_now_ms, NOW, "with the clocks of its own beginning");
}

#[test]
fn bk_16_what_was_seen_for_one_identity_is_not_told_as_another() {
    let mut desk = Desk::new(&Memory::with(ALL));
    desk.tick(0);
    desk.engine.reset();
    desk.engine.on_session_start();
    let end = Instant::now() + Duration::from_secs(60);
    let report = loop {
        assert!(Instant::now() < end, "no report came");
        desk.tick(1);
        if let Some((_, report)) = desk.sent().pop() {
            break report;
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(report.sequence, 1, "it is the first of the new one, from a look of its own");
}

/// Two folders, of which the second never answers.
struct Half(HeldMachine, Memory);

impl BackupMachine for Half {
    fn program_present(&self) -> bool {
        true
    }
    fn folders(&self) -> (Vec<FoundFolder>, bool) {
        let (mut folders, incomplete) = self.0.folders();
        let (place, path) = (BackupPlace::ProgramData, "D:\\Duplicati".to_owned());
        folders.push(FoundFolder { place, path, folder: Ok(Box::new(self.1.clone())) });
        (folders, incomplete)
    }
}

#[test]
fn bk_16_what_was_read_before_a_user_held_it_up_is_not_lost() {
    let mut desk = Desk::new(&Memory::default());
    let (lets_go, waits) = channel::<()>();
    let (waits, opened) = (Arc::new(Mutex::new(waits)), Arc::new(AtomicU32::new(0)));
    let begun = Arc::clone(&opened);
    desk.driver.backups = Some(Arc::new(move || {
        let held = HeldMachine(Memory::with(ALL), Arc::clone(&waits), Arc::clone(&opened));
        Box::new(Half(held, Memory::with(ALL)))
    }));
    desk.tick(0);
    let end = Instant::now() + Duration::from_secs(60);
    while begun.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < end, "the thread never came to the second folder");
        std::thread::sleep(Duration::from_millis(1));
    }
    desk.driver.clock.set_wall_ms(NOW + PATIENCE_MS);
    desk.tick(PATIENCE_MS);
    let (_, report) = desk.sent().remove(0);
    assert_eq!((report.state, report.incomplete, report.installations.len()), (BackupState::Found, true, 1));
    assert_eq!(report.installations[0].place, BackupPlace::ProgramData, "the machine's own comes first");
    assert_eq!(report.installations[0].jobs.len(), 5);
    assert_eq!(report.device_now_ms, NOW, "the clock at the beginning of the look");
    desk.answer(&report, BackupAckStatus::Accepted, None);
    // Said again, it would look new while its clock stands still. So from now on nothing is known.
    for hour in 1..=48 {
        desk.driver.clock.set_wall_ms(NOW + PATIENCE_MS + hour * HOUR);
        desk.tick(PATIENCE_MS + hour * HOUR);
        let (_, report) = desk.sent().remove(0);
        assert_eq!((report.state, report.installations.len()), (BackupState::Unavailable, 0));
        assert_eq!(report.device_now_ms, NOW + PATIENCE_MS + hour * HOUR);
        desk.answer(&report, BackupAckStatus::Accepted, None);
    }
    // And what the thread says after two days is of two days ago. The next look counts.
    drop(lets_go);
    let now = PATIENCE_MS + 49 * HOUR;
    desk.driver.clock.set_wall_ms(NOW + now);
    let end = Instant::now() + Duration::from_secs(60);
    let mut seen = Vec::new();
    while !seen.contains(&BackupState::Found) {
        assert!(Instant::now() < end, "the second look never came");
        desk.tick(now);
        for (_, report) in desk.sent() {
            assert_eq!(report.device_now_ms, NOW + now, "{:?}", report.state);
            seen.push(report.state);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The PC was offline for ten hours after a look. What that look found is not told as new.
#[test]
fn bk_16_a_look_from_long_before_the_connection_is_not_told() {
    let disk = Memory::with(ALL);
    let mut desk = Desk::new(&disk);
    desk.tick(0);
    std::thread::sleep(Duration::from_millis(100));
    disk.set("Duplicati-server.sqlite", b"rubbish".to_vec());
    desk.driver.clock.set_wall_ms(NOW + 10 * HOUR);
    desk.engine.on_session_start();
    let end = Instant::now() + Duration::from_secs(60);
    let report = loop {
        assert!(Instant::now() < end, "no report came");
        desk.tick(10 * HOUR);
        if let Some((_, report)) = desk.sent().pop() {
            break report;
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(report.installations[0].unreadable, Some(BackupUnknown::Damaged));
    assert_eq!(report.device_now_ms, NOW + 10 * HOUR);
}

/// Connects again and again until `wanted` is in what the agent sent, and answers every byte of it.
fn connected(rig: &mut Loop, features: &[&str], wanted: impl Fn(&[Framed<AgentFrame>]) -> bool) -> Vec<Vec<u8>> {
    let end = Instant::now() + Duration::from_secs(60);
    let mut bytes = Vec::new();
    loop {
        assert!(Instant::now() < end, "it never came");
        let frames = rig.connect(features, vec![wait(1), wait(1), wait(1)]);
        bytes.extend(frames.iter().map(|frame| frame.encode(&EffectiveLimits::BUILT_IN).expect("again")));
        if wanted(&frames) {
            return bytes;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn bk_11_no_secret_of_the_databases_is_in_a_frame_or_in_the_log() {
    let disk = Memory::with(ALL);
    let every: String = ALL.iter().map(|name| String::from_utf8_lossy(&fixture(name)).to_lowercase()).collect();
    for secret in SECRETS {
        assert!(
            every.contains(secret) || disk.0.lock().is_ok_and(|d| d.files.keys().any(|k| k.contains(secret))),
            "`{secret}` has to be there to be found"
        );
    }
    let mut rig = rig(&disk);
    let frames = connected(&mut rig, &[BACKUP_FEATURE], |frames| !reports(frames).is_empty());
    // Everything goes wrong once too, so that the errors are looked through as well.
    for name in ALL {
        let mut bytes = fixture(name);
        let length = bytes.len();
        bytes.truncate(length / 2 + 11);
        disk.set(name, bytes);
        connected(&mut rig, &[BACKUP_FEATURE], |frames| !reports(frames).is_empty());
        disk.set(name, fixture(name));
    }
    let more = connected(&mut rig, &[BACKUP_FEATURE], |frames| !reports(frames).is_empty());
    assert!(!frames.is_empty() && !more.is_empty());
    for bytes in frames.iter().chain(&more) {
        let text = String::from_utf8(bytes.clone()).expect("UTF-8");
        has_no_secret(&text);
        // Also not in another dress: a base64 or hexadecimal form of what is in the files.
        for secret in ["zebra-hunter2", "zebra-passphrase-correct-horse", "K00zebraApplicationKey"] {
            assert!(!text.contains(&hex_encode(secret.as_bytes())) && !text.contains(&b64_encode(secret.as_bytes())));
        }
    }
    has_no_secret(&format!("{:?}", rig.driver.log.events()));
    has_no_secret(&format!("{:?}", rig.agent.backup_engine()));
}

#[test]
fn bk_6_last_error_message_edge_cases_and_job_id_bounds() {
    fn varint(mut v: u64, out: &mut Vec<u8>) {
        let mut buf = [0u8; 9];
        let mut n = 0;
        buf[0] = (v & 0x7f) as u8;
        v >>= 7;
        n += 1;
        while v > 0 {
            buf[n] = ((v & 0x7f) as u8) | 0x80;
            v >>= 7;
            n += 1;
        }
        for i in (0..n).rev() {
            out.push(buf[i]);
        }
    }

    enum CellVal<'a> {
        Null,
        Int(i64),
        Text(&'a str),
    }

    fn record(cols: &[CellVal<'_>]) -> Vec<u8> {
        let mut header_types = Vec::new();
        let mut body = Vec::new();
        for col in cols {
            match col {
                CellVal::Null => varint(0, &mut header_types),
                CellVal::Int(v) => {
                    varint(6, &mut header_types);
                    body.extend_from_slice(&v.to_be_bytes());
                }
                CellVal::Text(s) => {
                    varint((s.len() as u64) * 2 + 13, &mut header_types);
                    body.extend_from_slice(s.as_bytes());
                }
            }
        }
        let mut header_len = header_types.len() as u64 + 1;
        if header_len >= 128 {
            header_len += 1;
        }
        let mut out = Vec::new();
        varint(header_len, &mut out);
        out.extend_from_slice(&header_types);
        out.extend_from_slice(&body);
        out
    }

    fn leaf_page(offset: usize, rows: &[(i64, Vec<u8>)]) -> Vec<u8> {
        const PAGE: usize = 4096;
        let mut page = vec![0u8; PAGE];
        let mut cursor = PAGE;
        let mut ptrs = Vec::new();
        for (rowid, payload) in rows {
            let mut cell = Vec::new();
            varint(payload.len() as u64, &mut cell);
            varint(*rowid as u64, &mut cell);
            cell.extend_from_slice(payload);
            cursor -= cell.len();
            page[cursor..cursor + cell.len()].copy_from_slice(&cell);
            ptrs.push(cursor as u16);
        }
        page[offset] = 0x0d;
        page[offset + 3..offset + 5].copy_from_slice(&(ptrs.len() as u16).to_be_bytes());
        page[offset + 5..offset + 7].copy_from_slice(&(cursor as u16).to_be_bytes());
        for (i, ptr) in ptrs.iter().enumerate() {
            let at = offset + 8 + i * 2;
            page[at..at + 2].copy_from_slice(&ptr.to_be_bytes());
        }
        page
    }

    fn build_server_db(backups: &[(i64, &str)], metadata: &[(i64, &str, CellVal<'_>)]) -> Vec<u8> {
        let master_rows = vec![
            (
                1,
                record(&[
                    CellVal::Text("table"),
                    CellVal::Text("Version"),
                    CellVal::Text("Version"),
                    CellVal::Int(2),
                    CellVal::Text(r#"CREATE TABLE "Version" ("Version" INTEGER NOT NULL)"#),
                ]),
            ),
            (
                2,
                record(&[
                    CellVal::Text("table"),
                    CellVal::Text("Backup"),
                    CellVal::Text("Backup"),
                    CellVal::Int(3),
                    CellVal::Text(r#"CREATE TABLE "Backup" ("ID" INTEGER PRIMARY KEY, "DBPath" TEXT NOT NULL)"#),
                ]),
            ),
            (
                3,
                record(&[
                    CellVal::Text("table"),
                    CellVal::Text("Metadata"),
                    CellVal::Text("Metadata"),
                    CellVal::Int(4),
                    CellVal::Text(
                        r#"CREATE TABLE "Metadata" ("BackupID" INTEGER NOT NULL, "Name" TEXT NOT NULL, "Value" TEXT)"#,
                    ),
                ]),
            ),
        ];
        let mut page1 = leaf_page(100, &master_rows);
        page1[..16].copy_from_slice(b"SQLite format 3\0");
        page1[16..18].copy_from_slice(&4096u16.to_be_bytes());
        page1[18] = 1;
        page1[19] = 1;
        page1[21] = 64;
        page1[22] = 32;
        page1[23] = 32;
        page1[24..28].copy_from_slice(&1u32.to_be_bytes());
        page1[28..32].copy_from_slice(&4u32.to_be_bytes());
        page1[44..48].copy_from_slice(&4u32.to_be_bytes());
        page1[56..60].copy_from_slice(&1u32.to_be_bytes());

        let page2 = leaf_page(0, &[(1, record(&[CellVal::Int(12)]))]);
        let backup_rows: Vec<_> =
            backups.iter().map(|(id, db)| (*id, record(&[CellVal::Null, CellVal::Text(db)]))).collect();
        let page3 = leaf_page(0, &backup_rows);
        let meta_rows: Vec<_> = metadata
            .iter()
            .enumerate()
            .map(|(i, (bid, name, val))| {
                (
                    (i + 1) as i64,
                    record(&[
                        CellVal::Int(*bid),
                        CellVal::Text(name),
                        match val {
                            CellVal::Null => CellVal::Null,
                            CellVal::Int(n) => CellVal::Int(*n),
                            CellVal::Text(s) => CellVal::Text(s),
                        },
                    ]),
                )
            })
            .collect();
        let page4 = leaf_page(0, &meta_rows);
        [page1, page2, page3, page4].concat()
    }

    // 1. Backup.ID == 2^53 - 1 succeeds; Backup.ID == 2^53 maps to Damaged rather than failing BackupReport::validate.
    let disk = Memory::default();
    let max_valid_id = (1i64 << 53) - 1;
    disk.set("Duplicati-server.sqlite", build_server_db(&[(max_valid_id, "A.sqlite")], &[]));
    let jobs = read_jobs(&disk, &Free).expect("reads").expect("jobs").jobs;
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].id, max_valid_id as u64);

    let disk = Memory::default();
    disk.set("Duplicati-server.sqlite", build_server_db(&[(1i64 << 53, "A.sqlite")], &[]));
    assert_eq!(read_jobs(&disk, &Free).err(), Some(BackupUnknown::Damaged));
    let found = look_at(&disk, &mut Completed::new());
    assert_eq!(found.installations[0].unreadable, Some(BackupUnknown::Damaged));

    // 2. Non-text LastErrorMessage maps to Damaged (BK-6).
    let disk = Memory::default();
    disk.set(
        "Duplicati-server.sqlite",
        build_server_db(&[(1, "A.sqlite")], &[(1, "LastErrorMessage", CellVal::Int(42))]),
    );
    assert_eq!(read_jobs(&disk, &Free).err(), Some(BackupUnknown::Damaged));

    // 3. Last-row-wins and NULL/empty resets earlier category to Other (BK-6).
    let disk = Memory::default();
    disk.set(
        "Duplicati-server.sqlite",
        build_server_db(
            &[(1, "A.sqlite"), (2, "B.sqlite"), (3, "C.sqlite")],
            &[
                (1, "LastErrorMessage", CellVal::Text("No space left on device")),
                (1, "LastErrorMessage", CellVal::Text("TLS certificate expired")),
                (2, "LastErrorMessage", CellVal::Text("No space left on device")),
                (2, "LastErrorMessage", CellVal::Null),
                (3, "LastErrorMessage", CellVal::Text("No space left on device")),
                (3, "LastErrorMessage", CellVal::Text("")),
            ],
        ),
    );
    let jobs = read_jobs(&disk, &Free).expect("reads").expect("jobs").jobs;
    assert_eq!(jobs[0].error_category, Some(BackupErrorCategory::Network));
    assert_eq!(jobs[1].error_category, Some(BackupErrorCategory::Other));
    assert_eq!(jobs[2].error_category, Some(BackupErrorCategory::Other));
}

#[test]
fn bk_11_bk_13_ordinary_word_secrets_in_job_name_and_error_never_leave_pc() {
    let disk = Memory::with(ALL);
    // Replace job 1's Backup.Name ("Office to B2", 12 bytes) and LastErrorMessage ("The operation has timed out",
    // 27 bytes) with synthetic secrets made exclusively of ordinary English words (`D-19`, `Q-247`).
    let mut server = fixture("Duplicati-server.sqlite");
    let name_at = server.windows(12).position(|w| w == b"Office to B2").expect("job 1 name");
    server[name_at..name_at + 12].copy_from_slice(b"backup token");
    let err_at = server.windows(27).position(|w| w == b"The operation has timed out").expect("job 1 error");
    server[err_at..err_at + 27].copy_from_slice(b"correct horse battery pack!");
    disk.set("Duplicati-server.sqlite", server);

    let mut rig = rig(&disk);
    let frames = connected(&mut rig, &[BACKUP_FEATURE], |frames| !reports(frames).is_empty());
    assert!(!frames.is_empty());
    let mut saw_report = false;
    for bytes in &frames {
        let text = String::from_utf8(bytes.clone()).expect("UTF-8");
        has_no_secret(&text);
        for forbidden in ["backup token", "correct", "horse", "battery", "pack", "Office to B2", "Server nightly"] {
            assert!(!text.contains(forbidden), "`{forbidden}` leaked into wire frame: {text}");
        }
        if let Ok(Framed { frame: AgentFrame::BackupReport(report), .. }) =
            decode_agent_frame(bytes, &EffectiveLimits::BUILT_IN)
        {
            saw_report = true;
            for removed_key in ["\"name\"", "\"name_withheld\"", "\"text\""] {
                assert!(!text.contains(removed_key), "removed key `{removed_key}` in backup.report: {text}");
            }
            let job1 = report.installations[0].jobs.iter().find(|j| j.job_id == 1).expect("job 1 present");
            assert_eq!(job1.last_error.as_ref().map(|e| e.category), Some(BackupErrorCategory::Other));
        }
    }
    assert!(saw_report, "expected a backup.report frame");
    let logs = format!("{:?}", rig.driver.log.events());
    let debug = format!("{:?}", rig.agent.backup_engine());
    for surface in [&logs, &debug] {
        for forbidden in ["backup token", "correct", "horse", "battery", "Office to B2"] {
            assert!(!surface.contains(forbidden), "`{forbidden}` leaked into log/debug: {surface}");
        }
    }
}

#[test]
fn pr_260_a_new_agent_beside_an_old_or_v1_server_opens_no_file_and_sends_nothing() {
    for server_features in [&["patch.v1", "remote-access.v1"][..], &["backup.v1", "patch.v1"][..]] {
        let disk = Memory::with(ALL);
        let mut rig = rig(&disk);
        let ack = BackupReportAck { report_id: device(), status: BackupAckStatus::Accepted, reason: None };
        let unasked = Framed { seq: 1, re: Some(1), frame: ServerFrame::BackupReportAck(ack) };
        let unasked = ScriptedRecv::Text(unasked.encode(&EffectiveLimits::BUILT_IN).expect("a valid answer"));
        let sent = rig.connect(server_features, vec![wait(LOOK_EVERY_MS), unasked, wait(1)]);
        assert!(reports(&sent).is_empty(), "no report sent for server features {server_features:?}");
        let refused =
            |f: &Framed<AgentFrame>| matches!(&f.frame, AgentFrame::Error(e) if e.code == ErrorFrame::NOT_ALLOWED);
        assert!(sent.iter().any(refused), "an answer of a feature that is not in force is refused");
        assert_eq!(disk.0.lock().expect("disk").reads, 0, "no Duplicati file opened for {server_features:?}");
        connected(&mut rig, &[BACKUP_FEATURE], |frames| !reports(frames).is_empty());
    }
}

#[test]
fn pr_260_a_system_where_nobody_looks_reports_nothing() {
    let mut rig = enrolled(Err(None));
    let sent = rig.connect(&[BACKUP_FEATURE], vec![wait(LOOK_EVERY_MS), wait(1)]);
    assert!(reports(&sent).is_empty());
    let mut desk = Desk::new(&Memory::default());
    desk.driver.backups = None;
    desk.tick(7);
    assert_eq!(desk.engine.next_wake_mono_ms(7), 7 + LOOK_EVERY_MS, "and the loop does not spin for it");
}

#[test]
fn p01_01_bk_16_stalled_second_look_after_healthy_report_emits_at_ten_minutes() {
    // 1. Healthy report at t = 0, then 2nd look at t = 5 min stalls with no partial data:
    //    silent at 15m - 1ms, emits Unavailable at exact 15m with fresh clocks, repeats hourly (75m, 135m),
    //    and discards late answer when unblocked.
    {
        let disk = Memory::with(ALL);
        let mut desk = Desk::new(&disk);
        desk.driver.clock.set_wall_ms(NOW);
        desk.settle(0);
        let (_, healthy) = desk.sent().remove(0);
        assert_eq!(healthy.state, BackupState::Found);
        desk.answer(&healthy, BackupAckStatus::Accepted, None);

        let (lets_go, waits) = channel();
        let (waits, opened) = (Arc::new(Mutex::new(waits)), Arc::new(AtomicU32::new(0)));
        let begun = Arc::clone(&opened);
        let held_disk = disk.clone();
        desk.driver.backups =
            Some(Arc::new(move || Box::new(HeldMachine(held_disk.clone(), Arc::clone(&waits), Arc::clone(&opened)))));

        // Second look starts at t = 5m and hangs.
        let t_start = LOOK_EVERY_MS;
        desk.driver.clock.set_wall_ms(NOW + t_start);
        desk.tick(t_start);
        let deadline = Instant::now() + Duration::from_secs(60);
        while begun.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline, "held second look never started");
            std::thread::sleep(Duration::from_millis(1));
        }

        // 15m - 1ms: still silent.
        let t_stall = t_start + PATIENCE_MS;
        desk.driver.clock.set_wall_ms(NOW + t_stall - 1);
        desk.tick(t_stall - 1);
        assert!(desk.sent().is_empty(), "must remain silent before PATIENCE_MS");

        // Exact 15m: must emit Unavailable immediately with fresh Moment::now clocks.
        desk.driver.clock.set_wall_ms(NOW + t_stall);
        desk.tick(t_stall);
        let sent = desk.sent();
        assert_eq!(sent.len(), 1, "expected Unavailable at exact 10-minute stall boundary");
        let (_, unavail) = &sent[0];
        assert_eq!(
            (unavail.state, unavail.incomplete, unavail.installations.len()),
            (BackupState::Unavailable, false, 0)
        );
        assert_eq!(unavail.device_now_ms, NOW + t_stall, "Unavailable carries fresh clocks");
        desk.answer(unavail, BackupAckStatus::Accepted, None);

        // Silent until +60 min (75m), then repeats hourly at 75m and 135m.
        desk.driver.clock.set_wall_ms(NOW + t_stall + REPORT_EVERY_MS - 1);
        desk.tick(t_stall + REPORT_EVERY_MS - 1);
        assert!(desk.sent().is_empty(), "no premature repeat before +60m");

        for hour in [1_u64, 2_u64] {
            let t_hr = t_stall + hour * REPORT_EVERY_MS;
            desk.driver.clock.set_wall_ms(NOW + t_hr);
            desk.tick(t_hr);
            let sent = desk.sent();
            assert_eq!(sent.len(), 1, "expected hourly Unavailable at hour {hour}");
            assert_eq!(sent[0].1.state, BackupState::Unavailable);
            assert_eq!(sent[0].1.device_now_ms, NOW + t_hr);
            desk.answer(&sent[0].1, BackupAckStatus::Accepted, None);
        }

        // Release held reader: late answer is discarded, fresh look starts and reports Found with fresh clocks.
        let t_unblock = t_stall + 2 * REPORT_EVERY_MS + LOOK_EVERY_MS;
        desk.driver.clock.set_wall_ms(NOW + t_unblock);
        drop(lets_go);
        let deadline = Instant::now() + Duration::from_secs(60);
        let recovered = loop {
            assert!(Instant::now() < deadline, "fresh recovery look never completed");
            desk.tick(t_unblock);
            if let Some((_, report)) = desk.sent().pop() {
                break report;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        assert_eq!(recovered.state, BackupState::Found);
        assert_eq!(recovered.device_now_ms, NOW + t_unblock);
    }

    // 2. Partial data on stalled 2nd look after healthy report: emits incomplete at 15m (looking.moment),
    //    then Unavailable at 75m (fresh clocks).
    {
        let disk = Memory::with(ALL);
        let mut desk = Desk::new(&disk);
        desk.driver.clock.set_wall_ms(NOW);
        desk.settle(0);
        let (_, healthy) = desk.sent().remove(0);
        desk.answer(&healthy, BackupAckStatus::Accepted, None);

        let (_lets_go, waits) = channel();
        let (waits, opened) = (Arc::new(Mutex::new(waits)), Arc::new(AtomicU32::new(0)));
        let begun = Arc::clone(&opened);
        desk.driver.backups = Some(Arc::new(move || {
            let held = HeldMachine(Memory::with(ALL), Arc::clone(&waits), Arc::clone(&opened));
            Box::new(Half(held, Memory::with(ALL)))
        }));

        let t_start = LOOK_EVERY_MS;
        desk.driver.clock.set_wall_ms(NOW + t_start);
        desk.tick(t_start);
        let deadline = Instant::now() + Duration::from_secs(60);
        while begun.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline, "half-stalled look never reached second folder");
            std::thread::sleep(Duration::from_millis(1));
        }

        let t_stall = t_start + PATIENCE_MS;
        desk.driver.clock.set_wall_ms(NOW + t_stall);
        desk.tick(t_stall);
        let (_, partial) = desk.sent().remove(0);
        assert_eq!((partial.state, partial.incomplete, partial.installations.len()), (BackupState::Found, true, 1));
        assert_eq!(partial.device_now_ms, NOW + t_start, "incomplete report carries beginning-of-look clocks");
        desk.answer(&partial, BackupAckStatus::Accepted, None);

        let t_next_hr = t_stall + REPORT_EVERY_MS;
        desk.driver.clock.set_wall_ms(NOW + t_next_hr);
        desk.tick(t_next_hr);
        let (_, unavail) = desk.sent().remove(0);
        assert_eq!((unavail.state, unavail.installations.len()), (BackupState::Unavailable, 0));
        assert_eq!(unavail.device_now_ms, NOW + t_next_hr);
    }

    // 3. Already-unavailable suppression within the hour: a second stalled look before +60m does not emit early.
    {
        let disk = Memory::with(ALL);
        let mut desk = Desk::new(&disk);
        let (lets_go_1, waits_1) = channel::<()>();
        let (_lets_go_2, waits_2) = channel::<()>();
        let call = Arc::new(AtomicU32::new(0));
        let opened_1 = Arc::new(AtomicU32::new(0));
        let opened_2 = Arc::new(AtomicU32::new(0));
        let waits_1 = Arc::new(Mutex::new(waits_1));
        let waits_2 = Arc::new(Mutex::new(waits_2));
        let b1 = Arc::clone(&opened_1);
        let b2 = Arc::clone(&opened_2);
        desk.driver.backups = Some(Arc::new(move || {
            if call.fetch_add(1, Ordering::SeqCst) == 0 {
                Box::new(HeldMachine(disk.clone(), Arc::clone(&waits_1), Arc::clone(&opened_1)))
            } else {
                Box::new(HeldMachine(disk.clone(), Arc::clone(&waits_2), Arc::clone(&opened_2)))
            }
        }));

        // First look stalls -> Unavailable at t = 10m.
        desk.tick(0);
        let deadline = Instant::now() + Duration::from_secs(60);
        while b1.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        desk.tick(PATIENCE_MS);
        let (_, first_unavail) = desk.sent().remove(0);
        assert_eq!(first_unavail.state, BackupState::Unavailable);
        desk.answer(&first_unavail, BackupAckStatus::Accepted, None);

        // First look unblocks at t = 15m (late answer discarded) and second look starts and stalls.
        drop(lets_go_1);
        let t_second = PATIENCE_MS + LOOK_EVERY_MS;
        let deadline = Instant::now() + Duration::from_secs(60);
        while b2.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline, "second stalled look never started");
            desk.tick(t_second);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(desk.sent().is_empty());

        // Second look hits 10 min at t = 25m (only 15m after first Unavailable): suppressed!
        desk.tick(t_second + PATIENCE_MS);
        assert!(desk.sent().is_empty(), "must suppress duplicate Unavailable within the hour");

        // At t = 70m (10m + 60m): emits hourly Unavailable.
        desk.tick(PATIENCE_MS + REPORT_EVERY_MS);
        let sent = desk.sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].1.state, BackupState::Unavailable);
    }
}
