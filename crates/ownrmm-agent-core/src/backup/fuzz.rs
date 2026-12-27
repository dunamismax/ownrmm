//! One entry for everything that reads a file of another program (`docs/spec/backup-monitoring.md`, `BK-5`). The fuzzer
//! calls it, and so does a test on every `cargo test`. The agent does not.

use std::cell::Cell;
use std::io;
use std::rc::Rc;
use std::sync::Arc;

use ownrmm_proto::backup::{BackupOutcome, BackupPlace, BackupReport, BackupUnknown};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::InventoryTimeSource;

use super::duplicati::{read_jobs, read_results};
use super::sqlite::{Folder, Pace, ReadAt, checksum, read};
use super::{BackupMachine, Completed, FoundFolder, Paces, look};

const HEADER: usize = 32;
const FRAME: usize = 24;
/// The beginning of a write-ahead log, but for its last bit.
const MAGIC: [u8; 3] = [0x37, 0x7f, 0x06];
/// More than any honest reading asks for: two passes of 32 MB and one of the log, three times, for a server and its jobs.
const MOST_READS: u64 = 4_000_000;

/// A database under every name that is asked for, and its log.
#[derive(Clone)]
struct Files {
    main: Arc<[u8]>,
    log: Arc<[u8]>,
}

struct Bytes(Arc<[u8]>);

impl ReadAt for Bytes {
    fn size(&self) -> io::Result<u64> {
        Ok(self.0.len() as u64)
    }

    fn read_at(&self, at: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let rest = usize::try_from(at).ok().and_then(|at| self.0.get(at..)).unwrap_or_default();
        let count = rest.len().min(buffer.len());
        for (to, from) in buffer.iter_mut().zip(rest) {
            *to = *from;
        }
        Ok(count)
    }
}

impl Folder for Files {
    fn open(&self, name: &str) -> Result<Option<Box<dyn ReadAt>>, BackupUnknown> {
        let bytes = if name.ends_with("-journal") {
            return Ok(None);
        } else if name.ends_with("-wal") {
            &self.log
        } else {
            &self.main
        };
        Ok((!bytes.is_empty()).then(|| Box::new(Bytes(Arc::clone(bytes))) as Box<dyn ReadAt>))
    }
}

/// Counts how often it is asked, which happens before each page.
#[derive(Clone, Default)]
struct Steps(Rc<Cell<u64>>);

impl Pace for Steps {
    fn is_over(&self) -> bool {
        let steps = self.0.get().saturating_add(1);
        self.0.set(steps);
        assert!(steps < MOST_READS, "a file makes the reader go on for ever");
        false
    }

    fn pause(&self) {}
}

impl Paces for Steps {
    fn of(&self, _: BackupPlace) -> &dyn Pace {
        self
    }
}

struct Machine(Files);

impl BackupMachine for Machine {
    fn program_present(&self) -> bool {
        false
    }

    fn folders(&self) -> (Vec<FoundFolder>, bool) {
        let (place, path) = (BackupPlace::UserLocal, r"C:\ProgramData\Duplicati".to_owned());
        (vec![FoundFolder { place, path, folder: Ok(Box::new(self.0.clone())) }], false)
    }
}

/// Makes the checksums of a log right again. Otherwise the reader would stop at the first changed byte, and nothing behind
/// it would ever be tried.
fn repaired(log: &[u8], page_size: usize) -> Vec<u8> {
    let mut out = log.to_vec();
    let write = |out: &mut [u8], at: usize, (s0, s1): (u32, u32)| {
        let sums = s0.to_be_bytes().into_iter().chain(s1.to_be_bytes());
        for (to, from) in out.iter_mut().skip(at).zip(sums) {
            *to = from;
        }
    };
    let big_endian = out.get(3).is_some_and(|byte| byte & 1 == 1);
    let Some(mut sum) = out.get(..24).map(|head| checksum(head, big_endian, (0, 0))) else { return out };
    write(&mut out, 24, sum);
    let salts = out.get(16..24).unwrap_or_default().to_vec();
    if let Some(frames) = out.get_mut(HEADER..) {
        for frame in frames.chunks_exact_mut(FRAME.saturating_add(page_size)) {
            for (to, from) in frame.iter_mut().skip(8).zip(&salts) {
                *to = *from;
            }
            let (head, page) = frame.split_at(FRAME);
            sum = checksum(page, big_endian, checksum(head.get(..8).unwrap_or_default(), big_endian, sum));
            write(frame, 16, sum);
        }
    }
    out
}

/// Reads `data` as a database, with everything from the beginning of a write-ahead log on as its log.
///
/// # Panics
///
/// When something that was read makes no valid report, when a success comes from nowhere, or when the reader does not
/// come to an end. Nothing in a file may panic.
pub fn read_everything(data: &[u8]) {
    let log_at =
        data.windows(4).skip(512).position(|four| four.starts_with(&MAGIC) && matches!(four, [.., 0x82 | 0x83]));
    let (main, log) = data.split_at(log_at.map_or(data.len(), |at| at.saturating_add(512)));
    let page_size = match main.get(16..18) {
        Some([0, 1]) => 65_536,
        Some([high, low]) => usize::from(u16::from_be_bytes([*high, *low])),
        _ => 512,
    };
    for log in [log.to_vec(), repaired(log, page_size)] {
        let files = Files { main: Arc::from(main), log: Arc::from(log) };
        let steps = Steps::default();
        let _ = read_jobs(&files, &steps);
        let has_success = read_results(&files, "x.sqlite", &steps)
            .is_ok_and(|results| results.is_some_and(|results| results.completed_ms.is_some()));
        // Columns of every kind, in both directions.
        let _ = read(&files, "x.sqlite", &steps, |database| {
            let table = database.table("Rows", ["d", "a", "b", "c"])?;
            database.each(&table, |row| (0..5).try_for_each(|column| row.get(column).map(drop)))?;
            database.newest(&table, 100, |row| row.get(2).map(|_| true))
        });

        let id = Id::from_bytes([7; 16]);
        let now = 1_797_811_200_000;
        let found = look(&Machine(files), &id, now, &steps, &mut Completed::new(), &mut |_| ());
        let report = BackupReport {
            report_id: id,
            sequence: 1,
            collected_at_ms: now,
            time_source: InventoryTimeSource::DeviceWallClock,
            device_now_ms: now,
            state: found.state,
            program_present: found.program_present,
            incomplete: found.incomplete,
            installations: found.installations,
        };
        assert_eq!(report.validate(), Ok(()), "whatever a file says, the report is one that can be sent");
        let round_trip = ownrmm_proto::json::encode(&report, usize::MAX)
            .map(|bytes| ownrmm_proto::json::decode::<BackupReport>(&bytes, usize::MAX));
        assert_eq!(round_trip, Ok(Ok(report.clone())), "backup.v2 report round-trips identically");
        for job in report.installations.iter().flat_map(|one| &one.jobs) {
            assert!(job.last_run.outcome != BackupOutcome::Success || has_success, "a success from nowhere");
        }
    }
}
