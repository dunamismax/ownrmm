//! Reads a table out of an SQLite file that another program may be writing
//! (`docs/spec/backup-monitoring.md`, `BK-4` to `BK-6`).
//!
//! Written after the published file format (<https://www.sqlite.org/fileformat2.html>, S-7), whose sections the comments
//! name. It takes no lock and writes nothing. A read counts only if nothing changed meanwhile.
//!
//! The file can be anything, because a user can write it. So each number in it is checked before it is used, each read
//! costs from a budget, and an error says one word and nothing of what was read.

// The files can be made by anybody, so no index and no sum goes unchecked here.
#![deny(clippy::indexing_slicing, clippy::string_slice, clippy::arithmetic_side_effects)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};

use ownrmm_proto::backup::BackupUnknown;
use ownrmm_proto::encoding::sha256;

/// Most pages read for one database (`BK-5`).
const MAX_PAGES: u32 = 4_096;
/// Most bytes of pages read for one database.
const MAX_PAGE_BYTES: u64 = 32 * 1024 * 1024;
/// Most bytes of a write-ahead log.
const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;
/// Longest text.
const MAX_VALUE_BYTES: usize = 1024 * 1024;
/// Most rows of a table.
pub const MAX_ROWS: usize = 8_192;
/// Most levels of a tree.
const MAX_LEVELS: usize = 20;
/// Most columns of a table.
const MAX_COLUMNS: usize = 64;
/// Longest text that declares a table.
const MAX_DECLARATION_BYTES: usize = 64 * 1024;
/// How often a read is begun (`BK-4`, item 3).
const ATTEMPTS: usize = 3;

type Result<T> = std::result::Result<T, BackupUnknown>;

const DAMAGED: BackupUnknown = BackupUnknown::Damaged;

/// An open file.
pub trait ReadAt: Send {
    /// Its size in bytes.
    ///
    /// # Errors
    ///
    /// What the system says.
    fn size(&self) -> io::Result<u64>;

    /// Reads from a place, and answers how much came. Less than was asked for only at the end.
    ///
    /// # Errors
    ///
    /// What the system says.
    fn read_at(&self, at: u64, buffer: &mut [u8]) -> io::Result<usize>;
}

impl ReadAt for File {
    fn size(&self) -> io::Result<u64> {
        Ok(self.metadata()?.len())
    }

    fn read_at(&self, at: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let mut file = self;
        file.seek(SeekFrom::Start(at))?;
        let mut done = 0;
        while let Some(rest) = buffer.get_mut(done..).filter(|rest| !rest.is_empty()) {
            match file.read(rest)? {
                0 => break,
                got => done = done.saturating_add(got),
            }
        }
        Ok(done)
    }
}

/// A folder whose files can be opened by a plain name. How it is opened safely is the system's part (`BK-3`).
pub trait Folder: Send {
    /// Opens a file, or says that there is none.
    ///
    /// # Errors
    ///
    /// Why it cannot be opened.
    fn open(&self, name: &str) -> Result<Option<Box<dyn ReadAt>>>;
}

/// The time that a look may take (`BK-5`), and the rest between two tries.
pub trait Pace {
    /// Whether the time is over.
    fn is_over(&self) -> bool;

    /// Waits a moment, so that a writer can finish.
    fn pause(&self);
}

fn failed(_: io::Error) -> BackupUnknown {
    BackupUnknown::Unavailable
}

/// A sum of places in a file. One that is too large is a place that does not exist.
fn sum<const N: usize>(parts: [usize; N]) -> Result<usize> {
    parts.into_iter().try_fold(0usize, |sum, part| sum.checked_add(part)).ok_or(DAMAGED)
}

fn less(a: usize, b: usize) -> Result<usize> {
    a.checked_sub(b).ok_or(DAMAGED)
}

fn part(bytes: &[u8], range: std::ops::Range<usize>) -> Result<&[u8]> {
    bytes.get(range).ok_or(DAMAGED)
}

fn be16(bytes: &[u8], at: usize) -> Result<usize> {
    let two: [u8; 2] = bytes.get(at..at.saturating_add(2)).and_then(|b| b.try_into().ok()).ok_or(DAMAGED)?;
    Ok(usize::from(u16::from_be_bytes(two)))
}

fn be32(bytes: &[u8], at: usize) -> Result<u32> {
    let four: [u8; 4] = bytes.get(at..at.saturating_add(4)).and_then(|b| b.try_into().ok()).ok_or(DAMAGED)?;
    Ok(u32::from_be_bytes(four))
}

/// A number of variable length (section 1.6), and how many bytes it takes.
fn varint(bytes: &[u8], at: usize) -> Result<(u64, usize)> {
    let mut value = 0u64;
    for length in 1..=9usize {
        let byte = *bytes.get(sum([at, length])?.saturating_sub(1)).ok_or(DAMAGED)?;
        if length == 9 {
            return Ok(((value << 8) | u64::from(byte), 9));
        }
        value = (value << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Ok((value, length));
        }
    }
    Err(DAMAGED)
}

/// What the log said when it was read (`BK-4`): its header, as much as there is of it, and everything that stood after its
/// last commit. It is kept as that one pass saw it. Read again, it could already belong to a commit that the pass has not
/// seen, and that commit would never be noticed.
#[derive(Default)]
struct LogMark {
    counts: bool,
    header: Vec<u8>,
    /// The headers of the frames that no commit had followed yet.
    uncommitted: Vec<(u64, Vec<u8>)>,
    /// The whole frame and not its header alone: SQLite writes the header first and the page after it. Between the two the
    /// frame does not count yet, and once it does its header looks as before.
    first_invalid: (u64, Vec<u8>),
}

/// The committed part of a write-ahead log.
struct Log {
    file: Box<dyn ReadAt>,
    /// Where each page's newest committed content is.
    pages: BTreeMap<u32, u64>,
    /// How many pages the database has after the last commit.
    size: Option<u32>,
}

/// The state of a database at one moment.
pub struct Snapshot<'a> {
    main: Box<dyn ReadAt>,
    page_size: usize,
    /// Without the bytes that an extension keeps at the end of each page.
    usable: usize,
    page_count: u32,
    /// The versions of the form and the change counter, as the header had them.
    head: [u8; 6],
    size: u64,
    log: Option<Log>,
    log_mark: Option<LogMark>,
    /// What each page held, by where it was read: the file (`false`) or the log.
    seen: RefCell<BTreeMap<(bool, u64), [u8; 32]>>,
    pages_left: Cell<u32>,
    bytes_left: Cell<u64>,
    pace: &'a dyn Pace,
}

impl fmt::Debug for Snapshot<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Snapshot").field("page_size", &self.page_size).finish_non_exhaustive()
    }
}

/// Reads up to `length` bytes, fewer at the end of the file.
fn piece(file: &dyn ReadAt, at: u64, length: usize) -> Result<Vec<u8>> {
    let mut buffer = vec![0; length];
    let got = file.read_at(at, &mut buffer).map_err(failed)?;
    buffer.truncate(got);
    Ok(buffer)
}

/// The versions of the form and the change counter of a header.
fn head(header: &[u8]) -> Result<[u8; 6]> {
    let (Some(versions), Some(counter)) = (header.get(18..20), header.get(24..28)) else { return Err(DAMAGED) };
    let mut out = [0; 6];
    out[..2].copy_from_slice(versions);
    out[2..].copy_from_slice(counter);
    Ok(out)
}

/// Whether there is a rollback journal that somebody would have to play back (section 3). One that was used up has no
/// content, or a header of zeros.
fn has_journal(folder: &dyn Folder, name: &str) -> Result<bool> {
    match folder.open(&format!("{name}-journal"))? {
        Some(journal) => Ok(piece(&*journal, 0, 8)?.iter().any(|&byte| byte != 0)),
        None => Ok(false),
    }
}

/// The checksum of the write-ahead log (section 4.2), carried on over `bytes`.
pub(super) fn checksum(bytes: &[u8], big_endian: bool, (mut s0, mut s1): (u32, u32)) -> (u32, u32) {
    let word = |four: [u8; 4]| if big_endian { u32::from_be_bytes(four) } else { u32::from_le_bytes(four) };
    for [a, b, c, d, e, f, g, h] in bytes.as_chunks().0 {
        s0 = s0.wrapping_add(word([*a, *b, *c, *d])).wrapping_add(s1);
        s1 = s1.wrapping_add(word([*e, *f, *g, *h])).wrapping_add(s0);
    }
    (s0, s1)
}

impl Log {
    const HEADER: usize = 32;
    const FRAME: usize = 24;

    /// Reads the log up to its last commit (section 4). There is none if its header does not count.
    fn open(folder: &dyn Folder, name: &str, page_size: usize, pace: &dyn Pace) -> Result<(LogMark, Option<Self>)> {
        let Some(file) = folder.open(&format!("{name}-wal"))? else { return Ok((LogMark::default(), None)) };
        let header = piece(&*file, 0, Self::HEADER)?;
        let magic = be32(&header, 0).unwrap_or(0);
        let big_endian = magic & 1 == 1;
        let mut running = checksum(header.get(..24).unwrap_or_default(), big_endian, (0, 0));
        if header.len() < Self::HEADER
            || magic & !1 != 0x377f_0682
            || running != (be32(&header, 24)?, be32(&header, 28)?)
        {
            return Ok((LogMark { header, ..LogMark::default() }, None));
        }
        if be32(&header, 4)? != 3_007_000 || usize::try_from(be32(&header, 8)?) != Ok(page_size) {
            return Err(BackupUnknown::UnsupportedVersion);
        }
        let salts = part(&header, 16..24)?;
        let whole = sum([Self::FRAME, page_size])?;
        let mut at = Self::HEADER as u64;
        let (mut pages, mut waiting, mut size) = (BTreeMap::new(), Vec::new(), None);
        let mut uncommitted = Vec::new();
        let first_invalid = loop {
            if at > MAX_LOG_BYTES || pace.is_over() {
                return Err(BackupUnknown::TooLarge);
            }
            let frame = piece(&*file, at, whole)?;
            let Some((head, page)) = frame.split_at_checked(Self::FRAME).filter(|_| frame.len() == whole) else {
                break frame;
            };
            let stated = (be32(head, 16)?, be32(head, 20)?);
            let is_next = part(head, 8..16)? == salts
                && be32(head, 0)? != 0
                && checksum(page, big_endian, checksum(part(head, 0..8)?, big_endian, running)) == stated;
            if !is_next {
                break frame;
            }
            running = stated;
            waiting.push((be32(head, 0)?, at.saturating_add(Self::FRAME as u64)));
            uncommitted.push((at, head.to_vec()));
            at = at.saturating_add(whole as u64);
            let pages_after_commit = be32(head, 4)?;
            if pages_after_commit != 0 {
                pages.extend(waiting.drain(..));
                uncommitted.clear();
                size = Some(pages_after_commit);
            }
        };
        let mark = LogMark { counts: true, header, uncommitted, first_invalid: (at, first_invalid) };
        Ok((mark, Some(Self { file, pages, size })))
    }

    /// Whether the log on the disk still says what it said.
    fn is_unchanged(mark: &LogMark, folder: &dyn Folder, name: &str, frame: usize) -> Result<bool> {
        let Some(file) = folder.open(&format!("{name}-wal"))? else { return Ok(mark.header.is_empty()) };
        if piece(&*file, 0, Self::HEADER)? != mark.header {
            return Ok(false);
        }
        if !mark.counts {
            return Ok(true);
        }
        for (at, header) in &mark.uncommitted {
            if piece(&*file, *at, Self::FRAME)? != *header {
                return Ok(false);
            }
        }
        Ok(piece(&*file, mark.first_invalid.0, frame)? == mark.first_invalid.1)
    }
}

/// Reads a database with `work`, again if it changed meanwhile. `Ok(None)` if there is no such file.
///
/// # Errors
///
/// The word for why nothing can be said (`BK-15`).
pub fn read<T>(
    folder: &dyn Folder,
    name: &str,
    pace: &dyn Pace,
    work: impl Fn(&Snapshot<'_>) -> Result<T>,
) -> Result<Option<T>> {
    for attempt in 0..ATTEMPTS {
        if attempt > 0 && !pace.is_over() {
            pace.pause();
        }
        if pace.is_over() {
            return Err(BackupUnknown::TooLarge);
        }
        let snapshot = match Snapshot::open(folder, name, pace) {
            Ok(Some(snapshot)) => snapshot,
            Ok(None) => return Ok(None),
            Err(BackupUnknown::Busy) => continue,
            Err(why) => return Err(why),
        };
        let answer = work(&snapshot);
        match snapshot.was_whole(folder, name) {
            Ok(true) => return answer.map(Some),
            Ok(false) | Err(BackupUnknown::Busy) => {}
            Err(why) => return Err(why),
        }
    }
    Err(BackupUnknown::Busy)
}

impl<'a> Snapshot<'a> {
    fn open(folder: &dyn Folder, name: &str, pace: &'a dyn Pace) -> Result<Option<Self>> {
        let Some(main) = folder.open(name)? else { return Ok(None) };
        let header = piece(&*main, 0, 100)?;
        if header.len() < 100 || !header.starts_with(b"SQLite format 3\0") {
            return Err(DAMAGED);
        }
        let page_size = match be16(&header, 16)? {
            1 => 65_536,
            size if size.is_power_of_two() && size >= 512 => size,
            _ => return Err(DAMAGED),
        };
        // A page has at least 480 usable bytes (section 1.3.4).
        let [write_version, read_version, kept, fractions @ ..] = part(&header, 18..24)? else { return Err(DAMAGED) };
        let usable = less(page_size, usize::from(*kept))?;
        let with_log = match (write_version, read_version) {
            (1, 1) => false,
            (2, 2) => true,
            _ => return Err(BackupUnknown::UnsupportedVersion),
        };
        if usable < 480 || *fractions != [64, 32, 32] {
            return Err(DAMAGED);
        }
        let (log_mark, log) = if with_log {
            let (mark, log) = Log::open(folder, name, page_size, pace)?;
            (Some(mark), log)
        } else if has_journal(folder, name)? {
            return Err(BackupUnknown::Busy);
        } else {
            (None, None)
        };
        // The size in the header counts only if the last writer knew it (section 1.3.7).
        let size = main.size().map_err(failed)?;
        let whole = u32::try_from(size.checked_div(page_size as u64).ok_or(DAMAGED)?).unwrap_or(u32::MAX);
        let stated = be32(&header, 28)?;
        let in_file = if stated != 0 && be32(&header, 24)? == be32(&header, 92)? { stated } else { whole };
        let snapshot = Self {
            main,
            page_size,
            usable,
            page_count: log.as_ref().and_then(|log| log.size).unwrap_or(in_file),
            log,
            head: head(&header)?,
            size,
            log_mark,
            seen: RefCell::new(BTreeMap::new()),
            pages_left: Cell::new(MAX_PAGES),
            bytes_left: Cell::new(MAX_PAGE_BYTES),
            pace,
        };
        // Text has to be UTF-8, and the form of the records one that is known. The page that says so can still be in the
        // log.
        let first = snapshot.page(1)?;
        let is_in_log = snapshot.log.as_ref().is_some_and(|log| log.pages.contains_key(&1));
        // What was taken from the header has to be from the page that is confirmed at the end.
        if !is_in_log && first.get(..100) != Some(&*header) {
            return Err(BackupUnknown::Busy);
        }
        if be32(&first, 56)? != 1 || !(1..=4).contains(&be32(&first, 44)?) {
            return Err(BackupUnknown::UnsupportedVersion);
        }
        Ok(Some(snapshot))
    }

    /// Whether what was read was the committed state at one moment (`BK-4`).
    ///
    /// That moment is now, between two passes. No change is open at it: there is no journal, and the log says what it said.
    /// Then every page is read once more. If each holds what it held, it held that now too, unless it became another one
    /// and went back again in between. A commit would have moved the counter. A change that was not committed has a
    /// journal, and there is none at the end either. What is left is a writer that makes the same change twice within one
    /// read, and takes it back both times.
    fn was_whole(&self, folder: &dyn Folder, name: &str) -> Result<bool> {
        let nothing_is_open = match &self.log_mark {
            None => !has_journal(folder, name)?,
            Some(mark) => Log::is_unchanged(mark, folder, name, sum([Log::FRAME, self.page_size])?)?,
        };
        if !nothing_is_open {
            return Ok(false);
        }
        // By its name again, so that a file which has taken its place is noticed.
        let Some(main) = folder.open(name)? else { return Ok(false) };
        for ((is_in_log, at), content) in self.seen.borrow().iter() {
            if self.pace.is_over() {
                return Err(BackupUnknown::TooLarge);
            }
            let file = match &self.log {
                Some(log) if *is_in_log => &*log.file,
                _ => &*main,
            };
            if sha256(&piece(file, *at, self.page_size)?) != *content {
                return Ok(false);
            }
        }
        // With a log the file may grow while the log goes into it. The number of pages then comes from the log.
        let same_size = self.log.is_some() || main.size().map_err(failed)? == self.size;
        // The journal before the counter: a writer that has just finished has moved the counter before its journal went.
        Ok(same_size
            && (self.log_mark.is_some() || !has_journal(folder, name)?)
            && head(&piece(&*main, 0, 100)?)? == self.head)
    }

    fn page(&self, number: u32) -> Result<Vec<u8>> {
        if number == 0 || number > self.page_count {
            return Err(DAMAGED);
        }
        let left = self.pages_left.get().checked_sub(1).ok_or(BackupUnknown::TooLarge)?;
        let bytes = self.bytes_left.get().checked_sub(self.page_size as u64).ok_or(BackupUnknown::TooLarge)?;
        if self.pace.is_over() {
            return Err(BackupUnknown::TooLarge);
        }
        self.pages_left.set(left);
        self.bytes_left.set(bytes);
        let in_log = self.log.as_ref().and_then(|log| log.pages.get(&number).map(|&at| (&*log.file, at)));
        let is_in_log = in_log.is_some();
        let in_main = u64::from(number).saturating_sub(1).saturating_mul(self.page_size as u64);
        let (file, at) = in_log.unwrap_or((&*self.main, in_main));
        let page = piece(file, at, self.page_size)?;
        // The first content of a page counts. If a second read of it gives another one, the file changed.
        let content = sha256(&page);
        if *self.seen.borrow_mut().entry((is_in_log, at)).or_insert(content) != content {
            return Err(BackupUnknown::Busy);
        }
        if page.len() == self.page_size { Ok(page) } else { Err(DAMAGED) }
    }

    /// Visits the rows of a tree by their number, up or down, until `visit` answers `false`.
    fn walk(
        &self,
        number: u32,
        down: bool,
        levels: usize,
        visit: &mut dyn FnMut(&Row<'_>) -> Result<bool>,
    ) -> Result<bool> {
        let page = self.page(number)?;
        let head = if number == 1 { 100 } else { 0 };
        let kind = *page.get(head).ok_or(DAMAGED)?;
        let cells = be16(&page, sum([head, 3])?)?;
        let first = sum([head, if kind == 0x05 { 12 } else { 8 }])?;
        let content = sum([first, cells, cells])?;
        if content > self.usable {
            return Err(DAMAGED);
        }
        let place = |index: usize| {
            let at = be16(&page, sum([first, index, index])?)?;
            if at < content || at >= self.usable { Err(DAMAGED) } else { Ok(at) }
        };
        match kind {
            0x0d => {
                for step in 0..cells {
                    let at = place(if down { less(cells, sum([step, 1])?)? } else { step })?;
                    if !visit(&Row::read(self, &page, at)?)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            0x05 => {
                let below = levels.checked_sub(1).ok_or(DAMAGED)?;
                let child = |index: usize| {
                    if index == cells { be32(&page, sum([head, 8])?) } else { be32(&page, place(index)?) }
                };
                for step in 0..=cells {
                    if !self.walk(child(if down { less(cells, step)? } else { step })?, down, below, visit)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            _ => Err(DAMAGED),
        }
    }

    /// Finds a table and the places of its columns `wanted`, in that order (`BK-6`).
    ///
    /// # Errors
    ///
    /// [`BackupUnknown::UnsupportedVersion`] if there is no such table or column.
    pub fn table<const N: usize>(&self, name: &str, wanted: [&str; N]) -> Result<Table<N>> {
        let mut found = None;
        let mut rows = 0usize;
        self.walk(1, false, MAX_LEVELS, &mut |row| {
            rows = rows.saturating_add(1);
            if rows > MAX_ROWS {
                return Err(BackupUnknown::TooLarge);
            }
            if !matches!(row.value(0)?, Value::Text(kind) if kind == "table")
                || !matches!(row.value(1)?, Value::Text(called) if called.eq_ignore_ascii_case(name))
            {
                return Ok(true);
            }
            let (Value::Int(root), Value::Text(sql)) = (row.value(3)?, row.value(4)?) else { return Err(DAMAGED) };
            found = Some((u32::try_from(root).map_err(|_| DAMAGED)?, sql));
            Ok(false)
        })?;
        let (root, sql) = found.ok_or(BackupUnknown::UnsupportedVersion)?;
        if sql.len() > MAX_DECLARATION_BYTES {
            return Err(BackupUnknown::TooLarge);
        }
        let columns = columns(&sql).ok_or(BackupUnknown::UnsupportedVersion)?;
        let mut places = [Column { index: 0, is_row_number: false }; N];
        for (place, name) in places.iter_mut().zip(wanted) {
            let (index, column) = columns
                .iter()
                .enumerate()
                .find(|(_, column)| column.name.eq_ignore_ascii_case(name))
                .ok_or(BackupUnknown::UnsupportedVersion)?;
            *place = Column { index, is_row_number: column.is_row_number };
        }
        Ok(Table { root, places })
    }

    /// Hands every row to `visit`, from the first one.
    ///
    /// # Errors
    ///
    /// [`BackupUnknown::TooLarge`] for more than 8,192 rows, and what `visit` says.
    pub fn each<const N: usize>(
        &self,
        table: &Table<N>,
        mut visit: impl FnMut(&Fields<'_, N>) -> Result<()>,
    ) -> Result<()> {
        let mut rows = 0usize;
        self.walk(table.root, false, MAX_LEVELS, &mut |row| {
            rows = rows.saturating_add(1);
            if rows > MAX_ROWS {
                return Err(BackupUnknown::TooLarge);
            }
            visit(&Fields { row, places: &table.places }).map(|()| true)
        })
        .map(drop)
    }

    /// Hands the newest `most` rows to `visit`, the newest first, until it answers `false`. Answers whether there are no
    /// others than the ones it has seen.
    ///
    /// # Errors
    ///
    /// What `visit` says, or why the table cannot be read.
    pub fn newest<const N: usize>(
        &self,
        table: &Table<N>,
        most: usize,
        mut visit: impl FnMut(&Fields<'_, N>) -> Result<bool>,
    ) -> Result<bool> {
        let mut rows = 0usize;
        self.walk(table.root, true, MAX_LEVELS, &mut |row| {
            rows = rows.saturating_add(1);
            if rows > most { Ok(false) } else { visit(&Fields { row, places: &table.places }) }
        })
    }
}

/// Where a wanted column is.
#[derive(Debug, Clone, Copy)]
struct Column {
    index: usize,
    /// The column is another name for the row's number, and the record has nothing in its place (section 2.4).
    is_row_number: bool,
}

/// A table and the columns that may be read.
#[derive(Debug, Clone, Copy)]
pub struct Table<const N: usize> {
    root: u32,
    places: [Column; N],
}

/// The wanted columns of one row. No other can be asked for.
pub struct Fields<'a, const N: usize> {
    row: &'a Row<'a>,
    places: &'a [Column; N],
}

impl<const N: usize> fmt::Debug for Fields<'_, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fields").finish_non_exhaustive()
    }
}

impl<const N: usize> Fields<'_, N> {
    /// The value of the wanted column with this number.
    ///
    /// # Errors
    ///
    /// Why it cannot be read.
    pub fn get(&self, wanted: usize) -> Result<Value> {
        let place = self.places.get(wanted).ok_or(DAMAGED)?;
        match self.row.value(place.index)? {
            Value::Null if place.is_row_number => Ok(Value::Int(self.row.number)),
            value => Ok(value),
        }
    }
}

/// A value of a column.
#[derive(Clone, PartialEq, Eq)]
pub enum Value {
    /// Nothing.
    Null,
    /// A whole number.
    Int(i64),
    /// A text.
    Text(String),
    /// A number with a fraction, or bytes. None of the columns that are read has them.
    Other,
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Null => "Null",
            Self::Int(_) => "Int(..)",
            Self::Text(_) => "Text(..)",
            Self::Other => "Other",
        })
    }
}

/// One row, of which nothing is decoded before it is asked for.
struct Row<'a> {
    snapshot: &'a Snapshot<'a>,
    number: i64,
    /// The part of the record that is in the tree's own page.
    local: &'a [u8],
    /// The first page with more of it.
    more: Option<u32>,
    /// The length of the whole record.
    length: usize,
}

impl<'a> Row<'a> {
    /// Reads a cell of a leaf (section 1.6).
    fn read(snapshot: &'a Snapshot<'a>, page: &'a [u8], at: usize) -> Result<Self> {
        let (length, first) = varint(page, at)?;
        let (number, second) = varint(page, sum([at, first])?)?;
        let start = sum([at, first, second])?;
        let length = usize::try_from(length).ok().filter(|&n| n <= 0x7fff_ffff).ok_or(DAMAGED)?;
        let most = less(snapshot.usable, 35)?;
        let here = if length <= most {
            length
        } else {
            let least = less(less(snapshot.usable, 12)?.saturating_mul(32).checked_div(255).ok_or(DAMAGED)?, 23)?;
            let last = less(length, least)?.checked_rem(less(snapshot.usable, 4)?).ok_or(DAMAGED)?;
            let fitting = sum([least, last])?;
            if fitting <= most { fitting } else { least }
        };
        let end = sum([start, here])?;
        let local = page.get(start..end).filter(|_| end <= snapshot.usable).ok_or(DAMAGED)?;
        let more = if here < length { Some(be32(page, end)?) } else { None };
        Ok(Self { snapshot, number: number.cast_signed(), local, more, length })
    }

    /// Reads the value of a column (section 2.1). A column that was added to the table later is not in older rows.
    fn value(&self, wanted: usize) -> Result<Value> {
        let (head, mut at) = varint(self.local, 0)?;
        // The list of kinds is short, and is always in the page itself.
        let head = usize::try_from(head).ok().filter(|&n| n <= self.local.len()).ok_or(DAMAGED)?;
        let mut body = head;
        for index in 0..=wanted {
            if at >= head {
                return Ok(Value::Null);
            }
            let (kind, length) = varint(self.local, at)?;
            at = sum([at, length])?;
            let size = match kind {
                0 | 8 | 9 => 0,
                1..=4 => usize::try_from(kind).map_err(|_| DAMAGED)?,
                5 => 6,
                6 | 7 => 8,
                10 | 11 => return Err(DAMAGED),
                // From 12 on: 12 and 13 have no bytes, 14 and 15 one, and so on.
                _ => usize::try_from((kind >> 1).saturating_sub(6)).map_err(|_| DAMAGED)?,
            };
            if index < wanted {
                body = sum([body, size])?;
                continue;
            }
            return match kind {
                0 => Ok(Value::Null),
                8 => Ok(Value::Int(0)),
                9 => Ok(Value::Int(1)),
                1..=6 => {
                    let bytes = self.bytes(body, size)?;
                    let negative = bytes.first().is_some_and(|byte| byte & 0x80 != 0);
                    let start = if negative { -1 } else { 0 };
                    Ok(Value::Int(bytes.iter().fold(start, |number, &byte| (number << 8) | i64::from(byte))))
                }
                kind if kind >= 13 && kind & 1 == 1 => {
                    if size > MAX_VALUE_BYTES {
                        return Err(BackupUnknown::TooLarge);
                    }
                    String::from_utf8(self.bytes(body, size)?).map(Value::Text).map_err(|_| DAMAGED)
                }
                _ => Ok(Value::Other),
            };
        }
        Err(DAMAGED)
    }

    /// A part of the record, wherever it lies (section 1.7).
    fn bytes(&self, from: usize, size: usize) -> Result<Vec<u8>> {
        let end = from.checked_add(size).filter(|&end| end <= self.length).ok_or(DAMAGED)?;
        let mut out = Vec::new();
        if from < self.local.len() {
            out.extend_from_slice(part(self.local, from..end.min(self.local.len()))?);
        }
        let (mut start, mut next) = (self.local.len(), self.more);
        while out.len() < size {
            let page = self.snapshot.page(next.ok_or(DAMAGED)?)?;
            let content = page.get(4..self.snapshot.usable).ok_or(DAMAGED)?;
            let stop = sum([start, content.len()])?;
            let (first, last) = (from.max(start), end.min(stop));
            if first < last {
                out.extend_from_slice(part(content, less(first, start)?..less(last, start)?)?);
            }
            start = stop;
            next = Some(be32(&page, 0)?).filter(|&number| number != 0);
        }
        Ok(out)
    }
}

/// A column as the table's own text declares it.
#[derive(Debug, PartialEq, Eq)]
struct Declared {
    name: String,
    is_row_number: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Quoted(String),
    Mark(char),
}

/// Takes the text of `CREATE TABLE` apart. `None` for a quotation or a comment without an end.
fn tokens(sql: &str) -> Option<Vec<Token>> {
    let mut out = Vec::new();
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        let end = match c {
            '"' | '\'' | '`' => Some(c),
            '[' => Some(']'),
            _ => None,
        };
        if let Some(end) = end {
            let mut text = String::new();
            loop {
                let inside = chars.next()?;
                if inside != end {
                    text.push(inside);
                } else if end != ']' && chars.peek() == Some(&end) {
                    chars.next();
                    text.push(end);
                } else {
                    break;
                }
            }
            out.push(Token::Quoted(text));
        } else if c == '-' && chars.peek() == Some(&'-') {
            while chars.next_if(|&next| next != '\n').is_some() {}
        } else if c == '/' && chars.peek() == Some(&'*') {
            let mut before = ' ';
            chars.next();
            loop {
                let inside = chars.next()?;
                if before == '*' && inside == '/' {
                    break;
                }
                before = inside;
            }
        } else if c.is_alphanumeric() || c == '_' {
            let mut word = String::from(c);
            while let Some(next) = chars.next_if(|next| next.is_alphanumeric() || *next == '_') {
                word.push(next);
            }
            out.push(Token::Word(word));
        } else if !c.is_whitespace() {
            out.push(Token::Mark(c));
        }
    }
    Some(out)
}

/// The columns of a table in the order of its records. `None` for anything whose records this reader does not know: a
/// table without row numbers, or with a column that is worked out.
fn columns(sql: &str) -> Option<Vec<Declared>> {
    if sql.len() > MAX_DECLARATION_BYTES {
        return None;
    }
    let tokens = tokens(sql)?;
    let is = |token: &Token, word: &str| matches!(token, Token::Word(text) if text.eq_ignore_ascii_case(word));
    let open = tokens.iter().position(|token| *token == Token::Mark('('))?;
    let mut depth = 0usize;
    let (mut parts, mut end) = (vec![Vec::new()], None);
    for (index, token) in tokens.iter().enumerate().skip(open.checked_add(1)?) {
        match token {
            Token::Mark(')') if depth == 0 => {
                end = Some(index);
                break;
            }
            Token::Mark(',') if depth == 0 => {
                parts.push(Vec::new());
                continue;
            }
            Token::Mark('(') => depth = depth.checked_add(1)?,
            Token::Mark(')') => depth = depth.checked_sub(1)?,
            _ => {}
        }
        parts.last_mut()?.push(token.clone());
    }
    if tokens.get(end?..)?.iter().any(|token| is(token, "WITHOUT")) {
        return None;
    }
    let is_key = |part: &[Token]| part.windows(2).any(|two| matches!(two, [a, b] if is(a, "PRIMARY") && is(b, "KEY")));
    let mut out: Vec<Declared> = Vec::new();
    let mut whole_numbers: Vec<bool> = Vec::new();
    for part in &parts {
        let first = part.first()?;
        let of_the_table = ["CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN"].iter().any(|word| is(first, word));
        if of_the_table {
            // `PRIMARY KEY ("ID")` for one column of whole numbers is the row's number too.
            let inside: Vec<_> = part.iter().skip_while(|token| **token != Token::Mark('(')).collect();
            if let (true, [_, Token::Word(name) | Token::Quoted(name), _]) = (is_key(part), inside.as_slice())
                && let Some((column, whole)) =
                    out.iter_mut().zip(&whole_numbers).find(|(column, _)| column.name.eq_ignore_ascii_case(name))
            {
                column.is_row_number = *whole;
            }
            continue;
        }
        let (Token::Word(name) | Token::Quoted(name)) = first else { return None };
        if part.iter().skip(1).any(|token| is(token, "GENERATED") || is(token, "AS")) || out.len() >= MAX_COLUMNS {
            return None;
        }
        let whole = part.get(1).is_some_and(|token| is(token, "INTEGER"));
        whole_numbers.push(whole);
        out.push(Declared { name: name.clone(), is_row_number: whole && is_key(part) });
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bk_6_columns_are_found_by_name_in_any_way_to_write_them() {
        let names =
            |sql: &str| columns(sql).map(|all| all.into_iter().map(|c| (c.name, c.is_row_number)).collect::<Vec<_>>());
        let expected =
            |list: &[(&str, bool)]| Some(list.iter().map(|(n, k)| ((*n).to_owned(), *k)).collect::<Vec<_>>());
        assert_eq!(
            names(
                "CREATE TABLE \"Backup\" (\"ID\" INTEGER PRIMARY KEY AUTOINCREMENT, \"Name\" TEXT NOT NULL, [Target URL] TEXT)"
            ),
            expected(&[("ID", true), ("Name", false), ("Target URL", false)])
        );
        assert_eq!(
            names(
                "create table t(a decimal(10,2) default (1+2), -- a, b\n `b``c` integer /* , x */, primary key (\"b`c\"), check (a > 0))"
            ),
            expected(&[("a", false), ("b`c", true)])
        );
        assert_eq!(names("CREATE TABLE t(ID INT PRIMARY KEY, x)"), expected(&[("ID", false), ("x", false)]));
        assert_eq!(names("CREATE TABLE t(a, b, PRIMARY KEY(a, b))"), expected(&[("a", false), ("b", false)]));
        for unknown in [
            "CREATE TABLE t(a INTEGER PRIMARY KEY, b) WITHOUT ROWID",
            "CREATE TABLE t(a, b AS (a + 1))",
            "CREATE TABLE t(a, b INT GENERATED ALWAYS AS (a) STORED)",
            "CREATE TABLE t(a, \"b)",
            "CREATE TABLE t(a, b",
            "CREATE VIRTUAL TABLE t USING fts5",
            "CREATE TABLE t(a,,b)",
            "",
        ] {
            assert_eq!(names(unknown), None, "{unknown}");
        }
    }

    #[test]
    fn bk_5_numbers_of_variable_length() {
        assert_eq!(varint(&[0x7f], 0), Ok((127, 1)));
        assert_eq!(varint(&[0x81, 0x00], 0), Ok((128, 2)));
        assert_eq!(varint(&[0xff; 9], 0), Ok((u64::MAX, 9)));
        assert_eq!(varint(&[0x81], 0), Err(DAMAGED));
        assert_eq!(varint(&[], usize::MAX), Err(DAMAGED));
    }

    #[expect(clippy::indexing_slicing, clippy::arithmetic_side_effects, reason = "synthetic SQLite fixture builder")]
    fn synthetic_db_with_table_sql(sql: &str) -> Vec<u8> {
        fn push_varint(out: &mut Vec<u8>, mut value: u64) {
            let mut buf = [0u8; 9];
            let mut n = 0;
            loop {
                buf[n] = (value & 0x7f) as u8;
                n += 1;
                value >>= 7;
                if value == 0 {
                    break;
                }
            }
            for i in (0..n).rev() {
                let byte = if i == 0 { buf[i] } else { buf[i] | 0x80 };
                out.push(byte);
            }
        }

        const PAGE_SIZE: usize = 4_096;
        // Build sqlite_master record: (type="table", name="t", tbl_name="t", rootpage=2, sql=sql).
        let mut col_types = Vec::new();
        push_varint(&mut col_types, 5 * 2 + 13); // "table"
        push_varint(&mut col_types, 15); // "t" (1 * 2 + 13)
        push_varint(&mut col_types, 15); // "t" (1 * 2 + 13)
        push_varint(&mut col_types, 1); // 1-byte int rootpage
        push_varint(&mut col_types, (sql.len() as u64) * 2 + 13);

        let header_len_varint_size = if col_types.len() + 1 < 128 { 1 } else { 2 };
        let mut record = Vec::new();
        push_varint(&mut record, (col_types.len() + header_len_varint_size) as u64);
        record.extend_from_slice(&col_types);
        record.extend_from_slice(b"table");
        record.extend_from_slice(b"t");
        record.extend_from_slice(b"t");
        record.push(2); // rootpage = 2 (empty leaf table page)
        record.extend_from_slice(sql.as_bytes());

        // Compute local vs overflow payload per SQLite section 1.6 (usable = PAGE_SIZE = 4096).
        let most = PAGE_SIZE - 35;
        let least = (PAGE_SIZE - 12) * 32 / 255 - 23;
        let here = if record.len() <= most {
            record.len()
        } else {
            let last = (record.len() - least) % (PAGE_SIZE - 4);
            let fitting = least + last;
            if fitting <= most { fitting } else { least }
        };

        let overflow_payload = &record[here..];
        let overflow_pages = overflow_payload.len().div_ceil(PAGE_SIZE - 4);
        let total_pages = 2 + overflow_pages; // page 1 = sqlite_master, page 2 = table t, pages 3.. = overflow

        let mut db = vec![0u8; total_pages * PAGE_SIZE];
        // SQLite file header on page 1.
        db[..16].copy_from_slice(b"SQLite format 3\0");
        db[16..18].copy_from_slice(&(PAGE_SIZE as u16).to_be_bytes());
        db[18] = 1; // write version
        db[19] = 1; // read version
        db[20] = 0; // reserved bytes
        db[21..24].copy_from_slice(&[64, 32, 32]);
        db[28..32].copy_from_slice(&(total_pages as u32).to_be_bytes());
        db[44..48].copy_from_slice(&4u32.to_be_bytes()); // schema format 4
        db[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8

        // Build cell for page 1.
        let mut cell = Vec::new();
        push_varint(&mut cell, record.len() as u64);
        push_varint(&mut cell, 1); // rowid = 1
        cell.extend_from_slice(&record[..here]);
        if here < record.len() {
            cell.extend_from_slice(&3u32.to_be_bytes()); // first overflow page = 3
        }
        let cell_at = PAGE_SIZE - cell.len();
        db[cell_at..PAGE_SIZE].copy_from_slice(&cell);

        // Leaf table B-tree header at offset 100 on page 1.
        db[100] = 0x0d;
        db[103..105].copy_from_slice(&1u16.to_be_bytes()); // 1 cell
        db[105..107].copy_from_slice(&(cell_at as u16).to_be_bytes());
        db[108..110].copy_from_slice(&(cell_at as u16).to_be_bytes()); // cell pointer 0

        // Page 2: empty leaf table page for table `t`.
        db[PAGE_SIZE] = 0x0d;

        // Pages 3..: overflow chain.
        for (idx, chunk) in overflow_payload.chunks(PAGE_SIZE - 4).enumerate() {
            let page_no = 3 + idx;
            let next_page = if idx + 1 < overflow_pages { (page_no + 1) as u32 } else { 0 };
            let off = (page_no - 1) * PAGE_SIZE;
            db[off..off + 4].copy_from_slice(&next_page.to_be_bytes());
            db[off + 4..off + 4 + chunk.len()].copy_from_slice(chunk);
        }
        db
    }

    struct MemFile(Vec<u8>);

    impl ReadAt for MemFile {
        fn size(&self) -> io::Result<u64> {
            Ok(self.0.len() as u64)
        }

        fn read_at(&self, at: u64, buffer: &mut [u8]) -> io::Result<usize> {
            let rest = usize::try_from(at).ok().and_then(|at| self.0.get(at..)).unwrap_or_default();
            let count = rest.len().min(buffer.len());
            if let (Some(dst), Some(src)) = (buffer.get_mut(..count), rest.get(..count)) {
                dst.copy_from_slice(src);
            }
            Ok(count)
        }
    }

    struct OneFileFolder(Vec<u8>);

    impl Folder for OneFileFolder {
        fn open(&self, name: &str) -> Result<Option<Box<dyn ReadAt>>> {
            if name == "test.sqlite" { Ok(Some(Box::new(MemFile(self.0.clone())))) } else { Ok(None) }
        }
    }

    struct NoLimit;

    impl Pace for NoLimit {
        fn is_over(&self) -> bool {
            false
        }

        fn pause(&self) {}
    }

    #[test]
    fn p01_06_bk_5_table_declaration_over_64_kib_reports_too_large() {
        let make_sql = |target_len: usize| {
            let prefix = "CREATE TABLE t(a INTEGER PRIMARY KEY, /*";
            let suffix = "*/ b TEXT)";
            let pad = target_len.checked_sub(prefix.len().saturating_add(suffix.len())).expect("fits");
            let sql = format!("{prefix}{}{suffix}", "x".repeat(pad));
            assert_eq!(sql.len(), target_len);
            sql
        };

        // Exact 65_536-byte boundary (MAX_DECLARATION_BYTES) succeeds.
        let at_limit = OneFileFolder(synthetic_db_with_table_sql(&make_sql(MAX_DECLARATION_BYTES)));
        let ok = read(&at_limit, "test.sqlite", &NoLimit, |snap| snap.table("t", ["a", "b"]));
        assert!(matches!(ok, Ok(Some(_))), "65_536 bytes must succeed: {ok:?}");

        // 65_537 bytes (MAX_DECLARATION_BYTES + 1) must report TooLarge, NOT UnsupportedVersion.
        let over_limit = OneFileFolder(synthetic_db_with_table_sql(&make_sql(MAX_DECLARATION_BYTES.saturating_add(1))));
        let err = read(&over_limit, "test.sqlite", &NoLimit, |snap| snap.table("t", ["a", "b"]));
        assert_eq!(err.err(), Some(BackupUnknown::TooLarge));
    }
}
