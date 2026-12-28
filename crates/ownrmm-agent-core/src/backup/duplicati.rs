//! What Duplicati's two databases say about its jobs (`docs/spec/backup-monitoring.md`, `BK-6` to `BK-10`).
//!
//! The names of tables and columns are the published ones (S-2). The names in `Metadata` and the members of a result
//! are only observed (E-1, E-2), so a value in another form makes the answer unknown.

// The files can be made by anybody, so no index and no sum goes unchecked here.
#![deny(clippy::indexing_slicing, clippy::string_slice, clippy::arithmetic_side_effects)]

use std::fmt;

use ownrmm_proto::backup::{BackupErrorCategory, BackupOutcome, BackupRun, BackupUnknown};
use ownrmm_proto::json::MAX_INT;

use super::sqlite::{Fields, Folder, MAX_ROWS, Pace, Value, read};
use crate::defender::{days_from_civil, days_in_month};

/// The database of Duplicati's server (S-1).
pub const SERVER_DATABASE: &str = "Duplicati-server.sqlite";

/// The versions of it that are read (`BK-7`).
const VERSIONS: std::ops::RangeInclusive<i64> = 6..=13;

/// Most of a job's newest results that are looked at (`BK-5`). Rows of another kind do not count.
const NEWEST: usize = 64;

/// Most jobs of one installation (`BK-5`).
const MAX_JOBS: usize = 256;

/// How far apart a result and the metadata of the same run can be: they have whole seconds, and it fractions (`BK-8`).
const SAME_MS: u64 = 2_000;

/// How long after its result a run's error can be noted (`BK-8`, line 3).
const NOTED_MS: u64 = 120_000;

/// How far a time may be in the future (`BK-8`, line 2).
pub const AHEAD_MS: u64 = 600_000;

const MAX_INT_U64: u64 = MAX_INT.unsigned_abs();

type Result<T> = std::result::Result<T, BackupUnknown>;

/// Deterministic precedence table of `BK-13` item 3 (rows 1–12; row 13 fallback is [`BackupErrorCategory::Other`]).
/// Each phrase is a sequence of 1..=5 lowercase ASCII alphanumeric words matched contiguously in the tokenized
/// ASCII word stream of `Metadata.LastErrorMessage`.
const ERROR_RULES: &[(BackupErrorCategory, &[&[&[u8]]])] = &[
    // 1. encryption (excludes bare `aes`, `gpg`, `cipher` so volume filenames and TLS cipher errors are not hijacked)
    (
        BackupErrorCategory::Encryption,
        &[
            &[b"passphrase"],
            &[b"no", b"passphrase"],
            &[b"invalid", b"passphrase"],
            &[b"decrypt"],
            &[b"decryption"],
            &[b"encrypt"],
            &[b"encryption"],
            &[b"aescrypt"],
            &[b"aes", b"crypt"],
            &[b"gpg", b"failed"],
            &[b"gpg", b"error"],
        ],
    ),
    // 2. storage_space (excludes bare `507` so file counts are not hijacked)
    (
        BackupErrorCategory::StorageSpace,
        &[
            &[b"no", b"space"],
            &[b"out", b"of", b"space"],
            &[b"disk", b"full"],
            &[b"insufficient", b"space"],
            &[b"insufficient", b"storage"],
            &[b"storage", b"full"],
            &[b"quota"],
            &[b"cap", b"exceeded"],
            &[b"http", b"507"],
            &[b"status", b"507"],
            &[b"507", b"insufficient"],
        ],
    ),
    // 3. authentication (excludes bare `401`/`403`; includes Backblaze B2 token phrases)
    (
        BackupErrorCategory::Authentication,
        &[
            &[b"authentication"],
            &[b"unauthorized"],
            &[b"forbidden"],
            &[b"invalid", b"credentials"],
            &[b"bad", b"credentials"],
            &[b"credential"],
            &[b"credentials"],
            &[b"access", b"key"],
            &[b"secret", b"key"],
            &[b"oauth"],
            &[b"token", b"expired"],
            &[b"invalid", b"token"],
            &[b"bad", b"auth", b"token"],
            &[b"expired", b"auth", b"token"],
            &[b"login", b"failed"],
            &[b"logon", b"failure"],
            &[b"auth", b"failed"],
            &[b"http", b"401"],
            &[b"http", b"403"],
            &[b"status", b"401"],
            &[b"status", b"403"],
            &[b"401", b"unauthorized"],
            &[b"403", b"forbidden"],
        ],
    ),
    // 4. locked_or_busy (includes standard Windows/.NET sharing-violation phrasing)
    (
        BackupErrorCategory::LockedOrBusy,
        &[
            &[b"locked"],
            &[b"busy"],
            &[b"in", b"use"],
            &[b"sharing", b"violation"],
            &[b"being", b"used", b"by", b"another", b"process"],
            &[b"another", b"backup"],
            &[b"already", b"running"],
        ],
    ),
    // 5. remote_missing_or_corrupt (specific remote-integrity phrases, ahead of general `database`/`recreate`)
    (
        BackupErrorCategory::RemoteMissingOrCorrupt,
        &[
            &[b"missing", b"remote"],
            &[b"extra", b"remote"],
            &[b"not", b"recorded", b"in", b"local"],
            &[b"missing", b"from", b"the", b"remote"],
            &[b"extra", b"files", b"on", b"remote"],
            &[b"unexpected", b"difference"],
            &[b"fileset"],
            &[b"hash", b"mismatch"],
            &[b"checksum"],
            &[b"verification", b"failed"],
            &[b"missing", b"files"],
        ],
    ),
    // 6. local_database (specific local-DB corruption phrases, ahead of generic `corrupt`/`corrupted`/`damaged`)
    (
        BackupErrorCategory::LocalDatabase,
        &[&[b"sqlite"], &[b"local", b"database"], &[b"database", b"disk", b"image"], &[b"malformed"]],
    ),
    // 7. remote_missing_or_corrupt (generic corruption phrases)
    (BackupErrorCategory::RemoteMissingOrCorrupt, &[&[b"corrupt"], &[b"corrupted"], &[b"damaged"]]),
    // 8. local_database (general database/recreate phrases)
    (BackupErrorCategory::LocalDatabase, &[&[b"database"], &[b"recreate"], &[b"out", b"of", b"sync"]]),
    // 9. cancelled_or_timeout (excludes bare `408`)
    (
        BackupErrorCategory::CancelledOrTimeout,
        &[
            &[b"cancelled"],
            &[b"canceled"],
            &[b"aborted"],
            &[b"interrupted"],
            &[b"timed", b"out"],
            &[b"timeout"],
            &[b"http", b"408"],
            &[b"status", b"408"],
            &[b"request", b"timeout"],
        ],
    ),
    // 10. network (excludes bare `http`/`https` and bare 502/503/504)
    (
        BackupErrorCategory::Network,
        &[
            &[b"dns"],
            &[b"name", b"resolution"],
            &[b"could", b"not", b"resolve"],
            &[b"host", b"not", b"found"],
            &[b"no", b"such", b"host"],
            &[b"name", b"or", b"service", b"not", b"known"],
            &[b"unreachable"],
            &[b"unable", b"to", b"connect"],
            &[b"connection", b"refused"],
            &[b"connection", b"reset"],
            &[b"connection", b"closed"],
            &[b"connection", b"was", b"closed"],
            &[b"socket"],
            &[b"network"],
            &[b"tls"],
            &[b"ssl"],
            &[b"certificate"],
            &[b"proxy"],
            &[b"gateway"],
            &[b"bad", b"gateway"],
            &[b"service", b"unavailable"],
            &[b"http", b"502"],
            &[b"http", b"503"],
            &[b"http", b"504"],
            &[b"status", b"502"],
            &[b"status", b"503"],
            &[b"status", b"504"],
            &[b"http", b"error"],
            &[b"http", b"request"],
            &[b"httprequestexception"],
            &[b"transport"],
        ],
    ),
    // 11. source_or_permission (narrowed path/source phrases so bucket errors reach configuration)
    (
        BackupErrorCategory::SourceOrPermission,
        &[
            &[b"access", b"denied"],
            &[b"access", b"to", b"the", b"path"],
            &[b"permission", b"denied"],
            &[b"unauthorizedaccess"],
            &[b"unauthorizedaccessexception"],
            &[b"path", b"too", b"long"],
            &[b"source"],
            &[b"vss"],
            &[b"shadow", b"copy"],
            &[b"volume", b"shadow"],
            &[b"cannot", b"find", b"the", b"path"],
            &[b"source", b"does", b"not", b"exist"],
            &[b"folder", b"does", b"not", b"exist"],
            &[b"directory", b"does", b"not", b"exist"],
            &[b"path", b"does", b"not", b"exist"],
            &[b"file", b"not", b"found"],
            &[b"directory", b"not", b"found"],
            &[b"path", b"not", b"found"],
            &[b"could", b"not", b"find"],
            &[b"io", b"error"],
            &[b"i", b"o", b"error"],
        ],
    ),
    // 12. configuration
    (
        BackupErrorCategory::Configuration,
        &[
            &[b"configuration"],
            &[b"configured"],
            &[b"invalid", b"option"],
            &[b"unknown", b"option"],
            &[b"unsupported", b"option"],
            &[b"missing", b"option"],
            &[b"invalid", b"parameter"],
            &[b"invalid", b"setting"],
            &[b"invalid", b"url"],
            &[b"invalid", b"target"],
            &[b"invalid", b"destination"],
            &[b"backend"],
            &[b"bucket"],
        ],
    ),
];

type WordWindow<'a> = (&'a [u8], &'a [u8], &'a [u8], &'a [u8], &'a [u8]);

fn matches_phrase(win: WordWindow<'_>, phrase: &[&[u8]]) -> bool {
    let (w0, w1, w2, w3, w4) = win;
    match phrase {
        [a] => w4.eq_ignore_ascii_case(a),
        [a, b] => w3.eq_ignore_ascii_case(a) && w4.eq_ignore_ascii_case(b),
        [a, b, c] => w2.eq_ignore_ascii_case(a) && w3.eq_ignore_ascii_case(b) && w4.eq_ignore_ascii_case(c),
        [a, b, c, d] => {
            w1.eq_ignore_ascii_case(a)
                && w2.eq_ignore_ascii_case(b)
                && w3.eq_ignore_ascii_case(c)
                && w4.eq_ignore_ascii_case(d)
        }
        [a, b, c, d, e] => {
            w0.eq_ignore_ascii_case(a)
                && w1.eq_ignore_ascii_case(b)
                && w2.eq_ignore_ascii_case(c)
                && w3.eq_ignore_ascii_case(d)
                && w4.eq_ignore_ascii_case(e)
        }
        _ => false,
    }
}

/// Classifies a raw `Metadata.LastErrorMessage` locally on the agent into one of the 11 closed
/// [`BackupErrorCategory`] variants (`BK-13`, `D-19`, `Q-247`), in a single linear pass with no regexes
/// and no allocations. Zero bytes of `raw` are retained.
#[must_use]
pub fn classify_error(raw: &str) -> BackupErrorCategory {
    let mut best: Option<(usize, BackupErrorCategory)> = None;
    let mut win: WordWindow<'_> = (b"", b"", b"", b"", b"");
    for word in raw.as_bytes().split(|b| !b.is_ascii_alphanumeric()).filter(|w| !w.is_empty()) {
        win = (win.1, win.2, win.3, win.4, word);
        let limit = best.map_or(ERROR_RULES.len(), |(rank, _)| rank);
        for (rank, &(category, phrases)) in ERROR_RULES.iter().enumerate().take(limit) {
            if phrases.iter().any(|phrase| matches_phrase(win, phrase)) {
                best = Some((rank, category));
                break;
            }
        }
        if matches!(best, Some((0, _))) {
            break;
        }
    }
    best.map_or(BackupErrorCategory::Other, |(_, category)| category)
}

/// A job as the server's database has it. User-typed names and raw error messages are never stored here (`BK-6`, `BK-13`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Job {
    /// Its stable local integer ID (`Backup.ID`).
    pub id: u64,
    /// Where its own database is.
    pub database: Option<String>,
    /// `LastBackupStarted`.
    pub started: Option<String>,
    /// `LastBackupFinished`.
    pub finished: Option<String>,
    /// `LastBackupDuration`.
    pub duration: Option<String>,
    /// `LastErrorDate`.
    pub error_at: Option<String>,
    /// Fixed error category classified inline from `LastErrorMessage` (`BK-6`, `BK-13`).
    pub error_category: Option<BackupErrorCategory>,
}

impl fmt::Debug for Job {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Job").field("has_database", &self.database.is_some()).finish_non_exhaustive()
    }
}

/// The jobs of an installation.
#[derive(Debug)]
pub struct Jobs {
    /// The version of the database.
    pub version: u32,
    /// Ascending by their number.
    pub jobs: Vec<Job>,
}

fn text(value: Value) -> Result<Option<String>> {
    match value {
        Value::Text(text) => Ok(Some(text)),
        Value::Null => Ok(None),
        Value::Int(_) | Value::Other => Err(BackupUnknown::Damaged),
    }
}

/// Reads the jobs of an installation. `Ok(None)` if the folder has no database of a server.
///
/// # Errors
///
/// Why nothing can be said about them (`BK-15`).
pub fn read_jobs(folder: &dyn Folder, pace: &dyn Pace) -> Result<Option<Jobs>> {
    read(folder, SERVER_DATABASE, pace, |database| {
        let table = database.table("Version", ["Version"])?;
        let mut version = None;
        database.each(&table, |row| {
            if let Value::Int(number) = row.get(0)? {
                version = version.max(Some(number));
            }
            Ok(())
        })?;
        let version = version.filter(|number| VERSIONS.contains(number)).ok_or(BackupUnknown::UnsupportedVersion)?;

        let mut jobs: Vec<Job> = Vec::new();
        // BK-6, BK-12 (withdrawn): `Backup.Name` is never decoded.
        let table = database.table("Backup", ["ID", "DBPath"])?;
        database.each(&table, |row| {
            let Value::Int(id) = row.get(0)? else { return Err(BackupUnknown::Damaged) };
            if jobs.len() == MAX_JOBS {
                return Err(BackupUnknown::TooLarge);
            }
            let id = u64::try_from(id).ok().filter(|&id| id <= MAX_INT_U64).ok_or(BackupUnknown::Damaged)?;
            jobs.push(Job { id, database: text(row.get(1)?)?.filter(|path| !path.is_empty()), ..Job::default() });
            Ok(())
        })?;
        jobs.sort_by_key(|job| job.id);
        jobs.dedup_by_key(|job| job.id);

        let table = database.table("Metadata", ["BackupID", "Name", "Value"])?;
        database.each(&table, |row| {
            let Value::Int(id) = row.get(0)? else { return Ok(()) };
            let Some(job) = u64::try_from(id).ok().and_then(|id| jobs.iter_mut().find(|job| job.id == id)) else {
                return Ok(());
            };
            let Some(name) = text(row.get(1)?)? else { return Ok(()) };
            match name.as_str() {
                "LastBackupStarted" => job.started = text(row.get(2)?)?.filter(|value| !value.is_empty()),
                "LastBackupFinished" => job.finished = text(row.get(2)?)?.filter(|value| !value.is_empty()),
                "LastBackupDuration" => job.duration = text(row.get(2)?)?.filter(|value| !value.is_empty()),
                "LastErrorDate" => job.error_at = text(row.get(2)?)?.filter(|value| !value.is_empty()),
                "LastErrorMessage" => {
                    // BK-6, BK-13: classify locally and drop the raw text immediately. Non-text -> Damaged,
                    // >1 MB -> TooLarge (from sqlite), NULL/empty -> Other, last row wins.
                    let category = match text(row.get(2)?)? {
                        Some(raw) if !raw.is_empty() => classify_error(&raw),
                        _ => BackupErrorCategory::Other,
                    };
                    job.error_category = Some(category);
                }
                // Nothing else is even decoded.
                _ => {}
            }
            Ok(())
        })?;
        Ok(Jobs { version: u32::try_from(version).map_err(|_| BackupUnknown::Damaged)?, jobs })
    })
}

/// The name of a job's own database, if it lies directly in the installation's folder (`BK-6`). Version 2.4 notes the bare
/// name, and older ones the whole path.
///
/// # Errors
///
/// [`BackupUnknown::Elsewhere`].
pub fn database_name(path: &str, folder: &str) -> Result<String> {
    let plain = |path: &str| path.strip_prefix(r"\\?\").unwrap_or(path).replace('/', r"\").to_lowercase();
    let is_here = !path.contains(['\\', '/'])
        || plain(path).rsplit_once('\\').is_some_and(|(parent, _)| parent == plain(folder).trim_end_matches('\\'));
    let name = path.rsplit(['\\', '/']).next().unwrap_or_default();
    let stem = name.strip_suffix(".sqlite").unwrap_or_default();
    let is_plain =
        (1..=64).contains(&stem.len()) && stem.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if is_plain && is_here { Ok(name.to_owned()) } else { Err(BackupUnknown::Elsewhere) }
}

/// One result of a backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finished {
    /// What it says.
    pub outcome: BackupOutcome,
    /// When it began.
    pub started_ms: Option<u64>,
    /// When it ended.
    pub ended_ms: u64,
}

/// What a job's own database says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Results {
    /// The newest result of a backup. An error if there is one that cannot be understood.
    pub newest: Option<Result<Finished>>,
    /// The end of the newest one that made a backup (`BK-10`).
    pub completed_ms: Option<u64>,
    /// When the newest backup began, if no result that was read is its own.
    pub unfinished_ms: Option<u64>,
    /// The database notes that a backup began. Without it nobody can tell whether a newer one goes on.
    pub has_begun: bool,
    /// There are no older rows than those that were read.
    pub is_all: bool,
}

/// Reads the newest results of a job's own database.
///
/// # Errors
///
/// Why they cannot be read (`BK-15`).
pub fn read_results(folder: &dyn Folder, name: &str, pace: &dyn Pace) -> Result<Option<Results>> {
    read(folder, name, pace, |database| {
        // Each run notes that it begins, and its result names it.
        let table = database.table("Operation", ["ID", "Description", "Timestamp"])?;
        let mut begun = None;
        let is_all = database.newest(&table, MAX_ROWS, |row: &Fields<'_, 3>| {
            if row.get(1)? != Value::Text("Backup".to_owned()) {
                return Ok(true);
            }
            let (Value::Int(id), Value::Int(at)) = (row.get(0)?, row.get(2)?) else {
                return Err(BackupUnknown::NotUnderstood);
            };
            let at_ms =
                u64::try_from(at).ok().and_then(|at| at.checked_mul(1_000)).ok_or(BackupUnknown::NotUnderstood)?;
            begun = Some((id, at_ms));
            Ok(false)
        })?;
        if begun.is_none() && !is_all {
            return Err(BackupUnknown::TooLarge);
        }
        let table = database.table("LogData", ["Type", "Message", "OperationID"])?;
        let mut results = Results { has_begun: begun.is_some(), ..Results::default() };
        let mut looked_at = 0usize;
        results.is_all = database.newest(&table, MAX_ROWS, |row: &Fields<'_, 3>| {
            if row.get(0)? != Value::Text("Result".to_owned()) {
                return Ok(true);
            }
            looked_at = looked_at.saturating_add(1);
            if looked_at > NEWEST {
                return Ok(false);
            }
            let of = row.get(2)?;
            let Value::Text(message) = row.get(1)? else { return Err(BackupUnknown::NotUnderstood) };
            let result = match backup_result(&message) {
                Ok(Some(result)) => Ok(result),
                Ok(None) => return Ok(true),
                Err(why) => Err(why),
            };
            // Its own result is one of a backup, and does not end before it began: a number can be given twice.
            if let Ok(Finished { ended_ms, .. }) = result {
                begun = begun.filter(|&(id, at_ms)| of != Value::Int(id) || ended_ms.saturating_add(SAME_MS) <= at_ms);
            }
            if let Ok(Finished { outcome: BackupOutcome::Success | BackupOutcome::Warning, ended_ms, .. }) = result {
                results.completed_ms = results.completed_ms.or(Some(ended_ms));
            }
            results.newest.get_or_insert(result);
            Ok(results.completed_ms.is_none())
        })?;
        results.unfinished_ms = begun.map(|(_, at_ms)| at_ms);
        Ok(results)
    })
}

/// Reads one result. `Ok(None)` for another operation than a backup, and for one that only tried what it would do.
fn backup_result(message: &str) -> Result<Option<Finished>> {
    const NOT_UNDERSTOOD: BackupUnknown = BackupUnknown::NotUnderstood;
    let members = Members::read(message).ok_or(NOT_UNDERSTOOD)?;
    match members.operation {
        Some("Backup") => {}
        Some(_) => return Ok(None),
        None => return Err(NOT_UNDERSTOOD),
    }
    // Without these two nobody can tell whether a backup was made, whatever the word is.
    let (is_dry, is_partial) = (members.dry_run.ok_or(NOT_UNDERSTOOD)?, members.partial.ok_or(NOT_UNDERSTOOD)?);
    if is_dry {
        return Ok(None);
    }
    let outcome = match members.result.ok_or(NOT_UNDERSTOOD)? {
        _ if members.interrupted == Some(true) => BackupOutcome::Interrupted,
        "Error" => BackupOutcome::Error,
        "Fatal" => BackupOutcome::Failed,
        "Success" | "Warning" if is_partial => BackupOutcome::Interrupted,
        "Success" => BackupOutcome::Success,
        "Warning" => BackupOutcome::Warning,
        _ => return Err(NOT_UNDERSTOOD),
    };
    let ended_ms = members.ended.and_then(long_time).flatten().ok_or(NOT_UNDERSTOOD)?;
    let started_ms = match members.started {
        Some(text) => long_time(text).ok_or(NOT_UNDERSTOOD)?,
        None => None,
    };
    Ok(Some(Finished { outcome, started_ms, ended_ms }))
}

/// The seven members of `BK-6`, borrowed from the message.
#[derive(Default)]
struct Members<'a> {
    operation: Option<&'a str>,
    result: Option<&'a str>,
    /// Not in the results of older versions (E-2). They have no such runs to tell of.
    interrupted: Option<bool>,
    dry_run: Option<bool>,
    partial: Option<bool>,
    started: Option<&'a str>,
    ended: Option<&'a str>,
}

/// Puts a value in its place. Twice the same name would let the first or the second one win, and nobody knows which.
fn once<T>(place: &mut Option<T>, value: Option<T>) -> Option<()> {
    if place.is_some() {
        return None;
    }
    *place = Some(value?);
    Some(())
}

/// Goes through a JSON text without building anything of it. It is a program's note to itself on this PC and no message
/// of a peer: it can hold fractions and more levels than `ownrmm_proto::json` takes.
struct Scan<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> Members<'a> {
    fn read(message: &'a str) -> Option<Self> {
        let mut scan = Scan { text: message, at: 0 };
        let mut out = Self::default();
        scan.take(b'{')?;
        if scan.take(b'}').is_some() {
            return scan.is_at_end().then_some(out);
        }
        loop {
            let name = scan.string()?;
            scan.take(b':')?;
            match name {
                "MainOperation" => once(&mut out.operation, scan.string())?,
                "ParsedResult" => once(&mut out.result, scan.string())?,
                "Interrupted" => once(&mut out.interrupted, scan.flag())?,
                "Dryrun" => once(&mut out.dry_run, scan.flag())?,
                "PartialBackup" => once(&mut out.partial, scan.flag())?,
                "BeginTime" => once(&mut out.started, scan.string())?,
                "EndTime" => once(&mut out.ended, scan.string())?,
                _ => scan.pass_over()?,
            }
            if scan.take(b',').is_none() {
                scan.take(b'}')?;
                return scan.is_at_end().then_some(out);
            }
        }
    }
}

impl<'a> Scan<'a> {
    /// Goes on. Past the end there is nothing, and the next look says so.
    fn skip(&mut self, count: usize) {
        self.at = self.at.saturating_add(count);
    }

    fn peek(&mut self) -> Option<u8> {
        let rest = self.text.as_bytes().get(self.at..)?;
        self.skip(rest.iter().take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')).count());
        self.text.as_bytes().get(self.at).copied()
    }

    fn take(&mut self, mark: u8) -> Option<()> {
        (self.peek()? == mark).then(|| self.skip(1))
    }

    fn is_at_end(&mut self) -> bool {
        self.peek().is_none()
    }

    /// A string as it is written. One with an escape in it is none of the words or times that are looked for.
    fn string(&mut self) -> Option<&'a str> {
        self.take(b'"')?;
        let start = self.at;
        loop {
            match self.text.as_bytes().get(self.at)? {
                b'"' => break,
                b'\\' => self.skip(2),
                _ => self.skip(1),
            }
        }
        let out = self.text.get(start..self.at)?;
        self.skip(1);
        Some(out)
    }

    fn flag(&mut self) -> Option<bool> {
        self.peek()?;
        let rest = self.text.get(self.at..)?;
        let (word, flag) = if rest.starts_with("true") { ("true", true) } else { ("false", false) };
        rest.starts_with(word).then(|| self.skip(word.len()))?;
        Some(flag)
    }

    /// Passes over one value of any kind. Only its brackets are followed, and they are only counted.
    fn pass_over(&mut self) -> Option<()> {
        let mut depth = 0u32;
        loop {
            match self.peek()? {
                b'"' => drop(self.string()?),
                b'{' | b'[' => {
                    depth = depth.checked_add(1)?;
                    self.skip(1);
                    continue;
                }
                b'}' | b']' => {
                    depth = depth.checked_sub(1)?;
                    self.skip(1);
                }
                b',' | b':' if depth > 0 => {
                    self.skip(1);
                    continue;
                }
                _ => {
                    let rest = self.text.as_bytes().get(self.at..)?;
                    let length = rest
                        .iter()
                        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.'))
                        .count();
                    if length == 0 {
                        return None;
                    }
                    self.skip(length);
                }
            }
            if depth == 0 {
                return Some(());
            }
        }
    }
}

fn digits(text: &str, count: usize) -> Option<u32> {
    (text.len() == count && text.bytes().all(|b| b.is_ascii_digit())).then(|| text.parse().ok()).flatten()
}

/// The seconds of hours, minutes and seconds of two digits each.
fn of_day(hour: &str, minute: &str, second: &str) -> Option<u64> {
    let (hour, minute, second) = (digits(hour, 2)?, digits(minute, 2)?, digits(second, 2)?);
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let minutes = u64::from(hour).checked_mul(60)?.checked_add(u64::from(minute))?;
    minutes.checked_mul(60)?.checked_add(u64::from(second))
}

/// The first three digits of a fraction of a second.
fn thousandths(fraction: &str) -> Option<u64> {
    if !(1..=9).contains(&fraction.len()) {
        return None;
    }
    digits(fraction, fraction.len())?;
    fraction.chars().chain("00".chars()).take(3).collect::<String>().parse().ok()
}

/// Milliseconds of days, seconds and thousandths.
fn milliseconds(days: u64, seconds: u64, thousandths: u64) -> Option<u64> {
    days.checked_mul(86_400)?.checked_add(seconds)?.checked_mul(1_000)?.checked_add(thousandths)
}

/// The days since 1970 of a date.
fn days(year: &str, month: &str, day: &str) -> Option<u64> {
    let (year, month, day) = (i32::try_from(digits(year, 4)?).ok()?, digits(month, 2)?, digits(day, 2)?);
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    u64::try_from(days_from_civil(year, month, day)).ok()
}

/// A time of `Metadata`: `20250321T190307Z`.
fn short_time(text: &str) -> Option<u64> {
    let (day, time) = text.strip_suffix('Z')?.split_once('T')?;
    if day.len() != 8 || time.len() != 6 {
        return None;
    }
    let day = days(day.get(..4)?, day.get(4..6)?, day.get(6..)?)?;
    milliseconds(day, of_day(time.get(..2)?, time.get(2..4)?, time.get(4..)?)?, 0)
}

/// A time of a result: `2021-05-24T21:46:51.4772148Z`. `Some(None)` for the first moment of the calendar, which stands
/// for none.
fn long_time(text: &str) -> Option<Option<u64>> {
    if text.starts_with("0001-01-01T00:00:00") {
        return Some(None);
    }
    let (day, time) = text.strip_suffix('Z')?.split_once('T')?;
    let (whole, thousandths) = match time.split_once('.') {
        Some((whole, fraction)) => (whole, thousandths(fraction)?),
        None => (time, 0),
    };
    let mut day = day.split('-');
    let day = [day.next()?, day.next()?, day.next()?, day.next().unwrap_or_default()];
    let [year, month, day, ""] = day else { return None };
    Some(Some(milliseconds(days(year, month, day)?, clock(whole)?, thousandths)?))
}

/// The seconds of `21:46:51`.
fn clock(text: &str) -> Option<u64> {
    let mut parts = text.split(':');
    let seconds = of_day(parts.next()?, parts.next()?, parts.next()?)?;
    parts.next().is_none().then_some(seconds)
}

/// A length of time: `00:03:07.3835855`, or with days before it, `1.02:00:00`.
fn length(text: &str) -> Option<u64> {
    let (days, rest) = match text.split_once('.') {
        Some((days, rest)) if rest.contains(':') => (digits(days, days.len().clamp(1, 5))?, rest),
        _ => (0, text),
    };
    let (whole, thousandths) = match rest.split_once('.') {
        Some((whole, fraction)) => (whole, thousandths(fraction)?),
        None => (rest, 0),
    };
    milliseconds(u64::from(days), clock(whole)?, thousandths)
}

/// What is known about a job when both databases were asked.
#[derive(Debug, PartialEq, Eq)]
pub struct Verdict {
    /// The last run.
    pub run: BackupRun,
    /// When the noted error was, if its time can be read.
    pub error_at_ms: Option<u64>,
}

/// Works out the last run (`BK-8`). The lines are numbered as they are there.
///
/// `results` is what the job's own database said: `Ok(None)` if there is none.
#[must_use]
pub fn judge(job: &Job, results: &Result<Option<Results>>, now_ms: u64) -> Verdict {
    use BackupOutcome::{Error, Failed, Interrupted, Never, Success, Unknown, Warning};
    let of = |text: &Option<String>| text.as_deref().map(|text| short_time(text).ok_or(BackupUnknown::NotUnderstood));
    let (started, finished, error) = (of(&job.started), of(&job.finished), of(&job.error_at));
    let latest = now_ms.saturating_add(AHEAD_MS);
    let error_at_ms = error.and_then(std::result::Result::ok).filter(|&at| at <= latest);
    let verdict = |run| Verdict { run, error_at_ms };
    let known = |outcome| BackupRun { outcome, reason: None, ..BackupRun::unknown(BackupUnknown::Busy) };
    let (found, begun) = match results {
        Ok(Some(results)) => (results.newest, results.unfinished_ms),
        Ok(None) | Err(_) => (None, None),
    };

    // 1.
    let (Ok(started), Ok(finished), Ok(error), Ok(found)) =
        (started.transpose(), finished.transpose(), error.transpose(), found.transpose())
    else {
        return verdict(BackupRun::unknown(BackupUnknown::NotUnderstood));
    };
    // 2.
    let times = [started, finished, error, found.map(|run| run.ended_ms), found.and_then(|run| run.started_ms), begun];
    if times.iter().flatten().any(|&at| at > latest) {
        return verdict(BackupRun::unknown(BackupUnknown::TimeInFuture));
    }
    let duration_ms = job.duration.as_deref().and_then(length);
    let is_same = |a: Option<u64>, b: Option<u64>| a.zip(b).is_some_and(|(a, b)| a.abs_diff(b) < SAME_MS);
    let is_this_run =
        found.is_some_and(|run| is_same(finished, Some(run.ended_ms)) && is_same(started, run.started_ms));
    let as_it_says = |run: Finished, outcome| {
        let worked_out = run.started_ms.and_then(|from| run.ended_ms.checked_sub(from));
        BackupRun {
            started_ms: run.started_ms,
            ended_ms: Some(run.ended_ms),
            duration_ms: duration_ms.filter(|_| is_this_run).or(worked_out),
            ..known(outcome)
        }
    };
    // 3. Bad news needs less proof than good: it is enough that nothing is newer.
    if let Some(run) = found
        && matches!(run.outcome, Error | Failed | Interrupted)
        && begun.is_none()
        && finished.is_none_or(|at| at < run.ended_ms.saturating_add(SAME_MS))
        && started.is_none_or(|at| at < run.ended_ms.saturating_add(SAME_MS))
        && error.is_none_or(|at| at <= run.ended_ms.saturating_add(NOTED_MS))
    {
        return verdict(as_it_says(run, run.outcome));
    }
    // 4.
    if let Some(error) = error {
        let since =
            [started.filter(|&from| finished.is_none_or(|to| from <= to)), finished].into_iter().flatten().min();
        let of_the_result = found.and_then(|run| run.started_ms);
        if since.is_none_or(|from| error >= from) || of_the_result.is_some_and(|from| error >= from) {
            return verdict(BackupRun { ended_ms: Some(error), ..known(Failed) });
        }
    }
    // 5.
    if let Some(started) = started
        && finished.is_none_or(|at| started > at)
    {
        return verdict(BackupRun { started_ms: Some(started), ..BackupRun::unknown(BackupUnknown::NotFinished) });
    }
    // 6. A run began and has no result. If the metadata are those of the result before it, or older than it, nothing says that
    // it ended. A dry run has no result either, and the metadata say when it ended.
    if let Some(begun) = begun
        && (is_this_run || finished.is_none_or(|at| at < begun))
    {
        return verdict(BackupRun { started_ms: Some(begun), ..BackupRun::unknown(BackupUnknown::NotFinished) });
    }
    // 7. The only way to a good word.
    if let Some(run) = found
        && matches!(run.outcome, Success | Warning)
        && is_this_run
        && matches!(results, Ok(Some(Results { has_begun: true, .. })))
    {
        return verdict(as_it_says(run, run.outcome));
    }
    // 8.
    let why = match results {
        Err(why) => *why,
        Ok(_) => BackupUnknown::ResultMissing,
    };
    if finished.is_some() {
        let run = BackupRun::unknown(why);
        return verdict(BackupRun { started_ms: started, ended_ms: finished, duration_ms, ..run });
    }
    // 9.
    let nothing_ran = match results {
        Ok(None) => true,
        Ok(Some(results)) => {
            results.is_all && results.newest.is_none() && results.completed_ms.is_none() && begun.is_none()
        }
        Err(_) => false,
    };
    if nothing_ran {
        return verdict(known(Never));
    }
    // 10.
    verdict(BackupRun { outcome: Unknown, ..BackupRun::unknown(why) })
}

#[cfg(test)]
#[expect(clippy::arithmetic_side_effects, reason = "a test makes its own numbers")]
mod tests {
    use super::*;

    const DAY: u64 = 86_400_000;

    fn at(text: &str) -> u64 {
        short_time(text).expect("a time")
    }

    #[test]
    fn bk_8_times_are_read_in_the_observed_forms_alone() {
        assert_eq!(short_time("19700102T000001Z"), Some(DAY + 1_000));
        assert_eq!(long_time("1970-01-02T00:00:01.4772148Z"), Some(Some(DAY + 1_477)));
        assert_eq!(long_time("1970-01-02T00:00:01Z"), Some(Some(DAY + 1_000)));
        assert_eq!(long_time("0001-01-01T00:00:00"), Some(None));
        for wrong in
            ["", "20250321T190307", "20250231T000000Z", "20250321T250000Z", "2025-03-21T19:03:07Z", "2025032üT19030Z"]
        {
            assert_eq!(short_time(wrong), None, "{wrong}");
        }
        for wrong in
            ["", "2025-03-21T19:03:07", "2025-03-21T19:03:07+01:00", "2025-03-21T19:03:07.Z", "2025-3-21T19:03:007Z"]
        {
            assert_eq!(long_time(wrong), None, "{wrong}");
        }
        assert_eq!(length("00:03:07.3835855"), Some(187_383));
        assert_eq!(length("1.02:00:00"), Some(26 * 3_600_000));
        for wrong in ["", "3:07", "-00:00:01", "00:61:00", "00:00:00.", "x.00:00:00"] {
            assert_eq!(length(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn bk_6_a_result_gives_five_members_of_its_outermost_object() {
        let nested = r#"{"DeletedFiles": 1.5e3, "CompactResults": {"MainOperation": "Compact", "ParsedResult": "Fatal",
            "Messages": ["a \" } b", {"EndTime": "x"}]}, "MainOperation": "Backup", "ParsedResult": "Warning",
            "Interrupted": false, "Dryrun": false, "PartialBackup": false, "EndTime": "2021-05-24T21:46:51.4772148Z", "BeginTime": "2021-05-24T21:45:17Z"}"#;
        let result = backup_result(nested).expect("understood").expect("a backup");
        assert_eq!(result.outcome, BackupOutcome::Warning);
        assert_eq!(result.ended_ms, at("20210524T214651Z") + 477);
        assert_eq!(result.started_ms, Some(at("20210524T214517Z")));
        let of = |text: &str| backup_result(text);
        assert_eq!(of(r#"{"MainOperation":"Restore"}"#), Ok(None));
        let end = r#""Dryrun":false,"PartialBackup":false,"EndTime":"2021-05-24T21:46:51Z""#;
        let outcome = |rest: &str| {
            of(&format!(r#"{{"MainOperation":"Backup",{end},{rest}}}"#)).map(|one| one.map(|one| one.outcome))
        };
        assert_eq!(outcome(r#""ParsedResult":"Success""#), Ok(Some(BackupOutcome::Success)));
        assert_eq!(outcome(r#""ParsedResult":"Success","Interrupted":true"#), Ok(Some(BackupOutcome::Interrupted)));
        assert_eq!(outcome(r#""ParsedResult":"Fatal""#), Ok(Some(BackupOutcome::Failed)));
        assert_eq!(outcome(r#""ParsedResult":"Unknown""#), Err(BackupUnknown::NotUnderstood));
        assert_eq!(outcome(r#""ParsedResult":"success""#), Err(BackupUnknown::NotUnderstood));
        for wrong in [
            r#""ParsedResult":"Success","ParsedResult":"Fatal""#,
            r#""ParsedResult":0"#,
            r#""ParsedResult":null"#,
            r#""Interrupted":"no","ParsedResult":"Success""#,
            r#""x":1"#,
        ] {
            assert_eq!(outcome(wrong), Err(BackupUnknown::NotUnderstood), "{wrong}");
        }
        // A run that only tried what it would do is no backup, and one that ran out of time is not a whole one.
        let run = |dry: &str, partial: &str, word: &str| {
            of(&format!(
                r#"{{"MainOperation":"Backup","ParsedResult":"{word}",{dry}{partial}"EndTime":"2021-05-24T21:46:51Z"}}"#
            ))
            .map(|one| one.map(|one| one.outcome))
        };
        let (whole, real) = (r#""PartialBackup":false,"#, r#""Dryrun":false,"#);
        assert_eq!(run(real, whole, "Success"), Ok(Some(BackupOutcome::Success)));
        assert_eq!(run(r#""Dryrun":true,"#, whole, "Success"), Ok(None));
        for word in ["Success", "Warning"] {
            assert_eq!(run(real, r#""PartialBackup":true,"#, word), Ok(Some(BackupOutcome::Interrupted)));
        }
        assert_eq!(run(real, r#""PartialBackup":true,"#, "Fatal"), Ok(Some(BackupOutcome::Failed)));
        assert_eq!(run("", whole, "Success"), Err(BackupUnknown::NotUnderstood));
        assert_eq!(run(real, "", "Success"), Err(BackupUnknown::NotUnderstood));
        for wrong in ["", "{", "[]", "{}", r#"{"MainOperation":"Backup"}"#, r#"{"a":[}"#, r#"{"a":1} x"#, "{\"a\":\"\\"]
        {
            assert_eq!(of(wrong), Err(BackupUnknown::NotUnderstood), "{wrong}");
        }
        let deep = format!("{{\"a\":{}{}}}", "[".repeat(300_000), "]".repeat(300_000));
        assert_eq!(of(&deep), Err(BackupUnknown::NotUnderstood), "depth costs no stack");
    }

    #[test]
    fn bk_6_a_database_elsewhere_is_not_followed() {
        let folder = r"C:\ProgramData\Duplicati";
        assert_eq!(database_name(r"C:\ProgramData\Duplicati\ABCDEF.sqlite", folder), Ok("ABCDEF.sqlite".to_owned()));
        assert_eq!(database_name(r"\\?\c:\programdata\duplicati/ab-1.sqlite", folder), Ok("ab-1.sqlite".to_owned()));
        assert_eq!(database_name("GRBUWALCVB.sqlite", folder), Ok("GRBUWALCVB.sqlite".to_owned()), "as 2.4 has it");
        for path in [
            r"C:\ProgramData\Duplicati\sub\ABCDEF.sqlite",
            r"\\server\share\ABCDEF.sqlite",
            r"C:\ProgramData\Duplicati\..\x.sqlite",
            r"C:\ProgramData\Duplicati\a.b.sqlite",
            r"C:\ProgramData\Duplicati\ABCDEF.sqlite:stream",
            r"C:\ProgramData\Duplicati\.sqlite",
            r"..\ABCDEF.sqlite",
            r"\\?\ABCDEF.sqlite",
            "/ABCDEF.sqlite",
            "C:ABCDEF.sqlite",
            "AB CD.sqlite",
            "",
        ] {
            assert_eq!(database_name(path, folder), Err(BackupUnknown::Elsewhere), "{path}");
        }
    }

    /// `S`, `F` and `X` as minutes of a day, and the newest result with its begin and end.
    struct Case(Option<u32>, Option<u32>, Option<u32>, Option<(Result<BackupOutcome>, u32, u32)>);

    fn minute(minute: u32) -> String {
        format!("20261220T{:02}{:02}00Z", minute / 60, minute % 60)
    }

    fn run_of(case: &Case) -> BackupRun {
        let ms = |m: u32| at(&minute(m));
        let job = Job {
            started: case.0.map(minute),
            finished: case.1.map(minute),
            error_at: case.2.map(minute),
            duration: Some("00:01:00".to_owned()),
            ..Job::default()
        };
        // The fraction of a second that the metadata do not have.
        let newest = case.3.map(|(outcome, from, to)| {
            outcome.map(|outcome| Finished { outcome, started_ms: Some(ms(from) + 480), ended_ms: ms(to) + 990 })
        });
        judge(
            &job,
            &Ok(Some(Results { newest, completed_ms: None, unfinished_ms: None, has_begun: true, is_all: true })),
            ms(1_000),
        )
        .run
    }

    #[test]
    fn bk_8_every_line_of_the_table() {
        use BackupOutcome::{Error, Failed, Interrupted, Never, Success, Unknown};
        let good = |from, to| Some((Ok(Success), from, to));
        let missing = Some(BackupUnknown::ResultMissing);
        for (line, case, outcome, reason) in [
            (
                1,
                Case(Some(1), Some(2), None, Some((Err(BackupUnknown::NotUnderstood), 1, 2))),
                Unknown,
                Some(BackupUnknown::NotUnderstood),
            ),
            (
                1,
                Case(Some(1), Some(2), Some(3), Some((Err(BackupUnknown::NotUnderstood), 1, 2))),
                Unknown,
                Some(BackupUnknown::NotUnderstood),
            ),
            (3, Case(Some(1), Some(2), None, Some((Ok(Error), 1, 2))), Error, None),
            (3, Case(Some(1), Some(2), None, Some((Ok(Failed), 5, 6))), Failed, None),
            (3, Case(Some(1), Some(2), Some(2), Some((Ok(Interrupted), 1, 2))), Interrupted, None),
            (3, Case(None, None, None, Some((Ok(Error), 1, 2))), Error, None),
            (4, Case(Some(1), Some(2), Some(3), good(1, 2)), Failed, None),
            (4, Case(None, None, Some(3), None), Failed, None),
            (4, Case(Some(1), Some(2), Some(2), None), Failed, None),
            (4, Case(Some(0), Some(3), Some(2), good(0, 3)), Failed, None),
            (4, Case(Some(1), Some(2), Some(500), Some((Ok(Error), 1, 2))), Failed, None),
            (5, Case(Some(5), Some(2), None, good(1, 2)), Unknown, Some(BackupUnknown::NotFinished)),
            (5, Case(Some(5), None, None, None), Unknown, Some(BackupUnknown::NotFinished)),
            (5, Case(Some(5), Some(2), Some(1), Some((Ok(Error), 1, 2))), Unknown, Some(BackupUnknown::NotFinished)),
            (6, Case(Some(1), Some(2), None, good(1, 2)), Success, None),
            (6, Case(Some(3), Some(4), Some(0), good(3, 4)), Success, None),
            (7, Case(Some(3), Some(4), None, good(1, 2)), Unknown, missing),
            (7, Case(Some(3), Some(4), None, Some((Ok(Error), 1, 2))), Unknown, missing),
            (7, Case(Some(1), Some(2), None, None), Unknown, missing),
            (8, Case(None, None, None, None), Never, None),
            (9, Case(None, None, None, good(1, 2)), Unknown, missing),
        ] {
            let run = run_of(&case);
            assert_eq!((run.outcome, run.reason), (outcome, reason), "line {line}");
        }
    }

    /// What version 2.4.1.2 wrote on a lab PC. Only the lines of its log are replaced.
    #[test]
    fn bk_9_a_result_of_a_real_duplicati_is_understood() {
        let result = backup_result(include_str!("../../fixtures/duplicati/result-2.4.1.2.json")).expect("understood");
        let run = result.expect("a backup");
        assert_eq!(run.outcome, BackupOutcome::Success);
        assert_eq!((run.started_ms, run.ended_ms), (Some(1_798_257_435_534), 1_798_257_437_125));
        // The metadata of that run, as the server's database had them.
        let job = Job {
            started: Some("20261226T035715Z".to_owned()),
            finished: Some("20261226T035717Z".to_owned()),
            duration: Some("00:00:01.5914622".to_owned()),
            ..Job::default()
        };
        let results = Results { newest: Some(Ok(run)), has_begun: true, ..Results::default() };
        let verdict = judge(&job, &Ok(Some(results)), 1_798_257_500_000).run;
        assert_eq!((verdict.outcome, verdict.duration_ms), (BackupOutcome::Success, Some(1_591)));
    }

    /// As a real Duplicati leaves it: the metadata and the last result are those of the good run before.
    #[test]
    fn bk_8_a_run_that_began_and_has_no_result_is_not_finished() {
        let ms = |m: u32| at(&minute(m));
        let good = |from, to| {
            let outcome = BackupOutcome::Success;
            Some(Ok(Finished { outcome, started_ms: Some(ms(from) + 480), ended_ms: ms(to) + 990 }))
        };
        let of = |s: Option<u32>, f: Option<u32>, x: Option<u32>, newest, begun: u64| {
            let (started, finished, error_at) = (s.map(minute), f.map(minute), x.map(minute));
            let job = Job { started, finished, error_at, ..Job::default() };
            let unfinished_ms = Some(begun);
            let results = Results { newest, completed_ms: None, unfinished_ms, has_begun: true, is_all: true };
            let run = judge(&job, &Ok(Some(results)), ms(1_000)).run;
            (run.outcome, run.reason)
        };
        let not_finished = (BackupOutcome::Unknown, Some(BackupUnknown::NotFinished));
        assert_eq!(of(Some(1), Some(2), None, good(1, 2), ms(5)), not_finished, "it runs, hangs or was killed");
        assert_eq!(
            of(Some(1), Some(2), None, good(1, 2), ms(2)),
            not_finished,
            "it began in the second of the last end"
        );
        assert_eq!(of(None, None, None, None, ms(5)), not_finished, "the first run ever");
        let stopped =
            Some(Ok(Finished { outcome: BackupOutcome::Interrupted, started_ms: Some(ms(3)), ended_ms: ms(4) }));
        assert_eq!(of(Some(1), Some(2), None, stopped, ms(5)), not_finished, "after one that was stopped");
        // A dry run: the metadata are its own, and it has no result.
        let missing = (BackupOutcome::Unknown, Some(BackupUnknown::ResultMissing));
        assert_eq!(of(Some(5), Some(5), None, good(1, 2), ms(5)), missing);
        // It failed, and said so.
        assert_eq!(of(Some(1), Some(2), Some(6), good(1, 2), ms(5)).0, BackupOutcome::Failed);
        // A database that notes no backup at all cannot say that none goes on.
        let job = Job { started: Some(minute(1)), finished: Some(minute(2)), ..Job::default() };
        let alone =
            Results { newest: good(1, 2), completed_ms: None, unfinished_ms: None, has_begun: false, is_all: true };
        assert_eq!(judge(&job, &Ok(Some(alone)), ms(1_000)).run.outcome, BackupOutcome::Unknown);
    }

    /// What the independent reading found: a good result that belongs to another run.
    #[test]
    fn bk_8_a_good_result_of_another_run_is_no_success() {
        let good = Some((Ok(BackupOutcome::Success), 599, 600));
        for case in [
            // A second run right after a good one, whose result is missing.
            Case(Some(601), Some(602), None, good),
            Case(Some(600), Some(601), None, good),
            Case(Some(600), Some(601), Some(600), good),
            // Another job writes into the same database.
            Case(None, None, None, good),
            Case(Some(60), Some(61), Some(60), good),
            Case(Some(60), Some(61), None, good),
            // The clock was ahead and was set back.
            Case(Some(570), Some(600), Some(575), good),
            Case(Some(570), Some(600), None, good),
            Case(Some(599), None, None, good),
            Case(None, Some(600), None, good),
        ] {
            let run = run_of(&case);
            assert_ne!(run.outcome, BackupOutcome::Success, "{:?} {:?} {:?}", case.0, case.1, case.2);
        }
    }

    #[test]
    fn bk_9_only_a_result_that_says_so_is_a_success() {
        // Every mixture of times, with every word but `Success`, and with none.
        let minutes = [None, Some(1), Some(2), Some(3)];
        let words = [
            None,
            Some(Err(BackupUnknown::NotUnderstood)),
            Some(Ok(BackupOutcome::Warning)),
            Some(Ok(BackupOutcome::Error)),
            Some(Ok(BackupOutcome::Failed)),
            Some(Ok(BackupOutcome::Interrupted)),
        ];
        for s in minutes {
            for f in minutes {
                for x in minutes {
                    for word in words {
                        for to in [2, 3] {
                            let run = run_of(&Case(s, f, x, word.map(|word| (word, 1, to))));
                            assert_ne!(run.outcome, BackupOutcome::Success);
                        }
                    }
                }
            }
        }
        let job = Job { finished: Some(minute(2)), ..Job::default() };
        for why in [BackupUnknown::Busy, BackupUnknown::Damaged, BackupUnknown::Elsewhere] {
            let run = judge(&job, &Err(why), at(&minute(5))).run;
            assert_eq!(
                (run.outcome, run.reason, run.ended_ms),
                (BackupOutcome::Unknown, Some(why), Some(at(&minute(2))))
            );
            let run = judge(&Job::default(), &Err(why), at(&minute(5))).run;
            assert_eq!(run.reason, Some(why), "`never` needs proof");
        }
        let some = Results { newest: None, completed_ms: None, unfinished_ms: None, has_begun: true, is_all: false };
        let run = judge(&Job::default(), &Ok(Some(some)), at(&minute(5))).run;
        assert_eq!(run.reason, Some(BackupUnknown::ResultMissing), "older rows were not read");
    }

    #[test]
    fn bk_8_a_time_that_cannot_be_is_no_good_run() {
        let ran =
            Finished { outcome: BackupOutcome::Success, started_ms: Some(at(&minute(1))), ended_ms: at(&minute(2)) };
        let results = Ok(Some(Results {
            newest: Some(Ok(ran)),
            completed_ms: None,
            unfinished_ms: None,
            has_begun: true,
            is_all: true,
        }));
        let job = Job { started: Some(minute(1)), finished: Some(minute(2)), ..Job::default() };
        assert_eq!(judge(&job, &results, at(&minute(2))).run.outcome, BackupOutcome::Success);
        assert_eq!(judge(&job, &results, at(&minute(2)) - AHEAD_MS).run.outcome, BackupOutcome::Success);
        assert_eq!(judge(&job, &results, at(&minute(2)) - AHEAD_MS - 1).run.reason, Some(BackupUnknown::TimeInFuture));
        let odd_error = Job { error_at: Some("20991231T000000Z".to_owned()), ..job.clone() };
        let verdict = judge(&odd_error, &results, at(&minute(2)));
        assert_eq!((verdict.run.reason, verdict.error_at_ms), (Some(BackupUnknown::TimeInFuture), None));
        let odd = Job { finished: Some("yesterday".to_owned()), ..Job::default() };
        assert_eq!(judge(&odd, &results, at(&minute(2))).run.reason, Some(BackupUnknown::NotUnderstood));
        let unreadable = Ok(Some(Results { newest: Some(Err(BackupUnknown::NotUnderstood)), ..Results::default() }));
        assert_eq!(judge(&job, &unreadable, at(&minute(2))).run.reason, Some(BackupUnknown::NotUnderstood));
    }

    #[test]
    fn p01_07_bk_8_bk_9_q_220_unknown_parsed_result_returns_not_understood_under_last_error_date() {
        let ms = |m: u32| at(&minute(m));
        // Concurrent/newer LastErrorDate (`X >= S`) beside an in-range finished run.
        let job =
            Job { started: Some(minute(1)), finished: Some(minute(2)), error_at: Some(minute(3)), ..Job::default() };
        let judge_msg = |msg: &str| {
            let newest = match backup_result(msg) {
                Ok(Some(res)) => Some(Ok(res)),
                Ok(None) => None,
                Err(why) => Some(Err(why)),
            };
            let results =
                Ok(Some(Results { newest, completed_ms: None, unfinished_ms: None, has_begun: true, is_all: true }));
            judge(&job, &results, ms(1_000)).run
        };

        // 1. Unrecognized ParsedResult ("Unknown") must return Unknown(NotUnderstood) even with newer LastErrorDate.
        let unknown_msg = r#"{"MainOperation":"Backup","ParsedResult":"Unknown","Dryrun":false,"PartialBackup":false,"BeginTime":"2026-12-20T00:01:00Z","EndTime":"2026-12-20T00:02:00Z"}"#;
        let run_unknown = judge_msg(unknown_msg);
        assert_eq!(
            (run_unknown.outcome, run_unknown.reason),
            (BackupOutcome::Unknown, Some(BackupUnknown::NotUnderstood))
        );
        assert_ne!(run_unknown.outcome, BackupOutcome::Success);

        // 2. Missing Dryrun or PartialBackup also returns Unknown(NotUnderstood) under newer LastErrorDate.
        for missing_flag_msg in [
            r#"{"MainOperation":"Backup","ParsedResult":"Success","PartialBackup":false,"BeginTime":"2026-12-20T00:01:00Z","EndTime":"2026-12-20T00:02:00Z"}"#,
            r#"{"MainOperation":"Backup","ParsedResult":"Success","Dryrun":false,"BeginTime":"2026-12-20T00:01:00Z","EndTime":"2026-12-20T00:02:00Z"}"#,
        ] {
            let run = judge_msg(missing_flag_msg);
            assert_eq!((run.outcome, run.reason), (BackupOutcome::Unknown, Some(BackupUnknown::NotUnderstood)));
            assert_ne!(run.outcome, BackupOutcome::Success);
        }

        // 3. Q-220 control: valid ParsedResult ("Success") + newer LastErrorDate still returns Failed (line 4).
        let valid_msg = r#"{"MainOperation":"Backup","ParsedResult":"Success","Dryrun":false,"PartialBackup":false,"BeginTime":"2026-12-20T00:01:00Z","EndTime":"2026-12-20T00:02:00Z"}"#;
        let run_q220 = judge_msg(valid_msg);
        assert_eq!((run_q220.outcome, run_q220.reason), (BackupOutcome::Failed, None));
    }

    #[test]
    fn bk_13_classify_error_rules_volume_filenames_http_counts_and_b2_windows_phrases() {
        // Every rule phrase must be 1..=5 lowercase ASCII alphanumeric words so matches_phrase handles it.
        for (_, phrases) in ERROR_RULES {
            for phrase in *phrases {
                assert!((1..=5).contains(&phrase.len()), "phrase len out of window: {phrase:?}");
                for word in *phrase {
                    assert!(
                        !word.is_empty() && word.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()),
                        "non-canonical rule word: {word:?}"
                    );
                }
            }
        }

        use BackupErrorCategory::*;
        for (raw, expected) in [
            // 1. Encryption (real encryption failures)
            ("No passphrase was supplied", Encryption),
            ("Failed to decrypt file with invalid passphrase", Encryption),
            ("AESCrypt header is invalid", Encryption),
            ("GPG failed with exit code 2", Encryption),
            // Volume filenames (.dblock.zip.aes / .dindex.zip.aes / .dlist.zip.aes / .gpg) MUST NOT hijack!
            (
                "Failed to upload duplicati-b1234abcd.dblock.zip.aes: The remote server returned an error: (503) Service Unavailable.",
                Network,
            ),
            (
                "Failed to download duplicati-i5678ef01.dindex.zip.aes: The remote server returned an error: (401) Unauthorized.",
                Authentication,
            ),
            ("Failed to upload duplicati-20261227T000000Z.dlist.zip.aes: No space left on device", StorageSpace),
            ("Failed to upload duplicati-b9999.dblock.zip.gpg: The operation has timed out.", CancelledOrTimeout),
            ("Failed to transfer duplicati-b9999.dblock.zip.aes: Connection reset by peer", Network),
            ("Hash mismatch on duplicati-b9999.dblock.zip.aes", RemoteMissingOrCorrupt),
            // TLS cipher suite error MUST NOT be hijacked as encryption!
            ("TLS handshake failed: no common cipher suite", Network),
            // Remote storage connect error MUST NOT be hijacked as remote_missing_or_corrupt!
            ("Failed to connect to remote storage: Connection reset by peer", Network),
            // Local database corruption beats generic corrupt/corrupted/damaged, while remote-specific beats database/recreate.
            ("The local database is corrupted; please run repair", LocalDatabase),
            ("SQLite error: database disk image is malformed (corrupted)", LocalDatabase),
            ("Remote file duplicati-b1234.dblock.zip.aes is corrupted", RemoteMissingOrCorrupt),
            ("Database is out of sync; recreate required", LocalDatabase),
            ("Unexpected difference in fileset version 401: please recreate database", RemoteMissingOrCorrupt),
            ("Found 3 files that are missing from the remote storage, please run repair", RemoteMissingOrCorrupt),
            ("Found 12 remote files that are not recorded in local storage, please run repair", RemoteMissingOrCorrupt),
            // Bare 3-digit HTTP status numbers in file counts MUST NOT hijack!
            ("Found 403 missing files on remote", RemoteMissingOrCorrupt),
            ("Found 507 extra files on remote", RemoteMissingOrCorrupt),
            ("Processed 408 items with checksum mismatch", RemoteMissingOrCorrupt),
            // Contextual HTTP status phrases DO match.
            ("HTTP 507 Insufficient Storage", StorageSpace),
            ("Status 401 from backend", Authentication),
            ("HTTP 403 Forbidden", Authentication),
            ("HTTP 408 Request Timeout", CancelledOrTimeout),
            ("HTTP 502 Bad Gateway", Network),
            ("HTTP 504 from upstream", Network),
            ("Status 504 Gateway Timeout", CancelledOrTimeout),
            // Backblaze B2 and Windows/.NET high-frequency phrases.
            ("Backblaze B2 returned bad_auth_token", Authentication),
            ("Backblaze B2 returned expired_auth_token", Authentication),
            ("The process cannot access the file because it is being used by another process.", LockedOrBusy),
            ("No such host is known", Network),
            ("Name or service not known", Network),
            ("HttpRequestException: connection refused", Network),
            // URLs and missing buckets reach configuration (not hijacked by bare http/https or bare not found / does not exist).
            ("Invalid URL: https://s3.example.test/bucket", Configuration),
            ("Invalid destination: http://backup.local/share", Configuration),
            ("The specified bucket does not exist", Configuration),
            ("Bucket not found", Configuration),
            // Path/source errors reach source_or_permission.
            ("Could not find a part of the path 'D:\\Users\\jane\\secret plans'.", SourceOrPermission),
            ("Access to the path 'C:\\Users\\jane\\file' is denied.", SourceOrPermission),
            ("Volume Shadow Copy (VSS) failed", SourceOrPermission),
            ("Folder does not exist: C:\\Data", SourceOrPermission),
            // Word boundaries: short tokens never match inside larger words.
            ("pages 24015 50700 4031", Other),
            // Ordinary-word secrets, localized text, and empty text -> Other.
            ("correct horse battery staple", Other),
            ("Der Zielordner fehlt", Other),
            ("", Other),
        ] {
            assert_eq!(classify_error(raw), expected, "{raw:?}");
        }
    }
}
