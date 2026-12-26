//! Backup results: the report of `backup.v1`, and what an error text may say
//! (`docs/spec/backup-monitoring.md`, `BK-8` to `BK-15`; `docs/spec/protocol.md`, `PR-260` to `PR-262`).
//!
//! Pure. What is read here was written by other programs, and by the users of a PC in their own folders, so the
//! texts are cleaned by the same functions on both sides: before they leave the PC, and before they are stored.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::encoding::{Id, require};
use crate::error::DecodeError;
use crate::inventory::InventoryTimeSource;
use crate::json::MAX_INT;

/// Optional protocol v1 feature that carries backup reports (`PR-260`).
pub const BACKUP_FEATURE: &str = "backup.v1";

/// Most jobs in one report, over all installations (`PR-261`).
pub const MAX_BACKUP_JOBS: usize = 64;

/// Most installations in one report (`PR-261`).
pub const MAX_BACKUP_INSTALLATIONS: usize = 16;

/// Longest name of a job in bytes (`BK-12`).
pub const MAX_JOB_NAME_BYTES: usize = 100;

/// Longest text of an error in bytes, after it was cleaned (`BK-13`).
pub const MAX_ERROR_TEXT_BYTES: usize = 200;

/// The mark for everything that was left out of an error text (`BK-13`).
pub const LEFT_OUT: &str = "…";

const MAX_INT_U64: u64 = MAX_INT.unsigned_abs();

/// Whether both peers announced [`BACKUP_FEATURE`] (`PR-260`).
#[must_use]
pub fn backup_negotiated(agent_features: &[String], server_features: &[String]) -> bool {
    let listed = |features: &[String]| features.iter().any(|name| name == BACKUP_FEATURE);
    listed(agent_features) && listed(server_features)
}

/// Whether Duplicati was found on the PC (`PR-261`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupState {
    /// At least one installation is in the report.
    Found,
    /// No data of Duplicati in the folders of `BK-2`. This is no good news (`BK-18`).
    NotFound,
    /// The PC could not be looked at (`BK-16`).
    Unavailable,
}

/// Which folder an installation was found in (`BK-2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupPlace {
    /// The machine's folder for program data: the service, since 2.1.0.108.
    ProgramData,
    /// The profile of `SYSTEM`: the service, before that.
    SystemProfile,
    /// The local folder of a user.
    UserLocal,
    /// The roaming folder of a user, as older versions had it.
    UserRoaming,
}

/// Why something is not known (`BK-15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupUnknown {
    /// Windows refused to open it.
    AccessDenied,
    /// The place can be written by somebody whom the agent does not believe (`BK-3`).
    UntrustedPlace,
    /// It changed during each of the three reads (`BK-4`).
    Busy,
    /// It does not fit together.
    Damaged,
    /// It goes past a bound of `BK-5`.
    TooLarge,
    /// The version or the columns are not the ones that are known (`BK-7`).
    UnsupportedVersion,
    /// It could not be read for another reason.
    Unavailable,
    /// No result belongs to the last run.
    ResultMissing,
    /// A run began and has not said how it ended.
    NotFinished,
    /// The job's own database is in another folder (`BK-6`).
    Elsewhere,
    /// Another job of the installation names the same database, and nobody can tell whose results are in it (`BK-6`).
    Shared,
    /// A result or a time has a form that is not known.
    NotUnderstood,
    /// A time lies in the future of the PC's own clock.
    TimeInFuture,
}

impl BackupUnknown {
    /// Whether it can be said of a whole installation.
    #[must_use]
    pub const fn is_of_a_file(self) -> bool {
        matches!(
            self,
            Self::AccessDenied
                | Self::UntrustedPlace
                | Self::Busy
                | Self::Damaged
                | Self::TooLarge
                | Self::UnsupportedVersion
                | Self::Unavailable
        )
    }

    /// The word on the wire and in a log.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AccessDenied => "access_denied",
            Self::UntrustedPlace => "untrusted_place",
            Self::Busy => "busy",
            Self::Damaged => "damaged",
            Self::TooLarge => "too_large",
            Self::UnsupportedVersion => "unsupported_version",
            Self::Unavailable => "unavailable",
            Self::ResultMissing => "result_missing",
            Self::NotFinished => "not_finished",
            Self::Elsewhere => "elsewhere",
            Self::Shared => "shared",
            Self::NotUnderstood => "not_understood",
            Self::TimeInFuture => "time_in_future",
        }
    }
}

/// How a run ended (`BK-9`). Only [`Self::Success`] is good.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupOutcome {
    /// Duplicati says `Success`.
    Success,
    /// `Warning`: the backup was made, and something was left out.
    Warning,
    /// `Error`: it came to its end with errors.
    Error,
    /// `Fatal`, or a noted error that is newer than the last result.
    Failed,
    /// It was stopped.
    Interrupted,
    /// It is certain that no run ever took place.
    Never,
    /// Nobody can say. There is a reason beside it.
    Unknown,
}

impl BackupOutcome {
    /// The order in which jobs are cut from a report: what needs somebody stays longest (`BK-18`, item 7).
    const fn urgency(self) -> u8 {
        match self {
            Self::Failed => 0,
            Self::Error => 1,
            Self::Interrupted => 2,
            Self::Unknown => 3,
            Self::Never => 4,
            Self::Warning => 5,
            Self::Success => 6,
        }
    }
}

/// The last run of a job. All times are the PC's own clock (`BK-18`, item 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRun {
    /// How it ended.
    pub outcome: BackupOutcome,
    /// Why that is not known. Only with [`BackupOutcome::Unknown`], and then always.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<BackupUnknown>,
    /// When it began.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_ms: Option<u64>,
    /// When it ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_ms: Option<u64>,
    /// How long it took, as Duplicati says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

impl BackupRun {
    /// A run about which nothing else is known.
    #[must_use]
    pub const fn unknown(reason: BackupUnknown) -> Self {
        Self {
            outcome: BackupOutcome::Unknown,
            reason: Some(reason),
            started_ms: None,
            ended_ms: None,
            duration_ms: None,
        }
    }

    fn validate(&self) -> Result<(), DecodeError> {
        require((self.outcome == BackupOutcome::Unknown) == self.reason.is_some())?;
        let times = [self.started_ms, self.ended_ms, self.duration_ms];
        require(times.iter().flatten().all(|&ms| ms <= MAX_INT_U64))?;
        require(self.outcome != BackupOutcome::Never || times.iter().all(Option::is_none))
    }
}

/// The last error that Duplicati noted for a job, whatever it was doing (`BK-8`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupError {
    /// When, by the PC's own clock.
    pub at_ms: u64,
    /// What is left of its text (`BK-13`).
    pub text: String,
}

impl fmt::Debug for BackupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupError").field("text_bytes", &self.text.len()).finish_non_exhaustive()
    }
}

/// One backup job.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupJob {
    /// Duplicati's own number for it.
    pub job_id: u64,
    /// The name that somebody gave it (`BK-12`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// It has a name that could be an address or a command line.
    #[serde(default, skip_serializing_if = "is_false")]
    pub name_withheld: bool,
    /// Its last run.
    pub last_run: BackupRun,
    /// The end of the newest run that is known to have made a backup (`BK-10`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_completed_ms: Option<u64>,
    /// The last error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<BackupError>,
}

impl fmt::Debug for BackupJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupJob")
            .field("has_name", &self.name.is_some())
            .field("last_run", &self.last_run.outcome)
            .field("last_error", &self.last_error)
            .finish_non_exhaustive()
    }
}

/// One folder with a database of Duplicati's server.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupInstallation {
    /// Which one, the same in each report, without a name in it (`BK-11`).
    pub source_id: String,
    /// The kind of folder.
    pub place: BackupPlace,
    /// Why its jobs are not known. There are none in the report then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreadable: Option<BackupUnknown>,
    /// The version of its database.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database_version: Option<u32>,
    /// Its jobs, ascending by their number.
    pub jobs: Vec<BackupJob>,
    /// How many more it has.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub jobs_omitted: u32,
}

impl fmt::Debug for BackupInstallation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupInstallation")
            .field("place", &self.place)
            .field("unreadable", &self.unreadable)
            .field("database_version", &self.database_version)
            .field("jobs", &self.jobs)
            .field("jobs_omitted", &self.jobs_omitted)
            .finish_non_exhaustive()
    }
}

/// `backup.report` (`PR-261`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupReport {
    /// This report. It stays the same when the report is sent again.
    pub report_id: Id,
    /// Counts up while the agent's process lives.
    pub sequence: u64,
    /// When the PC was looked at.
    pub collected_at_ms: u64,
    /// Whose clock that is.
    pub time_source: InventoryTimeSource,
    /// The PC's own clock at that moment, to work out the age of a run (`BK-18`, item 3).
    pub device_now_ms: u64,
    /// Whether there is a Duplicati.
    pub state: BackupState,
    /// Its programs are there, wherever its data is (`BK-2`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub program_present: bool,
    /// Not every folder of `BK-2` could be looked for, or there are more installations than fit.
    #[serde(default, skip_serializing_if = "is_false")]
    pub incomplete: bool,
    /// What was found, ascending by place and identifier.
    pub installations: Vec<BackupInstallation>,
}

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde passes a reference")]
const fn is_false(flag: &bool) -> bool {
    !*flag
}

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde passes a reference")]
const fn is_zero(number: &u32) -> bool {
    *number == 0
}

fn is_source_id(text: &str) -> bool {
    text.len() == 16 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether `text` could be written to a console and a table as it is.
fn is_plain(text: &str, most: usize) -> bool {
    text.len() <= most && !text.chars().any(char::is_control)
}

impl BackupJob {
    fn validate(&self) -> Result<(), DecodeError> {
        require(self.job_id <= MAX_INT_U64)?;
        require(self.last_completed_ms.is_none_or(|ms| ms <= MAX_INT_U64))?;
        require(self.last_run.outcome != BackupOutcome::Never || self.last_completed_ms.is_none())?;
        require(!(self.name_withheld && self.name.is_some()))?;
        require(self.name.as_ref().is_none_or(|name| !name.is_empty() && is_plain(name, MAX_JOB_NAME_BYTES)))?;
        if let Some(error) = &self.last_error {
            require(error.at_ms <= MAX_INT_U64 && is_plain(&error.text, MAX_ERROR_TEXT_BYTES))?;
        }
        self.last_run.validate()
    }
}

impl BackupInstallation {
    fn validate(&self) -> Result<(), DecodeError> {
        require(is_source_id(&self.source_id))?;
        if let Some(why) = self.unreadable {
            require(why.is_of_a_file() && self.jobs.is_empty() && self.jobs_omitted == 0)?;
        }
        require(self.jobs.windows(2).all(|pair| pair[0].job_id < pair[1].job_id))?;
        self.jobs.iter().try_for_each(BackupJob::validate)
    }
}

impl BackupReport {
    /// Checks every bound and that the members go together (`PR-261`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if one does not hold.
    pub fn validate(&self) -> Result<(), DecodeError> {
        require((1..=MAX_INT_U64).contains(&self.sequence))?;
        require(self.collected_at_ms <= MAX_INT_U64 && self.device_now_ms <= MAX_INT_U64)?;
        require((self.state == BackupState::Found) != self.installations.is_empty())?;
        require(self.installations.len() <= MAX_BACKUP_INSTALLATIONS)?;
        require(self.installations.iter().map(|one| one.jobs.len()).sum::<usize>() <= MAX_BACKUP_JOBS)?;
        let key = |one: &BackupInstallation| (one.place, one.source_id.clone());
        require(self.installations.windows(2).all(|pair| key(&pair[0]) < key(&pair[1])))?;
        self.installations.iter().try_for_each(BackupInstallation::validate)
    }

    /// Runs every text through the lists of this version again. The server does it before it stores a report
    /// (`BK-13`), and nothing changes in what an agent of the same version sent.
    pub fn clean_again(&mut self) {
        for job in self.installations.iter_mut().flat_map(|one| &mut one.jobs) {
            if let Some(name) = job.name.take() {
                match job_name(&name) {
                    JobName::Plain(name) => job.name = Some(name),
                    JobName::Withheld => job.name_withheld = true,
                    JobName::None => {}
                }
            }
            if let Some(error) = &mut job.last_error {
                error.text = error_text(&error.text);
            }
        }
    }
}

/// Places in a report that only the machine's own installations can take (`BK-18`, item 7).
const JOBS_OF_THE_MACHINE: usize = MAX_BACKUP_JOBS / 2;

/// Cuts to [`MAX_BACKUP_INSTALLATIONS`] and [`MAX_BACKUP_JOBS`] and puts everything in its order. Answers whether an
/// installation was left out. The jobs that need somebody are cut last. Half of the places are the machine's own first: a
/// user can fill their own folder with failed jobs, and must not push out the machine's with them.
pub fn fit(installations: &mut Vec<BackupInstallation>) -> bool {
    let of_the_machine = |one: &BackupInstallation| one.place <= BackupPlace::SystemProfile;
    let most_urgent = |one: &BackupInstallation| {
        let of_jobs = one.jobs.iter().map(|job| job.last_run.outcome.urgency()).min();
        of_jobs.unwrap_or(if one.unreadable.is_some() { BackupOutcome::Unknown.urgency() } else { u8::MAX })
    };
    installations.sort_by_cached_key(|one| (!of_the_machine(one), most_urgent(one)));
    let left_out = installations.len() > MAX_BACKUP_INSTALLATIONS;
    installations.truncate(MAX_BACKUP_INSTALLATIONS);

    let mut order: Vec<(bool, u8, usize, u64)> = Vec::new();
    for (index, one) in installations.iter().enumerate() {
        let users = !of_the_machine(one);
        order.extend(one.jobs.iter().map(|job| (users, job.last_run.outcome.urgency(), index, job.job_id)));
    }
    order.sort_unstable();
    let reserved = order.iter().take_while(|(users, ..)| !users).count().min(JOBS_OF_THE_MACHINE);
    if let Some(rest) = order.get_mut(reserved..) {
        rest.sort_unstable_by_key(|&(_, urgency, index, job_id)| (urgency, index, job_id));
    }
    let kept: BTreeSet<(usize, u64)> =
        order.iter().take(MAX_BACKUP_JOBS).map(|&(_, _, index, job_id)| (index, job_id)).collect();
    for (index, one) in installations.iter_mut().enumerate() {
        let before = one.jobs.len();
        one.jobs.retain(|job| kept.contains(&(index, job.job_id)));
        let omitted = u32::try_from(before - one.jobs.len()).unwrap_or(u32::MAX);
        one.jobs_omitted = one.jobs_omitted.saturating_add(omitted);
        one.jobs.sort_by_key(|job| job.job_id);
    }
    installations.sort_by(|a, b| (a.place, &a.source_id).cmp(&(b.place, &b.source_id)));
    left_out
}

/// What the server did with a report (`PR-262`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupAckStatus {
    /// It is stored.
    Accepted,
    /// It was stored before.
    Duplicate,
    /// It is not stored, and there is a reason beside it.
    Rejected,
}

/// Why a report was not stored (`PR-262`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupRejectReason {
    /// The tenant is archived.
    ArchivedTenant,
    /// The database refuses what it holds, and would each time.
    InvalidReport,
}

/// `backup.report_ack` (`PR-262`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupReportAck {
    /// The report.
    pub report_id: Id,
    /// What became of it.
    pub status: BackupAckStatus,
    /// Only with [`BackupAckStatus::Rejected`], and then always.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<BackupRejectReason>,
}

impl BackupReportAck {
    /// Checks that the members go together.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if they do not.
    pub fn validate(&self) -> Result<(), DecodeError> {
        require((self.status == BackupAckStatus::Rejected) == self.reason.is_some())
    }
}

/// What may be said of a job's name (`BK-12`).
#[derive(Clone, PartialEq, Eq)]
pub enum JobName {
    /// It has none.
    None,
    /// It could be an address or a command line.
    Withheld,
    /// It is a name.
    Plain(String),
}

impl fmt::Debug for JobName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "None",
            Self::Withheld => "Withheld",
            Self::Plain(_) => "Plain(..)",
        })
    }
}

/// Whether a character shows nothing of itself, or changes the order in which others are shown.
const fn is_unseen(c: char) -> bool {
    matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

/// Judges and cleans the name of a job (`BK-12`).
#[must_use]
pub fn job_name(raw: &str) -> JobName {
    let spaced: String = raw.chars().filter(|c| !is_unseen(*c)).map(|c| if c.is_control() { ' ' } else { c }).collect();
    let mut name = spaced.trim();
    let is_address = |word: &str| {
        word.contains(['\\', '@', '=']) || word.contains(":/") || word.contains("//") || word.matches('/').count() > 1
    };
    // An option of a command line, or a path from the root.
    let is_option = |word: &str| {
        let after_mark = word.strip_prefix(['-', '/']);
        word.starts_with("--") || after_mark.is_some_and(|rest| rest.starts_with(char::is_alphanumeric))
    };
    if name.split_whitespace().any(|word| is_address(word) || is_option(word)) {
        return JobName::Withheld;
    }
    while name.len() > MAX_JOB_NAME_BYTES {
        let Some((last, _)) = name.char_indices().next_back() else { break };
        name = &name[..last];
    }
    let name = name.trim_end();
    if name.is_empty() { JobName::None } else { JobName::Plain(name.to_owned()) }
}

/// Parts of a word after which a secret or a person can stand (`BK-13`, item 3).
const TELLS: &[&str] = &["account", "credential", "key", "login", "pass", "pwd", "secret", "token", "user"];

/// The only words that are let through between one of [`TELLS`] and the end of its sentence.
#[rustfmt::skip]
const HARMLESS_AFTER: &[&str] = &[
    "and", "cannot", "could", "denied", "does", "expired", "failed", "for", "has", "incorrect", "invalid", "is", "missing",
    "not", "or", "rejected", "required", "was", "wrong",
];

/// Every word that an error text may have (`BK-13`). Ascending, lower case, letters alone.
#[rustfmt::skip]
pub const WORDS: &[&str] = &[
    "a", "abort", "aborted", "access", "account", "action", "active", "add", "additional", "address", "after",
    "again", "all", "allowed", "already", "an", "and", "another", "any", "archive", "are", "as", "at", "attempt",
    "attempted", "attempts", "authentication", "authorization", "authorize", "available", "backend", "backup",
    "backups", "bad", "be", "because", "been", "before", "being", "block", "blocks", "blocksize", "broken",
    "bucket", "busy", "but", "by", "bytes", "can", "cancelled", "cannot", "certificate", "chain", "change",
    "changed", "check", "checksum", "client", "close", "closed", "code", "command", "compact", "complete",
    "completed", "compression", "configuration", "configured", "connect", "connected", "connection", "contain",
    "contains", "content", "corrupt", "corrupted", "could", "count", "create", "created", "credentials", "damaged",
    "data", "database", "date", "day", "days", "decrypt", "decryption", "delete", "deleted", "denied",
    "destination", "device", "did", "different", "directory", "disabled", "disconnected", "disk", "dns", "do",
    "does", "down", "download", "downloaded", "drive", "due", "during", "email", "empty", "enabled", "encountered",
    "encrypted", "encryption", "end", "enough", "entry", "error", "errors", "exceeded", "exception", "exist",
    "existing", "exists", "expected", "expired", "extra", "fail", "failed", "failure", "fatal", "file", "filelist",
    "files", "folder", "folders", "for", "forbidden", "forcibly", "format", "found", "free", "from", "full",
    "gateway", "get", "had", "has", "hash", "have", "header", "host", "hours", "http", "https", "if", "in",
    "incomplete", "incorrect", "index", "input", "instead", "insufficient", "internal", "interrupted", "invalid",
    "io", "is", "it", "item", "items", "its", "job", "key", "large", "larger", "last", "limit", "list", "listing",
    "local", "locked", "log", "login", "logon", "long", "lost", "malformed", "many", "match", "may", "memory",
    "message", "method", "minutes", "missing", "mode", "modified", "module", "more", "must", "name", "network",
    "new", "no", "not", "nothing", "null", "number", "oauth", "object", "occurred", "of", "old", "on", "one",
    "only", "open", "opened", "operation", "option", "options", "or", "other", "out", "output", "parameter", "part",
    "partial", "party", "passphrase", "password", "path", "paused", "permission", "permissions", "please", "port",
    "possible", "previous", "problem", "process", "properly", "protocol", "provided", "proxy", "purge", "quota",
    "reached", "read", "reading", "reason", "received", "record", "recorded", "recreate", "refused", "rejected",
    "remote", "remotely", "removed", "repair", "repaired", "request", "requested", "required", "reset", "resolve",
    "resolved", "resource", "responding", "response", "restore", "result", "retries", "retry", "returned", "run",
    "running", "scheduled", "script", "seconds", "secret", "secure", "security", "send", "sending", "sent",
    "server", "service", "session", "setting", "settings", "share", "should", "size", "snapshot", "some", "source",
    "space", "specified", "sql", "ssl", "start", "started", "state", "status", "stop", "stopped", "storage",
    "store", "stream", "succeeded", "such", "syntax", "system", "table", "target", "temporarily", "temporary",
    "terminated", "than", "that", "the", "their", "then", "there", "this", "time", "timed", "timeout", "tls", "to",
    "token", "too", "transfer", "transport", "try", "unable", "unauthorized", "unavailable", "unexpected",
    "unexpectedly", "unknown", "unreachable", "unsupported", "until", "upload", "uploaded", "uploading", "use",
    "used", "user", "username", "using", "valid", "value", "verification", "verify", "version", "volume", "volumes",
    "vss", "waiting", "warning", "warnings", "was", "were", "when", "where", "while", "will", "with", "without",
    "write", "writing", "written", "wrong", "zip",
];

/// The word of [`WORDS`] that a token is, or a number of at most three digits.
fn known(bare: &str) -> Option<String> {
    if !bare.is_empty() && bare.len() <= 3 && bare.bytes().all(|b| b.is_ascii_digit()) {
        return Some(bare.to_owned());
    }
    if bare.len() > 20 || !bare.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let word = bare.to_ascii_lowercase();
    WORDS.binary_search(&word.as_str()).is_ok().then_some(word)
}

/// Stands behind [`LEFT_OUT`] where the part that was left out had one of [`TELLS`] in it. It has no meaning in a text, and
/// is taken out of what comes in.
const TOLD: char = '\u{e000}';
/// The same for a path or an address.
const PATH: char = '\u{e001}';

/// Whether a path or an address is in a part of a text.
fn has_path(text: &str) -> bool {
    text.contains('\\') || text.contains(":/") || text.contains("//") || text.starts_with('/')
}

fn has_tell(text: &str) -> bool {
    let lower = text.to_lowercase();
    TELLS.iter().any(|tell| lower.contains(tell))
}

/// The text without what stands in quotation marks or square brackets. Each such part becomes [`LEFT_OUT`] without a
/// space, so what is glued to it is no word either, with [`TOLD`] or [`PATH`] behind it if the rest of the sentence has to
/// know. After a mark without an end nothing is left (`BK-13`, item 2).
fn without_quotations(raw: &str) -> String {
    let mut out = String::new();
    let mut chars = raw.chars().filter(|c| !matches!(*c, TOLD | PATH)).peekable();
    let mut before = ' ';
    while let Some(c) = chars.next() {
        let ends: &[char] = match c {
            '"' | '“' | '”' | '„' | '‟' | '＂' => &['"', '”', '“', '＂'],
            '«' | '»' => &['»', '«'],
            '‹' | '›' => &['›', '‹'],
            '`' => &['`', '\''],
            '[' => &[']'],
            '\'' | '‘' | '’' | '‚' | '‛' if !before.is_alphanumeric() => &['\'', '’', '‘'],
            _ => {
                out.push(c);
                before = c;
                continue;
            }
        };
        out.push_str(LEFT_OUT);
        before = '…';
        let mut hidden = String::new();
        loop {
            let Some(inside) = chars.next() else { return out };
            // An apostrophe inside a word ends nothing.
            let is_apostrophe = matches!(inside, '\'' | '’' | '‘');
            if ends.contains(&inside) && !(is_apostrophe && chars.peek().is_some_and(|next| next.is_alphanumeric())) {
                break;
            }
            hidden.push(inside);
        }
        if has_path(&hidden) {
            out.push(PATH);
        } else if has_tell(&hidden) {
            out.push(TOLD);
        }
    }
    out
}

/// How much of the rest of a sentence may still be said.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rest {
    /// Every known word.
    Known,
    /// A word was there after which a secret or a person can stand: [`HARMLESS_AFTER`] alone.
    Harmless,
    /// A path or an address was there. It can have spaces, so nothing more.
    Nothing,
}

/// What an error text may say (`BK-13`): words of [`WORDS`], short numbers, [`LEFT_OUT`], and a full stop where a sentence
/// ended. A text that was cleaned before comes out as it went in.
#[must_use]
pub fn error_text(raw: &str) -> String {
    let mut out = String::new();
    let mut rest = Rest::Known;
    let mut after_number = false;
    for line in without_quotations(raw).split(|c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')) {
        let mut tokens = line.split_whitespace().peekable();
        while let Some(token) = tokens.next() {
            let bare = token.trim_matches(['.', ',', ':', ';', '!', '?', '(', ')']);
            let is_number = bare.bytes().all(|b| b.is_ascii_digit()) && !bare.is_empty();
            let word = known(bare).filter(|word| match rest {
                Rest::Known => !(is_number && after_number),
                Rest::Harmless => HARMLESS_AFTER.contains(&word.as_str()),
                Rest::Nothing => false,
            });
            after_number = is_number;
            if has_path(bare) || bare.contains(PATH) {
                rest = Rest::Nothing;
            } else if rest == Rest::Known && (has_tell(bare) || bare.contains(TOLD)) {
                rest = Rest::Harmless;
            }
            let ends = if tokens.peek().is_none() {
                // What a colon announces can be on the next line.
                !token.ends_with(':')
            } else {
                // A folder's name can have a full stop at its end, and the path goes on after it.
                rest != Rest::Nothing && token.trim_end_matches(')').ends_with(['.', '!', '?', ';'])
            };
            let next = word.as_deref().unwrap_or(LEFT_OUT);
            if next == LEFT_OUT && out.trim_end_matches('.').ends_with(LEFT_OUT) {
                // One mark for all that is left out in a row.
            } else if out.len() + 1 + next.len() + 2 + LEFT_OUT.len() + 1 > MAX_ERROR_TEXT_BYTES {
                // Room for this word, for the mark after it and for its full stop.
                if !out.trim_end_matches('.').ends_with(LEFT_OUT) {
                    out.push(' ');
                    out.push_str(LEFT_OUT);
                }
                if !out.ends_with('.') {
                    out.push('.');
                }
                return out;
            } else {
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(next);
            }
            if ends {
                if !out.ends_with('.') {
                    out.push('.');
                }
                rest = Rest::Known;
                after_number = false;
            }
        }
    }
    if !out.is_empty() && !out.ends_with('.') {
        out.push('.');
    }
    out
}
