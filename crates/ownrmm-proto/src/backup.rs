//! Backup results: the report of `backup.v2`, with stable local job IDs and fixed error categories
//! (`docs/spec/backup-monitoring.md`, `BK-8` to `BK-15`; `docs/spec/protocol.md`, `PR-260` to `PR-262`).
//!
//! Pure. No user-typed job names and no free-form error text cross this wire contract (`D-19`, `Q-247`): the agent
//! classifies `Metadata.LastErrorMessage` locally into [`BackupErrorCategory`] and drops the raw text before building
//! a [`BackupReport`].

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, de};

use crate::encoding::{Id, require};
use crate::error::DecodeError;
use crate::inventory::InventoryTimeSource;
use crate::json::MAX_INT;

/// Optional protocol v1 feature that carries backup reports (`PR-260`).
pub const BACKUP_FEATURE: &str = "backup.v2";

/// Most jobs in one report, over all installations (`PR-261`).
pub const MAX_BACKUP_JOBS: usize = 64;

/// Most installations in one report (`PR-261`).
pub const MAX_BACKUP_INSTALLATIONS: usize = 16;

const MAX_INT_U64: u64 = MAX_INT.unsigned_abs();

/// Whether both peers announced [`BACKUP_FEATURE`] (`PR-260`).
#[must_use]
pub fn backup_negotiated(agent_features: &[String], server_features: &[String]) -> bool {
    let listed = |features: &[String]| features.iter().any(|name| name == BACKUP_FEATURE);
    listed(agent_features) && listed(server_features)
}

/// Whether Duplicati was found on the PC (`PR-261`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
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

/// Fixed error category classified locally on the agent from `Metadata.LastErrorMessage` (`BK-13`, `PR-261`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum BackupErrorCategory {
    /// Passphrase, decryption, encryption, AESCrypt or GPG failure.
    Encryption,
    /// Out of disk/storage space or quota/cap exceeded.
    StorageSpace,
    /// Remote authentication, authorization, credentials or token failure.
    Authentication,
    /// File or backup locked, busy, or in use by another process.
    LockedOrBusy,
    /// Missing/extra remote volumes, fileset mismatch, hash/checksum mismatch, or remote corruption.
    RemoteMissingOrCorrupt,
    /// Local SQLite database malformed, out of sync, or needing recreation.
    LocalDatabase,
    /// Operation cancelled, aborted, interrupted, or timed out.
    CancelledOrTimeout,
    /// DNS, connection, socket, TLS/SSL, proxy, gateway, or HTTP transport error.
    Network,
    /// Local source path missing, permission/access denied, VSS shadow-copy, or local I/O error.
    SourceOrPermission,
    /// Invalid option, parameter, destination URL, backend, or bucket configuration.
    Configuration,
    /// Absent, empty, localized, or unmatched error text.
    Other,
}

impl BackupErrorCategory {
    /// All 11 fixed categories in the closed `backup.v2` enum (`BK-13`).
    pub const ALL: [Self; 11] = [
        Self::Encryption,
        Self::StorageSpace,
        Self::Authentication,
        Self::LockedOrBusy,
        Self::RemoteMissingOrCorrupt,
        Self::LocalDatabase,
        Self::CancelledOrTimeout,
        Self::Network,
        Self::SourceOrPermission,
        Self::Configuration,
        Self::Other,
    ];

    /// The wire word of this category (`BK-13`, `PR-261`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Encryption => "encryption",
            Self::StorageSpace => "storage_space",
            Self::Authentication => "authentication",
            Self::LockedOrBusy => "locked_or_busy",
            Self::RemoteMissingOrCorrupt => "remote_missing_or_corrupt",
            Self::LocalDatabase => "local_database",
            Self::CancelledOrTimeout => "cancelled_or_timeout",
            Self::Network => "network",
            Self::SourceOrPermission => "source_or_permission",
            Self::Configuration => "configuration",
            Self::Other => "other",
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

/// Refuses a removed `backup.v1` member regardless of its JSON value (`PR-261`, `MT-220`).
fn forbid_removed_member<'de, D: Deserializer<'de>>(_: D) -> Result<(), D::Error> {
    Err(de::Error::custom("removed backup.v1 member is not allowed"))
}

/// The last error that Duplicati noted for a job, whatever it was doing (`BK-8`, `BK-13`).
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BackupError {
    /// When, by the PC's own clock.
    pub at_ms: u64,
    /// Fixed error category classified locally on the PC (`BK-13`).
    pub category: BackupErrorCategory,
}

impl<'de> Deserialize<'de> for BackupError {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct RawBackupError {
            at_ms: u64,
            category: BackupErrorCategory,
            #[serde(default, deserialize_with = "forbid_removed_member")]
            text: (),
        }
        let raw = RawBackupError::deserialize(deserializer)?;
        let () = raw.text;
        Ok(Self { at_ms: raw.at_ms, category: raw.category })
    }
}

impl fmt::Debug for BackupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupError").field("category", &self.category).finish_non_exhaustive()
    }
}

/// One backup job, identified solely by Duplicati's stable local integer ID (`BK-11`, `PR-261`).
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct BackupJob {
    /// Duplicati's own stable local integer ID (`Backup.ID`).
    pub job_id: u64,
    /// Its last run.
    pub last_run: BackupRun,
    /// The end of the newest run that is known to have made a backup (`BK-10`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_completed_ms: Option<u64>,
    /// The last error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<BackupError>,
}

impl<'de> Deserialize<'de> for BackupJob {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct RawBackupJob {
            job_id: u64,
            last_run: BackupRun,
            #[serde(default)]
            last_completed_ms: Option<u64>,
            #[serde(default)]
            last_error: Option<BackupError>,
            #[serde(default, deserialize_with = "forbid_removed_member")]
            name: (),
            #[serde(default, deserialize_with = "forbid_removed_member")]
            name_withheld: (),
        }
        let raw = RawBackupJob::deserialize(deserializer)?;
        let ((), ()) = (raw.name, raw.name_withheld);
        Ok(Self {
            job_id: raw.job_id,
            last_run: raw.last_run,
            last_completed_ms: raw.last_completed_ms,
            last_error: raw.last_error,
        })
    }
}

impl fmt::Debug for BackupJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupJob")
            .field("job_id", &self.job_id)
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

impl BackupJob {
    fn validate(&self) -> Result<(), DecodeError> {
        require(self.job_id <= MAX_INT_U64)?;
        require(self.last_completed_ms.is_none_or(|ms| ms <= MAX_INT_U64))?;
        require(self.last_run.outcome != BackupOutcome::Never || self.last_completed_ms.is_none())?;
        if let Some(error) = &self.last_error {
            require(error.at_ms <= MAX_INT_U64)?;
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
