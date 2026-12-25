//! The names and numbers of the agent's own update: `docs/spec/self-update.md` (`UP-n`).
//!
//! What the agent, its recovery service and the server have to agree on, and the decisions that need no operating
//! system: [`UpdateRecord`] judges an offer by what the PC remembers, and [`recover`] is the table of `UP-25`. Both are
//! held against the files under `fixtures/update/`.

mod record;
mod recovery;
mod self_check;

use serde::{Deserialize, Serialize};

pub use record::{Outcome, RECORD_BYTES, RefusedOffer, UpdateRecord};
pub use recovery::{Boot, Found, Installer, Phase, Program, Sighting, Step, SwapMoment, phase, recover};
pub use self_check::{KNOWS_FLOOR, KNOWS_MODE, NEVER_EXCUSED, SELF_CHECK_BYTES, SelfCheckAnswer, SelfCheckNeeds};

/// The feature of `update.offer` and `update.status` (`PR-209`).
pub const UPDATE_FEATURE: &str = "update.v1";

/// A candidate has this long, in awake time from right before its start, to be healthy (`UP-17`).
pub const HEALTH_DEADLINE_MS: u64 = 90_000;
/// A candidate's process has to run for this long before the update is finished (`UP-18`).
pub const HEALTHY_RUN_MS: u64 = 30_000;
/// The newest acknowledged heartbeat may be this old when a swap begins (`UP-13`).
pub const FRESH_ACK_MS: u64 = 10_000;
/// The candidate's self-check has to answer within this time (`UP-9`).
pub const SELF_CHECK_MS: u64 = 30_000;
/// A whole download may take this long (`UP-7`).
pub const DOWNLOAD_MS: u64 = 60 * 60_000;
/// This many downloads may begin in [`DOWNLOAD_WINDOW_MS`] of awake time (`UP-7`).
pub const DOWNLOADS: usize = 3;
/// See [`DOWNLOADS`].
pub const DOWNLOAD_WINDOW_MS: u64 = 24 * 60 * 60_000;
/// How long a verified release waits for a moment in which the swap may begin (`UP-13`).
pub const IDLE_WAIT_MS: u64 = 6 * 60 * 60_000;
/// This many swaps in a row that end as `failed` raise the bar (`UP-7`).
pub const FAILED_SWAPS: u32 = 5;
/// A swap begins at most this long after `prepared` was written (`UP-14`).
pub const PREPARED_MS: u64 = 60_000;
/// How often the recovery service gives a sign of life (`UP-16`).
pub const SIGN_OF_LIFE_MS: u64 = 30_000;
/// Without a sign of life for this long the agent ends an update itself (`UP-24`).
pub const ABANDONED_MS: u64 = 10 * 60_000;
/// The recovery service waits for Windows Installer this long in all, once for each update (`UP-25`).
pub const INSTALLER_WAIT_MS: u64 = 10 * 60_000;
/// A manifest retires at most this many release keys (`UP-4`).
pub const MANIFEST_RETIRED_KEYS: usize = 8;
/// A PC remembers at most this many retired release keys (`UP-3`).
pub const RECORD_RETIRED_KEYS: usize = 32;
/// The largest transaction record (`UP-12`).
pub const TRANSACTION_BYTES: usize = 16 * 1024;

/// The state of an update that has been handed to the recovery service (`UP-15`). Each is on the disk before what it
/// announces begins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionState {
    /// Everything lies ready, and the predecessor runs.
    Prepared,
    /// The predecessor is being stopped, and the candidate may be in place.
    Swapping,
    /// The candidate was started, and the deadline runs.
    Probation,
    /// The predecessor goes back. The version is barred by now if this rollback bars.
    Restoring,
    /// The predecessor is in place and has been checked.
    Restored,
    /// The candidate is the agent now.
    Committed,
    /// No program that can be trusted is in place (`UP-23`).
    Quarantined,
}

impl TransactionState {
    /// Every state.
    pub const ALL: [Self; 7] = [
        Self::Prepared,
        Self::Swapping,
        Self::Probation,
        Self::Restoring,
        Self::Restored,
        Self::Committed,
        Self::Quarantined,
    ];
}

/// Why an offer was refused by a check that a manifest alone does not answer (`UP-6`, `PR-130`). The others are
/// [`crate::manifest::ManifestError::reason`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateRefusal {
    /// The update record is there and cannot be read (`UP-3`).
    RecordUnreadable,
    /// Another update is under way (`PR-130`).
    Busy,
    /// The key that signed it was retired on this PC (`UP-4`).
    RetiredKey,
    /// The update record has no place for the keys that it retires (`UP-3`).
    RecordFull,
    /// The version is not above the one this PC rolled back from (`UP-3`, `UP-21`).
    PreviouslyFailed,
    /// Three downloads began in the last 24 hours (`UP-7`).
    TooOften,
    /// There is no room for the candidate and two copies of the predecessor.
    DiskFull,
}

impl UpdateRefusal {
    /// Every one.
    pub const ALL: [Self; 7] = [
        Self::RecordUnreadable,
        Self::Busy,
        Self::RetiredKey,
        Self::RecordFull,
        Self::PreviouslyFailed,
        Self::TooOften,
        Self::DiskFull,
    ];

    /// Its name in `update.status` (`PR-102`).
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::RecordUnreadable => "record_unreadable",
            Self::Busy => "busy",
            Self::RetiredKey => "retired_key",
            Self::RecordFull => "record_full",
            Self::PreviouslyFailed => "previously_failed",
            Self::TooOften => "too_often",
            Self::DiskFull => "disk_full",
        }
    }
}

/// Why an update ended as `failed`. Nothing is barred but by the fifth in a row (`UP-7`, `UP-21`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateFailure {
    /// The download was cut off or took too long (`UP-7`).
    Download,
    /// The file has another size than the manifest says (`PR-101`).
    SizeMismatch,
    /// The file has another SHA-256 than the manifest says (`PR-101`).
    HashMismatch,
    /// The candidate did not pass its self-check (`UP-9`).
    SelfCheck,
    /// Windows, or a security product on it, did not allow the candidate to start for its self-check (`UP-9`).
    NotAllowed,
    /// Something could not be laid ready (`UP-10` to `UP-12`, `UP-14`).
    NotPrepared,
    /// There was no moment without a job for 6 hours (`UP-13`).
    NeverIdle,
    /// There was no space left for the file or for a state (`UP-15`).
    DiskFull,
    /// The predecessor did not stop (`UP-15`).
    StopTimeout,
    /// Windows did not let the program be replaced (`UP-15`).
    SwapDenied,
    /// A cut or a crash before the candidate was started (`UP-25`).
    Interrupted,
    /// The installer package put another program in place (`PK-26`).
    Superseded,
}

impl UpdateFailure {
    /// Every one.
    pub const ALL: [Self; 12] = [
        Self::Download,
        Self::SizeMismatch,
        Self::HashMismatch,
        Self::SelfCheck,
        Self::NotAllowed,
        Self::NotPrepared,
        Self::NeverIdle,
        Self::DiskFull,
        Self::StopTimeout,
        Self::SwapDenied,
        Self::Interrupted,
        Self::Superseded,
    ];

    /// Its name in `update.status` (`PR-102`).
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Download => "download",
            Self::SizeMismatch => "size_mismatch",
            Self::HashMismatch => "hash_mismatch",
            Self::SelfCheck => "self_check",
            Self::NotAllowed => "not_allowed",
            Self::NotPrepared => "not_prepared",
            Self::NeverIdle => "never_idle",
            Self::DiskFull => "disk_full",
            Self::StopTimeout => "stop_timeout",
            Self::SwapDenied => "swap_denied",
            Self::Interrupted => "interrupted",
            Self::Superseded => "superseded",
        }
    }
}

/// Why the predecessor was put back. Each bars the version (`UP-21`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackReason {
    /// Windows could not start the candidate.
    NotStarted,
    /// The candidate's process ended.
    Exited,
    /// The deadline passed, and the candidate had not reached the server.
    TimeoutConnect,
    /// The deadline passed, and the server had not accepted the candidate's handshake.
    TimeoutWelcome,
    /// The deadline passed without an acknowledged heartbeat.
    TimeoutAck,
    /// The PC restarted during the probation (`UP-22`), or was cut off when the candidate may have been started (`UP-25`).
    Restarted,
    /// The program in place was no longer the candidate.
    ProgramChanged,
    /// The transaction record could not be read (`UP-25`).
    RecordUnreadable,
}

impl RollbackReason {
    /// Every one.
    pub const ALL: [Self; 8] = [
        Self::NotStarted,
        Self::Exited,
        Self::TimeoutConnect,
        Self::TimeoutWelcome,
        Self::TimeoutAck,
        Self::Restarted,
        Self::ProgramChanged,
        Self::RecordUnreadable,
    ];

    /// Its name in `update.status` (`PR-102`).
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::NotStarted => "not_started",
            Self::Exited => "exited",
            Self::TimeoutConnect => "timeout_connect",
            Self::TimeoutWelcome => "timeout_welcome",
            Self::TimeoutAck => "timeout_ack",
            Self::Restarted => "restarted",
            Self::ProgramChanged => "program_changed",
            Self::RecordUnreadable => "record_unreadable",
        }
    }
}

/// The one reason that goes with `installed`: no copy of the predecessor could be trusted, so the candidate stayed
/// without having proved itself (`UP-23`).
pub const NO_PREDECESSOR: &str = "no_predecessor";
