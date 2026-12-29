//! Rules and their occurrences: schedules, enrollment scripts and triggered remediations (`MT-89`, `MT-146`
//! to `MT-153`, `AL-45`).
//!
//! A rule makes jobs without an operator's request, and with its author's authority. Three transactions do
//! it, and a crash between two of them loses nothing and repeats nothing:
//!
//! 1. A sweep leases a due schedule, and [`TenantTx::record_due_schedule`] records its occurrence and moves
//!    the schedule on. An enrollment or an alert records its own as its transaction commits (`MT-152`).
//! 2. A sweep leases a waiting occurrence, and [`TenantTx::begin_rule_run`] locks everything the run's
//!    authority rests on and says what is to be done.
//! 3. In that same transaction [`TenantTx::make_rule_jobs`] makes one batch of jobs, or
//!    [`TenantTx::stop_rule`] stops the rule, raises its alert and ends the occurrence.
//!
//! The caller passes in the time and the identifiers of schedules' occurrences and of jobs, and commits. The
//! audit entries and the alert are made here, so that no caller can leave one out (`MT-153`).

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::alert::{AlertKind, alert_event_id, alert_incident_id};
use ownrmm_proto::api::{ScriptParameter, resolve_library_parameters};
use ownrmm_proto::audit::{AuditActor, AuditChain, AuditEntry};
use ownrmm_proto::encoding::{Id, OsFamily, hex_encode, sha256};
use ownrmm_proto::job::interpreter_supports_os;
use ownrmm_proto::json::{self, MAX_INT, Value};
use sqlx::Connection as _;
use sqlx::types::Uuid;

use crate::audit::AuditRecord;
use crate::authority::{self, ALL, Hold, Place};
use crate::convert;
use crate::devices::LockedRunDevice;
use crate::error::{Error, ErrorKind};
use crate::jobs::{NewJob, RuleOrigin, interpreter_name, worst_case_result_audit_bytes};
use crate::library::ScriptVersionRecord;
use crate::platform::Operator;
use crate::policy::{PolicyTarget, parse_ring, ring_str};
use crate::scope::{Role, TenantTx};
use crate::signing::SealedSignature;

/// Rules one tenant may have, deleted ones not counted (`MT-146`).
pub const RULES_PER_TENANT: u32 = 200;

/// The most rules in one page of [`TenantTx::list_rules`] (`MT-155`).
pub const RULES_PAGE: u32 = 100;

/// Occurrences in one page of [`TenantTx::list_rule_runs`] when nobody asks for a number (`MT-155`).
pub const RULE_RUNS_PAGE: u32 = 50;

/// The most occurrences in one page of [`TenantTx::list_rule_runs`] (`MT-155`).
pub const RULE_RUNS_PAGE_MAX: u32 = 200;

/// Devices one transaction makes jobs for (`MT-148`).
pub const RULE_BATCH_DEVICES: u32 = 100;

/// The cooldown a rule gets when nobody chooses one (`MT-150`).
pub const RULE_COOLDOWN_DEFAULT_S: u32 = 3_600;

/// The cutoff a rule gets when nobody chooses one: runs for one device in 24 hours (`MT-150`).
pub const RULE_CUTOFF_DEFAULT_RUNS: u32 = 5;

/// How late an occurrence may start when nobody chooses it (`MT-147`).
pub const RULE_LATE_LIMIT_DEFAULT_S: u32 = 3_600;

/// The same for an enrollment, which happens once (`MT-148`).
pub const RULE_LATE_LIMIT_ENROLLMENT_DEFAULT_S: u32 = 86_400;

/// The window in which the cutoff counts a rule's runs for one device (`MT-150`).
const CUTOFF_WINDOW_MS: i64 = 24 * 60 * 60 * 1_000;

/// `invalid_parameter_value`: what PostgreSQL answers to a time zone it does not know.
const INVALID_PARAMETER: &str = "22023";

/// Domain separation prefix of the identifier of an occurrence that an event set off (`MT-152`).
const OCCURRENCE_ID_TAG: &[u8] = b"ownrmm.v1.rule_occurrence\0";

/// What the identifier of a statement's row is hashed with.
const STATEMENT_ID_TAG: &[u8] = b"ownrmm.v1.rule_statement\0";

/// The largest text `rules.parameters` may hold; the column's own constraint has the same number.
const PARAMETERS_BYTES: usize = 131_072;

/// The version of a library script that a rule runs (`MT-15`, `MT-89`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleScript {
    /// A version in this tenant's library.
    Tenant(Id),
    /// A version in the global library.
    Global(Id),
}

/// When a schedule is due (`MT-147`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSchedule {
    /// The weekdays, one bit each, Monday the lowest.
    pub weekdays: u8,
    /// The minute of the local day: 0 to 1439.
    pub local_minute: u16,
    /// The time zone's name in PostgreSQL's time-zone data.
    pub time_zone: String,
}

/// What sets a rule off (`MT-146`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleTrigger {
    /// Set times.
    Schedule(RuleSchedule),
    /// A device that enrolls.
    Enrollment,
    /// An alert of this kind that opens.
    Alert(AlertKind),
}

impl RuleTrigger {
    /// The stored name of the trigger.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Schedule(_) => "schedule",
            Self::Enrollment => "enrollment",
            Self::Alert(_) => "alert",
        }
    }
}

/// Everything about a rule that an operator chooses.
///
/// `Debug` shows the parameters' names and not their values.
#[derive(Clone, PartialEq, Eq)]
pub struct RuleDefinition {
    /// Its name, unique among the tenant's rules.
    pub name: String,
    /// What it runs.
    pub script: RuleScript,
    /// The values of the script's declared parameters. None is secret (`MT-151`).
    pub parameters: BTreeMap<String, String>,
    /// What sets it off.
    pub trigger: RuleTrigger,
    /// Which devices it runs on, or answers for.
    pub target: PolicyTarget,
    /// How long one device is left alone after a job of this rule (`MT-150`).
    pub cooldown_s: u32,
    /// How many jobs in 24 hours for one device stop the rule when one more is due (`MT-150`).
    pub cutoff_runs: u32,
    /// How late an occurrence may still make jobs (`MT-147`).
    pub late_limit_s: u32,
    /// How long each job is offered (`PR-84`).
    pub job_life_s: u32,
}

impl std::fmt::Debug for RuleDefinition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuleDefinition")
            .field("name", &self.name)
            .field("script", &self.script)
            .field("parameters", &self.parameters.keys().collect::<Vec<_>>())
            .field("trigger", &self.trigger)
            .field("target", &self.target)
            .field("cooldown_s", &self.cooldown_s)
            .field("cutoff_runs", &self.cutoff_runs)
            .field("late_limit_s", &self.late_limit_s)
            .field("job_life_s", &self.job_life_s)
            .finish()
    }
}

/// Why the server stopped a rule (`MT-89`, `MT-148`, `MT-150`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleStopReason {
    /// Its author is disabled.
    AuthorDisabled,
    /// Its author holds no role here that could start the script.
    AuthorNotPermitted,
    /// The script's version is no longer approved for technicians.
    VersionNotApproved,
    /// The script is archived.
    ScriptArchived,
    /// It was set off again for a device it had already run on too often.
    LoopCutoff,
    /// PostgreSQL no longer knows its time zone.
    TimeZoneUnknown,
    /// Its parameters no longer fit its version, which `MT-151` rules out unless the program changed.
    ParametersRefused,
    /// The server's own judgement of section 10 or of the offer refused it.
    RefusedByServer,
    /// The tenant requires signatures, and nobody has signed it (`MT-170`).
    NotSigned,
    /// Its signature has reached its end date.
    SignatureEnded,
    /// Its signature is no longer good: the signer's key is not on the tenant's list, or it does not fit the rule any more.
    SignatureRefused,
    /// An operator took its signature back (`MT-178`).
    SignatureWithdrawn,
}

impl RuleStopReason {
    /// The stored name of the reason.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthorDisabled => "author_disabled",
            Self::AuthorNotPermitted => "author_not_permitted",
            Self::VersionNotApproved => "version_not_approved",
            Self::ScriptArchived => "script_archived",
            Self::LoopCutoff => "loop_cutoff",
            Self::TimeZoneUnknown => "time_zone_unknown",
            Self::ParametersRefused => "parameters_refused",
            Self::RefusedByServer => "refused_by_server",
            Self::NotSigned => "not_signed",
            Self::SignatureEnded => "signature_ended",
            Self::SignatureRefused => "signature_refused",
            Self::SignatureWithdrawn => "signature_withdrawn",
        }
    }

    fn parse(text: &str) -> Result<Self, Error> {
        [
            Self::AuthorDisabled,
            Self::AuthorNotPermitted,
            Self::VersionNotApproved,
            Self::ScriptArchived,
            Self::LoopCutoff,
            Self::TimeZoneUnknown,
            Self::ParametersRefused,
            Self::RefusedByServer,
            Self::NotSigned,
            Self::SignatureEnded,
            Self::SignatureRefused,
            Self::SignatureWithdrawn,
        ]
        .into_iter()
        .find(|reason| reason.as_str() == text)
        .ok_or_else(|| Error::new(ErrorKind::Invalid, "a stored stop reason is not known"))
    }
}

/// A rule as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRecord {
    /// Its identifier.
    pub id: Id,
    /// What an operator chose.
    pub definition: RuleDefinition,
    /// Whether it can be set off.
    pub enabled: bool,
    /// Why and when the server stopped it, if it did.
    pub stopped: Option<(RuleStopReason, u64)>,
    /// When a schedule is due next.
    pub next_due_ms: Option<u64>,
    /// Grows with every change of the rule. Its occurrences belong to one revision.
    pub revision: u64,
    /// Who created it.
    pub created_by: Id,
    /// When.
    pub created_ms: u64,
    /// The operator with whose authority it runs (`MT-89`): the last who saved it.
    pub author: Id,
    /// When it last changed.
    pub updated_ms: u64,
    /// The signature that covers it (`MT-169`). It is of the definition above: a change of that takes it away.
    pub signature: Option<RuleSignature>,
}

/// What became of a rule whose signature was taken back, with its name (`MT-177`, item 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleWithdrawal {
    /// It ran by that signature, and is stopped.
    Stopped(String),
    /// It was not enabled. If it had a signature, that is gone.
    Dropped(String),
    /// It is enabled and had no signature. It stays so.
    Unsigned(String),
    /// It has a later signature, which stays.
    Later(String),
    /// There is no such rule here.
    Unknown,
}

/// What is known of a rule's signature without its statements (`MT-169`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSignature {
    /// When it was signed, by the signer's clock.
    pub signed_ms: u64,
    /// Its end date.
    pub until_ms: u64,
    /// The signing key's short name.
    pub key_id: String,
    /// The operator who had it signed.
    pub by: Id,
}

/// The signature of a rule, to be stored (`MT-169`). The caller has verified every statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRuleSignature {
    /// When it was signed, by the signer's clock.
    pub signed_ms: u64,
    /// Its end date.
    pub until_ms: u64,
    /// The signing key's short name.
    pub key_id: String,
    /// The statements.
    pub statements: RuleStatements,
}

/// The statements of a rule's signature, each an envelope as text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleStatements {
    /// One for every device of the tenant.
    EveryDevice(String),
    /// One for each of these devices, with the name that was signed.
    Devices(Vec<(Id, String, String)>),
}

/// Why a rule was not saved (`MT-151`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleRefusal {
    /// No such version in this tenant's library or the global one.
    VersionNotFound,
    /// The version is not approved for technicians.
    VersionNotApproved,
    /// The script is archived.
    ScriptArchived,
    /// The version declares a secret parameter (Q-39; `PR-144`, item 6).
    SecretParameter,
    /// The parameters are not what the version declares.
    Parameters,
    /// The target does not exist in this tenant, is a device that is gone, or is not one for this trigger.
    Target,
    /// No schedule can be made of these weekdays, this minute and this time zone.
    Schedule,
    /// An alert of this kind names no device that a job could reach.
    AlertKind,
    /// A limit is out of its range.
    Limit,
    /// The name is empty, too long, padded or holds a control character.
    Name,
    /// The tenant requires signatures, and none that is good covers this rule (`MT-170`, item 1).
    NeedsSignature,
    /// An earlier signature of this rule has a later time, so a PC would refuse this one (`MT-169`, item 4).
    SignedLater,
}

/// What every job of a rule that was saved would offer, for the server to measure the frame with (`MT-155`,
/// item 6).
///
/// `Debug` shows the names of the environment and not its values.
#[derive(Clone, PartialEq, Eq)]
pub struct RuleOffer {
    /// The version it runs, whose row this transaction holds.
    pub version: ScriptVersionRecord,
    /// The environment its parameters give.
    pub env: BTreeMap<String, String>,
}

impl std::fmt::Debug for RuleOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuleOffer")
            .field("version", &self.version)
            .field("env", &self.env.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// What the script and the target of a rule are called, for a person who reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleNames {
    /// The script whose version the rule runs.
    pub script: Id,
    /// Its name.
    pub script_name: String,
    /// The version's number.
    pub script_version: u32,
    /// The name of the site or the tag, or the hostname of the device, that the rule is for. `None` for the
    /// other levels, and for a device that never gave one. A hostname is an endpoint's text.
    pub target: Option<String>,
}

/// What set an occurrence off (`MT-146`, item 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleRunCause {
    /// A slot of the schedule.
    Schedule {
        /// The slot.
        scheduled_ms: u64,
        /// The earliest slot it stands for, when that is another one (`MT-147`, item 5).
        first_missed_ms: Option<u64>,
    },
    /// A device that enrolled.
    Enrollment {
        /// The device.
        device: Id,
    },
    /// An alert that opened, or opened again.
    Alert {
        /// The device it is about.
        device: Id,
        /// The alert.
        alert: Id,
    },
}

/// Where an occurrence stands (`MT-146`, item 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleRunStatus {
    /// It waits for a worker, or has devices left.
    Pending,
    /// Every device was considered.
    Dispatched,
    /// Its deadline came first.
    Missed,
    /// It stopped its rule.
    Stopped,
    /// The rule changed, its alert resolved, or the tenant was archived.
    Cancelled,
}

impl RuleRunStatus {
    fn parse(text: &str) -> Result<Self, Error> {
        Ok(match text {
            "pending" => Self::Pending,
            "dispatched" => Self::Dispatched,
            "missed" => Self::Missed,
            "stopped" => Self::Stopped,
            "cancelled" => Self::Cancelled,
            _ => return Err(stored("a stored occurrence status is not known")),
        })
    }
}

/// One occurrence of a rule, as its page lists it (`MT-155`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRunRecord {
    /// Its identifier.
    pub id: Id,
    /// The revision of the rule that was set off.
    pub rule_revision: u64,
    /// What set it off.
    pub cause: RuleRunCause,
    /// Where it stands.
    pub status: RuleRunStatus,
    /// When it was recorded.
    pub created_ms: u64,
    /// When it ended, if it did.
    pub closed_ms: Option<u64>,
    /// How many devices it considered.
    pub devices_considered: u32,
    /// How many jobs it made.
    pub jobs_made: u32,
    /// How many devices were in their cooldown (`MT-150`).
    pub skipped_cooldown: u32,
    /// How many devices could not run the script, or had left the target (`MT-148`, item 5).
    pub skipped_ineligible: u32,
    /// Devices that the rule's signature does not cover (`MT-170`, item 4).
    pub skipped_unsigned: u32,
}

/// What came of creating or saving a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveRuleOutcome {
    /// It is stored as this, and each of its jobs will offer that.
    Saved(Box<RuleRecord>, Box<RuleOffer>),
    /// `MT-151` refuses it.
    Refused(RuleRefusal),
    /// Another rule of the tenant has the name.
    DuplicateName,
    /// The tenant has [`RULES_PER_TENANT`] rules.
    LimitReached,
    /// There is no such rule, or it is deleted.
    NotFound,
    /// The rule has another revision than the caller read.
    Changed,
}

/// What sets off a rule that is no schedule (`MT-146`, item 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RuleEvent {
    /// This device enrolled.
    Enrollment {
        /// The device.
        device: Id,
    },
    /// This alert opened, or opened again.
    Alert {
        /// The alert's kind.
        kind: AlertKind,
        /// The device the alert is about.
        device: Id,
        /// The alert.
        alert: Id,
        /// Its `opened` or `reopened` event.
        event: Id,
    },
}

/// What came of [`TenantTx::record_rule_event`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleEventOutcome {
    /// The occurrence waits for the sweep.
    Recorded,
    /// This event has set off this rule before.
    AlreadyRecorded,
    /// The rule is gone, disabled, for something else or for other devices.
    NotSetOff,
}

/// What came of [`TenantTx::record_due_schedule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DueScheduleOutcome {
    /// Nothing is due: the rule changed after the sweep, or another worker was first.
    NotDue,
    /// One occurrence was recorded and the schedule moved on.
    Recorded {
        /// The slot it is for.
        scheduled_ms: u64,
        /// The earliest slot it stands for, when that is another one.
        first_missed_ms: Option<u64>,
        /// Whether it came too late to make any job.
        missed: bool,
    },
    /// The slot had its occurrence already; the schedule moved on.
    AlreadyRecorded,
    /// The rule cannot go on: it is stopped, and its alert is raised (`MT-89`).
    Stopped(RuleStopReason),
}

/// What [`TenantTx::begin_rule_run`] found. In every case but `Ready` nothing is left to do but commit.
#[derive(Debug)]
pub enum RuleRunStep {
    /// The occurrence is closed, gone, or was moved on by another worker. Nothing was changed.
    Nothing,
    /// The tenant is archived. Nothing was changed.
    Archived,
    /// The rule changed after the occurrence was recorded, or its alert has resolved: the occurrence is
    /// closed as `cancelled`.
    Cancelled,
    /// Its deadline has come: the occurrence is closed as `missed`.
    Missed,
    /// Every row the run rests on is locked, and it is to be judged.
    Ready(Box<LockedRuleRun>),
}

/// One batch of one occurrence, with every row it rests on locked in the transaction that made this value.
#[derive(Debug)]
pub struct LockedRuleRun {
    occurrence: Uuid,
    rule_uuid: Uuid,
    /// When the schedule's next slot comes, which its jobs do not outlive (`PR-81`).
    superseded: Option<i64>,
    scheduled: Option<i64>,
    rule: RuleRecord,
    author: Operator,
    role: Option<Role>,
    version: ScriptVersionRecord,
    /// Whether the tenant requires signatures, read under its row (`MT-170`).
    signed_scripts: bool,
    /// When the run is judged.
    now: i64,
    /// The devices of the batch, and whether each may have a job for all but `MT-150`.
    devices: Vec<(LockedRunDevice, Standing)>,
    /// The statement for every device, when the rule is signed so.
    for_every_device: Option<String>,
    /// The statement for one device of the batch each, when it is signed for some.
    for_devices: BTreeMap<Id, String>,
    /// How many devices this batch considers, and the last that was picked.
    considered: usize,
    last: Option<Uuid>,
    /// Whether these are the last devices of the occurrence.
    ends: bool,
}

/// Whether a device of a batch may have a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// It may, but for `MT-150`.
    Eligible,
    /// Not this one (`MT-148`, item 5).
    Ineligible,
    /// The rule's signature does not cover it, or covers it under another name (`MT-170`, item 4).
    Unsigned,
}

impl LockedRuleRun {
    /// The rule.
    #[must_use]
    pub fn rule(&self) -> &RuleRecord {
        &self.rule
    }

    /// The rule's author, read under the lock of their row.
    #[must_use]
    pub fn author(&self) -> &Operator {
        &self.author
    }

    /// The author's role in this tenant; `None` for a `super_admin`, who holds none (`MT-66`), and for an
    /// operator who has none left.
    #[must_use]
    pub fn author_role(&self) -> Option<Role> {
        self.role
    }

    /// The version it runs.
    #[must_use]
    pub fn version(&self) -> &ScriptVersionRecord {
        &self.version
    }

    /// How many job identifiers [`TenantTx::make_rule_jobs`] may need.
    #[must_use]
    pub fn devices(&self) -> usize {
        self.devices.iter().filter(|(_, standing)| *standing == Standing::Eligible).count()
    }

    /// One statement of the rule's signature, for the server to compare with the rule. `None` when it is not signed, or for
    /// no device of this batch.
    #[must_use]
    pub fn statement(&self) -> Option<&str> {
        self.for_every_device.as_deref().or_else(|| self.for_devices.values().next().map(String::as_str))
    }

    /// The slot that the occurrence is for, when a schedule made it.
    #[must_use]
    pub fn scheduled_ms(&self) -> Option<u64> {
        self.scheduled.and_then(|slot| u64::try_from(slot).ok())
    }

    /// The reason of `MT-148`, item 4, or of `MT-170`, for which this rule must stop, if there is one. No job is made while
    /// this is not `None`, whatever the caller decides.
    #[must_use]
    pub fn must_stop(&self) -> Option<RuleStopReason> {
        if self.author.disabled {
            Some(RuleStopReason::AuthorDisabled)
        } else if !self.author.is_super_admin
            && !matches!(self.role, Some(Role::SuperAdmin | Role::TenantAdmin | Role::Technician))
        {
            Some(RuleStopReason::AuthorNotPermitted)
        } else if !self.version.approved_for_technicians {
            Some(RuleStopReason::VersionNotApproved)
        } else if self.version.script_archived_ms.is_some() {
            Some(RuleStopReason::ScriptArchived)
        } else {
            signature_stops(&self.rule, self.signed_scripts, self.now)
        }
    }
}

/// What came of [`TenantTx::make_rule_jobs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleRunOutcome {
    /// The batch is done.
    Made {
        /// Each job that was made, with its device.
        jobs: Vec<(Id, Id)>,
        /// Whether the occurrence is closed. If not, its next batch waits for the sweep.
        closed: bool,
    },
    /// The rule must stop (`MT-150`). Nothing was changed: the caller goes on with [`TenantTx::stop_rule`].
    MustStop {
        /// Why.
        reason: RuleStopReason,
        /// The device it was set off for too often, for [`RuleStopReason::LoopCutoff`].
        device: Option<Id>,
    },
}

/// The columns of a rule as they are read.
struct RuleRow {
    id: Uuid,
    name: String,
    tenant_script_version_id: Option<Uuid>,
    global_script_version_id: Option<Uuid>,
    parameters_json: String,
    trigger: String,
    weekdays: Option<i16>,
    local_minute: Option<i16>,
    time_zone: Option<String>,
    alert_kind: Option<String>,
    level: String,
    site_id: Option<Uuid>,
    ring: Option<String>,
    tag_id: Option<Uuid>,
    device_id: Option<Uuid>,
    cooldown_s: i32,
    cutoff_runs: i32,
    late_limit_s: i32,
    job_life_s: i32,
    enabled: bool,
    stop_reason: Option<String>,
    stopped_ms: Option<i64>,
    next_due_ms: Option<i64>,
    revision: i64,
    created_by: Uuid,
    created_ms: i64,
    author_operator_id: Uuid,
    updated_ms: i64,
    signed_ms: Option<i64>,
    signed_until_ms: Option<i64>,
    signed_key_id: Option<String>,
    signed_by: Option<Uuid>,
}

/// Why a rule's signature, or the lack of one, stops it (`MT-170`).
fn signature_stops(rule: &RuleRecord, required: bool, now: i64) -> Option<RuleStopReason> {
    match &rule.signature {
        None => required.then_some(RuleStopReason::NotSigned),
        Some(signature) => {
            let ended = i64::try_from(signature.until_ms).is_ok_and(|until| until <= now);
            ended.then_some(RuleStopReason::SignatureEnded)
        }
    }
}

fn stored(context: &'static str) -> Error {
    Error::new(ErrorKind::Invalid, context)
}

fn parse_parameters(text: &str) -> Result<BTreeMap<String, String>, Error> {
    let Ok(Value::Object(map)) = json::parse(text.as_bytes(), 2 * PARAMETERS_BYTES) else {
        return Err(stored("a rule's stored parameters are not an object"));
    };
    map.into_iter()
        .map(|(name, value)| match value {
            Value::Str(value) => Ok((name, value)),
            _ => Err(stored("a rule's stored parameter is not text")),
        })
        .collect()
}

impl RuleRow {
    fn record(self) -> Result<RuleRecord, Error> {
        let script = match (self.tenant_script_version_id, self.global_script_version_id) {
            (Some(version), None) => RuleScript::Tenant(convert::id(version)),
            (None, Some(version)) => RuleScript::Global(convert::id(version)),
            _ => return Err(stored("a rule names no version, or two")),
        };
        let trigger = match (self.trigger.as_str(), self.weekdays, self.local_minute, self.time_zone, self.alert_kind) {
            ("schedule", Some(weekdays), Some(local_minute), Some(time_zone), None) => {
                RuleTrigger::Schedule(RuleSchedule {
                    weekdays: u8::try_from(weekdays).map_err(|_| stored("a rule's weekdays are out of range"))?,
                    local_minute: u16::try_from(local_minute)
                        .map_err(|_| stored("a rule's local minute is out of range"))?,
                    time_zone,
                })
            }
            ("enrollment", None, None, None, None) => RuleTrigger::Enrollment,
            ("alert", None, None, None, Some(kind)) => RuleTrigger::Alert(
                AlertKind::parse(&kind).ok_or_else(|| stored("a rule's stored alert kind is not known"))?,
            ),
            _ => return Err(stored("a rule's trigger is not one of its shapes")),
        };
        let target = match (self.level.as_str(), self.site_id, self.ring, self.tag_id, self.device_id) {
            ("tenant", None, None, None, None) => PolicyTarget::Tenant,
            ("site", Some(site), None, None, None) => PolicyTarget::Site(convert::id(site)),
            ("ring", None, Some(ring), None, None) => PolicyTarget::Ring(parse_ring(&ring)?),
            ("tag", None, None, Some(tag), None) => PolicyTarget::Tag(convert::id(tag)),
            ("device", None, None, None, Some(device)) => PolicyTarget::Device(convert::id(device)),
            _ => return Err(stored("a rule's target is not one of its shapes")),
        };
        let number = |value: i32| u32::try_from(value).map_err(|_| stored("a rule's stored limit is negative"));
        let stopped = match (self.stop_reason, self.stopped_ms) {
            (Some(reason), Some(at)) => Some((RuleStopReason::parse(&reason)?, convert::unsigned(at)?)),
            (None, None) => None,
            _ => return Err(stored("a rule's stop has half its columns")),
        };
        Ok(RuleRecord {
            id: convert::id(self.id),
            definition: RuleDefinition {
                name: self.name,
                script,
                parameters: parse_parameters(&self.parameters_json)?,
                trigger,
                target,
                cooldown_s: number(self.cooldown_s)?,
                cutoff_runs: number(self.cutoff_runs)?,
                late_limit_s: number(self.late_limit_s)?,
                job_life_s: number(self.job_life_s)?,
            },
            enabled: self.enabled,
            stopped,
            next_due_ms: self.next_due_ms.map(convert::unsigned).transpose()?,
            revision: convert::unsigned(self.revision)?,
            created_by: convert::id(self.created_by),
            created_ms: convert::unsigned(self.created_ms)?,
            author: convert::id(self.author_operator_id),
            updated_ms: convert::unsigned(self.updated_ms)?,
            signature: match (self.signed_ms, self.signed_until_ms, self.signed_key_id, self.signed_by) {
                (Some(signed), Some(until), Some(key_id), Some(by)) => Some(RuleSignature {
                    signed_ms: convert::unsigned(signed)?,
                    until_ms: convert::unsigned(until)?,
                    key_id,
                    by: convert::id(by),
                }),
                (None, None, None, None) => None,
                _ => return Err(stored("a rule's signature has some of its columns")),
            },
        })
    }
}

/// Reads rules of the tenant `$1` that are not deleted. `$tail` goes on after `WHERE`'s first two conditions,
/// with the arguments from `$2`.
macro_rules! read_rules {
    ($tail:literal, $($argument:expr),+) => {
        sqlx::query_as!(
            RuleRow,
            r#"SELECT id, name, tenant_script_version_id, global_script_version_id,
                      parameters::text AS "parameters_json!", trigger, weekdays, local_minute, time_zone, alert_kind,
                      level, site_id, ring, tag_id, device_id, cooldown_s, cutoff_runs, late_limit_s, job_life_s,
                      enabled, stop_reason,
                      (extract(epoch FROM stopped_at) * 1000)::bigint AS "stopped_ms?",
                      (extract(epoch FROM next_due_at) * 1000)::bigint AS "next_due_ms?",
                      revision, created_by,
                      (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                      author_operator_id,
                      (extract(epoch FROM updated_at) * 1000)::bigint AS "updated_ms!",
                      round(extract(epoch FROM signed_at) * 1000)::bigint AS "signed_ms?",
                      round(extract(epoch FROM signed_until) * 1000)::bigint AS "signed_until_ms?",
                      signed_key_id, signed_by
               FROM app.rules
               WHERE tenant_id = $1 AND deleted_at IS NULL "#
                + $tail,
            $($argument),+
        )
    };
}

/// The target's five columns.
struct TargetColumns {
    level: &'static str,
    site: Option<Uuid>,
    ring: Option<&'static str>,
    tag: Option<Uuid>,
    device: Option<Uuid>,
}

impl TargetColumns {
    fn of(target: &PolicyTarget) -> Result<Self, Error> {
        let mut columns = Self { level: target.level_str(), site: None, ring: None, tag: None, device: None };
        match target {
            PolicyTarget::Tenant => {}
            PolicyTarget::Site(id) => columns.site = Some(convert::uuid(id)?),
            PolicyTarget::Ring(ring) => columns.ring = Some(ring_str(*ring)),
            PolicyTarget::Tag(id) => columns.tag = Some(convert::uuid(id)?),
            PolicyTarget::Device(id) => columns.device = Some(convert::uuid(id)?),
        }
        Ok(columns)
    }
}

/// The trigger's four columns.
struct TriggerColumns<'a> {
    weekdays: Option<i16>,
    local_minute: Option<i16>,
    time_zone: Option<&'a str>,
    alert_kind: Option<&'static str>,
}

impl<'a> TriggerColumns<'a> {
    fn of(trigger: &'a RuleTrigger) -> Result<Self, Error> {
        Ok(match trigger {
            RuleTrigger::Schedule(schedule) => Self {
                weekdays: Some(i16::from(schedule.weekdays)),
                local_minute: Some(
                    i16::try_from(schedule.local_minute).map_err(|_| stored("a local minute is out of range"))?,
                ),
                time_zone: Some(&schedule.time_zone),
                alert_kind: None,
            },
            RuleTrigger::Enrollment => Self { weekdays: None, local_minute: None, time_zone: None, alert_kind: None },
            RuleTrigger::Alert(kind) => {
                Self { weekdays: None, local_minute: None, time_zone: None, alert_kind: Some(kind.as_str()) }
            }
        })
    }
}

/// Whether an alert of this kind names one device that a job can reach (`MT-146`). Every kind is listed, so
/// that a new one cannot be added without an answer.
const fn sets_off_rules(kind: AlertKind) -> bool {
    match kind {
        // AL-17: one alert for a site. AL-42: the agent is gone. AL-45: about a rule, and no device.
        AlertKind::DeviceOffline | AlertKind::AgentRemoved | AlertKind::RuleStopped => false,
        AlertKind::DiskSpace
        | AlertKind::ServiceState
        | AlertKind::EventLogMatch
        | AlertKind::UnexpectedLocalAdmin
        | AlertKind::DefenderSignatureAge
        | AlertKind::DefenderUnauthorizedExclusion
        | AlertKind::DefenderManagedElsewhere
        | AlertKind::DefenderOff
        | AlertKind::DefenderTamperProtection
        | AlertKind::DefenderServerUndeclared
        | AlertKind::PendingReboot
        | AlertKind::SecureBoot2023Missing
        | AlertKind::DuplicateIdentity
        | AlertKind::PolicyCompileLimit
        | AlertKind::DeviceJournalFull
        | AlertKind::JobSecretUnreadable
        | AlertKind::UnapprovedRemoteAccess
        | AlertKind::BackupStatus => true,
    }
}

/// What `MT-151` can refuse without asking the database.
fn refuse_shape(definition: &RuleDefinition) -> Option<RuleRefusal> {
    let name = &definition.name;
    if !(1..=128).contains(&name.len()) || name.trim() != name || name.chars().any(char::is_control) {
        return Some(RuleRefusal::Name);
    }
    let floor = if matches!(definition.trigger, RuleTrigger::Alert(_)) { 300 } else { 0 };
    if !(floor..=604_800).contains(&definition.cooldown_s)
        || !(2..=100).contains(&definition.cutoff_runs)
        || !(300..=86_400).contains(&definition.late_limit_s)
        || !(60..=2_592_000).contains(&definition.job_life_s)
    {
        return Some(RuleRefusal::Limit);
    }
    match &definition.trigger {
        // MT-150: below the shortest day, so that a daily slot never falls into the cooldown of the last.
        RuleTrigger::Schedule(_) if definition.cooldown_s > 43_200 => Some(RuleRefusal::Limit),
        RuleTrigger::Schedule(schedule) if !(1..=127).contains(&schedule.weekdays) || schedule.local_minute > 1_439 => {
            Some(RuleRefusal::Schedule)
        }
        // A new device has a site, the default ring and no tag.
        RuleTrigger::Enrollment if !matches!(definition.target, PolicyTarget::Tenant | PolicyTarget::Site(_)) => {
            Some(RuleRefusal::Target)
        }
        RuleTrigger::Alert(kind) if !sets_off_rules(*kind) => Some(RuleRefusal::AlertKind),
        _ => None,
    }
}

fn declared_parameters(version: &ScriptVersionRecord) -> Result<Vec<ScriptParameter>, Error> {
    version
        .parameters
        .iter()
        .map(|value| {
            json::from_value(value.clone()).map_err(|_| stored("a script version's stored parameter is not valid"))
        })
        .collect()
}

/// The public environment of a rule's jobs, or `None` when the parameters are not what the version declares.
/// The caller has refused a version that declares a secret one.
///
/// The two largest audit entries that a job of the rule can lead to must fit (`MT-91`, `MT-153`): one that
/// did not would fail every run of the rule.
fn environment(
    tenant: &Id,
    version: &ScriptVersionRecord,
    declared: &[ScriptParameter],
    definition: &RuleDefinition,
) -> Option<BTreeMap<String, String>> {
    let parameters = &definition.parameters;
    let windows = version.os_families.contains(&OsFamily::Windows);
    let resolved = resolve_library_parameters(declared, parameters, windows).ok()?;
    if !resolved.secret_env.is_empty() {
        return None;
    }
    // Every identifier has one length, so any of them measures the entry (MT-91).
    worst_case_result_audit_bytes(tenant, tenant, tenant, &[], &resolved.public_env, &[]).ok()?;
    let largest = u64::try_from(MAX_INT).ok()?;
    let named = Named {
        author: Some(tenant),
        created_by: Some(tenant),
        revision: largest,
        trigger: definition.trigger.as_str(),
        occurrence: Some(tenant.clone()),
    };
    let entry = AuditEntry {
        chain: AuditChain::Tenant(tenant.clone()),
        seq: largest,
        time_ms: largest,
        actor: AuditActor::Rule(tenant.clone()),
        action: JOB_CREATE.to_owned(),
        target: Some(("job".to_owned(), Some(tenant.clone()))),
        detail: job_detail(&named, tenant, version, &definition.script, &resolved.public_env, tenant, MAX_INT),
    };
    entry.canonical_bytes().ok()?;
    Some(resolved.public_env)
}

impl TenantTx {
    /// The instants of a schedule around `now_ms` (`MT-147`, items 1 and 2): the latest slot that is not
    /// later, but no earlier than `from_ms`, and the first that is later. `None` when PostgreSQL does not know
    /// the time zone; the transaction goes on, because the question has a savepoint of its own.
    async fn slots(
        &mut self,
        schedule: &RuleSchedule,
        from_ms: i64,
        now_ms: i64,
    ) -> Result<Option<(Option<i64>, i64)>, Error> {
        let mut inner = self.tx.begin().await?;
        // Each day's slot is a local date and minute that `AT TIME ZONE` turns into an instant: of a local
        // time that occurs twice the second instant, of one that does not occur the instant after the gap.
        let asked = sqlx::query!(
            r#"WITH moments AS (
                   SELECT 'epoch'::timestamptz + $1::bigint * interval '1 millisecond' AS from_at,
                          'epoch'::timestamptz + $2::bigint * interval '1 millisecond' AS now_at
               ),
               days AS (
                   SELECT (m.now_at AT TIME ZONE $3::text)::date + n AS day
                   FROM moments AS m CROSS JOIN generate_series(-8, 9) AS n
               ),
               slots AS (
                   SELECT (d.day + $5::integer * interval '1 minute') AT TIME ZONE $3::text AS slot
                   FROM days AS d
                   WHERE ($4::integer >> (extract(isodow FROM d.day)::integer - 1)) & 1 = 1
               )
               SELECT (extract(epoch FROM max(s.slot) FILTER (WHERE s.slot >= m.from_at AND s.slot <= m.now_at))
                          * 1000)::bigint AS "latest_ms?",
                      (extract(epoch FROM min(s.slot) FILTER (WHERE s.slot > m.now_at)) * 1000)::bigint AS "next_ms?"
               FROM slots AS s CROSS JOIN moments AS m
               GROUP BY m.from_at, m.now_at"#,
            from_ms,
            now_ms,
            schedule.time_zone,
            i32::from(schedule.weekdays),
            i32::from(schedule.local_minute),
        )
        .fetch_one(&mut *inner)
        .await;
        let row = match asked {
            Ok(row) => row,
            Err(sqlx::Error::Database(refused)) if refused.code().as_deref() == Some(INVALID_PARAMETER) => {
                inner.rollback().await?;
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        };
        inner.commit().await?;
        let next = row.next_ms.ok_or_else(|| stored("a schedule has no next slot"))?;
        Ok(Some((row.latest_ms, next)))
    }

    /// Whether a time zone may be used (`MT-147`, item 3).
    async fn knows_time_zone(&mut self, name: &str) -> Result<bool, Error> {
        // A name without a `/` can also be an abbreviation, which PostgreSQL reads first and as a fixed offset.
        if name.len() > 64
            || (name != "UTC" && !name.contains('/'))
            || name.starts_with("posix/")
            || name.starts_with("right/")
            || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_+-/".contains(&byte))
        {
            return Ok(false);
        }
        let known = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_timezone_names WHERE name = $1) AS "known!""#,
            name
        )
        .fetch_one(&mut *self.tx)
        .await?;
        Ok(known)
    }

    /// Whether a rule's target exists in this tenant. A device that is revoked or whose agent was removed is
    /// none: whoever revokes one holds the tenant's row too.
    async fn has_target(&mut self, target: &TargetColumns) -> Result<bool, Error> {
        let found = sqlx::query_scalar!(
            r#"SELECT CASE $2::text
                          WHEN 'site' THEN EXISTS (SELECT 1 FROM app.sites WHERE tenant_id = $1 AND id = $3::uuid)
                          WHEN 'tag' THEN EXISTS (SELECT 1 FROM app.tags WHERE tenant_id = $1 AND id = $4::uuid)
                          WHEN 'device' THEN EXISTS (
                              SELECT 1 FROM app.devices
                              WHERE tenant_id = $1 AND id = $5::uuid
                                AND revoked_at IS NULL AND agent_removed_at IS NULL
                          )
                          ELSE true
                      END AS "found!""#,
            self.tenant,
            target.level,
            target.site,
            target.tag,
            target.device,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        Ok(found)
    }

    /// Locks the script and the version a rule names (place 13, `MT-99`): the script too, because its archive
    /// is part of what a run rests on (`MT-148`).
    async fn lock_rule_version(&mut self, script: &RuleScript) -> Result<Option<ScriptVersionRecord>, Error> {
        match script {
            RuleScript::Tenant(version) => {
                let Some(id) = sqlx::query_scalar!(
                    "SELECT script_id FROM app.tenant_script_versions WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    convert::uuid(version)?,
                )
                .fetch_optional(&mut *self.tx)
                .await?
                else {
                    return Ok(None);
                };
                self.held.take(Place::TenantScript, id, Hold::Exclusive)?;
                sqlx::query!(
                    "SELECT id FROM app.tenant_scripts WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE",
                    self.tenant,
                    id,
                )
                .fetch_one(&mut *self.tx)
                .await?;
                self.lock_tenant_script_version(version).await
            }
            RuleScript::Global(version) => {
                let Some(id) = sqlx::query_scalar!(
                    "SELECT script_id FROM app.global_script_versions WHERE id = $1",
                    convert::uuid(version)?,
                )
                .fetch_optional(&mut *self.tx)
                .await?
                else {
                    return Ok(None);
                };
                self.held.take(Place::GlobalScript, id, Hold::Exclusive)?;
                sqlx::query!("SELECT id FROM app.global_scripts WHERE id = $1 FOR NO KEY UPDATE", id)
                    .fetch_one(&mut *self.tx)
                    .await?;
                self.lock_global_script_version(version).await
            }
        }
    }

    /// Whether the tenant requires signatures (`MT-156`, `MT-166`). Its row is held, and whoever writes the setting
    /// holds it exclusively.
    pub(crate) async fn signed_script_mode(&mut self) -> Result<bool, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let mode =
            sqlx::query_scalar!("SELECT signed_script_mode FROM app.tenant_settings WHERE tenant_id = $1", self.tenant)
                .fetch_optional(&mut *self.tx)
                .await?;
        // A tenant without settings is one that nothing can be said about.
        Ok(mode.unwrap_or(true))
    }

    /// `MT-151`, with the version's row locked: what speaks against the rule, or else what its jobs will offer.
    async fn judge_rule(&mut self, definition: &RuleDefinition) -> Result<Result<RuleOffer, RuleRefusal>, Error> {
        if let Some(refusal) = refuse_shape(definition) {
            return Ok(Err(refusal));
        }
        let Some(version) = self.lock_rule_version(&definition.script).await? else {
            return Ok(Err(RuleRefusal::VersionNotFound));
        };
        if version.script_archived_ms.is_some() {
            return Ok(Err(RuleRefusal::ScriptArchived));
        }
        if !version.approved_for_technicians {
            return Ok(Err(RuleRefusal::VersionNotApproved));
        }
        let declared = declared_parameters(&version)?;
        if declared.iter().any(|parameter| parameter.secret) {
            return Ok(Err(RuleRefusal::SecretParameter));
        }
        let Some(env) = environment(&self.tenant_id, &version, &declared, definition) else {
            return Ok(Err(RuleRefusal::Parameters));
        };
        if let RuleTrigger::Schedule(schedule) = &definition.trigger
            && !self.knows_time_zone(&schedule.time_zone).await?
        {
            return Ok(Err(RuleRefusal::Schedule));
        }
        if !self.has_target(&TargetColumns::of(&definition.target)?).await? {
            return Ok(Err(RuleRefusal::Target));
        }
        Ok(Ok(RuleOffer { version, env }))
    }

    async fn rule_name_taken(&mut self, name: &str, but: Uuid) -> Result<bool, Error> {
        let taken = sqlx::query_scalar!(
            r#"SELECT EXISTS (
                   SELECT 1 FROM app.rules
                   WHERE tenant_id = $1 AND name = $2 AND id <> $3 AND deleted_at IS NULL
               ) AS "taken!""#,
            self.tenant,
            name,
            but,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        Ok(taken)
    }

    /// When a rule that is saved now is due next: nothing for one that is disabled or no schedule.
    async fn first_due(&mut self, trigger: &RuleTrigger, enabled: bool, now: i64) -> Result<Option<i64>, Error> {
        match trigger {
            RuleTrigger::Schedule(schedule) if enabled => {
                let (_, next) =
                    self.slots(schedule, now, now).await?.ok_or_else(|| stored("a checked time zone is not known"))?;
                Ok(Some(next))
            }
            _ => Ok(None),
        }
    }

    /// Creates a rule (`MT-146`, `MT-151`). `author` is the operator who asks, whose row this transaction
    /// holds, and the tenant's row is held exclusively.
    ///
    /// The caller has judged section 10's row for a schedule, and writes the audit entry.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when a guard is missing or a lock is out of order, or a database error.
    pub async fn create_rule(
        &mut self,
        id: &Id,
        definition: &RuleDefinition,
        enabled: bool,
        author: &Id,
        now_ms: u64,
    ) -> Result<SaveRuleOutcome, Error> {
        let (rule, author) = (convert::uuid(id)?, convert::uuid(author)?);
        self.held.require_exclusive(Place::Operator, author)?;
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        self.held.check_unknown_key(Place::Rule)?;
        let now = convert::ms(now_ms)?;
        let offer = match self.judge_rule(definition).await? {
            Ok(offer) => offer,
            Err(refusal) => return Ok(SaveRuleOutcome::Refused(refusal)),
        };
        if enabled && self.signed_script_mode().await? {
            return Ok(SaveRuleOutcome::Refused(RuleRefusal::NeedsSignature));
        }
        let rules = sqlx::query_scalar!(
            r#"SELECT count(*) AS "rules!" FROM app.rules WHERE tenant_id = $1 AND deleted_at IS NULL"#,
            self.tenant
        )
        .fetch_one(&mut *self.tx)
        .await?;
        if rules >= i64::from(RULES_PER_TENANT) {
            return Ok(SaveRuleOutcome::LimitReached);
        }
        if self.rule_name_taken(&definition.name, rule).await? {
            return Ok(SaveRuleOutcome::DuplicateName);
        }
        let next_due = self.first_due(&definition.trigger, enabled, now).await?;
        let target = TargetColumns::of(&definition.target)?;
        let trigger = TriggerColumns::of(&definition.trigger)?;
        let (tenant_version, global_version) = script_columns(&definition.script)?;
        self.held.take(Place::Rule, rule, Hold::Exclusive)?;
        sqlx::query!(
            "INSERT INTO app.rules
                 (id, tenant_id, name, tenant_script_version_id, global_script_version_id, parameters, trigger,
                  weekdays, local_minute, time_zone, alert_kind, level, site_id, ring, tag_id, device_id,
                  cooldown_s, cutoff_runs, late_limit_s, job_life_s, enabled, next_due_at,
                  created_by, created_at, author_operator_id, updated_at)
             SELECT $1, $2, $3, $4, $5, $6::text::jsonb, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
                    $17, $18, $19, $20, $21, 'epoch'::timestamptz + $23::bigint * interval '1 millisecond',
                    $24, at.now, $24, at.now
             FROM (SELECT 'epoch'::timestamptz + $22::bigint * interval '1 millisecond' AS now) AS at",
            rule,
            self.tenant,
            definition.name,
            tenant_version,
            global_version,
            parameters_text(&definition.parameters)?,
            definition.trigger.as_str(),
            trigger.weekdays,
            trigger.local_minute,
            trigger.time_zone,
            trigger.alert_kind,
            target.level,
            target.site,
            target.ring,
            target.tag,
            target.device,
            limit(definition.cooldown_s)?,
            limit(definition.cutoff_runs)?,
            limit(definition.late_limit_s)?,
            limit(definition.job_life_s)?,
            enabled,
            now,
            next_due,
            author,
        )
        .execute(&mut *self.tx)
        .await?;
        self.saved_rule(id, offer).await
    }

    /// Saves a rule anew, and enables or disables it by the way (`MT-146`, `MT-151`). `author` becomes the
    /// operator with whose authority it runs. The cutoff's count starts again with the new revision, and
    /// whatever occurrence of it still waits is cancelled when a worker reaches it. If the server had stopped
    /// the rule, the alert that says so is resolved (`AL-45`).
    ///
    /// # Errors
    ///
    /// As [`TenantTx::create_rule`]: the tenant's row is held exclusively here too, because a rule may take a
    /// name that another one gives up (MT-95).
    pub async fn save_rule(
        &mut self,
        id: &Id,
        revision: u64,
        definition: &RuleDefinition,
        enabled: bool,
        author: &Id,
        now_ms: u64,
    ) -> Result<SaveRuleOutcome, Error> {
        self.write_rule(id, revision, definition, enabled, None, author, now_ms).await
    }

    /// Stores the signature of a rule in the place of any it had, and enables the rule (`MT-169`, item 3). `definition` is
    /// the one that was signed: it is stored at `revision`, or the outcome is [`SaveRuleOutcome::Changed`].
    ///
    /// # Errors
    ///
    /// As [`TenantTx::save_rule`].
    pub async fn sign_rule(
        &mut self,
        id: &Id,
        revision: u64,
        definition: &RuleDefinition,
        signature: &NewRuleSignature,
        author: &Id,
        now_ms: u64,
    ) -> Result<SaveRuleOutcome, Error> {
        self.write_rule(id, revision, definition, true, Some(signature), author, now_ms).await
    }

    #[expect(clippy::too_many_arguments, reason = "the two public ways to save a rule are one statement here")]
    async fn write_rule(
        &mut self,
        id: &Id,
        revision: u64,
        definition: &RuleDefinition,
        enabled: bool,
        signature: Option<&NewRuleSignature>,
        author: &Id,
        now_ms: u64,
    ) -> Result<SaveRuleOutcome, Error> {
        let (rule, author) = (convert::uuid(id)?, convert::uuid(author)?);
        self.held.require_exclusive(Place::Operator, author)?;
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let now = convert::ms(now_ms)?;
        // The version comes before the rule in MT-95's order, so it is judged first and answered second.
        let judged = self.judge_rule(definition).await?;
        let Some(before) = self.lock_rule(rule).await? else {
            return Ok(SaveRuleOutcome::NotFound);
        };
        if before.revision != revision {
            return Ok(SaveRuleOutcome::Changed);
        }
        let offer = match judged {
            Ok(offer) => offer,
            Err(refusal) => return Ok(SaveRuleOutcome::Refused(refusal)),
        };
        // `MT-169`, item 5: the signature is of everything but the name. One that has ended covers nothing, nor does one
        // whose key is off the list, or for which the rule was stopped.
        let unchanged = RuleDefinition { name: definition.name.clone(), ..before.definition.clone() } == *definition;
        let refused = matches!(before.stopped, Some((RuleStopReason::SignatureRefused, _)));
        let covered = unchanged
            && !refused
            && match &before.signature {
                Some(kept) => kept.until_ms > now_ms && self.signer_is_listed(&kept.key_id).await?,
                None => false,
            };
        if signature.is_none() && enabled && !covered && self.signed_script_mode().await? {
            return Ok(SaveRuleOutcome::Refused(RuleRefusal::NeedsSignature));
        }
        if let Some(signature) = signature
            && self.signed_high(rule).await?.is_some_and(|high| high >= signature.signed_ms)
        {
            return Ok(SaveRuleOutcome::Refused(RuleRefusal::SignedLater));
        }
        if self.rule_name_taken(&definition.name, rule).await? {
            return Ok(SaveRuleOutcome::DuplicateName);
        }
        if signature.is_some() || (before.signature.is_some() && !covered) {
            self.drop_signature(rule).await?;
        }
        let next_due = self.first_due(&definition.trigger, enabled, now).await?;
        let target = TargetColumns::of(&definition.target)?;
        let trigger = TriggerColumns::of(&definition.trigger)?;
        let (tenant_version, global_version) = script_columns(&definition.script)?;
        sqlx::query!(
            "UPDATE app.rules
             SET name = $3, tenant_script_version_id = $4, global_script_version_id = $5,
                 parameters = $6::text::jsonb, trigger = $7, weekdays = $8, local_minute = $9, time_zone = $10,
                 alert_kind = $11, level = $12, site_id = $13, ring = $14, tag_id = $15, device_id = $16,
                 cooldown_s = $17, cutoff_runs = $18, late_limit_s = $19, job_life_s = $20, enabled = $21,
                 stop_reason = NULL, stopped_at = NULL,
                 next_due_at = 'epoch'::timestamptz + $23::bigint * interval '1 millisecond',
                 lease_until = NULL, revision = revision + 1, author_operator_id = $24,
                 updated_at = 'epoch'::timestamptz + $22::bigint * interval '1 millisecond'
             WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            rule,
            definition.name,
            tenant_version,
            global_version,
            parameters_text(&definition.parameters)?,
            definition.trigger.as_str(),
            trigger.weekdays,
            trigger.local_minute,
            trigger.time_zone,
            trigger.alert_kind,
            target.level,
            target.site,
            target.ring,
            target.tag,
            target.device,
            limit(definition.cooldown_s)?,
            limit(definition.cutoff_runs)?,
            limit(definition.late_limit_s)?,
            limit(definition.job_life_s)?,
            enabled,
            now,
            next_due,
            author,
        )
        .execute(&mut *self.tx)
        .await?;
        if let Some(signature) = signature {
            self.store_signature(rule, signature, author).await?;
        }
        if before.stopped.is_some() {
            self.resolve_direct_alert(&stopped_alert_key(id), now_ms).await?;
        }
        self.saved_rule(id, offer).await
    }

    /// The latest time at which any signature of this rule was made. The rule's row is held.
    async fn signed_high(&mut self, rule: Uuid) -> Result<Option<u64>, Error> {
        self.held.require_exclusive(Place::Rule, rule)?;
        let high = sqlx::query_scalar!(
            r#"SELECT round(extract(epoch FROM signed_high_at) * 1000)::bigint AS "high_ms?"
               FROM app.rules WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            rule,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        high.map(convert::unsigned).transpose()
    }

    /// Whether a key may sign scripts by the tenant's stored list. A list that was stored before its keys were kept says
    /// nothing, and the next run finds out (`MT-170`, item 3).
    async fn signer_is_listed(&mut self, key_id: &str) -> Result<bool, Error> {
        let key_ids =
            sqlx::query_scalar!("SELECT signing_key_ids FROM app.tenant_settings WHERE tenant_id = $1", self.tenant)
                .fetch_optional(&mut *self.tx)
                .await?
                .flatten();
        Ok(key_ids.is_none_or(|key_ids| key_ids.iter().any(|listed| listed == key_id)))
    }

    /// Erases a rule's signature. Whoever steals the database later finds one less that is good (`SI-88`).
    async fn drop_signature(&mut self, rule: Uuid) -> Result<(), Error> {
        self.held.require_exclusive(Place::Rule, rule)?;
        sqlx::query!("DELETE FROM app.rule_statements WHERE tenant_id = $1 AND rule_id = $2", self.tenant, rule)
            .execute(&mut *self.tx)
            .await?;
        sqlx::query!(
            "UPDATE app.rules SET signed_at = NULL, signed_until = NULL, signed_key_id = NULL, signed_by = NULL
             WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            rule,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Writes a signature that was verified. The rule's row is held, and has none.
    async fn store_signature(&mut self, rule: Uuid, signature: &NewRuleSignature, by: Uuid) -> Result<(), Error> {
        self.held.require_exclusive(Place::Rule, rule)?;
        let (mut ids, mut devices, mut names, mut statements) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        match &signature.statements {
            RuleStatements::EveryDevice(statement) => {
                ids.push(statement_row_id(rule, None));
                devices.push(None);
                names.push(None);
                statements.push(statement.clone());
            }
            RuleStatements::Devices(covered) => {
                for (device, name, statement) in covered {
                    let device = convert::uuid(device)?;
                    ids.push(statement_row_id(rule, Some(device)));
                    devices.push(Some(device));
                    names.push(Some(name.clone()));
                    statements.push(statement.clone());
                }
            }
        }
        sqlx::query!(
            "INSERT INTO app.rule_statements (id, tenant_id, rule_id, device_id, hostname, statement)
             SELECT s.id, $1, $2, s.device_id, s.hostname, s.statement
             FROM unnest($3::uuid[], $4::uuid[], $5::text[], $6::text[]) AS s (id, device_id, hostname, statement)",
            self.tenant,
            rule,
            &ids,
            &devices as &[Option<Uuid>],
            &names as &[Option<String>],
            &statements,
        )
        .execute(&mut *self.tx)
        .await?;
        sqlx::query!(
            "UPDATE app.rules
             SET signed_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                 signed_high_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                 signed_until = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond',
                 signed_key_id = $5, signed_by = $6
             WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            rule,
            convert::ms(signature.signed_ms)?,
            convert::ms(signature.until_ms)?,
            signature.key_id,
            by,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// The devices that a rule's target has now, in ascending order, at most `most` and one more (`MT-169`, item 1).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn rule_target_devices(&mut self, rule: &Id, most: usize) -> Result<Vec<Id>, Error> {
        let rule = convert::uuid(rule)?;
        let (mut found, mut after) = (Vec::new(), None);
        while found.len() <= most {
            let batch = self.rule_devices(rule, after, None, &[], i64::from(RULE_BATCH_DEVICES)).await?;
            let Some(last) = batch.last() else { break };
            after = Some(*last);
            found.extend(batch.into_iter().map(convert::id));
        }
        Ok(found)
    }

    /// How many devices of a signed rule's target its signature leaves out: they came later, or have another name now
    /// (`MT-171`). 0 for a rule that is signed for every device, and for one that is not signed.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn rule_left_out(&mut self, rule: &RuleRecord) -> Result<u32, Error> {
        if rule.signature.is_none() {
            return Ok(0);
        }
        let left_out = sqlx::query_scalar!(
            r#"SELECT count(*) AS "left_out!"
               FROM app.rules AS r
               JOIN app.devices AS d ON d.tenant_id = r.tenant_id
               WHERE r.tenant_id = $1 AND r.id = $2 AND d.tenant_id = $1
                 AND d.revoked_at IS NULL AND d.agent_removed_at IS NULL
                 AND CASE r.level
                         WHEN 'tenant' THEN true
                         WHEN 'site' THEN d.site_id = r.site_id
                         WHEN 'ring' THEN d.ring = r.ring
                         WHEN 'tag' THEN EXISTS (
                             SELECT 1 FROM app.device_tags AS g
                             WHERE g.tenant_id = d.tenant_id AND g.device_id = d.id AND g.tag_id = r.tag_id
                         )
                         WHEN 'device' THEN d.id = r.device_id
                         ELSE false
                     END
                 AND NOT EXISTS (
                     SELECT 1 FROM app.rule_statements AS s
                     WHERE s.tenant_id = r.tenant_id AND s.rule_id = r.id
                       AND (s.device_id IS NULL OR (s.device_id = d.id AND s.hostname = d.hostname))
                 )"#,
            self.tenant,
            convert::uuid(&rule.id)?,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        u32::try_from(left_out).map_err(|_| stored("a count of devices is out of range"))
    }

    /// The offsets from UTC of a time zone between two moments, as `(from when, minutes)`, the first at `from_ms`
    /// (`SI-78`). `None` for a zone that PostgreSQL does not know, or one with an offset that is no whole minute.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn zone_offsets(
        &mut self,
        zone: &str,
        from_ms: u64,
        to_ms: u64,
    ) -> Result<Option<Vec<(u64, i16)>>, Error> {
        if !self.knows_time_zone(zone).await? {
            return Ok(None);
        }
        // An hour at a time, and then each hour in which the offset changed a minute at a time.
        let rows = sqlx::query!(
            r#"WITH hours AS (
                   SELECT t.at, extract(epoch FROM (t.at AT TIME ZONE $3::text) - (t.at AT TIME ZONE 'UTC')) AS seconds
                   FROM generate_series('epoch'::timestamptz + $1::bigint * interval '1 millisecond',
                                        'epoch'::timestamptz + $2::bigint * interval '1 millisecond',
                                        interval '1 hour') AS t (at)
               ),
               changed AS (
                   SELECT h.at, h.seconds, lag(h.at) OVER (ORDER BY h.at) AS before_at,
                          lag(h.seconds) OVER (ORDER BY h.at) AS before_seconds
                   FROM hours AS h
               )
               SELECT (extract(epoch FROM coalesce(m.at, c.at)) * 1000)::bigint AS "from_ms!",
                      c.seconds::bigint AS "seconds!"
               FROM changed AS c
               LEFT JOIN LATERAL (
                   SELECT min(s.at) AS at
                   FROM generate_series(c.before_at, c.at, interval '1 minute') AS s (at)
                   WHERE extract(epoch FROM (s.at AT TIME ZONE $3::text) - (s.at AT TIME ZONE 'UTC')) = c.seconds
               ) AS m ON c.before_at IS NOT NULL
               WHERE c.before_seconds IS DISTINCT FROM c.seconds
               ORDER BY 1"#,
            convert::ms(from_ms)?,
            convert::ms(to_ms)?,
            zone,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut offsets = Vec::with_capacity(rows.len());
        for row in rows {
            if row.seconds % 60 != 0 {
                return Ok(None);
            }
            let minutes = i16::try_from(row.seconds / 60).map_err(|_| stored("an offset from UTC is out of range"))?;
            offsets.push((convert::unsigned(row.from_ms)?, minutes));
        }
        Ok(Some(offsets))
    }

    /// Every slot of a schedule after one moment and before another, in ascending order, as PostgreSQL gives them
    /// (`MT-147`): what the offsets of a signature are compared with.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn schedule_slots(
        &mut self,
        schedule: &RuleSchedule,
        from_ms: u64,
        to_ms: u64,
    ) -> Result<Vec<u64>, Error> {
        let rows = sqlx::query_scalar!(
            r#"WITH slots AS (
                   SELECT DISTINCT (d.day + $5::integer * interval '1 minute') AT TIME ZONE $3::text AS slot
                   FROM (
                       SELECT (('epoch'::timestamptz + $1::bigint * interval '1 millisecond')
                                   AT TIME ZONE $3::text)::date + n AS day
                       FROM generate_series(-2, (($2::bigint - $1::bigint) / 86400000)::integer + 2) AS n
                   ) AS d
                   WHERE ($4::integer >> (extract(isodow FROM d.day)::integer - 1)) & 1 = 1
               )
               SELECT (extract(epoch FROM slot) * 1000)::bigint AS "slot!"
               FROM slots
               WHERE slot > 'epoch'::timestamptz + $1::bigint * interval '1 millisecond'
                 AND slot < 'epoch'::timestamptz + $2::bigint * interval '1 millisecond'
               ORDER BY slot"#,
            convert::ms(from_ms)?,
            convert::ms(to_ms)?,
            schedule.time_zone,
            i32::from(schedule.weekdays),
            i32::from(schedule.local_minute),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter().map(convert::unsigned).collect()
    }

    /// Handles one pair of `app.x_due_rule_signatures` (`MT-170`, item 3): stops a rule whose signature has ended, is
    /// missing in a tenant that requires one, or was made with a key that is no longer on the tenant's list. The tenant's
    /// row is held shared. `None` when there is nothing to stop by this caller's clock.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn stop_unsigned_rule(&mut self, rule: &Id, now_ms: u64) -> Result<Option<RuleStopReason>, Error> {
        let required = self.signed_script_mode().await?;
        let Some(found) = self.lock_rule(convert::uuid(rule)?).await?.filter(|found| found.enabled) else {
            return Ok(None);
        };
        let removed = match &found.signature {
            Some(signature) => !self.signer_is_listed(&signature.key_id).await?,
            None => false,
        };
        let reason = signature_stops(&found, required, convert::ms(now_ms)?)
            .or_else(|| removed.then_some(RuleStopReason::SignatureRefused));
        if let Some(reason) = reason {
            self.stop_locked_rule(&found, reason, None, None, now_ms).await?;
        }
        Ok(reason)
    }

    /// Locks these rules, before the first of them is stopped (`MT-95`): the alert of a stop comes after every rule.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn lock_rules(&mut self, rules: &[Id]) -> Result<(), Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        for rule in rules {
            self.lock_rule(convert::uuid(rule)?).await?;
        }
        Ok(())
    }

    /// Takes what was signed for a rule until `signed_ms` off this server, and stops the rule if that was its signature
    /// (`MT-178`, item 2). The caller holds the tenant's row exclusively and, by [`TenantTx::lock_rules`], the rule's.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn withdraw_rule_signature(
        &mut self,
        id: &Id,
        signed_ms: u64,
        now_ms: u64,
    ) -> Result<RuleWithdrawal, Error> {
        let rule = convert::uuid(id)?;
        let Some(found) = self.lock_rule(rule).await? else { return Ok(RuleWithdrawal::Unknown) };
        let name = found.definition.name.clone();
        // One that was handed in and not used yet cannot be used any more (`MT-169`, item 4).
        sqlx::query!(
            "UPDATE app.rules
             SET signed_high_at = greatest(signed_high_at, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond')
             WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            rule,
            convert::ms(signed_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        match &found.signature {
            Some(signature) if signature.signed_ms > signed_ms => return Ok(RuleWithdrawal::Later(name)),
            Some(_) => self.drop_signature(rule).await?,
            None if found.enabled => return Ok(RuleWithdrawal::Unsigned(name)),
            None => return Ok(RuleWithdrawal::Dropped(name)),
        }
        if !found.enabled {
            return Ok(RuleWithdrawal::Dropped(name));
        }
        self.stop_locked_rule(&found, RuleStopReason::SignatureWithdrawn, None, None, now_ms).await?;
        Ok(RuleWithdrawal::Stopped(name))
    }

    async fn saved_rule(&mut self, id: &Id, offer: RuleOffer) -> Result<SaveRuleOutcome, Error> {
        let saved = self.rule(id).await?.ok_or_else(|| stored("a rule that was saved is not there"))?;
        Ok(SaveRuleOutcome::Saved(Box::new(saved), Box::new(offer)))
    }

    /// Disables a rule. Its author stays, and so does a reason the server stopped it for. Returns the rule as
    /// it was, or `None` when there is none.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn disable_rule(&mut self, id: &Id, now_ms: u64) -> Result<Option<RuleRecord>, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let rule = convert::uuid(id)?;
        let Some(before) = self.lock_rule(rule).await? else {
            return Ok(None);
        };
        if before.enabled {
            sqlx::query!(
                "UPDATE app.rules
                 SET enabled = false, next_due_at = NULL, lease_until = NULL, revision = revision + 1,
                     updated_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
                 WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                rule,
                convert::ms(now_ms)?,
            )
            .execute(&mut *self.tx)
            .await?;
        }
        Ok(Some(before))
    }

    /// Deletes a rule: it is marked, disabled for good, and lets go of its target (`MT-146`, item 1). An alert
    /// that it was stopped is resolved (`AL-45`). Returns the rule as it was, or `None` when there is none.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn delete_rule(&mut self, id: &Id, now_ms: u64) -> Result<Option<RuleRecord>, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let rule = convert::uuid(id)?;
        let Some(before) = self.lock_rule(rule).await? else {
            return Ok(None);
        };
        self.drop_signature(rule).await?;
        sqlx::query!(
            "UPDATE app.rules
             SET enabled = false, next_due_at = NULL, lease_until = NULL, revision = revision + 1,
                 site_id = NULL, tag_id = NULL, device_id = NULL,
                 deleted_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                 updated_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
             WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            rule,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        if before.stopped.is_some() {
            self.resolve_direct_alert(&stopped_alert_key(id), now_ms).await?;
        }
        Ok(Some(before))
    }

    /// One rule of this tenant, or `None`: a deleted one and another tenant's find nothing (`MT-26`).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn rule(&mut self, id: &Id) -> Result<Option<RuleRecord>, Error> {
        let rule = convert::uuid(id)?;
        read_rules!("AND id = $2", self.tenant, rule)
            .fetch_optional(&mut *self.tx)
            .await?
            .map(RuleRow::record)
            .transpose()
    }

    /// The tenant's rules by name, from the first name after `after`, at most `limit` and never more than
    /// [`RULES_PAGE`], and whether there are more (`MT-155`).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn list_rules(&mut self, after: Option<&str>, limit: u32) -> Result<(Vec<RuleRecord>, bool), Error> {
        let page = limit.clamp(1, RULES_PAGE);
        let mut rows = read_rules!(
            "AND ($2::text IS NULL OR name > $2) ORDER BY name LIMIT $3",
            self.tenant,
            after,
            i64::from(page) + 1
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let page = usize::try_from(page).unwrap_or(usize::MAX);
        let more = rows.len() > page;
        rows.truncate(page);
        let rules = rows.into_iter().map(RuleRow::record).collect::<Result<Vec<_>, _>>()?;
        Ok((rules, more))
    }

    /// What the scripts and the targets of these rules are called. A rule that is not there has no entry.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn rule_names(&mut self, rules: &[Id]) -> Result<BTreeMap<Id, RuleNames>, Error> {
        let ids = rules.iter().map(convert::uuid).collect::<Result<Vec<_>, _>>()?;
        let rows = sqlx::query!(
            r#"SELECT r.id,
                      coalesce(tv.script_id, gv.script_id) AS "script!",
                      coalesce(ts.name, gs.name) AS "script_name!",
                      coalesce(tv.version, gv.version) AS "script_version!",
                      coalesce(s.name, t.name, d.hostname) AS "target?"
               FROM app.rules AS r
               LEFT JOIN app.tenant_script_versions AS tv
                   ON tv.tenant_id = r.tenant_id AND tv.id = r.tenant_script_version_id
               LEFT JOIN app.tenant_scripts AS ts ON ts.tenant_id = tv.tenant_id AND ts.id = tv.script_id
               LEFT JOIN app.global_script_versions AS gv ON gv.id = r.global_script_version_id
               LEFT JOIN app.global_scripts AS gs ON gs.id = gv.script_id
               LEFT JOIN app.sites AS s ON s.tenant_id = r.tenant_id AND s.id = r.site_id
               LEFT JOIN app.tags AS t ON t.tenant_id = r.tenant_id AND t.id = r.tag_id
               LEFT JOIN app.devices AS d ON d.tenant_id = r.tenant_id AND d.id = r.device_id
               WHERE r.tenant_id = $1 AND r.id = ANY($2) AND r.deleted_at IS NULL"#,
            self.tenant,
            &ids,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                let names = RuleNames {
                    script: convert::id(row.script),
                    script_name: row.script_name,
                    script_version: u32::try_from(row.script_version)
                        .map_err(|_| stored("a stored script version is negative"))?,
                    target: row.target,
                };
                Ok((convert::id(row.id), names))
            })
            .collect()
    }

    /// A rule's occurrences, newest first, from the first after `after` (when it was recorded, and its
    /// identifier), at most `limit` and never more than [`RULE_RUNS_PAGE_MAX`], and whether there are more
    /// (`MT-155`). `None` when there is no such rule.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn list_rule_runs(
        &mut self,
        rule: &Id,
        after: Option<(u64, &Id)>,
        limit: u32,
    ) -> Result<Option<(Vec<RuleRunRecord>, bool)>, Error> {
        if self.rule(rule).await?.is_none() {
            return Ok(None);
        }
        let page = limit.clamp(1, RULE_RUNS_PAGE_MAX);
        let (after_ms, after_id) = match after {
            Some((at, id)) => (Some(convert::ms(at)?), Some(convert::uuid(id)?)),
            None => (None, None),
        };
        let rows = sqlx::query!(
            r#"SELECT id, rule_revision, status,
                      (extract(epoch FROM scheduled_for) * 1000)::bigint AS "scheduled_ms?",
                      (extract(epoch FROM first_missed_for) * 1000)::bigint AS "first_missed_ms?",
                      device_id, alert_id,
                      (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM closed_at) * 1000)::bigint AS "closed_ms?",
                      devices_considered, jobs_made, skipped_cooldown, skipped_ineligible, skipped_unsigned
               FROM app.rule_occurrences
               WHERE tenant_id = $1 AND rule_id = $2
                 AND ($3::bigint IS NULL
                      OR (created_at, id) < ('epoch'::timestamptz + $3::bigint * interval '1 millisecond', $4::uuid))
               ORDER BY created_at DESC, id DESC
               LIMIT $5"#,
            self.tenant,
            convert::uuid(rule)?,
            after_ms,
            after_id,
            i64::from(page) + 1,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let page = usize::try_from(page).unwrap_or(usize::MAX);
        let more = rows.len() > page;
        let number = |value: i32| u32::try_from(value).map_err(|_| stored("a stored count is negative"));
        let runs = rows
            .into_iter()
            .take(page)
            .map(|row| {
                let cause = match (row.scheduled_ms, row.device_id, row.alert_id) {
                    (Some(at), None, None) => RuleRunCause::Schedule {
                        scheduled_ms: convert::unsigned(at)?,
                        first_missed_ms: row.first_missed_ms.map(convert::unsigned).transpose()?,
                    },
                    (None, Some(device), None) => RuleRunCause::Enrollment { device: convert::id(device) },
                    (None, Some(device), Some(alert)) => {
                        RuleRunCause::Alert { device: convert::id(device), alert: convert::id(alert) }
                    }
                    _ => return Err(stored("an occurrence's cause is not one of its shapes")),
                };
                Ok(RuleRunRecord {
                    id: convert::id(row.id),
                    rule_revision: convert::unsigned(row.rule_revision)?,
                    cause,
                    status: RuleRunStatus::parse(&row.status)?,
                    created_ms: convert::unsigned(row.created_ms)?,
                    closed_ms: row.closed_ms.map(convert::unsigned).transpose()?,
                    devices_considered: number(row.devices_considered)?,
                    jobs_made: number(row.jobs_made)?,
                    skipped_cooldown: number(row.skipped_cooldown)?,
                    skipped_ineligible: number(row.skipped_ineligible)?,
                    skipped_unsigned: number(row.skipped_unsigned)?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        Ok(Some((runs, more)))
    }

    /// Locks a rule's row exclusively (place 13) and reads it.
    async fn lock_rule(&mut self, rule: Uuid) -> Result<Option<RuleRecord>, Error> {
        self.held.take(Place::Rule, rule, Hold::Exclusive)?;
        read_rules!("AND id = $2 FOR NO KEY UPDATE", self.tenant, rule)
            .fetch_optional(&mut *self.tx)
            .await?
            .map(RuleRow::record)
            .transpose()
    }

    /// Handles one pair of `app.x_due_schedules` (`MT-147`, items 4 and 5): records the occurrence of the
    /// latest slot that has come and moves the schedule to its next one, or finds that nothing is due. The
    /// tenant's row is held shared.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn record_due_schedule(
        &mut self,
        rule: &Id,
        occurrence: &Id,
        now_ms: u64,
    ) -> Result<DueScheduleOutcome, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let rule_uuid = convert::uuid(rule)?;
        let now = convert::ms(now_ms)?;
        let Some(found) = self.lock_rule(rule_uuid).await? else {
            return Ok(DueScheduleOutcome::NotDue);
        };
        let due = found.next_due_ms.map(convert::ms).transpose()?;
        let (RuleTrigger::Schedule(schedule), Some(due)) = (&found.definition.trigger, due) else {
            // Disabled, or no schedule: neither has a lease (MT-146).
            return Ok(DueScheduleOutcome::NotDue);
        };
        let Some((latest, next)) = self.slots(schedule, due, now).await? else {
            self.stop_locked_rule(&found, RuleStopReason::TimeZoneUnknown, None, None, now_ms).await?;
            return Ok(DueScheduleOutcome::Stopped(RuleStopReason::TimeZoneUnknown));
        };
        if due > now {
            self.move_schedule(rule_uuid, next, true).await?;
            return Ok(DueScheduleOutcome::NotDue);
        }
        // The stored slot is one of the schedule's own unless the time-zone data changed under it: it then
        // stands for itself.
        let slot = latest.unwrap_or(due);
        // No slot lies between this one and `next`, so `next` is the one after it.
        let deadline = slot.saturating_add(i64::from(found.definition.late_limit_s) * 1_000).min(next);
        let missed = now >= deadline;
        self.held.take_batch(Place::RuleOccurrence, Hold::Exclusive)?;
        let recorded = sqlx::query!(
            "INSERT INTO app.rule_occurrences
                 (id, tenant_id, rule_id, rule_revision, trigger, scheduled_for, first_missed_for, superseded_at,
                  created_at, waiting_since, deadline_at, status, closed_at)
             SELECT $1, $2, $3, $4, 'schedule',
                    'epoch'::timestamptz + $5::bigint * interval '1 millisecond',
                    'epoch'::timestamptz + $6::bigint * interval '1 millisecond',
                    'epoch'::timestamptz + $10::bigint * interval '1 millisecond',
                    at.now, at.now,
                    'epoch'::timestamptz + $8::bigint * interval '1 millisecond',
                    CASE WHEN $9 THEN 'missed' ELSE 'pending' END,
                    CASE WHEN $9 THEN at.now END
             FROM (SELECT 'epoch'::timestamptz + $7::bigint * interval '1 millisecond' AS now) AS at
             ON CONFLICT (tenant_id, rule_id, scheduled_for) WHERE trigger = 'schedule' DO NOTHING",
            convert::uuid(occurrence)?,
            self.tenant,
            rule_uuid,
            i64::try_from(found.revision).map_err(|_| stored("a revision is out of range"))?,
            slot,
            (due < slot).then_some(due),
            now,
            deadline,
            missed,
            next,
        )
        .execute(&mut *self.tx)
        .await?
        .rows_affected();
        self.move_schedule(rule_uuid, next, false).await?;
        if recorded == 0 {
            return Ok(DueScheduleOutcome::AlreadyRecorded);
        }
        let first_missed = (due < slot).then_some(due);
        if missed {
            let ended = EndedOccurrence { scheduled: Some(slot), first_missed, ..EndedOccurrence::default() };
            let named = Named::by(&found, Some(convert::uuid(occurrence)?));
            self.audit_occurrence(rule, &named, "missed", None, &ended, now_ms);
        }
        Ok(DueScheduleOutcome::Recorded {
            scheduled_ms: convert::unsigned(slot)?,
            first_missed_ms: first_missed.map(convert::unsigned).transpose()?,
            missed,
        })
    }

    /// Sets the next due time of an enabled schedule whose row is held, and ends its lease. `early` leaves ten
    /// seconds of it, for a schedule that was claimed and is not due by this worker's clock: by the database's
    /// clock, like every lease (MT-93), or a worker that is far behind would claim it again at once.
    async fn move_schedule(&mut self, rule: Uuid, next_due: i64, early: bool) -> Result<(), Error> {
        self.held.require_exclusive(Place::Rule, rule)?;
        sqlx::query!(
            "UPDATE app.rules
             SET next_due_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                 lease_until = CASE WHEN $4 THEN now() + interval '10 seconds' END
             WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            rule,
            next_due,
            early,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Notes that an alert opened or opened again, for the rules it sets off (`MT-152`). One without a device,
    /// or of a kind that no rule may name, sets off none.
    pub(crate) fn note_opened_alert(
        &mut self,
        kind: AlertKind,
        device: Option<&Id>,
        alert: Uuid,
        event: Id,
        now_ms: u64,
    ) {
        if let Some(device) = device.filter(|_| sets_off_rules(kind)) {
            let event = RuleEvent::Alert { kind, device: device.clone(), alert: convert::id(alert), event };
            self.rule_events.push((event, now_ms));
        }
    }

    /// Records what this transaction's enrollment and alerts set off (`MT-152`). It runs when the transaction
    /// asks for the heads of the audit chains or commits: an occurrence is the last of place 13, and only then
    /// is it certain that no other row of that place follows.
    pub(crate) async fn record_rule_events(&mut self) -> Result<(), Error> {
        if self.rule_events.is_empty() {
            return Ok(());
        }
        // Whether or not a rule listens: an event noted after the heads were taken is a mistake of the caller.
        self.held.check_unknown_key(Place::RuleOccurrence)?;
        for (event, now_ms) in std::mem::take(&mut self.rule_events) {
            let (trigger, kind) = match &event {
                RuleEvent::Enrollment { .. } => ("enrollment", None),
                RuleEvent::Alert { kind, .. } => ("alert", Some(kind.as_str())),
            };
            let rules = sqlx::query_scalar!(
                "SELECT id
                 FROM app.rules
                 WHERE tenant_id = $1 AND enabled AND trigger = $2 AND ($3::text IS NULL OR alert_kind = $3)
                 ORDER BY id
                 LIMIT $4",
                self.tenant,
                trigger,
                kind,
                i64::from(RULES_PER_TENANT),
            )
            .fetch_all(&mut *self.tx)
            .await?;
            for rule in rules {
                let occurrence = occurrence_id(&self.tenant_id, rule, &event);
                self.record_rule_event(&convert::id(rule), &event, &occurrence, now_ms).await?;
            }
        }
        Ok(())
    }

    /// Records that an enrollment or an alert set a rule off (`MT-146`, item 3; `MT-149`, item 7), in the
    /// transaction that admits the device or opens the alert. The rule's row is read and not locked: the
    /// occurrence carries the revision that was read.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error, which is what a device, an alert or an event that is not
    /// this tenant's gets.
    pub(crate) async fn record_rule_event(
        &mut self,
        rule: &Id,
        event: &RuleEvent,
        occurrence: &Id,
        now_ms: u64,
    ) -> Result<RuleEventOutcome, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let rule_uuid = convert::uuid(rule)?;
        let (trigger, device, alert, alert_event) = match event {
            RuleEvent::Enrollment { device } => ("enrollment", convert::uuid(device)?, None, None),
            RuleEvent::Alert { device, alert, event, .. } => {
                ("alert", convert::uuid(device)?, Some(convert::uuid(alert)?), Some(convert::uuid(event)?))
            }
        };
        // The place is taken once for every occurrence of this transaction. No other can hold the same keys:
        // this one holds the row of the token or of the alert that the event came from.
        if self.held.require_exclusive(Place::RuleOccurrence, ALL).is_err() {
            self.held.take_batch(Place::RuleOccurrence, Hold::Exclusive)?;
        }
        let covered = !self.rule_devices(rule_uuid, None, Some(device), &[], 1).await?.is_empty();
        let found = sqlx::query!(
            "SELECT r.revision, r.late_limit_s
             FROM app.rules AS r
             WHERE r.tenant_id = $1 AND r.id = $2 AND r.enabled AND r.trigger = $3
               AND (r.trigger <> 'alert' OR EXISTS (
                       SELECT 1
                       FROM app.alerts AS a
                       JOIN app.alert_events AS e ON e.tenant_id = a.tenant_id AND e.alert_id = a.id
                       WHERE a.tenant_id = r.tenant_id AND a.id = $4 AND a.kind = r.alert_kind
                         AND a.device_id = $5 AND e.id = $6 AND e.event_kind IN ('opened', 'reopened')
                   ))",
            self.tenant,
            rule_uuid,
            trigger,
            alert,
            device,
            alert_event,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(found) = found.filter(|_| covered) else {
            return Ok(RuleEventOutcome::NotSetOff);
        };
        let now = convert::ms(now_ms)?;
        // Two unique indexes, one for each trigger, and a row can meet only its own.
        let recorded = sqlx::query!(
            "INSERT INTO app.rule_occurrences
                 (id, tenant_id, rule_id, rule_revision, trigger, device_id, alert_id, alert_event_id, created_at,
                  waiting_since, deadline_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
                     'epoch'::timestamptz + $9::bigint * interval '1 millisecond',
                     'epoch'::timestamptz + $9::bigint * interval '1 millisecond',
                     'epoch'::timestamptz + $10::bigint * interval '1 millisecond')
             ON CONFLICT DO NOTHING",
            convert::uuid(occurrence)?,
            self.tenant,
            rule_uuid,
            found.revision,
            trigger,
            device,
            alert,
            alert_event,
            now,
            now.saturating_add(i64::from(found.late_limit_s) * 1_000),
        )
        .execute(&mut *self.tx)
        .await?
        .rows_affected();
        Ok(if recorded == 1 { RuleEventOutcome::Recorded } else { RuleEventOutcome::AlreadyRecorded })
    }

    /// The next devices a rule's target covers, in ascending order and at most `limit`: above
    /// `after`, only `one` when that is given, and only those of `among` when that is not empty. It locks
    /// nothing. Revoked and uninstalled devices are left out (`MT-139`).
    async fn rule_devices(
        &mut self,
        rule: Uuid,
        after: Option<Uuid>,
        one: Option<Uuid>,
        among: &[Uuid],
        limit: i64,
    ) -> Result<Vec<Uuid>, Error> {
        let devices = sqlx::query_scalar!(
            "SELECT d.id
             FROM app.rules AS r
             JOIN app.devices AS d ON d.tenant_id = r.tenant_id
             WHERE r.tenant_id = $1 AND r.id = $2 AND d.tenant_id = $1
               AND d.revoked_at IS NULL AND d.agent_removed_at IS NULL
               AND CASE r.level
                       WHEN 'tenant' THEN true
                       WHEN 'site' THEN d.site_id = r.site_id
                       WHEN 'ring' THEN d.ring = r.ring
                       WHEN 'tag' THEN EXISTS (
                           SELECT 1 FROM app.device_tags AS g
                           WHERE g.tenant_id = d.tenant_id AND g.device_id = d.id AND g.tag_id = r.tag_id
                       )
                       WHEN 'device' THEN d.id = r.device_id
                       ELSE false
                   END
               AND ($3::uuid IS NULL OR d.id > $3)
               AND ($4::uuid IS NULL OR d.id = $4)
               AND (cardinality($5::uuid[]) = 0 OR d.id = ANY($5))
             ORDER BY d.id
             LIMIT $6",
            self.tenant,
            rule,
            after,
            one,
            among,
            limit,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        Ok(devices)
    }

    /// Handles one pair of `app.x_due_rule_occurrences`, up to the judgement (`MT-148`, `MT-149`): learns which
    /// rows the run rests on, locks them in MT-95's order, and reads them again. It is the first call of its
    /// transaction, which holds no lock yet.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when a lock is already held, or a database error.
    pub async fn begin_rule_run(&mut self, occurrence: &Id, now_ms: u64) -> Result<RuleRunStep, Error> {
        let occurrence = convert::uuid(occurrence)?;
        let now = convert::ms(now_ms)?;
        // Which rows to lock. Nothing read here decides anything.
        let Some(seen) = self.waiting_occurrence(occurrence).await? else {
            return Ok(RuleRunStep::Nothing);
        };
        let author = sqlx::query_scalar!(
            "SELECT author_operator_id FROM app.rules WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            seen.rule
        )
        .fetch_one(&mut *self.tx)
        .await?;

        // Places 2, 8 and 9: the author's authority (MT-149).
        let author = authority::lock_operator(&mut self.tx, &mut self.held, author)
            .await?
            .ok_or_else(|| stored("a rule's author is not there"))?;
        if self.lock_tenant(Hold::Shared).await? != Some(false) {
            return Ok(RuleRunStep::Archived);
        }
        let signed_scripts = self.signed_script_mode().await?;
        let role = if author.is_super_admin { None } else { self.lock_role(&author.id).await? };

        // Place 11: the batch (`MT-148.7`, `MT-153.3`): ask for `batch + 1` when sweeping so an exact
        // multiple of `RULE_BATCH_DEVICES` knows immediately that no higher-ID matching device remains, and
        // truncate to `batch` BEFORE locking so at most `RULE_BATCH_DEVICES` devices are locked per batch.
        let batch = usize::try_from(RULE_BATCH_DEVICES).unwrap_or(usize::MAX);
        let pick_limit = if seen.device.is_some() { 1 } else { i64::from(RULE_BATCH_DEVICES) + 1 };
        let mut picked = self.rule_devices(seen.rule, seen.after, seen.device, &[], pick_limit).await?;
        let has_more = seen.device.is_none() && picked.len() > batch;
        if has_more {
            picked.truncate(batch);
        }
        let locked = if picked.is_empty() {
            Vec::new()
        } else {
            let ids: Vec<Id> = picked.iter().copied().map(convert::id).collect();
            self.lock_devices_for_run(&ids).await?
        };
        let covered: BTreeSet<Id> = if picked.is_empty() {
            BTreeSet::new()
        } else {
            self.rule_devices(seen.rule, None, None, &picked, i64::from(RULE_BATCH_DEVICES))
                .await?
                .into_iter()
                .map(convert::id)
                .collect()
        };

        // Place 13: the version, then the rule, whose row serializes everything about its occurrences.
        let script = sqlx::query!(
            "SELECT tenant_script_version_id, global_script_version_id FROM app.rules WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            seen.rule
        )
        .fetch_one(&mut *self.tx)
        .await?;
        let script = match (script.tenant_script_version_id, script.global_script_version_id) {
            (Some(version), _) => RuleScript::Tenant(convert::id(version)),
            (None, Some(version)) => RuleScript::Global(convert::id(version)),
            (None, None) => return Err(stored("a rule names no version")),
        };
        let version =
            self.lock_rule_version(&script).await?.ok_or_else(|| stored("a rule's script version is not there"))?;
        let rule = self.lock_rule(seen.rule).await?;

        let Some(current) = self.waiting_occurrence(occurrence).await? else {
            return Ok(RuleRunStep::Nothing);
        };
        // A rule changes its author, version, target and state only with its revision (MT-146), so one that
        // still has the occurrence's revision had it when they were read above.
        let Some(rule) = rule.filter(|rule| {
            rule.enabled && convert::ms(rule.revision).is_ok_and(|revision| revision == current.revision)
        }) else {
            self.cancel_changed(occurrence, &current, now_ms).await?;
            return Ok(RuleRunStep::Cancelled);
        };
        if current.after != seen.after {
            return Ok(RuleRunStep::Nothing);
        }
        // Read without its lock: an alert that resolves at this moment may still be answered once.
        if current.recovered {
            let ended = self.close_occurrence(occurrence, "cancelled", now).await?;
            let named = Named::by(&rule, Some(occurrence));
            self.audit_occurrence(&rule.id, &named, "cancelled", Some("alert_resolved"), &ended, now_ms);
            return Ok(RuleRunStep::Cancelled);
        }
        if rule.author != author.id || rule.definition.script != script {
            return Err(stored("a rule changed without its revision"));
        }

        let (for_every_device, for_devices) = if rule.signature.is_some() {
            self.statements_for(seen.rule, &picked).await?
        } else {
            (None, BTreeMap::new())
        };
        let devices = locked
            .into_iter()
            .map(|device| {
                let eligible = covered.contains(&device.id)
                    && !device.revoked
                    && !device.agent_removed
                    && device.os_family.is_some_and(|os| {
                        version.os_families.contains(&os) && interpreter_supports_os(version.interpreter, os)
                    });
                let signed =
                    rule.signature.is_none() || for_every_device.is_some() || for_devices.contains_key(&device.id);
                let standing = match (eligible, signed) {
                    (false, _) => Standing::Ineligible,
                    (true, false) => Standing::Unsigned,
                    (true, true) => Standing::Eligible,
                };
                (device, standing)
            })
            .collect();
        let run = LockedRuleRun {
            occurrence,
            rule_uuid: seen.rule,
            superseded: current.superseded,
            scheduled: current.scheduled,
            rule,
            author,
            role,
            version,
            signed_scripts,
            now,
            devices,
            for_every_device,
            for_devices,
            // The one device of an enrollment or an alert is considered also when it has left the target.
            considered: if seen.device.is_some() { 1 } else { picked.len() },
            last: picked.last().copied(),
            ends: seen.device.is_some() || !has_more,
        };
        if run.must_stop().is_none() && now >= current.deadline {
            let ended = self.close_occurrence(occurrence, "missed", now).await?;
            let named = Named::by(&run.rule, Some(occurrence));
            self.audit_occurrence(&run.rule.id, &named, "missed", None, &ended, now_ms);
            return Ok(RuleRunStep::Missed);
        }
        Ok(RuleRunStep::Ready(Box::new(run)))
    }

    /// The statements of a signed rule for these devices: the one for every device, and those for one device whose name is
    /// still the one that was signed. The rule's row is held, and whoever changes a signature holds it too.
    async fn statements_for(
        &mut self,
        rule: Uuid,
        devices: &[Uuid],
    ) -> Result<(Option<String>, BTreeMap<Id, String>), Error> {
        self.held.require_exclusive(Place::Rule, rule)?;
        let rows = sqlx::query!(
            "SELECT s.device_id, s.statement
             FROM app.rule_statements AS s
             LEFT JOIN app.devices AS d ON d.tenant_id = s.tenant_id AND d.id = s.device_id
             WHERE s.tenant_id = $1 AND s.rule_id = $2
               AND (s.device_id IS NULL OR (s.device_id = ANY($3) AND d.hostname = s.hostname))",
            self.tenant,
            rule,
            devices,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let (mut every, mut some) = (None, BTreeMap::new());
        for row in rows {
            match row.device_id {
                None => every = Some(row.statement),
                Some(device) => {
                    some.insert(convert::id(device), row.statement);
                }
            }
        }
        Ok((every, some))
    }

    /// An occurrence that still waits, read without a lock.
    async fn waiting_occurrence(&mut self, occurrence: Uuid) -> Result<Option<WaitingOccurrence>, Error> {
        Ok(sqlx::query_as!(
            WaitingOccurrence,
            r#"SELECT o.rule_id AS rule, o.rule_revision AS revision, o.trigger, o.device_id AS device,
                      o.after_device_id AS after,
                      (extract(epoch FROM o.deadline_at) * 1000)::bigint AS "deadline!",
                      (extract(epoch FROM o.superseded_at) * 1000)::bigint AS "superseded?",
                      (extract(epoch FROM o.scheduled_for) * 1000)::bigint AS "scheduled?",
                      coalesce(a.state = 'resolved', false) AS "recovered!"
               FROM app.rule_occurrences AS o
               LEFT JOIN app.alerts AS a ON a.tenant_id = o.tenant_id AND a.id = o.alert_id
               WHERE o.tenant_id = $1 AND o.id = $2 AND o.status = 'pending'"#,
            self.tenant,
            occurrence,
        )
        .fetch_optional(&mut *self.tx)
        .await?)
    }

    /// Closes a waiting occurrence whose rule's row this transaction holds.
    async fn close_occurrence(&mut self, occurrence: Uuid, status: &str, now: i64) -> Result<EndedOccurrence, Error> {
        self.held.take(Place::RuleOccurrence, occurrence, Hold::Exclusive)?;
        sqlx::query_as!(
            EndedOccurrence,
            r#"UPDATE app.rule_occurrences
             SET status = $3, lease_until = NULL,
                 closed_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'
             WHERE tenant_id = $1 AND id = $2 AND status = 'pending'
             RETURNING (extract(epoch FROM scheduled_for) * 1000)::bigint AS "scheduled?",
                       (extract(epoch FROM first_missed_for) * 1000)::bigint AS "first_missed?",
                       device_id AS device, alert_id AS alert, alert_event_id AS alert_event,
                       devices_considered AS considered, jobs_made AS made,
                       skipped_cooldown AS cooling, skipped_ineligible AS ineligible,
                       skipped_unsigned AS unsigned"#,
            self.tenant,
            occurrence,
            status,
            now,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        .ok_or_else(|| stored("an occurrence closed under its rule's lock"))
    }

    /// Queues the entry of an occurrence that ended in any way but a stop (`MT-153`, item 3).
    fn audit_occurrence(
        &mut self,
        rule: &Id,
        named: &Named<'_>,
        status: &str,
        reason: Option<&str>,
        ended: &EndedOccurrence,
        now_ms: u64,
    ) {
        let mut detail = named.detail();
        ended.describe(&mut detail);
        detail.insert("status".to_owned(), Value::Str(status.to_owned()));
        if let Some(reason) = reason {
            detail.insert("reason".to_owned(), Value::Str(reason.to_owned()));
        }
        self.audit(AuditRecord {
            time_ms: now_ms,
            actor: AuditActor::Rule(rule.clone()),
            action: "rule.occurrence".to_owned(),
            target: Some(("rule".to_owned(), Some(rule.clone()))),
            detail,
        });
    }

    fn require_run(&self, run: &LockedRuleRun) -> Result<(), Error> {
        self.held.require_exclusive(Place::Operator, convert::uuid(&run.author.id)?)?;
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.require_exclusive(Place::Rule, run.rule_uuid)
    }

    /// Stops the rule of a run (`MT-148`, item 6), which makes no job: disables it, raises the alert of
    /// `MT-89` (`AL-45`), ends the occurrence as `stopped`, and queues the audit entry (`MT-153`). `device` is
    /// the one that was set off too often, for [`RuleStopReason::LoopCutoff`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when `run` was not begun in this transaction, or a database error.
    pub async fn stop_rule(
        &mut self,
        run: &LockedRuleRun,
        reason: RuleStopReason,
        device: Option<&Id>,
        now_ms: u64,
    ) -> Result<(), Error> {
        self.require_run(run)?;
        self.stop_locked_rule(&run.rule, reason, Some(run.occurrence), device, now_ms).await
    }

    /// Stops a schedule that could not be recorded for a reason that will not pass (`MT-148`, item 6), in a
    /// transaction of its own. The tenant's row is held shared. Returns whether the rule was enabled.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn stop_failing_schedule(&mut self, rule: &Id, now_ms: u64) -> Result<bool, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let Some(rule) = self.lock_rule(convert::uuid(rule)?).await?.filter(|rule| rule.enabled) else {
            return Ok(false);
        };
        self.stop_locked_rule(&rule, RuleStopReason::RefusedByServer, None, None, now_ms).await?;
        Ok(true)
    }

    /// Stops the rule of an occurrence whose run failed for a reason that will not pass, and ends the
    /// occurrence, in a transaction of its own, as [`TenantTx::stop_failing_schedule`]. An occurrence of an
    /// earlier revision ends as `cancelled` and stops nothing.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn stop_failing_run(&mut self, occurrence: &Id, now_ms: u64) -> Result<bool, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let occurrence = convert::uuid(occurrence)?;
        let Some(seen) = self.waiting_occurrence(occurrence).await? else { return Ok(false) };
        let rule = self.lock_rule(seen.rule).await?;
        let Some(current) = self.waiting_occurrence(occurrence).await? else { return Ok(false) };
        let revision = convert::unsigned(current.revision)?;
        let Some(rule) = rule.filter(|rule| rule.enabled && rule.revision == revision) else {
            self.cancel_changed(occurrence, &current, now_ms).await?;
            return Ok(false);
        };
        self.stop_locked_rule(&rule, RuleStopReason::RefusedByServer, Some(occurrence), None, now_ms).await?;
        Ok(true)
    }

    /// Ends an occurrence whose rule has another revision by now (`MT-148`, item 3). The entry names no
    /// author: whose authority the old revision had is not stored (`MT-153`).
    async fn cancel_changed(
        &mut self,
        occurrence: Uuid,
        current: &WaitingOccurrence,
        now_ms: u64,
    ) -> Result<(), Error> {
        let ended = self.close_occurrence(occurrence, "cancelled", convert::ms(now_ms)?).await?;
        let created_by = sqlx::query_scalar!(
            "SELECT created_by FROM app.rules WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            current.rule
        )
        .fetch_one(&mut *self.tx)
        .await?;
        let created_by = convert::id(created_by);
        let named = Named {
            author: None,
            created_by: Some(&created_by),
            revision: convert::unsigned(current.revision)?,
            trigger: &current.trigger,
            occurrence: Some(convert::id(occurrence)),
        };
        self.audit_occurrence(&convert::id(current.rule), &named, "cancelled", Some("rule_changed"), &ended, now_ms);
        Ok(())
    }

    /// The parameters as the environment that every job of a run gets (`MT-151`), for the server to measure
    /// the offer with. `None` when the version no longer takes them, or they do not fit.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] when the stored version declares what cannot be read.
    pub fn run_environment(&self, run: &LockedRuleRun) -> Result<Option<BTreeMap<String, String>>, Error> {
        let declared = declared_parameters(&run.version)?;
        Ok(environment(&self.tenant_id, &run.version, &declared, &run.rule.definition))
    }

    /// Stops an enabled rule whose row is held, as it was read under that lock.
    async fn stop_locked_rule(
        &mut self,
        rule: &RuleRecord,
        reason: RuleStopReason,
        occurrence: Option<Uuid>,
        device: Option<&Id>,
        now_ms: u64,
    ) -> Result<(), Error> {
        let rule_uuid = convert::uuid(&rule.id)?;
        let now = convert::ms(now_ms)?;
        self.held.require_exclusive(Place::Rule, rule_uuid)?;
        let revision = sqlx::query_scalar!(
            "UPDATE app.rules
             SET enabled = false, next_due_at = NULL, lease_until = NULL, revision = revision + 1, stop_reason = $3,
                 stopped_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond',
                 updated_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'
             WHERE tenant_id = $1 AND id = $2
             RETURNING revision",
            self.tenant,
            rule_uuid,
            reason.as_str(),
            now,
        )
        .fetch_one(&mut *self.tx)
        .await?;

        let mut detail = Named::by(rule, occurrence).detail();
        detail.insert("reason".to_owned(), Value::Str(reason.as_str().to_owned()));
        if let Some(device) = device {
            detail.insert("device_id".to_owned(), text(device));
        }
        let alert = self.open_stopped_alert(rule, convert::unsigned(revision)?, detail.clone(), now).await?;
        if let Some(occurrence) = occurrence {
            self.close_occurrence(occurrence, "stopped", now).await?.describe(&mut detail);
        }
        // Its own name: `alert_id` is the alert that set the occurrence off.
        detail.insert("raised_alert_id".to_owned(), text(&alert));
        self.audit(AuditRecord {
            time_ms: now_ms,
            actor: AuditActor::Rule(rule.id.clone()),
            action: "rule.stop".to_owned(),
            target: Some(("rule".to_owned(), Some(rule.id.clone()))),
            detail,
        });
        Ok(())
    }

    /// Opens the alert that the server stopped a rule (`AL-45`). The rule was enabled, so none is open: saving
    /// it or deleting it resolved the last. `stopped_revision` is the one the stop gave it.
    async fn open_stopped_alert(
        &mut self,
        rule: &RuleRecord,
        stopped_revision: u64,
        mut detail: BTreeMap<String, Value>,
        now: i64,
    ) -> Result<Id, Error> {
        let dedup_key = stopped_alert_key(&rule.id);
        let alert = alert_incident_id(&self.tenant_id, &dedup_key, stopped_revision);
        let (alert_uuid, rule_uuid) = (convert::uuid(&alert)?, convert::uuid(&rule.id)?);
        let event = convert::uuid(&alert_event_id(&self.tenant_id, &alert, 1))?;
        detail.insert("rule_id".to_owned(), text(&rule.id));
        detail.insert("rule_name".to_owned(), Value::Str(rule.definition.name.clone()));
        detail.insert("stopped_at_ms".to_owned(), Value::Int(now));
        let detail = String::from_utf8(json::to_canonical(&Value::Object(detail)))
            .map_err(|_| stored("an alert detail is not text"))?;
        self.held.take(Place::Alert, alert_uuid, Hold::Exclusive)?;
        sqlx::query!(
            "INSERT INTO app.alerts
                 (id, tenant_id, kind, severity, dedup_key, state, title, detail, occurrences, opened_at,
                  last_seen_at, notify_due_at, last_event_seq, last_event_id)
             SELECT $1, $2, 'rule_stopped', 'high', $3, 'open', 'Automation rule stopped', $4::text::jsonb, 1,
                    at.now, at.now, at.now, 1, $5
             FROM (SELECT 'epoch'::timestamptz + $6::bigint * interval '1 millisecond' AS now) AS at",
            alert_uuid,
            self.tenant,
            dedup_key,
            detail,
            event,
            now,
        )
        .execute(&mut *self.tx)
        .await?;
        sqlx::query!(
            "INSERT INTO app.alert_events
                 (id, tenant_id, alert_id, seq, event_kind, state_after, severity, flapping, suppressed,
                  actor_kind, actor_id, detail, occurred_at, notify_eligible)
             VALUES ($1, $2, $3, 1, 'opened', 'open', 'high', false, false, 'rule', $4, $5::text::jsonb,
                     'epoch'::timestamptz + $6::bigint * interval '1 millisecond', true)",
            event,
            self.tenant,
            alert_uuid,
            rule_uuid,
            detail,
            now,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(alert)
    }

    /// Makes the jobs of one batch (`MT-148`, `MT-150`): one for each device that may have one and is not in
    /// its cooldown, or none at all when the rule must stop. `job_ids` holds at least
    /// [`LockedRuleRun::devices`] new identifiers.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] when [`LockedRuleRun::must_stop`] names a reason or there are too few
    /// identifiers, [`ErrorKind::LockOrder`] when `run` was not begun in this transaction, or a database error.
    pub async fn make_rule_jobs(
        &mut self,
        run: &LockedRuleRun,
        job_ids: &[Id],
        now_ms: u64,
    ) -> Result<RuleRunOutcome, Error> {
        self.require_run(run)?;
        if run.must_stop().is_some() {
            return Err(Error::new(ErrorKind::Invalid, "a rule that must stop makes no job"));
        }
        let now = convert::ms(now_ms)?;
        let definition = &run.rule.definition;
        let Some(env) = self.run_environment(run)? else {
            return Ok(RuleRunOutcome::MustStop { reason: RuleStopReason::ParametersRefused, device: None });
        };

        let eligible: Vec<&Id> = run
            .devices
            .iter()
            .filter(|(_, standing)| *standing == Standing::Eligible)
            .map(|(device, _)| &device.id)
            .collect();
        let uuids: Vec<Uuid> = eligible.iter().map(|id| convert::uuid(id)).collect::<Result<_, _>>()?;
        let cooling_from = now.saturating_sub(i64::from(definition.cooldown_s) * 1_000);
        let counted_from = now.saturating_sub(CUTOFF_WINDOW_MS);
        let past: BTreeMap<Uuid, (bool, i64)> = sqlx::query!(
            r#"SELECT j.device_id,
                      bool_or(j.created_at > 'epoch'::timestamptz + $4::bigint * interval '1 millisecond')
                          AS "cooling!",
                      count(*) FILTER (
                          WHERE j.created_at > 'epoch'::timestamptz + $5::bigint * interval '1 millisecond'
                            AND o.rule_revision = $6
                      ) AS "recent!"
               FROM app.jobs AS j
               JOIN app.rule_occurrences AS o ON o.tenant_id = j.tenant_id AND o.id = j.rule_occurrence_id
               WHERE j.tenant_id = $1 AND j.rule_id = $2 AND j.device_id = ANY($3)
                 AND j.created_at > 'epoch'::timestamptz + least($4::bigint, $5::bigint) * interval '1 millisecond'
               GROUP BY j.device_id"#,
            self.tenant,
            run.rule_uuid,
            &uuids,
            cooling_from,
            counted_from,
            convert::ms(run.rule.revision)?,
        )
        .fetch_all(&mut *self.tx)
        .await?
        .into_iter()
        .map(|row| (row.device_id, (row.cooling, row.recent)))
        .collect();

        let mut due = Vec::with_capacity(eligible.len());
        for (device, uuid) in eligible.iter().zip(&uuids) {
            let (cooling, recent) = past.get(uuid).copied().unwrap_or((false, 0));
            if cooling {
                continue;
            }
            if recent >= i64::from(definition.cutoff_runs) {
                return Ok(RuleRunOutcome::MustStop {
                    reason: RuleStopReason::LoopCutoff,
                    device: Some((*device).clone()),
                });
            }
            due.push(*device);
        }
        if job_ids.len() < due.len() {
            return Err(Error::new(ErrorKind::Invalid, "a rule's run needs an identifier for each job"));
        }

        let life_ends = now.saturating_add(i64::from(definition.job_life_s) * 1_000);
        let mut expires_ms = convert::unsigned(run.superseded.map_or(life_ends, |next| life_ends.min(next)))?;
        if let Some(signature) = &run.rule.signature {
            // `MT-170`, item 4: a PC starts nothing after the end date.
            expires_ms = expires_ms.min(signature.until_ms);
        }
        let (tenant_script_version, global_script_version) = match &definition.script {
            RuleScript::Tenant(version) => (Some(version.clone()), None),
            RuleScript::Global(version) => (None, Some(version.clone())),
        };
        let origin = RuleOrigin { rule: run.rule_uuid, occurrence: run.occurrence };
        let named = Named::by(&run.rule, Some(run.occurrence));
        let expires = convert::ms(expires_ms)?;
        let mut jobs = Vec::with_capacity(due.len());
        let body_sha256 = sha256(run.version.body.as_bytes());
        for (device, id) in due.iter().zip(job_ids) {
            let job = NewJob {
                id: id.clone(),
                device: (*device).clone(),
                author: run.author.id.clone(),
                tenant_script_version: tenant_script_version.clone(),
                global_script_version: global_script_version.clone(),
                interpreter: run.version.interpreter,
                body: run.version.body.clone(),
                args: Vec::new(),
                env: env.clone(),
                stdin: None,
                secret_env: Vec::new(),
                secret_env_sealed: None,
                timeout_s: run.version.timeout_s,
                output_cap_bytes: run.version.output_cap_bytes,
                created_ms: now_ms,
                expires_ms,
                request_id: None,
                request_fingerprint: None,
            };
            self.insert_job(&job, Some(origin), body_sha256).await?;
            let mut detail =
                job_detail(&named, &run.rule.id, &run.version, &definition.script, &env, &job.device, expires);
            if let Some(signature) = &run.rule.signature {
                let statement = run.for_devices.get(&job.device).or(run.for_every_device.as_ref());
                let statement = statement.ok_or_else(|| stored("a device of a signed run has no statement"))?.clone();
                self.store_job_signature(
                    &job.id,
                    &SealedSignature { signed_key_id: signature.key_id.clone(), statement, salt_sealed: None },
                )
                .await?;
                detail.insert("signed_by".to_owned(), Value::Str(signature.key_id.clone()));
            }
            self.audit(AuditRecord {
                time_ms: now_ms,
                actor: AuditActor::Rule(run.rule.id.clone()),
                action: JOB_CREATE.to_owned(),
                target: Some(("job".to_owned(), Some(job.id.clone()))),
                detail,
            });
            jobs.push((job.id, job.device));
        }

        let considered = count(run.considered)?;
        let (made, cooling) = (count(jobs.len())?, count(eligible.len() - due.len())?);
        let unsigned = count(run.devices.iter().filter(|(_, standing)| *standing == Standing::Unsigned).count())?;
        self.held.take(Place::RuleOccurrence, run.occurrence, Hold::Exclusive)?;
        let moved = sqlx::query_as!(
            EndedOccurrence,
            r#"UPDATE app.rule_occurrences
             SET after_device_id = coalesce($3, after_device_id),
                 devices_considered = devices_considered + $4, jobs_made = jobs_made + $5,
                 skipped_cooldown = skipped_cooldown + $6, skipped_ineligible = skipped_ineligible + $7,
                 skipped_unsigned = skipped_unsigned + $10,
                 lease_until = NULL, status = CASE WHEN $8 THEN 'dispatched' ELSE status END,
                 closed_at = CASE WHEN $8 THEN 'epoch'::timestamptz + $9::bigint * interval '1 millisecond' END,
                 waiting_since = 'epoch'::timestamptz + $9::bigint * interval '1 millisecond'
             WHERE tenant_id = $1 AND id = $2 AND status = 'pending'
             RETURNING (extract(epoch FROM scheduled_for) * 1000)::bigint AS "scheduled?",
                       (extract(epoch FROM first_missed_for) * 1000)::bigint AS "first_missed?",
                       device_id AS device, alert_id AS alert, alert_event_id AS alert_event,
                       devices_considered AS considered, jobs_made AS made,
                       skipped_cooldown AS cooling, skipped_ineligible AS ineligible,
                       skipped_unsigned AS unsigned"#,
            self.tenant,
            run.occurrence,
            run.last,
            considered,
            made,
            cooling,
            considered - made - cooling - unsigned,
            run.ends,
            now,
            unsigned,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        .ok_or_else(|| stored("an occurrence closed under its rule's lock"))?;
        if run.ends {
            self.audit_occurrence(&run.rule.id, &named, "dispatched", None, &moved, now_ms);
        }
        Ok(RuleRunOutcome::Made { jobs, closed: run.ends })
    }
}

/// The action of the entry for a job that was made, whoever made it.
const JOB_CREATE: &str = "job.create";

/// What each audit entry of a rule names (`MT-153`, item 1).
struct Named<'a> {
    /// The operator with whose authority the revision ran.
    author: Option<&'a Id>,
    /// The operator who created the rule, when that is another one.
    created_by: Option<&'a Id>,
    revision: u64,
    trigger: &'a str,
    occurrence: Option<Id>,
}

impl<'a> Named<'a> {
    fn by(rule: &'a RuleRecord, occurrence: Option<Uuid>) -> Self {
        Self {
            author: Some(&rule.author),
            created_by: Some(&rule.created_by).filter(|creator| **creator != rule.author),
            revision: rule.revision,
            trigger: rule.definition.trigger.as_str(),
            occurrence: occurrence.map(convert::id),
        }
    }

    fn detail(&self) -> BTreeMap<String, Value> {
        let mut detail = BTreeMap::from([
            // The column's own constraint keeps a revision within an exact integer.
            ("rule_revision".to_owned(), Value::Int(i64::try_from(self.revision).unwrap_or(MAX_INT))),
            ("trigger".to_owned(), Value::Str(self.trigger.to_owned())),
        ]);
        for (name, id) in [
            ("author_operator_id", self.author),
            ("created_by", self.created_by),
            ("occurrence_id", self.occurrence.as_ref()),
        ] {
            if let Some(id) = id {
                detail.insert(name.to_owned(), text(id));
            }
        }
        detail
    }
}

/// What set off an occurrence that has just been changed, and its counts.
#[derive(Default)]
struct EndedOccurrence {
    scheduled: Option<i64>,
    first_missed: Option<i64>,
    device: Option<Uuid>,
    alert: Option<Uuid>,
    alert_event: Option<Uuid>,
    considered: i32,
    made: i32,
    cooling: i32,
    ineligible: i32,
    unsigned: i32,
}

impl EndedOccurrence {
    /// Adds it to an entry's detail.
    fn describe(&self, detail: &mut BTreeMap<String, Value>) {
        for (name, time) in [("scheduled_ms", self.scheduled), ("first_missed_ms", self.first_missed)] {
            if let Some(time) = time {
                detail.insert(name.to_owned(), Value::Int(time));
            }
        }
        for (name, id) in [("device_id", self.device), ("alert_id", self.alert), ("alert_event_id", self.alert_event)] {
            if let Some(id) = id {
                detail.insert(name.to_owned(), text(&convert::id(id)));
            }
        }
        for (name, number) in [
            ("devices_considered", self.considered),
            ("jobs_made", self.made),
            ("skipped_cooldown", self.cooling),
            ("skipped_ineligible", self.ineligible),
            ("skipped_unsigned", self.unsigned),
        ] {
            detail.insert(name.to_owned(), Value::Int(i64::from(number)));
        }
    }
}

/// The detail of the entry for one job of a rule (`MT-153`, item 2): an operator's run has the same fields.
fn job_detail(
    named: &Named<'_>,
    rule: &Id,
    version: &ScriptVersionRecord,
    script: &RuleScript,
    env: &BTreeMap<String, String>,
    device: &Id,
    expires_ms: i64,
) -> BTreeMap<String, Value> {
    let library = match script {
        RuleScript::Tenant(_) => "tenant",
        RuleScript::Global(_) => "global",
    };
    let env = env.iter().map(|(name, value)| (name.clone(), Value::Str(value.clone()))).collect();
    let mut detail = named.detail();
    detail.extend([
        ("args".to_owned(), Value::Array(Vec::new())),
        ("body_sha256".to_owned(), Value::Str(hex_encode(&version.body_sha256))),
        ("device_id".to_owned(), text(device)),
        ("env".to_owned(), Value::Object(env)),
        ("expires_ms".to_owned(), Value::Int(expires_ms)),
        ("interpreter".to_owned(), Value::Str(interpreter_name(version.interpreter).to_owned())),
        ("library".to_owned(), Value::Str(library.to_owned())),
        ("output_cap_bytes".to_owned(), Value::Int(i64::from(version.output_cap_bytes))),
        ("rule_id".to_owned(), text(rule)),
        ("script_id".to_owned(), text(&version.script_id)),
        ("script_version".to_owned(), Value::Int(i64::from(version.version))),
        ("script_version_id".to_owned(), text(&version.id)),
        ("secret_env".to_owned(), Value::Array(Vec::new())),
        ("timeout_s".to_owned(), Value::Int(i64::from(version.timeout_s))),
    ]);
    detail
}

/// The dedup key of the alert that a rule was stopped (`AL-45`).
fn stopped_alert_key(rule: &Id) -> String {
    format!("{}:{rule}", AlertKind::RuleStopped.as_str())
}

/// The identifier of the occurrence that an event gives a rule (`MT-152`, item 4).
fn occurrence_id(tenant: &Id, rule: Uuid, event: &RuleEvent) -> Id {
    let key = match event {
        RuleEvent::Enrollment { device } => device,
        RuleEvent::Alert { event, .. } => event,
    };
    let mut bytes = OCCURRENCE_ID_TAG.to_vec();
    bytes.extend_from_slice(&tenant.to_bytes());
    bytes.extend_from_slice(rule.as_bytes());
    bytes.extend_from_slice(&key.to_bytes());
    let digest = sha256(&bytes);
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    Id::from_bytes(id)
}

/// The identifier of a statement's row: `ownrmm-db` makes no random one, and there is one for a rule and a device.
fn statement_row_id(rule: Uuid, device: Option<Uuid>) -> Uuid {
    let mut bytes = STATEMENT_ID_TAG.to_vec();
    bytes.extend_from_slice(rule.as_bytes());
    bytes.extend_from_slice(device.unwrap_or_default().as_bytes());
    let digest = sha256(&bytes);
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    Uuid::from_bytes(id)
}

fn text(id: &Id) -> Value {
    Value::Str(id.as_str().to_owned())
}

/// An occurrence that still waits.
struct WaitingOccurrence {
    rule: Uuid,
    revision: i64,
    trigger: String,
    device: Option<Uuid>,
    after: Option<Uuid>,
    deadline: i64,
    superseded: Option<i64>,
    scheduled: Option<i64>,
    recovered: bool,
}

fn count(of: usize) -> Result<i32, Error> {
    i32::try_from(of).map_err(|_| Error::new(ErrorKind::Invalid, "a count is out of range"))
}

fn limit(value: u32) -> Result<i32, Error> {
    i32::try_from(value).map_err(|_| Error::new(ErrorKind::Invalid, "a rule's limit is out of range"))
}

fn script_columns(script: &RuleScript) -> Result<(Option<Uuid>, Option<Uuid>), Error> {
    Ok(match script {
        RuleScript::Tenant(version) => (Some(convert::uuid(version)?), None),
        RuleScript::Global(version) => (None, Some(convert::uuid(version)?)),
    })
}

fn parameters_text(parameters: &BTreeMap<String, String>) -> Result<String, Error> {
    let object = parameters.iter().map(|(name, value)| (name.clone(), Value::Str(value.clone()))).collect();
    String::from_utf8(json::to_canonical(&Value::Object(object)))
        .map_err(|_| Error::new(ErrorKind::Invalid, "a rule's parameters are not text"))
}
