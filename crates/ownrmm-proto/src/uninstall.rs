//! Authenticated agent uninstall reporting and remote uninstall command frames
//! (`docs/spec/protocol.md`, `PR-182` to `PR-186`; `docs/spec/alerting.md`, `AL-2`, `AL-42`;
//! `docs/spec/multi-tenancy.md`, `MT-139` to `MT-141`).
//!
//! Pure and deterministic: no clock, no I/O, no randomness. Endpoint-supplied actor strings
//! (`name`, `sid`) are strictly bounded untrusted display data (`AL-2`, `PR-66`, `TM-26`, `TM-37`).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::encoding::{Id, require};
use crate::error::DecodeError;
use crate::intent::{SMALL_STATEMENT_BYTES, check_envelope};
use crate::inventory::InventoryTimeSource;
use crate::json::{self, MAX_INT, Value};
use crate::sign::{Envelope, Purpose};

/// Optional protocol v1 feature carrying remote uninstall commands and pre-removal reports
/// (`PR-122`, `PR-182`).
pub const UNINSTALL_FEATURE: &str = "uninstall.v1";

/// Maximum UTF-8 byte length of an endpoint-reported uninstall actor `name` (`PR-184`, `MT-139.3`).
pub const MAX_UNINSTALL_ACTOR_NAME_BYTES: usize = 256;

/// Maximum ASCII byte length of an endpoint-reported uninstall actor `sid` (`PR-184`, `MT-139.3`).
pub const MAX_UNINSTALL_ACTOR_SID_BYTES: usize = 128;

/// Default bounded wait for `agent.uninstall_ack` after sending `agent.uninstall_report` (`PR-185.7`).
pub const DEFAULT_UNINSTALL_RECEIPT_TIMEOUT_MS: u64 = 10_000;

const MAX_INT_U64: u64 = MAX_INT as u64;

/// Whether a connection carries `uninstall.v1`: both peers announced [`UNINSTALL_FEATURE`]
/// (`PR-122`, `PR-182`).
#[must_use]
pub fn uninstall_negotiated(agent_features: &[String], server_features: &[String]) -> bool {
    let listed = |features: &[String]| features.iter().any(|name| name == UNINSTALL_FEATURE);
    listed(agent_features) && listed(server_features)
}

/// Validates a bounded trimmed plain-text uninstall actor `name` (`1..=256` UTF-8 bytes, trimmed,
/// zero `char::is_control()`, `PR-184`, `AL-2`).
#[must_use]
pub fn is_valid_actor_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_UNINSTALL_ACTOR_NAME_BYTES
        && text.trim() == text
        && !text.chars().any(char::is_control)
}

/// Validates an endpoint-reported Windows SID or safe ASCII security identifier (`1..=128` ASCII bytes,
/// strictly `[A-Za-z0-9-]+`, `PR-184`, `MT-139.3`).
#[must_use]
pub fn is_valid_actor_sid(sid: &str) -> bool {
    !sid.is_empty()
        && sid.len() <= MAX_UNINSTALL_ACTOR_SID_BYTES
        && sid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Sanitizes a raw endpoint account string into a valid wire `name` (`PR-184`, `AL-2`): strips
/// Unicode control characters, trims whitespace, truncates on a UTF-8 character boundary to at most
/// [`MAX_UNINSTALL_ACTOR_NAME_BYTES`], and returns `None` if nothing remains.
#[must_use]
pub fn sanitize_actor_name(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|ch| !ch.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut end = trimmed.len().min(MAX_UNINSTALL_ACTOR_NAME_BYTES);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let truncated = trimmed[..end].trim();
    if truncated.is_empty() { None } else { Some(truncated.to_owned()) }
}

/// Sanitizes a raw endpoint SID string into a valid wire `sid` (`PR-184`, `AL-2`), returning `None`
/// if trimmed input is empty, exceeds [`MAX_UNINSTALL_ACTOR_SID_BYTES`], or contains non-`[A-Za-z0-9-]` bytes.
#[must_use]
pub fn sanitize_actor_sid(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if is_valid_actor_sid(trimmed) { Some(trimmed.to_owned()) } else { None }
}

/// How an agent uninstall was initiated (`PR-184`, `MT-139`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum UninstallSource {
    /// Initiated locally on the machine (`uninstall.ps1`, `ownrmm-agent uninstall`, MSI, etc.).
    Local,
    /// Initiated remotely by an authenticated OwnRMM operator via `agent.uninstall`.
    RemoteOperator,
}

impl UninstallSource {
    /// Wire and database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::RemoteOperator => "remote_operator",
        }
    }

    /// Parses a wire or database uninstall source.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "local" => Some(Self::Local),
            "remote_operator" => Some(Self::RemoteOperator),
            _ => None,
        }
    }
}

/// Which uninstaller path initiated removal (`PR-184`, `MT-139`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum UninstallMechanism {
    /// `ownrmm-agent uninstall` CLI subcommand.
    Cli,
    /// `installer/windows/uninstall.ps1` script.
    Script,
    /// Windows Installer MSI uninstall (`P4.4`).
    Msi,
    /// Running service handling `agent.uninstall` directly.
    ServiceCommand,
    /// Unknown or fallback mechanism.
    Unknown,
}

impl UninstallMechanism {
    /// Wire and database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Script => "script",
            Self::Msi => "msi",
            Self::ServiceCommand => "service_command",
            Self::Unknown => "unknown",
        }
    }

    /// Parses a wire or database uninstall mechanism.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "cli" => Some(Self::Cli),
            "script" => Some(Self::Script),
            "msi" => Some(Self::Msi),
            "service_command" => Some(Self::ServiceCommand),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Endpoint-reported actor classification carried in `agent.uninstall_report` (`PR-184`).
///
/// Server-authoritative operator attribution (`operator`) is never accepted directly from an
/// endpoint; it is assigned solely by the server when correlating a pending `remote_operator`
/// request (`PR-185.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninstallActorKind {
    /// Named Windows account captured from the invoking token or session.
    WindowsAccount,
    /// Named POSIX user account. No agent sends it: no macOS or Linux agent is planned (Q-138).
    UnixUser,
    /// Explicitly removed by `NT AUTHORITY\SYSTEM` or `root`.
    System,
    /// Actor could not be determined on the machine.
    Unknown,
}

impl UninstallActorKind {
    /// Wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WindowsAccount => "windows_account",
            Self::UnixUser => "unix_user",
            Self::System => "system",
            Self::Unknown => "unknown",
        }
    }

    /// Parses a wire endpoint actor kind.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "windows_account" => Some(Self::WindowsAccount),
            "unix_user" => Some(Self::UnixUser),
            "system" => Some(Self::System),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Stored and API actor classification in confirmed `app.device_uninstall_history` (`MT-139.3`, `MT-141`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum UninstallRecordActorKind {
    /// Server-verified OwnRMM operator who passed step-up on `POST .../uninstall`.
    Operator,
    /// Endpoint-reported Windows user or domain account.
    WindowsAccount,
    /// Endpoint-reported POSIX user account. No agent sends it: no macOS or Linux agent is planned (Q-138).
    UnixUser,
    /// Endpoint-reported `NT AUTHORITY\SYSTEM` or `root`.
    System,
    /// Actor could not be determined.
    Unknown,
}

impl UninstallRecordActorKind {
    /// Wire and database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::WindowsAccount => "windows_account",
            Self::UnixUser => "unix_user",
            Self::System => "system",
            Self::Unknown => "unknown",
        }
    }

    /// Parses a stored or API actor kind.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "operator" => Some(Self::Operator),
            "windows_account" => Some(Self::WindowsAccount),
            "unix_user" => Some(Self::UnixUser),
            "system" => Some(Self::System),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

impl From<UninstallActorKind> for UninstallRecordActorKind {
    fn from(kind: UninstallActorKind) -> Self {
        match kind {
            UninstallActorKind::WindowsAccount => Self::WindowsAccount,
            UninstallActorKind::UnixUser => Self::UnixUser,
            UninstallActorKind::System => Self::System,
            UninstallActorKind::Unknown => Self::Unknown,
        }
    }
}

/// Lifecycle state of an operator-initiated remote uninstall request (`MT-139.2`, `MT-141`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum DeviceUninstallRequestStatus {
    /// Queued and awaiting a confirmed `agent.uninstall_report` from the device.
    Pending,
    /// Confirmed by an authenticated `agent.uninstall_report` naming this request.
    Confirmed,
    /// Superseded because the agent reported a confirmed local uninstall first.
    SupersededLocal,
    /// Closed because the device was revoked before confirming uninstall.
    DeviceRevoked,
    /// Closed because the tenant was archived before confirming uninstall.
    TenantArchived,
}

impl DeviceUninstallRequestStatus {
    /// Wire and database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Confirmed => "confirmed",
            Self::SupersededLocal => "superseded_local",
            Self::DeviceRevoked => "device_revoked",
            Self::TenantArchived => "tenant_archived",
        }
    }

    /// Parses a stored or API uninstall request status.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "confirmed" => Some(Self::Confirmed),
            "superseded_local" => Some(Self::SupersededLocal),
            "device_revoked" => Some(Self::DeviceRevoked),
            "tenant_archived" => Some(Self::TenantArchived),
            _ => None,
        }
    }
}

/// Endpoint-reported actor object inside `agent.uninstall_report` (`PR-184`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UninstallActorReport {
    /// Endpoint actor classification.
    pub kind: UninstallActorKind,
    /// Bounded account name (`1..=256` UTF-8 bytes, trimmed, no control chars).
    pub name: Option<String>,
    /// Optional Windows SID (`1..=128` ASCII bytes `[A-Za-z0-9-]+`).
    pub sid: Option<String>,
}

impl UninstallActorReport {
    /// Fallback actor used when Windows does not record or cannot determine who removed the agent (`PR-184`).
    #[must_use]
    pub const fn unknown() -> Self {
        Self { kind: UninstallActorKind::Unknown, name: None, sid: None }
    }

    /// Validates all `PR-184` actor invariants and cross-field rules.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if any field or combination violates `PR-184`.
    pub fn validate(&self) -> Result<(), DecodeError> {
        if let Some(name) = &self.name {
            require(is_valid_actor_name(name))?;
        }
        if let Some(sid) = &self.sid {
            require(is_valid_actor_sid(sid))?;
        }
        match self.kind {
            UninstallActorKind::WindowsAccount => require(self.name.is_some()),
            UninstallActorKind::UnixUser => require(self.name.is_some() && self.sid.is_none()),
            UninstallActorKind::System => Ok(()),
            UninstallActorKind::Unknown => require(self.name.is_none() && self.sid.is_none()),
        }
    }

    /// Decodes an [`UninstallActorReport`] from a parsed [`Value`] ignoring unknown object members
    /// (`PR-12`, `PR-184`) and refusing explicit `null` for optional members.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] on malformed object, explicit `null`, or violated cross-field constraints.
    pub fn from_value(value: Value) -> Result<Self, DecodeError> {
        let Value::Object(mut obj) = value else {
            return Err(DecodeError::NotAnObject);
        };
        let kind = UninstallActorKind::parse(&take_string(&mut obj, "kind")?).ok_or(DecodeError::Invalid)?;
        let name = take_opt_string(&mut obj, "name")?;
        let sid = take_opt_string(&mut obj, "sid")?;
        let actor = Self { kind, name, sid };
        actor.validate()?;
        Ok(actor)
    }

    /// Serializes this actor object omitting absent optional members (`PR-184`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if validation fails.
    pub fn to_json(&self) -> Result<serde_json::Value, DecodeError> {
        self.validate()?;
        let mut map = serde_json::Map::new();
        map.insert("kind".to_owned(), serde_json::Value::String(self.kind.as_str().to_owned()));
        if let Some(name) = &self.name {
            map.insert("name".to_owned(), serde_json::Value::String(name.clone()));
        }
        if let Some(sid) = &self.sid {
            map.insert("sid".to_owned(), serde_json::Value::String(sid.clone()));
        }
        Ok(serde_json::Value::Object(map))
    }
}

/// `agent.uninstall`: server → agent operator-initiated remote uninstall command (`PR-183`, `PR-274`).
///
/// Feature `uninstall.v1`, non-reply frame. Carries zero operator PII or internal operator IDs (`TM-34`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentUninstall {
    /// Server-generated identifier of the `app.device_uninstall_requests` row (`PR-16`).
    pub request_id: Id,
    /// Server timestamp when the operator requested removal (`0..=(2^53 − 1)`, `PR-15`).
    pub requested_at_ms: u64,
    /// Optional signed `remove_agent` statement (`PR-274`, `PF-23`; max 4 KiB).
    pub statement: Option<Envelope>,
}

impl AgentUninstall {
    /// Validates `PR-183` and `PR-274` bounds.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if `requested_at_ms` exceeds `PR-17` `MAX_INT` or `statement` is invalid.
    pub fn validate(&self) -> Result<(), DecodeError> {
        require(self.requested_at_ms <= MAX_INT_U64)?;
        if let Some(statement) = &self.statement {
            check_envelope(statement, Purpose::Protection, SMALL_STATEMENT_BYTES).map_err(|_| DecodeError::Invalid)?;
        }
        Ok(())
    }

    /// Decodes an [`AgentUninstall`] from a parsed [`Value`] ignoring unknown object members (`PR-12`, `PR-183`,
    /// `PR-274`) and refusing explicit `null` for `statement` (`PR-57`).
    ///
    /// # Errors
    ///
    /// [`DecodeError`] on missing required fields, wrong types, explicit `null`, or out-of-range integers.
    pub fn from_value(value: Value) -> Result<Self, DecodeError> {
        let Value::Object(mut obj) = value else {
            return Err(DecodeError::NotAnObject);
        };
        let request_id = Id::parse(&take_string(&mut obj, "request_id")?)?;
        let requested_at_ms = take_u64(&mut obj, "requested_at_ms")?;
        let statement = match obj.remove("statement") {
            None => None,
            Some(Value::Null) => return Err(DecodeError::Invalid),
            Some(val) => Some(json::from_value(val)?),
        };
        let cmd = Self { request_id, requested_at_ms, statement };
        cmd.validate()?;
        Ok(cmd)
    }

    /// Serializes this command into a `serde_json::Value` object (`PR-183`, `PR-274`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if validation fails.
    pub fn to_json(&self) -> Result<serde_json::Value, DecodeError> {
        self.validate()?;
        let mut map = serde_json::Map::new();
        map.insert("request_id".to_owned(), serde_json::Value::String(self.request_id.as_str().to_owned()));
        map.insert("requested_at_ms".to_owned(), serde_json::Value::Number(self.requested_at_ms.into()));
        if let Some(statement) = &self.statement {
            let value = serde_json::to_value(statement).map_err(|_| DecodeError::Invalid)?;
            map.insert("statement".to_owned(), value);
        }
        Ok(serde_json::Value::Object(map))
    }
}

/// `agent.uninstall_report`: agent → server final authenticated frame sent before agent removal (`PR-184`).
///
/// Feature `uninstall.v1`, non-reply frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentUninstallReport {
    /// Unique identifier for this uninstall attempt, kept unchanged across retries (`PR-16`, `AL-4.3`).
    pub report_id: Id,
    /// Whether removal was initiated locally on the endpoint or remotely by an operator.
    pub source: UninstallSource,
    /// Server request ID; required iff `source == UninstallSource::RemoteOperator`.
    pub request_id: Option<Id>,
    /// Uninstaller mechanism that initiated removal.
    pub mechanism: UninstallMechanism,
    /// Endpoint-reported actor who initiated removal (untrusted display data, `AL-2`).
    pub actor: UninstallActorReport,
    /// Endpoint timestamp when removal began (`0..=(2^53 − 1)`, `PR-15`).
    pub collected_at_ms: u64,
    /// Whether `collected_at_ms` came from the `PR-53` server estimate or device wall clock.
    pub time_source: InventoryTimeSource,
}

impl AgentUninstallReport {
    /// Validates every `PR-184` bound and cross-field constraint.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] on any violation.
    pub fn validate(&self) -> Result<(), DecodeError> {
        match self.source {
            UninstallSource::Local => require(self.request_id.is_none())?,
            UninstallSource::RemoteOperator => require(self.request_id.is_some())?,
        }
        require(self.collected_at_ms <= MAX_INT_U64)?;
        self.actor.validate()
    }

    /// Decodes an [`AgentUninstallReport`] from a parsed [`Value`] ignoring unknown object members
    /// (`PR-12`, `PR-184`) and refusing explicit `null` for optional members.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] on missing required fields, wrong types, explicit `null`, or violated constraints.
    pub fn from_value(value: Value) -> Result<Self, DecodeError> {
        let Value::Object(mut obj) = value else {
            return Err(DecodeError::NotAnObject);
        };
        let report_id = Id::parse(&take_string(&mut obj, "report_id")?)?;
        let source = UninstallSource::parse(&take_string(&mut obj, "source")?).ok_or(DecodeError::Invalid)?;
        let request_id = match obj.remove("request_id") {
            None => None,
            Some(Value::Str(s)) => Some(Id::parse(&s)?),
            Some(_) => return Err(DecodeError::Invalid),
        };
        let mechanism = UninstallMechanism::parse(&take_string(&mut obj, "mechanism")?).ok_or(DecodeError::Invalid)?;
        let actor_val = obj.remove("actor").ok_or(DecodeError::Invalid)?;
        let actor = UninstallActorReport::from_value(actor_val)?;
        let collected_at_ms = take_u64(&mut obj, "collected_at_ms")?;
        let time_source = parse_time_source(&take_string(&mut obj, "time_source")?)?;

        let report = Self { report_id, source, request_id, mechanism, actor, collected_at_ms, time_source };
        report.validate()?;
        Ok(report)
    }

    /// Serializes this report into a `serde_json::Value` object (`PR-184`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if validation fails.
    pub fn to_json(&self) -> Result<serde_json::Value, DecodeError> {
        self.validate()?;
        let mut map = serde_json::Map::new();
        map.insert("report_id".to_owned(), serde_json::Value::String(self.report_id.as_str().to_owned()));
        map.insert("source".to_owned(), serde_json::Value::String(self.source.as_str().to_owned()));
        if let Some(request_id) = &self.request_id {
            map.insert("request_id".to_owned(), serde_json::Value::String(request_id.as_str().to_owned()));
        }
        map.insert("mechanism".to_owned(), serde_json::Value::String(self.mechanism.as_str().to_owned()));
        map.insert("actor".to_owned(), self.actor.to_json()?);
        map.insert("collected_at_ms".to_owned(), serde_json::Value::Number(self.collected_at_ms.into()));
        map.insert("time_source".to_owned(), serde_json::Value::String(time_source_str(self.time_source).to_owned()));
        Ok(serde_json::Value::Object(map))
    }
}

/// Outcome carried in `agent.uninstall_ack` (`PR-185`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninstallAckStatus {
    /// Removal report was newly persisted and confirmed.
    Accepted,
    /// Exact `report_id` was already persisted for this device (idempotent lost-ack retry).
    Duplicate,
    /// A different `report_id` was already persisted for this device (writes nothing).
    AlreadyRemoved,
    /// Report was rejected (see `reason`); nothing was persisted.
    Rejected,
}

impl UninstallAckStatus {
    /// Wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Duplicate => "duplicate",
            Self::AlreadyRemoved => "already_removed",
            Self::Rejected => "rejected",
        }
    }

    /// Parses a wire ack status.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "accepted" => Some(Self::Accepted),
            "duplicate" => Some(Self::Duplicate),
            "already_removed" => Some(Self::AlreadyRemoved),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }
}

/// Reason carried in a rejected `agent.uninstall_ack` (`PR-185`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninstallRejectReason {
    /// The device's tenant is archived (`MT-7`).
    ArchivedTenant,
    /// `source == "remote_operator"` named a missing, non-pending, or foreign `request_id` (`PR-185.4`).
    UnknownRequest,
}

impl UninstallRejectReason {
    /// Wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ArchivedTenant => "archived_tenant",
            Self::UnknownRequest => "unknown_request",
        }
    }

    /// Parses a wire reject reason.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "archived_tenant" => Some(Self::ArchivedTenant),
            "unknown_request" => Some(Self::UnknownRequest),
            _ => None,
        }
    }
}

/// `agent.uninstall_ack`: server → agent durable receipt confirming `agent.uninstall_report` (`PR-185`).
///
/// Feature `uninstall.v1`, reply frame (`re` required).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentUninstallAck {
    /// Echoed `report_id` from `agent.uninstall_report`.
    pub report_id: Id,
    /// Durable persistence outcome.
    pub status: UninstallAckStatus,
    /// Server confirmation timestamp (`0..=(2^53 − 1)`); required on non-rejected outcomes, forbidden on rejected.
    pub confirmed_at_ms: Option<u64>,
    /// Rejection reason; required iff `status == UninstallAckStatus::Rejected`.
    pub reason: Option<UninstallRejectReason>,
}

impl AgentUninstallAck {
    /// Validates `PR-185` cross-field constraints.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if `confirmed_at_ms` or `reason` violates `status` requirements.
    pub fn validate(&self) -> Result<(), DecodeError> {
        match self.status {
            UninstallAckStatus::Accepted | UninstallAckStatus::Duplicate | UninstallAckStatus::AlreadyRemoved => {
                let Some(ms) = self.confirmed_at_ms else {
                    return Err(DecodeError::Invalid);
                };
                require(ms <= MAX_INT_U64)?;
                require(self.reason.is_none())
            }
            UninstallAckStatus::Rejected => require(self.confirmed_at_ms.is_none() && self.reason.is_some()),
        }
    }

    /// Decodes an [`AgentUninstallAck`] from a parsed [`Value`] ignoring unknown object members
    /// (`PR-12`, `PR-185`) and refusing explicit `null` for optional members.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] on missing required fields, wrong types, explicit `null`, or violated constraints.
    pub fn from_value(value: Value) -> Result<Self, DecodeError> {
        let Value::Object(mut obj) = value else {
            return Err(DecodeError::NotAnObject);
        };
        let report_id = Id::parse(&take_string(&mut obj, "report_id")?)?;
        let status = UninstallAckStatus::parse(&take_string(&mut obj, "status")?).ok_or(DecodeError::Invalid)?;
        let confirmed_at_ms = match obj.remove("confirmed_at_ms") {
            None => None,
            Some(Value::Int(n)) if n >= 0 => Some(n.unsigned_abs()),
            Some(_) => return Err(DecodeError::Invalid),
        };
        let reason = match obj.remove("reason") {
            None => None,
            Some(Value::Str(s)) => Some(UninstallRejectReason::parse(&s).ok_or(DecodeError::Invalid)?),
            Some(_) => return Err(DecodeError::Invalid),
        };
        let ack = Self { report_id, status, confirmed_at_ms, reason };
        ack.validate()?;
        Ok(ack)
    }

    /// Serializes this receipt into a `serde_json::Value` object (`PR-185`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if validation fails.
    pub fn to_json(&self) -> Result<serde_json::Value, DecodeError> {
        self.validate()?;
        let mut map = serde_json::Map::new();
        map.insert("report_id".to_owned(), serde_json::Value::String(self.report_id.as_str().to_owned()));
        map.insert("status".to_owned(), serde_json::Value::String(self.status.as_str().to_owned()));
        if let Some(ms) = self.confirmed_at_ms {
            map.insert("confirmed_at_ms".to_owned(), serde_json::Value::Number(ms.into()));
        }
        if let Some(reason) = self.reason {
            map.insert("reason".to_owned(), serde_json::Value::String(reason.as_str().to_owned()));
        }
        Ok(serde_json::Value::Object(map))
    }
}

/// Composite keyset cursor for `GET /api/v1/tenants/{tenant_id}/uninstall-history` ordered by
/// `(confirmed_at DESC, id DESC)` (`MT-141.2`).
///
/// Format: `<confirmed_ms>:<id>` where `<confirmed_ms>` is a plain non-negative `PR-17` integer
/// (`0` or `[1-9][0-9]*`, `<= 2^53 - 1`) and `<id>` is a canonical lowercase UUID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UninstallHistoryCursor {
    /// Confirmation timestamp in Unix milliseconds.
    pub confirmed_ms: u64,
    /// Server-generated `app.device_uninstall_history.id` tie-breaker.
    pub id: Id,
}

impl UninstallHistoryCursor {
    /// Parses `<confirmed_ms>:<id>` strictly (zero leading zeros on multi-digit timestamps, `<= MAX_INT`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if the cursor is malformed.
    pub fn parse(raw: &str) -> Result<Self, DecodeError> {
        let (ts_str, id_str) = raw.split_once(':').ok_or(DecodeError::Invalid)?;
        require(!ts_str.is_empty() && ts_str.bytes().all(|b| b.is_ascii_digit()))?;
        if ts_str.len() > 1 && ts_str.starts_with('0') {
            return Err(DecodeError::Invalid);
        }
        let confirmed_ms: u64 = ts_str.parse().map_err(|_| DecodeError::Invalid)?;
        require(confirmed_ms <= MAX_INT_U64)?;
        let id = Id::parse(id_str)?;
        Ok(Self { confirmed_ms, id })
    }

    /// Encodes as `<confirmed_ms>:<id>`.
    #[must_use]
    pub fn encode(&self) -> String {
        format!("{}:{}", self.confirmed_ms, self.id)
    }
}

impl fmt::Display for UninstallHistoryCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.confirmed_ms, self.id)
    }
}

fn take_string(obj: &mut std::collections::BTreeMap<String, Value>, key: &str) -> Result<String, DecodeError> {
    match obj.remove(key) {
        Some(Value::Str(s)) => Ok(s),
        _ => Err(DecodeError::Invalid),
    }
}

fn take_opt_string(
    obj: &mut std::collections::BTreeMap<String, Value>,
    key: &str,
) -> Result<Option<String>, DecodeError> {
    match obj.remove(key) {
        None => Ok(None),
        Some(Value::Str(s)) => Ok(Some(s)),
        Some(_) => Err(DecodeError::Invalid),
    }
}

fn take_u64(obj: &mut std::collections::BTreeMap<String, Value>, key: &str) -> Result<u64, DecodeError> {
    match obj.remove(key) {
        Some(Value::Int(n)) if n >= 0 => Ok(n.unsigned_abs()),
        _ => Err(DecodeError::Invalid),
    }
}

fn parse_time_source(raw: &str) -> Result<InventoryTimeSource, DecodeError> {
    match raw {
        "server_estimate" => Ok(InventoryTimeSource::ServerEstimate),
        "device_wall_clock" => Ok(InventoryTimeSource::DeviceWallClock),
        _ => Err(DecodeError::Invalid),
    }
}

const fn time_source_str(ts: InventoryTimeSource) -> &'static str {
    match ts {
        InventoryTimeSource::ServerEstimate => "server_estimate",
        InventoryTimeSource::DeviceWallClock => "device_wall_clock",
    }
}
