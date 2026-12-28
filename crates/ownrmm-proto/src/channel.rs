//! The channel: its handshake and its frames (`docs/spec/protocol.md`, sections 6 to 9, 12, 14 and 17).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::backup::{BACKUP_FEATURE, BackupReport, BackupReportAck};
use crate::encoding::{Arch, Bytes, FixedBytes, Id, OsFamily, Sha256Hex, Version, is_name, require, text_within};
use crate::error::{DecodeError, EncodeError};
use crate::event_log::{EVENT_LOG_FEATURE, EventLogReport, EventLogReportAck};
use crate::intent::protection::{EXCEPTIONS_BYTES, validate_floor_setting_names};
use crate::intent::{
    PROTECTION_FLOOR_FEATURE, SIGNED_MODE_FEATURE, TrustAck, TrustChangeFrame, TrustExceptions, TrustKeys,
    TrustReportFrame, TrustWithdraw, check_envelope,
};
use crate::inventory::{
    DAILY_SERVICES_FEATURE, INVENTORY_FEATURE, InventoryAck, InventoryChunk, InventoryDailyServices,
};
use crate::job::{
    AckReason, JobAck, JobOffer, JobOutput, JobOutputAck, JobRef, JobResult, JobStatus, START_GRANT_FEATURE,
    StartGrant, StartRefusal, StartRequest,
};
use crate::json::{self, MAX_INT, Value};
use crate::limits::{EffectiveLimits, HANDSHAKE_FRAME_BYTES, Limits, POLICY_BYTES};
use crate::patch::{PATCH_FEATURE, PatchReport, PatchReportAck};
use crate::policy_report::{POLICY_REPORT_FEATURE, PolicyReport, PolicyReportAck};
use crate::remote_access::{REMOTE_ACCESS_FEATURE, RemoteAccessReport, RemoteAccessReportAck};
use crate::sign::{Envelope, PublicKey, Purpose, SignatureError, SigningKey};
use crate::terminal::{
    TERMINAL_FEATURE, TerminalClosed, TerminalInput, TerminalLeaseFrame, TerminalOpen, TerminalOutput, TerminalRef,
    TerminalRefused, TerminalResize,
};
use crate::uninstall::{AgentUninstall, AgentUninstallAck, AgentUninstallReport, UNINSTALL_FEATURE};
use crate::update::UPDATE_FEATURE;

/// The WebSocket subprotocol of version 1 (PR-42).
pub const SUBPROTOCOL_V1: &str = "ownrmm.agent.v1";

/// The protocol version number that the handshake payload repeats (PR-45).
pub const PROTOCOL_V1: u32 = 1;

// ---------------------------------------------------------------------------------------------------------
// The handshake
// ---------------------------------------------------------------------------------------------------------

/// The server's first frame (PR-44).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Challenge {
    /// 32 bytes from a cryptographic random source, made for this connection.
    pub nonce: FixedBytes<32>,
    /// The server's clock.
    pub server_time_ms: u64,
}

/// The agent's one frame before `welcome` (PR-45).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Auth {
    /// An envelope with purpose `ownrmm.v1.handshake` and `key_id` equal to the `device_id`.
    pub proof: Envelope,
}

/// What the device key signs in the handshake (PR-45). The agent builds every member itself (PR-46).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakePayload {
    /// The device.
    pub device_id: Id,
    /// The challenge's nonce, unchanged.
    pub nonce: FixedBytes<32>,
    /// The agent origin's hostname, lowercase, as the agent is configured.
    pub audience: String,
    /// The protocol version the upgrade settled on.
    pub protocol: u32,
    /// The agent's version.
    pub agent_version: Version,
    /// The agent's clock. Recorded for diagnosing skew, never used to accept or refuse.
    pub time_ms: u64,
}

/// The server's answer to a good handshake (PR-50).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Welcome {
    /// An identifier for this connection, for logs on both sides.
    pub session_id: Id,
    /// The server's clock.
    pub server_time_ms: u64,
    /// 30 to 300 seconds.
    pub heartbeat_interval_s: u32,
    /// The limits this server applies (PR-140).
    pub limits: Limits,
    /// The optional features this server speaks (PR-122).
    pub features: Vec<String>,
}

fn is_feature_name(name: &str) -> bool {
    is_name(name, 48, |byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-')
}

impl Welcome {
    fn validate(&self) -> Result<(), DecodeError> {
        require((30..=300).contains(&self.heartbeat_interval_s))?;
        require(self.features.len() <= 16 && self.features.iter().all(|name| is_feature_name(name)))?;
        self.limits.validate()
    }
}

fn encode_tagged<T: Serialize>(tag: &str, body: &T, max_len: usize) -> Result<Vec<u8>, EncodeError> {
    let mut value = serde_json::to_value(body).map_err(|_| EncodeError(DecodeError::Invalid))?;
    let members = value.as_object_mut().ok_or(EncodeError(DecodeError::Invalid))?;
    members.insert("t".to_owned(), tag.into());
    json::encode(&value, max_len)
}

fn decode_tagged<T: serde::de::DeserializeOwned>(tag: &str, bytes: &[u8], max_len: usize) -> Result<T, DecodeError> {
    let value = json::parse(bytes, max_len)?;
    let Value::Object(members) = &value else { return Err(DecodeError::NotAnObject) };
    require(matches!(members.get("t"), Some(Value::Str(found)) if found == tag))?;
    json::from_value(value)
}

impl Challenge {
    /// Writes the `challenge` frame.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when the time is out of range.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        encode_tagged("challenge", self, HANDSHAKE_FRAME_BYTES)
    }

    /// Reads the `challenge` frame, as the agent does. The nonce is exactly 32 bytes or the frame is refused
    /// (PR-46).
    ///
    /// # Errors
    ///
    /// A [`DecodeError`]; the agent then closes the connection (PR-127).
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode_tagged("challenge", bytes, HANDSHAKE_FRAME_BYTES)
    }
}

impl Auth {
    /// Builds the `auth` frame: the agent's own payload around the server's nonce, signed by the device key.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when the key is not a device key or a member is out of range.
    pub fn build(
        key: &SigningKey,
        device_id: &Id,
        challenge: &Challenge,
        audience: &str,
        agent_version: Version,
        time_ms: u64,
    ) -> Result<Vec<u8>, EncodeError> {
        let payload = HandshakePayload {
            device_id: device_id.clone(),
            nonce: challenge.nonce,
            audience: audience.to_owned(),
            protocol: PROTOCOL_V1,
            agent_version,
            time_ms,
        };
        text_within(&payload.audience, 253)?;
        let payload_bytes = json::encode(&payload, HANDSHAKE_FRAME_BYTES)?;
        let proof = Envelope::seal(key, Purpose::Handshake, device_id.as_str(), payload_bytes)
            .map_err(|_| EncodeError(DecodeError::Invalid))?;
        encode_tagged("auth", &Self { proof }, HANDSHAKE_FRAME_BYTES)
    }

    /// Reads the `auth` frame, as the server does: at most 4 KiB (PR-43).
    ///
    /// # Errors
    ///
    /// A [`DecodeError`]; the server then closes with `4400` or `4413`.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode_tagged("auth", bytes, HANDSHAKE_FRAME_BYTES)
    }

    /// The device the proof claims to be from: a hint for finding the key, which proves nothing (PR-47).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] when `key_id` is not an identifier.
    pub fn claimed_device(&self) -> Result<Id, DecodeError> {
        Id::parse(&self.proof.key_id)
    }

    /// Verifies the proof against the device's stored key and the facts of this connection (PR-47).
    ///
    /// # Errors
    ///
    /// A [`HandshakeError`]. Whatever it says, the server closes with `4401` and no detail (PR-48).
    pub fn verify(
        &self,
        key: &PublicKey,
        expected: &HandshakeExpectation<'_>,
    ) -> Result<HandshakePayload, HandshakeError> {
        let verified = self.proof.open(Purpose::Handshake, key).map_err(HandshakeError::Signature)?;
        let payload: HandshakePayload =
            json::decode(verified, HANDSHAKE_FRAME_BYTES).map_err(|_| HandshakeError::Payload)?;
        if payload.device_id.as_str() != self.proof.key_id {
            return Err(HandshakeError::Device);
        }
        if payload.nonce != *expected.nonce {
            return Err(HandshakeError::Nonce);
        }
        if payload.audience != expected.audience {
            return Err(HandshakeError::Audience);
        }
        if payload.protocol != expected.protocol {
            return Err(HandshakeError::Protocol);
        }
        Ok(payload)
    }
}

/// What a server requires of a handshake payload beyond its signature (PR-47).
#[derive(Debug, Clone, Copy)]
pub struct HandshakeExpectation<'a> {
    /// The nonce the server sent on this connection.
    pub nonce: &'a FixedBytes<32>,
    /// The server's agent origin.
    pub audience: &'a str,
    /// The protocol version the server selected.
    pub protocol: u32,
}

/// Why a handshake failed. For the server's own log: the peer is told nothing (PR-48).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeError {
    /// The envelope did not verify.
    Signature(SignatureError),
    /// The signed payload is not a handshake payload.
    Payload,
    /// The payload names a device other than the envelope's `key_id`.
    Device,
    /// The nonce is not the one sent on this connection.
    Nonce,
    /// The proof was made for another server.
    Audience,
    /// The proof was made for another protocol version.
    Protocol,
}

impl Welcome {
    /// Writes the `welcome` frame.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when a member is out of range.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        self.validate()?;
        encode_tagged("welcome", self, HANDSHAKE_FRAME_BYTES)
    }

    /// Reads the `welcome` frame, as the agent does.
    ///
    /// # Errors
    ///
    /// A [`DecodeError`]; the agent then closes the connection (PR-127).
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let welcome: Self = decode_tagged("welcome", bytes, HANDSHAKE_FRAME_BYTES)?;
        welcome.validate()?;
        Ok(welcome)
    }
}

// ---------------------------------------------------------------------------------------------------------
// Frame bodies
// ---------------------------------------------------------------------------------------------------------

/// `hello`: what the machine is and can do (PR-65). Everything in it is written by whoever controls that
/// machine (PR-66).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// The machine's name: at most 255 bytes.
    pub hostname: String,
    /// The operating system.
    pub os: OsInfo,
    /// The agent itself.
    pub agent: AgentInfo,
    /// The machine's time zone.
    pub timezone: Timezone,
    /// When the machine booted, by its own clock.
    pub boot_time_ms: u64,
    /// The hash of the policy the agent holds.
    pub policy_sha256: Option<Sha256Hex>,
    /// For each policy family the agent enforces, the highest major schema version it reads: at most 16.
    pub policy_schemas: BTreeMap<String, u16>,
    /// The identifier of the agent's journal (PR-137).
    pub journal_id: Id,
    /// What the machine can do: at most 64 (PR-67).
    pub capabilities: BTreeMap<String, Capability>,
    /// The optional features this agent speaks: at most 16 (PR-122).
    pub features: Vec<String>,
}

/// The `os` member of `hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsInfo {
    /// The family.
    pub family: OsFamily,
    /// The product's name: at most 128 bytes, like the three after it.
    pub name: String,
    /// Its version.
    pub version: String,
    /// Its build.
    pub build: String,
    /// Its edition.
    pub edition: String,
    /// The processor architecture.
    pub arch: Arch,
}

/// The `agent` member of `hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInfo {
    /// The agent's version.
    pub version: Version,
    /// The target triple the agent was built for: at most 64 bytes.
    pub target: String,
}

/// The `timezone` member of `hello` and `os` inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct Timezone {
    /// The zone's IANA name: at most 64 bytes.
    pub iana: Option<String>,
    /// The offset from UTC in force now, in seconds: within a day either way.
    pub utc_offset_s: i32,
}

/// One capability's value (PR-67).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct Capability {
    /// Whether the machine has it.
    pub available: bool,
    /// A version or a mode: at most 64 bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub value: Option<String>,
    /// Why it is unavailable: at most 256 bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub detail: Option<String>,
}

impl Hello {
    fn validate(&self) -> Result<(), DecodeError> {
        text_within(&self.hostname, 255)?;
        for text in [&self.os.name, &self.os.version, &self.os.build, &self.os.edition] {
            text_within(text, 128)?;
        }
        text_within(&self.agent.target, 64)?;
        text_within(self.timezone.iana.as_deref().unwrap_or_default(), 64)?;
        require((-86_400..=86_400).contains(&self.timezone.utc_offset_s))?;
        require(self.policy_schemas.len() <= 16)?;
        let is_word = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-';
        require(self.policy_schemas.iter().all(|(family, major)| is_name(family, 48, is_word) && *major >= 1))?;
        require(self.capabilities.len() <= 64)?;
        for (name, capability) in &self.capabilities {
            require(is_name(name, 48, |byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'))?;
            text_within(capability.value.as_deref().unwrap_or_default(), 64)?;
            text_within(capability.detail.as_deref().unwrap_or_default(), 256)?;
        }
        require(self.features.len() <= 16 && self.features.iter().all(|name| is_feature_name(name)))
    }
}

/// `heartbeat`: liveness and a few live figures (PR-60).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    /// The agent's clock.
    pub time_ms: u64,
    /// Seconds since the machine booted.
    pub uptime_s: u64,
    /// Processor use since the last heartbeat, 0 to 1000.
    pub cpu_permille: u16,
    /// Physical memory.
    pub mem_total_kib: u64,
    /// Physical memory in use.
    pub mem_used_kib: u64,
    /// At most 16 disks.
    pub disks: Vec<Disk>,
    /// The hash of the policy the agent holds.
    pub policy_sha256: Option<Sha256Hex>,
    /// Whether the machine is waiting for a reboot.
    pub pending_reboot: bool,
    /// How many jobs are running now.
    pub jobs_running: u32,
}

/// One disk in a heartbeat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Disk {
    /// Where it is mounted: at most 128 bytes.
    pub mount: String,
    /// Its size.
    pub total_kib: u64,
    /// What is free.
    pub free_kib: u64,
}

impl Heartbeat {
    fn validate(&self) -> Result<(), DecodeError> {
        require(self.cpu_permille <= 1000)?;
        require(self.disks.len() <= 16 && self.disks.iter().all(|disk| disk.mount.len() <= 128))
    }
}

/// `heartbeat.ack` (PR-61). It travels with `re`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatAck {
    /// The server's clock.
    pub server_time_ms: u64,
}

/// `policy.set`: the device's compiled policy, whole (PR-92, PR-272).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySet {
    /// A per-device count of stored documents. It is outside the hashed bytes (MT-62).
    pub version: u64,
    /// SHA-256 of the document's bytes.
    pub sha256: Sha256Hex,
    /// The compiled policy's exact bytes: at most 262,144.
    pub document: Bytes,
    /// Optional per-PC protection statement (`PR-272`, `PF-14`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement: Option<Envelope>,
}

impl PolicySet {
    fn validate(&self) -> Result<(), DecodeError> {
        require(self.document.0.len() <= POLICY_BYTES)?;
        if let Some(statement) = &self.statement {
            check_envelope(statement, Purpose::Protection, EXCEPTIONS_BYTES).map_err(|_| DecodeError::Invalid)?;
        }
        Ok(())
    }

    pub(crate) fn from_value(value: Value) -> Result<Self, DecodeError> {
        let Value::Object(members) = &value else { return Err(DecodeError::NotAnObject) };
        require(
            !["version", "sha256", "document", "statement"]
                .iter()
                .any(|name| matches!(members.get(*name), Some(Value::Null))),
        )?;
        json::from_value(value)
    }

    /// Whether `sha256` is the hash of `document`. An agent that finds it is not answers `hash_mismatch` and
    /// keeps the policy it holds (PR-93); the frame itself is still a valid frame.
    #[must_use]
    pub fn hash_matches(&self) -> bool {
        Sha256Hex::of(&self.document.0) == self.sha256
    }
}

/// Why an agent refused a policy (PR-93, PR-273).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PolicyRefusal {
    /// `sha256` is not the hash of `document`.
    HashMismatch,
    /// The document is not a valid policy, or names another device.
    Invalid,
    /// A family in it has a major schema version the agent does not read.
    UnsupportedSchema,
    /// The document weakens a setting below the PC's protection floor (`PR-273`, `PF-3`).
    BelowFloor,
}

/// `policy.ack` (PR-93, PR-94, PR-273).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyAck {
    /// The hash the `policy.set` carried.
    pub sha256: Sha256Hex,
    /// Whether the agent now holds that policy.
    pub accepted: bool,
    /// Why not, when it does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<PolicyRefusal>,
    /// Setting names weakened below the floor (at most 32, strictly ascending, never values; `PR-273`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub weakened_settings: Vec<String>,
    /// Total count of weakened settings (`>= weakened_settings.len()`, or `0` before policy diff; `PR-273`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weakened_count: Option<u32>,
    /// Optional short `Refusal` or `TrustRefusal` name (`^[a-z_]{1,32}$`; `PR-273`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<String>,
    /// Optional clock or member name (`^[a-z0-9_.-]{1,64}$`; `PR-273`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl PolicyAck {
    /// An accepted acknowledgement (`PR-93`).
    #[must_use]
    pub const fn accepted(sha256: Sha256Hex) -> Self {
        Self {
            sha256,
            accepted: true,
            reason: None,
            weakened_settings: Vec::new(),
            weakened_count: None,
            check: None,
            detail: None,
        }
    }

    /// A rejected acknowledgement without `below_floor` details (`PR-93`).
    #[must_use]
    pub const fn rejected(sha256: Sha256Hex, reason: PolicyRefusal) -> Self {
        Self {
            sha256,
            accepted: false,
            reason: Some(reason),
            weakened_settings: Vec::new(),
            weakened_count: None,
            check: None,
            detail: None,
        }
    }

    /// A `below_floor` rejection acknowledgement (`PR-273`).
    #[must_use]
    pub fn below_floor(
        sha256: Sha256Hex,
        weakened_settings: Vec<String>,
        weakened_count: Option<u32>,
        check: Option<String>,
        detail: Option<String>,
    ) -> Self {
        Self {
            sha256,
            accepted: false,
            reason: Some(PolicyRefusal::BelowFloor),
            weakened_settings,
            weakened_count,
            check,
            detail,
        }
    }

    fn validate(&self) -> Result<(), DecodeError> {
        require(self.accepted == self.reason.is_none())?;
        if self.reason != Some(PolicyRefusal::BelowFloor) {
            return require(
                self.weakened_settings.is_empty()
                    && self.weakened_count.is_none()
                    && self.check.is_none()
                    && self.detail.is_none(),
            );
        }
        validate_floor_setting_names(&self.weakened_settings)?;
        require(self.weakened_count.is_none_or(|c| c as usize >= self.weakened_settings.len()))?;
        require(self.check.as_deref().is_none_or(|s| is_name(s, 32, |b| b.is_ascii_lowercase() || b == b'_')))?;
        require(self.detail.as_deref().is_none_or(|s| {
            is_name(s, 64, |b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'))
        }))
    }

    pub(crate) fn from_value(value: Value) -> Result<Self, DecodeError> {
        let Value::Object(members) = &value else { return Err(DecodeError::NotAnObject) };
        require(
            !["sha256", "accepted", "reason", "weakened_settings", "weakened_count", "check", "detail"]
                .iter()
                .any(|name| matches!(members.get(*name), Some(Value::Null))),
        )?;
        json::from_value(value)
    }
}

/// `update.offer`: a signed release manifest (PR-100). Verify it with
/// [`crate::manifest::verify_manifest`]; nothing in it is trusted before that.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateOffer {
    /// An envelope with purpose `ownrmm.v1.release-manifest`.
    pub manifest: Envelope,
}

/// What an agent did with an update offer (PR-102).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateState {
    /// A check of PR-100 or PR-130 failed.
    Refused,
    /// The file is being fetched.
    Downloading,
    /// The file's size and hash match the manifest.
    Verified,
    /// The new version is running.
    Installed,
    /// The download or the install failed.
    Failed,
    /// The new version did not check in healthy, and the agent went back.
    RolledBack,
}

/// `update.status` (PR-102).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStatus {
    /// The version the offer was for.
    pub version: Version,
    /// What happened.
    pub state: UpdateState,
    /// Which check failed, or why an install did: at most 64 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Why the server is about to close a connection (PR-106).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ByeReason {
    /// The server is restarting; close code `1012`.
    Restart,
    /// The server is shutting down; close code `1001`.
    Shutdown,
    /// The device authenticated on a newer connection; close code `4409`.
    Replaced,
    /// A rate or a queue limit was passed; close code `4429`.
    RateLimited,
}

/// `bye` (PR-106).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bye {
    /// Why.
    pub reason: ByeReason,
    /// How long to wait before the first reconnection wait of PR-104: 0 to 3600 seconds.
    pub retry_after_s: u32,
}

/// `error`: a frame was refused (PR-116). It travels with `re`, and is never answered with an `error`
/// (PR-117).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorFrame {
    /// One of the codes below, or a newer one that an older peer treats as `internal` (PR-121): at most 32
    /// characters.
    pub code: String,
    /// Text for a log: at most 256 bytes. Never parsed, never shown as markup.
    pub message: String,
}

impl ErrorFrame {
    /// The receiver does not know this frame type.
    pub const UNKNOWN_TYPE: &'static str = "unknown_type";
    /// A member is missing, malformed, out of range or over its limit.
    pub const INVALID: &'static str = "invalid";
    /// The frame is valid but not permitted now.
    pub const NOT_ALLOWED: &'static str = "not_allowed";
    /// The receiver failed; the sender may retry later.
    pub const INTERNAL: &'static str = "internal";

    fn validate(&self) -> Result<(), DecodeError> {
        text_within(&self.code, 32)?;
        text_within(&self.message, 256)
    }
}

/// The close codes of PR-118.
pub mod close {
    /// Clean terminal channel closure (such as after confirming `agent.uninstall_report`, PR-185).
    pub const NORMAL: u16 = 1000;
    /// The peer is shutting down.
    pub const GOING_AWAY: u16 = 1001;
    /// The server is restarting.
    pub const SERVICE_RESTART: u16 = 1012;
    /// A broken `seq`, a binary message, a frame that is not a JSON object, a frame out of place.
    pub const PROTOCOL_ERROR: u16 = 4400;
    /// The handshake failed.
    pub const NOT_AUTHENTICATED: u16 = 4401;
    /// The device is revoked.
    pub const REVOKED: u16 = 4403;
    /// The handshake ran out of time, `hello` did not come, or the connection went silent.
    pub const TIMEOUT: u16 = 4408;
    /// The device authenticated on a newer connection.
    pub const REPLACED: u16 = 4409;
    /// A frame passed its size limit.
    pub const TOO_LARGE: u16 = 4413;
    /// A frame rate or a queue limit was passed.
    pub const RATE_LIMITED: u16 = 4429;
}

// ---------------------------------------------------------------------------------------------------------
// Frames
// ---------------------------------------------------------------------------------------------------------

/// A frame an agent sends after `welcome` (PR-56).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentFrame {
    /// `hello`.
    Hello(Box<Hello>),
    /// `heartbeat`.
    Heartbeat(Heartbeat),
    /// `job.ack`.
    JobAck(JobAck),
    /// `job.status`.
    JobStatus(JobStatus),
    /// `job.output`.
    JobOutput(JobOutput),
    /// `job.result`.
    JobResult(JobResult),
    /// `job.start_request`, of the feature `job.start-grant` (PR-153).
    JobStartRequest(StartRequest),
    /// `inventory.chunk`, of the feature `inventory.v1` (PR-163).
    InventoryChunk(InventoryChunk),
    /// `inventory.daily_services`, requiring both inventory features (PR-163, PR-167).
    InventoryDailyServices(InventoryDailyServices),
    /// `policy.ack`.
    PolicyAck(PolicyAck),
    /// `policy.report`, of the feature `policy.report.v1` (PR-173).
    PolicyReport(Box<PolicyReport>),
    /// `event_log.report`, of the feature `event-log.v1` (PR-178).
    EventLogReport(Box<EventLogReport>),
    /// `agent.uninstall_report`, of the feature `uninstall.v1` (PR-184).
    AgentUninstallReport(Box<AgentUninstallReport>),
    /// `remote_access.report`, of the feature `remote-access.v1` (PR-188).
    RemoteAccessReport(Box<RemoteAccessReport>),
    /// `patch.report`, of the feature `patch.v1` (PR-192).
    PatchReport(Box<PatchReport>),
    /// `backup.report`, of the feature `backup.v2` (PR-261).
    BackupReport(Box<BackupReport>),
    /// `trust.report`, of the feature `signed-mode.v1` (PR-202).
    TrustReport(Box<TrustReportFrame>),
    /// `trust.ack`, of the feature `signed-mode.v1` (PR-201).
    TrustAck(TrustAck),
    /// `update.status`.
    UpdateStatus(UpdateStatus),
    /// `terminal.opened`, of the feature `terminal.v1` (PR-197).
    TerminalOpened(TerminalRef),
    /// `terminal.refused`, of the feature `terminal.v1` (PR-197).
    TerminalRefused(TerminalRefused),
    /// `terminal.output`, of the feature `terminal.v1` (PR-198).
    TerminalOutput(TerminalOutput),
    /// `terminal.closed`, of the feature `terminal.v1` (PR-199).
    TerminalClosed(TerminalClosed),
    /// `error`.
    Error(ErrorFrame),
}

/// A frame the server sends after `welcome` (PR-56).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerFrame {
    /// `heartbeat.ack`.
    HeartbeatAck(HeartbeatAck),
    /// `job.offer`.
    JobOffer(JobOffer),
    /// `job.output_ack`.
    JobOutputAck(JobOutputAck),
    /// `job.result_ack`.
    JobResultAck(JobRef),
    /// `job.cancel`.
    JobCancel(JobRef),
    /// `job.start_grant`, of the feature `job.start-grant` (PR-153).
    JobStartGrant(StartGrant),
    /// `job.start_refusal`, of the feature `job.start-grant` (PR-154).
    JobStartRefusal(StartRefusal),
    /// `inventory.ack`, of the feature `inventory.v1` (PR-164).
    InventoryAck(InventoryAck),
    /// `policy.set`.
    PolicySet(PolicySet),
    /// `policy.report_ack`, of the feature `policy.report.v1` (PR-174).
    PolicyReportAck(PolicyReportAck),
    /// `event_log.report_ack`, of the feature `event-log.v1` (PR-179).
    EventLogReportAck(EventLogReportAck),
    /// `agent.uninstall`, of the feature `uninstall.v1` (PR-183).
    AgentUninstall(AgentUninstall),
    /// `agent.uninstall_ack`, of the feature `uninstall.v1` (PR-185).
    AgentUninstallAck(AgentUninstallAck),
    /// `remote_access.report_ack`, of the feature `remote-access.v1` (PR-189).
    RemoteAccessReportAck(RemoteAccessReportAck),
    /// `patch.report_ack`, of the feature `patch.v1` (PR-193).
    PatchReportAck(PatchReportAck),
    /// `backup.report_ack`, of the feature `backup.v2` (PR-262).
    BackupReportAck(BackupReportAck),
    /// `trust.keys`, of the feature `signed-mode.v1` (PR-201).
    TrustKeys(Box<TrustKeys>),
    /// `trust.exceptions`, of the feature `protection-floor.v1` (PR-271).
    TrustExceptions(Box<TrustExceptions>),
    /// `trust.change`, of the feature `signed-mode.v1` (PR-201).
    TrustChange(Box<TrustChangeFrame>),
    /// `trust.withdraw`, of the feature `signed-mode.v1` (PR-201).
    TrustWithdraw(Box<TrustWithdraw>),
    /// `update.offer`.
    UpdateOffer(UpdateOffer),
    /// `terminal.open`, of the feature `terminal.v1` (PR-197).
    TerminalOpen(TerminalOpen),
    /// `terminal.input`, of the feature `terminal.v1` (PR-198).
    TerminalInput(TerminalInput),
    /// `terminal.resize`, of the feature `terminal.v1` (PR-198).
    TerminalResize(TerminalResize),
    /// `terminal.lease`, of the feature `terminal.v1` (PR-198).
    TerminalLease(TerminalLeaseFrame),
    /// `terminal.close`, of the feature `terminal.v1` (PR-198).
    TerminalClose(TerminalRef),
    /// `bye`.
    Bye(Bye),
    /// `error`.
    Error(ErrorFrame),
}

/// A frame with the members every frame has (PR-54).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Framed<F> {
    /// The sender's count of frames on this connection, from 1.
    pub seq: u64,
    /// In a reply: the `seq` of the frame it answers.
    pub re: Option<u64>,
    /// The frame itself.
    pub frame: F,
}

/// Why a frame was not read, and what the receiver does about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// The frame is over its size limit: close with `4413`.
    TooLarge,
    /// The frame is not one JSON object under section 3, or has no usable `seq`: close with `4400` (PR-55).
    Protocol,
    /// A type this receiver does not know: answer `error` with `unknown_type`, and stay open (PR-57).
    UnknownType {
        /// The frame's `seq`, which it has used up.
        seq: u64,
    },
    /// A known type with a bad member: answer `error` with `invalid`, and stay open (PR-12, PR-57).
    Invalid {
        /// The frame's `seq`, which it has used up.
        seq: u64,
    },
    /// A `job.offer` that cannot be used but whose job can be read: answer `job.ack` with this reason, so
    /// the server learns which job was refused (PR-12).
    OfferRefused {
        /// The frame's `seq`, which it has used up.
        seq: u64,
        /// The job.
        job_id: Id,
        /// `unsupported` or `invalid`.
        reason: AckReason,
    },
}

fn to_object<T: Serialize>(body: &T) -> Result<serde_json::Value, DecodeError> {
    serde_json::to_value(body).map_err(|_| DecodeError::Invalid)
}

impl AgentFrame {
    /// The frame's type, as its `t` member says it.
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Hello(_) => "hello",
            Self::Heartbeat(_) => "heartbeat",
            Self::JobAck(_) => "job.ack",
            Self::JobStatus(_) => "job.status",
            Self::JobOutput(_) => "job.output",
            Self::JobResult(_) => "job.result",
            Self::JobStartRequest(_) => "job.start_request",
            Self::InventoryChunk(_) => "inventory.chunk",
            Self::InventoryDailyServices(_) => "inventory.daily_services",
            Self::PolicyAck(_) => "policy.ack",
            Self::PolicyReport(_) => "policy.report",
            Self::EventLogReport(_) => "event_log.report",
            Self::AgentUninstallReport(_) => "agent.uninstall_report",
            Self::RemoteAccessReport(_) => "remote_access.report",
            Self::PatchReport(_) => "patch.report",
            Self::BackupReport(_) => "backup.report",
            Self::TrustReport(_) => "trust.report",
            Self::TrustAck(_) => "trust.ack",
            Self::UpdateStatus(_) => "update.status",
            Self::TerminalOpened(_) => "terminal.opened",
            Self::TerminalRefused(_) => "terminal.refused",
            Self::TerminalOutput(_) => "terminal.output",
            Self::TerminalClosed(_) => "terminal.closed",
            Self::Error(_) => "error",
        }
    }

    /// The feature this frame belongs to, if it is not a frame of v1 itself (PR-122). A side sends it, and
    /// acts on it, only on a connection where both sides announced that feature; on any other the receiver
    /// answers `error` with `not_allowed`.
    #[must_use]
    pub const fn feature(&self) -> Option<&'static str> {
        match self {
            Self::JobStartRequest(_) => Some(START_GRANT_FEATURE),
            Self::InventoryChunk(_) => Some(INVENTORY_FEATURE),
            Self::InventoryDailyServices(_) => Some(DAILY_SERVICES_FEATURE),
            Self::PolicyReport(_) => Some(POLICY_REPORT_FEATURE),
            Self::EventLogReport(_) => Some(EVENT_LOG_FEATURE),
            Self::AgentUninstallReport(_) => Some(UNINSTALL_FEATURE),
            Self::RemoteAccessReport(_) => Some(REMOTE_ACCESS_FEATURE),
            Self::PatchReport(_) => Some(PATCH_FEATURE),
            Self::BackupReport(_) => Some(BACKUP_FEATURE),
            Self::TrustReport(_) | Self::TrustAck(_) => Some(SIGNED_MODE_FEATURE),
            Self::UpdateStatus(_) => Some(UPDATE_FEATURE),
            Self::TerminalOpened(_) | Self::TerminalRefused(_) | Self::TerminalOutput(_) | Self::TerminalClosed(_) => {
                Some(TERMINAL_FEATURE)
            }
            _ => None,
        }
    }

    /// Whether this frame is a reply, which names the frame it answers in `re` (PR-116, PR-197, PR-201).
    const fn is_reply(&self) -> bool {
        matches!(self, Self::Error(_) | Self::TrustAck(_) | Self::TerminalOpened(_) | Self::TerminalRefused(_))
    }

    fn validate(&self) -> Result<(), DecodeError> {
        match self {
            Self::Hello(hello) => hello.validate(),
            Self::Heartbeat(heartbeat) => heartbeat.validate(),
            Self::JobAck(ack) => ack.validate(),
            Self::JobStartRequest(_) => Ok(()),
            Self::JobStatus(status) => status.validate(),
            Self::JobOutput(output) => output.validate(),
            Self::JobResult(result) => result.validate(),
            Self::InventoryChunk(chunk) => chunk.validate(),
            Self::InventoryDailyServices(daily) => daily.validate(),
            Self::PolicyAck(ack) => ack.validate(),
            Self::PolicyReport(report) => report.validate(),
            Self::EventLogReport(report) => report.validate(),
            Self::AgentUninstallReport(report) => report.validate(),
            Self::RemoteAccessReport(report) => report.validate(),
            Self::PatchReport(report) => report.validate(),
            Self::BackupReport(report) => report.validate(),
            Self::TrustReport(report) => report.validate(),
            Self::TrustAck(ack) => ack.validate(),
            Self::UpdateStatus(status) => text_within(status.reason.as_deref().unwrap_or_default(), 64),
            Self::TerminalOpened(_) | Self::TerminalRefused(_) => Ok(()),
            Self::TerminalOutput(output) => output.validate(),
            Self::TerminalClosed(closed) => closed.validate(),
            Self::Error(error) => error.validate(),
        }
    }

    fn to_json(&self) -> Result<serde_json::Value, DecodeError> {
        match self {
            Self::Hello(hello) => to_object(hello),
            Self::Heartbeat(heartbeat) => to_object(heartbeat),
            Self::JobAck(ack) => to_object(ack),
            Self::JobStatus(status) => to_object(status),
            Self::JobOutput(output) => to_object(output),
            Self::JobResult(result) => to_object(result),
            Self::JobStartRequest(request) => to_object(request),
            Self::InventoryChunk(chunk) => to_object(chunk),
            Self::InventoryDailyServices(daily) => to_object(daily),
            Self::PolicyAck(ack) => to_object(ack),
            Self::PolicyReport(report) => report.to_json(),
            Self::EventLogReport(report) => report.to_json(),
            Self::AgentUninstallReport(report) => report.to_json(),
            Self::RemoteAccessReport(report) => report.to_json(),
            Self::PatchReport(report) => report.to_value().map(Into::into),
            Self::BackupReport(report) => to_object(report),
            Self::TrustReport(report) => to_object(report),
            Self::TrustAck(ack) => to_object(ack),
            Self::UpdateStatus(status) => to_object(status),
            Self::TerminalOpened(terminal) => to_object(terminal),
            Self::TerminalRefused(refused) => to_object(refused),
            Self::TerminalOutput(output) => to_object(output),
            Self::TerminalClosed(closed) => to_object(closed),
            Self::Error(error) => to_object(error),
        }
    }

    /// The limit for one frame of this type, which can be lower than the limit for any frame.
    fn type_limit(type_name: &str, limits: &EffectiveLimits) -> u64 {
        let of_type = match type_name {
            "hello" => limits.hello_bytes,
            "heartbeat" => limits.heartbeat_bytes,
            _ => limits.frame_bytes_to_server,
        };
        of_type.min(limits.frame_bytes_to_server)
    }

    fn from_parts(type_name: &str, value: Value) -> Option<Result<Self, DecodeError>> {
        Some(match type_name {
            "hello" => json::from_value(value).map(|hello| Self::Hello(Box::new(hello))),
            "heartbeat" => json::from_value(value).map(Self::Heartbeat),
            "job.ack" => json::from_value(value).map(Self::JobAck),
            "job.status" => json::from_value(value).map(Self::JobStatus),
            "job.output" => json::from_value(value).map(Self::JobOutput),
            "job.result" => json::from_value(value).map(Self::JobResult),
            "job.start_request" => json::from_value(value).map(Self::JobStartRequest),
            "inventory.chunk" => json::from_value(value).map(Self::InventoryChunk),
            "inventory.daily_services" => json::from_value(value).map(Self::InventoryDailyServices),
            "policy.ack" => PolicyAck::from_value(value).map(Self::PolicyAck),
            "policy.report" => PolicyReport::from_value(value).map(|r| Self::PolicyReport(Box::new(r))),
            "event_log.report" => EventLogReport::from_value(value).map(|r| Self::EventLogReport(Box::new(r))),
            "agent.uninstall_report" => {
                AgentUninstallReport::from_value(value).map(|r| Self::AgentUninstallReport(Box::new(r)))
            }
            "remote_access.report" => {
                RemoteAccessReport::from_value(value).map(|r| Self::RemoteAccessReport(Box::new(r)))
            }
            "patch.report" => PatchReport::from_value(value).map(|r| Self::PatchReport(Box::new(r))),
            "backup.report" => json::from_value(value).map(|r| Self::BackupReport(Box::new(r))),
            "trust.report" => TrustReportFrame::from_value(value).map(|r| Self::TrustReport(Box::new(r))),
            "trust.ack" => TrustAck::from_value(value).map(Self::TrustAck),
            "update.status" => json::from_value(value).map(Self::UpdateStatus),
            "terminal.opened" => TerminalRef::from_value(value).map(Self::TerminalOpened),
            "terminal.refused" => TerminalRefused::from_value(value).map(Self::TerminalRefused),
            "terminal.output" => TerminalOutput::from_value(value).map(Self::TerminalOutput),
            "terminal.closed" => TerminalClosed::from_value(value).map(Self::TerminalClosed),
            "error" => json::from_value(value).map(Self::Error),
            _ => return None,
        })
    }
}

impl ServerFrame {
    /// The frame's type, as its `t` member says it.
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::HeartbeatAck(_) => "heartbeat.ack",
            Self::JobOffer(_) => "job.offer",
            Self::JobOutputAck(_) => "job.output_ack",
            Self::JobResultAck(_) => "job.result_ack",
            Self::JobCancel(_) => "job.cancel",
            Self::JobStartGrant(_) => "job.start_grant",
            Self::JobStartRefusal(_) => "job.start_refusal",
            Self::InventoryAck(_) => "inventory.ack",
            Self::PolicySet(_) => "policy.set",
            Self::PolicyReportAck(_) => "policy.report_ack",
            Self::EventLogReportAck(_) => "event_log.report_ack",
            Self::AgentUninstall(_) => "agent.uninstall",
            Self::AgentUninstallAck(_) => "agent.uninstall_ack",
            Self::RemoteAccessReportAck(_) => "remote_access.report_ack",
            Self::PatchReportAck(_) => "patch.report_ack",
            Self::BackupReportAck(_) => "backup.report_ack",
            Self::TrustKeys(_) => "trust.keys",
            Self::TrustExceptions(_) => "trust.exceptions",
            Self::TrustChange(_) => "trust.change",
            Self::TrustWithdraw(_) => "trust.withdraw",
            Self::UpdateOffer(_) => "update.offer",
            Self::TerminalOpen(_) => "terminal.open",
            Self::TerminalInput(_) => "terminal.input",
            Self::TerminalResize(_) => "terminal.resize",
            Self::TerminalLease(_) => "terminal.lease",
            Self::TerminalClose(_) => "terminal.close",
            Self::Bye(_) => "bye",
            Self::Error(_) => "error",
        }
    }

    /// The feature this frame belongs to, if it is not a frame of v1 itself (PR-122). A side sends it, and
    /// acts on it, only on a connection where both sides announced that feature.
    #[must_use]
    pub const fn feature(&self) -> Option<&'static str> {
        match self {
            Self::JobStartGrant(_) | Self::JobStartRefusal(_) => Some(START_GRANT_FEATURE),
            Self::InventoryAck(_) => Some(INVENTORY_FEATURE),
            Self::PolicyReportAck(_) => Some(POLICY_REPORT_FEATURE),
            Self::EventLogReportAck(_) => Some(EVENT_LOG_FEATURE),
            Self::AgentUninstall(_) | Self::AgentUninstallAck(_) => Some(UNINSTALL_FEATURE),
            Self::RemoteAccessReportAck(_) => Some(REMOTE_ACCESS_FEATURE),
            Self::PatchReportAck(_) => Some(PATCH_FEATURE),
            Self::BackupReportAck(_) => Some(BACKUP_FEATURE),
            Self::TrustKeys(_) | Self::TrustChange(_) | Self::TrustWithdraw(_) => Some(SIGNED_MODE_FEATURE),
            Self::TrustExceptions(_) => Some(PROTECTION_FLOOR_FEATURE),
            Self::UpdateOffer(_) => Some(UPDATE_FEATURE),
            Self::TerminalOpen(_)
            | Self::TerminalInput(_)
            | Self::TerminalResize(_)
            | Self::TerminalLease(_)
            | Self::TerminalClose(_) => Some(TERMINAL_FEATURE),
            _ => None,
        }
    }

    /// Whether this frame is a reply, which names the frame it answers in `re` (PR-61, PR-116, PR-153, PR-164,
    /// PR-174).
    const fn is_reply(&self) -> bool {
        matches!(
            self,
            Self::HeartbeatAck(_)
                | Self::Error(_)
                | Self::JobStartGrant(_)
                | Self::JobStartRefusal(_)
                | Self::InventoryAck(_)
                | Self::PolicyReportAck(_)
                | Self::EventLogReportAck(_)
                | Self::AgentUninstallAck(_)
                | Self::RemoteAccessReportAck(_)
                | Self::PatchReportAck(_)
                | Self::BackupReportAck(_)
        )
    }

    fn validate(&self) -> Result<(), DecodeError> {
        match self {
            Self::JobOffer(offer) => offer.validate(),
            Self::InventoryAck(ack) => ack.validate(),
            Self::PolicySet(policy) => policy.validate(),
            Self::PolicyReportAck(ack) => ack.validate(),
            Self::EventLogReportAck(ack) => ack.validate(),
            Self::AgentUninstall(cmd) => cmd.validate(),
            Self::AgentUninstallAck(ack) => ack.validate(),
            Self::RemoteAccessReportAck(ack) => ack.validate(),
            Self::PatchReportAck(ack) => ack.validate(),
            Self::TerminalOpen(open) => open.validate(),
            Self::TerminalInput(input) => input.validate(),
            Self::TerminalResize(resize) => resize.validate(),
            Self::TerminalLease(lease) => lease.validate(),
            Self::BackupReportAck(ack) => ack.validate(),
            Self::TrustExceptions(exceptions) => exceptions.validate(),
            Self::Bye(bye) => require(bye.retry_after_s <= 3600),
            Self::Error(error) => error.validate(),
            Self::HeartbeatAck(_)
            | Self::JobOutputAck(_)
            | Self::JobResultAck(_)
            | Self::JobCancel(_)
            | Self::JobStartGrant(_)
            | Self::JobStartRefusal(_)
            | Self::TrustKeys(_)
            | Self::TrustChange(_)
            | Self::TrustWithdraw(_)
            | Self::UpdateOffer(_)
            | Self::TerminalClose(_) => Ok(()),
        }
    }

    fn to_json(&self) -> Result<serde_json::Value, DecodeError> {
        match self {
            Self::HeartbeatAck(ack) => to_object(ack),
            Self::JobOffer(offer) => offer.to_json(),
            Self::JobOutputAck(ack) => to_object(ack),
            Self::JobResultAck(job) | Self::JobCancel(job) => to_object(job),
            Self::JobStartGrant(grant) => to_object(grant),
            Self::JobStartRefusal(refusal) => to_object(refusal),
            Self::InventoryAck(ack) => to_object(ack),
            Self::PolicySet(policy) => to_object(policy),
            Self::PolicyReportAck(ack) => ack.to_json(),
            Self::EventLogReportAck(ack) => ack.to_json(),
            Self::AgentUninstall(cmd) => cmd.to_json(),
            Self::AgentUninstallAck(ack) => ack.to_json(),
            Self::RemoteAccessReportAck(ack) => ack.to_json(),
            Self::PatchReportAck(ack) => ack.to_value().map(Into::into),
            Self::BackupReportAck(ack) => to_object(ack),
            Self::TrustKeys(keys) => to_object(keys),
            Self::TrustExceptions(exceptions) => exceptions.to_value().map(Into::into),
            Self::TrustChange(change) => to_object(change),
            Self::TrustWithdraw(withdraw) => to_object(withdraw),
            Self::UpdateOffer(offer) => to_object(offer),
            Self::TerminalOpen(open) => to_object(open),
            Self::TerminalInput(input) => to_object(input),
            Self::TerminalResize(resize) => to_object(resize),
            Self::TerminalLease(lease) => to_object(lease),
            Self::TerminalClose(terminal) => to_object(terminal),
            Self::Bye(bye) => to_object(bye),
            Self::Error(error) => to_object(error),
        }
    }
}

/// The members every frame has, read before anything else is (PR-54, PR-55).
struct Head {
    seq: u64,
    re: Option<u64>,
    type_name: Option<String>,
    value: Value,
}

fn read_head(bytes: &[u8], max_len: u64) -> Result<Head, FrameError> {
    let max_len = usize::try_from(max_len).unwrap_or(usize::MAX);
    let value = json::parse(bytes, max_len).map_err(|error| match error {
        DecodeError::TooLarge => FrameError::TooLarge,
        // Bytes that section 3 refuses as a whole are not a frame at all (PR-55).
        _ => FrameError::Protocol,
    })?;
    let Value::Object(members) = &value else { return Err(FrameError::Protocol) };
    let seq = match members.get("seq") {
        Some(Value::Int(seq)) if *seq >= 1 => seq.unsigned_abs(),
        _ => return Err(FrameError::Protocol),
    };
    let re = match members.get("re") {
        None => None,
        Some(Value::Int(re)) if *re >= 1 => Some(re.unsigned_abs()),
        Some(_) => return Err(FrameError::Invalid { seq }),
    };
    let type_name = match members.get("t") {
        Some(Value::Str(name)) if name.len() <= 32 => Some(name.clone()),
        _ => None,
    };
    Ok(Head { seq, re, type_name, value })
}

/// Reads a frame from an agent, as the server does.
///
/// # Errors
///
/// A [`FrameError`] that says whether to close the connection or to answer and carry on.
pub fn decode_agent_frame(bytes: &[u8], limits: &EffectiveLimits) -> Result<Framed<AgentFrame>, FrameError> {
    let head = read_head(bytes, limits.frame_bytes_to_server)?;
    let seq = head.seq;
    let invalid = FrameError::Invalid { seq };
    let type_name = head.type_name.ok_or(invalid.clone())?;
    if bytes.len() as u64 > AgentFrame::type_limit(&type_name, limits) {
        return Err(invalid);
    }
    let frame = AgentFrame::from_parts(&type_name, head.value)
        .ok_or(FrameError::UnknownType { seq })?
        .map_err(|_| invalid.clone())?;
    frame.validate().map_err(|_| invalid.clone())?;
    if frame.is_reply() && head.re.is_none() {
        return Err(invalid);
    }
    Ok(Framed { seq, re: head.re, frame })
}

/// Reads a frame from the server, as the agent does.
///
/// # Errors
///
/// A [`FrameError`] that says whether to close the connection or to answer and carry on.
pub fn decode_server_frame(bytes: &[u8], limits: &EffectiveLimits) -> Result<Framed<ServerFrame>, FrameError> {
    let head = read_head(bytes, limits.frame_bytes_to_agent)?;
    let seq = head.seq;
    let invalid = FrameError::Invalid { seq };
    let type_name = head.type_name.ok_or(invalid.clone())?;
    let decoded = match type_name.as_str() {
        "job.offer" => {
            return match JobOffer::from_value(head.value) {
                Ok(offer) => Ok(Framed { seq, re: head.re, frame: ServerFrame::JobOffer(offer) }),
                Err(problem) => Err(match problem.job_id {
                    Some(job_id) => FrameError::OfferRefused { seq, job_id, reason: problem.reason },
                    None => invalid,
                }),
            };
        }
        "heartbeat.ack" => json::from_value(head.value).map(ServerFrame::HeartbeatAck),
        "job.output_ack" => json::from_value(head.value).map(ServerFrame::JobOutputAck),
        "job.result_ack" => json::from_value(head.value).map(ServerFrame::JobResultAck),
        "job.cancel" => json::from_value(head.value).map(ServerFrame::JobCancel),
        "job.start_grant" => json::from_value(head.value).map(ServerFrame::JobStartGrant),
        "job.start_refusal" => json::from_value(head.value).map(ServerFrame::JobStartRefusal),
        "inventory.ack" => json::from_value(head.value).map(ServerFrame::InventoryAck),
        "policy.set" => PolicySet::from_value(head.value).map(ServerFrame::PolicySet),
        "policy.report_ack" => PolicyReportAck::from_value(head.value).map(ServerFrame::PolicyReportAck),
        "event_log.report_ack" => EventLogReportAck::from_value(head.value).map(ServerFrame::EventLogReportAck),
        "agent.uninstall" => AgentUninstall::from_value(head.value).map(ServerFrame::AgentUninstall),
        "agent.uninstall_ack" => AgentUninstallAck::from_value(head.value).map(ServerFrame::AgentUninstallAck),
        "remote_access.report_ack" => {
            RemoteAccessReportAck::from_value(head.value).map(ServerFrame::RemoteAccessReportAck)
        }
        "patch.report_ack" => PatchReportAck::from_value(head.value).map(ServerFrame::PatchReportAck),
        "backup.report_ack" => json::from_value(head.value).map(ServerFrame::BackupReportAck),
        "trust.keys" => json::from_value(head.value).map(|keys| ServerFrame::TrustKeys(Box::new(keys))),
        "trust.exceptions" => {
            TrustExceptions::from_value(head.value).map(|exceptions| ServerFrame::TrustExceptions(Box::new(exceptions)))
        }
        "trust.change" => json::from_value(head.value).map(|change| ServerFrame::TrustChange(Box::new(change))),
        "trust.withdraw" => json::from_value(head.value).map(|taken| ServerFrame::TrustWithdraw(Box::new(taken))),
        "update.offer" => json::from_value(head.value).map(ServerFrame::UpdateOffer),
        "terminal.open" => TerminalOpen::from_value(head.value).map(ServerFrame::TerminalOpen),
        "terminal.input" => TerminalInput::from_value(head.value).map(ServerFrame::TerminalInput),
        "terminal.resize" => TerminalResize::from_value(head.value).map(ServerFrame::TerminalResize),
        "terminal.lease" => TerminalLeaseFrame::from_value(head.value).map(ServerFrame::TerminalLease),
        "terminal.close" => TerminalRef::from_value(head.value).map(ServerFrame::TerminalClose),
        "bye" => json::from_value(head.value).map(ServerFrame::Bye),
        "error" => json::from_value(head.value).map(ServerFrame::Error),
        _ => return Err(FrameError::UnknownType { seq }),
    };
    let frame = decoded.map_err(|_| invalid.clone())?;
    frame.validate().map_err(|_| invalid.clone())?;
    // A reply names what it answers (PR-61, PR-116, PR-153).
    if frame.is_reply() && head.re.is_none() {
        return Err(invalid);
    }
    Ok(Framed { seq, re: head.re, frame })
}

fn encode_frame(
    type_name: &str,
    seq: u64,
    re: Option<u64>,
    body: Result<serde_json::Value, DecodeError>,
    max_len: u64,
) -> Result<Vec<u8>, EncodeError> {
    let in_range = |number: u64| (1..=MAX_INT.unsigned_abs()).contains(&number);
    require(in_range(seq) && re.is_none_or(in_range))?;
    let mut value = body?;
    let members = value.as_object_mut().ok_or(EncodeError(DecodeError::Invalid))?;
    members.insert("t".to_owned(), type_name.into());
    members.insert("seq".to_owned(), seq.into());
    if let Some(re) = re {
        members.insert("re".to_owned(), re.into());
    }
    json::encode(&value, usize::try_from(max_len).unwrap_or(usize::MAX))
}

impl Framed<AgentFrame> {
    /// Writes the frame, refusing one its own decoder would refuse.
    ///
    /// # Errors
    ///
    /// [`EncodeError`].
    pub fn encode(&self, limits: &EffectiveLimits) -> Result<Vec<u8>, EncodeError> {
        self.frame.validate()?;
        require(!self.frame.is_reply() || self.re.is_some())?;
        let type_name = self.frame.type_name();
        encode_frame(type_name, self.seq, self.re, self.frame.to_json(), AgentFrame::type_limit(type_name, limits))
    }
}

impl Framed<ServerFrame> {
    /// Writes the frame, refusing one its own decoder would refuse.
    ///
    /// # Errors
    ///
    /// [`EncodeError`].
    pub fn encode(&self, limits: &EffectiveLimits) -> Result<Vec<u8>, EncodeError> {
        self.frame.validate()?;
        require(!self.frame.is_reply() || self.re.is_some())?;
        encode_frame(self.frame.type_name(), self.seq, self.re, self.frame.to_json(), limits.frame_bytes_to_agent)
    }
}

/// One side's check of the other's `seq` (PR-55): each frame's number is the one before it plus 1, from 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SeqCheck {
    last: u64,
}

impl SeqCheck {
    /// A check for a new connection: the first frame must be number 1.
    #[must_use]
    pub const fn new() -> Self {
        Self { last: 0 }
    }

    /// Accepts the next frame's `seq`, which the frame has used up whether or not the rest of it is valid.
    ///
    /// # Errors
    ///
    /// [`FrameError::Protocol`] for any number but the one expected: close with `4400`.
    pub fn accept(&mut self, seq: u64) -> Result<(), FrameError> {
        if self.last.checked_add(1) == Some(seq) {
            self.last = seq;
            Ok(())
        } else {
            Err(FrameError::Protocol)
        }
    }
}
