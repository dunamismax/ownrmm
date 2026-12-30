//! The operator API's request and response types, and their TypeScript.
//!
//! The console never hand-writes a message shape (AGENTS.md section 6): every type here derives its
//! TypeScript declaration, [`typescript`] joins them into `web/src/lib/api/types.ts`, and a test fails when
//! that file is stale. Each later step adds its own types here and regenerates:
//!
//! ```sh
//! cargo run -p ownrmm-proto --locked --features typescript --example generate-typescript > web/src/lib/api/types.ts
//! ```
//!
//! This file starts with what every route shares. Routes add their types as they are built (`P1.1` onward).

pub mod backups;
pub mod patch_compliance;
pub mod rollouts;

pub use backups::*;

pub use patch_compliance::*;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

pub use crate::alert::{
    ACK_NOTE_MAX_BYTES, AlertActorKind, AlertChannel, AlertCursor, AlertDeliveryStatus, AlertEffectiveStatus,
    AlertEventKind, AlertKind, AlertResolvedReason, AlertSeverity, AlertState, MonitorKind, SiteOfflineMemberCursor,
    is_valid_alert_kind, validate_ack_note,
};
pub use crate::channel::{Capability, PolicyRefusal, Timezone};
pub use crate::encoding::{Arch, OsFamily};
use crate::encoding::{Id, Sha256Hex};
use crate::intent::{Containment, Exception};
pub use crate::inventory::{
    AccountSource, AccountsInventory, ActivationStatus, AdapterKind, AdapterStatus, BiosInfo,
    BitLockerConversionStatus, BitLockerLockStatus, BitLockerProtectionStatus, BitLockerVolume, CpuInfo, DirectoryJoin,
    DiskMediaType, EsuReadiness, EsuStatus, FirmwareInfo, FirmwareKind, HardwareInventory, InventorySection,
    InventorySectionData, InventoryTimeSource, JoinKind, LastSignedInRecord, LastSignedInUser, LicenseChannel,
    LocalAdmin, MemoryInfo, NetworkAdapter, NetworkInventory, ObservationStatus, Observed, OsActivation, OsDetail,
    OsInventory, PendingReboot, PendingRebootReason, PhysicalDisk, PrincipalType, ReadinessCheck, ReadinessCheckStatus,
    ReadinessInventory, SecureBoot2023Readiness, SecureBootServicingStatus, ServiceInfo, ServiceStartType,
    ServiceState, ServicesInventory, SessionKind, SessionState, SignedInUser, SmartStatus, SoftwareArch,
    SoftwareInventory, SoftwarePackage, SoftwareScope, SoftwareSource, TpmInfo, TriState, UnloadedProfilesSummary,
    VolumeInfo, Windows11Checks, Windows11Readiness,
};
pub use crate::job::{
    Interpreter, Stream, has_case_insensitive_env_collision, interpreter_supports_os, is_reserved_env_name,
    is_valid_env_name,
};
use crate::limits::KIB;
pub use crate::patch::{
    AttentionReason, Classification, EvidenceKind, IncompleteReason, OutcomeOperation, OutcomeState, PatchDecision,
    PatchSeverity, ScanResult, ScanTrigger, SourceKind,
};
pub use crate::policy::{ExclusionKind, PolicyLevel};
pub use crate::policy_report::{
    AntivirusRegistrationState, ComplianceState, DefenderReportObservation, DefenderRunningMode, PolicyOwner,
    RegisteredAntivirus, UnlistedExclusionBucket, UnlistedExclusionEntry,
};
pub use crate::remote_access::{
    RustDeskConfigSource, RustDeskIdProblem, RustDeskObservationStatus, RustDeskRelayConfig, RustDeskRelayVerdictCode,
    RustDeskServiceState,
};
use crate::sign::Envelope;
pub use crate::uninstall::{
    DeviceUninstallRequestStatus, UninstallMechanism, UninstallRecordActorKind, UninstallSource,
};

/// The largest body of a request that signs in, proves a second factor or changes a credential. The server
/// reads no more of one.
pub const CREDENTIAL_REQUEST_BYTES: usize = 4 * KIB;
/// The largest body of any other request this file declares so far.
pub const SMALL_REQUEST_BYTES: usize = 16 * KIB;
/// The largest body of a request that carries a WebAuthn response (OA-73). Every other request of
/// `docs/spec/operator-accounts.md`, OA-70, is held to [`CREDENTIAL_REQUEST_BYTES`].
pub const PASSKEY_REQUEST_BYTES: usize = 16 * KIB;
/// Default enrollment token lifetime in seconds: 24 hours (PR-28, MT-104).
pub const ENROLLMENT_TOKEN_LIFETIME_DEFAULT_S: u64 = 86_400;
/// Minimum enrollment token lifetime in seconds: 1 minute (MT-104).
pub const ENROLLMENT_TOKEN_LIFETIME_MIN_S: u64 = 60;
/// Maximum enrollment token lifetime in seconds: 30 days (PR-28, MT-104).
pub const ENROLLMENT_TOKEN_LIFETIME_MAX_S: u64 = 2_592_000;
/// Default enrollment token use count (PR-28, MT-104).
pub const ENROLLMENT_TOKEN_USES_DEFAULT: u32 = 1;
/// Maximum enrollment token use count (PR-28, MT-104).
pub const ENROLLMENT_TOKEN_USES_MAX: u32 = 10_000;
/// Largest request body for creating a script or script version (PR-71: body up to 256 KiB plus parameters).
pub const SCRIPT_REQUEST_BYTES: usize = 512 * KIB;
/// Largest request body for creating or saving a rule (`MT-155`: 64 KiB).
pub const RULE_REQUEST_BYTES: usize = 64 * KIB;
/// Largest request body for creating or updating a tenant alert route (`AL-35`, `MT-138`: 16 KiB).
pub const ALERT_ROUTE_REQUEST_BYTES: usize = 16 * KIB;
/// Largest request body for policy authoring and preview routes (`MT-118`: 64 KiB).
pub const POLICY_REQUEST_BYTES: usize = 64 * KIB;
/// Maximum number of tags that may be assigned to a single device (`MT-118`).
pub const TAGS_PER_DEVICE_MAX: usize = 64;
/// Largest request body for starting a library or ad-hoc job (PR-71: body + stdin + parameters).
pub const JOB_REQUEST_BYTES: usize = 512 * KIB;
/// Default job lifetime in seconds when `expires_in_s` is `null`: 24 hours.
pub const JOB_EXPIRY_DEFAULT_S: u64 = 86_400;
/// Minimum job lifetime in seconds: 1 minute.
pub const JOB_EXPIRY_MIN_S: u64 = 60;
/// Maximum job lifetime in seconds: 30 days (PR-70, PR-146).
pub const JOB_EXPIRY_MAX_S: u64 = 2_592_000;
/// Maximum distinct target devices in one operator run request.
pub const JOB_DEVICES_MAX: usize = 100;
/// Maximum typed parameters declared on one script version (PR-71).
pub const SCRIPT_PARAMETERS_MAX: usize = 64;

/// The four roles (D-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Every tenant, the global library and server settings.
    SuperAdmin,
    /// Everything inside assigned tenants.
    TenantAdmin,
    /// Sees devices, runs approved scripts, approves patches, starts RustDesk.
    Technician,
    /// Read-only.
    Auditor,
}

/// The body of every error response from the operator API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct ApiError {
    /// A stable, machine-readable code, such as `not_found` or `step_up_required`.
    pub error: String,
    /// Text for the operator. It never holds a secret or anything about another tenant.
    pub message: String,
}

/// Whether the server can do its work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    /// Everything it needs answers.
    Ok,
    /// Something it needs does not.
    Unavailable,
}

/// The body of `GET /healthz` (`P1.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct Health {
    /// The overall answer.
    pub status: HealthStatus,
    /// The commit the server was built from.
    pub revision: String,
    /// What a real query to the database said.
    pub database: HealthStatus,
}

/// What `POST /api/v1/session` takes: a sign-in with a password and a TOTP code, both at once (`P1.2`).
///
/// A password alone never signs anyone in (D-14), so there is no request that carries one without the code.
/// The answer to a wrong address, a wrong password and a wrong code is the same.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct SignInRequest {
    /// The operator's e-mail address. Letter case does not matter.
    pub email: String,
    /// The password.
    pub password: String,
    /// The six digits the operator's authenticator shows now.
    pub totp: String,
}

impl fmt::Debug for SignInRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A sign-in attempt holds two secrets, and the address field is where a password gets typed by
        // mistake: only sizes are shown (PR-144).
        f.debug_struct("SignInRequest")
            .field("email_len", &self.email.len())
            .field("password_len", &self.password.len())
            .field("totp_len", &self.totp.len())
            .finish()
    }
}

/// What `POST /api/v1/session/step-up` takes: a fresh proof of a second factor for this session (D-14).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct StepUpRequest {
    /// The six digits the operator's authenticator shows now.
    pub totp: String,
}

impl fmt::Debug for StepUpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StepUpRequest").field("totp_len", &self.totp.len()).finish()
    }
}

/// What `PUT /api/v1/account/password` takes. The request needs a fresh step-up, which is the proof that
/// whoever sends it is the operator.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct ChangePasswordRequest {
    /// The new password: 12 to 128 bytes.
    pub new_password: String,
}

impl fmt::Debug for ChangePasswordRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangePasswordRequest").field("new_password_len", &self.new_password.len()).finish()
    }
}

/// The operator a session belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct OperatorSelf {
    /// The operator's identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// The address they sign in with.
    pub email: String,
    /// The name shown beside what they do.
    pub display_name: String,
    /// Whether they are a `super_admin`, who opens every tenant (MT-66).
    pub is_super_admin: bool,
}

/// A tenant an operator holds a role in, and the role (MT-37).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TenantMembership {
    /// The tenant.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub tenant_id: Id,
    /// Its name.
    pub name: String,
    /// The operator's role there: that tenant's role, never the highest of several (MT-5).
    pub role: Role,
}

/// The body of `GET /api/v1/session`, and of a successful sign-in or step-up: who is signed in, what they
/// may open, and how long the session and its last proof of a second factor still hold.
///
/// The server decides every permission (MT-64). This is what the console shows and hides by, and no more.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct SessionInfo {
    /// The operator.
    pub operator: OperatorSelf,
    /// The tenants they hold a role in, by name. A `super_admin` opens every tenant and may hold none here.
    pub tenants: Vec<TenantMembership>,
    /// When the session ends whatever happens, in milliseconds since the Unix epoch.
    pub expires_ms: u64,
    /// Until when a high-risk action is accepted without a new proof (D-14), or `null` when it needs one now.
    pub step_up_until_ms: Option<u64>,
}

/// What `POST /api/v1/tenants` takes (`MT-277`, `Q-131`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct CreateTenantRequest {
    /// The tenant's name: 1 to 128 bytes, with no control character.
    pub name: String,
    /// Whether the tenant starts in signed-script mode (`MT-277`, `Q-131`). Omitting defaults to `true`;
    /// passing `null` is refused (`400 bad_request`).
    #[serde(default, deserialize_with = "some_non_null", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub signed_script_mode: Option<bool>,
}

/// A tenant, as an operator who may open it sees it (`MT-277`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TenantInfo {
    /// The tenant's identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Its name.
    pub name: String,
    /// Whether it is archived, which is not reversible (MT-7).
    pub archived: bool,
    /// The role of the operator who asked, in this tenant.
    pub role: Role,
    /// Whether this tenant requires signed scripts (`MT-166`, `MT-277`).
    pub signed_script_mode: bool,
}

/// What `PUT /api/v1/tenants/{tenant_id}/roles` takes: give an operator a role in the tenant, or take it
/// away. The operator is named by exact e-mail address, and the answer is the same whether or not anyone
/// signs in with that address (MT-87).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct SetTenantRoleRequest {
    /// The operator's e-mail address.
    pub email: String,
    /// The role to give, or `null` to take the operator's role away. `super_admin` is not a tenant's role
    /// and is refused. The member must be there: a request that leaves it out is refused, so that taking a
    /// role away is always something the request said.
    #[serde(deserialize_with = "present")]
    pub role: Option<Role>,
}

/// Reads a member that may be `null` and may not be left out. Without this, serde reads a missing member of
/// an optional type as `null`.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// One entry of an audit chain (MT-91), as the audit log's reader sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AuditEvent {
    /// The entry's position in its chain, from 1.
    pub seq: u64,
    /// When, by the server's clock, in milliseconds since the Unix epoch.
    pub time_ms: u64,
    /// Who did it: `operator`, `device`, `rule` or `system`.
    pub actor_kind: String,
    /// The actor's identifier, or `null` for `system`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub actor_id: Option<Id>,
    /// What was done, such as `operator.sign_in`.
    pub action: String,
    /// The kind of thing it was done to, or `null`.
    pub target_kind: Option<String>,
    /// That thing's identifier, or `null`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub target_id: Option<Id>,
    /// Everything else about it. Text in here may have come from an endpoint: it is data, never markup.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, unknown>"))]
    pub detail: serde_json::Value,
    /// The entry's hash, in hexadecimal: what a verifier recomputes.
    pub entry_hash: String,
}

/// One page of a list. Every list is paginated (AGENTS.md section 8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct Page<T> {
    /// The items of this page, in the list's order.
    pub items: Vec<T>,
    /// What to send to get the next page, or `null` on the last one. Opaque to the console.
    pub next_cursor: Option<String>,
}

// ------------------------------------------------------------------- operator accounts (OA-70, OA-71)
//
// What each request and answer of `docs/spec/operator-accounts.md`, OA-71, carries. `P1.2d` declares them
// for the steps that build the routes; no route reads or writes one yet. Every request refuses a member it
// does not know, and a request that holds a token, a password, a code or a credential shows only sizes
// (PR-144).

/// The body of a request that carries nothing: `{}`. Every route that begins a ceremony for a session takes
/// it, and so does `POST /api/v1/session/passkey/options`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct EmptyRequest {}

/// A WebAuthn response as `PublicKeyCredential.toJSON()` writes it: a JSON object that this type does not
/// look inside (OA-46). Everything in it is judged by one reader, after the ceremony, so that every fault in
/// it has a reason. Anything that is not an object is a body the request's type cannot read.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CredentialJson(pub serde_json::Map<String, serde_json::Value>);

impl fmt::Debug for CredentialJson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A response holds a signature and whatever else a client put there: only its size is shown.
        f.debug_struct("CredentialJson").field("members", &self.0.len()).finish()
    }
}

/// An assertion for a ceremony: what `POST /api/v1/session/passkey`, `POST /api/v1/session/step-up/passkey`
/// and `POST /api/v1/account/passkeys/confirm` take.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct PasskeyAssertionRequest {
    /// The ceremony the options named.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub ceremony_id: Id,
    /// What `navigator.credentials.get()` returned, as `toJSON()` writes it.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, unknown>"))]
    pub credential: CredentialJson,
}

impl fmt::Debug for PasskeyAssertionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyAssertionRequest")
            .field("ceremony_id", &self.ceremony_id)
            .field("credential", &self.credential)
            .finish()
    }
}

/// A registration response for a ceremony, with the label the operator gives the new passkey: what
/// `POST /api/v1/account/passkeys` takes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct PasskeyRegistrationRequest {
    /// The ceremony the options named.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub ceremony_id: Id,
    /// A label for the passkey: 1 to 64 bytes, with no control character.
    pub label: String,
    /// What `navigator.credentials.create()` returned, as `toJSON()` writes it.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, unknown>"))]
    pub credential: CredentialJson,
}

impl fmt::Debug for PasskeyRegistrationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyRegistrationRequest")
            .field("ceremony_id", &self.ceremony_id)
            .field("label_len", &self.label.len())
            .field("credential", &self.credential)
            .finish()
    }
}

/// What `PUT /api/v1/account/totp` takes: a code from the pending seed, which proves the operator's
/// authenticator holds it (OA-39).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct ConfirmTotpRequest {
    /// The ceremony that holds the pending seed.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub ceremony_id: Id,
    /// The six digits the authenticator shows for the new seed.
    pub totp: String,
}

impl fmt::Debug for ConfirmTotpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfirmTotpRequest")
            .field("ceremony_id", &self.ceremony_id)
            .field("totp_len", &self.totp.len())
            .finish()
    }
}

/// What `POST /api/v1/operators` takes (OA-20). The creator chooses no credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct CreateOperatorRequest {
    /// The new operator's e-mail address.
    pub email: String,
    /// The name shown beside what they do: 1 to 128 bytes, with no control character.
    pub display_name: String,
    /// Whether to make a `super_admin`.
    pub is_super_admin: bool,
    /// How long the setup token lives, in seconds, from 600 to 86,400, or `null` for an hour (OA-25). The
    /// member must be there.
    #[serde(deserialize_with = "present")]
    pub setup_lifetime_s: Option<u64>,
}

/// What `PUT /api/v1/operators/{operator_id}` takes: all four, so that nothing changes because a member was
/// left out (OA-22).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct ChangeOperatorRequest {
    /// The operator's e-mail address.
    pub email: String,
    /// The name shown beside what they do.
    pub display_name: String,
    /// Whether they are a `super_admin`.
    pub is_super_admin: bool,
    /// Whether they are disabled.
    pub disabled: bool,
}

/// What `POST /api/v1/operators/{operator_id}/setup-token` takes (OA-26).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct IssueSetupTokenRequest {
    /// Whether this is a recovery: for an operator who has any sign-in factor, a new token removes every
    /// one of them, and only when the request says so (OA-33).
    pub recover: bool,
    /// How long the token lives, in seconds, from 600 to 86,400, or `null` for an hour. The member must be
    /// there.
    #[serde(deserialize_with = "present")]
    pub setup_lifetime_s: Option<u64>,
}

/// What `POST /api/v1/setup/passkey/options` takes: the setup token, which is the request's authentication
/// (OA-29). A token is never put in a URL.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct SetupRequest {
    /// The setup token: 43 characters.
    pub setup_token: String,
}

impl fmt::Debug for SetupRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupRequest").field("setup_token_len", &self.setup_token.len()).finish()
    }
}

/// What `POST /api/v1/setup/passkey` takes: a registration response, with the token (OA-30).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct SetupPasskeyRegistrationRequest {
    /// The setup token.
    pub setup_token: String,
    /// The ceremony the options named.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub ceremony_id: Id,
    /// A label for the passkey: 1 to 64 bytes, with no control character.
    pub label: String,
    /// What `navigator.credentials.create()` returned, as `toJSON()` writes it.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, unknown>"))]
    pub credential: CredentialJson,
}

impl fmt::Debug for SetupPasskeyRegistrationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupPasskeyRegistrationRequest")
            .field("setup_token_len", &self.setup_token.len())
            .field("ceremony_id", &self.ceremony_id)
            .field("label_len", &self.label.len())
            .field("credential", &self.credential)
            .finish()
    }
}

/// What `POST /api/v1/setup/passkey/confirm` takes: the assertion that confirms the candidate, with the
/// token (OA-30, OA-68).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct SetupPasskeyConfirmRequest {
    /// The setup token.
    pub setup_token: String,
    /// The ceremony the registration's answer named.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub ceremony_id: Id,
    /// What `navigator.credentials.get()` returned, as `toJSON()` writes it.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, unknown>"))]
    pub credential: CredentialJson,
}

impl fmt::Debug for SetupPasskeyConfirmRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupPasskeyConfirmRequest")
            .field("setup_token_len", &self.setup_token.len())
            .field("ceremony_id", &self.ceremony_id)
            .field("credential", &self.credential)
            .finish()
    }
}

/// What `POST /api/v1/setup/password` takes: the new password, with the token (OA-31).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct SetupPasswordRequest {
    /// The setup token.
    pub setup_token: String,
    /// The new password: 12 to 128 bytes.
    pub new_password: String,
}

impl fmt::Debug for SetupPasswordRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupPasswordRequest")
            .field("setup_token_len", &self.setup_token.len())
            .field("new_password_len", &self.new_password.len())
            .finish()
    }
}

/// What `POST /api/v1/setup/password/confirm` takes: a code from the pending seed, with the token (OA-31).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct SetupPasswordConfirmRequest {
    /// The setup token.
    pub setup_token: String,
    /// The ceremony that holds the pending password and seed.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub ceremony_id: Id,
    /// The six digits the authenticator shows for the new seed.
    pub totp: String,
}

impl fmt::Debug for SetupPasswordConfirmRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupPasswordConfirmRequest")
            .field("setup_token_len", &self.setup_token.len())
            .field("ceremony_id", &self.ceremony_id)
            .field("totp_len", &self.totp.len())
            .finish()
    }
}

/// The one type of credential WebAuthn defines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub enum PublicKeyType {
    /// `public-key`.
    #[default]
    #[serde(rename = "public-key")]
    PublicKey,
}

/// What the server asks of an authenticator, for user verification and for a discoverable credential: always
/// `required` (OA-41, OA-52, OA-60).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum Requirement {
    /// `required`.
    #[default]
    Required,
}

/// The attestation the server asks for: none (OA-60, OA-66).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum AttestationPreference {
    /// `none`.
    #[default]
    None,
}

/// A credential the options name: WebAuthn's `PublicKeyCredentialDescriptorJSON`, without transports, which
/// the server does not keep (OA-6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PasskeyDescriptor {
    /// `public-key`.
    #[serde(rename = "type")]
    pub kind: PublicKeyType,
    /// The credential id, in base64url without padding.
    pub id: String,
}

/// The options of a ceremony that ends in an assertion, in the JSON that
/// `PublicKeyCredential.parseRequestOptionsFromJSON()` reads (WebAuthn, section 5.1.9; OA-41, OA-43, OA-68).
/// The member names are WebAuthn's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct PasskeyRequestOptions {
    /// The ceremony's challenge, in base64url without padding.
    pub challenge: String,
    /// How long the browser waits, in milliseconds: 300,000 (OA-13).
    pub timeout: u32,
    /// The relying party's identifier: the host of the operator origin, exactly (OA-3).
    pub rp_id: String,
    /// The credentials that may answer: none for a sign-in, the operator's own for a step-up, and the
    /// candidate alone for a confirmation.
    pub allow_credentials: Vec<PasskeyDescriptor>,
    /// Always `required`.
    pub user_verification: Requirement,
}

/// The relying party, as creation options name it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PasskeyRelyingParty {
    /// The RP ID (OA-3).
    pub id: String,
    /// `OwnRMM`.
    pub name: String,
}

/// The account a new credential is for, as creation options name it (OA-4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct PasskeyUser {
    /// The user handle: the 16 bytes of the operator's identifier, in base64url without padding. It names
    /// nothing outside OwnRMM.
    pub id: String,
    /// The operator's e-mail address.
    pub name: String,
    /// The operator's display name.
    pub display_name: String,
}

/// One algorithm the server accepts for a new credential: `-7` (ES256) or `-257` (RS256), and no other
/// (OA-65).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PasskeyParameters {
    /// `public-key`.
    #[serde(rename = "type")]
    pub kind: PublicKeyType,
    /// The COSE algorithm identifier.
    pub alg: i32,
}

/// What the server asks of the authenticator that makes a credential (OA-60).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct PasskeyAuthenticatorSelection {
    /// Always `required`: a passkey is a discoverable credential (OA-2).
    pub resident_key: Requirement,
    /// Always `true`, for clients that read the older member.
    pub require_resident_key: bool,
    /// Always `required`.
    pub user_verification: Requirement,
}

/// The options of a ceremony that ends in a registration, in the JSON that
/// `PublicKeyCredential.parseCreationOptionsFromJSON()` reads (WebAuthn, section 5.1.8; OA-60). The member
/// names are WebAuthn's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "camelCase")]
pub struct PasskeyCreationOptions {
    /// The relying party.
    pub rp: PasskeyRelyingParty,
    /// The operator the credential is for.
    pub user: PasskeyUser,
    /// The ceremony's challenge, in base64url without padding.
    pub challenge: String,
    /// ES256, then RS256, and nothing else.
    pub pub_key_cred_params: Vec<PasskeyParameters>,
    /// How long the browser waits, in milliseconds: 300,000.
    pub timeout: u32,
    /// The operator's existing passkeys, so that an authenticator is not registered twice.
    pub exclude_credentials: Vec<PasskeyDescriptor>,
    /// A discoverable credential with user verification.
    pub authenticator_selection: PasskeyAuthenticatorSelection,
    /// Always `none`.
    pub attestation: AttestationPreference,
}

/// The answer of a route that begins a ceremony which ends in an assertion: a sign-in, a step-up, and the
/// confirmation of a candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PasskeyAssertionCeremony {
    /// The ceremony: the finishing request names it.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub ceremony_id: Id,
    /// What to hand to `PublicKeyCredential.parseRequestOptionsFromJSON()`.
    pub public_key: PasskeyRequestOptions,
}

/// The answer of a route that begins a ceremony which ends in a registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PasskeyRegistrationCeremony {
    /// The ceremony: the finishing request names it.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub ceremony_id: Id,
    /// What to hand to `PublicKeyCredential.parseCreationOptionsFromJSON()`.
    pub public_key: PasskeyCreationOptions,
}

/// The algorithm of a passkey, as the API and the audit log write it (OA-71, OA-75).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub enum PasskeyAlgorithm {
    /// ECDSA with P-256 and SHA-256: COSE `-7`.
    #[serde(rename = "ES256")]
    Es256,
    /// RSASSA-PKCS1-v1_5 with SHA-256: COSE `-257`.
    #[serde(rename = "RS256")]
    Rs256,
}

/// One of an operator's own passkeys, as `GET /api/v1/account/factors` lists it (OA-36). It shows no
/// credential id and no key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PasskeyInfo {
    /// The passkey's identifier: what `DELETE /api/v1/account/passkeys/{passkey_id}` names.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// The label the operator gave it.
    pub label: String,
    /// Its algorithm.
    pub algorithm: PasskeyAlgorithm,
    /// Whether the credential may be backed up: a multi-device passkey.
    pub backup_eligible: bool,
    /// Whether it was backed up when it was last used.
    pub backup_state: bool,
    /// When it was stored.
    pub created_ms: u64,
    /// When it was last used, or `null`.
    pub last_used_ms: Option<u64>,
}

/// The body of `GET /api/v1/account/factors`: the sign-in factors the operator who asks has (OA-36).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AccountFactors {
    /// Whether they have a password.
    pub password: bool,
    /// Whether they have a confirmed TOTP seed.
    pub totp: bool,
    /// Their passkeys: at most ten.
    pub passkeys: Vec<PasskeyInfo>,
}

/// The answer of `POST /api/v1/account/totp` and of `POST /api/v1/setup/password`: a new TOTP seed, which
/// is in this one answer and can never be read again (OA-5, OA-31, OA-39).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PendingTotp {
    /// The ceremony that holds the pending seed: the request that proves it names this.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub ceremony_id: Id,
    /// The seed, in base32. A console that draws a QR code builds the `otpauth:` text in memory and never
    /// stores, logs or navigates to it.
    pub totp_secret: String,
    /// When the ceremony expires, in milliseconds since the Unix epoch.
    pub expires_ms: u64,
}

impl fmt::Debug for PendingTotp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingTotp")
            .field("ceremony_id", &self.ceremony_id)
            .field("totp_secret_len", &self.totp_secret.len())
            .field("expires_ms", &self.expires_ms)
            .finish()
    }
}

/// An operator, as a `super_admin` sees them (OA-24). It shows no secret, no credential id and no key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct OperatorInfo {
    /// The operator's identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// The address they sign in with.
    pub email: String,
    /// The name shown beside what they do.
    pub display_name: String,
    /// Whether they are a `super_admin`.
    pub is_super_admin: bool,
    /// Whether they are disabled.
    pub disabled: bool,
    /// Whether they have a password with a confirmed TOTP seed.
    pub password_totp: bool,
    /// How many passkeys they have.
    pub passkeys: u32,
    /// Until when a setup token of theirs is outstanding, or `null` when none is.
    pub setup_expires_ms: Option<u64>,
}

/// The answer of `POST /api/v1/operators`: the new operator and, once, their setup token (OA-20).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct CreatedOperator {
    /// The new operator, who has no sign-in method yet.
    pub operator: OperatorInfo,
    /// The setup token: 43 characters, in this one answer and never again (OA-25).
    pub setup_token: String,
    /// When the token expires, in milliseconds since the Unix epoch.
    pub setup_expires_ms: u64,
}

impl fmt::Debug for CreatedOperator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedOperator")
            .field("operator", &self.operator.id)
            .field("setup_token_len", &self.setup_token.len())
            .field("setup_expires_ms", &self.setup_expires_ms)
            .finish()
    }
}

/// The answer of `POST /api/v1/operators/{operator_id}/setup-token`: a setup token, once (OA-26).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct IssuedSetupToken {
    /// The setup token: 43 characters, in this one answer and never again.
    pub setup_token: String,
    /// When it expires, in milliseconds since the Unix epoch.
    pub setup_expires_ms: u64,
}

impl fmt::Debug for IssuedSetupToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedSetupToken")
            .field("setup_token_len", &self.setup_token.len())
            .field("setup_expires_ms", &self.setup_expires_ms)
            .finish()
    }
}

// ---------------------------------------------- tenant lifecycle, sites, devices and fleet (MT-100 to MT-106)
//
// What each request and answer of `docs/spec/multi-tenancy.md`, MT-102, carries (`P1.3a`). Every request
// refuses unknown members (`deny_unknown_fields`), required nullable members use `present`, and
// `CreatedEnrollmentToken` never reveals the secret token in `Debug` (Q-46, PR-144).

/// A device's update ring (MT-3, D-18).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum DeviceRing {
    /// Earliest rollout (+0 days).
    Canary,
    /// Default ring for newly enrolled devices (+7 days).
    Standard,
    /// Latest rollout (+14 days, or manual approval).
    Critical,
}

impl DeviceRing {
    /// Every ring, from the earliest to the latest.
    pub const ALL: [Self; 3] = [Self::Canary, Self::Standard, Self::Critical];
}

/// What `POST /api/v1/tenants/{tenant_id}/sites` takes (MT-102).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct CreateSiteRequest {
    /// The site's name: 1 to 128 UTF-8 bytes, trimmed, with no control character.
    pub name: String,
}

/// What `PUT /api/v1/tenants/{tenant_id}/sites/{site_id}` takes (MT-102).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct RenameSiteRequest {
    /// The site's new name: 1 to 128 UTF-8 bytes, trimmed, with no control character.
    pub name: String,
}

/// A site of a tenant, as `GET` / `POST` / `PUT .../sites` return it (MT-2, MT-102).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct SiteInfo {
    /// The site's identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Its name, unique within its tenant.
    pub name: String,
    /// When it was created, in milliseconds since the Unix epoch.
    pub created_ms: u64,
}

/// What `POST /api/v1/tenants/{tenant_id}/enrollment-tokens` takes (PR-28, MT-102).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct CreateEnrollmentTokenRequest {
    /// The site of this tenant that devices enrolled with this token belong to.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub site_id: Id,
    /// How long the token lives, in seconds, from 60 to 2,592,000, or `null` for 24 hours (PR-28). The member
    /// must be present.
    #[serde(deserialize_with = "present")]
    pub lifetime_s: Option<u64>,
    /// How many devices may enroll with this token, from 1 to 10,000, or `null` for 1 (PR-28). The member
    /// must be present.
    #[serde(deserialize_with = "present")]
    pub max_uses: Option<u32>,
}

/// Metadata of an enrollment token (PR-28, MT-102). Never contains the secret token or its hash (Q-46, TM-34).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct EnrollmentTokenInfo {
    /// The token's identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// The site it binds enrolled devices to.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub site_id: Id,
    /// Maximum number of devices it can enroll.
    pub max_uses: u32,
    /// Number of uses spent so far.
    pub uses: u32,
    /// The operator who created it.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub created_by: Id,
    /// When it was created, in milliseconds since the Unix epoch.
    pub created_ms: u64,
    /// When it expires, in milliseconds since the Unix epoch.
    pub expires_ms: u64,
    /// When it was revoked, or `null` if not revoked.
    pub revoked_ms: Option<u64>,
}

/// The answer of `POST /api/v1/tenants/{tenant_id}/enrollment-tokens`: the metadata and, once, the secret
/// enrollment token (PR-27, Q-46, MT-102).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct CreatedEnrollmentToken {
    /// The token's metadata.
    pub enrollment_token: EnrollmentTokenInfo,
    /// The enrollment token string (`ownrmm-enroll-v1.` + 43 base64url chars): in this one answer and never
    /// again (Q-46, PR-27).
    pub token: String,
}

impl fmt::Debug for CreatedEnrollmentToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The enrollment token is a secret: show only its identifier and length (Q-46, PR-144).
        f.debug_struct("CreatedEnrollmentToken")
            .field("id", &self.enrollment_token.id)
            .field("token_len", &self.token.len())
            .finish()
    }
}

/// One device in a tenant's device list (`GET /api/v1/tenants/{tenant_id}/devices`, MT-102).
///
/// Text reported by the endpoint (`hostname`, `os_version`, `agent_version`) is untrusted display data, never
/// markup (PR-66, TM-26).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceSummary {
    /// The device's identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Its site.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub site_id: Id,
    /// Endpoint-reported hostname, or `null`.
    pub hostname: Option<String>,
    /// Endpoint-reported OS family, or `null`.
    pub os_family: Option<OsFamily>,
    /// Endpoint-reported OS version text, or `null`.
    pub os_version: Option<String>,
    /// Endpoint-reported processor architecture, or `null`.
    pub arch: Option<Arch>,
    /// Endpoint-reported agent version, or `null`.
    pub agent_version: Option<String>,
    /// The device's update ring (MT-3).
    pub ring: DeviceRing,
    /// Whether the device holds an active channel on the server's current presence epoch (MT-40).
    pub connected: bool,
    /// When the device enrolled, in milliseconds since the Unix epoch.
    pub enrolled_ms: u64,
    /// When the server last heard from the device, or `null`.
    pub last_seen_ms: Option<u64>,
    /// When the device was revoked, or `null` if active.
    pub revoked_ms: Option<u64>,
    /// When a confirmed `agent.uninstall_report` marked this device `agent_removed`, or `null` (`MT-141.3`).
    #[serde(default)]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional = nullable))]
    pub agent_removed_ms: Option<u64>,
}

/// One device in full (`GET /api/v1/tenants/{tenant_id}/devices/{device_id}` and revocation response, MT-102).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceInfo {
    /// The device's identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Its site.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub site_id: Id,
    /// Endpoint-reported hostname, or `null`.
    pub hostname: Option<String>,
    /// Endpoint-reported OS family, or `null`.
    pub os_family: Option<OsFamily>,
    /// Endpoint-reported OS version text, or `null`.
    pub os_version: Option<String>,
    /// Endpoint-reported processor architecture, or `null`.
    pub arch: Option<Arch>,
    /// Endpoint-reported agent version, or `null`.
    pub agent_version: Option<String>,
    /// The device's update ring (MT-3).
    pub ring: DeviceRing,
    /// Whether the device holds an active channel on the server's current presence epoch (MT-40).
    pub connected: bool,
    /// When the device enrolled, in milliseconds since the Unix epoch.
    pub enrolled_ms: u64,
    /// When the server last heard from the device, or `null`.
    pub last_seen_ms: Option<u64>,
    /// When the device was revoked, or `null` if active.
    pub revoked_ms: Option<u64>,
    /// The enrollment token that admitted this device, or `null`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub enrollment_token_id: Option<Id>,
    /// Capabilities last reported in `hello` (PR-67). Untrusted display data.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, Capability>"))]
    pub capabilities: BTreeMap<String, Capability>,
    /// Lowercase hexadecimal SHA-256 of the policy document the agent last reported, or `null`.
    pub reported_policy_sha256: Option<String>,
    /// Last protocol version the device authenticated with (PR-149), or `null` before its first handshake.
    pub last_protocol_version: Option<u32>,
    /// When a confirmed `agent.uninstall_report` marked this device `agent_removed`, or `null` (`MT-141.3`).
    #[serde(default)]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional = nullable))]
    pub agent_removed_ms: Option<u64>,
    /// When the agent last did not see every process of an interactive terminal end (`RT-39`, item 4). They may still run.
    #[serde(default)]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional = nullable))]
    pub terminal_tree_left_ms: Option<u64>,
    /// Confirmed uninstall record when this device is `agent_removed`, or `null` (`MT-141.3`).
    #[serde(default)]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional = nullable))]
    pub agent_removal: Option<DeviceUninstallRecord>,
    /// Pending operator remote uninstall request awaiting confirmation from the agent, or `null` (`MT-141.3`).
    #[serde(default)]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional = nullable))]
    pub pending_uninstall_request: Option<DeviceUninstallRequestInfo>,
    /// Latest bounded remote-access and RustDesk relay observation for this device, or `null` (`MT-145.3`, `P2.6`, `P4.1a`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional = nullable))]
    pub remote_access: Option<DeviceRemoteAccessSummary>,
    /// Latest evaluated Duplicati backup summary for this device (`MT-305.4`, `BK-18`–`BK-28`, `P4.2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional = nullable))]
    pub backup: Option<DeviceBackupSummary>,
}

/// One remote-access or RMM product entry from the dated catalog (`docs/spec/remote-access-catalog.md`, `MT-145.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct RemoteAccessCatalogEntry {
    /// Canonical lowercase product identifier (`^[a-z][a-z0-9_]{0,63}$`).
    pub product_id: String,
    /// Static human-readable product display name.
    pub display_name: String,
    /// Whether this product has a built-in `D-19` tenant-relay default exception (`true` for `rustdesk` only).
    pub supports_tenant_relay_exception: bool,
}

/// Response body for `GET /api/v1/tenants/{tenant_id}/remote-access-policy` and
/// `PUT /api/v1/tenants/{tenant_id}/remote-access-policy` (`MT-145.1`, `MT-145.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TenantRemoteAccessPolicyResponse {
    /// Date version of the built-in remote-access catalog (e.g. `"2026-12-22"`).
    pub catalog_version: String,
    /// Full sorted list of monitored remote-access catalog products.
    pub catalog: Vec<RemoteAccessCatalogEntry>,
    /// Canonical sorted product IDs explicitly allowlisted for this tenant.
    pub allowed_products: Vec<String>,
    /// Configured tenant RustDesk relay identity (`D-19`), or `null` if not configured.
    pub rustdesk_relay: Option<RustDeskRelayConfig>,
    /// Last update timestamp of `app.tenant_settings` in milliseconds since Unix epoch.
    pub updated_ms: u64,
}

/// Request body for `PUT /api/v1/tenants/{tenant_id}/remote-access-policy` (`MT-145.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct UpdateTenantRemoteAccessPolicyRequest {
    /// Complete replacement list of allowlisted catalog `product_id`s (no duplicates, `<= 64`, valid catalog IDs).
    pub allowed_products: Vec<String>,
    /// Tenant RustDesk relay identity, or explicit `null` to clear (`deserialize_with = "present"` refuses omission).
    #[serde(deserialize_with = "present")]
    pub rustdesk_relay: Option<RustDeskRelayConfig>,
}

/// Latest bounded remote-access and RustDesk relay observation for one device (`MT-145.3`, `P2.6`, `P4.1a`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceRemoteAccessSummary {
    /// Endpoint collection timestamp (`PR-15`, `PR-188`).
    pub collected_at_ms: u64,
    /// Whether `collected_at_ms` used `server_estimate` or `device_wall_clock`.
    pub time_source: InventoryTimeSource,
    /// Server receipt timestamp (`MT-143.2`, used for `AL-43`/`AL-44` freshness).
    pub received_at_ms: u64,
    /// Collection status for running-process executable basenames.
    pub processes_status: ObservationStatus,
    /// Number of running-process executable basenames reported in the latest snapshot.
    pub running_process_count: u32,
    /// Observed RustDesk local configuration status.
    pub rustdesk_status: RustDeskObservationStatus,
    /// Observed canonical RustDesk `custom-rendezvous-server` host, or `null`.
    pub rustdesk_server_host: Option<String>,
    /// Observed RustDesk `custom-rendezvous-server` port, or `null`.
    pub rustdesk_server_port: Option<u16>,
    /// Observed explicit `relay-server` host when set in `RustDesk2.toml`, or `null`.
    pub rustdesk_relay_host: Option<String>,
    /// Observed non-secret RustDesk server public key (`id_ed25519.pub`), or `null`.
    pub rustdesk_public_key: Option<String>,
    /// Flat deterministic verdict code from `AL-44` against the tenant's configured relay.
    pub rustdesk_relay_verdict: RustDeskRelayVerdictCode,
    /// The RustDesk ID of this PC (`6..=16` ASCII digits), or `null` if it is not known or withheld.
    pub rustdesk_client_id: Option<String>,
    /// There is an ID, and this operator may not start a session, or nobody may any more (`MT-271`).
    pub rustdesk_client_id_withheld: bool,
    /// Why the PC could not say its ID, or `null` (`PR-312`).
    pub rustdesk_client_id_problem: Option<RustDeskIdProblem>,
    /// The version of the service's program, or `null` (`PR-311`).
    pub rustdesk_service_version: Option<String>,
    /// What the service does, or `null` from an agent that does not say it (`PR-311`).
    pub rustdesk_service_state: Option<RustDeskServiceState>,
}

/// The ID is said to be there and is not said (`MT-271`).
impl std::fmt::Debug for DeviceRemoteAccessSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceRemoteAccessSummary")
            .field("collected_at_ms", &self.collected_at_ms)
            .field("time_source", &self.time_source)
            .field("received_at_ms", &self.received_at_ms)
            .field("processes_status", &self.processes_status)
            .field("running_process_count", &self.running_process_count)
            .field("rustdesk_status", &self.rustdesk_status)
            .field("rustdesk_server_host", &self.rustdesk_server_host)
            .field("rustdesk_server_port", &self.rustdesk_server_port)
            .field("rustdesk_relay_host", &self.rustdesk_relay_host)
            .field("rustdesk_public_key", &self.rustdesk_public_key)
            .field("rustdesk_relay_verdict", &self.rustdesk_relay_verdict)
            .field("has_rustdesk_client_id", &self.rustdesk_client_id.is_some())
            .field("rustdesk_client_id_withheld", &self.rustdesk_client_id_withheld)
            .field("rustdesk_client_id_problem", &self.rustdesk_client_id_problem)
            .field("rustdesk_service_version", &self.rustdesk_service_version)
            .field("rustdesk_service_state", &self.rustdesk_service_state)
            .finish()
    }
}

/// Request body for `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/rustdesk/connect` (`MT-273`, `P4.1b`).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct RustDeskConnectRequest {
    /// Optional canonical RustDesk client ID currently shown to the operator (`6..=16` ASCII digits).
    /// When present, the server refuses with `409 rustdesk_id_changed` if the device's current ID differs (`MT-274`).
    #[serde(default)]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional = nullable))]
    pub expected_rustdesk_client_id: Option<String>,
}

/// The ID is said to be present or absent, never printed (`MT-271`, `MT-275`).
impl std::fmt::Debug for RustDeskConnectRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RustDeskConnectRequest")
            .field("has_expected_rustdesk_client_id", &self.expected_rustdesk_client_id.is_some())
            .finish()
    }
}

/// Response body for `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/rustdesk/connect` (`MT-273`, `P4.1b`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct RustDeskConnectResponse {
    /// Target device identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Canonical RustDesk client ID (`6..=16` ASCII digits, preserving leading zeros).
    pub rustdesk_client_id: String,
    /// Canonical RustDesk launch URI (`^rustdesk://[0-9]{6,16}$`).
    pub launch_uri: String,
    /// Timestamp recorded on the `device.rustdesk_launch_request` audit entry in milliseconds since Unix epoch.
    pub audit_recorded_ms: u64,
    /// Latest observed RustDesk local configuration status.
    pub rustdesk_status: RustDeskObservationStatus,
    /// Latest observed RustDesk Windows service state, or `null` when unreported.
    pub rustdesk_service_state: Option<RustDeskServiceState>,
    /// Flat deterministic relay trust verdict evaluated against the tenant's configured relay.
    pub rustdesk_relay_verdict: RustDeskRelayVerdictCode,
    /// Whether the latest remote-access observation is stale at `audit_recorded_ms`, independent of relay configuration.
    pub observation_stale: bool,
}

/// Neither the client ID nor the launch URI is printed in debug output (`MT-271`, `MT-275`).
impl std::fmt::Debug for RustDeskConnectResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RustDeskConnectResponse")
            .field("device_id", &self.device_id)
            .field("has_rustdesk_client_id", &!self.rustdesk_client_id.is_empty())
            .field("has_launch_uri", &!self.launch_uri.is_empty())
            .field("audit_recorded_ms", &self.audit_recorded_ms)
            .field("rustdesk_status", &self.rustdesk_status)
            .field("rustdesk_service_state", &self.rustdesk_service_state)
            .field("rustdesk_relay_verdict", &self.rustdesk_relay_verdict)
            .field("observation_stale", &self.observation_stale)
            .finish()
    }
}

/// One tenant in a `super_admin`'s list of all tenants (`GET /api/v1/tenants`, MT-44, MT-102, MT-277).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TenantSummary {
    /// The tenant's identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Its name.
    pub name: String,
    /// Whether it is archived (MT-7).
    pub archived: bool,
    /// Number of sites in this tenant.
    pub sites: u64,
    /// Number of non-revoked devices in this tenant.
    pub devices: u64,
    /// Whether this tenant requires signed scripts (`MT-166`, `MT-277`).
    pub signed_script_mode: bool,
}

/// The answer of `POST /api/v1/tenants/{tenant_id}/archive` (MT-97, MT-102).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct ArchivedTenant {
    /// The archived tenant (`archived: true`).
    pub tenant: TenantInfo,
    /// Enrollment tokens revoked by the archive.
    pub tokens_revoked: u64,
    /// Devices revoked by the archive.
    pub devices_revoked: u64,
    /// Unfinished jobs ended as `revoked` by the archive.
    pub jobs_revoked: u64,
}

/// One device in the cross-tenant fleet view (`GET /api/v1/fleet/devices`, MT-44, MT-102).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct FleetDeviceInfo {
    /// The device's tenant.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub tenant_id: Id,
    /// The tenant's name.
    pub tenant_name: String,
    /// The device's identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Its site.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub site_id: Id,
    /// Endpoint-reported hostname, or `null` (PR-66).
    pub hostname: Option<String>,
    /// The device's update ring (MT-3).
    pub ring: DeviceRing,
    /// Whether the device holds an active channel on the server's current presence epoch (MT-40).
    pub connected: bool,
    /// When the server last heard from the device, or `null`.
    pub last_seen_ms: Option<u64>,
    /// Whether the device is revoked.
    pub revoked: bool,
    /// When a confirmed `agent.uninstall_report` marked this device `agent_removed`, or `null` (`MT-141.3`).
    #[serde(default)]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional = nullable))]
    pub agent_removed_ms: Option<u64>,
}

// ---------------------------------------------------------------------------------------------------------
// Agent uninstall reporting and history API (MT-141, P2.6f)
// ---------------------------------------------------------------------------------------------------------

/// Who removed an agent in a confirmed uninstall record (`MT-139.3`, `MT-141.3`).
///
/// Endpoint-reported `name` and `sid` are untrusted display data, never markup (`AL-2`, `TM-26`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct UninstallActorInfo {
    /// Actor classification (`operator`, `windows_account`, `unix_user`, `system`, `unknown`).
    pub kind: UninstallRecordActorKind,
    /// Requesting operator identifier when `kind == "operator"`, or `null`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub operator_id: Option<Id>,
    /// Requesting operator display name (never email or credentials) when `kind == "operator"`, or `null`.
    pub operator_display_name: Option<String>,
    /// Untrusted endpoint account name when `kind` is `windows_account`, `unix_user`, or `system`, or `null`.
    pub name: Option<String>,
    /// Untrusted endpoint Windows SID when `kind` is `windows_account` or `system`, or `null`.
    pub sid: Option<String>,
}

/// One operator-initiated remote uninstall request (`MT-139.2`, `MT-141.1`, `MT-141.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceUninstallRequestInfo {
    /// Request identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Target device identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Operator who initiated the request with step-up.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub requested_by: Id,
    /// Requesting operator display name (never email), if known.
    pub requested_by_display_name: Option<String>,
    /// Current lifecycle state of this request.
    pub status: DeviceUninstallRequestStatus,
    /// When the request was created, in Unix milliseconds.
    pub requested_at_ms: u64,
    /// When `agent.uninstall` was first dispatched over the device channel, or `null` if not yet dispatched.
    pub dispatched_at_ms: Option<u64>,
    /// When the request reached a terminal status, or `null` while `pending`.
    pub resolved_at_ms: Option<u64>,
}

/// Optional body for `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/uninstall` (`MT-141.1`, `MT-283`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct UninstallDeviceRequest {
    /// Optional signed `ownrmm.v1.protection` (`kind = "remove_agent"`) envelope (`PF-23`, `PR-274`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, unknown> | undefined"))]
    pub statement: Option<Envelope>,
}

/// Request body for `PUT /api/v1/tenants/{tenant_id}/protection-exceptions` (`MT-285` item 1, `PF-13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct ProtectionExceptionsRequest {
    /// Signed `ownrmm.v1.protection` (`kind = "tenant"`) envelope (`PF-13`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, unknown>"))]
    pub exceptions_list: Envelope,
}

/// Response of `PUT /api/v1/tenants/{tenant_id}/protection-exceptions` (`MT-285` item 1). Contains metadata only,
/// never setting values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct ProtectionExceptionsResponse {
    /// Signer timestamp from the stored exceptions list (ms).
    pub signed_ms: u64,
    /// Expiration timestamp from the stored exceptions list (ms).
    pub expires_ms: u64,
    /// Short 16-hex identifier of the signing operator key.
    pub key_id: String,
    /// Number of exceptions in the list.
    pub exception_count: u32,
}

/// Request body for `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/policy-statement` (`MT-285` item 2, `PF-14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct PolicyStatementRequest {
    /// Exact lowercase hex SHA-256 of the device's compiled effective policy this statement covers.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub policy_sha256: Sha256Hex,
    /// Signed `ownrmm.v1.protection` (`kind = "pc"`) envelope (`PF-14`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, unknown>"))]
    pub statement: Envelope,
}

/// Response of `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/policy-statement` (`MT-285` item 2). Contains
/// metadata only, never setting values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PolicyStatementResponse {
    /// Statement identifier from the stored `kind = "pc"` envelope.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub statement_id: Id,
    /// Short 16-hex identifier of the signing operator key.
    pub key_id: String,
    /// Exact lowercase hex SHA-256 of the compiled policy it is bound to.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub policy_sha256: Sha256Hex,
    /// Signer timestamp (ms).
    pub signed_ms: u64,
    /// Expiration timestamp (ms).
    pub expires_ms: u64,
    /// Number of exceptions in the statement.
    pub exception_count: u32,
}

/// One exception item on the tenant's stored protection exceptions list annotated with usage status
/// (`MT-286` item 2, `PF-17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TenantExceptionItemStatus {
    /// The exception item (family, setting, value, optional `until_ms`).
    pub item: Exception,
    /// `true` iff at least one active device, refusing device, or assigned target baseline currently needs this item.
    pub needed: bool,
    /// `true` iff `item.until_ms` is present and `<= now_ms`.
    pub expired: bool,
}

/// Status of the tenant's currently stored protection exceptions list (`MT-286` item 2, `PF-13`, `PF-17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TenantExceptionsStatus {
    /// Signer timestamp from the stored exceptions list (ms).
    pub signed_ms: u64,
    /// Expiration timestamp from the stored exceptions list (ms).
    pub expires_ms: u64,
    /// Short 16-hex identifier of the signing operator key.
    pub key_id: String,
    /// Display name of the signing key from the current stored key list, or `null` if removed.
    pub signer: Option<String>,
    /// `true` iff `key_id` is currently active on the tenant's non-expired `signing_key_list` and verifies the list
    /// (`PF-13` item 3).
    pub signer_key_active: bool,
    /// `true` iff `expires_ms <= now_ms` (`PF-13` item 4).
    pub expired: bool,
    /// `true` iff `!expired` and `expires_ms - now_ms <= 30 days` (`PF-13` item 4, `Q-155`).
    pub expiring_soon: bool,
    /// Every item on the stored list in canonical order, annotated with `needed` and `expired` (`PF-17`).
    pub items: Vec<TenantExceptionItemStatus>,
    /// Count of items on the stored list with `needed == false` (`PF-17`).
    pub unneeded_count: u32,
    /// Raw canonical envelope JSON text as stored on the server (`SI-118`).
    pub envelope: String,
}

/// Active device currently refusing its compiled policy with `below_floor` (`MT-286` item 2, `PF-3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct ProtectionRefusingDevice {
    /// Device identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Last reported hostname (`null` before first `hello`).
    pub hostname: Option<String>,
    /// Lowercase hex SHA-256 of the device's current compiled policy, if any (for per-PC `PF-14` statements).
    pub policy_sha256: Option<String>,
    /// Lowercase hex SHA-256 of the policy hash the device actually refused, if any.
    pub refused_policy_sha256: Option<String>,
    /// Whether this device currently reports `protection` enforced (`PF-22`).
    pub enforces_protection: bool,
    /// Weakened setting names reported by the device (at most 32 names, zero values; `PF-3`).
    pub refused_settings: Vec<String>,
    /// Total count of weakened settings reported (`0` when refused before setting diff).
    pub refused_count: u32,
    /// Short refusal check name if refused before setting diff (`PR-273`).
    pub refused_check: Option<String>,
    /// Optional clock or member detail (zero values; `PR-273`).
    pub refused_detail: Option<String>,
    /// Whether a per-PC `kind = "pc"` statement is currently attached for `policy_sha256`.
    pub has_matching_statement: bool,
}

/// Active device currently enforcing settings raised above its stored policy (`MT-286` item 2, `PF-5`, `PF-16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct ProtectionRaisedDevice {
    /// Device identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Last reported hostname (`null` before first `hello`).
    pub hostname: Option<String>,
    /// Defender setting names currently raised to the floor (at most 32 names, zero values).
    pub policy_raised_settings: Vec<String>,
    /// Windows Update setting names currently raised to the floor (at most 32 names, zero values).
    pub patch_raised_settings: Vec<String>,
}

/// Active device whose initial compiled policy is withheld by the honest server awaiting a signature
/// (`MT-286` item 2, `MT-287` item 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct ProtectionAwaitingDevice {
    /// Device identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Last reported hostname (`null` before first `hello`).
    pub hostname: Option<String>,
    /// Lowercase hex SHA-256 of the compiled policy awaiting a signature.
    pub policy_sha256: String,
    /// Whether this device currently reports `protection` enforced (`PF-22`).
    pub enforces_protection: bool,
    /// Setting names below `Floor::start` not covered by active exceptions (at most 32 names, zero values).
    pub missing_settings: Vec<String>,
    /// Total count of uncovered settings below `Floor::start`.
    pub missing_count: u32,
}

/// Response of `GET /api/v1/tenants/{tenant_id}/protection-exceptions` (`MT-286`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TenantProtectionStatus {
    /// Whether the tenant is in signed-script mode.
    pub signed_script_mode: bool,
    /// Total count of active (non-revoked, non-removed) devices in the tenant.
    pub active_device_count: u32,
    /// Active devices reporting `Containment::Contained` with `protection` enforced (`PF-22`).
    pub protection_enforced_count: u32,
    /// Stored tenant exceptions list status, or `null` if none is stored.
    pub exceptions_list: Option<TenantExceptionsStatus>,
    /// Active devices currently refusing their policy with `below_floor`, capped at 500.
    pub refusing_devices: Vec<ProtectionRefusingDevice>,
    /// Total count of active devices refusing with `below_floor`.
    pub refusing_device_count: u32,
    /// Active devices currently enforcing raised settings, capped at 500.
    pub raised_devices: Vec<ProtectionRaisedDevice>,
    /// Total count of active devices enforcing raised settings.
    pub raised_device_count: u32,
    /// Active devices whose initial compiled policy is withheld awaiting a signature, capped at 500.
    pub awaiting_signature_devices: Vec<ProtectionAwaitingDevice>,
    /// Total count of active devices awaiting a signature.
    pub awaiting_signature_device_count: u32,
}

/// One active device that would have uncovered weakened settings under a previewed policy change (`MT-287` item 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct ProtectionWeakenedDevice {
    /// Device identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Last reported hostname (`null` before first `hello`).
    pub hostname: Option<String>,
    /// Whether this device currently reports `protection` enforced (`PF-22`).
    pub enforces_protection: bool,
    /// Canonical `<family>.<setting>` names needing a signature (at most 32 names, zero values).
    pub weakened_settings: Vec<String>,
    /// Total count of uncovered weakened settings on this device.
    pub weakened_count: u32,
}

/// Protection-floor analysis attached to `PolicyPreviewResponse` and `UpdateDecisionPreviewResponse`
/// (`MT-287` item 1, `PF-1`–`PF-4`, `PF-10`–`PF-15`, `PF-22`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PolicyProtectionPreview {
    /// Whether the tenant is in signed-script mode.
    pub signed_script_mode: bool,
    /// Whether the tenant currently holds a valid, unexpired `protection_exceptions` list signed by an active key.
    pub exceptions_list_valid: bool,
    /// `true` iff `signed_script_mode` is on and at least one device or target baseline weakens relative to `before`
    /// without being covered by the active valid tenant exceptions list (always `false` on strengthening-only changes).
    pub needs_signature: bool,
    /// `true` iff `signed_script_mode` is on, at least one setting weakened relative to `before`, and every weakened
    /// setting is already covered by the active valid tenant exceptions list (`needs_signature == false`).
    pub covered_by_tenant_exceptions: bool,
    /// Active devices with at least one uncovered weakened setting needing a signature (`0` when covered).
    pub weakened_device_count: u64,
    /// Subset of `weakened_device_count` currently reporting `protection` enforced (`PF-22`).
    pub protected_weakened_device_count: u64,
    /// Bounded sample of affected devices needing a signature, ordered by `device_id ASC`.
    pub affected_devices: Vec<ProtectionWeakenedDevice>,
    /// `true` when more devices needed a signature than `policy_preview_sample_devices_max`.
    pub affected_devices_truncated: bool,
    /// Deduplicated minimum set of `Exception` items not yet covered by the active valid tenant exceptions list.
    pub required_exceptions: Vec<Exception>,
    /// `true` when more required exceptions existed than `EXCEPTION_ITEMS` (1,024).
    pub required_exceptions_truncated: bool,
    /// Setting names with unknown/unclassified candidate values (`PF-4` item 1) that no exception can cover (<= 32).
    pub unsignable_settings: Vec<String>,
}

/// Request body for `POST /api/v1/tenants/{tenant_id}/protection-exceptions/signing-requests` (`MT-288` item 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct PrepareProtectionExceptionsRequest {
    /// Full desired tenant exceptions list (0..=1,024 valid items).
    pub exceptions: Vec<Exception>,
}

/// Request body for `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/policy-statement/signing-requests`
/// (`MT-288` item 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct PreparePolicyStatementRequest {
    /// Exact lowercase hex SHA-256 of the device's compiled policy.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub policy_sha256: Sha256Hex,
    /// One or more exceptions (1..=1,024 valid items).
    pub exceptions: Vec<Exception>,
    /// Statement lifetime in days (`1..=30`, default `7`).
    #[serde(default)]
    pub expires_in_days: Option<u32>,
}

/// Request body for `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/uninstall/signing-requests`
/// (`MT-288` item 2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct PrepareRemoveAgentRequest {
    /// Statement lifetime in days (`1..=30`, default `7`).
    #[serde(default)]
    pub expires_in_days: Option<u32>,
}

/// Response of `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/uninstall` (`MT-141.1`, `PR-182.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceUninstallRequestResponse {
    /// The persisted pending uninstall request.
    pub request: DeviceUninstallRequestInfo,
    /// `true` when an identical pending request already existed for this device (no duplicate audit entry).
    pub already_pending: bool,
    /// `true` when an `agent.uninstall` frame was queued onto the live device channel immediately.
    pub dispatched: bool,
    /// Whether the device held a live channel on this server when the request completed.
    pub device_connected: bool,
    /// Whether the live channel negotiated `uninstall.v1` (`null` if disconnected or pre-`hello`).
    pub agent_supports_uninstall: Option<bool>,
}

/// One immutable confirmed agent removal record (`MT-139.3`, `MT-141.2`, `MT-141.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceUninstallRecord {
    /// Server-generated history record identifier (`MT-12`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Agent-supplied `report_id` from `agent.uninstall_report` (`PR-184`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub report_id: Id,
    /// Device's site at confirmation time.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub site_id: Id,
    /// Device identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Device hostname snapshot at confirmation time (untrusted display data), or `null`.
    pub device_hostname: Option<String>,
    /// Agent version snapshot at confirmation time (untrusted display data), or `null`.
    pub agent_version: Option<String>,
    /// Whether removal was local or operator-initiated.
    pub source: UninstallSource,
    /// Uninstaller mechanism reported by the endpoint.
    pub mechanism: UninstallMechanism,
    /// Who removed the agent (server operator for remote, endpoint account or `unknown` for local).
    pub actor: UninstallActorInfo,
    /// Correlated remote uninstall request identifier when `source == "remote_operator"`, or `null`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub uninstall_request_id: Option<Id>,
    /// Endpoint collection timestamp in Unix milliseconds (`PR-184`).
    pub reported_at_ms: u64,
    /// Source of `reported_at_ms` (`server_estimate` or `device_wall_clock`).
    pub time_source: InventoryTimeSource,
    /// Server confirmation timestamp in Unix milliseconds (`PR-185`).
    pub confirmed_at_ms: u64,
}

/// Paginated list of confirmed uninstall records (`GET /api/v1/tenants/{tenant_id}/uninstall-history`, `MT-141.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceUninstallHistoryResponse {
    /// Confirmed uninstall records ordered by `(confirmed_at DESC, id DESC)`.
    pub items: Vec<DeviceUninstallRecord>,
    /// Composite `<confirmed_ms>:<id>` cursor for the next page, or `null` on the last page.
    pub next_cursor: Option<String>,
}

// ---------------------------------------------------------------------------------------------------------
// Inventory API (MT-107, P1.6a)
// ---------------------------------------------------------------------------------------------------------

/// One stored inventory section with its source and receipt timestamps (`GET .../inventory`, MT-107).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct InventorySectionSnapshot<T> {
    /// Monotonic per-device, per-section generation.
    pub generation: u64,
    /// Domain-separated SHA-256 of the canonical section bytes (IN-6).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub section_sha256: Sha256Hex,
    /// Endpoint collection time in Unix milliseconds (IN-10).
    pub collected_at_ms: u64,
    /// Whether `collected_at_ms` came from the PR-53 server estimate or the device's wall clock (IN-10).
    pub time_source: InventoryTimeSource,
    /// Server receipt time in Unix milliseconds (IN-10).
    pub received_at_ms: u64,
    /// The section's typed inventory payload.
    pub data: T,
}

/// Complete latest inventory for one device (`GET /api/v1/tenants/{tenant_id}/devices/{device_id}/inventory`,
/// MT-107). Each section is `null` until that device has reported it; offline devices keep their last
/// observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceInventory {
    /// The device's identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Its site.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub site_id: Id,
    /// Whether the device holds an active channel on the server's current presence epoch (MT-40).
    pub connected: bool,
    /// When the server last heard from the device, or `null`.
    pub last_seen_ms: Option<u64>,
    /// Latest `hardware` section, or `null`.
    pub hardware: Option<InventorySectionSnapshot<HardwareInventory>>,
    /// Latest `os` section, or `null`.
    pub os: Option<InventorySectionSnapshot<OsInventory>>,
    /// Latest `network` section, or `null`.
    pub network: Option<InventorySectionSnapshot<NetworkInventory>>,
    /// Latest `software` section, or `null`.
    pub software: Option<InventorySectionSnapshot<SoftwareInventory>>,
    /// Latest `services` section, or `null`.
    pub services: Option<InventorySectionSnapshot<ServicesInventory>>,
    /// Latest `accounts` section, or `null`.
    pub accounts: Option<InventorySectionSnapshot<AccountsInventory>>,
    /// Latest `readiness` section, or `null`.
    pub readiness: Option<InventorySectionSnapshot<ReadinessInventory>>,
}

/// Tagged snapshot of any single inventory section (`GET .../devices/{device_id}/inventory/{section}`, MT-107).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct InventorySnapshot {
    /// Monotonic per-device, per-section generation.
    pub generation: u64,
    /// Domain-separated SHA-256 of the canonical section bytes (IN-6).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub section_sha256: Sha256Hex,
    /// Endpoint collection time in Unix milliseconds (IN-10).
    pub collected_at_ms: u64,
    /// Source clock classification (IN-10).
    pub time_source: InventoryTimeSource,
    /// Server receipt time in Unix milliseconds (IN-10).
    pub received_at_ms: u64,
    /// Tagged section payload.
    pub payload: InventorySectionData,
}

/// Response of `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/inventory/{section}` (MT-107).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceInventorySection {
    /// The device's identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Which section was requested.
    pub section: InventorySection,
    /// Latest stored snapshot for this section, or `null` if never reported.
    pub snapshot: Option<InventorySnapshot>,
}

/// One historical change entry (`GET .../devices/{device_id}/inventory/{section}/history`, MT-107).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct InventoryHistoryEntry {
    /// Opaque history entry identifier (also the pagination cursor).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Which section changed.
    pub section: InventorySection,
    /// Generation at which this change was recorded.
    pub generation: u64,
    /// Domain-separated SHA-256 of the canonical section bytes (IN-6).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub section_sha256: Sha256Hex,
    /// Endpoint collection time in Unix milliseconds (IN-10).
    pub collected_at_ms: u64,
    /// Source clock classification (IN-10).
    pub time_source: InventoryTimeSource,
    /// Server receipt time in Unix milliseconds (IN-10).
    pub received_at_ms: u64,
    /// Tagged section payload recorded at this revision.
    pub payload: InventorySectionData,
}

/// One hit in `GET /api/v1/tenants/{tenant_id}/inventory/software` (MT-107, P1.6b, P1.8c).
///
/// Endpoint-supplied text (`hostname`, `package.*`) is untrusted display data, never markup (PR-66, TM-26).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct SoftwareSearchHit {
    /// Opaque row identifier (used as pagination cursor `after`, never endpoint text, IN-13).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// The device that reported this package.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Endpoint-reported hostname, or `null`.
    pub hostname: Option<String>,
    /// The device's site.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub site_id: Id,
    /// The site's name.
    pub site_name: String,
    /// Whether the device is currently connected (MT-40).
    pub connected: bool,
    /// The matched installed software package.
    pub package: SoftwarePackage,
    /// Endpoint collection time of the `software` section in Unix milliseconds (IN-10).
    pub collected_at_ms: u64,
    /// Source clock classification (IN-10).
    pub time_source: InventoryTimeSource,
    /// Server receipt time of the `software` section in Unix milliseconds (IN-10).
    pub received_at_ms: u64,
}

// ---------------------------------------------------------------------------------------------------------
// Script library and jobs API (MT-70, MT-71, MT-88, MT-99, PR-70 to PR-90, PR-135, PR-144, PR-150, PR-155,
// PR-158; P1.4d)
// ---------------------------------------------------------------------------------------------------------

/// Which script library a script or version belongs to (MT-70, MT-99).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ScriptLibrary {
    /// Platform-wide global library managed by `super_admin`.
    Global,
    /// One tenant's own script library.
    Tenant,
}

/// The declared value type of a library script parameter (MT-70, PR-135, PR-144).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ParameterType {
    /// UTF-8 text bounded by PR-71's 4,096-byte value limit and optional `max_len`.
    String,
    /// Base-10 signed 64-bit integer optionally bounded by `[min, max]`.
    Integer,
    /// Exact `"true"` or `"false"`.
    Boolean,
    /// One value from a closed `choices` list.
    Choice,
}

/// One typed parameter declared on a library script version (MT-70, PR-71, PR-135, PR-144, PR-150).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct ScriptParameter {
    /// Environment variable name (PR-71; never a PR-150 reserved name).
    pub name: String,
    /// Declared value type.
    #[serde(rename = "type")]
    pub kind: ParameterType,
    /// Human-readable description (0..=256 UTF-8 bytes, no NUL).
    #[serde(default)]
    pub description: String,
    /// Whether callers must supply a value (or a non-secret `default` must exist).
    pub required: bool,
    /// Whether values are secret (`PR-144`, `TM-50`: sealed at rest, audited by name only).
    /// Secret parameters may not declare a `default`.
    pub secret: bool,
    /// Optional default value (forbidden when `secret` is `true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    /// Inclusive lower bound for `integer` parameters (forbidden for other types).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<i64>,
    /// Inclusive upper bound for `integer` parameters (forbidden for other types; `min <= max`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<i64>,
    /// Maximum UTF-8 byte length for `string` parameters (`1..=4096`, forbidden for other types).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_len: Option<u32>,
    /// Allowed values for `choice` parameters (`1..=64` distinct values, forbidden for other types).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub choices: Option<Vec<String>>,
}

impl ScriptParameter {
    /// Validates a single parameter definition on save (`PR-71`, `PR-144`, `PR-150`).
    ///
    /// # Errors
    ///
    /// A static reason when the parameter name, bounds, choices or default violate the contract.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !is_valid_env_name(&self.name) {
            return Err("invalid parameter name");
        }
        if is_reserved_env_name(&self.name) {
            return Err("reserved parameter name");
        }
        if self.description.len() > 256 || self.description.contains('\0') {
            return Err("invalid parameter description");
        }
        if self.secret && self.default.is_some() {
            return Err("secret parameters may not declare a default value");
        }
        match self.kind {
            ParameterType::String => {
                if self.min.is_some() || self.max.is_some() || self.choices.is_some() {
                    return Err("string parameter carries unsupported bounds");
                }
                if let Some(max_len) = self.max_len
                    && !(1..=4096).contains(&max_len)
                {
                    return Err("string parameter max_len out of range");
                }
            }
            ParameterType::Integer => {
                if self.max_len.is_some() || self.choices.is_some() {
                    return Err("integer parameter carries unsupported bounds");
                }
                if let (Some(min), Some(max)) = (self.min, self.max)
                    && min > max
                {
                    return Err("integer parameter min exceeds max");
                }
            }
            ParameterType::Boolean => {
                if self.min.is_some() || self.max.is_some() || self.max_len.is_some() || self.choices.is_some() {
                    return Err("boolean parameter carries unsupported bounds");
                }
            }
            ParameterType::Choice => {
                if self.min.is_some() || self.max.is_some() || self.max_len.is_some() {
                    return Err("choice parameter carries unsupported bounds");
                }
                let Some(choices) = self.choices.as_ref() else {
                    return Err("choice parameter requires choices");
                };
                if choices.is_empty() || choices.len() > 64 {
                    return Err("choice parameter must declare 1 to 64 choices");
                }
                let mut seen = BTreeSet::new();
                for choice in choices {
                    if choice.len() > 4096 || choice.contains('\0') {
                        return Err("choice value exceeds 4,096 bytes or holds NUL");
                    }
                    if !seen.insert(choice.as_str()) {
                        return Err("choice parameter repeats a choice");
                    }
                }
            }
        }
        if let Some(default) = self.default.as_deref() {
            self.validate_value(default)?;
        }
        Ok(())
    }

    /// Validates one candidate parameter value against this parameter's declared type and bounds.
    ///
    /// # Errors
    ///
    /// A static reason when the value breaks PR-71 limits or this parameter's type or range.
    pub fn validate_value(&self, value: &str) -> Result<(), &'static str> {
        if value.len() > 4096 || value.contains('\0') {
            return Err("parameter value exceeds 4,096 bytes or holds NUL");
        }
        match self.kind {
            ParameterType::String => {
                if let Some(max_len) = self.max_len
                    && value.len() > usize::try_from(max_len).unwrap_or(usize::MAX)
                {
                    return Err("string parameter exceeds max_len");
                }
            }
            ParameterType::Integer => {
                let parsed: i64 = value.parse().map_err(|_| "integer parameter is not a valid integer")?;
                if let Some(min) = self.min
                    && parsed < min
                {
                    return Err("integer parameter is below min");
                }
                if let Some(max) = self.max
                    && parsed > max
                {
                    return Err("integer parameter exceeds max");
                }
            }
            ParameterType::Boolean => {
                if !matches!(value, "true" | "false") {
                    return Err("boolean parameter must be true or false");
                }
            }
            ParameterType::Choice => {
                let Some(choices) = self.choices.as_ref() else {
                    return Err("choice parameter has no choices");
                };
                if !choices.iter().any(|choice| choice == value) {
                    return Err("choice parameter value is not an allowed choice");
                }
            }
        }
        Ok(())
    }
}

/// Validates a script version's target operating systems against its interpreter (`PR-71`, `PR-135`, `PR-138`).
///
/// # Errors
///
/// A static reason when `os_families` is empty, repeats an operating system, or names one incompatible with
/// `interpreter`.
pub fn validate_script_os_families(interpreter: Interpreter, os_families: &[OsFamily]) -> Result<(), &'static str> {
    if os_families.is_empty() {
        return Err("os_families must not be empty");
    }
    let mut seen = Vec::with_capacity(os_families.len());
    for &os in os_families {
        if seen.contains(&os) {
            return Err("os_families repeats an operating system");
        }
        if !interpreter_supports_os(interpreter, os) {
            return Err("interpreter is not supported on one of os_families");
        }
        seen.push(os);
    }
    Ok(())
}

/// Validates a script version's declared parameters on save (`PR-71`, `PR-135`, `PR-144`, `PR-150`).
///
/// # Errors
///
/// A static reason when parameter count, names, reserved names, collisions or bounds fail validation.
pub fn validate_script_parameters(
    parameters: &[ScriptParameter],
    os_families: &[OsFamily],
) -> Result<(), &'static str> {
    if parameters.len() > SCRIPT_PARAMETERS_MAX {
        return Err("too many script parameters");
    }
    let mut exact = BTreeSet::new();
    for param in parameters {
        param.validate()?;
        if !exact.insert(param.name.as_str()) {
            return Err("duplicate parameter name");
        }
    }
    if os_families.contains(&OsFamily::Windows)
        && has_case_insensitive_env_collision(parameters.iter().map(|p| p.name.as_str()))
    {
        return Err("parameter names collide case-insensitively on Windows");
    }
    Ok(())
}

/// Resolved environment split between public parameters and secret parameters (`PR-144`, `TM-50`).
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedParameters {
    /// Non-secret environment variables (`jobs.env`, recorded in the audit log).
    pub public_env: BTreeMap<String, String>,
    /// Secret environment variables (sealed into `jobs.secret_env_sealed`, audited by name only).
    pub secret_values: BTreeMap<String, String>,
    /// Sorted names of `secret_values` (`jobs.secret_env`).
    pub secret_env: Vec<String>,
}

impl fmt::Debug for ResolvedParameters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedParameters")
            .field("public_env_keys", &self.public_env.keys().collect::<Vec<_>>())
            .field("secret_env", &self.secret_env)
            .finish()
    }
}

/// Validates operator-supplied parameter values against a library script version's declared parameters and
/// splits them into public and secret maps (`MT-70`, `PR-71`, `PR-135`, `PR-144`, `PR-150`).
///
/// # Errors
///
/// A static reason when any undeclared, reserved, colliding, missing-required or out-of-range parameter is
/// encountered.
pub fn resolve_library_parameters(
    declared: &[ScriptParameter],
    supplied: &BTreeMap<String, String>,
    target_includes_windows: bool,
) -> Result<ResolvedParameters, &'static str> {
    if declared.len() > SCRIPT_PARAMETERS_MAX || supplied.len() > SCRIPT_PARAMETERS_MAX {
        return Err("too many script parameters");
    }
    let declared_map: BTreeMap<&str, &ScriptParameter> = declared.iter().map(|p| (p.name.as_str(), p)).collect();
    if declared_map.len() != declared.len() {
        return Err("duplicate declared parameter");
    }
    for name in supplied.keys() {
        if !is_valid_env_name(name) {
            return Err("invalid parameter name");
        }
        if is_reserved_env_name(name) {
            return Err("reserved parameter name");
        }
        if !declared_map.contains_key(name.as_str()) {
            return Err("undeclared parameter supplied");
        }
    }

    let mut public_env = BTreeMap::new();
    let mut secret_values = BTreeMap::new();
    for param in declared {
        if !is_valid_env_name(&param.name) || is_reserved_env_name(&param.name) {
            return Err("reserved or invalid declared parameter name");
        }
        let chosen = match supplied.get(&param.name) {
            Some(value) => Some(value.as_str()),
            None => param.default.as_deref(),
        };
        let Some(value) = chosen else {
            if param.required {
                return Err("missing required parameter");
            }
            continue;
        };
        param.validate_value(value)?;
        if param.secret {
            secret_values.insert(param.name.clone(), value.to_owned());
        } else {
            public_env.insert(param.name.clone(), value.to_owned());
        }
    }
    if target_includes_windows
        && has_case_insensitive_env_collision(public_env.keys().chain(secret_values.keys()).map(String::as_str))
    {
        return Err("environment names collide case-insensitively on Windows");
    }
    let secret_env: Vec<String> = secret_values.keys().cloned().collect();
    Ok(ResolvedParameters { public_env, secret_values, secret_env })
}

/// What `POST /api/v1/tenants/{tenant_id}/scripts` (and `POST /api/v1/global-scripts`) takes (MT-70, PR-71).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct CreateScriptRequest {
    /// Script name: 1 to 128 UTF-8 bytes, trimmed, no control characters.
    pub name: String,
    /// Script description: 0 to 2,048 UTF-8 bytes, no NUL.
    pub description: String,
    /// Interpreter that runs version 1.
    pub interpreter: Interpreter,
    /// Script text: at most 262,144 UTF-8 bytes, no NUL.
    pub body: String,
    /// Declared typed parameters (at most 64; none reserved by PR-150).
    pub parameters: Vec<ScriptParameter>,
    /// Allowed operating-system families (non-empty, compatible with `interpreter`).
    pub os_families: Vec<OsFamily>,
    /// Default timeout in seconds (1..=86,400).
    pub timeout_s: u32,
    /// Default output cap in bytes (0..=262,144).
    pub output_cap_bytes: u32,
}

impl fmt::Debug for CreateScriptRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateScriptRequest")
            .field("name", &self.name)
            .field("interpreter", &self.interpreter)
            .field("body_bytes", &self.body.len())
            .field("parameters", &self.parameters.len())
            .field("os_families", &self.os_families)
            .field("timeout_s", &self.timeout_s)
            .field("output_cap_bytes", &self.output_cap_bytes)
            .finish()
    }
}

/// What `POST /api/v1/tenants/{tenant_id}/scripts/{script_id}/versions` takes (MT-70).
/// Every new version starts unapproved for technicians.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct CreateScriptVersionRequest {
    /// Interpreter that runs this version.
    pub interpreter: Interpreter,
    /// Script text: at most 262,144 UTF-8 bytes, no NUL.
    pub body: String,
    /// Declared typed parameters (at most 64; none reserved by PR-150).
    pub parameters: Vec<ScriptParameter>,
    /// Allowed operating-system families (non-empty, compatible with `interpreter`).
    pub os_families: Vec<OsFamily>,
    /// Default timeout in seconds (1..=86,400).
    pub timeout_s: u32,
    /// Default output cap in bytes (0..=262,144).
    pub output_cap_bytes: u32,
}

impl fmt::Debug for CreateScriptVersionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateScriptVersionRequest")
            .field("interpreter", &self.interpreter)
            .field("body_bytes", &self.body.len())
            .field("parameters", &self.parameters.len())
            .field("os_families", &self.os_families)
            .field("timeout_s", &self.timeout_s)
            .field("output_cap_bytes", &self.output_cap_bytes)
            .finish()
    }
}

/// What `PUT .../versions/{version_id}/approval` takes (MT-70, MT-99).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct SetScriptApprovalRequest {
    /// Whether technicians may read and run this script version.
    pub approved_for_technicians: bool,
}

/// Metadata of one script in a library (`GET .../scripts`, MT-70).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct ScriptInfo {
    /// The script's identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Which library holds this script.
    pub library: ScriptLibrary,
    /// Unique name within its library.
    pub name: String,
    /// Description.
    pub description: String,
    /// Author operator.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub created_by: Id,
    /// Creation time in Unix milliseconds.
    pub created_ms: u64,
    /// When archived, or `null` if active.
    pub archived_ms: Option<u64>,
}

/// One immutable version of a script (`GET .../versions/{version_id}`, MT-70).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct ScriptVersionInfo {
    /// Version identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Parent script identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub script_id: Id,
    /// Which library holds this version.
    pub library: ScriptLibrary,
    /// Monotonic version number starting at 1.
    pub version: u32,
    /// Interpreter.
    pub interpreter: Interpreter,
    /// Script body text.
    pub body: String,
    /// Lowercase hex SHA-256 of `body`.
    pub body_sha256: String,
    /// Declared typed parameters.
    pub parameters: Vec<ScriptParameter>,
    /// Allowed operating-system families.
    pub os_families: Vec<OsFamily>,
    /// Default timeout in seconds.
    pub timeout_s: u32,
    /// Default output cap in bytes.
    pub output_cap_bytes: u32,
    /// Whether technicians may read and run this version.
    pub approved_for_technicians: bool,
    /// Operator who approved this version, or `null`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub approved_by: Option<Id>,
    /// Approval time in Unix milliseconds, or `null`.
    pub approved_ms: Option<u64>,
    /// Author operator.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub created_by: Id,
    /// Creation time in Unix milliseconds.
    pub created_ms: u64,
}

impl fmt::Debug for ScriptVersionInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptVersionInfo")
            .field("id", &self.id)
            .field("script_id", &self.script_id)
            .field("library", &self.library)
            .field("version", &self.version)
            .field("interpreter", &self.interpreter)
            .field("body_bytes", &self.body.len())
            .field("body_sha256", &self.body_sha256)
            .field("approved_for_technicians", &self.approved_for_technicians)
            .finish_non_exhaustive()
    }
}

/// Response of `POST .../scripts` (`201 Created`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct CreatedScript {
    /// The newly created script header.
    pub script: ScriptInfo,
    /// Its initial unapproved version 1.
    pub version: ScriptVersionInfo,
}

/// Every job state kept by the server (PR-77, PR-139, PR-155), including `granted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    /// Waiting for its device.
    Queued,
    /// Offered to its device and not yet acknowledged.
    Sent,
    /// Accepted into the agent's journal with no start grant recorded.
    Acknowledged,
    /// Single-use start grant durably recorded on the server (PR-153, PR-155).
    Granted,
    /// The agent reported the process started or sent output.
    Running,
    /// The process exited.
    Finished,
    /// The process ran past `timeout_s`.
    TimedOut,
    /// Cancelled before start or ended by cancellation.
    Cancelled,
    /// The interpreter could not be started.
    FailedToStart,
    /// Interrupted while running or refused after an already-spent grant.
    Interrupted,
    /// Expired without starting.
    Expired,
    /// Refused by the agent as unsupported or invalid.
    Refused,
    /// Lost due to journal change, unknown reminder, 30-day timeout, or restore quarantine.
    Lost,
    /// Ended because the device was revoked or the tenant archived.
    Revoked,
}

/// What `POST /api/v1/tenants/{tenant_id}/jobs` takes: run a pinned version from the tenant or global
/// library on one or more devices of this tenant (`PR-158`, `MT-70`, `MT-99`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct RunLibraryScriptRequest {
    /// Client-generated idempotency key (UUID, `PR-16`, `PR-158`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub request_id: Id,
    /// Whether `script_version_id` names a version in this tenant's library or the global library.
    pub library: ScriptLibrary,
    /// Pinned script version identifier (MT-99).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub script_version_id: Id,
    /// Distinct active target device identifiers in this tenant (`1..=100`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Array<string>"))]
    pub device_ids: Vec<Id>,
    /// Parameter values keyed by declared parameter name (public and secret alike; split by the version's
    /// parameter declarations so secrets are sealed and audited by name only, PR-144 / TM-50).
    pub parameters: BTreeMap<String, String>,
    /// Optional timeout override in seconds (`1..=86,400`), or `null` to use the version's default.
    #[serde(deserialize_with = "present")]
    pub timeout_s: Option<u32>,
    /// Optional output cap override in bytes (`0..=262,144`), or `null` to use the version's default.
    #[serde(deserialize_with = "present")]
    pub output_cap_bytes: Option<u32>,
    /// How long the queued jobs stay eligible in seconds (`60..=2,592,000`), or `null` for 24 hours.
    #[serde(deserialize_with = "present")]
    pub expires_in_s: Option<u64>,
}

impl fmt::Debug for RunLibraryScriptRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Parameter values may be secret: show keys only (PR-144, TM-50).
        f.debug_struct("RunLibraryScriptRequest")
            .field("request_id", &self.request_id)
            .field("library", &self.library)
            .field("script_version_id", &self.script_version_id)
            .field("device_ids", &self.device_ids.len())
            .field("parameter_names", &self.parameters.keys().collect::<Vec<_>>())
            .field("timeout_s", &self.timeout_s)
            .field("output_cap_bytes", &self.output_cap_bytes)
            .field("expires_in_s", &self.expires_in_s)
            .finish()
    }
}

/// What `POST /api/v1/tenants/{tenant_id}/jobs/ad-hoc` takes: run an ad-hoc script on one or more devices of
/// this tenant (`Action::RunAdHocScript`, step-up always, `D-14`, `PR-144`, `PR-158`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct RunAdHocScriptRequest {
    /// Client-generated idempotency key (UUID, `PR-16`, `PR-158`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub request_id: Id,
    /// Distinct active target device identifiers in this tenant (`1..=100`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Array<string>"))]
    pub device_ids: Vec<Id>,
    /// Interpreter.
    pub interpreter: Interpreter,
    /// Script body: at most 262,144 UTF-8 bytes, no NUL.
    pub body: String,
    /// Positional arguments (must be empty for `powershell` and `cmd` on Windows, PR-135).
    pub args: Vec<String>,
    /// Environment variables (public and secret together; none may use a PR-150 reserved name).
    pub env: BTreeMap<String, String>,
    /// Names in `env` whose values are secret (`PR-144`, `TM-50`: sealed at rest, audited by name only).
    pub secret_env: Vec<String>,
    /// Optional standard input encoded as unpadded base64url (at most 65,536 decoded bytes, PR-71), or `null`.
    #[serde(deserialize_with = "present")]
    pub stdin: Option<String>,
    /// Timeout in seconds (`1..=86,400`).
    pub timeout_s: u32,
    /// Output cap in bytes (`0..=262,144`).
    pub output_cap_bytes: u32,
    /// How long the queued jobs stay eligible in seconds (`60..=2,592,000`), or `null` for 24 hours.
    #[serde(deserialize_with = "present")]
    pub expires_in_s: Option<u64>,
}

/// `POST /api/v1/tenants/{tenant_id}/signing-requests/ad-hoc`: prepares a one-off script for signing (`MT-168`). It has no
/// `request_id`, because the server makes one, and no value of a secret, because the signing tool asks for it (`SI-48`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct SignAdHocScriptRequest {
    /// Distinct active target device identifiers in this tenant (`1..=100`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Array<string>"))]
    pub device_ids: Vec<Id>,
    /// Interpreter.
    pub interpreter: Interpreter,
    /// Script body: at most 262,144 UTF-8 bytes, no NUL.
    pub body: String,
    /// Positional arguments (must be empty for `powershell` and `cmd` on Windows, PR-135).
    pub args: Vec<String>,
    /// Public environment variables (none may use a PR-150 reserved name).
    pub env: BTreeMap<String, String>,
    /// Names of the secret environment variables. None of them is in `env`.
    pub secret_env: Vec<String>,
    /// Optional standard input encoded as unpadded base64url (at most 65,536 decoded bytes, PR-71), or `null`.
    #[serde(deserialize_with = "present")]
    pub stdin: Option<String>,
    /// Timeout in seconds (`1..=86,400`).
    pub timeout_s: u32,
    /// Output cap in bytes (`0..=262,144`).
    pub output_cap_bytes: u32,
    /// How long the queued jobs stay eligible in seconds (`60..=2,592,000`), or `null` for 24 hours.
    #[serde(deserialize_with = "present")]
    pub expires_in_s: Option<u64>,
}

impl SignAdHocScriptRequest {
    /// The run that is asked for, under the identifier that the server gave the request. Its secrets have names and no
    /// values yet.
    #[must_use]
    pub fn into_run(self, request_id: Id) -> RunAdHocScriptRequest {
        RunAdHocScriptRequest {
            request_id,
            device_ids: self.device_ids,
            interpreter: self.interpreter,
            body: self.body,
            args: self.args,
            env: self.env,
            secret_env: self.secret_env,
            stdin: self.stdin,
            timeout_s: self.timeout_s,
            output_cap_bytes: self.output_cap_bytes,
            expires_in_s: self.expires_in_s,
        }
    }
}

impl fmt::Debug for SignAdHocScriptRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // PR-144: names and sizes, and never the text or a value.
        f.debug_struct("SignAdHocScriptRequest")
            .field("device_ids", &self.device_ids.len())
            .field("body_bytes", &self.body.len())
            .field("env_keys", &self.env.keys().collect::<Vec<_>>())
            .field("secret_env", &self.secret_env)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for RunAdHocScriptRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // PR-144: never show body, args, env values, or stdin in Debug.
        f.debug_struct("RunAdHocScriptRequest")
            .field("request_id", &self.request_id)
            .field("device_ids", &self.device_ids.len())
            .field("interpreter", &self.interpreter)
            .field("body_bytes", &self.body.len())
            .field("args", &self.args.len())
            .field("env_keys", &self.env.keys().collect::<Vec<_>>())
            .field("secret_env", &self.secret_env)
            .field("stdin_b64_len", &self.stdin.as_ref().map(String::len))
            .field("timeout_s", &self.timeout_s)
            .field("output_cap_bytes", &self.output_cap_bytes)
            .field("expires_in_s", &self.expires_in_s)
            .finish()
    }
}

/// What a job does (`MT-195`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum JobKind {
    /// It runs a script.
    Script,
    /// It installs Windows updates by name (`WU-92`).
    InstallUpdates,
    /// It restarts the PC (`WU-93`).
    Restart,
}

/// What a request to restart came to (`PR-302`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct JobRestart {
    /// What becomes of somebody who is signed in and away: `wait` or `after_notice` (`WU-77`).
    pub away_sessions: String,
    /// `restarted`, `not_observed` or `not_restarted`. `null` while there is no end. **Only `restarted` says that the PC was
    /// restarted**, and the state of the job never does.
    pub result: Option<String>,
    /// Why it was not restarted, or `null`.
    pub reason: Option<String>,
    /// What stood in the way last, for `out_of_time`, or `null`.
    pub blocked: Option<String>,
    /// Windows' last refusal, or `null`.
    pub error: Option<u32>,
}

/// `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/restart` (`MT-261`). There is no member that shortens the notice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct RestartDeviceRequest {
    /// Made once for one decision, and sent again unchanged with a repeat (`PR-158`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub request_id: Id,
    /// `wait`, which is what counts if it is left out, or `after_notice` (`WU-77`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub away_sessions: Option<String>,
    /// How long the request lives: 900 to 86,400 seconds, and 14,400 if it is left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub expires_in_s: Option<u64>,
}

/// The job that restarts it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct RestartDeviceResponse {
    /// The job.
    pub job: JobSummary,
}

/// One update that a job installs by name, and what the device says became of it (`PR-232`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct JobUpdate {
    /// `UpdateID`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub update_id: Id,
    /// The revision.
    pub revision: u32,
    /// The outcome that the request began. A report says what became of it. `null` if nothing began, or nothing is known.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub outcome_id: Option<Id>,
    /// Why nothing was tried (`WU-141`, `WU-143`), or `null`.
    pub reason: Option<String>,
    /// What stood in the way last, for `out_of_time`, or `null`.
    pub blocked: Option<String>,
    /// How the outcome stands by the device's last report. Only the view of one job has it (`MT-198`), and `null` there means
    /// that no report has named it.
    pub outcome: Option<JobUpdateOutcome>,
}

/// How a download or an install stands that a job began (`WU-33` to `WU-35`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct JobUpdateOutcome {
    /// What was done.
    pub operation: OutcomeOperation,
    /// What became of it. Only `verified` says that the update is installed.
    pub state: OutcomeState,
    /// The error, as Windows gave it, or `null`.
    pub hresult: Option<u32>,
    /// When the state last changed, by the device's report.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number"))]
    pub changed_ms: u64,
}

/// One update by name (`WU-92`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct UpdateName {
    /// `UpdateID`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub update_id: Id,
    /// The revision.
    pub revision: u32,
}

/// `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/updates/install` (`MT-197`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct InstallUpdatesRequest {
    /// Made once for one decision, and sent again unchanged with a repeat (`PR-158`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub request_id: Id,
    /// 1 to 64 updates, none twice.
    pub updates: Vec<UpdateName>,
    /// How long the request lives: 300 to 86,400 seconds, and 14,400 if it is left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub expires_in_s: Option<u64>,
}

/// The job that installs them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct InstallUpdatesResponse {
    /// The job.
    pub job: JobSummary,
}

/// One job row in `GET /api/v1/tenants/{tenant_id}/jobs` and `CreatedJobs` (PR-155, MT-88).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct JobSummary {
    /// The job's identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Target device identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Operator who created the job, or with whose authority a rule did (`MT-89`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub author_operator_id: Id,
    /// Pinned tenant script version, or `null`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub tenant_script_version_id: Option<Id>,
    /// Pinned global script version, or `null`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub global_script_version_id: Option<Id>,
    /// Operator request idempotency key, or `null`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub request_id: Option<Id>,
    /// The rule that made the job, or `null` for one that an operator started (`MT-155`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub rule_id: Option<Id>,
    /// Current job state (`PR-155`).
    pub state: JobState,
    /// What it does. What only a script has is `null` in a job of another kind (`MT-198`).
    pub kind: JobKind,
    /// The updates that it installs, and what became of each. `null` for a script.
    pub updates: Option<Vec<JobUpdate>>,
    /// What a request to restart says, and what it came to. `null` for any other kind.
    pub restart: Option<JobRestart>,
    /// Interpreter, or `null`.
    pub interpreter: Option<Interpreter>,
    /// Lowercase hex SHA-256 of the script body, or `null`.
    pub body_sha256: Option<String>,
    /// Timeout in seconds, or `null`.
    pub timeout_s: Option<u32>,
    /// Output cap in bytes.
    pub output_cap_bytes: u32,
    /// Creation timestamp (Unix ms).
    pub created_ms: u64,
    /// Expiry timestamp (Unix ms).
    pub expires_ms: u64,
    /// Process start timestamp (Unix ms), or `null`.
    pub started_ms: Option<u64>,
    /// Final completion timestamp (Unix ms), or `null`.
    pub finished_ms: Option<u64>,
    /// Cancellation request timestamp (Unix ms), or `null`.
    pub cancelled_ms: Option<u64>,
    /// Process exit code, or `null`.
    pub exit_code: Option<i64>,
    /// Stored output bytes on the server.
    pub output_kept_bytes: u64,
    /// Server-computed lowercase hex SHA-256 of stored output bytes (PR-129), or `null`.
    pub output_sha256: Option<String>,
    /// Whether server-computed output hash or count differed from the agent's report (PR-129).
    pub output_mismatch: bool,
    /// Short 16-hex identifier of the operator key that signed this script job, or `null` (`MT-279`).
    pub signed_key_id: Option<String>,
    /// Display name of the signing key from the tenant's stored key list, or `null` (`MT-279`).
    pub signed_signer: Option<String>,
}

/// Full non-secret detail of one job (`GET /api/v1/tenants/{tenant_id}/jobs/{job_id}`, PR-155, PR-156, TM-50).
/// Never carries secret parameter values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct JobInfo {
    /// Core job summary fields.
    #[serde(flatten)]
    pub summary: JobSummary,
    /// Declared secret parameter names only (never values, PR-144 / TM-50).
    pub secret_env: Vec<String>,
    /// When offered to the device, or `null`.
    pub sent_ms: Option<u64>,
    /// When acknowledged by the device, or `null`.
    pub acknowledged_ms: Option<u64>,
    /// When the single-use start grant was recorded, or `null` (PR-153).
    pub granted_ms: Option<u64>,
    /// Operator who requested cancellation, or `null` (PR-156).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub cancelled_by: Option<Id>,
    /// When cancellation was resolved, or `null` (PR-148, PR-156).
    pub cancel_resolved_ms: Option<u64>,
    /// When the agent's `job.result` was recorded, or `null`.
    pub result_received_ms: Option<u64>,
    /// When restore quarantine ended the job as `lost`, or `null` (PR-148).
    pub restore_lost_ms: Option<u64>,
    /// Agent refusal reason when `state == "refused"`, or `null`.
    pub refusal_reason: Option<String>,
    /// Why the check of the signature on the device ended the job before it started, or `null`: a name, and the device's own
    /// word (`MT-167`, `SI-30`).
    pub check_reason: Option<String>,
    /// The clock or the member of the job that it is about, or `null`.
    pub check_detail: Option<String>,
    /// Total output bytes produced by the job, or `null`.
    pub output_bytes: Option<u64>,
    /// Agent-reported lowercase hex SHA-256 of kept output bytes, or `null`.
    pub agent_output_sha256: Option<String>,
}

/// Response of `POST /api/v1/tenants/{tenant_id}/jobs` and `/jobs/ad-hoc` (`201 Created`, PR-158).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct CreatedJobs {
    /// The request's idempotency key (PR-158).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub request_id: Id,
    /// Created jobs (or the exact jobs from the first call on an idempotent repeat), ordered by `device_id`.
    pub jobs: Vec<JobSummary>,
}

/// Response of `POST /api/v1/tenants/{tenant_id}/jobs/{job_id}/cancel` (PR-156).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct CancelJobResponse {
    /// Updated job metadata.
    pub job: JobInfo,
    /// Whether a `job.cancel` frame is still owed to the device (PR-156).
    pub cancel_owed: bool,
    /// `true` if this request recorded a new cancellation; `false` on an already-final or already-requested no-op.
    pub changed: bool,
}

/// One stored chunk of job output (`GET /api/v1/tenants/{tenant_id}/jobs/{job_id}/output`, PR-86, PR-90, PR-91).
///
/// Output bytes came from an endpoint: treat as untrusted text, never markup.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct JobOutputPiece {
    /// Chunk identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Byte offset of the first byte of this piece in the job's kept output.
    pub offset_bytes: u64,
    /// Which stream produced this piece (`stdout` or `stderr`).
    pub stream: Stream,
    /// Raw chunk bytes encoded as unpadded base64url.
    pub data_b64: String,
    /// Server receipt timestamp in Unix milliseconds.
    pub received_ms: u64,
}

impl fmt::Debug for JobOutputPiece {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Q-11: script output may contain clinical or personal data; redact payload in Debug.
        f.debug_struct("JobOutputPiece")
            .field("id", &self.id)
            .field("offset_bytes", &self.offset_bytes)
            .field("stream", &self.stream)
            .field("data_b64_len", &self.data_b64.len())
            .field("received_ms", &self.received_ms)
            .finish()
    }
}

/// Paginated stored output response of `GET /api/v1/tenants/{tenant_id}/jobs/{job_id}/output` (PR-90, MT-88).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct JobOutputPage {
    /// The job's identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub job_id: Id,
    /// Stored chunks in ascending `offset_bytes` order.
    pub items: Vec<JobOutputPiece>,
    /// Next byte offset to pass as `?from_offset=...` when another page may follow, or `null`.
    pub next_offset: Option<u64>,
}

/// WebSocket subprotocol negotiated by operator live streams (`MT-112`).
pub const OPERATOR_STREAM_SUBPROTOCOL: &str = "ownrmm.operator.v1";

/// Terminal summary frame emitted on `GET /api/v1/tenants/{tenant_id}/jobs/{job_id}/output/stream`
/// once the job has reached a final state and all remaining stored chunks from `from_offset` have
/// been delivered (`MT-112`, `PR-90`, `PR-129`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct JobStreamEnd {
    /// The job's identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub job_id: Id,
    /// Final job state (`PR-77`, `PR-139`).
    pub state: JobState,
    /// Process exit code, or `null` when no agent result or no process exit code exists.
    pub exit_code: Option<i64>,
    /// Total bytes emitted by the script before capping, or `null` when no agent result exists.
    pub output_bytes: Option<u64>,
    /// Bytes stored by the server up to `output_cap_bytes`.
    pub output_kept_bytes: u64,
    /// Server-computed SHA-256 over the stored output bytes (64 lowercase hex), or `null` when no
    /// agent result has been recorded (`PR-129`, `D-15`).
    pub output_sha256: Option<String>,
    /// `true` when the server's stored output count or SHA-256 disagreed with the agent's `job.result`
    /// (`PR-129`).
    pub output_mismatch: bool,
}

/// Server-to-browser frame sent on `GET /api/v1/tenants/{tenant_id}/jobs/{job_id}/output/stream`
/// (`ownrmm.operator.v1`, `MT-112`, `PR-86`, `PR-90`, `PR-129`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum JobOutputStreamFrame {
    /// One stored or live output piece in ascending `offset_bytes` order (`JobOutputPiece` redacts
    /// `data_b64` bytes in `Debug`, `Q-11`).
    Piece(JobOutputPiece),
    /// Initial database replay finished on a non-final job; live delivery is now active from `next_offset`.
    CaughtUp {
        /// Byte offset immediately following the last delivered chunk (or the requested `from_offset`).
        next_offset: u64,
        /// Current non-final state of the job when replay completed.
        state: JobState,
    },
    /// The subscriber's bounded live queue overflowed (`PR-90`); live pieces were dropped and the
    /// server is resuming ordered catch-up from PostgreSQL starting at `next_offset`.
    Lagged {
        /// Byte offset from which the server is catching up from the store.
        next_offset: u64,
    },
    /// The job has reached a final state and all remaining stored chunks have been delivered;
    /// followed by RFC 6455 Close `1000`.
    End(JobStreamEnd),
}

// ------------------------------------------------ the interactive terminal (RT-43, MT-159, MT-162)

/// Bytes of a terminal, base64url without padding (`PR-13`). `Debug` shows their length and never one of them (`RT-40`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS), ts(type = "string"))]
pub struct TerminalBytes(pub crate::encoding::Bytes);

impl fmt::Debug for TerminalBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} bytes", self.0.0.len())
    }
}

/// What the browser sends on `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/terminal` (`RT-43`). A frame that is unknown,
/// malformed, out of place or over a bound ends the terminal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum TerminalFromBrowser {
    /// First, once, within 10 seconds.
    Open {
        /// Which shell.
        shell: TerminalShellName,
        /// The first width, in characters.
        cols: u16,
        /// The first height.
        rows: u16,
    },
    /// The operator typed or pasted.
    Input {
        /// How many bytes came before these, those of `answer` included.
        offset: u64,
        /// 1 to 4,096 bytes.
        data_b64: TerminalBytes,
    },
    /// The terminal in the page replied by itself (`RT-28`).
    Answer {
        /// How many bytes came before these, those of `input` included.
        offset: u64,
        /// One of the forms of `RT-28`.
        data_b64: TerminalBytes,
    },
    /// *Keep open* was pressed.
    Keep {},
    /// The size changed.
    Resize {
        /// The width, in characters.
        cols: u16,
        /// The height.
        rows: u16,
    },
    /// Output was processed.
    Ack {
        /// How many bytes in all.
        received: u64,
    },
    /// The operator closes the terminal.
    Close {},
}

/// What the server sends there (`RT-43`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TerminalToBrowser {
    /// Nothing was opened, or the agent refused.
    Refused {
        /// A word of `RT-48`'s last list, a reason of `RT-15`, `invalid` or `no_answer`.
        reason: String,
    },
    /// The shell runs.
    Opened {
        /// The terminal's name, as the audit log has it.
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
        terminal_id: Id,
        /// Which shell.
        shell: TerminalShellName,
        /// When it was opened.
        opened_ms: u64,
        /// The idle limit, in seconds (`RT-27`).
        idle_s: u32,
        /// The longest life, in seconds.
        life_s: u32,
    },
    /// What the shell printed.
    Output {
        /// How many bytes came before these.
        offset: u64,
        /// The bytes.
        data_b64: TerminalBytes,
    },
    /// The shell has taken input.
    Ack {
        /// How many bytes in all.
        received: u64,
    },
    /// Two minutes before a limit.
    EndingSoon {
        /// `idle`, `life_over` or `session_expired`.
        reason: String,
        /// When it ends.
        at_ms: u64,
    },
    /// The last frame, where `RT-48` says so.
    Ended {
        /// The recorded reason.
        reason: String,
        /// How the shell exited, with `exited` only.
        exit_code: Option<i64>,
        /// Whether output was lost.
        output_dropped: bool,
    },
}

/// The shells that an operator can choose (`RT-31`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum TerminalShellName {
    /// Windows PowerShell 5.1.
    Powershell,
    /// `cmd.exe`.
    Cmd,
}

/// `GET /api/v1/tenants/{tenant_id}/terminal-policy`, and what `PUT` answers (`MT-162`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TenantTerminalPolicy {
    /// Whether technicians may open terminals.
    pub technician_terminals: bool,
    /// Whether the tenant runs signed scripts only. No terminal opens there at all.
    pub signed_script_mode: bool,
    /// Whether this server opens terminals at all (`MT-243`). While it does not, the console says nothing of them.
    pub offered: bool,
}

/// `PUT /api/v1/tenants/{tenant_id}/terminal-policy` (`MT-162`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct SetTerminalPolicyRequest {
    /// Whether technicians may open terminals. Turning it on asks for a fresh proof.
    pub technician_terminals: bool,
}

// ------------------------------------------------ signing requests and who may sign (MT-163, MT-164)

/// One key that may sign scripts for a tenant (`MT-163`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct SigningKeyInfo {
    /// The key's short name (`PR-97`): 16 hexadecimal characters.
    pub key_id: String,
    /// Whose it is, as the root holder wrote it.
    pub name: String,
}

/// The tenant's list of operators' keys, as the server has it (`MT-163`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct SigningKeyListInfo {
    /// The list's number.
    pub serial: u64,
    /// When the root holder signed it.
    pub signed_ms: u64,
    /// When it ends. After that no script of this tenant can be signed.
    pub expires_ms: u64,
    /// The keys that may sign scripts.
    pub keys: Vec<SigningKeyInfo>,
    /// The list as it was signed, for the root holder's tool (`SI-52`). It holds no trust line.
    pub envelope: String,
}

/// `GET /api/v1/tenants/{tenant_id}/signing`, and what `PUT` answers (`MT-163`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TenantSigningInfo {
    /// Whether the server records this tenant as being in signed-script mode. It says nothing about any PC.
    pub signed_script_mode: bool,
    /// The list, or `null` when the tenant has none.
    pub key_list: Option<SigningKeyListInfo>,
}

/// `PUT /api/v1/tenants/{tenant_id}/signed-mode` (`MT-166`): whether this server makes and sends unsigned jobs for the
/// tenant. It changes nothing on a PC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct RequireSignaturesRequest {
    /// Whether every script needs an operator's signature.
    pub required: bool,
}

/// `GET /api/v1/tenants/{tenant_id}/signed-mode` (`MT-165`, item 4): how many of the tenant's PCs are in each state of
/// `SI-38`, by what they said last. Only [`Self::contained`] counts as protected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TenantSignedModeInfo {
    /// They reported nothing about the mode.
    pub unknown: u32,
    /// They hold no root key.
    pub not_in_mode: u32,
    /// They are in the mode and need somebody at the PC. Nothing new runs there.
    pub needs_repair: u32,
    /// They trust another root key or another tenant.
    pub other_anchor: u32,
    /// They hold the root key and do not check scripts.
    pub not_enforcing: u32,
    /// They hold no key list that is good now. They run nothing.
    pub no_key_list: u32,
    /// They run only what an operator of this tenant signed.
    pub contained: u32,
    /// Subset of `contained` that also report enforcing `protection` (`PF-22`, `MT-286` item 3).
    pub protection_enforced: u32,
    /// Those of them, in whatever state, that hold an older key list than the tenant's newest.
    pub older_list: u32,
}

/// `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/signed-mode` (`MT-165`, item 4): what one PC said last. It names
/// no key and holds no trust line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceSignedModeInfo {
    /// The state it counts as now.
    pub state: Containment,
    /// Whether this PC is `Contained` and also reports enforcing `protection` (`PF-22`, `MT-286` item 3).
    pub enforces_protection: bool,
    /// When the server heard it last, or `null` when it never did.
    pub reported_ms: Option<u64>,
    /// The number of the key list that it holds.
    pub list_serial: Option<u64>,
    /// When that list ends.
    pub list_expires_ms: Option<u64>,
    /// Whether that is the tenant's newest. `null` when it holds none of this tenant's.
    pub newest_list: Option<bool>,
    /// The time before which nothing that was signed counts on the PC (`SI-5`).
    pub mark_ms: Option<u64>,
    /// The last trust change that was stored for it, or `null` (`MT-175`).
    pub change: Option<TrustChangeInfo>,
}

/// What a trust change does to a PC (`SI-7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum TrustChangeKind {
    /// The PC leaves signed-script mode.
    Leave,
    /// The PC trusts another root key from then on.
    ReplaceRoot,
}

impl TrustChangeKind {
    /// Its name on the wire and in the database.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Leave => "leave",
            Self::ReplaceRoot => "replace_root",
        }
    }

    /// Reads [`Self::as_str`].
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        [Self::Leave, Self::ReplaceRoot].into_iter().find(|kind| kind.as_str() == text)
    }
}

/// How far a trust change has come, by what its PC said last (`MT-175`, item 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum TrustChangeState {
    /// The PC has carried it out.
    CarriedOut,
    /// The PC refused it for good.
    Refused,
    /// It ended before the PC carried it out.
    Ended,
    /// The PC cannot take it any more: it has left the mode, trusts another root key, or took a later change.
    Overtaken,
    /// The tenant's list is not one of the new root key that is good now. The PC would run nothing.
    HeldBack,
    /// It is sent to the PC as soon as that is connected.
    Waiting,
}

/// One PC's trust change. It holds no statement and no root key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TrustChangeInfo {
    /// The PC.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// The name it has now.
    pub hostname: String,
    /// The name of its site, in a list of them.
    pub site_name: Option<String>,
    /// What it does.
    pub kind: TrustChangeKind,
    /// How far it has come.
    pub state: TrustChangeState,
    /// When the root holder signed it, by their clock.
    pub signed_ms: u64,
    /// When this server was given it.
    pub stored_ms: u64,
    /// When it was sent to the PC first, or `null`.
    pub sent_ms: Option<u64>,
    /// When it ends.
    pub expires_ms: u64,
    /// When the PC said that it had carried it out, or `null`.
    pub done_ms: Option<u64>,
    /// Why the PC did not take it when it was sent last: one of the names of `PR-201`.
    pub reason: Option<String>,
    /// The clock that the reason is about.
    pub detail: Option<String>,
}

/// `GET /api/v1/tenants/{tenant_id}/trust-changes` (`MT-175`, item 1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TrustChangesPage {
    /// How many are carried out.
    pub carried_out: u32,
    /// How many were refused for good.
    pub refused: u32,
    /// How many ended before that.
    pub ended: u32,
    /// How many can not be carried out any more.
    pub overtaken: u32,
    /// How many are held back.
    pub held_back: u32,
    /// How many wait.
    pub waiting: u32,
    /// A page of them, by name.
    pub items: Vec<TrustChangeInfo>,
    /// The `after` of the next page, or `null` on the last.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub next_cursor: Option<Id>,
}

/// `GET /api/v1/tenants/{tenant_id}/trust-changes/pcs` (`MT-174`, item 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TrustPcsDownload {
    /// The text of the file for the root holder's tool (`SI-91`).
    pub file: String,
    /// How many PCs are in it.
    pub pcs: u32,
}

/// `POST /api/v1/tenants/{tenant_id}/trust-changes` (`MT-174`, item 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct StoreTrustChangesRequest {
    /// The text of the file that the root holder's tool wrote (`SI-96`).
    pub file: String,
}

/// Why one PC's change was not stored (`MT-174`, item 3). The first that fits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum TrustChangeLeftOutReason {
    /// The tenant has no such PC, or its agent was removed.
    NoSuchPc,
    /// The PC has another key.
    WrongDevice,
    /// The PC says that it is not in the mode, or has said nothing.
    NotInMode,
    /// The PC says that it cannot read what it trusts.
    NoRecord,
    /// The PC says that it trusts another root key than the one that signed.
    OtherRoot,
    /// It was signed before the time from which the PC accepts signatures.
    TooOld,
    /// The PC has taken a change with this number or a later one, or a later one is stored.
    StaleSerial,
    /// The PC has another name now.
    WrongHostname,
}

/// A PC whose change was not stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TrustChangeLeftOut {
    /// The PC that the change names.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// The name that was signed.
    pub hostname: String,
    /// Why.
    pub reason: TrustChangeLeftOutReason,
}

/// A PC that a removal waits for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TrustChangeRemoval {
    /// The PC.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Its name.
    pub hostname: String,
}

/// What became of an upload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct StoredTrustChanges {
    /// What the changes do.
    pub kind: TrustChangeKind,
    /// When they end.
    pub expires_ms: u64,
    /// How many are stored, those that were stored before included.
    pub stored: u32,
    /// The others.
    pub left_out: Vec<TrustChangeLeftOut>,
    /// The PCs that will remove their agent once they have left the mode, because somebody asked for it before (`SI-62`).
    pub removals: Vec<TrustChangeRemoval>,
}

/// `GET /api/v1/tenants/{tenant_id}/signature-withdrawals/statements` (`MT-177`, item 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct SignedStatementsDownload {
    /// The text of the file for the signing tool (`SI-101`, item 2).
    pub file: String,
    /// How many statements are in it.
    pub statements: u32,
    /// How many did not fit.
    pub left_out: u32,
}

/// `POST /api/v1/tenants/{tenant_id}/signature-withdrawals` (`MT-177`, item 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct WithdrawSignaturesRequest {
    /// The text of the file that the signing tool wrote (`SI-103`).
    pub file: String,
}

/// What became of a rule whose signature was taken back (`MT-178`, item 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum RuleWithdrawalOutcome {
    /// It ran by that signature, and is stopped.
    Stopped,
    /// It was not enabled. If it had a signature here, that is gone.
    Dropped,
    /// It is enabled and had no signature here. It runs on, on the PCs that ask for none.
    Unsigned,
    /// It has a later signature, which stays.
    Later,
    /// This server knows no such rule.
    Unknown,
}

/// A rule whose signature was taken back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct RuleWithdrawalInfo {
    /// The rule.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub rule_id: Id,
    /// Its name, if this server knows it.
    pub name: Option<String>,
    /// What became of it.
    pub outcome: RuleWithdrawalOutcome,
}

/// What became of an upload of withdrawals (`MT-177`, item 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct WithdrawnSignatures {
    /// How many are stored, those that were stored before included.
    pub stored: u32,
    /// How many take back what has ended already.
    pub over: u32,
    /// How many are for a PC that this tenant does not have, or whose agent is gone.
    pub no_such_pc: u32,
    /// How many jobs were cancelled with them.
    pub cancelled_jobs: u32,
    /// The rules.
    pub rules: Vec<RuleWithdrawalInfo>,
}

/// A PC that does not have a withdrawal yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct WithdrawalPendingPc {
    /// The PC.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Its name.
    pub hostname: String,
    /// Why it did not take it, in its own words, if it was sent one.
    pub reason: Option<String>,
}

/// Something that was taken back (`MT-177`, item 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct SignatureWithdrawalInfo {
    /// This entry.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// The PC of a run, or null for a rule.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub device_id: Option<Id>,
    /// The job of a run, or null for a rule. This server may not know it.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub job_id: Option<Id>,
    /// The rule, or null for a run. This server may not know it.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub rule_id: Option<Id>,
    /// The name of the PC or of the rule, where this server knows it.
    pub name: Option<String>,
    /// When it was signed what is taken back. For a rule, the last moment that is covered.
    pub withdrawn_signed_ms: u64,
    /// Until when the withdrawal is of use.
    pub ends_ms: u64,
    /// When the withdrawal was signed.
    pub signed_ms: u64,
    /// Who signed it, by the tenant's list, or null when that key has left it. No PC would take it then.
    pub signer: Option<String>,
    /// The number of that key.
    pub key_id: String,
    /// When it was stored.
    pub stored_ms: u64,
    /// How many PCs reporting an anchor for this tenant have accepted this withdrawal at their current mark.
    pub accepted: u32,
    /// How many PCs reporting an unreadable record or an anchor for this tenant do not have this withdrawal at their current mark.
    pub pending: u32,
    /// How many PCs explicitly reported that they are not in signed-script mode and check no signature.
    pub outside: u32,
    /// How many PCs have not reported whether they are in signed-script mode (`SI-38`).
    pub unknown: u32,
    /// How many PCs reported an anchor for another tenant, so this tenant's withdrawal is not sent there.
    pub other_tenant: u32,
    /// Some of those that do not have it, by name.
    pub pending_pcs: Vec<WithdrawalPendingPc>,
}

/// `GET /api/v1/tenants/{tenant_id}/signature-withdrawals` (`MT-177`, item 5).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct SignatureWithdrawalsPage {
    /// At most 100, the last stored first.
    pub items: Vec<SignatureWithdrawalInfo>,
    /// The entry to ask for more with, or null at the end.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub next_cursor: Option<Id>,
}

/// `PUT /api/v1/tenants/{tenant_id}/signing` (`MT-163`, item 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct UpdateTenantSigningRequest {
    /// The text of the file that the root holder's tool wrote (`SI-52`).
    pub file: String,
    /// Whether a list under another root key may take the place of the stored one.
    pub replace_root: bool,
}

/// What became of a signing request (`MT-164`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum SigningRequestState {
    /// Nobody has used the code yet.
    Waiting,
    /// A tool has read it.
    Opened,
    /// It is signed and can run.
    Signed,
    /// Its jobs were made.
    Ran,
}

/// `POST /api/v1/tenants/{tenant_id}/signing-requests` (`201 Created`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct CreatedSigningRequest {
    /// The request.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// The code to type into the signing tool. It is shown once.
    pub code: String,
    /// When the request and its code end.
    pub ends_ms: u64,
    /// How many devices it is for. 0 for a rule that is signed for every device of the tenant.
    pub devices: u32,
}

impl fmt::Debug for CreatedSigningRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedSigningRequest")
            .field("id", &self.id)
            .field("devices", &self.devices)
            .finish_non_exhaustive()
    }
}

/// `GET /api/v1/tenants/{tenant_id}/signing-requests/{request_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct SigningRequestInfo {
    /// The request.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// What became of it.
    pub state: SigningRequestState,
    /// When it ends.
    pub ends_ms: u64,
    /// How many devices it is for. 0 for a rule that is signed for every device of the tenant.
    pub devices: u32,
}

// ------------------------------------------------ rules: schedules, enrollment scripts, remediations (MT-155)

/// A day of the week in the time zone of a schedule (`MT-147`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum RuleWeekday {
    /// Monday.
    Monday,
    /// Tuesday.
    Tuesday,
    /// Wednesday.
    Wednesday,
    /// Thursday.
    Thursday,
    /// Friday.
    Friday,
    /// Saturday.
    Saturday,
    /// Sunday.
    Sunday,
}

impl RuleWeekday {
    /// Every day, in the order of a schedule's stored mask, whose lowest bit is Monday (`MT-146`).
    pub const ALL: [Self; 7] =
        [Self::Monday, Self::Tuesday, Self::Wednesday, Self::Thursday, Self::Friday, Self::Saturday, Self::Sunday];
}

/// What sets a rule off (`MT-146`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RuleTriggerInfo {
    /// Set times: on these days, at this minute of the local day.
    Schedule {
        /// The days, each at most once.
        weekdays: Vec<RuleWeekday>,
        /// The minute of the local day: 0 to 1439.
        local_minute: u16,
        /// `UTC`, or a name of the IANA time-zone database with a `/`.
        time_zone: String,
    },
    /// A device of the target enrolls.
    Enrollment {},
    /// An alert of this kind opens for a device of the target.
    Alert {
        /// The kind.
        alert_kind: AlertKind,
    },
}

/// Everything an operator chooses about a rule: what `POST /api/v1/tenants/{tenant_id}/rules` takes, and what
/// a save replaces (`MT-155`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct RuleInput {
    /// Its name, unique among the tenant's rules.
    pub name: String,
    /// Whether `script_version_id` names a version of the tenant's library or of the global one.
    pub library: ScriptLibrary,
    /// The version of the script it runs, which must be approved for technicians.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub script_version_id: Id,
    /// The values of the script's declared parameters, by name. None may be secret (`MT-151`).
    pub parameters: BTreeMap<String, String>,
    /// What sets it off.
    pub trigger: RuleTriggerInfo,
    /// The devices it runs on, or answers for.
    pub target: ApiPolicyTarget,
    /// How long a device is left alone after a job of this rule, in seconds (`MT-150`).
    pub cooldown_s: u32,
    /// How many jobs for one device in 24 hours stop the rule when one more is due (`MT-150`).
    pub cutoff_runs: u32,
    /// How late it may still start, in seconds (`MT-147`).
    pub late_limit_s: u32,
    /// How long a job waits for a device that is offline, in seconds (`PR-84`).
    pub job_life_s: u32,
    /// Whether it can be set off.
    pub enabled: bool,
}

impl fmt::Debug for RuleInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleInput")
            .field("name", &self.name)
            .field("library", &self.library)
            .field("script_version_id", &self.script_version_id)
            .field("parameter_names", &self.parameters.keys().collect::<Vec<_>>())
            .field("trigger", &self.trigger)
            .field("target", &self.target)
            .field("cooldown_s", &self.cooldown_s)
            .field("cutoff_runs", &self.cutoff_runs)
            .field("late_limit_s", &self.late_limit_s)
            .field("job_life_s", &self.job_life_s)
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// What `PUT /api/v1/tenants/{tenant_id}/rules/{rule_id}` takes (`MT-155`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct SaveRuleRequest {
    /// The revision that was read. Another one by now is answered `409 rule_changed`.
    pub revision: u64,
    /// The whole rule as it is to be.
    pub rule: RuleInput,
}

/// What `POST /api/v1/tenants/{tenant_id}/rules/{rule_id}/enable` takes (`MT-155`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct EnableRuleRequest {
    /// The revision that was read. Another one by now is answered `409 rule_changed`.
    pub revision: u64,
}

/// Why the server stopped a rule (`MT-89`, `MT-148`, `MT-150`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum RuleStopCause {
    /// Its author is disabled.
    AuthorDisabled,
    /// Its author holds no role in the tenant that may start the script.
    AuthorNotPermitted,
    /// The script's version is no longer approved for technicians.
    VersionNotApproved,
    /// The script is archived.
    ScriptArchived,
    /// It was set off once more for a device it had run on too often.
    LoopCutoff,
    /// The server no longer knows its time zone.
    TimeZoneUnknown,
    /// Its parameters no longer fit the script.
    ParametersRefused,
    /// The server refused to run it, or failed each time it tried.
    RefusedByServer,
    /// The tenant requires signatures, and nobody has signed it (`MT-170`).
    NotSigned,
    /// Its signature has reached its end date.
    SignatureEnded,
    /// Its signature is no longer good: the signer's key was taken off the list, or the signed times do not fit any more.
    SignatureRefused,
    /// An operator took its signature back (`MT-178`).
    SignatureWithdrawn,
}

/// The signature that covers a rule (`MT-171`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct RuleSignatureInfo {
    /// When it was signed, by the signer's clock.
    pub signed_ms: u64,
    /// Its end date. The rule stops then.
    pub ends_ms: u64,
    /// The short name of the signing key.
    pub key_id: String,
    /// Whose key that is, by the tenant's list. `null` when the key is not on it.
    pub signer: Option<String>,
    /// Whether it is for every device of the tenant, also for later ones.
    pub every_device: bool,
    /// How many devices of the rule's target it leaves out: they came later, or have another name now. `null` in a list.
    pub left_out: Option<u32>,
}

/// What `POST /api/v1/tenants/{tenant_id}/rules/{rule_id}/signing-requests` takes (`MT-169`, item 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct PrepareRuleSigningRequest {
    /// The revision that was read. Another one by now is answered `409 rule_changed`.
    pub revision: u64,
    /// How many days the signature is good for: 7 to 365.
    pub days: u32,
}

/// What `POST /api/v1/tenants/{tenant_id}/rules/{rule_id}/sign` takes (`MT-169`, item 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct SignRuleRequest {
    /// The signing request, which the tool has signed.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub request_id: Id,
}

/// That the server stopped a rule, why and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct RuleStop {
    /// Why.
    pub reason: RuleStopCause,
    /// When.
    pub stopped_ms: u64,
}

/// A rule in a list: all of it but the values of its parameters (`MT-155`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct RuleSummary {
    /// Its identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Its name.
    pub name: String,
    /// The library of its script.
    pub library: ScriptLibrary,
    /// Its script.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub script_id: Id,
    /// The script's name.
    pub script_name: String,
    /// The version it runs.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub script_version_id: Id,
    /// That version's number.
    pub script_version: u32,
    /// The names of the parameters it gives the script.
    pub parameter_names: Vec<String>,
    /// What sets it off.
    pub trigger: RuleTriggerInfo,
    /// The devices it runs on, or answers for.
    pub target: ApiPolicyTarget,
    /// The name of the target's site or tag, or the hostname of its device, which is an endpoint's text.
    /// `null` for the other levels, and for a device that never gave a hostname.
    pub target_name: Option<String>,
    /// How long a device is left alone after a job of this rule, in seconds.
    pub cooldown_s: u32,
    /// How many jobs for one device in 24 hours stop the rule when one more is due.
    pub cutoff_runs: u32,
    /// How late it may still start, in seconds.
    pub late_limit_s: u32,
    /// How long a job waits for a device that is offline, in seconds.
    pub job_life_s: u32,
    /// Whether it can be set off.
    pub enabled: bool,
    /// Why the server stopped it, or `null`.
    pub stop: Option<RuleStop>,
    /// The signature that covers it, or `null`.
    pub signature: Option<RuleSignatureInfo>,
    /// When a schedule is due next, or `null`: it is no schedule, or is not enabled.
    pub next_due_ms: Option<u64>,
    /// Grows with every change. A save and an enabling name it.
    pub revision: u64,
    /// Who created it.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub created_by: Id,
    /// When.
    pub created_ms: u64,
    /// The operator with whose authority it runs: the last who saved or enabled it (`MT-89`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub author_operator_id: Id,
    /// When it last changed.
    pub updated_ms: u64,
}

/// A rule with the values of its parameters (`MT-155`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct RuleInfo {
    /// What a list says of it.
    #[serde(flatten)]
    pub summary: RuleSummary,
    /// The values of its parameters, by name, or `null` for a role that may not read the audit log.
    pub parameters: Option<BTreeMap<String, String>>,
}

impl fmt::Debug for RuleInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleInfo").field("summary", &self.summary).finish_non_exhaustive()
    }
}

/// What set a rule off, once (`MT-146`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleRunTrigger {
    /// A time of the schedule.
    Schedule {
        /// The time.
        scheduled_ms: u64,
        /// The earliest time it stands for, when earlier ones passed without a run; `null` otherwise.
        first_missed_ms: Option<u64>,
    },
    /// A device that enrolled.
    Enrollment {
        /// The device.
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
        device_id: Id,
    },
    /// An alert that opened, or opened again.
    Alert {
        /// The device it is about.
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
        device_id: Id,
        /// The alert.
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
        alert_id: Id,
    },
}

/// Where a run stands (`MT-146`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum RuleRunState {
    /// It waits, or has devices left.
    Pending,
    /// Every device was considered.
    Dispatched,
    /// It could not start in time and made no more jobs.
    Missed,
    /// It stopped the rule.
    Stopped,
    /// The rule changed, or the alert resolved, before it was done.
    Cancelled,
}

/// One time a rule was set off, and what came of it (`GET .../rules/{rule_id}/runs`, `MT-155`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct RuleRunInfo {
    /// Its identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// The revision of the rule that was set off.
    pub rule_revision: u64,
    /// What set it off.
    pub trigger: RuleRunTrigger,
    /// Where it stands.
    pub state: RuleRunState,
    /// When it was recorded.
    pub created_ms: u64,
    /// When it ended, or `null`.
    pub closed_ms: Option<u64>,
    /// How many devices it considered.
    pub devices_considered: u32,
    /// How many jobs it made.
    pub jobs_made: u32,
    /// How many devices had run the rule too recently (`MT-150`).
    pub skipped_cooldown: u32,
    /// How many devices could not run the script, or had left the target (`MT-148`).
    pub skipped_ineligible: u32,
    /// How many devices the rule's signature does not cover (`MT-170`).
    pub skipped_unsigned: u32,
}

// ------------------------------------------------ policy authoring, preview, tags & placement (MT-116..120)

/// Target slot for a tenant policy assignment (`MT-50`, `MT-51`, `MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(tag = "level", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApiPolicyTarget {
    /// Applies to every device of the tenant.
    Tenant {},
    /// Applies to every device in one site of the tenant.
    Site {
        /// Site identifier.
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
        site_id: Id,
    },
    /// Applies to every device of the tenant in one update ring.
    Ring {
        /// Update ring (`canary`, `standard`, `critical`).
        ring: DeviceRing,
    },
    /// Applies to every device of the tenant carrying one tag.
    Tag {
        /// Tag identifier.
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
        tag_id: Id,
    },
    /// Applies to one specific device of the tenant.
    Device {
        /// Device identifier.
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
        device_id: Id,
    },
}

/// What an operator should know about a policy for Windows updates (`WU-119`). None of these stops a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum WindowsUpdateWarning {
    /// It enforces and has no window, so nothing installs.
    NoWindow,
    /// It restarts only in a window, and no window has room for the notice.
    NoRestartInWindow,
    /// After a restart in a window, nothing more installs in that window.
    OneInstallPerWindow,
    /// It installs and never restarts by policy.
    NeverRestarts,
}

/// Which weakening comparison pass produced a finding (`MT-63`, `MT-96`, `MT-117`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PolicyWeakeningPass {
    /// Normal compiled policy with active locks applied.
    Effective,
    /// Same cascade folded with locks ignored (`MT-63`).
    LocksIgnored,
    /// Setting-by-setting comparison of the global policy document (`MT-63`).
    GlobalDocument,
}

/// Specific reason a Defender policy change counts as a weakening (`MT-63`, `MT-96`, `DF-61`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PolicyWeakeningKind {
    /// A graded setting moved to a strictly weaker value.
    ValueWeakened,
    /// A graded setting moved from `builtin` floor to an explicit equal value (`DF-61`).
    BuiltinFloorToExplicit,
    /// An explicit opt-in setting reverted to `builtin` at an equal value (`DF-19`, `DF-22`, `DF-43`).
    EnforcementScopeRelaxed,
    /// `server_primary_antivirus` (`DF-60`) or `enforcement_mode` (`DF-64`) changed in either direction, or
    /// gained a global lock (`MT-96`).
    ChoiceChanged,
    /// An exclusion set gained one or more members (`DF-31`).
    SetGainedMembers,
    /// An active lock was removed.
    LockRemoved,
    /// An active lock's floor became weaker or a locked choice changed.
    LockWeakened,
    /// An active lock moved to a strictly narrower cascade level.
    LockScopeNarrowed,
    /// An unknown setting/value changed, or `before` overflowed `MT-55`/`PR-92` so weakening cannot be excluded.
    UnknownSettingChanged,
}

/// Why compiling a device's current effective policy failed on a read (`MT-55`, `PR-92`, `MT-117`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PolicyCompileErrorKind {
    /// An effective exclusion set exceeded its family limit (`> 64`, `MT-55`, `DF-30`).
    SetLimitExceeded,
    /// The canonical compiled document exceeded `POLICY_BYTES` (`262,144` B, `PR-92`).
    DocumentTooLarge,
}

/// Summary of one tenant policy row (`GET /api/v1/tenants/{tenant_id}/policies`, `MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PolicySummary {
    /// Policy identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Policy family (e.g. `"defender"`).
    pub family: String,
    /// Unique policy name within `(tenant, family)`.
    pub name: String,
    /// Policy document version (`>= 1`).
    pub version: u64,
    /// Operator who last created or modified this policy.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub updated_by: Id,
    /// Server timestamp of last update (ms).
    pub updated_ms: u64,
}

/// Full tenant policy representation (`MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PolicyInfo {
    /// Policy identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Policy family (`"defender"` or `"windows_update"`).
    pub family: String,
    /// Unique policy name within `(tenant, family)`.
    pub name: String,
    /// Policy document version (`>= 1`).
    pub version: u64,
    /// Source policy JSON document (`PR-170`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, unknown>"))]
    pub document: serde_json::Value,
    /// Operator who last created or modified this policy.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub updated_by: Id,
    /// Server timestamp of last update (ms).
    pub updated_ms: u64,
    /// Tenant's `policy_revision` as of this response (`MT-117`).
    pub tenant_revision: u64,
    /// What to know about a policy for Windows updates that says only this (`WU-119`). A device can have it differently.
    pub warnings: Vec<WindowsUpdateWarning>,
}

/// Request body for `POST /api/v1/tenants/{tenant_id}/policies` (`MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct CreatePolicyRequest {
    /// Policy family (`"defender"` or `"windows_update"`).
    pub family: String,
    /// Policy name (1–128 UTF-8 bytes, trimmed, no control characters).
    pub name: String,
    /// Source policy JSON document (`PR-170`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, unknown>"))]
    pub document: serde_json::Value,
}

/// Request body for `PUT /api/v1/tenants/{tenant_id}/policies/{policy_id}` (`MT-117`, `MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct UpdatePolicyRequest {
    /// Expected current `policies.version` (`409 conflict` if stale).
    pub base_version: u64,
    /// Optional expected `tenants.policy_revision` from a preview (`null` to skip tenant-revision check).
    #[serde(deserialize_with = "present")]
    pub base_tenant_revision: Option<u64>,
    /// Optional expected `platform_state.global_policy_version` from a preview (`null` to skip check).
    #[serde(deserialize_with = "present")]
    pub base_global_version: Option<u64>,
    /// Policy name (1–128 UTF-8 bytes, trimmed, no control characters).
    pub name: String,
    /// Source policy JSON document (`PR-170`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, unknown>"))]
    pub document: serde_json::Value,
}

/// Response body for `PUT /api/v1/tenants/{tenant_id}/policies/{policy_id}` (`MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PolicyUpdateResponse {
    /// Updated policy representation.
    pub policy: PolicyInfo,
    /// Whether this change weakened Defender (`MT-63`, `MT-96`).
    pub weakened: bool,
    /// Whether this change begins or stops patching for some device or target (`WU-58`, `WU-127`).
    pub changes_patching: bool,
    /// What to know about the policies for Windows updates that the change reaches (`WU-119`).
    pub warnings: Vec<WindowsUpdateWarning>,
    /// Active devices recompiled by this commit.
    pub compiled_devices: u64,
    /// Active devices that miss this change for now: more is set for them than a limit allows, already before it. Each is
    /// compiled as soon as that is possible again (`MT-186`, item 8).
    pub kept_devices: u64,
    /// Active devices whose persisted `compiled_policies.sha256` changed (`MT-115`).
    pub changed_devices: u64,
}

/// One tenant policy assignment (`MT-50`, `MT-51`, `MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PolicyAssignmentInfo {
    /// Assignment identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Assigned policy identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub policy_id: Id,
    /// Policy family (`"defender"` or `"windows_update"`).
    pub family: String,
    /// Cascade target slot.
    pub target: ApiPolicyTarget,
    /// Operator who made this assignment.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub assigned_by: Id,
    /// Server timestamp of assignment (ms).
    pub assigned_ms: u64,
}

/// Request body for `PUT /api/v1/tenants/{tenant_id}/policy-assignments` (`MT-117`, `MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct AssignPolicyRequest {
    /// Policy to assign.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub policy_id: Id,
    /// Cascade target slot.
    pub target: ApiPolicyTarget,
    /// Expected current `policies.version` of `policy_id` (`409 conflict` if stale).
    pub base_policy_version: u64,
    /// Optional expected `tenants.policy_revision` from a preview (`null` to skip).
    #[serde(deserialize_with = "present")]
    pub base_tenant_revision: Option<u64>,
    /// Optional expected `platform_state.global_policy_version` from a preview (`null` to skip).
    #[serde(deserialize_with = "present")]
    pub base_global_version: Option<u64>,
}

/// Response body for `PUT /api/v1/tenants/{tenant_id}/policy-assignments` (`MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PolicyAssignmentResponse {
    /// Committed policy assignment.
    pub assignment: PolicyAssignmentInfo,
    /// Tenant's `policy_revision` after this request.
    pub tenant_revision: u64,
    /// Whether this assignment weakened Defender (`MT-63`, `MT-96`).
    pub weakened: bool,
    /// Whether this change begins or stops patching for some device or target (`WU-58`, `WU-127`).
    pub changes_patching: bool,
    /// What to know about the policies for Windows updates that the change reaches (`WU-119`).
    pub warnings: Vec<WindowsUpdateWarning>,
    /// Active devices recompiled by this commit.
    pub compiled_devices: u64,
    /// Active devices that miss this change for now: more is set for them than a limit allows, already before it. Each is
    /// compiled as soon as that is possible again (`MT-186`, item 8).
    pub kept_devices: u64,
    /// Active devices whose persisted `compiled_policies.sha256` changed (`MT-115`).
    pub changed_devices: u64,
}

// ------------------------------------------- decisions on Windows updates (MT-181 to MT-189, WU-59 to WU-62, WU-95)

/// The largest reason of a decision, a withdrawal or an exception, in characters (`WU-59`).
pub const UPDATE_REASON_MAX_CHARS: usize = 500;

/// Whether an operator may write this as a reason: 1 to 500 characters, not all of them white space, and no control
/// character (`WU-59`, `MT-181`).
#[must_use]
pub fn is_update_reason(text: &str) -> bool {
    text.chars().count() <= UPDATE_REASON_MAX_CHARS && !text.trim().is_empty() && !text.chars().any(char::is_control)
}

/// What an operator decides about an update (`WU-59`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum UpdateDecisionKind {
    /// It may install without waiting, as far as the limit reaches.
    Approve,
    /// It must not install until this is withdrawn.
    Hold,
    /// It is not wanted.
    Decline,
}

/// How a decision ended (`WU-124`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum UpdateDecisionEnd {
    /// Somebody took it away.
    Withdrawn,
    /// Another one took its place.
    Replaced,
    /// Its tag was deleted.
    TargetDeleted,
}

/// What a decision does to what the wider levels say about the same key (`WU-96`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum UpdateOuterEffect {
    /// More may install.
    Widens,
    /// Less may install.
    Narrows,
    /// The same may install.
    Same,
}

/// A decision on Windows updates that is in force (`MT-181`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct UpdateDecisionInfo {
    /// The decision. Another one for the same key never has this identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// `kb:<number>` or `update:<UpdateID>` (`WU-60`).
    pub key: String,
    /// The devices it is for, or `null` for every tenant.
    pub target: Option<ApiPolicyTarget>,
    /// What it says.
    pub decision: UpdateDecisionKind,
    /// The last revision that an approval of an identifier covers.
    pub through_revision: Option<u32>,
    /// The last release that an approval of a KB number covers.
    pub released_through_ms: Option<u64>,
    /// Whether it binds narrower levels (`MT-56`).
    pub locked: bool,
    /// Why, in an operator's words.
    pub reason: String,
    /// One more than that of the decision whose place it took.
    pub version: u64,
    /// Who decided.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub decided_by: Id,
    /// When.
    pub decided_ms: u64,
}

/// A decision that ended (`WU-124`). Its site, tag or device may be gone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct EndedUpdateDecisionInfo {
    /// The decision.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// `kb:<number>` or `update:<UpdateID>` (`WU-60`).
    pub key: String,
    /// The level it was made at.
    pub level: PolicyLevel,
    /// The site, tag or device by its identifier, or the ring by its name. `null` for a whole tenant and for all of them.
    pub target: Option<String>,
    /// What it said.
    pub decision: UpdateDecisionKind,
    /// The last revision that an approval of an identifier covers.
    pub through_revision: Option<u32>,
    /// The last release that an approval of a KB number covers.
    pub released_through_ms: Option<u64>,
    /// Whether it bound narrower levels.
    pub locked: bool,
    /// Why it was made.
    pub reason: String,
    /// Its version.
    pub version: u64,
    /// Who decided.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub decided_by: Id,
    /// When.
    pub decided_ms: u64,
    /// How it ended.
    pub ended: UpdateDecisionEnd,
    /// Who ended it.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub ended_by: Id,
    /// When.
    pub ended_ms: u64,
    /// Why it was withdrawn.
    pub ended_reason: Option<String>,
}

/// Request body for `POST /api/v1/tenants/{tenant_id}/update-decisions` (`MT-183`, `MT-184`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct DecideUpdateRequest {
    /// `kb:<number>` or `update:<UpdateID>` (`WU-60`).
    pub key: String,
    /// The devices it is for.
    pub target: ApiPolicyTarget,
    /// What it says.
    pub decision: UpdateDecisionKind,
    /// For an approval of an identifier: one of the limits that the preview lists (`WU-121`). `null` otherwise.
    #[serde(deserialize_with = "present")]
    pub through_revision: Option<u32>,
    /// For an approval of a KB number: one of the limits that the preview lists. `null` otherwise.
    #[serde(deserialize_with = "present")]
    pub released_through_ms: Option<u64>,
    /// Whether it binds narrower levels (`WU-123`).
    pub locked: bool,
    /// Why: 1 to 500 characters.
    pub reason: String,
    /// The tenant's `policy_revision` that the preview named (`WU-95`).
    pub base_tenant_revision: u64,
    /// The platform's global version that the preview named.
    pub base_global_version: u64,
}

/// Request body for `POST /api/v1/tenants/{tenant_id}/update-decisions/{decision_id}/withdraw` (`MT-183`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct WithdrawUpdateDecisionRequest {
    /// Why: 1 to 500 characters.
    pub reason: String,
    /// The tenant's `policy_revision` that the preview named (`WU-95`).
    pub base_tenant_revision: u64,
    /// The platform's global version that the preview named.
    pub base_global_version: u64,
}

/// Request body for `POST /api/v1/update-decisions/global` (`MT-183`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct DecideGlobalUpdateRequest {
    /// `kb:<number>` or `update:<UpdateID>` (`WU-60`).
    pub key: String,
    /// What it says.
    pub decision: UpdateDecisionKind,
    /// For an approval of an identifier: one of the limits that the preview lists (`WU-121`). `null` otherwise.
    #[serde(deserialize_with = "present")]
    pub through_revision: Option<u32>,
    /// For an approval of a KB number: one of the limits that the preview lists. `null` otherwise.
    #[serde(deserialize_with = "present")]
    pub released_through_ms: Option<u64>,
    /// Whether it binds narrower levels (`WU-123`).
    pub locked: bool,
    /// Why: 1 to 500 characters.
    pub reason: String,
    /// The platform's global version that the preview named.
    pub base_global_version: u64,
}

/// Request body for `POST /api/v1/update-decisions/global/{decision_id}/withdraw` (`MT-183`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct WithdrawGlobalUpdateDecisionRequest {
    /// Why: 1 to 500 characters.
    pub reason: String,
    /// The platform's global version that the preview named.
    pub base_global_version: u64,
}

/// Request body for `POST /api/v1/tenants/{tenant_id}/update-decisions/preview` (`WU-95`, `WU-125`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PreviewUpdateDecisionRequest {
    /// To decide.
    Decide {
        /// `kb:<number>` or `update:<UpdateID>`.
        key: String,
        /// The devices it is for.
        target: ApiPolicyTarget,
        /// What it says.
        decision: UpdateDecisionKind,
        /// The limit of an approval of an identifier. `null` asks for the one that most devices report (`WU-129`).
        #[serde(deserialize_with = "present")]
        through_revision: Option<u32>,
        /// The limit of an approval of a KB number. `null` asks for the one that most devices report.
        #[serde(deserialize_with = "present")]
        released_through_ms: Option<u64>,
        /// Whether it binds narrower levels.
        locked: bool,
    },
    /// To withdraw a decision that is in force.
    Withdraw {
        /// The decision.
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
        decision_id: Id,
    },
}

/// Request body for `POST /api/v1/update-decisions/global/preview` (`WU-95`, `WU-125`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PreviewGlobalUpdateDecisionRequest {
    /// To decide.
    Decide {
        /// `kb:<number>` or `update:<UpdateID>`.
        key: String,
        /// What it says.
        decision: UpdateDecisionKind,
        /// The limit of an approval of an identifier. `null` asks for the one that most devices report (`WU-129`).
        #[serde(deserialize_with = "present")]
        through_revision: Option<u32>,
        /// The limit of an approval of a KB number. `null` asks for the one that most devices report.
        #[serde(deserialize_with = "present")]
        released_through_ms: Option<u64>,
        /// Whether it binds narrower levels.
        locked: bool,
    },
    /// To withdraw a decision that is in force.
    Withdraw {
        /// The decision.
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
        decision_id: Id,
    },
}

/// Devices by ring.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct RingCounts {
    /// In the ring `canary`.
    pub canary: u64,
    /// In the ring `standard`.
    pub standard: u64,
    /// In the ring `critical`.
    pub critical: u64,
}

/// A limit that an approval can have, as devices report it (`WU-121`). A device can report anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct ApprovalLimitInfo {
    /// This revision and earlier ones, for an identifier.
    pub through_revision: Option<u32>,
    /// Releases until this time, for a KB number.
    pub released_through_ms: Option<u64>,
    /// How many devices report exactly this.
    pub device_count: u64,
    /// How many of these get their updates from a WSUS server. Its date is later than the release (`WU-48`).
    pub wsus_device_count: u64,
}

/// One Windows update, as a device describes it. All text is the device's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct OfferedUpdateInfo {
    /// Its identifier, which all its revisions share.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub update_id: Id,
    /// Its revision.
    pub revision: u32,
    /// Its title. Plain text.
    pub title: String,
    /// Its KB numbers.
    pub kbs: Vec<u32>,
    /// Whether it has more numbers than fit.
    pub kbs_truncated: bool,
    /// What kind of update it is.
    pub classification: Classification,
    /// Microsoft's rating, if it has one.
    pub severity: Option<PatchSeverity>,
    /// Whether Windows calls it optional.
    pub optional: bool,
    /// Whether it is a beta.
    pub beta: bool,
    /// When it was released, as far as that is known.
    pub evidence: Option<ReleaseEvidenceInfo>,
}

/// When an update was released (`WU-48`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct ReleaseEvidenceInfo {
    /// What kind of date it is.
    pub kind: EvidenceKind,
    /// The date.
    pub at_ms: u64,
}

/// An update whose decision changes on some devices (`WU-125`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct UpdateDecisionChange {
    /// The update.
    pub update: OfferedUpdateInfo,
    /// What the policy says about it now.
    pub from: PatchDecision,
    /// What it would say.
    pub to: PatchDecision,
    /// On how many devices.
    pub device_count: u64,
}

/// On how many devices a wider lock voids the decision (`WU-123`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct UpdateDecisionVoided {
    /// The level that holds the lock.
    pub level: PolicyLevel,
    /// On how many devices.
    pub device_count: u64,
}

/// What a decision or its withdrawal does (`WU-125`). The server judges with its own time and each device's last snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct UpdateDecisionEffect {
    /// Active devices that the decision is for.
    pub device_count: u64,
    /// These devices by ring.
    pub rings: RingCounts,
    /// Those that never sent what they are offered.
    pub without_snapshot_count: u64,
    /// Those whose last snapshot is not current (`WU-25`).
    pub stale_snapshot_count: u64,
    /// Those whose policy or report the server cannot read, or whose policy is past a limit. The counts below leave them out.
    pub not_judged_count: u64,
    /// Those whose agent takes no policy for Windows updates, so that nothing is sent to them yet.
    pub unsupported_agent_count: u64,
    /// Those whose policy only observes, so that nothing installs there.
    pub observing_count: u64,
    /// Those that were offered an update that the key matches.
    pub offered_count: u64,
    /// The updates whose decision changes, those on the most devices first.
    pub changes: Vec<UpdateDecisionChange>,
    /// Whether there are more.
    pub changes_truncated: bool,
    /// Where a wider lock voids the decision, by level.
    pub voided: Vec<UpdateDecisionVoided>,
    /// For an approval: the limits that it can have, those that the most devices report first. With none it cannot be made.
    pub limits: Vec<ApprovalLimitInfo>,
    /// Whether there are more.
    pub limits_truncated: bool,
}

/// Answer to `POST /api/v1/tenants/{tenant_id}/update-decisions/preview` (`WU-95`, `WU-125`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct UpdateDecisionPreviewResponse {
    /// To send back as `base_tenant_revision`.
    pub tenant_revision: u64,
    /// To send back as `base_global_version`.
    pub global_version: u64,
    /// The decision in force that would be withdrawn or replaced.
    pub decision: Option<UpdateDecisionInfo>,
    /// Whether the same is in force already, so that a request changes nothing (`WU-124`).
    pub is_in_force: bool,
    /// The limit that was judged.
    pub through_revision: Option<u32>,
    /// The limit that was judged.
    pub released_through_ms: Option<u64>,
    /// What it does to what the wider levels say, or `null` if they say nothing (`WU-96`).
    pub outer_effect: Option<UpdateOuterEffect>,
    /// The level whose lock voids it on every device it is for.
    pub refused_by: Option<PolicyLevel>,
    /// What it does.
    pub effect: UpdateDecisionEffect,
    /// Devices that would be sent another policy.
    pub changed_device_count: u64,
    /// Devices that would keep the policy they have for now (`MT-186`, item 8).
    pub kept_device_count: u64,
    /// Protection-floor analysis for holding or declining updates in signed-script mode (`MT-287` item 1).
    pub protection: PolicyProtectionPreview,
}

/// Answer to `POST /api/v1/update-decisions/global/preview` (`WU-125`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct GlobalUpdateDecisionPreviewResponse {
    /// To send back as `base_global_version`.
    pub global_version: u64,
    /// The decision in force that would be withdrawn or replaced.
    pub decision: Option<UpdateDecisionInfo>,
    /// Whether the same is in force already.
    pub is_in_force: bool,
    /// The limit that was judged.
    pub through_revision: Option<u32>,
    /// The limit that was judged.
    pub released_through_ms: Option<u64>,
    /// What it does in the tenants that were read.
    pub effect: UpdateDecisionEffect,
    /// How many tenants were read.
    pub tenant_count: u64,
    /// Whether there may be tenants or devices that were not read.
    pub has_more_tenants: bool,
}

/// Answer to a decision in a tenant (`MT-184`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct UpdateDecisionResponse {
    /// The decision that is in force.
    pub decision: UpdateDecisionInfo,
    /// `false` if the same was in force already. Then nothing was written.
    pub changed: bool,
    /// The tenant's `policy_revision` now.
    pub tenant_revision: u64,
    /// What it does to what the wider levels say.
    pub outer_effect: Option<UpdateOuterEffect>,
    /// The level whose lock voids it.
    pub refused_by: Option<PolicyLevel>,
    /// Devices that were compiled again.
    pub compiled_devices: u64,
    /// Devices that miss this change for now (`MT-186`, item 8).
    pub kept_devices: u64,
    /// Devices that have another policy now.
    pub changed_devices: u64,
}

/// Answer to a withdrawal in a tenant (`MT-184`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct UpdateDecisionWithdrawalResponse {
    /// The tenant's `policy_revision` now.
    pub tenant_revision: u64,
    /// What counts from now on, compared with what counted until now.
    pub outer_effect: Option<UpdateOuterEffect>,
    /// Devices that were compiled again.
    pub compiled_devices: u64,
    /// Devices that miss this change for now.
    pub kept_devices: u64,
    /// Devices that have another policy now.
    pub changed_devices: u64,
}

/// Answer to a decision for every tenant (`MT-184`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct GlobalUpdateDecisionResponse {
    /// The decision that is in force.
    pub decision: UpdateDecisionInfo,
    /// `false` if the same was in force already.
    pub changed: bool,
    /// The platform's global version now.
    pub global_version: u64,
}

/// Answer to a withdrawal for every tenant (`MT-184`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct GlobalUpdateDecisionWithdrawalResponse {
    /// The platform's global version now.
    pub global_version: u64,
}

/// Request body for `POST /api/v1/tenants/{tenant_id}/update-exceptions` (`WU-107`, `WU-112`, `WU-128`, `MT-291`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct CreateUpdateExceptionRequest {
    /// `kb:<number>` or `update:<UpdateID>` (`WU-60`).
    pub key: String,
    /// A device, a site or the whole tenant.
    pub target: ApiPolicyTarget,
    /// Why the update was late or is absent: 1 to 500 characters.
    pub reason: String,
    /// When `true`, closes matching no-longer-offered missing update evidence rows in scope (`WU-112` item 3, `MT-291`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub close_missing: Option<bool>,
}

/// Why an update was late or absent (`WU-107`, `WU-112`, `MT-291`). Nobody changes or removes one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct UpdateExceptionInfo {
    /// The exception.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// `kb:<number>` or `update:<UpdateID>` (`WU-60`).
    pub key: String,
    /// `tenant`, `site` or `device`.
    pub level: PolicyLevel,
    /// The site or the device, which may be gone. `null` for the whole tenant.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub target_id: Option<Id>,
    /// Why, in an operator's words.
    pub reason: String,
    /// Who recorded it.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub recorded_by: Id,
    /// When.
    pub recorded_ms: u64,
    /// Whether this exception closed no-longer-offered missing updates (`WU-112` item 3, `MT-291`).
    pub closes_missing: bool,
}

/// Tenant patch latency targets in days per MSRC severity (`WU-106`, `Q-125`, `MT-290`).
///
/// Built-in defaults: `critical_days = 14`, `important_days = 30`, and `null` (no target) for `moderate_days`,
/// `low_days`, and `not_rated_days`. Unrated `security_updates` and `critical_updates` take `critical_days` (`Q-125`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PatchLatencyTargetsResponse {
    /// Target in days (`1..=365`) for `critical` updates (and unrated `security_updates`/`critical_updates`, `Q-125`), or `null`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub critical_days: Option<u16>,
    /// Target in days (`1..=365`) for `important` updates, or `null`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub important_days: Option<u16>,
    /// Target in days (`1..=365`) for `moderate` updates, or `null`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub moderate_days: Option<u16>,
    /// Target in days (`1..=365`) for `low` updates, or `null`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub low_days: Option<u16>,
    /// Target in days (`1..=365`) for other unrated updates, or `null`.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub not_rated_days: Option<u16>,
}

/// Request body for `PUT /api/v1/tenants/{tenant_id}/patch-targets` (`WU-106`, `MT-290`).
///
/// Every field is required (explicit `null` clears that severity's target; omitting a field is refused with `400`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct SetPatchLatencyTargetsRequest {
    /// Target in days (`1..=365`) for `critical` updates (and unrated `security_updates`/`critical_updates`), or `null`.
    #[serde(deserialize_with = "present")]
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub critical_days: Option<u16>,
    /// Target in days (`1..=365`) for `important` updates, or `null`.
    #[serde(deserialize_with = "present")]
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub important_days: Option<u16>,
    /// Target in days (`1..=365`) for `moderate` updates, or `null`.
    #[serde(deserialize_with = "present")]
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub moderate_days: Option<u16>,
    /// Target in days (`1..=365`) for `low` updates, or `null`.
    #[serde(deserialize_with = "present")]
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub low_days: Option<u16>,
    /// Target in days (`1..=365`) for other unrated updates, or `null`.
    #[serde(deserialize_with = "present")]
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "number | null"))]
    pub not_rated_days: Option<u16>,
}

/// One update that devices of a tenant were offered (`MT-188`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TenantUpdateInfo {
    /// The update, in the words of the device with the lowest identifier.
    pub update: OfferedUpdateInfo,
    /// On how many devices, by ring.
    pub offered: RingCounts,
    /// How many of these devices report each decision.
    pub decisions: BTreeMap<PatchDecision, u64>,
}

/// What decided about an update on a device (`WU-64`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UpdateCause {
    /// OwnRMM never installs it: a beta or a feature update.
    NeverInstalled,
    /// Nobody knows what kind of update it is.
    UnknownClassification,
    /// Something about it could not be read on the device.
    Unreadable,
    /// A decision.
    Decision {
        /// The key.
        key: String,
        /// The level it was made at.
        level: PolicyLevel,
        /// The decision.
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
        decision_id: Id,
    },
    /// Another update replaces it.
    ReplacedBy {
        /// That update.
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
        update_id: Id,
    },
    /// A setting of the policy.
    Setting {
        /// Its name.
        setting: String,
    },
    /// It has no release date that can be used.
    NoEvidence,
}

/// One update that a device was offered (`MT-188`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceUpdateInfo {
    /// The update.
    pub update: OfferedUpdateInfo,
    /// What the device says about it.
    pub decision: PatchDecision,
    /// When the ring's wait ends.
    pub eligible_at_ms: Option<u64>,
    /// What decided, or `null` if the server does not come to the device's answer (`WU-64`).
    pub cause: Option<UpdateCause>,
    /// Why it needs a person.
    pub attention: Option<AttentionReason>,
    /// Whether somebody hid it on the device.
    pub hidden: bool,
    /// Whether it is downloaded.
    pub downloaded: bool,
    /// Why a request to install it now would be refused (`WU-141`), judged on the policy in force, or `null`.
    pub install_refusal: Option<String>,
}

/// What a device was offered last (`WU-22`, `WU-25`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceSnapshotInfo {
    /// When the device saw it, by its own statement.
    pub observed_ms: u64,
    /// When the server first received it.
    pub received_ms: u64,
    /// Whether it is current.
    pub current: bool,
    /// Where the updates came from.
    pub source: SourceKind,
    /// Why something can be missing.
    pub incomplete: Vec<IncompleteReason>,
    /// How many updates there were. The device sends at most 128.
    pub offered: u32,
    /// The updates.
    pub updates: Vec<DeviceUpdateInfo>,
}

/// The last attempt of a device to scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceScanAttempt {
    /// Why it began.
    pub trigger: ScanTrigger,
    /// When it ended.
    pub finished_ms: u64,
    /// What became of it.
    pub result: ScanResult,
    /// Windows' own code, if it failed.
    pub hresult: Option<u32>,
}

/// On how many PCs of a tenant the agent acts on policies for Windows updates (`MT-265`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct UpdateAgentsResponse {
    /// The PCs with an agent that is neither revoked nor removed.
    pub pcs: u64,
    /// Those whose agent acts on them. The others only report.
    pub acting: u64,
}

/// The last restart that was OwnRMM's own, by the last report of the PC (`PR-304`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct LastRestartInfo {
    /// `policy`, or `request` if an operator asked for it.
    pub kind: String,
    /// When Windows was asked.
    pub asked_ms: u64,
    /// `restarted`, or `not_observed` if the agent did not see the PC restart.
    pub result: String,
    /// Whether the PC has started once more since then. OwnRMM did not ask Windows for that. `null` while nobody can tell.
    pub started_again: Option<bool>,
}

/// How the restart stands that an operator asked for, by the last report of the PC (`PR-303`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct RequestedRestartInfo {
    /// `pending`, `noticing`, `snoozed` or `restarting` (`WU-75`).
    pub state: String,
    /// When the notice or the snooze ends, or `null`.
    pub until_ms: Option<u64>,
    /// How often somebody asked for more time.
    pub snoozes_used: u32,
    /// What went wrong last, or `null`.
    pub problem: Option<String>,
    /// How many people are signed in, or `null` while the PC does not know.
    pub signed_in: Option<u32>,
    /// How many of them are away.
    pub away: Option<u32>,
}

/// A maintenance window on a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceUpdateWindow {
    /// When it begins.
    pub start_ms: u64,
    /// When it ends.
    pub end_ms: u64,
}

/// Whose work Windows' own updating is on a device (`WU-169`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum WindowsHoldState {
    /// Windows updates itself as it is set up.
    None,
    /// OwnRMM holds it.
    Held,
    /// OwnRMM holds it, and that ends on a day that is near.
    Ending,
    /// The hold has gone. Windows may install and restart by itself.
    Gone,
    /// The day is near or over by the last word of a device that was not heard from since. It may be switched off.
    Unheard,
    /// The day that the device named is over, and it is there and has not said what became of it.
    Overdue,
}

/// OwnRMM's hold on Windows' own updating (`WU-168`, `WU-169`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct WindowsHoldInfo {
    /// How it stands.
    pub state: WindowsHoldState,
    /// When it ends (`ending`, `unheard`), when it went (`gone`), or when it should have ended (`overdue`).
    pub at_ms: Option<u64>,
    /// Why, in the words of `PR-290`: `update_missing` or `no_complete_scan` for `ending`, and `limit`, `removed` or
    /// `record_lost` for `gone`.
    pub reason: Option<String>,
}

/// A device that goes back to Windows' own updating, or has (`MT-250`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct WindowsHoldDevice {
    /// The device.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Its name, as it said.
    pub hostname: Option<String>,
    /// How its hold stands. Never `none` or `held`.
    pub hold: WindowsHoldInfo,
}

/// Answer to `GET /api/v1/tenants/{tenant_id}/updates/hold` (`MT-250`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct WindowsHoldResponse {
    /// How many devices there are, also beyond the list.
    pub total: u64,
    /// The first of them, those that are `gone` or `overdue` before the others, and the earliest day first.
    pub devices: Vec<WindowsHoldDevice>,
}

/// Answer to `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/updates` (`MT-188`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceUpdatesResponse {
    /// The device.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Whether the device is active. Nothing is shown of one that is revoked or whose agent was removed.
    pub active: bool,
    /// Whether its agent acts on policies for Windows updates (`MT-265`). Otherwise it only reports.
    pub acts_on_policy: bool,
    /// Whether its agent installs updates by name (`MT-195`). No agent that ships does yet.
    pub can_install: bool,
    /// Whether its agent restarts by request (`MT-260`). No agent that ships does yet.
    pub can_restart: bool,
    /// Why a request to restart would be refused now (`MT-261`, item 3), or `null`.
    pub restart_refusal: Option<String>,
    /// How many requests the PC would take up, by its last report (`WU-176`), or `null` if it has said nothing of it.
    pub restarts_left: Option<u8>,
    /// The restart that an operator asked for and that runs now, or `null`.
    pub requested_restart: Option<RequestedRestartInfo>,
    /// The last restart that was OwnRMM's own, or `null` if the agent knows of none.
    pub last_restart: Option<LastRestartInfo>,
    /// Whether there is a report that this server cannot read. Nothing of it is shown.
    pub unreadable: bool,
    /// When the last report was received, or `null` if there is none.
    pub received_ms: Option<u64>,
    /// The last attempt to scan.
    pub attempt: Option<DeviceScanAttempt>,
    /// What the device was offered last.
    pub snapshot: Option<DeviceSnapshotInfo>,
    /// The next maintenance window.
    pub next_window: Option<DeviceUpdateWindow>,
    /// The hold on Windows' own updating, or `null` from an agent that says nothing of it.
    pub hold: Option<WindowsHoldInfo>,
}

/// One tag of a tenant (`MT-4`, `MT-52`, `MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TagInfo {
    /// Tag identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Unique tag name within the tenant (1–64 UTF-8 bytes).
    pub name: String,
    /// Unique cascade priority within the tenant (ascending order; higher applies later).
    pub priority: i32,
    /// Server creation timestamp (ms).
    pub created_ms: u64,
}

/// Request body for `POST /api/v1/tenants/{tenant_id}/tags` (`MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct CreateTagRequest {
    /// Tag name (1–64 UTF-8 bytes, trimmed, no control characters).
    pub name: String,
    /// Unique signed 32-bit cascade priority.
    pub priority: i32,
}

/// Request body for `PUT /api/v1/tenants/{tenant_id}/tags/{tag_id}` (`MT-117`, `MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct UpdateTagRequest {
    /// Tag name (1–64 UTF-8 bytes, trimmed, no control characters).
    pub name: String,
    /// Unique signed 32-bit cascade priority.
    pub priority: i32,
    /// Optional expected `tenants.policy_revision` from a preview (`null` to skip).
    #[serde(deserialize_with = "present")]
    pub base_tenant_revision: Option<u64>,
    /// Optional expected `platform_state.global_policy_version` from a preview (`null` to skip).
    #[serde(deserialize_with = "present")]
    pub base_global_version: Option<u64>,
}

/// Response body for `PUT /api/v1/tenants/{tenant_id}/tags/{tag_id}` (`MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TagUpdateResponse {
    /// Updated tag.
    pub tag: TagInfo,
    /// Tenant's `policy_revision` after this request.
    pub tenant_revision: u64,
    /// Whether this change weakened Defender (`MT-63`, `MT-96`).
    pub weakened: bool,
    /// Whether this change begins or stops patching for some device or target (`WU-58`, `WU-127`).
    pub changes_patching: bool,
    /// What to know about the policies for Windows updates that the change reaches (`WU-119`).
    pub warnings: Vec<WindowsUpdateWarning>,
    /// Active devices recompiled by this commit.
    pub compiled_devices: u64,
    /// Active devices that miss this change for now: more is set for them than a limit allows, already before it. Each is
    /// compiled as soon as that is possible again (`MT-186`, item 8).
    pub kept_devices: u64,
    /// Active devices whose persisted `compiled_policies.sha256` changed (`MT-115`).
    pub changed_devices: u64,
}

/// Device placement across site, update ring, and tags (`GET .../devices/{device_id}/placement`, `MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DevicePlacementInfo {
    /// Device identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Current site identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub site_id: Id,
    /// Current update ring.
    pub ring: DeviceRing,
    /// Tags currently attached to this device, ordered by `priority ASC`.
    pub tags: Vec<TagInfo>,
    /// Tenant's `policy_revision` as of this snapshot.
    pub tenant_revision: u64,
}

/// Request body for `PUT /api/v1/tenants/{tenant_id}/devices/{device_id}/placement` (`MT-117`, `MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct UpdateDevicePlacementRequest {
    /// Target site identifier within the same tenant.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub site_id: Id,
    /// Target update ring.
    pub ring: DeviceRing,
    /// Complete replacement list of tag identifiers (`<= 64`, no duplicates).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Array<string>"))]
    pub tag_ids: Vec<Id>,
    /// Optional expected `tenants.policy_revision` from a preview (`null` to skip).
    #[serde(deserialize_with = "present")]
    pub base_tenant_revision: Option<u64>,
    /// Optional expected `platform_state.global_policy_version` from a preview (`null` to skip).
    #[serde(deserialize_with = "present")]
    pub base_global_version: Option<u64>,
}

/// Response body for `PUT /api/v1/tenants/{tenant_id}/devices/{device_id}/placement` (`MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DevicePlacementResponse {
    /// Updated device placement.
    pub placement: DevicePlacementInfo,
    /// Whether this move weakened Defender (`MT-63`, `MT-96`).
    pub weakened: bool,
    /// Whether this change begins or stops patching for some device or target (`WU-58`, `WU-127`).
    pub changes_patching: bool,
    /// What to know about the policies for Windows updates that the change reaches (`WU-119`).
    pub warnings: Vec<WindowsUpdateWarning>,
    /// Active devices that miss this change for now: more is set for them than a limit allows, already before it. Each is
    /// compiled as soon as that is possible again (`MT-186`, item 8).
    pub kept_devices: u64,
    /// Whether the device's persisted `compiled_policies.sha256` changed (`MT-115`).
    pub hash_changed: bool,
    /// Persisted `compiled_policies.version` after compilation (or existing version on no-op).
    pub compiled_version: Option<u64>,
    /// Persisted `compiled_policies.sha256` hex after compilation, if any.
    pub compiled_sha256: Option<String>,
}

/// Effective policy and delivery metadata for one device (`GET .../devices/{device_id}/policy`, `MT-117`, `MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceEffectivePolicy {
    /// Device identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Full effective policy document with provenance, Defender and every other family that the agent takes, compiled on this snapshot (`null` if `MT-55`/`PR-92` overflowed).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, unknown> | null"))]
    pub effective_document: Option<serde_json::Value>,
    /// Lowercase hex SHA-256 of canonical `effective_document` (`null` if `MT-55`/`PR-92` overflowed).
    pub effective_sha256: Option<String>,
    /// Present if compiling the current cascade overflowed `MT-55`/`PR-92`.
    pub compile_error: Option<PolicyCompileErrorKind>,
    /// Persisted `compiled_policies.version` (`null` if never compiled yet).
    pub compiled_version: Option<u64>,
    /// Persisted `compiled_policies.sha256` hex (`null` if never compiled yet).
    pub compiled_sha256: Option<String>,
    /// Persisted `compiled_policies.compiled_at` timestamp (ms).
    pub compiled_ms: Option<u64>,
    /// Server-supported families omitted from the persisted document due to `hello.policy_schemas` (`PR-95`).
    pub unsupported_families: Vec<String>,
    /// Snapshot `platform_state.global_policy_version`.
    pub global_policy_version: u64,
    /// Snapshot `platform_state.builtin_policy_version`.
    pub builtin_policy_version: u64,
    /// Snapshot `tenants.policy_revision`.
    pub tenant_revision: u64,
    /// Agent's last reported `policy_sha256` hex, if any.
    pub reported_policy_sha256: Option<String>,
    /// Last refused policy document hash hex, if any (`PR-95`).
    pub policy_refused_sha256: Option<String>,
    /// Reason for the last policy refusal, if any (`PR-93`).
    pub policy_refused_reason: Option<PolicyRefusal>,
    /// Weakened setting names reported in a `below_floor` refusal (at most 32 names, zero values; `MT-282`, `PR-273`).
    pub policy_refused_settings: Option<Vec<String>>,
    /// Total count of weakened settings in a `below_floor` refusal (`0` when refused before diff; `PR-273`).
    pub policy_refused_count: Option<u32>,
    /// Short refusal check name when a `below_floor` refusal occurred before diff (`PR-273`).
    pub policy_refused_check: Option<String>,
    /// Optional clock or member name on a `below_floor` refusal (zero values; `PR-273`).
    pub policy_refused_detail: Option<String>,
}

/// Request body for `POST /api/v1/tenants/{tenant_id}/policies/preview` (`MT-117`, `MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyPreviewRequest {
    /// Preview editing a tenant policy's document.
    UpdatePolicy {
        /// Policy identifier.
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
        policy_id: Id,
        /// Proposed source policy JSON document (`PR-170`).
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, unknown>"))]
        document: serde_json::Value,
    },
    /// Preview deleting a tenant policy (and removing its assignments).
    DeletePolicy {
        /// Policy identifier.
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
        policy_id: Id,
    },
    /// Preview assigning a tenant policy to a target slot.
    AssignPolicy {
        /// Policy identifier.
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
        policy_id: Id,
        /// Target slot.
        target: ApiPolicyTarget,
    },
    /// Preview removing a policy assignment.
    UnassignPolicy {
        /// Assignment identifier.
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
        assignment_id: Id,
    },
    /// Preview moving a device across sites, rings, and/or tags.
    PlaceDevice {
        /// Device identifier.
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
        device_id: Id,
        /// Proposed site identifier.
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
        site_id: Id,
        /// Proposed update ring.
        ring: DeviceRing,
        /// Proposed replacement tag identifiers (`<= 64`, no duplicates).
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "Array<string>"))]
        tag_ids: Vec<Id>,
    },
    /// Preview changing a tag's cascade priority.
    UpdateTag {
        /// Tag identifier.
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
        tag_id: Id,
        /// Proposed cascade priority.
        priority: i32,
    },
    /// Preview deleting a tag (and detaching its device tags and policy assignments).
    DeleteTag {
        /// Tag identifier.
        #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
        tag_id: Id,
    },
}

/// One deduplicated weakening finding in a tenant policy preview (`MT-117`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PolicyPreviewFinding {
    /// Canonical setting path (e.g. `"network_protection"`, `"asr_rules.<guid>"`, or `"*"` on overflow recovery).
    pub setting: String,
    /// Comparison pass (`effective` or `locks_ignored`).
    pub pass: PolicyWeakeningPass,
    /// Reason this transition requires step-up.
    pub kind: PolicyWeakeningKind,
    /// Number of affected active devices that produced this finding.
    pub device_count: u64,
    /// Whether an imagined target-baseline evaluation also produced this finding.
    pub includes_target_baseline: bool,
}

/// Preview result for one affected active device (`MT-117`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DevicePolicyPreview {
    /// Device identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Effective policy hash before the change, in every family (`null` if `before` overflowed `MT-55`/`PR-92`).
    pub before_sha256: Option<String>,
    /// Effective policy hash after the change.
    pub after_sha256: String,
    /// Whether that hash changed (`true` if `before_sha256 != Some(after_sha256)`).
    pub hash_changed: bool,
    /// Whether this device weakened in either pass.
    pub weakens: bool,
    /// Whether patching begins or stops for this device.
    pub changes_patching: bool,
    /// Complete compiled document with provenance after the change (`PR-168`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, unknown>"))]
    pub after_document: serde_json::Value,
}

/// Preview result for one evaluated target baseline (`MT-63`, `MT-96`, `MT-117`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TargetPolicyPreview {
    /// Evaluated target slot.
    pub target: ApiPolicyTarget,
    /// `true` when this target currently matches zero active devices.
    pub empty_scope: bool,
    /// Compiled baseline hash before the change (`null` if `before` overflowed `MT-55`/`PR-92`).
    pub before_sha256: Option<String>,
    /// Compiled baseline hash after the change.
    pub after_sha256: String,
    /// Whether the baseline hash changed.
    pub hash_changed: bool,
    /// Whether this target baseline weakened in either pass.
    pub weakens: bool,
    /// Whether patching begins or stops at this target, alone or combined with a site or a ring.
    pub changes_patching: bool,
    /// Complete compiled document with provenance for the imagined target device.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, unknown>"))]
    pub after_document: serde_json::Value,
}

/// Response body for `POST /api/v1/tenants/{tenant_id}/policies/preview` (`MT-117`, `MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PolicyPreviewResponse {
    /// Snapshot `tenants.policy_revision` to send back as `base_tenant_revision` on commit.
    pub tenant_revision: u64,
    /// Snapshot `platform_state.global_policy_version` to send back as `base_global_version` on commit.
    pub global_policy_version: u64,
    /// Snapshot `platform_state.builtin_policy_version`.
    pub builtin_policy_version: u64,
    /// Current `policies.version` of the named policy (`UpdatePolicy`, `DeletePolicy`, `AssignPolicy`).
    pub policy_version: Option<u64>,
    /// `true` iff any affected active device or evaluated target baseline weakened.
    pub weakens_defender: bool,
    /// Whether it begins or stops patching for some affected device or target (`WU-58`, `WU-127`).
    pub changes_patching: bool,
    /// `true` iff committing this change requires a fresh step-up proof: it weakens Defender or changes patching.
    pub requires_step_up: bool,
    /// What to know about the policies for Windows updates that the change reaches (`WU-119`).
    pub warnings: Vec<WindowsUpdateWarning>,
    /// Total active devices affected by this change.
    pub affected_device_count: u64,
    /// Active devices whose effective policy changes: Defender, and every other family that their agents take.
    pub changed_device_count: u64,
    /// Active devices that weaken.
    pub weakened_device_count: u64,
    /// Active devices for which patching begins or stops.
    pub patching_device_count: u64,
    /// Active devices that go on with the policy they have: more is set for them than a limit allows, already before the change.
    pub kept_device_count: u64,
    /// Decisions about Windows updates that end with a tag that is deleted (`WU-124`). 0 for every other change.
    pub ended_decision_count: u64,
    /// `true` when at least one affected target currently reaches zero active devices.
    pub empty_target_evaluated: bool,
    /// `true` when at least one empty target weakened.
    pub empty_target_weakened: bool,
    /// Deduplicated weakening findings, capped at `policy_preview_findings_max`.
    pub findings: Vec<PolicyPreviewFinding>,
    /// `true` when more deduplicated findings existed than `policy_preview_findings_max`.
    pub findings_truncated: bool,
    /// Bounded sample of affected active devices ordered by `device_id ASC`.
    pub sample_devices: Vec<DevicePolicyPreview>,
    /// `true` when more affected devices existed than `policy_preview_sample_devices_max`.
    pub sample_devices_truncated: bool,
    /// Bounded evaluated target baselines ordered by `(level_rank, target)`.
    pub target_previews: Vec<TargetPolicyPreview>,
    /// `true` when more target baselines existed than `policy_preview_targets_max`.
    pub target_previews_truncated: bool,
    /// Protection-floor weakening analysis and required signed exceptions (`MT-287` item 1).
    pub protection: PolicyProtectionPreview,
}

/// Global policy representation (`GET /api/v1/policies/global/{family}`, `MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct GlobalPolicyInfo {
    /// Global policy row identifier (`null` before first save).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub id: Option<Id>,
    /// Policy family (`"defender"` or `"windows_update"`).
    pub family: String,
    /// Document version (`0` before first save, `>= 1` once persisted).
    pub version: u64,
    /// Platform-wide `platform_state.global_policy_version`.
    pub global_policy_version: u64,
    /// Platform-wide `platform_state.builtin_policy_version`.
    pub builtin_policy_version: u64,
    /// Source policy JSON document (`{}` before first save).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, unknown>"))]
    pub document: serde_json::Value,
    /// Operator who last modified the global policy (`null` before first save).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub updated_by: Option<Id>,
    /// Timestamp of last modification (`null` before first save).
    pub updated_ms: Option<u64>,
    /// What to know about a policy for Windows updates that says only this (`WU-119`).
    pub warnings: Vec<WindowsUpdateWarning>,
}

/// Request body for `POST /api/v1/policies/global/{family}/preview` (`MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct PreviewGlobalPolicyRequest {
    /// Proposed global policy JSON document (`PR-170`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, unknown>"))]
    pub document: serde_json::Value,
}

/// One weakening finding in a global policy preview (`MT-63`, `MT-117`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct GlobalPolicyPreviewFinding {
    /// Canonical setting path.
    pub setting: String,
    /// Always `global_document`.
    pub pass: PolicyWeakeningPass,
    /// Reason this transition requires step-up.
    pub kind: PolicyWeakeningKind,
}

/// Response body for `POST /api/v1/policies/global/{family}/preview` (`MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct GlobalPolicyPreviewResponse {
    /// Policy family (`"defender"` or `"windows_update"`).
    pub family: String,
    /// Current `global_policies.version` (`0` before first save), to send back as `base_version`.
    pub current_version: u64,
    /// Current `platform_state.global_policy_version`.
    pub global_policy_version: u64,
    /// Current `platform_state.builtin_policy_version`.
    pub builtin_policy_version: u64,
    /// Whether this edit weakens Defender setting-by-setting (`MT-63`).
    pub weakens_defender: bool,
    /// Whether it changes `enforcement_mode` of the family `windows_update`, its lock included (`WU-127`).
    pub changes_patching: bool,
    /// What to know about a policy for Windows updates that says only this (`WU-119`).
    pub warnings: Vec<WindowsUpdateWarning>,
    /// Whether committing requires a fresh `super_admin` step-up proof.
    pub requires_step_up: bool,
    /// Setting-level weakening findings.
    pub findings: Vec<GlobalPolicyPreviewFinding>,
}

/// Request body for `PUT /api/v1/policies/global/{family}` (`MT-117`, `MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct UpdateGlobalPolicyRequest {
    /// Expected current `global_policies.version` (`0` before first save; `409 conflict` if stale).
    pub base_version: u64,
    /// Proposed global policy JSON document (`PR-170`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, unknown>"))]
    pub document: serde_json::Value,
}

/// Response body for `PUT /api/v1/policies/global/{family}` (`MT-118`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct GlobalPolicyUpdateResponse {
    /// Updated global policy representation.
    pub policy: GlobalPolicyInfo,
    /// Whether this change weakened Defender (`MT-63`).
    pub weakened: bool,
    /// Whether it changes `enforcement_mode` of the family `windows_update`, its lock included (`WU-127`).
    pub changes_patching: bool,
}

/// Six-bucket device compliance rollup status (`DF-65`, `MT-127`, `MT-128`, `P2.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ComplianceStatus {
    /// Fresh report matching current compiled policy with zero failing/drifting settings and at least one compliant setting.
    Compliant,
    /// Fresh report with zero failing settings and at least one `drift` or `repaired` setting (`DF-53`).
    Drifting,
    /// Fresh report with at least one `defender_off`, `error`, `not_auditable`, `managed_elsewhere`, or blocking `not_enforced` setting.
    Failing,
    /// Fresh report with zero failing/drifting settings in `observation_only` mode (`DF-64`) or with zero `compliant` settings.
    NotApplicable,
    /// Report exists with settings but fails `Q-50` freshness or does not match the current compiled policy (`DF-65`).
    Stale,
    /// Device has never reported Defender compliance or last report held no applied policy/settings (`DF-55`, `DF-65`).
    Unknown,
}

impl ComplianceStatus {
    /// All six compliance rollup buckets in canonical order.
    pub const ALL: [Self; 6] =
        [Self::Compliant, Self::Drifting, Self::Failing, Self::NotApplicable, Self::Stale, Self::Unknown];

    /// Canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compliant => "compliant",
            Self::Drifting => "drifting",
            Self::Failing => "failing",
            Self::NotApplicable => "not_applicable",
            Self::Stale => "stale",
            Self::Unknown => "unknown",
        }
    }

    /// Parses one of the six canonical rollup status strings.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "compliant" => Some(Self::Compliant),
            "drifting" => Some(Self::Drifting),
            "failing" => Some(Self::Failing),
            "not_applicable" => Some(Self::NotApplicable),
            "stale" => Some(Self::Stale),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Why a Defender compliance report is classified as `stale` (`Q-50`, `DF-65`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ComplianceStaleReason {
    /// Server receipt age reached or exceeded two missed scheduled observations (`DF-65`), or receipt was after server clock.
    ReceiptExpired,
    /// Observation timestamp used unsynchronized `device_wall_clock` or exceeded the 5-minute future skew ceiling (`Q-50`, `DF-65`).
    AmbiguousObservationTime,
    /// Known observation age (`collected_at`) reached or exceeded the stale threshold (`Q-50`, `DF-65`).
    ObservationExpired,
    /// Report was collected offline (`collected_offline = true`) and cannot establish current compliance (`Q-50`, `Q-264`, `DF-65`).
    OfflineBuffered,
    /// No compiled policy exists or the report's `policy_sha256` differs from the current `compiled_policies.sha256` (`DF-65`).
    PolicySuperseded,
}

impl ComplianceStaleReason {
    /// Canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReceiptExpired => "receipt_expired",
            Self::AmbiguousObservationTime => "ambiguous_observation_time",
            Self::ObservationExpired => "observation_expired",
            Self::OfflineBuffered => "offline_buffered",
            Self::PolicySuperseded => "policy_superseded",
        }
    }

    /// Parses one of the five canonical stale reasons.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "receipt_expired" => Some(Self::ReceiptExpired),
            "ambiguous_observation_time" => Some(Self::AmbiguousObservationTime),
            "observation_expired" => Some(Self::ObservationExpired),
            "offline_buffered" => Some(Self::OfflineBuffered),
            "policy_superseded" => Some(Self::PolicySuperseded),
            _ => None,
        }
    }
}

/// Why a device's Defender compliance is classified as `unknown` (`DF-55`, `DF-65`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ComplianceUnknownReason {
    /// Device has not yet submitted a Defender `policy.report`.
    NeverReported,
    /// Latest Defender report carried no applied policy hash or zero settings (e.g. `DF-55` corrupt cache).
    NoPolicyApplied,
}

impl ComplianceUnknownReason {
    /// Canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NeverReported => "never_reported",
            Self::NoPolicyApplied => "no_policy_applied",
        }
    }

    /// Parses one of the two canonical unknown reasons.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "never_reported" => Some(Self::NeverReported),
            "no_policy_applied" => Some(Self::NoPolicyApplied),
            _ => None,
        }
    }
}

/// Counts for every one of the nine `DF-56` per-setting compliance states (`DF-56`, `DF-65`).
///
/// At the fleet/tenant/site rollup level, each field counts **current (non-stale)** devices having at least
/// one setting in that state (`DF-65.3`). On a single device, each field counts settings in that state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct Df56Counts {
    /// `not_applicable` (`DF-2`, `DF-7`, `DF-24`, `DF-29`).
    pub not_applicable: u64,
    /// `not_enforced` (`DF-19`, `DF-22`, `DF-60`, `DF-64`).
    pub not_enforced: u64,
    /// `defender_off` (`DF-46`).
    pub defender_off: u64,
    /// `managed_elsewhere` (`DF-39`, `DF-42`).
    pub managed_elsewhere: u64,
    /// `not_auditable` (`DF-36`).
    pub not_auditable: u64,
    /// `error` (`DF-10`, `DF-16`).
    pub error: u64,
    /// `compliant` (`DF-56`, `DF-61`).
    pub compliant: u64,
    /// `repaired` (`DF-53`, `DF-56`).
    pub repaired: u64,
    /// `drift` (`DF-56`).
    pub drift: u64,
}

impl Df56Counts {
    /// Adds another count struct element-wise.
    pub const fn add_assign(&mut self, other: Self) {
        self.not_applicable += other.not_applicable;
        self.not_enforced += other.not_enforced;
        self.defender_off += other.defender_off;
        self.managed_elsewhere += other.managed_elsewhere;
        self.not_auditable += other.not_auditable;
        self.error += other.error;
        self.compliant += other.compliant;
        self.repaired += other.repaired;
        self.drift += other.drift;
    }

    /// Sum of all nine setting counts (equals `settings_total` for a single device).
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.not_applicable
            + self.not_enforced
            + self.defender_off
            + self.managed_elsewhere
            + self.not_auditable
            + self.error
            + self.compliant
            + self.repaired
            + self.drift
    }
}

/// Six-bucket device rollup counts plus current per-`DF-56`-state device counts (`DF-65`, `MT-127`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct ComplianceRollupCounts {
    /// Total devices in this scope (`compliant + drifting + failing + not_applicable + stale + unknown`).
    pub total_devices: u64,
    /// Devices currently compliant with their compiled policy.
    pub compliant: u64,
    /// Devices currently drifting (`drift` or `repaired` with no `failing` setting).
    pub drifting: u64,
    /// Devices currently failing (`defender_off`, `error`, `not_auditable`, `managed_elsewhere`, or blocking `not_enforced`).
    pub failing: u64,
    /// Devices currently not applicable (all non-applicable or `observation_only` with no failing/drifting setting).
    pub not_applicable: u64,
    /// Devices with an existing Defender report that is stale under `Q-50` / `DF-65`.
    pub stale: u64,
    /// Devices with no Defender compliance report or an empty/unapplied report (`DF-55`, `DF-65`).
    pub unknown: u64,
    /// Current (non-stale) device counts for each of the nine `DF-56` states (`DF-65.3`).
    pub df56: Df56Counts,
}

impl ComplianceRollupCounts {
    /// Adds another rollup count struct element-wise.
    pub const fn add_assign(&mut self, other: Self) {
        self.total_devices += other.total_devices;
        self.compliant += other.compliant;
        self.drifting += other.drifting;
        self.failing += other.failing;
        self.not_applicable += other.not_applicable;
        self.stale += other.stale;
        self.unknown += other.unknown;
        self.df56.add_assign(other.df56);
    }
}

/// Per-tenant rollup row in [`DefenderComplianceMatrixResponse`] (`MT-127`, `MT-128`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct ComplianceTenantSummary {
    /// Tenant identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub tenant_id: Id,
    /// Tenant display name.
    pub tenant_name: String,
    /// Aggregated device compliance counts for this tenant.
    pub counts: ComplianceRollupCounts,
}

/// Per-site rollup row in [`DefenderComplianceMatrixResponse`] (`MT-127`, `MT-128`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct ComplianceSiteSummary {
    /// Owning tenant identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub tenant_id: Id,
    /// Owning tenant display name.
    pub tenant_name: String,
    /// Site identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub site_id: Id,
    /// Site display name.
    pub site_name: String,
    /// Aggregated device compliance counts for this site.
    pub counts: ComplianceRollupCounts,
}

/// One differing / non-compliant Defender setting on a matrix device row (`DF-56`, `DF-39`, `MT-127`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct ComplianceSettingDiff {
    /// Canonical Defender setting key (e.g. `"realtime_protection"` or `"asr_rules.<guid>"`).
    pub setting: String,
    /// Reported `DF-56` compliance state.
    pub state: ComplianceState,
    /// Machine-readable reason (`not_enforced`, `not_auditable`, `error`, optional on `defender_off`/`drift`).
    pub reason: Option<String>,
    /// Controlling authority (`DF-39`, present iff `state == ManagedElsewhere`).
    pub owner: Option<PolicyOwner>,
    /// Desired policy value reported for this setting, if any.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "unknown"))]
    pub desired: Option<serde_json::Value>,
    /// Actual value observed on the device (or pre-repair value for `repaired`), if any.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "unknown"))]
    pub actual: Option<serde_json::Value>,
    /// Unmet dependency codes reported beside this setting (`DF-18`, `DF-23`, `DF-27`).
    pub unmet_dependencies: Vec<String>,
}

/// One device row in [`DefenderComplianceMatrixResponse`] (`DF-65`, `MT-127`, `MT-128`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct ComplianceDeviceSummary {
    /// Owning tenant identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub tenant_id: Id,
    /// Owning tenant name.
    pub tenant_name: String,
    /// Device's current site identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub site_id: Id,
    /// Device's current site name.
    pub site_name: String,
    /// Device identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Endpoint-reported hostname, if known (untrusted text, `PR-66`).
    pub hostname: Option<String>,
    /// Device's update ring.
    pub ring: DeviceRing,
    /// Whether the agent channel is connected now (heartbeats/presence, distinct from Defender report freshness).
    pub connected: bool,
    /// Server timestamp of the last agent heartbeat/activity, if any.
    pub last_seen_ms: Option<u64>,
    /// Revocation timestamp if revoked (`null` for active devices; non-null on archived tenant inspection).
    pub revoked_ms: Option<u64>,
    /// Computed 6-bucket compliance status at `evaluated_at_ms` (`DF-65`).
    pub status: ComplianceStatus,
    /// Present iff `status == Stale` (`Q-50`, `DF-65`).
    pub stale_reason: Option<ComplianceStaleReason>,
    /// Present iff `status == Unknown` (`DF-55`, `DF-65`).
    pub unknown_reason: Option<ComplianceUnknownReason>,
    /// Effective `drift_interval_minutes` (`15..=60`, default `30`) governing `stale_after_ms`.
    pub drift_interval_minutes: u16,
    /// Exact `Q-50` staleness threshold in milliseconds (`drift_interval_minutes * 132_000`).
    pub stale_after_ms: u64,
    /// Server receipt timestamp (ms) of the last Defender `policy.report`, if any.
    pub last_observation_received_ms: Option<u64>,
    /// Agent observation timestamp (ms) of the last Defender `policy.report`, if any.
    pub last_observation_collected_ms: Option<u64>,
    /// Time source reported by the agent for `last_observation_collected_ms`.
    pub last_observation_time_source: Option<InventoryTimeSource>,
    /// Whether the latest report's `policy_sha256` equals the device's current `compiled_policies.sha256`.
    pub policy_sha256_matches: bool,
    /// Last reported Defender running mode (`DF-12`), if known.
    pub defender_running_mode: Option<DefenderRunningMode>,
    /// Last reported `IsTamperProtected` (`DF-13`), if known.
    pub tamper_protected: Option<bool>,
    /// Last reported `TamperProtectionSource` (`DF-13`), if known.
    pub tamper_protection_source: Option<String>,
    /// Last reported signature age in whole UTC hours (`DF-14`), if known.
    pub signature_age_hours: Option<u64>,
    /// Whether Defender reported signatures were never updated (`DF-14`).
    pub signature_never_updated: bool,
    /// Per-`DF-56`-state setting counts from the latest Defender report.
    pub df56_counts: Df56Counts,
    /// Sorted distinct `DF-39` authorities currently owning one or more settings on this device.
    pub owners: Vec<PolicyOwner>,
    /// Number of settings with `state NOT IN ('compliant', 'not_applicable')` in the latest report.
    pub differing_count: u64,
    /// Field-by-field desired vs actual diffs for non-compliant/non-applicable settings on this device.
    pub differing_fields: Vec<ComplianceSettingDiff>,
}

/// Response body for `GET /api/v1/fleet/compliance/defender` and `GET /api/v1/tenants/{tenant_id}/compliance/defender`
/// (`DF-65`, `MT-127` to `MT-129`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DefenderComplianceMatrixResponse {
    /// Server wall-clock timestamp (ms) at which freshness and staleness were evaluated (`MT-128`).
    pub evaluated_at_ms: u64,
    /// Exact compliance counts across all devices in the `(tenant_id, site_id)` scope.
    pub totals: ComplianceRollupCounts,
    /// Per-tenant compliance rollups across authorized tenants in scope (derived from returned sites).
    pub tenants: Vec<ComplianceTenantSummary>,
    /// Per-site compliance rollups across authorized sites in scope (capped at `compliance_summary_sites_max`).
    pub sites: Vec<ComplianceSiteSummary>,
    /// `true` if more than `compliance_summary_sites_max` sites exist in scope (`totals` remains exact).
    pub sites_truncated: bool,
    /// One paginated slice of devices matching all active filters, ordered by `device_id ASC`.
    pub devices: Vec<ComplianceDeviceSummary>,
    /// Keyset cursor (`device_id`) to pass as `after=` for the next page, or `null` at end.
    pub next_cursor: Option<String>,
}

/// One setting row in [`DeviceDefenderComplianceDetail`] (`DF-56`, `MT-128`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceComplianceSettingDetail {
    /// Canonical Defender setting key.
    pub setting: String,
    /// Reported `DF-56` compliance state.
    pub state: ComplianceState,
    /// Machine-readable reason, if any.
    pub reason: Option<String>,
    /// Controlling authority (`DF-39`, present iff `state == ManagedElsewhere`).
    pub owner: Option<PolicyOwner>,
    /// Desired policy value reported for this setting, if any.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "unknown"))]
    pub desired: Option<serde_json::Value>,
    /// Actual value observed on the device (or pre-repair value for `repaired`), if any.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "unknown"))]
    pub actual: Option<serde_json::Value>,
    /// Unmet dependency codes reported beside this setting (`DF-18`, `DF-23`, `DF-27`).
    pub unmet_dependencies: Vec<String>,
    /// Observation timestamp (ms) stored on this setting row, if any.
    pub collected_ms: Option<u64>,
    /// Time source stored on this setting row, if any.
    pub time_source: Option<InventoryTimeSource>,
    /// Server receipt timestamp (ms) stored on this setting row.
    pub reported_ms: u64,
}

/// Response body for `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/compliance` (`DF-65`, `MT-128`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceDefenderComplianceDetail {
    /// Server wall-clock timestamp (ms) at which freshness and staleness were evaluated (`MT-128`).
    pub evaluated_at_ms: u64,
    /// Owning tenant identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub tenant_id: Id,
    /// Owning tenant display name.
    pub tenant_name: String,
    /// Device's current site identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub site_id: Id,
    /// Device's current site display name.
    pub site_name: String,
    /// Device identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Endpoint-reported hostname, if known (untrusted text, `PR-66`).
    pub hostname: Option<String>,
    /// Device's update ring.
    pub ring: DeviceRing,
    /// Whether the agent channel is connected now.
    pub connected: bool,
    /// Server timestamp of the last agent heartbeat/activity, if any.
    pub last_seen_ms: Option<u64>,
    /// Revocation timestamp if revoked (`null` for active devices).
    pub revoked_ms: Option<u64>,
    /// Computed 6-bucket compliance status at `evaluated_at_ms` (`DF-65`).
    pub status: ComplianceStatus,
    /// Present iff `status == Stale` (`Q-50`, `DF-65`).
    pub stale_reason: Option<ComplianceStaleReason>,
    /// Present iff `status == Unknown` (`DF-55`, `DF-65`).
    pub unknown_reason: Option<ComplianceUnknownReason>,
    /// Effective `drift_interval_minutes` (`15..=60`, default `30`) governing `stale_after_ms`.
    pub drift_interval_minutes: u16,
    /// Exact `Q-50` staleness threshold in milliseconds (`drift_interval_minutes * 132_000`).
    pub stale_after_ms: u64,
    /// Lowercase hex SHA-256 of the device's current `compiled_policies.sha256`, if compiled.
    pub compiled_policy_sha256: Option<String>,
    /// Monotonic sequence number of the latest Defender `policy.report`, if any.
    pub report_sequence: Option<u64>,
    /// Schema version of the latest Defender `policy.report`, if any.
    pub report_schema_version: Option<String>,
    /// Lowercase hex SHA-256 of the policy evaluated by the latest report, if any.
    pub report_policy_sha256: Option<String>,
    /// Whether `report_policy_sha256` equals `compiled_policy_sha256`.
    pub policy_sha256_matches: bool,
    /// Server receipt timestamp (ms) of the latest Defender report, if any.
    pub last_observation_received_ms: Option<u64>,
    /// Agent observation timestamp (ms) of the latest Defender report, if any.
    pub last_observation_collected_ms: Option<u64>,
    /// Time source reported by the agent for `last_observation_collected_ms`.
    pub last_observation_time_source: Option<InventoryTimeSource>,
    /// Full Defender family observation (`DF-57`), if a report exists.
    pub observation: Option<DefenderReportObservation>,
    /// Per-`DF-56`-state setting counts for this device.
    pub df56_counts: Df56Counts,
    /// Sorted distinct `DF-39` authorities currently owning one or more settings on this device.
    pub owners: Vec<PolicyOwner>,
    /// Number of settings with `state NOT IN ('compliant', 'not_applicable')`.
    pub differing_count: u64,
    /// All stored `DF-56` setting rows ordered by `setting ASC`.
    pub settings: Vec<DeviceComplianceSettingDetail>,
}

// ---------------------------------------------------------------------------------------------------------
// Incident tracking and alerts (`docs/spec/alerting.md`, `AL-19`, `AL-20`, `MT-133`, `MT-134`, `P2.6c`)
// ---------------------------------------------------------------------------------------------------------

/// Status rollup counts returned alongside an alert listing (`AL-19`, `MT-133`).
///
/// Scoped by `(tenant_id, site_id, device_id, severity, kind)` independent of `state`/`status` filter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AlertStatusCounts {
    /// Active, unacknowledged, non-flapping incidents (`effective_status == open`).
    pub open: u64,
    /// Active, acknowledged, non-flapping incidents (`effective_status == acknowledged`).
    pub acknowledged: u64,
    /// Active incidents suppressed while flapping (`effective_status == suppressed`).
    pub suppressed: u64,
    /// Resolved incidents (`effective_status == resolved`).
    pub resolved: u64,
}

/// Summary row for one incident in fleet or tenant alert listings (`AL-19`, `MT-133`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AlertSummary {
    /// Incident identifier (`app.alerts.id`, `AL-4`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Owning tenant identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub tenant_id: Id,
    /// Owning tenant display name.
    pub tenant_name: String,
    /// Associated site identifier (always set for `device_offline`, set from device's site for device alerts).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub site_id: Option<Id>,
    /// Associated site display name, if any.
    pub site_name: Option<String>,
    /// Associated device identifier (`null` for site-grouped `device_offline` incidents).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub device_id: Option<Id>,
    /// Untrusted endpoint-reported hostname, if device-scoped and known (`AL-2`, `PR-66`).
    pub device_hostname: Option<String>,
    /// Machine-readable incident kind (`disk_space`, `device_offline`, `duplicate_identity`, etc.).
    pub kind: String,
    /// Incident severity (`info`, `warning`, `high`, `critical`).
    pub severity: AlertSeverity,
    /// Persisted lifecycle state (`open`, `acknowledged`, `resolved`).
    pub state: AlertState,
    /// Operator-facing derived status combining `state` and `flapping` (`AL-5`).
    pub effective_status: AlertEffectiveStatus,
    /// Whether outbound transition notifications are currently suppressed due to flapping (`AL-7`).
    pub flapping: bool,
    /// Server timestamp (ms) when flapping suppression began, if `flapping == true`.
    pub flapping_since_ms: Option<u64>,
    /// Whether fresh monitor observations stopped arriving past `stale_after_ms` (`Q-50`, `AL-8`).
    pub observation_stale: bool,
    /// Server timestamp (ms) when `observation_stale` was set, if `true`.
    pub observation_stale_ms: Option<u64>,
    /// Short human-readable title (untrusted endpoint text escaped on display, `AL-2`).
    pub title: String,
    /// Deduplicated occurrence count (`>= 1`, saturating at `i32::MAX`).
    pub occurrences: u32,
    /// Number of times this incident reopened in place within `reopen_window_ms` (`AL-6.3`).
    pub reopen_count: u32,
    /// Server timestamp (ms) when this incident first opened.
    pub opened_ms: u64,
    /// Server timestamp (ms) of the latest failing observation.
    pub last_seen_ms: u64,
    /// Operator who acknowledged this incident, if any.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub acknowledged_by: Option<Id>,
    /// Server timestamp (ms) when this incident was acknowledged, if any.
    pub acknowledged_ms: Option<u64>,
    /// Server timestamp (ms) when this incident resolved, if `state == resolved`.
    pub resolved_ms: Option<u64>,
    /// Machine-readable resolution reason, if known.
    pub resolved_reason: Option<AlertResolvedReason>,
    /// Latest immutable event identifier (`AL-4`), if any event has been recorded.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub last_event_id: Option<Id>,
    /// Latest immutable event sequence number (`0` for legacy pre-`0014` rows with no event yet).
    pub last_event_seq: u64,
    /// Monotonic lifecycle revision bumped on every transition (`>= 1`, `AL-5`).
    pub version: u64,
    /// Active (`recovered_at IS NULL`) offline device count for `device_offline` incidents (`0` otherwise).
    pub offline_member_count: u64,
}

/// One immutable incident transition row from `app.alert_events` (`AL-1`, `AL-4`, `AL-19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AlertEventInfo {
    /// Deterministic, restart-stable event identifier (`AL-4`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Parent incident identifier (`app.alerts.id`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub alert_id: Id,
    /// Strictly sequential per-incident event sequence (`>= 1`).
    pub seq: u64,
    /// Transition kind.
    pub event_kind: AlertEventKind,
    /// Incident lifecycle state immediately after this transition.
    pub state_after: AlertState,
    /// Incident severity at this transition.
    pub severity: AlertSeverity,
    /// Whether the incident was flapping immediately after this transition.
    pub flapping: bool,
    /// Whether outbound notification was suppressed by flapping/coalescing.
    pub suppressed: bool,
    /// Actor category that caused this transition.
    pub actor_kind: AlertActorKind,
    /// Actor identifier (`null` iff `actor_kind == system`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub actor_id: Option<Id>,
    /// Structured transition metadata (untrusted strings rendered strictly as text, `AL-2`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, unknown>"))]
    pub detail: serde_json::Value,
    /// Server timestamp (ms) when this transition occurred.
    pub occurred_ms: u64,
    /// Whether this transition is eligible for outbound notification delivery (`P2.6d`, `P2.6e`).
    pub notify_eligible: bool,
}

/// One device belonging to a site-grouped `device_offline` incident (`AL-17`, `AL-19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct SiteOfflineMemberInfo {
    /// Affected device identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Untrusted endpoint-reported hostname, if known (`PR-66`).
    pub hostname: Option<String>,
    /// Site identifier at which connectivity was lost.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub site_id: Id,
    /// Server timestamp (ms) when this device was marked offline on this incident.
    pub offline_since_ms: u64,
    /// Device's `last_seen_at` timestamp (ms) when it dropped offline.
    pub last_seen_ms: u64,
    /// Server timestamp (ms) when this device recovered (`null` while still offline).
    pub recovered_ms: Option<u64>,
    /// Number of times this device dropped during this incident lifecycle (`>= 1`).
    pub drop_count: u32,
}

/// Response body for `GET /api/v1/fleet/alerts` and `GET /api/v1/tenants/{tenant_id}/alerts` (`AL-19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AlertListResponse {
    /// Page of incidents ordered by `(opened_ms DESC, id DESC)`.
    pub alerts: Vec<AlertSummary>,
    /// Validated `<opened_ms>:<uuid>` cursor for the next page, if more rows exist.
    pub next_cursor: Option<String>,
    /// Exact status rollup counts for the non-state filters.
    pub totals: AlertStatusCounts,
}

/// Response body for `GET /api/v1/tenants/{tenant_id}/alerts/{alert_id}` (`AL-19`, `AL-20`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AlertDetailResponse {
    /// Incident summary fields.
    pub alert: AlertSummary,
    /// Canonical structured detail object (`app.alerts.detail`, untrusted endpoint strings escaped on display).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, unknown>"))]
    pub detail: serde_json::Value,
    /// Operator acknowledgement note, if provided (`AL-9`).
    pub acknowledged_note: Option<String>,
    /// Immutable transition history ordered by `seq DESC` (up to `100` inline).
    pub events: Vec<AlertEventInfo>,
    /// `true` when more than `100` events exist for this incident.
    pub events_truncated: bool,
    /// Affected devices for `device_offline` incidents (active first, then `offline_since DESC, device_id ASC`,
    /// up to `200` inline; empty for non-site-grouped alerts).
    pub offline_members: Vec<SiteOfflineMemberInfo>,
    /// `true` when more than `200` offline members exist (fetch full set via `/members`).
    pub offline_members_truncated: bool,
}

/// Response body for `GET /api/v1/tenants/{tenant_id}/alerts/{alert_id}/members` (`AL-19`, `AL-20`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct SiteOfflineMembersPage {
    /// Page of site-offline members ordered active first, then `offline_since DESC, device_id ASC`.
    pub members: Vec<SiteOfflineMemberInfo>,
    /// Validated `<0|1>:<offline_since_ms>:<device_id>` cursor for the next page, if more rows exist.
    pub next_cursor: Option<String>,
}

/// Request body for `POST /api/v1/tenants/{tenant_id}/alerts/{alert_id}/acknowledge` (`AL-9`, `AL-19`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct AcknowledgeAlertRequest {
    /// Optional operator note (`1..=512` UTF-8 bytes when present; empty string rejected `400`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub note: Option<String>,
}

impl AcknowledgeAlertRequest {
    /// Validates the acknowledgement request (`AL-9`).
    ///
    /// # Errors
    ///
    /// [`crate::DecodeError::Invalid`] if `note` is present and empty, exceeds 512 bytes, or contains NUL /
    /// disallowed control characters.
    pub fn validate(&self) -> Result<(), crate::DecodeError> {
        if let Some(note) = &self.note {
            validate_ack_note(note)?;
        }
        Ok(())
    }
}

/// Response body for `POST /api/v1/tenants/{tenant_id}/alerts/{alert_id}/acknowledge` (`AL-19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AcknowledgeAlertResponse {
    /// Updated incident summary (`state == acknowledged`).
    pub alert: AlertSummary,
    /// Newly recorded immutable `acknowledged` event with its stable `event_id`.
    pub event: AlertEventInfo,
}

// ---------------------------------------------------------------------------------------------------------
// Alert route CRUD, channel configs, sealed-secret inputs, and delivery inspection (`AL-31`–`AL-36`, `MT-138`)
// ---------------------------------------------------------------------------------------------------------

/// Deserializes an optional `PATCH` field that may be omitted (`None`) but rejects explicit `null` (`AL-32`).
fn some_non_null<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// TLS transport mode for an SMTP alert route (`AL-31.6`, `AL-32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum SmtpTlsMode {
    /// Implicit TLS (SMTPS) on port `465`.
    ImplicitTls,
    /// Explicit STARTTLS upgrade on port `587`.
    Starttls,
}

impl SmtpTlsMode {
    /// Wire and stored JSON string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ImplicitTls => "implicit_tls",
            Self::Starttls => "starttls",
        }
    }
}

/// Non-secret per-channel alert route configuration (`AL-31`, `AL-32`).
///
/// Secrets (signing secrets, Discord/Slack webhook URLs, access tokens, API keys, SMTP passwords) are NEVER
/// placed here; they travel in [`AlertRouteSecretInput`] and are stored sealed in `app.alert_routes.secret_sealed`.
/// `Debug` prints only the channel variant name (`AL-28`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(tag = "channel", rename_all = "snake_case", deny_unknown_fields)]
pub enum AlertRouteConfig {
    /// JSON webhook route (`AL-31.1`, active in `P2.6e` Session 1).
    Webhook {
        /// HTTPS destination URL (`1..=2_048` B, validated against `AL-23` and `AL-24`).
        url: String,
    },
    /// Discord webhook route (`AL-31.2`, adapter in `P2.6e` Session 2; webhook URL stored sealed).
    Discord {
        /// Optional trimmed display username (`1..=80` UTF-8 B, no control characters).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
        username: Option<String>,
    },
    /// Slack incoming webhook route (`AL-31.3`, adapter in `P2.6e` Session 3; webhook URL stored sealed).
    Slack {},
    /// ntfy push notification route (`AL-31.4`, adapter in `P2.6e` Session 4).
    Ntfy {
        /// HTTPS ntfy server base URL normalized with no trailing `/` (`AL-23`/`AL-24`).
        server_url: String,
        /// Target ntfy topic (`1..=64` ASCII `[A-Za-z0-9_-]`).
        topic: String,
    },
    /// Pushover push notification route (`AL-31.5`, adapter in `P2.6e` Session 5; token & user key stored sealed).
    Pushover {
        /// Optional Pushover device name (`1..=25` ASCII `[A-Za-z0-9_-]`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
        device: Option<String>,
        /// Optional Pushover sound name (`1..=32` ASCII `[a-z0-9_-]`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
        sound: Option<String>,
    },
    /// SMTP email route (`AL-31.6`, adapter in `P2.6e` Session 6; optional AUTH password stored sealed).
    Smtp {
        /// Mail server hostname or public IP literal (`AL-23.4`, `AL-24`).
        host: String,
        /// Mail submission port: strictly `465` (`implicit_tls`) or `587` (`starttls`).
        port: u16,
        /// TLS negotiation mode matching `port`.
        tls_mode: SmtpTlsMode,
        /// Sender mailbox (`local@domain`, `3..=254` ASCII).
        from_address: String,
        /// `1..=20` distinct recipient mailboxes.
        to_addresses: Vec<String>,
        /// Optional SMTP AUTH username (`1..=256` UTF-8 B; requires sealed password when present).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
        username: Option<String>,
    },
}

impl fmt::Debug for AlertRouteConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertRouteConfig").field("channel", &self.channel()).finish_non_exhaustive()
    }
}

impl AlertRouteConfig {
    /// Channel discriminant for this configuration.
    #[must_use]
    pub const fn channel(&self) -> AlertChannel {
        match self {
            Self::Webhook { .. } => AlertChannel::Webhook,
            Self::Discord { .. } => AlertChannel::Discord,
            Self::Slack {} => AlertChannel::Slack,
            Self::Ntfy { .. } => AlertChannel::Ntfy,
            Self::Pushover { .. } => AlertChannel::Pushover,
            Self::Smtp { .. } => AlertChannel::Smtp,
        }
    }

    /// Encodes the non-secret channel configuration as canonical JSON for `app.alert_routes.config`
    /// without duplicating `"channel"` (`AL-30.1`, `AL-31`).
    #[must_use]
    pub fn to_stored_json(&self) -> String {
        use crate::json::{Value as JsonValue, to_canonical};
        let mut map = BTreeMap::new();
        match self {
            Self::Webhook { url } => {
                map.insert("url".to_owned(), JsonValue::Str(url.clone()));
            }
            Self::Discord { username } => {
                if let Some(u) = username {
                    map.insert("username".to_owned(), JsonValue::Str(u.clone()));
                }
            }
            Self::Slack {} => {}
            Self::Ntfy { server_url, topic } => {
                map.insert("server_url".to_owned(), JsonValue::Str(server_url.clone()));
                map.insert("topic".to_owned(), JsonValue::Str(topic.clone()));
            }
            Self::Pushover { device, sound } => {
                if let Some(d) = device {
                    map.insert("device".to_owned(), JsonValue::Str(d.clone()));
                }
                if let Some(s) = sound {
                    map.insert("sound".to_owned(), JsonValue::Str(s.clone()));
                }
            }
            Self::Smtp { host, port, tls_mode, from_address, to_addresses, username } => {
                map.insert("from_address".to_owned(), JsonValue::Str(from_address.clone()));
                map.insert("host".to_owned(), JsonValue::Str(host.clone()));
                map.insert("port".to_owned(), JsonValue::Int(i64::from(*port)));
                map.insert("tls_mode".to_owned(), JsonValue::Str(tls_mode.as_str().to_owned()));
                map.insert(
                    "to_addresses".to_owned(),
                    JsonValue::Array(to_addresses.iter().map(|addr| JsonValue::Str(addr.clone())).collect()),
                );
                if let Some(u) = username {
                    map.insert("username".to_owned(), JsonValue::Str(u.clone()));
                }
            }
        }
        let bytes = to_canonical(&JsonValue::Object(map));
        String::from_utf8(bytes).unwrap_or_else(|_| "{}".to_owned())
    }

    /// Reconstructs an [`AlertRouteConfig`] from `app.alert_routes.channel` and `app.alert_routes.config::text`
    /// (`AL-31`, `AL-33`).
    ///
    /// # Errors
    ///
    /// [`crate::DecodeError::Invalid`] if the stored JSON is malformed, contains `"channel"`, or violates the
    /// channel's schema.
    pub fn from_stored_json(channel: AlertChannel, raw: &str) -> Result<Self, crate::DecodeError> {
        use crate::json::{Value as JsonValue, from_value, parse};
        let parsed = parse(raw.as_bytes(), ALERT_ROUTE_REQUEST_BYTES)?;
        let JsonValue::Object(mut map) = parsed else {
            return Err(crate::DecodeError::Invalid);
        };
        if map.contains_key("channel") {
            return Err(crate::DecodeError::Invalid);
        }
        map.insert("channel".to_owned(), JsonValue::Str(channel.as_str().to_owned()));
        from_value(JsonValue::Object(map))
    }
}

/// Write-only secret input for an alert route (`AL-31`, `AL-32`, `TM-34`).
///
/// Sealed under `SealedPlace::AlertRouteSecret` and never returned in any API response, audit entry, or log.
/// `Debug` redacts every secret value (`PR-144`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(tag = "channel", rename_all = "snake_case", deny_unknown_fields)]
pub enum AlertRouteSecretInput {
    /// Optional HMAC-SHA256 signing secret for JSON webhooks (`AL-30.1`, `AL-31.1`).
    Webhook {
        /// Non-empty signing secret (`1..=512` UTF-8 B, no ASCII control characters).
        signing_secret: String,
    },
    /// Required bearer webhook URL for Discord (`AL-31.2`).
    Discord {
        /// Full Discord webhook HTTPS URL (`https://discord.com/api/webhooks/<id>/<token>`).
        webhook_url: String,
    },
    /// Required bearer webhook URL for Slack (`AL-31.3`).
    Slack {
        /// Full Slack incoming webhook HTTPS URL (`https://hooks.slack.com/services/...`).
        webhook_url: String,
    },
    /// Optional Bearer access token for ntfy (`AL-31.4`).
    Ntfy {
        /// ntfy Bearer access token (`1..=512` visible ASCII bytes).
        access_token: String,
    },
    /// Required Pushover application token and user/group key (`AL-31.5`).
    Pushover {
        /// Pushover application API token (`1..=64` ASCII `[A-Za-z0-9]`).
        api_token: String,
        /// Pushover user or group key (`1..=64` ASCII `[A-Za-z0-9]`).
        user_key: String,
    },
    /// Optional SMTP AUTH password paired with `config.username` (`AL-31.6`).
    Smtp {
        /// SMTP AUTH password (`1..=512` UTF-8 B, no control characters).
        password: String,
    },
}

impl fmt::Debug for AlertRouteSecretInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertRouteSecretInput")
            .field("channel", &self.channel())
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl AlertRouteSecretInput {
    /// Channel discriminant for this secret payload.
    #[must_use]
    pub const fn channel(&self) -> AlertChannel {
        match self {
            Self::Webhook { .. } => AlertChannel::Webhook,
            Self::Discord { .. } => AlertChannel::Discord,
            Self::Slack { .. } => AlertChannel::Slack,
            Self::Ntfy { .. } => AlertChannel::Ntfy,
            Self::Pushover { .. } => AlertChannel::Pushover,
            Self::Smtp { .. } => AlertChannel::Smtp,
        }
    }

    /// Encodes the secret into its canonical UTF-8 JSON envelope for sealing under `SealedPlace::AlertRouteSecret`
    /// (`AL-30.1`, `AL-31`). Callers should zeroize the returned buffer after sealing.
    #[must_use]
    pub fn to_sealed_json_bytes(&self) -> Vec<u8> {
        use crate::json::{Value as JsonValue, to_canonical};
        let mut map = BTreeMap::new();
        match self {
            Self::Webhook { signing_secret } => {
                map.insert("signing_secret".to_owned(), JsonValue::Str(signing_secret.clone()));
            }
            Self::Discord { webhook_url } | Self::Slack { webhook_url } => {
                map.insert("webhook_url".to_owned(), JsonValue::Str(webhook_url.clone()));
            }
            Self::Ntfy { access_token } => {
                map.insert("access_token".to_owned(), JsonValue::Str(access_token.clone()));
            }
            Self::Pushover { api_token, user_key } => {
                map.insert("api_token".to_owned(), JsonValue::Str(api_token.clone()));
                map.insert("user_key".to_owned(), JsonValue::Str(user_key.clone()));
            }
            Self::Smtp { password } => {
                map.insert("password".to_owned(), JsonValue::Str(password.clone()));
            }
        }
        to_canonical(&JsonValue::Object(map))
    }
}

/// Explicit 3-state secret update directive for `PATCH /api/v1/tenants/{tenant_id}/alert-routes/{route_id}`
/// (`AL-32`).
///
/// Uses empty struct variants `Keep {}` and `Clear {}` so `deny_unknown_fields` rejects extra properties.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum AlertRouteSecretUpdate {
    /// Leave the stored sealed secret unchanged.
    Keep {},
    /// Remove the stored sealed secret (refused `400` on channels where a secret is required).
    Clear {},
    /// Replace the stored sealed secret with a newly sealed value matching the route's channel.
    Replace {
        /// New secret payload matching the route's channel.
        secret: AlertRouteSecretInput,
    },
}

impl fmt::Debug for AlertRouteSecretUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Keep {} => f.write_str("AlertRouteSecretUpdate::Keep"),
            Self::Clear {} => f.write_str("AlertRouteSecretUpdate::Clear"),
            Self::Replace { secret } => f
                .debug_struct("AlertRouteSecretUpdate::Replace")
                .field("channel", &secret.channel())
                .field("secret", &"<redacted>")
                .finish(),
        }
    }
}

/// Request body for `POST /api/v1/tenants/{tenant_id}/alert-routes` (`AL-31`–`AL-33`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct CreateAlertRouteRequest {
    /// Tenant-unique route name (`1..=128` trimmed UTF-8 B, no control characters).
    pub name: String,
    /// Minimum incident severity delivered by this route.
    pub min_severity: AlertSeverity,
    /// Whether the route starts enabled.
    pub enabled: bool,
    /// Channel-tagged non-secret configuration (`AL-31`).
    pub config: AlertRouteConfig,
    /// Optional (or channel-required) write-only secret payload matching `config.channel()`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub secret: Option<AlertRouteSecretInput>,
}

impl fmt::Debug for CreateAlertRouteRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateAlertRouteRequest")
            .field("name", &self.name)
            .field("channel", &self.config.channel())
            .field("min_severity", &self.min_severity)
            .field("enabled", &self.enabled)
            .field("has_secret", &self.secret.is_some())
            .finish()
    }
}

/// Request body for `PATCH /api/v1/tenants/{tenant_id}/alert-routes/{route_id}` (`AL-32`, `AL-33`).
///
/// Every field may be omitted (unchanged) but explicit `null` is rejected (`400 bad_request`). At least one field
/// must be provided.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct UpdateAlertRouteRequest {
    /// Replacement tenant-unique route name (`1..=128` trimmed UTF-8 B, no control characters).
    #[serde(default, deserialize_with = "some_non_null", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub name: Option<String>,
    /// Replacement minimum severity threshold.
    #[serde(default, deserialize_with = "some_non_null", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub min_severity: Option<AlertSeverity>,
    /// Replacement enabled flag.
    #[serde(default, deserialize_with = "some_non_null", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub enabled: Option<bool>,
    /// Replacement non-secret configuration (must match the route's existing channel).
    #[serde(default, deserialize_with = "some_non_null", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub config: Option<AlertRouteConfig>,
    /// Secret retention, clearing, or replacement directive.
    #[serde(default, deserialize_with = "some_non_null", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub secret_update: Option<AlertRouteSecretUpdate>,
}

impl UpdateAlertRouteRequest {
    /// Whether the request supplied zero fields (invalid on `PATCH`, `AL-32`).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.min_severity.is_none()
            && self.enabled.is_none()
            && self.config.is_none()
            && self.secret_update.is_none()
    }
}

impl fmt::Debug for UpdateAlertRouteRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateAlertRouteRequest")
            .field("has_name", &self.name.is_some())
            .field("min_severity", &self.min_severity)
            .field("enabled", &self.enabled)
            .field("config_channel", &self.config.as_ref().map(AlertRouteConfig::channel))
            .field("secret_update", &self.secret_update)
            .finish()
    }
}

/// Redacted tenant alert route representation returned by route CRUD endpoints (`AL-32`, `AL-33`).
///
/// Never includes secret material; surfaces only `has_secret` and redacted delivery health diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AlertRouteInfo {
    /// Route identifier (`app.alert_routes.id`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Tenant-unique route display name.
    pub name: String,
    /// Channel kind (immutable after creation).
    pub channel: AlertChannel,
    /// Whether live delivery and test-send are enabled for `channel` in this server build (`AL-31.7`).
    pub channel_supported: bool,
    /// Minimum incident severity delivered by this route.
    pub min_severity: AlertSeverity,
    /// Whether this route receives new alert deliveries.
    pub enabled: bool,
    /// Channel-tagged non-secret configuration (`AL-31`).
    pub config: AlertRouteConfig,
    /// Whether a sealed secret is currently stored for this route (`secret_sealed IS NOT NULL`).
    pub has_secret: bool,
    /// Latest delivery health status (`delivered`, `retrying`, `permanent_failure`, or `null`).
    pub last_delivery_status: Option<String>,
    /// Server timestamp (ms) of the last successful delivery, if any.
    pub last_delivery_ms: Option<u64>,
    /// Server timestamp (ms) of the last permanent failure, if any.
    pub last_permanent_failure_ms: Option<u64>,
    /// Consecutive failures since last success (`>= 0`).
    pub consecutive_failures: u32,
    /// Total permanent failures recorded on this route (`>= 0`).
    pub permanent_failure_count: u32,
    /// Latest redacted closed-vocabulary error code, if any (`AL-28`).
    pub last_error_code: Option<String>,
    /// Latest redacted static diagnostic summary, if any (`AL-28`).
    pub last_error_summary: Option<String>,
    /// Server timestamp (ms) when this route was last updated.
    pub updated_ms: u64,
}

/// Redacted response body for `POST /api/v1/tenants/{tenant_id}/alert-routes/{route_id}/test` (`AL-28`, `AL-32`, `AL-34`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TestAlertRouteResponse {
    /// `true` iff the test notification was accepted by the remote receiver (`200..=299`).
    pub delivered: bool,
    /// HTTP status code returned by the remote receiver, if an HTTP response was received.
    pub http_status: Option<u16>,
    /// Closed-vocabulary redacted error code when `delivered == false` (`AL-28`).
    pub error_code: Option<String>,
    /// Static redacted diagnostic summary when `delivered == false` (`AL-28`).
    pub error_summary: Option<String>,
}

/// One persisted per-route delivery attempt returned by `GET /api/v1/tenants/{tenant_id}/alerts/{alert_id}/deliveries`
/// (`AL-32`, `AL-33`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AlertDeliveryInfo {
    /// Deterministic delivery identifier (`app.alert_deliveries.id`).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub id: Id,
    /// Parent incident identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub alert_id: Id,
    /// Immutable alert event identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub alert_event_id: Id,
    /// Target alert route identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub alert_route_id: Id,
    /// Display name of the target alert route.
    pub route_name: String,
    /// Channel kind of the target alert route.
    pub channel: AlertChannel,
    /// Current delivery lifecycle status.
    pub status: AlertDeliveryStatus,
    /// Completed delivery attempts so far.
    pub attempt_count: u32,
    /// Maximum attempts permitted for this delivery.
    pub max_attempts: u32,
    /// Rate-limit deferrals recorded so far.
    pub rate_limit_deferrals: u32,
    /// Next scheduled attempt timestamp (ms), if `pending` or `retrying`.
    pub next_attempt_ms: Option<u64>,
    /// HTTP status from the latest attempt, if any.
    pub last_http_status: Option<u16>,
    /// Latest redacted closed-vocabulary error code, if any (`AL-28`).
    pub last_error_code: Option<String>,
    /// Latest redacted static diagnostic summary, if any (`AL-28`).
    pub last_error_summary: Option<String>,
    /// Server timestamp (ms) when this delivery was queued.
    pub created_ms: u64,
    /// Server timestamp (ms) when this delivery was last updated.
    pub updated_ms: u64,
    /// Server timestamp (ms) when this delivery reached a terminal state, if terminal.
    pub completed_ms: Option<u64>,
}

/// Response body for `GET /api/v1/tenants/{tenant_id}/alerts/{alert_id}/deliveries` (`AL-32`, `AL-33`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AlertDeliveryListResponse {
    /// Delivery rows ordered by `(created_ms DESC, id DESC)`.
    pub deliveries: Vec<AlertDeliveryInfo>,
    /// `true` when more delivery rows exist beyond the requested `limit`.
    pub truncated: bool,
}

/// The whole of `web/src/lib/api/types.ts`: a header, then every type's declaration.
#[cfg(any(test, feature = "typescript"))]
#[must_use]
pub fn typescript() -> String {
    use ts_rs::{Config, TS};

    // An integer on the wire is never above 2^53 − 1 (PR-11), so it is a TypeScript `number`, not a `bigint`.
    let config = Config::new().with_large_int("number");
    let declarations = [
        Arch::decl(&config),
        OsFamily::decl(&config),
        Role::decl(&config),
        ApiError::decl(&config),
        HealthStatus::decl(&config),
        Health::decl(&config),
        SignInRequest::decl(&config),
        StepUpRequest::decl(&config),
        ChangePasswordRequest::decl(&config),
        OperatorSelf::decl(&config),
        TenantMembership::decl(&config),
        SessionInfo::decl(&config),
        CreateTenantRequest::decl(&config),
        TenantInfo::decl(&config),
        SetTenantRoleRequest::decl(&config),
        AuditEvent::decl(&config),
        Page::<ts_rs::Dummy>::decl(&config),
        EmptyRequest::decl(&config),
        PasskeyAssertionRequest::decl(&config),
        PasskeyRegistrationRequest::decl(&config),
        ConfirmTotpRequest::decl(&config),
        CreateOperatorRequest::decl(&config),
        ChangeOperatorRequest::decl(&config),
        IssueSetupTokenRequest::decl(&config),
        SetupRequest::decl(&config),
        SetupPasskeyRegistrationRequest::decl(&config),
        SetupPasskeyConfirmRequest::decl(&config),
        SetupPasswordRequest::decl(&config),
        SetupPasswordConfirmRequest::decl(&config),
        PublicKeyType::decl(&config),
        Requirement::decl(&config),
        AttestationPreference::decl(&config),
        PasskeyDescriptor::decl(&config),
        PasskeyRequestOptions::decl(&config),
        PasskeyRelyingParty::decl(&config),
        PasskeyUser::decl(&config),
        PasskeyParameters::decl(&config),
        PasskeyAuthenticatorSelection::decl(&config),
        PasskeyCreationOptions::decl(&config),
        PasskeyAssertionCeremony::decl(&config),
        PasskeyRegistrationCeremony::decl(&config),
        PasskeyAlgorithm::decl(&config),
        PasskeyInfo::decl(&config),
        AccountFactors::decl(&config),
        PendingTotp::decl(&config),
        OperatorInfo::decl(&config),
        CreatedOperator::decl(&config),
        IssuedSetupToken::decl(&config),
        Capability::decl(&config),
        Timezone::decl(&config),
        DeviceRing::decl(&config),
        CreateSiteRequest::decl(&config),
        RenameSiteRequest::decl(&config),
        SiteInfo::decl(&config),
        CreateEnrollmentTokenRequest::decl(&config),
        EnrollmentTokenInfo::decl(&config),
        CreatedEnrollmentToken::decl(&config),
        DeviceSummary::decl(&config),
        DeviceInfo::decl(&config),
        TenantSummary::decl(&config),
        ArchivedTenant::decl(&config),
        FleetDeviceInfo::decl(&config),
        InventorySection::decl(&config),
        InventoryTimeSource::decl(&config),
        ObservationStatus::decl(&config),
        Observed::<ts_rs::Dummy>::decl(&config),
        TriState::decl(&config),
        BiosInfo::decl(&config),
        CpuInfo::decl(&config),
        MemoryInfo::decl(&config),
        DiskMediaType::decl(&config),
        SmartStatus::decl(&config),
        PhysicalDisk::decl(&config),
        BitLockerConversionStatus::decl(&config),
        BitLockerProtectionStatus::decl(&config),
        BitLockerLockStatus::decl(&config),
        BitLockerVolume::decl(&config),
        VolumeInfo::decl(&config),
        TpmInfo::decl(&config),
        FirmwareKind::decl(&config),
        FirmwareInfo::decl(&config),
        HardwareInventory::decl(&config),
        OsDetail::decl(&config),
        ActivationStatus::decl(&config),
        LicenseChannel::decl(&config),
        OsActivation::decl(&config),
        JoinKind::decl(&config),
        DirectoryJoin::decl(&config),
        PendingRebootReason::decl(&config),
        PendingReboot::decl(&config),
        OsInventory::decl(&config),
        AdapterKind::decl(&config),
        AdapterStatus::decl(&config),
        NetworkAdapter::decl(&config),
        NetworkInventory::decl(&config),
        SoftwareScope::decl(&config),
        SoftwareArch::decl(&config),
        SoftwareSource::decl(&config),
        SoftwarePackage::decl(&config),
        UnloadedProfilesSummary::decl(&config),
        SoftwareInventory::decl(&config),
        ServiceState::decl(&config),
        ServiceStartType::decl(&config),
        ServiceInfo::decl(&config),
        ServicesInventory::decl(&config),
        PrincipalType::decl(&config),
        AccountSource::decl(&config),
        LocalAdmin::decl(&config),
        SessionKind::decl(&config),
        SessionState::decl(&config),
        SignedInUser::decl(&config),
        LastSignedInUser::decl(&config),
        LastSignedInRecord::decl(&config),
        AccountsInventory::decl(&config),
        ReadinessCheckStatus::decl(&config),
        ReadinessCheck::decl(&config),
        Windows11Checks::decl(&config),
        Windows11Readiness::decl(&config),
        EsuStatus::decl(&config),
        EsuReadiness::decl(&config),
        SecureBootServicingStatus::decl(&config),
        SecureBoot2023Readiness::decl(&config),
        ReadinessInventory::decl(&config),
        InventorySectionData::decl(&config),
        InventorySectionSnapshot::<ts_rs::Dummy>::decl(&config),
        DeviceInventory::decl(&config),
        InventorySnapshot::decl(&config),
        DeviceInventorySection::decl(&config),
        InventoryHistoryEntry::decl(&config),
        SoftwareSearchHit::decl(&config),
        Interpreter::decl(&config),
        Stream::decl(&config),
        ScriptLibrary::decl(&config),
        ParameterType::decl(&config),
        ScriptParameter::decl(&config),
        CreateScriptRequest::decl(&config),
        CreateScriptVersionRequest::decl(&config),
        SetScriptApprovalRequest::decl(&config),
        ScriptInfo::decl(&config),
        ScriptVersionInfo::decl(&config),
        CreatedScript::decl(&config),
        JobState::decl(&config),
        RunLibraryScriptRequest::decl(&config),
        RunAdHocScriptRequest::decl(&config),
        SignAdHocScriptRequest::decl(&config),
        JobKind::decl(&config),
        JobUpdate::decl(&config),
        JobUpdateOutcome::decl(&config),
        OutcomeOperation::decl(&config),
        OutcomeState::decl(&config),
        JobSummary::decl(&config),
        JobInfo::decl(&config),
        CreatedJobs::decl(&config),
        CancelJobResponse::decl(&config),
        SigningKeyInfo::decl(&config),
        SigningKeyListInfo::decl(&config),
        TenantSigningInfo::decl(&config),
        UpdateTenantSigningRequest::decl(&config),
        RequireSignaturesRequest::decl(&config),
        Containment::decl(&config),
        TenantSignedModeInfo::decl(&config),
        DeviceSignedModeInfo::decl(&config),
        TrustChangeKind::decl(&config),
        TrustChangeState::decl(&config),
        TrustChangeInfo::decl(&config),
        TrustChangesPage::decl(&config),
        TrustPcsDownload::decl(&config),
        StoreTrustChangesRequest::decl(&config),
        TrustChangeLeftOutReason::decl(&config),
        TrustChangeLeftOut::decl(&config),
        TrustChangeRemoval::decl(&config),
        StoredTrustChanges::decl(&config),
        SignedStatementsDownload::decl(&config),
        WithdrawSignaturesRequest::decl(&config),
        RuleWithdrawalOutcome::decl(&config),
        RuleWithdrawalInfo::decl(&config),
        WithdrawnSignatures::decl(&config),
        WithdrawalPendingPc::decl(&config),
        SignatureWithdrawalInfo::decl(&config),
        SignatureWithdrawalsPage::decl(&config),
        SigningRequestState::decl(&config),
        CreatedSigningRequest::decl(&config),
        SigningRequestInfo::decl(&config),
        JobOutputPiece::decl(&config),
        JobOutputPage::decl(&config),
        JobStreamEnd::decl(&config),
        JobOutputStreamFrame::decl(&config),
        TerminalBytes::decl(&config),
        TerminalFromBrowser::decl(&config),
        TerminalToBrowser::decl(&config),
        TenantTerminalPolicy::decl(&config),
        TerminalShellName::decl(&config),
        SetTerminalPolicyRequest::decl(&config),
        PolicyRefusal::decl(&config),
        ApiPolicyTarget::decl(&config),
        RuleWeekday::decl(&config),
        RuleTriggerInfo::decl(&config),
        RuleInput::decl(&config),
        SaveRuleRequest::decl(&config),
        EnableRuleRequest::decl(&config),
        RuleStopCause::decl(&config),
        RuleStop::decl(&config),
        RuleSignatureInfo::decl(&config),
        PrepareRuleSigningRequest::decl(&config),
        SignRuleRequest::decl(&config),
        RuleSummary::decl(&config),
        RuleInfo::decl(&config),
        RuleRunTrigger::decl(&config),
        RuleRunState::decl(&config),
        RuleRunInfo::decl(&config),
        PolicyWeakeningPass::decl(&config),
        PolicyWeakeningKind::decl(&config),
        WindowsUpdateWarning::decl(&config),
        PolicyCompileErrorKind::decl(&config),
        PolicySummary::decl(&config),
        PolicyInfo::decl(&config),
        CreatePolicyRequest::decl(&config),
        UpdatePolicyRequest::decl(&config),
        PolicyUpdateResponse::decl(&config),
        PolicyAssignmentInfo::decl(&config),
        AssignPolicyRequest::decl(&config),
        PolicyAssignmentResponse::decl(&config),
        PolicyLevel::decl(&config),
        AttentionReason::decl(&config),
        Classification::decl(&config),
        EvidenceKind::decl(&config),
        IncompleteReason::decl(&config),
        PatchDecision::decl(&config),
        PatchSeverity::decl(&config),
        ScanResult::decl(&config),
        ScanTrigger::decl(&config),
        SourceKind::decl(&config),
        UpdateDecisionKind::decl(&config),
        UpdateDecisionEnd::decl(&config),
        UpdateOuterEffect::decl(&config),
        UpdateDecisionInfo::decl(&config),
        EndedUpdateDecisionInfo::decl(&config),
        DecideUpdateRequest::decl(&config),
        WithdrawUpdateDecisionRequest::decl(&config),
        DecideGlobalUpdateRequest::decl(&config),
        WithdrawGlobalUpdateDecisionRequest::decl(&config),
        PreviewUpdateDecisionRequest::decl(&config),
        PreviewGlobalUpdateDecisionRequest::decl(&config),
        RingCounts::decl(&config),
        ApprovalLimitInfo::decl(&config),
        OfferedUpdateInfo::decl(&config),
        ReleaseEvidenceInfo::decl(&config),
        UpdateDecisionChange::decl(&config),
        UpdateDecisionVoided::decl(&config),
        UpdateDecisionEffect::decl(&config),
        UpdateDecisionPreviewResponse::decl(&config),
        GlobalUpdateDecisionPreviewResponse::decl(&config),
        UpdateDecisionResponse::decl(&config),
        UpdateName::decl(&config),
        InstallUpdatesRequest::decl(&config),
        InstallUpdatesResponse::decl(&config),
        JobRestart::decl(&config),
        RestartDeviceRequest::decl(&config),
        RestartDeviceResponse::decl(&config),
        UpdateDecisionWithdrawalResponse::decl(&config),
        GlobalUpdateDecisionResponse::decl(&config),
        GlobalUpdateDecisionWithdrawalResponse::decl(&config),
        CreateUpdateExceptionRequest::decl(&config),
        UpdateExceptionInfo::decl(&config),
        PatchLatencyTargetsResponse::decl(&config),
        SetPatchLatencyTargetsRequest::decl(&config),
        TenantUpdateInfo::decl(&config),
        UpdateCause::decl(&config),
        DeviceUpdateInfo::decl(&config),
        DeviceSnapshotInfo::decl(&config),
        DeviceScanAttempt::decl(&config),
        DeviceUpdateWindow::decl(&config),
        RequestedRestartInfo::decl(&config),
        LastRestartInfo::decl(&config),
        UpdateAgentsResponse::decl(&config),
        DeviceUpdatesResponse::decl(&config),
        WindowsHoldState::decl(&config),
        WindowsHoldInfo::decl(&config),
        WindowsHoldDevice::decl(&config),
        WindowsHoldResponse::decl(&config),
        TagInfo::decl(&config),
        CreateTagRequest::decl(&config),
        UpdateTagRequest::decl(&config),
        TagUpdateResponse::decl(&config),
        DevicePlacementInfo::decl(&config),
        UpdateDevicePlacementRequest::decl(&config),
        DevicePlacementResponse::decl(&config),
        DeviceEffectivePolicy::decl(&config),
        PolicyPreviewRequest::decl(&config),
        PolicyPreviewFinding::decl(&config),
        DevicePolicyPreview::decl(&config),
        TargetPolicyPreview::decl(&config),
        PolicyPreviewResponse::decl(&config),
        GlobalPolicyInfo::decl(&config),
        PreviewGlobalPolicyRequest::decl(&config),
        GlobalPolicyPreviewFinding::decl(&config),
        GlobalPolicyPreviewResponse::decl(&config),
        UpdateGlobalPolicyRequest::decl(&config),
        GlobalPolicyUpdateResponse::decl(&config),
        ExclusionKind::decl(&config),
        ComplianceState::decl(&config),
        PolicyOwner::decl(&config),
        DefenderRunningMode::decl(&config),
        AntivirusRegistrationState::decl(&config),
        RegisteredAntivirus::decl(&config),
        UnlistedExclusionEntry::decl(&config),
        UnlistedExclusionBucket::decl(&config),
        DefenderReportObservation::decl(&config),
        ComplianceStatus::decl(&config),
        ComplianceStaleReason::decl(&config),
        ComplianceUnknownReason::decl(&config),
        Df56Counts::decl(&config),
        ComplianceRollupCounts::decl(&config),
        ComplianceTenantSummary::decl(&config),
        ComplianceSiteSummary::decl(&config),
        ComplianceSettingDiff::decl(&config),
        ComplianceDeviceSummary::decl(&config),
        DefenderComplianceMatrixResponse::decl(&config),
        DeviceComplianceSettingDetail::decl(&config),
        DeviceDefenderComplianceDetail::decl(&config),
        AlertSeverity::decl(&config),
        AlertChannel::decl(&config),
        AlertDeliveryStatus::decl(&config),
        AlertState::decl(&config),
        AlertEffectiveStatus::decl(&config),
        AlertEventKind::decl(&config),
        AlertResolvedReason::decl(&config),
        AlertActorKind::decl(&config),
        MonitorKind::decl(&config),
        AlertKind::decl(&config),
        AlertStatusCounts::decl(&config),
        AlertSummary::decl(&config),
        AlertEventInfo::decl(&config),
        SiteOfflineMemberInfo::decl(&config),
        AlertListResponse::decl(&config),
        AlertDetailResponse::decl(&config),
        SiteOfflineMembersPage::decl(&config),
        AcknowledgeAlertRequest::decl(&config),
        AcknowledgeAlertResponse::decl(&config),
        SmtpTlsMode::decl(&config),
        AlertRouteConfig::decl(&config),
        AlertRouteSecretInput::decl(&config),
        AlertRouteSecretUpdate::decl(&config),
        CreateAlertRouteRequest::decl(&config),
        UpdateAlertRouteRequest::decl(&config),
        AlertRouteInfo::decl(&config),
        TestAlertRouteResponse::decl(&config),
        AlertDeliveryInfo::decl(&config),
        AlertDeliveryListResponse::decl(&config),
        UninstallSource::decl(&config),
        UninstallMechanism::decl(&config),
        UninstallRecordActorKind::decl(&config),
        DeviceUninstallRequestStatus::decl(&config),
        UninstallActorInfo::decl(&config),
        DeviceUninstallRequestInfo::decl(&config),
        UninstallDeviceRequest::decl(&config),
        ProtectionExceptionsRequest::decl(&config),
        ProtectionExceptionsResponse::decl(&config),
        PolicyStatementRequest::decl(&config),
        PolicyStatementResponse::decl(&config),
        Exception::decl(&config),
        TenantExceptionItemStatus::decl(&config),
        TenantExceptionsStatus::decl(&config),
        ProtectionRefusingDevice::decl(&config),
        ProtectionRaisedDevice::decl(&config),
        ProtectionAwaitingDevice::decl(&config),
        TenantProtectionStatus::decl(&config),
        ProtectionWeakenedDevice::decl(&config),
        PolicyProtectionPreview::decl(&config),
        PrepareProtectionExceptionsRequest::decl(&config),
        PreparePolicyStatementRequest::decl(&config),
        PrepareRemoveAgentRequest::decl(&config),
        DeviceUninstallRequestResponse::decl(&config),
        DeviceUninstallRecord::decl(&config),
        DeviceUninstallHistoryResponse::decl(&config),
        RustDeskObservationStatus::decl(&config),
        RustDeskConfigSource::decl(&config),
        RustDeskRelayVerdictCode::decl(&config),
        RustDeskServiceState::decl(&config),
        RustDeskIdProblem::decl(&config),
        RustDeskRelayConfig::decl(&config),
        RemoteAccessCatalogEntry::decl(&config),
        TenantRemoteAccessPolicyResponse::decl(&config),
        UpdateTenantRemoteAccessPolicyRequest::decl(&config),
        DeviceRemoteAccessSummary::decl(&config),
        RustDeskConnectRequest::decl(&config),
        RustDeskConnectResponse::decl(&config),
    ];
    let mut out = String::from(
        "// Generated from crates/ownrmm-proto/src/api.rs. Do not edit: change the Rust types and run\n\
         // cargo run -p ownrmm-proto --locked --features typescript --example generate-typescript > web/src/lib/api/types.ts\n",
    );
    for declaration in declarations
        .into_iter()
        .chain(rollouts::declarations(&config))
        .chain(patch_compliance::declarations(&config))
        .chain(backups::backup_declarations(&config))
    {
        out.push_str("\nexport ");
        out.push_str(&declaration);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_generated_typescript_is_not_stale() {
        // `include_str!` reads the committed file when this test is compiled, so the check needs no file
        // access at run time and the crate stays pure.
        let committed = include_str!("../../../web/src/lib/api/types.ts");
        assert!(
            committed == typescript(),
            "web/src/lib/api/types.ts is stale. Regenerate it:\n\
             cargo run -p ownrmm-proto --locked --features typescript --example generate-typescript > web/src/lib/api/types.ts"
        );
    }

    /// RT-43: the forms of the browser's frames, and nothing beside them.
    #[test]
    fn rt_43_the_frames_of_the_browsers_connection() {
        let read = |text: &str| crate::json::decode::<TerminalFromBrowser>(text.as_bytes(), 8 * 1024);
        for frame in [
            r#"{"type":"open","shell":"powershell","cols":120,"rows":30}"#,
            r#"{"type":"input","offset":3,"data_b64":"ZGlyDQ"}"#,
            r#"{"type":"answer","offset":7,"data_b64":"G1sxOzFS"}"#,
            r#"{"type":"keep"}"#,
            r#"{"type":"resize","cols":80,"rows":25}"#,
            r#"{"type":"ack","received":16384}"#,
            r#"{"type":"close"}"#,
        ] {
            let parsed = read(frame).expect(frame);
            assert_eq!(serde_json::to_string(&parsed).expect("json"), frame);
            assert!(read(&frame.replacen('{', r#"{"more":1,"#, 1)).is_err(), "{frame} with a member more");
        }
        for broken in [
            r#"{"type":"open","shell":"bash","cols":120,"rows":30}"#,
            r#"{"type":"open","shell":"cmd","cols":120}"#,
            r#"{"type":"open","shell":"cmd","cols":-1,"rows":30}"#,
            r#"{"type":"input","offset":0,"data_b64":"ZGly="}"#,
            r#"{"type":"input","offset":0,"data_b64":null}"#,
            r#"{"type":"input","type":"input","offset":0,"data_b64":"ZGly"}"#,
            r#"{"type":"opened"}"#,
            r#"{}"#,
        ] {
            assert!(read(broken).is_err(), "{broken}");
        }
    }

    /// RT-40: neither what was typed nor what was printed is in debug output or in an error.
    #[test]
    fn rt_40_debug_and_errors_show_no_byte_of_a_terminal() {
        let data = TerminalBytes(crate::encoding::Bytes(b"hunter2".to_vec()));
        let typed = TerminalFromBrowser::Input { offset: 0, data_b64: data.clone() };
        let answer = TerminalFromBrowser::Answer { offset: 0, data_b64: data.clone() };
        let printed = TerminalToBrowser::Output { offset: 0, data_b64: data };
        for shown in [format!("{typed:?}"), format!("{answer:?}"), format!("{printed:?}")] {
            assert!(shown.contains("7 bytes") && !shown.contains("hunter2") && !shown.contains("104"), "{shown}");
        }
        let broken = r#"{"type":"input","offset":0,"data_b64":"hunter2 hunter2"}"#;
        let error = crate::json::decode::<TerminalFromBrowser>(broken.as_bytes(), 8 * 1024).expect_err("not base64url");
        assert!(!format!("{error} {error:?}").contains("hunter2"));
    }

    #[test]
    fn mt_155_a_rule_request_names_every_member_and_nothing_else() {
        let body = r#"{"name":"Nightly","library":"tenant","script_version_id":"0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9","parameters":{"DAYS":"hush"},"trigger":{"kind":"schedule","weekdays":["monday","sunday"],"local_minute":120,"time_zone":"Europe/Paris"},"target":{"level":"tenant"},"cooldown_s":3600,"cutoff_runs":5,"late_limit_s":3600,"job_life_s":86400,"enabled":true}"#;
        let read = |text: &str| crate::json::decode::<RuleInput>(text.as_bytes(), RULE_REQUEST_BYTES);
        let rule = read(body).expect("a rule");
        assert_eq!(serde_json::to_string(&rule).expect("json"), body);
        assert!(!format!("{rule:?}").contains("hush"), "Debug names a parameter and hides its value");
        let Ok(serde_json::Value::Object(whole)) = serde_json::from_str(body) else { panic!("an object") };
        for name in whole.keys() {
            let mut less = whole.clone();
            less.remove(name);
            assert!(read(&serde_json::to_string(&less).expect("json")).is_err(), "{name} may not be left out");
        }
        for (from, to) in [
            (r#""enabled":true"#, r#""enabled":true,"author_operator_id":"x""#),
            (r#""time_zone":"Europe/Paris""#, r#""time_zone":"Europe/Paris","alert_kind":"disk_space""#),
            (r#""local_minute":120"#, r#""local_minute":-1"#),
            (r#""cutoff_runs":5"#, r#""cutoff_runs":5.5"#),
            ("sunday", "someday"),
        ] {
            assert!(read(&body.replace(from, to)).is_err(), "{to}");
        }
        assert_eq!(RuleWeekday::ALL.map(|day| day as u8), [0, 1, 2, 3, 4, 5, 6], "Monday is the lowest bit");
    }

    #[test]
    fn the_wire_names_are_the_ones_the_typescript_declares() {
        assert_eq!(serde_json::to_string(&Role::SuperAdmin).expect("json"), "\"super_admin\"");
        assert_eq!(serde_json::to_string(&OsFamily::Macos).expect("json"), "\"macos\"");
        assert_eq!(serde_json::to_string(&Arch::X86_64).expect("json"), "\"x86_64\"");
        let health =
            Health { status: HealthStatus::Ok, revision: "abc".to_owned(), database: HealthStatus::Unavailable };
        assert_eq!(
            serde_json::to_string(&health).expect("json"),
            r#"{"status":"ok","revision":"abc","database":"unavailable"}"#
        );
        let typescript = typescript();
        for needle in [
            "step_up_until_ms: number | null",
            "role: Role | null",
            "detail: Record<string, unknown>",
            "actor_id: string | null",
            "tenant_id: string",
            "\"super_admin\"",
            "\"macos\"",
            "\"x86_64\"",
            "\"unavailable\"",
            "next_cursor: string | null",
            "export type Page<T>",
        ] {
            assert!(typescript.contains(needle), "{needle} is missing from:\n{typescript}");
        }
    }
    #[test]
    fn pr_144_a_request_that_holds_a_secret_shows_only_sizes() {
        let sign_in = SignInRequest {
            email: "ada@example.test".to_owned(),
            password: "correct horse battery".to_owned(),
            totp: "287082".to_owned(),
        };
        let shown = format!("{sign_in:?}");
        assert_eq!(shown, "SignInRequest { email_len: 16, password_len: 21, totp_len: 6 }");
        let shown = format!(
            "{:?} {:?}",
            StepUpRequest { totp: "287082".to_owned() },
            ChangePasswordRequest { new_password: "correct horse battery".to_owned() }
        );
        assert!(!shown.contains("287082") && !shown.contains("correct"), "{shown}");
    }

    /// `WU-59`, `WU-129`: what counts as a reason, and that a preview may leave the limit open and nothing else.
    #[test]
    fn wu_59_a_reason_is_one_line_and_a_preview_names_every_member() {
        assert!(is_update_reason("w") && is_update_reason(&"é".repeat(500)) && is_update_reason(" padded "));
        for bad in ["", " ", "\u{a0}", "a\nb", "a\tb", "a\u{7f}", "a\u{85}"] {
            assert!(!is_update_reason(bad), "{bad:?}");
        }
        assert!(!is_update_reason(&"é".repeat(501)));

        let read =
            |text: &str| crate::json::decode::<PreviewUpdateDecisionRequest>(text.as_bytes(), SMALL_REQUEST_BYTES);
        let whole = r#"{"kind":"decide","key":"kb:5","target":{"level":"tenant"},"decision":"approve","through_revision":null,"released_through_ms":null,"locked":false}"#;
        assert!(matches!(
            read(whole),
            Ok(PreviewUpdateDecisionRequest::Decide {
                decision: UpdateDecisionKind::Approve,
                through_revision: None,
                ..
            })
        ));
        for member in [r#","through_revision":null"#, r#","released_through_ms":null"#, r#","locked":false"#] {
            assert!(read(&whole.replace(member, "")).is_err(), "{member}");
        }
        assert!(read(&whole.replace("\"locked\":false", "\"locked\":false,\"reason\":\"x\"")).is_err());
        assert!(read(&whole.replace("through_revision\":null", "through_revision\":4294967296")).is_err());
        assert!(read(&whole.replace("through_revision\":null", "through_revision\":-1")).is_err());
    }

    #[test]
    fn a_request_is_read_by_the_one_parser_and_refuses_what_it_does_not_know() {
        let read = |text: &str| crate::json::decode::<SignInRequest>(text.as_bytes(), CREDENTIAL_REQUEST_BYTES);
        let good = r#"{"email":"ada@example.test","password":"correct horse battery","totp":"287082"}"#;
        assert_eq!(read(good).expect("a request").totp, "287082");
        for bad in [
            r#"{"email":"ada@example.test","password":"correct horse battery"}"#,
            r#"{"email":"ada@example.test","password":"correct horse battery","totp":287082}"#,
            r#"{"email":"ada@example.test","password":"correct horse battery","totp":"287082","remember":true}"#,
            r#"{"email":"a","email":"b","password":"correct horse battery","totp":"287082"}"#,
            "[]",
            "",
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
        let role = |text: &str| crate::json::decode::<SetTenantRoleRequest>(text.as_bytes(), SMALL_REQUEST_BYTES);
        assert_eq!(role(r#"{"email":"a@b","role":"auditor"}"#).expect("a request").role, Some(Role::Auditor));
        assert_eq!(role(r#"{"email":"a@b","role":null}"#).expect("a request").role, None);
        assert!(role(r#"{"email":"a@b","role":"owner"}"#).is_err());
        // Leaving the role out is not the same as `null`: it is refused.
        assert!(role(r#"{"email":"a@b"}"#).is_err());
        // An identifier in an answer is the 36 characters of PR-16.
        let info = TenantInfo {
            id: Id::from_bytes([7; 16]),
            name: "t".to_owned(),
            archived: false,
            role: Role::Auditor,
            signed_script_mode: true,
        };
        assert_eq!(
            serde_json::to_string(&info).expect("json"),
            r#"{"id":"07070707-0707-0707-0707-070707070707","name":"t","archived":false,"role":"auditor","signed_script_mode":true}"#
        );

        // MT-277: CreateTenantRequest defaults signed_script_mode to None (true on server), accepts bool,
        // refuses null and unknown fields.
        let create = |text: &str| crate::json::decode::<CreateTenantRequest>(text.as_bytes(), SMALL_REQUEST_BYTES);
        assert_eq!(create(r#"{"name":"Clinic"}"#).expect("omitted").signed_script_mode, None);
        assert_eq!(
            create(r#"{"name":"Clinic","signed_script_mode":true}"#).expect("true").signed_script_mode,
            Some(true)
        );
        assert_eq!(
            create(r#"{"name":"Clinic","signed_script_mode":false}"#).expect("false").signed_script_mode,
            Some(false)
        );
        assert!(create(r#"{"name":"Clinic","signed_script_mode":null}"#).is_err());
        assert!(create(r#"{"name":"Clinic","extra":true}"#).is_err());
    }

    #[test]
    fn oa_71_a_request_of_an_operator_account_is_read_strictly_and_takes_the_credential_whole() {
        let ceremony = "07070707-0707-0707-0707-070707070707";
        let read = |text: &str| crate::json::decode::<PasskeyAssertionRequest>(text.as_bytes(), PASSKEY_REQUEST_BYTES);
        // `credential` is a JSON object, and what is in it is not this type's to judge (OA-46).
        let good = format!(
            r#"{{"ceremony_id":"{ceremony}","credential":{{"id":"AQ","type":"public-key","more":[1,{{"deep":null}}]}}}}"#
        );
        let request = read(&good).expect("a request");
        assert_eq!(request.ceremony_id.as_str(), ceremony);
        assert_eq!(request.credential.0.len(), 3);
        assert!(
            read(&format!(r#"{{"ceremony_id":"{ceremony}","credential":{{}}}}"#)).is_ok(),
            "an empty object is read"
        );
        for bad in [
            format!(r#"{{"ceremony_id":"{ceremony}"}}"#),
            format!(r#"{{"ceremony_id":"{ceremony}","credential":null}}"#),
            format!(r#"{{"ceremony_id":"{ceremony}","credential":"e30"}}"#),
            format!(r#"{{"ceremony_id":"{ceremony}","credential":[]}}"#),
            format!(r#"{{"ceremony_id":"{ceremony}","credential":{{}},"label":"x"}}"#),
            r#"{"ceremony_id":"not an identifier","credential":{}}"#.to_owned(),
            // The one parser's rules hold inside the credential too: no fraction, no member twice.
            format!(r#"{{"ceremony_id":"{ceremony}","credential":{{"n":1.5}}}}"#),
            format!(r#"{{"ceremony_id":"{ceremony}","credential":{{"id":"a","id":"b"}}}}"#),
        ] {
            assert!(read(&bad).is_err(), "{bad}");
        }
        // A body over the bound is refused before it is parsed.
        let large =
            format!(r#"{{"ceremony_id":"{ceremony}","credential":{{"pad":"{}"}}}}"#, "a".repeat(PASSKEY_REQUEST_BYTES));
        assert!(read(&large).is_err());

        // `{}` and nothing else.
        let empty = |text: &str| crate::json::decode::<EmptyRequest>(text.as_bytes(), CREDENTIAL_REQUEST_BYTES);
        assert!(empty("{}").is_ok() && empty(r#"{"anything":1}"#).is_err() && empty("[]").is_err());

        // A member that may be `null` may not be left out, and nothing changes because one was (OA-22, OA-25).
        let create =
            |text: &str| crate::json::decode::<CreateOperatorRequest>(text.as_bytes(), CREDENTIAL_REQUEST_BYTES);
        let made = create(r#"{"email":"a@b","display_name":"A","is_super_admin":false,"setup_lifetime_s":null}"#);
        assert_eq!(made.expect("a request").setup_lifetime_s, None);
        let made = create(r#"{"email":"a@b","display_name":"A","is_super_admin":true,"setup_lifetime_s":600}"#);
        assert_eq!(made.expect("a request").setup_lifetime_s, Some(600));
        assert!(create(r#"{"email":"a@b","display_name":"A","is_super_admin":false}"#).is_err());
        assert!(create(r#"{"email":"a@b","display_name":"A","is_super_admin":false,"setup_lifetime_s":-1}"#).is_err());
        assert!(
            create(r#"{"email":"a@b","display_name":"A","is_super_admin":false,"setup_lifetime_s":"600"}"#).is_err()
        );
        let issue =
            |text: &str| crate::json::decode::<IssueSetupTokenRequest>(text.as_bytes(), CREDENTIAL_REQUEST_BYTES);
        assert!(issue(r#"{"recover":true,"setup_lifetime_s":null}"#).expect("a request").recover);
        assert!(issue(r#"{"setup_lifetime_s":null}"#).is_err(), "recovery is always something the request said");
        assert!(issue(r#"{"recover":false}"#).is_err());
        assert!(issue(r#"{"recover":null,"setup_lifetime_s":null}"#).is_err());
        let change =
            |text: &str| crate::json::decode::<ChangeOperatorRequest>(text.as_bytes(), CREDENTIAL_REQUEST_BYTES);
        let whole = r#"{"email":"a@b","display_name":"A","is_super_admin":false,"disabled":true}"#;
        assert!(change(whole).expect("a request").disabled);
        for member in ["email", "display_name", "is_super_admin", "disabled"] {
            let mut tree = crate::json::parse(whole.as_bytes(), CREDENTIAL_REQUEST_BYTES).expect("json");
            let crate::json::Value::Object(members) = &mut tree else { panic!("an object") };
            members.remove(member);
            assert!(crate::json::from_value::<ChangeOperatorRequest>(tree).is_err(), "without {member}");
        }
        // The setup routes take the token in the body, and refuse a member they do not know.
        let setup =
            |text: &str| crate::json::decode::<SetupPasswordConfirmRequest>(text.as_bytes(), CREDENTIAL_REQUEST_BYTES);
        let confirm = format!(r#"{{"setup_token":"t","ceremony_id":"{ceremony}","totp":"287082"}}"#);
        assert_eq!(setup(&confirm).expect("a request").totp, "287082");
        assert!(setup(&format!(r#"{{"ceremony_id":"{ceremony}","totp":"287082"}}"#)).is_err());
        assert!(
            setup(&format!(r#"{{"setup_token":"t","ceremony_id":"{ceremony}","totp":"287082","email":"a@b"}}"#))
                .is_err()
        );
    }

    #[test]
    fn pr_144_a_request_or_an_answer_of_an_operator_account_shows_no_token_code_password_or_credential() {
        let ceremony_id = Id::from_bytes([7; 16]);
        let mut members = serde_json::Map::new();
        members.insert("signature".to_owned(), serde_json::Value::String("c2VjcmV0LXNpZ25hdHVyZQ".to_owned()));
        let credential = CredentialJson(members);
        let token = "s3cr3t-setup-token-of-43-characters-exactly".to_owned();
        let operator = OperatorInfo {
            id: ceremony_id.clone(),
            email: "ada@example.test".to_owned(),
            display_name: "Ada".to_owned(),
            is_super_admin: false,
            disabled: false,
            password_totp: false,
            passkeys: 0,
            setup_expires_ms: Some(9),
        };
        let shown = [
            format!(
                "{:?}",
                PasskeyAssertionRequest { ceremony_id: ceremony_id.clone(), credential: credential.clone() }
            ),
            format!(
                "{:?}",
                PasskeyRegistrationRequest {
                    ceremony_id: ceremony_id.clone(),
                    label: "A label".to_owned(),
                    credential: credential.clone()
                }
            ),
            format!("{:?}", ConfirmTotpRequest { ceremony_id: ceremony_id.clone(), totp: "287082".to_owned() }),
            format!("{:?}", SetupRequest { setup_token: token.clone() }),
            format!(
                "{:?}",
                SetupPasskeyRegistrationRequest {
                    setup_token: token.clone(),
                    ceremony_id: ceremony_id.clone(),
                    label: "A label".to_owned(),
                    credential: credential.clone()
                }
            ),
            format!(
                "{:?}",
                SetupPasskeyConfirmRequest { setup_token: token.clone(), ceremony_id: ceremony_id.clone(), credential }
            ),
            format!(
                "{:?}",
                SetupPasswordRequest { setup_token: token.clone(), new_password: "correct horse battery".to_owned() }
            ),
            format!(
                "{:?}",
                SetupPasswordConfirmRequest {
                    setup_token: token.clone(),
                    ceremony_id: ceremony_id.clone(),
                    totp: "287082".to_owned()
                }
            ),
            format!(
                "{:?}",
                PendingTotp { ceremony_id, totp_secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_owned(), expires_ms: 1 }
            ),
            format!("{:?}", CreatedOperator { operator, setup_token: token.clone(), setup_expires_ms: 2 }),
            format!("{:?}", IssuedSetupToken { setup_token: token, setup_expires_ms: 3 }),
        ]
        .join("\n");
        for secret in ["s3cr3t", "287082", "correct horse", "c2VjcmV0", "GEZDGNBV", "A label", "ada@example.test"] {
            assert!(!shown.contains(secret), "{secret} is shown in:\n{shown}");
        }
        assert!(shown.contains("setup_token_len: 43") && shown.contains("totp_len: 6"), "{shown}");
        assert!(shown.contains("CredentialJson { members: 1 }"), "{shown}");
    }

    #[test]
    fn oa_60_the_options_are_written_in_the_json_a_browser_parses() {
        let descriptor = PasskeyDescriptor { kind: PublicKeyType::PublicKey, id: "AQID".to_owned() };
        let request = PasskeyRequestOptions {
            challenge: "Y2hhbGxlbmdl".to_owned(),
            timeout: 300_000,
            rp_id: "rmm.example.test".to_owned(),
            allow_credentials: vec![descriptor.clone()],
            user_verification: Requirement::Required,
        };
        // WebAuthn, section 5.1.9: the member names of `PublicKeyCredentialRequestOptionsJSON`.
        assert_eq!(
            serde_json::to_string(&request).expect("json"),
            r#"{"challenge":"Y2hhbGxlbmdl","timeout":300000,"rpId":"rmm.example.test","allowCredentials":[{"type":"public-key","id":"AQID"}],"userVerification":"required"}"#
        );
        let creation = PasskeyCreationOptions {
            rp: PasskeyRelyingParty { id: "rmm.example.test".to_owned(), name: "OwnRMM".to_owned() },
            user: PasskeyUser {
                id: "BwcHBwcHBwcHBwcHBwcHBw".to_owned(),
                name: "ada@example.test".to_owned(),
                display_name: "Ada".to_owned(),
            },
            challenge: "Y2hhbGxlbmdl".to_owned(),
            pub_key_cred_params: vec![
                PasskeyParameters { kind: PublicKeyType::PublicKey, alg: -7 },
                PasskeyParameters { kind: PublicKeyType::PublicKey, alg: -257 },
            ],
            timeout: 300_000,
            exclude_credentials: vec![descriptor],
            authenticator_selection: PasskeyAuthenticatorSelection {
                resident_key: Requirement::Required,
                require_resident_key: true,
                user_verification: Requirement::Required,
            },
            attestation: AttestationPreference::None,
        };
        // Section 5.1.8: `PublicKeyCredentialCreationOptionsJSON`, and OA-60's values.
        assert_eq!(
            serde_json::to_string(&creation).expect("json"),
            concat!(
                r#"{"rp":{"id":"rmm.example.test","name":"OwnRMM"},"#,
                r#""user":{"id":"BwcHBwcHBwcHBwcHBwcHBw","name":"ada@example.test","displayName":"Ada"},"#,
                r#""challenge":"Y2hhbGxlbmdl","#,
                r#""pubKeyCredParams":[{"type":"public-key","alg":-7},{"type":"public-key","alg":-257}],"#,
                r#""timeout":300000,"excludeCredentials":[{"type":"public-key","id":"AQID"}],"#,
                r#""authenticatorSelection":{"residentKey":"required","requireResidentKey":true,"userVerification":"required"},"#,
                r#""attestation":"none"}"#
            )
        );
        // An answer is written through the one encoder, as every message is.
        let answer = PasskeyAssertionCeremony { ceremony_id: Id::from_bytes([7; 16]), public_key: request };
        let bytes = crate::json::encode(&answer, CREDENTIAL_REQUEST_BYTES).expect("encoded");
        let back: PasskeyAssertionCeremony = crate::json::decode(&bytes, CREDENTIAL_REQUEST_BYTES).expect("decoded");
        assert_eq!(back, answer);
        assert_eq!(serde_json::to_string(&PasskeyAlgorithm::Es256).expect("json"), "\"ES256\"");
        assert_eq!(serde_json::to_string(&PasskeyAlgorithm::Rs256).expect("json"), "\"RS256\"");
        let typescript = typescript();
        for needle in [
            "rpId: string",
            "allowCredentials: Array<PasskeyDescriptor>",
            "pubKeyCredParams: Array<PasskeyParameters>",
            "displayName: string",
            "export type PublicKeyType = \"public-key\"",
            "export type PasskeyAlgorithm = \"ES256\" | \"RS256\"",
            "credential: Record<string, unknown>",
            "setup_lifetime_s: number | null",
            "setup_expires_ms: number | null",
            "last_used_ms: number | null",
            "public_key: PasskeyCreationOptions",
        ] {
            assert!(typescript.contains(needle), "{needle} is missing from:\n{typescript}");
        }
    }

    #[test]
    fn mt_102_site_token_and_lifecycle_requests_are_read_strictly_and_keep_secrets_out_of_debug() {
        let site = "07070707-0707-0707-0707-070707070707";
        let create_site = |text: &str| crate::json::decode::<CreateSiteRequest>(text.as_bytes(), SMALL_REQUEST_BYTES);
        assert_eq!(create_site(r#"{"name":"Main Clinic"}"#).expect("site").name, "Main Clinic");
        assert!(create_site(r#"{"name":"Main Clinic","extra":1}"#).is_err());
        assert!(create_site(r#"{}"#).is_err());

        let rename_site = |text: &str| crate::json::decode::<RenameSiteRequest>(text.as_bytes(), SMALL_REQUEST_BYTES);
        assert_eq!(rename_site(r#"{"name":"North Wing"}"#).expect("rename").name, "North Wing");
        assert!(rename_site(r#"{"name":"North Wing","id":"x"}"#).is_err());

        // CreateEnrollmentTokenRequest requires both `lifetime_s` and `max_uses` explicitly (null for default).
        let create_token =
            |text: &str| crate::json::decode::<CreateEnrollmentTokenRequest>(text.as_bytes(), SMALL_REQUEST_BYTES);
        let defaults = create_token(&format!(r#"{{"site_id":"{site}","lifetime_s":null,"max_uses":null}}"#))
            .expect("token with defaults");
        assert_eq!(defaults.site_id.as_str(), site);
        assert_eq!(defaults.lifetime_s, None);
        assert_eq!(defaults.max_uses, None);
        let explicit = create_token(&format!(r#"{{"site_id":"{site}","lifetime_s":3600,"max_uses":25}}"#))
            .expect("token with explicit limits");
        assert_eq!(explicit.lifetime_s, Some(3600));
        assert_eq!(explicit.max_uses, Some(25));
        for bad in [
            format!(r#"{{"site_id":"{site}","lifetime_s":null}}"#),
            format!(r#"{{"site_id":"{site}","max_uses":null}}"#),
            format!(r#"{{"site_id":"{site}","lifetime_s":-1,"max_uses":1}}"#),
            format!(r#"{{"site_id":"{site}","lifetime_s":60,"max_uses":1,"tenant_id":"{site}"}}"#),
            r#"{"site_id":"not-a-uuid","lifetime_s":null,"max_uses":null}"#.to_owned(),
        ] {
            assert!(create_token(&bad).is_err(), "{bad}");
        }

        // Q-46 / PR-144: CreatedEnrollmentToken never shows the enrollment token in Debug.
        let secret = crate::enroll::EnrollmentToken::from_random(&[0x5a; 32]).expose().to_owned();
        let created = CreatedEnrollmentToken {
            enrollment_token: EnrollmentTokenInfo {
                id: Id::from_bytes([1; 16]),
                site_id: Id::from_bytes([2; 16]),
                max_uses: 1,
                uses: 0,
                created_by: Id::from_bytes([3; 16]),
                created_ms: 1000,
                expires_ms: 87_400_000,
                revoked_ms: None,
            },
            token: secret.clone(),
        };
        let shown = format!("{created:?}");
        assert!(!shown.contains(&secret), "secret leaked in Debug: {shown}");
        assert!(!shown.contains("ownrmm-enroll-v1."), "token prefix leaked in Debug: {shown}");
        assert!(shown.contains(&format!("token_len: {}", secret.len())), "{shown}");

        // Ring wire names and generated TypeScript declarations.
        assert_eq!(serde_json::to_string(&DeviceRing::Canary).expect("json"), "\"canary\"");
        assert_eq!(serde_json::to_string(&DeviceRing::Standard).expect("json"), "\"standard\"");
        assert_eq!(serde_json::to_string(&DeviceRing::Critical).expect("json"), "\"critical\"");
        let typescript = typescript();
        for needle in [
            "export type DeviceRing = \"canary\" | \"standard\" | \"critical\"",
            "export type CreateSiteRequest =",
            "export type RenameSiteRequest =",
            "export type SiteInfo =",
            "export type CreateEnrollmentTokenRequest =",
            "export type EnrollmentTokenInfo =",
            "export type CreatedEnrollmentToken =",
            "export type DeviceSummary =",
            "export type DeviceInfo =",
            "capabilities: Record<string, Capability>",
            "export type TenantSummary =",
            "export type ArchivedTenant =",
            "export type FleetDeviceInfo =",
        ] {
            assert!(typescript.contains(needle), "{needle} is missing from:\n{typescript}");
        }
    }

    #[test]
    fn mt_107_inventory_typescript_declarations_are_exported() {
        let ts = typescript();
        for needle in [
            "export type InventorySection =",
            "export type InventoryTimeSource = \"server_estimate\" | \"device_wall_clock\"",
            "export type ObservationStatus =",
            "export type Observed<T> =",
            "export type TriState =",
            "export type HardwareInventory =",
            "export type OsInventory =",
            "export type NetworkInventory =",
            "export type SoftwareInventory =",
            "export type ServicesInventory =",
            "export type AccountsInventory =",
            "export type ReadinessInventory =",
            "export type InventorySectionData =",
            "export type InventorySectionSnapshot<T> =",
            "export type DeviceInventory =",
            "export type DeviceInventorySection =",
            "export type InventoryHistoryEntry =",
            "export type SoftwareSearchHit =",
        ] {
            assert!(ts.contains(needle), "{needle} is missing from:\n{ts}");
        }
    }

    #[test]
    fn pr_150_pr_155_pr_158_library_and_job_api_types_validate_and_redact_secrets() {
        // PR-155 state names including `granted`.
        assert_eq!(serde_json::to_string(&JobState::Granted).expect("json"), "\"granted\"");
        assert_eq!(serde_json::to_string(&JobState::FailedToStart).expect("json"), "\"failed_to_start\"");
        assert_eq!(serde_json::to_string(&ScriptLibrary::Global).expect("json"), "\"global\"");
        assert_eq!(serde_json::to_string(&ScriptLibrary::Tenant).expect("json"), "\"tenant\"");

        // PR-150 reserved names (exact + prefixes, case-insensitive).
        for reserved in [
            "PATH",
            "path",
            "Path",
            "ComSpec",
            "SystemRoot",
            "TEMP",
            "tmp",
            "LD_PRELOAD",
            "ld_library_path",
            "DYLD_INSERT_LIBRARIES",
            "PYTHONPATH",
            "PSModulePath",
            "OWNRMM_INTERNAL",
            "HTTP_PROXY",
        ] {
            assert!(is_reserved_env_name(reserved), "{reserved} must be reserved");
        }
        assert!(!is_reserved_env_name("TARGET_SERVICE"));
        assert!(!is_reserved_env_name("API_TOKEN"));
    }

    #[test]
    fn pr_150_tm_15_tm_49_coreclr_and_no_default_cwd_env_names_are_reserved() {
        for reserved in [
            "CORECLR_",
            "CORECLR_ENABLE_PROFILING",
            "CORECLR_PROFILER",
            "CORECLR_PROFILER_PATH",
            "CORECLR_PROFILER_PATH_32",
            "CORECLR_PROFILER_PATH_64",
            "CoreCLR_Profiler",
            "coreclr_profiler_path",
            "NoDefaultCurrentDirectoryInExePath",
            "NODEFAULTCURRENTDIRECTORYINEXEPATH",
            "nodefaultcurrentdirectoryinexepath",
        ] {
            assert!(is_reserved_env_name(reserved), "{reserved} must be reserved under PR-150");
            let param = ScriptParameter {
                name: reserved.to_owned(),
                kind: ParameterType::String,
                description: "Test".to_owned(),
                required: false,
                secret: false,
                default: None,
                min: None,
                max: None,
                max_len: None,
                choices: None,
            };
            assert!(param.validate().is_err(), "ScriptParameter::validate must reject {reserved}");
        }
        assert!(!is_reserved_env_name("MY_CORECLR_SETTING"));
    }

    #[test]
    fn pr_150_os_and_parameter_checks_still_run() {
        // OS / interpreter compatibility.
        assert!(validate_script_os_families(Interpreter::Powershell, &[OsFamily::Windows]).is_ok());
        assert!(validate_script_os_families(Interpreter::Powershell, &[OsFamily::Linux]).is_err());
        assert!(validate_script_os_families(Interpreter::Bash, &[OsFamily::Windows]).is_err());
        assert!(validate_script_os_families(Interpreter::Bash, &[OsFamily::Linux, OsFamily::Macos]).is_ok());
        assert!(validate_script_os_families(Interpreter::Osascript, &[OsFamily::Macos]).is_ok());
        assert!(validate_script_os_families(Interpreter::Osascript, &[OsFamily::Linux]).is_err());
        assert!(validate_script_os_families(Interpreter::Cmd, &[]).is_err());
        assert!(validate_script_os_families(Interpreter::Cmd, &[OsFamily::Windows, OsFamily::Windows]).is_err());

        // Typed parameter validation, case collisions and secret splitting.
        let params = vec![
            ScriptParameter {
                name: "RETRIES".to_owned(),
                kind: ParameterType::Integer,
                description: "Retry count".to_owned(),
                required: false,
                secret: false,
                default: Some("3".to_owned()),
                min: Some(1),
                max: Some(10),
                max_len: None,
                choices: None,
            },
            ScriptParameter {
                name: "MODE".to_owned(),
                kind: ParameterType::Choice,
                description: String::new(),
                required: true,
                secret: false,
                default: None,
                min: None,
                max: None,
                max_len: None,
                choices: Some(vec!["fast".to_owned(), "deep".to_owned()]),
            },
            ScriptParameter {
                name: "API_SECRET".to_owned(),
                kind: ParameterType::String,
                description: "Token".to_owned(),
                required: true,
                secret: true,
                default: None,
                min: None,
                max: None,
                max_len: Some(128),
                choices: None,
            },
        ];
        assert!(validate_script_parameters(&params, &[OsFamily::Windows]).is_ok());

        // Case-insensitive collision on Windows is rejected on save.
        let colliding = vec![
            ScriptParameter {
                name: "Foo".to_owned(),
                kind: ParameterType::String,
                description: String::new(),
                required: false,
                secret: false,
                default: None,
                min: None,
                max: None,
                max_len: None,
                choices: None,
            },
            ScriptParameter {
                name: "foo".to_owned(),
                kind: ParameterType::String,
                description: String::new(),
                required: false,
                secret: false,
                default: None,
                min: None,
                max: None,
                max_len: None,
                choices: None,
            },
        ];
        assert!(validate_script_parameters(&colliding, &[OsFamily::Windows]).is_err());
        assert!(validate_script_parameters(&colliding, &[OsFamily::Linux]).is_ok());

        // Resolution splits public and secret and enforces ranges.
        let mut supplied = BTreeMap::new();
        supplied.insert("MODE".to_owned(), "deep".to_owned());
        supplied.insert("API_SECRET".to_owned(), "super-secret-value".to_owned());
        let resolved = resolve_library_parameters(&params, &supplied, true).expect("resolved");
        assert_eq!(resolved.public_env.get("RETRIES").map(String::as_str), Some("3"));
        assert_eq!(resolved.public_env.get("MODE").map(String::as_str), Some("deep"));
        assert!(!resolved.public_env.contains_key("API_SECRET"));
        assert_eq!(resolved.secret_env, vec!["API_SECRET".to_owned()]);
        assert_eq!(resolved.secret_values.get("API_SECRET").map(String::as_str), Some("super-secret-value"));
        assert!(!format!("{resolved:?}").contains("super-secret-value"));

        // Out-of-range integer rejected.
        let mut bad = supplied.clone();
        bad.insert("RETRIES".to_owned(), "11".to_owned());
        assert!(resolve_library_parameters(&params, &bad, true).is_err());
        // Undeclared parameter rejected.
        let mut extra = supplied.clone();
        extra.insert("EXTRA".to_owned(), "1".to_owned());
        assert!(resolve_library_parameters(&params, &extra, true).is_err());

        // PR-144: Debug redacts secret values, script bodies and output chunks.
        let run_req = RunLibraryScriptRequest {
            request_id: Id::from_bytes([1; 16]),
            library: ScriptLibrary::Tenant,
            script_version_id: Id::from_bytes([2; 16]),
            device_ids: vec![Id::from_bytes([3; 16])],
            parameters: supplied,
            timeout_s: None,
            output_cap_bytes: None,
            expires_in_s: None,
        };
        let ad_hoc = RunAdHocScriptRequest {
            request_id: Id::from_bytes([4; 16]),
            device_ids: vec![Id::from_bytes([3; 16])],
            interpreter: Interpreter::Powershell,
            body: "Write-Output 'hidden-body'".to_owned(),
            args: vec!["hidden-arg".to_owned()],
            env: BTreeMap::from([("SECRET".to_owned(), "hidden-env-secret".to_owned())]),
            secret_env: vec!["SECRET".to_owned()],
            stdin: Some("aGlkZGVuLXN0ZGlu".to_owned()),
            timeout_s: 60,
            output_cap_bytes: 1024,
            expires_in_s: None,
        };
        let piece = JobOutputPiece {
            id: Id::from_bytes([5; 16]),
            offset_bytes: 0,
            stream: Stream::Stdout,
            data_b64: "c2VjcmV0LW91dHB1dA".to_owned(),
            received_ms: 1000,
        };
        let shown = format!("{run_req:?}\n{ad_hoc:?}\n{piece:?}\n{:?}", JobOutputStreamFrame::Piece(piece.clone()));
        for secret in ["super-secret-value", "hidden-body", "hidden-arg", "hidden-env-secret", "aGlkZGVu", "c2VjcmV0"] {
            assert!(!shown.contains(secret), "{secret} leaked in Debug:\n{shown}");
        }

        // JobOutputStreamFrame round-trips all four tagged variants through strict JSON.
        let end = JobStreamEnd {
            job_id: Id::from_bytes([6; 16]),
            state: JobState::Finished,
            exit_code: Some(0),
            output_bytes: Some(13),
            output_kept_bytes: 13,
            output_sha256: Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned()),
            output_mismatch: false,
        };
        for frame in [
            JobOutputStreamFrame::Piece(piece),
            JobOutputStreamFrame::CaughtUp { next_offset: 13, state: JobState::Running },
            JobOutputStreamFrame::Lagged { next_offset: 13 },
            JobOutputStreamFrame::End(end),
        ] {
            let encoded = serde_json::to_vec(&frame).expect("encode stream frame");
            let decoded: JobOutputStreamFrame = crate::json::decode(&encoded, SMALL_REQUEST_BYTES).expect("decode");
            assert_eq!(decoded, frame);
        }

        // Strict decoding requires nullable fields to be explicitly present.
        let id = "01010101-0101-0101-0101-010101010101";
        let missing_nullable = format!(
            r#"{{"request_id":"{id}","library":"tenant","script_version_id":"{id}","device_ids":["{id}"],"parameters":{{}}}}"#
        );
        assert!(
            crate::json::decode::<RunLibraryScriptRequest>(missing_nullable.as_bytes(), JOB_REQUEST_BYTES).is_err()
        );

        // TypeScript declarations exported.
        let ts = typescript();
        for needle in [
            "export type Interpreter =",
            "export type Stream = \"stdout\" | \"stderr\"",
            "export type ScriptLibrary = \"global\" | \"tenant\"",
            "export type ParameterType = \"string\" | \"integer\" | \"boolean\" | \"choice\"",
            "export type ScriptParameter =",
            "export type CreateScriptRequest =",
            "export type CreateScriptVersionRequest =",
            "export type SetScriptApprovalRequest =",
            "export type ScriptInfo =",
            "export type ScriptVersionInfo =",
            "export type CreatedScript =",
            "export type JobState =",
            "\"granted\"",
            "export type RunLibraryScriptRequest =",
            "export type RunAdHocScriptRequest =",
            "export type JobSummary =",
            "export type JobInfo =",
            "export type CreatedJobs =",
            "export type CancelJobResponse =",
            "export type JobOutputPiece =",
            "export type JobOutputPage =",
            "export type JobStreamEnd =",
            "export type JobOutputStreamFrame =",
        ] {
            assert!(ts.contains(needle), "{needle} is missing from:\n{ts}");
        }
    }

    #[test]
    fn mt_118_policy_authoring_api_types_and_typescript() {
        let id = "01010101-0101-0101-0101-010101010101";

        // Required-nullable base_tenant_revision and base_global_version must be explicitly present.
        let missing_nullable = r#"{"base_version":1,"name":"Baseline","document":{}}"#;
        assert!(crate::json::decode::<UpdatePolicyRequest>(missing_nullable.as_bytes(), POLICY_REQUEST_BYTES).is_err());

        let valid_update = r#"{"base_version":1,"base_tenant_revision":null,"base_global_version":0,"name":"Baseline","document":{"network_protection":{"value":"block","locked":true}}}"#;
        let decoded: UpdatePolicyRequest =
            crate::json::decode(valid_update.as_bytes(), POLICY_REQUEST_BYTES).expect("decode UpdatePolicyRequest");
        assert_eq!(decoded.base_version, 1);
        assert_eq!(decoded.base_tenant_revision, None);
        assert_eq!(decoded.base_global_version, Some(0));
        let doc = crate::policy::DefenderPolicyDocument::from_serde_value(&decoded.document).expect("from_serde_value");
        assert!(doc.network_protection.is_some());

        // Tagged ApiPolicyTarget and PolicyPreviewRequest round-trip cleanly.
        let assign_json = format!(
            r#"{{"policy_id":"{id}","target":{{"level":"ring","ring":"canary"}},"base_policy_version":2,"base_tenant_revision":5,"base_global_version":null}}"#
        );
        let assign: AssignPolicyRequest =
            crate::json::decode(assign_json.as_bytes(), SMALL_REQUEST_BYTES).expect("decode AssignPolicyRequest");
        assert_eq!(assign.target, ApiPolicyTarget::Ring { ring: DeviceRing::Canary });

        let preview_json = format!(
            r#"{{"kind":"place_device","device_id":"{id}","site_id":"{id}","ring":"standard","tag_ids":["{id}"]}}"#
        );
        let preview: PolicyPreviewRequest =
            crate::json::decode(preview_json.as_bytes(), POLICY_REQUEST_BYTES).expect("decode PolicyPreviewRequest");
        assert!(matches!(preview, PolicyPreviewRequest::PlaceDevice { ring: DeviceRing::Standard, .. }));

        // Unknown fields rejected.
        let unknown_field = format!(
            r#"{{"policy_id":"{id}","target":{{"level":"tenant","extra":1}},"base_policy_version":1,"base_tenant_revision":null,"base_global_version":null}}"#
        );
        assert!(crate::json::decode::<AssignPolicyRequest>(unknown_field.as_bytes(), SMALL_REQUEST_BYTES).is_err());

        let ts = typescript();
        for needle in [
            "export type PolicyRefusal =",
            "export type ApiPolicyTarget =",
            "export type PolicyWeakeningPass =",
            "export type PolicyWeakeningKind =",
            "export type PolicyCompileErrorKind =",
            "export type PolicySummary =",
            "export type PolicyInfo =",
            "export type CreatePolicyRequest =",
            "export type UpdatePolicyRequest =",
            "export type PolicyUpdateResponse =",
            "export type PolicyAssignmentInfo =",
            "export type AssignPolicyRequest =",
            "export type PolicyAssignmentResponse =",
            "export type TagInfo =",
            "export type CreateTagRequest =",
            "export type UpdateTagRequest =",
            "export type TagUpdateResponse =",
            "export type DevicePlacementInfo =",
            "export type UpdateDevicePlacementRequest =",
            "export type DevicePlacementResponse =",
            "export type DeviceEffectivePolicy =",
            "export type PolicyPreviewRequest =",
            "export type PolicyPreviewFinding =",
            "export type DevicePolicyPreview =",
            "export type TargetPolicyPreview =",
            "export type PolicyPreviewResponse =",
            "export type GlobalPolicyInfo =",
            "export type PreviewGlobalPolicyRequest =",
            "export type GlobalPolicyPreviewFinding =",
            "export type GlobalPolicyPreviewResponse =",
            "export type UpdateGlobalPolicyRequest =",
            "export type GlobalPolicyUpdateResponse =",
        ] {
            assert!(ts.contains(needle), "{needle} is missing from:\n{ts}");
        }
    }

    #[test]
    fn al_31_al_32_alert_route_wire_types_enforce_deny_unknown_fields_non_null_patch_and_redacted_debug() {
        // Channel support flags: webhook (Session 1), discord (Session 2), slack (Session 3), ntfy (Session 4), and pushover (Session 5) are enabled (`AL-31.7`, `AL-37.1`, `AL-38.1`, `AL-39.1`, `AL-40.1`).
        assert!(AlertChannel::Webhook.is_delivery_supported());
        assert!(AlertChannel::Discord.is_delivery_supported());
        assert!(AlertChannel::Slack.is_delivery_supported());
        assert!(AlertChannel::Ntfy.is_delivery_supported());
        assert!(AlertChannel::Pushover.is_delivery_supported());
        assert!(AlertChannel::Smtp.is_delivery_supported());
        assert!(!AlertChannel::Webhook.requires_secret());
        assert!(!AlertChannel::Ntfy.requires_secret());
        assert!(!AlertChannel::Smtp.requires_secret());
        assert!(AlertChannel::Discord.requires_secret());
        assert!(AlertChannel::Slack.requires_secret());
        assert!(AlertChannel::Pushover.requires_secret());

        // Empty struct variants reject unknown fields (`AL-32`, Q-87 finding #3).
        assert!(crate::json::decode::<AlertRouteConfig>(br#"{"channel":"slack"}"#, ALERT_ROUTE_REQUEST_BYTES).is_ok());
        assert!(
            crate::json::decode::<AlertRouteConfig>(br#"{"channel":"slack","extra":1}"#, ALERT_ROUTE_REQUEST_BYTES)
                .is_err()
        );
        assert!(
            crate::json::decode::<AlertRouteSecretUpdate>(br#"{"action":"keep"}"#, ALERT_ROUTE_REQUEST_BYTES).is_ok()
        );
        assert!(
            crate::json::decode::<AlertRouteSecretUpdate>(br#"{"action":"keep","extra":1}"#, ALERT_ROUTE_REQUEST_BYTES)
                .is_err()
        );
        assert!(
            crate::json::decode::<AlertRouteSecretUpdate>(br#"{"action":"clear"}"#, ALERT_ROUTE_REQUEST_BYTES).is_ok()
        );
        assert!(
            crate::json::decode::<AlertRouteSecretUpdate>(
                br#"{"action":"clear","extra":1}"#,
                ALERT_ROUTE_REQUEST_BYTES
            )
            .is_err()
        );

        // PATCH rejects explicit null for every optional field while allowing omission (`AL-32`).
        let empty: UpdateAlertRouteRequest =
            crate::json::decode(br#"{}"#, ALERT_ROUTE_REQUEST_BYTES).expect("empty patch decodes");
        assert!(empty.is_empty());
        for bad in [
            r#"{"name":null}"#,
            r#"{"min_severity":null}"#,
            r#"{"enabled":null}"#,
            r#"{"config":null}"#,
            r#"{"secret_update":null}"#,
            r#"{"unknown":true}"#,
        ] {
            assert!(
                crate::json::decode::<UpdateAlertRouteRequest>(bad.as_bytes(), ALERT_ROUTE_REQUEST_BYTES).is_err(),
                "expected PATCH rejection for {bad}"
            );
        }

        // Stored config round-trip across all 6 channels (without `"channel"` in stored jsonb).
        let configs = [
            AlertRouteConfig::Webhook { url: "https://hooks.example.com/ownrmm".to_owned() },
            AlertRouteConfig::Discord { username: Some("OwnRMM Bot".to_owned()) },
            AlertRouteConfig::Slack {},
            AlertRouteConfig::Ntfy {
                server_url: "https://ntfy.example.com".to_owned(),
                topic: "ops-alerts".to_owned(),
            },
            AlertRouteConfig::Pushover { device: Some("phone1".to_owned()), sound: Some("siren".to_owned()) },
            AlertRouteConfig::Smtp {
                host: "smtp.example.com".to_owned(),
                port: 587,
                tls_mode: SmtpTlsMode::Starttls,
                from_address: "alerts@example.com".to_owned(),
                to_addresses: vec!["oncall@example.com".to_owned()],
                username: Some("mailer".to_owned()),
            },
        ];
        for cfg in &configs {
            let stored = cfg.to_stored_json();
            assert!(!stored.contains("\"channel\""), "stored json must omit channel: {stored}");
            let restored = AlertRouteConfig::from_stored_json(cfg.channel(), &stored).expect("restore stored config");
            assert_eq!(&restored, cfg);
            // Redacted Debug never leaks URLs, hostnames, or email addresses (`AL-28`).
            let dbg = format!("{cfg:?}");
            assert!(!dbg.contains("example.com"), "config Debug leaked host/url: {dbg}");
            assert!(!dbg.contains("oncall@"), "config Debug leaked email: {dbg}");
        }
        // Stored JSON containing a stray "channel" key is refused.
        assert!(AlertRouteConfig::from_stored_json(AlertChannel::Slack, r#"{"channel":"slack"}"#).is_err());

        // Redacted Debug on secret/create/update requests (`PR-144`, `TM-34`).
        let secret_marker = "SUPER_SECRET_TOKEN_987654321";
        let create = CreateAlertRouteRequest {
            name: "Primary Webhook".to_owned(),
            min_severity: AlertSeverity::Warning,
            enabled: true,
            config: AlertRouteConfig::Webhook { url: "https://secret-host.example.com/path?k=v".to_owned() },
            secret: Some(AlertRouteSecretInput::Webhook { signing_secret: secret_marker.to_owned() }),
        };
        let create_dbg = format!("{create:?}");
        assert!(!create_dbg.contains(secret_marker), "CreateAlertRouteRequest Debug leaked secret: {create_dbg}");
        assert!(
            !create_dbg.contains("secret-host.example.com"),
            "CreateAlertRouteRequest Debug leaked url: {create_dbg}"
        );

        let update = UpdateAlertRouteRequest {
            name: None,
            min_severity: None,
            enabled: Some(true),
            config: None,
            secret_update: Some(AlertRouteSecretUpdate::Replace {
                secret: AlertRouteSecretInput::Pushover {
                    api_token: secret_marker.to_owned(),
                    user_key: "USER_KEY_SECRET_XYZ".to_owned(),
                },
            }),
        };
        let update_dbg = format!("{update:?}");
        assert!(!update_dbg.contains(secret_marker));
        assert!(!update_dbg.contains("USER_KEY_SECRET_XYZ"));

        // TypeScript declarations include all new alert route and delivery types.
        let ts = typescript();
        for needle in [
            "export type AlertChannel =",
            "export type AlertDeliveryStatus =",
            "export type SmtpTlsMode =",
            "export type AlertRouteConfig =",
            "export type AlertRouteSecretInput =",
            "export type AlertRouteSecretUpdate =",
            "export type CreateAlertRouteRequest =",
            "export type UpdateAlertRouteRequest =",
            "export type AlertRouteInfo =",
            "export type TestAlertRouteResponse =",
            "export type AlertDeliveryInfo =",
            "export type AlertDeliveryListResponse =",
        ] {
            assert!(ts.contains(needle), "{needle} is missing from:\n{ts}");
        }
    }

    #[test]
    fn mt_141_mt_145_optional_device_fields_allow_null_in_json_and_typescript() {
        let id = Id::from_bytes([0x11; 16]);
        let summary = DeviceSummary {
            id: id.clone(),
            site_id: id.clone(),
            hostname: Some("PC-01".to_owned()),
            os_family: Some(OsFamily::Windows),
            os_version: Some("10.0.26100".to_owned()),
            arch: Some(Arch::X86_64),
            agent_version: Some("0.1.0".to_owned()),
            ring: DeviceRing::Standard,
            connected: true,
            enrolled_ms: 1_800_000_000_000,
            last_seen_ms: Some(1_800_000_001_000),
            revoked_ms: None,
            agent_removed_ms: None,
        };
        let summary_json = serde_json::to_value(&summary).expect("serialize DeviceSummary");
        assert_eq!(summary_json.get("agent_removed_ms"), Some(&serde_json::Value::Null));

        let info = DeviceInfo {
            id: id.clone(),
            site_id: id.clone(),
            hostname: Some("PC-01".to_owned()),
            os_family: Some(OsFamily::Windows),
            os_version: Some("10.0.26100".to_owned()),
            arch: Some(Arch::X86_64),
            agent_version: Some("0.1.0".to_owned()),
            ring: DeviceRing::Standard,
            connected: true,
            enrolled_ms: 1_800_000_000_000,
            last_seen_ms: Some(1_800_000_001_000),
            revoked_ms: None,
            enrollment_token_id: None,
            capabilities: BTreeMap::new(),
            reported_policy_sha256: None,
            last_protocol_version: Some(1),
            agent_removed_ms: None,
            terminal_tree_left_ms: None,
            agent_removal: None,
            pending_uninstall_request: None,
            remote_access: None,
            backup: None,
        };
        let info_json = serde_json::to_value(&info).expect("serialize DeviceInfo");
        assert_eq!(info_json.get("agent_removed_ms"), Some(&serde_json::Value::Null));
        assert_eq!(info_json.get("terminal_tree_left_ms"), Some(&serde_json::Value::Null));
        assert_eq!(info_json.get("agent_removal"), Some(&serde_json::Value::Null));
        assert_eq!(info_json.get("pending_uninstall_request"), Some(&serde_json::Value::Null));
        assert!(info_json.get("remote_access").is_none(), "remote_access omits None on wire");

        let fleet = FleetDeviceInfo {
            tenant_id: id.clone(),
            tenant_name: "Clinic".to_owned(),
            device_id: id.clone(),
            site_id: id,
            hostname: Some("PC-01".to_owned()),
            ring: DeviceRing::Standard,
            connected: true,
            last_seen_ms: Some(1_800_000_001_000),
            revoked: false,
            agent_removed_ms: None,
        };
        let fleet_json = serde_json::to_value(&fleet).expect("serialize FleetDeviceInfo");
        assert_eq!(fleet_json.get("agent_removed_ms"), Some(&serde_json::Value::Null));

        // Omission and explicit null both decode cleanly (`MT-141.3`, `MT-145.3`).
        let mut info_omitted = info_json.as_object().expect("object").clone();
        for key in ["agent_removed_ms", "terminal_tree_left_ms", "agent_removal", "pending_uninstall_request"] {
            info_omitted.remove(key);
        }
        let decoded_omitted: DeviceInfo =
            serde_json::from_value(serde_json::Value::Object(info_omitted)).expect("decode omitted fields");
        assert_eq!(decoded_omitted, info);

        let mut info_explicit_null = info_json.as_object().expect("object").clone();
        info_explicit_null.insert("remote_access".to_owned(), serde_json::Value::Null);
        let decoded_null: DeviceInfo =
            serde_json::from_value(serde_json::Value::Object(info_explicit_null)).expect("decode explicit null");
        assert_eq!(decoded_null, info);

        let ts = typescript();
        let decl = |name: &str| -> &str {
            let start = ts.find(&format!("export type {name} =")).expect("type declaration");
            let rest = &ts[start..];
            let end = rest.find("};").expect("end of declaration") + 2;
            &rest[..end]
        };

        let summary_ts = decl("DeviceSummary");
        assert!(
            summary_ts.contains("agent_removed_ms?: number | null"),
            "DeviceSummary must allow null:\n{summary_ts}"
        );

        let info_ts = decl("DeviceInfo");
        for needle in [
            "agent_removed_ms?: number | null",
            "terminal_tree_left_ms?: number | null",
            "agent_removal?: DeviceUninstallRecord | null",
            "pending_uninstall_request?: DeviceUninstallRequestInfo | null",
            "remote_access?: DeviceRemoteAccessSummary | null",
        ] {
            assert!(info_ts.contains(needle), "DeviceInfo missing `{needle}`:\n{info_ts}");
        }

        let fleet_ts = decl("FleetDeviceInfo");
        assert!(fleet_ts.contains("agent_removed_ms?: number | null"), "FleetDeviceInfo must allow null:\n{fleet_ts}");
    }

    #[test]
    fn mt_177_si_38_signature_withdrawal_info_requires_all_five_buckets() {
        let id = Id::from_bytes([0x22; 16]);
        let item = SignatureWithdrawalInfo {
            id: id.clone(),
            device_id: None,
            job_id: None,
            rule_id: Some(id),
            name: Some("Nightly".to_owned()),
            withdrawn_signed_ms: 1_800_000_000_000,
            ends_ms: 1_800_086_400_000,
            signed_ms: 1_800_000_001_000,
            signer: Some("Ada".to_owned()),
            key_id: "0123456789abcdef".to_owned(),
            stored_ms: 1_800_000_002_000,
            accepted: 1,
            pending: 2,
            outside: 3,
            unknown: 4,
            other_tenant: 5,
            pending_pcs: Vec::new(),
        };
        let encoded = serde_json::to_value(&item).expect("serialize SignatureWithdrawalInfo");
        let roundtrip: SignatureWithdrawalInfo = serde_json::from_value(encoded.clone()).expect("round-trip");
        assert_eq!(roundtrip, item);

        // Both `unknown` and `other_tenant` are required non-default fields on the wire.
        for required in ["unknown", "other_tenant"] {
            let mut missing = encoded.as_object().expect("object").clone();
            missing.remove(required);
            assert!(
                serde_json::from_value::<SignatureWithdrawalInfo>(serde_json::Value::Object(missing)).is_err(),
                "omitting `{required}` must fail decoding"
            );
        }

        let ts = typescript();
        let start = ts.find("export type SignatureWithdrawalInfo =").expect("type declaration");
        let rest = &ts[start..];
        let end = rest.find("};").expect("end of declaration") + 2;
        let decl = &rest[..end];
        for needle in
            ["accepted: number,", "pending: number,", "outside: number,", "unknown: number,", "other_tenant: number,"]
        {
            assert!(decl.contains(needle), "SignatureWithdrawalInfo missing `{needle}`:\n{decl}");
        }
        assert!(!decl.contains("unknown?:"), "unknown must not be optional:\n{decl}");
        assert!(!decl.contains("other_tenant?:"), "other_tenant must not be optional:\n{decl}");
    }
}
