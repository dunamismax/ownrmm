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

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

pub use crate::channel::{Capability, Timezone};
pub use crate::encoding::{Arch, OsFamily};
use crate::encoding::{Id, Sha256Hex};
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
use crate::limits::KIB;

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

/// What `POST /api/v1/tenants` takes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct CreateTenantRequest {
    /// The tenant's name: 1 to 128 bytes, with no control character.
    pub name: String,
}

/// A tenant, as an operator who may open it sees it.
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
}

/// One tenant in a `super_admin`'s list of all tenants (`GET /api/v1/tenants`, MT-44, MT-102).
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
    ];
    let mut out = String::from(
        "// Generated from crates/ownrmm-proto/src/api.rs. Do not edit: change the Rust types and run\n\
         // cargo run -p ownrmm-proto --locked --features typescript --example generate-typescript > web/src/lib/api/types.ts\n",
    );
    for declaration in declarations {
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
        let info =
            TenantInfo { id: Id::from_bytes([7; 16]), name: "t".to_owned(), archived: false, role: Role::Auditor };
        assert_eq!(
            serde_json::to_string(&info).expect("json"),
            r#"{"id":"07070707-0707-0707-0707-070707070707","name":"t","archived":false,"role":"auditor"}"#
        );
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
}
