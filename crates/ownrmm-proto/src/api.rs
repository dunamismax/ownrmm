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

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::encoding::Id;
pub use crate::encoding::{Arch, OsFamily};
use crate::limits::KIB;

/// The largest body of a request that signs in, proves a second factor or changes a credential. The server
/// reads no more of one.
pub const CREDENTIAL_REQUEST_BYTES: usize = 4 * KIB;
/// The largest body of any other request this file declares so far.
pub const SMALL_REQUEST_BYTES: usize = 16 * KIB;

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
}
