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

use serde::{Deserialize, Serialize};

pub use crate::encoding::{Arch, OsFamily};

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
}
