// Generated from crates/ownrmm-proto/src/api.rs. Do not edit: change the Rust types and run
// cargo run -p ownrmm-proto --locked --features typescript --example generate-typescript > web/src/lib/api/types.ts

export type Arch = "x86_64" | "aarch64";

export type OsFamily = "windows" | "macos" | "linux";

export type Role = "super_admin" | "tenant_admin" | "technician" | "auditor";

export type ApiError = { 
/**
 * A stable, machine-readable code, such as `not_found` or `step_up_required`.
 */
error: string, 
/**
 * Text for the operator. It never holds a secret or anything about another tenant.
 */
message: string, };

export type HealthStatus = "ok" | "unavailable";

export type Health = { 
/**
 * The overall answer.
 */
status: HealthStatus, 
/**
 * The commit the server was built from.
 */
revision: string, 
/**
 * What a real query to the database said.
 */
database: HealthStatus, };

export type Page<T> = { 
/**
 * The items of this page, in the list's order.
 */
items: Array<T>, 
/**
 * What to send to get the next page, or `null` on the last one. Opaque to the console.
 */
next_cursor: string | null, };
