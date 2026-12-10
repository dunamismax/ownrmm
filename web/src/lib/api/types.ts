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

export type SignInRequest = { 
/**
 * The operator's e-mail address. Letter case does not matter.
 */
email: string, 
/**
 * The password.
 */
password: string, 
/**
 * The six digits the operator's authenticator shows now.
 */
totp: string, };

export type StepUpRequest = { 
/**
 * The six digits the operator's authenticator shows now.
 */
totp: string, };

export type ChangePasswordRequest = { 
/**
 * The new password: 12 to 128 bytes.
 */
new_password: string, };

export type OperatorSelf = { 
/**
 * The operator's identifier.
 */
id: string, 
/**
 * The address they sign in with.
 */
email: string, 
/**
 * The name shown beside what they do.
 */
display_name: string, 
/**
 * Whether they are a `super_admin`, who opens every tenant (MT-66).
 */
is_super_admin: boolean, };

export type TenantMembership = { 
/**
 * The tenant.
 */
tenant_id: string, 
/**
 * Its name.
 */
name: string, 
/**
 * The operator's role there: that tenant's role, never the highest of several (MT-5).
 */
role: Role, };

export type SessionInfo = { 
/**
 * The operator.
 */
operator: OperatorSelf, 
/**
 * The tenants they hold a role in, by name. A `super_admin` opens every tenant and may hold none here.
 */
tenants: Array<TenantMembership>, 
/**
 * When the session ends whatever happens, in milliseconds since the Unix epoch.
 */
expires_ms: number, 
/**
 * Until when a high-risk action is accepted without a new proof (D-14), or `null` when it needs one now.
 */
step_up_until_ms: number | null, };

export type CreateTenantRequest = { 
/**
 * The tenant's name: 1 to 128 bytes, with no control character.
 */
name: string, };

export type TenantInfo = { 
/**
 * The tenant's identifier.
 */
id: string, 
/**
 * Its name.
 */
name: string, 
/**
 * Whether it is archived, which is not reversible (MT-7).
 */
archived: boolean, 
/**
 * The role of the operator who asked, in this tenant.
 */
role: Role, };

export type SetTenantRoleRequest = { 
/**
 * The operator's e-mail address.
 */
email: string, 
/**
 * The role to give, or `null` to take the operator's role away. `super_admin` is not a tenant's role
 * and is refused. The member must be there: a request that leaves it out is refused, so that taking a
 * role away is always something the request said.
 */
role: Role | null, };

export type AuditEvent = { 
/**
 * The entry's position in its chain, from 1.
 */
seq: number, 
/**
 * When, by the server's clock, in milliseconds since the Unix epoch.
 */
time_ms: number, 
/**
 * Who did it: `operator`, `device`, `rule` or `system`.
 */
actor_kind: string, 
/**
 * The actor's identifier, or `null` for `system`.
 */
actor_id: string | null, 
/**
 * What was done, such as `operator.sign_in`.
 */
action: string, 
/**
 * The kind of thing it was done to, or `null`.
 */
target_kind: string | null, 
/**
 * That thing's identifier, or `null`.
 */
target_id: string | null, 
/**
 * Everything else about it. Text in here may have come from an endpoint: it is data, never markup.
 */
detail: Record<string, unknown>, 
/**
 * The entry's hash, in hexadecimal: what a verifier recomputes.
 */
entry_hash: string, };

export type Page<T> = { 
/**
 * The items of this page, in the list's order.
 */
items: Array<T>, 
/**
 * What to send to get the next page, or `null` on the last one. Opaque to the console.
 */
next_cursor: string | null, };
