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

export type EmptyRequest = Record<symbol, never>;

export type PasskeyAssertionRequest = { 
/**
 * The ceremony the options named.
 */
ceremony_id: string, 
/**
 * What `navigator.credentials.get()` returned, as `toJSON()` writes it.
 */
credential: Record<string, unknown>, };

export type PasskeyRegistrationRequest = { 
/**
 * The ceremony the options named.
 */
ceremony_id: string, 
/**
 * A label for the passkey: 1 to 64 bytes, with no control character.
 */
label: string, 
/**
 * What `navigator.credentials.create()` returned, as `toJSON()` writes it.
 */
credential: Record<string, unknown>, };

export type ConfirmTotpRequest = { 
/**
 * The ceremony that holds the pending seed.
 */
ceremony_id: string, 
/**
 * The six digits the authenticator shows for the new seed.
 */
totp: string, };

export type CreateOperatorRequest = { 
/**
 * The new operator's e-mail address.
 */
email: string, 
/**
 * The name shown beside what they do: 1 to 128 bytes, with no control character.
 */
display_name: string, 
/**
 * Whether to make a `super_admin`.
 */
is_super_admin: boolean, 
/**
 * How long the setup token lives, in seconds, from 600 to 86,400, or `null` for an hour (OA-25). The
 * member must be there.
 */
setup_lifetime_s: number | null, };

export type ChangeOperatorRequest = { 
/**
 * The operator's e-mail address.
 */
email: string, 
/**
 * The name shown beside what they do.
 */
display_name: string, 
/**
 * Whether they are a `super_admin`.
 */
is_super_admin: boolean, 
/**
 * Whether they are disabled.
 */
disabled: boolean, };

export type IssueSetupTokenRequest = { 
/**
 * Whether this is a recovery: for an operator who has any sign-in factor, a new token removes every
 * one of them, and only when the request says so (OA-33).
 */
recover: boolean, 
/**
 * How long the token lives, in seconds, from 600 to 86,400, or `null` for an hour. The member must be
 * there.
 */
setup_lifetime_s: number | null, };

export type SetupRequest = { 
/**
 * The setup token: 43 characters.
 */
setup_token: string, };

export type SetupPasskeyRegistrationRequest = { 
/**
 * The setup token.
 */
setup_token: string, 
/**
 * The ceremony the options named.
 */
ceremony_id: string, 
/**
 * A label for the passkey: 1 to 64 bytes, with no control character.
 */
label: string, 
/**
 * What `navigator.credentials.create()` returned, as `toJSON()` writes it.
 */
credential: Record<string, unknown>, };

export type SetupPasskeyConfirmRequest = { 
/**
 * The setup token.
 */
setup_token: string, 
/**
 * The ceremony the registration's answer named.
 */
ceremony_id: string, 
/**
 * What `navigator.credentials.get()` returned, as `toJSON()` writes it.
 */
credential: Record<string, unknown>, };

export type SetupPasswordRequest = { 
/**
 * The setup token.
 */
setup_token: string, 
/**
 * The new password: 12 to 128 bytes.
 */
new_password: string, };

export type SetupPasswordConfirmRequest = { 
/**
 * The setup token.
 */
setup_token: string, 
/**
 * The ceremony that holds the pending password and seed.
 */
ceremony_id: string, 
/**
 * The six digits the authenticator shows for the new seed.
 */
totp: string, };

export type PublicKeyType = "public-key";

export type Requirement = "required";

export type AttestationPreference = "none";

export type PasskeyDescriptor = { 
/**
 * `public-key`.
 */
type: PublicKeyType, 
/**
 * The credential id, in base64url without padding.
 */
id: string, };

export type PasskeyRequestOptions = { 
/**
 * The ceremony's challenge, in base64url without padding.
 */
challenge: string, 
/**
 * How long the browser waits, in milliseconds: 300,000 (OA-13).
 */
timeout: number, 
/**
 * The relying party's identifier: the host of the operator origin, exactly (OA-3).
 */
rpId: string, 
/**
 * The credentials that may answer: none for a sign-in, the operator's own for a step-up, and the
 * candidate alone for a confirmation.
 */
allowCredentials: Array<PasskeyDescriptor>, 
/**
 * Always `required`.
 */
userVerification: Requirement, };

export type PasskeyRelyingParty = { 
/**
 * The RP ID (OA-3).
 */
id: string, 
/**
 * `OwnRMM`.
 */
name: string, };

export type PasskeyUser = { 
/**
 * The user handle: the 16 bytes of the operator's identifier, in base64url without padding. It names
 * nothing outside OwnRMM.
 */
id: string, 
/**
 * The operator's e-mail address.
 */
name: string, 
/**
 * The operator's display name.
 */
displayName: string, };

export type PasskeyParameters = { 
/**
 * `public-key`.
 */
type: PublicKeyType, 
/**
 * The COSE algorithm identifier.
 */
alg: number, };

export type PasskeyAuthenticatorSelection = { 
/**
 * Always `required`: a passkey is a discoverable credential (OA-2).
 */
residentKey: Requirement, 
/**
 * Always `true`, for clients that read the older member.
 */
requireResidentKey: boolean, 
/**
 * Always `required`.
 */
userVerification: Requirement, };

export type PasskeyCreationOptions = { 
/**
 * The relying party.
 */
rp: PasskeyRelyingParty, 
/**
 * The operator the credential is for.
 */
user: PasskeyUser, 
/**
 * The ceremony's challenge, in base64url without padding.
 */
challenge: string, 
/**
 * ES256, then RS256, and nothing else.
 */
pubKeyCredParams: Array<PasskeyParameters>, 
/**
 * How long the browser waits, in milliseconds: 300,000.
 */
timeout: number, 
/**
 * The operator's existing passkeys, so that an authenticator is not registered twice.
 */
excludeCredentials: Array<PasskeyDescriptor>, 
/**
 * A discoverable credential with user verification.
 */
authenticatorSelection: PasskeyAuthenticatorSelection, 
/**
 * Always `none`.
 */
attestation: AttestationPreference, };

export type PasskeyAssertionCeremony = { 
/**
 * The ceremony: the finishing request names it.
 */
ceremony_id: string, 
/**
 * What to hand to `PublicKeyCredential.parseRequestOptionsFromJSON()`.
 */
public_key: PasskeyRequestOptions, };

export type PasskeyRegistrationCeremony = { 
/**
 * The ceremony: the finishing request names it.
 */
ceremony_id: string, 
/**
 * What to hand to `PublicKeyCredential.parseCreationOptionsFromJSON()`.
 */
public_key: PasskeyCreationOptions, };

export type PasskeyAlgorithm = "ES256" | "RS256";

export type PasskeyInfo = { 
/**
 * The passkey's identifier: what `DELETE /api/v1/account/passkeys/{passkey_id}` names.
 */
id: string, 
/**
 * The label the operator gave it.
 */
label: string, 
/**
 * Its algorithm.
 */
algorithm: PasskeyAlgorithm, 
/**
 * Whether the credential may be backed up: a multi-device passkey.
 */
backup_eligible: boolean, 
/**
 * Whether it was backed up when it was last used.
 */
backup_state: boolean, 
/**
 * When it was stored.
 */
created_ms: number, 
/**
 * When it was last used, or `null`.
 */
last_used_ms: number | null, };

export type AccountFactors = { 
/**
 * Whether they have a password.
 */
password: boolean, 
/**
 * Whether they have a confirmed TOTP seed.
 */
totp: boolean, 
/**
 * Their passkeys: at most ten.
 */
passkeys: Array<PasskeyInfo>, };

export type PendingTotp = { 
/**
 * The ceremony that holds the pending seed: the request that proves it names this.
 */
ceremony_id: string, 
/**
 * The seed, in base32. A console that draws a QR code builds the `otpauth:` text in memory and never
 * stores, logs or navigates to it.
 */
totp_secret: string, 
/**
 * When the ceremony expires, in milliseconds since the Unix epoch.
 */
expires_ms: number, };

export type OperatorInfo = { 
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
 * Whether they are a `super_admin`.
 */
is_super_admin: boolean, 
/**
 * Whether they are disabled.
 */
disabled: boolean, 
/**
 * Whether they have a password with a confirmed TOTP seed.
 */
password_totp: boolean, 
/**
 * How many passkeys they have.
 */
passkeys: number, 
/**
 * Until when a setup token of theirs is outstanding, or `null` when none is.
 */
setup_expires_ms: number | null, };

export type CreatedOperator = { 
/**
 * The new operator, who has no sign-in method yet.
 */
operator: OperatorInfo, 
/**
 * The setup token: 43 characters, in this one answer and never again (OA-25).
 */
setup_token: string, 
/**
 * When the token expires, in milliseconds since the Unix epoch.
 */
setup_expires_ms: number, };

export type IssuedSetupToken = { 
/**
 * The setup token: 43 characters, in this one answer and never again.
 */
setup_token: string, 
/**
 * When it expires, in milliseconds since the Unix epoch.
 */
setup_expires_ms: number, };

export type Capability = { 
/**
 * Whether the machine has it.
 */
available: boolean, 
/**
 * A version or a mode: at most 64 bytes.
 */
value?: string, 
/**
 * Why it is unavailable: at most 256 bytes.
 */
detail?: string, };

export type DeviceRing = "canary" | "standard" | "critical";

export type CreateSiteRequest = { 
/**
 * The site's name: 1 to 128 UTF-8 bytes, trimmed, with no control character.
 */
name: string, };

export type RenameSiteRequest = { 
/**
 * The site's new name: 1 to 128 UTF-8 bytes, trimmed, with no control character.
 */
name: string, };

export type SiteInfo = { 
/**
 * The site's identifier.
 */
id: string, 
/**
 * Its name, unique within its tenant.
 */
name: string, 
/**
 * When it was created, in milliseconds since the Unix epoch.
 */
created_ms: number, };

export type CreateEnrollmentTokenRequest = { 
/**
 * The site of this tenant that devices enrolled with this token belong to.
 */
site_id: string, 
/**
 * How long the token lives, in seconds, from 60 to 2,592,000, or `null` for 24 hours (PR-28). The member
 * must be present.
 */
lifetime_s: number | null, 
/**
 * How many devices may enroll with this token, from 1 to 10,000, or `null` for 1 (PR-28). The member
 * must be present.
 */
max_uses: number | null, };

export type EnrollmentTokenInfo = { 
/**
 * The token's identifier.
 */
id: string, 
/**
 * The site it binds enrolled devices to.
 */
site_id: string, 
/**
 * Maximum number of devices it can enroll.
 */
max_uses: number, 
/**
 * Number of uses spent so far.
 */
uses: number, 
/**
 * The operator who created it.
 */
created_by: string, 
/**
 * When it was created, in milliseconds since the Unix epoch.
 */
created_ms: number, 
/**
 * When it expires, in milliseconds since the Unix epoch.
 */
expires_ms: number, 
/**
 * When it was revoked, or `null` if not revoked.
 */
revoked_ms: number | null, };

export type CreatedEnrollmentToken = { 
/**
 * The token's metadata.
 */
enrollment_token: EnrollmentTokenInfo, 
/**
 * The enrollment token string (`ownrmm-enroll-v1.` + 43 base64url chars): in this one answer and never
 * again (Q-46, PR-27).
 */
token: string, };

export type DeviceSummary = { 
/**
 * The device's identifier.
 */
id: string, 
/**
 * Its site.
 */
site_id: string, 
/**
 * Endpoint-reported hostname, or `null`.
 */
hostname: string | null, 
/**
 * Endpoint-reported OS family, or `null`.
 */
os_family: OsFamily | null, 
/**
 * Endpoint-reported OS version text, or `null`.
 */
os_version: string | null, 
/**
 * Endpoint-reported processor architecture, or `null`.
 */
arch: Arch | null, 
/**
 * Endpoint-reported agent version, or `null`.
 */
agent_version: string | null, 
/**
 * The device's update ring (MT-3).
 */
ring: DeviceRing, 
/**
 * Whether the device holds an active channel on the server's current presence epoch (MT-40).
 */
connected: boolean, 
/**
 * When the device enrolled, in milliseconds since the Unix epoch.
 */
enrolled_ms: number, 
/**
 * When the server last heard from the device, or `null`.
 */
last_seen_ms: number | null, 
/**
 * When the device was revoked, or `null` if active.
 */
revoked_ms: number | null, };

export type DeviceInfo = { 
/**
 * The device's identifier.
 */
id: string, 
/**
 * Its site.
 */
site_id: string, 
/**
 * Endpoint-reported hostname, or `null`.
 */
hostname: string | null, 
/**
 * Endpoint-reported OS family, or `null`.
 */
os_family: OsFamily | null, 
/**
 * Endpoint-reported OS version text, or `null`.
 */
os_version: string | null, 
/**
 * Endpoint-reported processor architecture, or `null`.
 */
arch: Arch | null, 
/**
 * Endpoint-reported agent version, or `null`.
 */
agent_version: string | null, 
/**
 * The device's update ring (MT-3).
 */
ring: DeviceRing, 
/**
 * Whether the device holds an active channel on the server's current presence epoch (MT-40).
 */
connected: boolean, 
/**
 * When the device enrolled, in milliseconds since the Unix epoch.
 */
enrolled_ms: number, 
/**
 * When the server last heard from the device, or `null`.
 */
last_seen_ms: number | null, 
/**
 * When the device was revoked, or `null` if active.
 */
revoked_ms: number | null, 
/**
 * The enrollment token that admitted this device, or `null`.
 */
enrollment_token_id: string | null, 
/**
 * Capabilities last reported in `hello` (PR-67). Untrusted display data.
 */
capabilities: Record<string, Capability>, 
/**
 * Lowercase hexadecimal SHA-256 of the policy document the agent last reported, or `null`.
 */
reported_policy_sha256: string | null, 
/**
 * Last protocol version the device authenticated with (PR-149), or `null` before its first handshake.
 */
last_protocol_version: number | null, };

export type TenantSummary = { 
/**
 * The tenant's identifier.
 */
id: string, 
/**
 * Its name.
 */
name: string, 
/**
 * Whether it is archived (MT-7).
 */
archived: boolean, 
/**
 * Number of sites in this tenant.
 */
sites: number, 
/**
 * Number of non-revoked devices in this tenant.
 */
devices: number, };

export type ArchivedTenant = { 
/**
 * The archived tenant (`archived: true`).
 */
tenant: TenantInfo, 
/**
 * Enrollment tokens revoked by the archive.
 */
tokens_revoked: number, 
/**
 * Devices revoked by the archive.
 */
devices_revoked: number, 
/**
 * Unfinished jobs ended as `revoked` by the archive.
 */
jobs_revoked: number, };

export type FleetDeviceInfo = { 
/**
 * The device's tenant.
 */
tenant_id: string, 
/**
 * The tenant's name.
 */
tenant_name: string, 
/**
 * The device's identifier.
 */
device_id: string, 
/**
 * Its site.
 */
site_id: string, 
/**
 * Endpoint-reported hostname, or `null` (PR-66).
 */
hostname: string | null, 
/**
 * The device's update ring (MT-3).
 */
ring: DeviceRing, 
/**
 * Whether the device holds an active channel on the server's current presence epoch (MT-40).
 */
connected: boolean, 
/**
 * When the server last heard from the device, or `null`.
 */
last_seen_ms: number | null, 
/**
 * Whether the device is revoked.
 */
revoked: boolean, };
