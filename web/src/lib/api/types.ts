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
name: string, 
/**
 * Whether the tenant starts in signed-script mode (`MT-277`, `Q-131`). Omitting defaults to `true`;
 * passing `null` is refused (`400 bad_request`).
 */
signed_script_mode?: boolean, };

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
role: Role, 
/**
 * Whether this tenant requires signed scripts (`MT-166`, `MT-277`).
 */
signed_script_mode: boolean, };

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

export type Timezone = { 
/**
 * The zone's IANA name: at most 64 bytes.
 */
iana: string | null, 
/**
 * The offset from UTC in force now, in seconds: within a day either way.
 */
utc_offset_s: number, };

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
revoked_ms: number | null, 
/**
 * When a confirmed `agent.uninstall_report` marked this device `agent_removed`, or `null` (`MT-141.3`).
 */
agent_removed_ms?: number | null, };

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
last_protocol_version: number | null, 
/**
 * When a confirmed `agent.uninstall_report` marked this device `agent_removed`, or `null` (`MT-141.3`).
 */
agent_removed_ms?: number | null, 
/**
 * When the agent last did not see every process of an interactive terminal end (`RT-39`, item 4). They may still run.
 */
terminal_tree_left_ms?: number | null, 
/**
 * Confirmed uninstall record when this device is `agent_removed`, or `null` (`MT-141.3`).
 */
agent_removal?: DeviceUninstallRecord | null, 
/**
 * Pending operator remote uninstall request awaiting confirmation from the agent, or `null` (`MT-141.3`).
 */
pending_uninstall_request?: DeviceUninstallRequestInfo | null, 
/**
 * Latest bounded remote-access and RustDesk relay observation for this device, or `null` (`MT-145.3`, `P2.6`, `P4.1a`).
 */
remote_access?: DeviceRemoteAccessSummary | null, 
/**
 * Latest evaluated Duplicati backup summary for this device (`MT-305.4`, `BK-18`–`BK-28`, `P4.2`).
 */
backup?: DeviceBackupSummary | null, };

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
devices: number, 
/**
 * Whether this tenant requires signed scripts (`MT-166`, `MT-277`).
 */
signed_script_mode: boolean, };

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
revoked: boolean, 
/**
 * When a confirmed `agent.uninstall_report` marked this device `agent_removed`, or `null` (`MT-141.3`).
 */
agent_removed_ms?: number | null, };

export type InventorySection = "hardware" | "os" | "network" | "software" | "services" | "accounts" | "readiness";

export type InventoryTimeSource = "server_estimate" | "device_wall_clock";

export type ObservationStatus = "ok" | "partial" | "not_applicable" | "access_denied" | "unavailable";

export type Observed<T> = { 
/**
 * Whether collection succeeded, was partial, did not apply, was denied or was unavailable.
 */
status: ObservationStatus, 
/**
 * Present for `ok` and `partial`; absent for `not_applicable`, `access_denied` and `unavailable`.
 */
value?: T, 
/**
 * Optional diagnostic explanation (at most 256 bytes, no NUL, never secrets).
 */
detail?: string, };

export type TriState = "yes" | "no" | "unknown" | "not_applicable";

export type BiosInfo = { 
/**
 * Firmware vendor (at most 128 bytes).
 */
vendor: string, 
/**
 * Firmware version string (at most 128 bytes).
 */
version: string, 
/**
 * UTC midnight of the BIOS release date in Unix milliseconds; omitted when absent or unparseable (PR-15).
 */
release_date_ms?: number, };

export type CpuInfo = { 
/**
 * Processor brand string (at most 256 bytes).
 */
name: string, 
/**
 * Processor vendor string (at most 128 bytes).
 */
manufacturer: string, 
/**
 * Processor architecture.
 */
arch: Arch, 
/**
 * Number of physical cores.
 */
physical_cores: number, 
/**
 * Number of logical processors.
 */
logical_cores: number, 
/**
 * Maximum rated clock speed in MHz, when reported.
 */
max_clock_mhz?: number, 
/**
 * CPUID family identifier, when reported.
 */
family?: number, 
/**
 * CPUID model identifier, when reported.
 */
model_id?: number, 
/**
 * CPUID stepping identifier, when reported.
 */
stepping?: number, };

export type MemoryInfo = { 
/**
 * Installed physical memory in KiB.
 */
total_kib: number, 
/**
 * Total DIMM slots on the board, when reported by SMBIOS.
 */
slots_total?: number, 
/**
 * Populated DIMM slots, when reported by SMBIOS.
 */
slots_used?: number, };

export type DiskMediaType = "hdd" | "nvme" | "removable" | "ssd" | "unknown" | "virtual";

export type SmartStatus = "degraded" | "failing" | "healthy" | "unknown" | "unsupported";

export type PhysicalDisk = { 
/**
 * OS disk index.
 */
disk_index: number, 
/**
 * OS device identifier (at most 128 bytes).
 */
device_id: string, 
/**
 * Drive model string (at most 128 bytes).
 */
model: string, 
/**
 * Drive serial number (at most 128 bytes), when exposed.
 */
serial_number?: string, 
/**
 * Bus/interface type such as `NVMe`, `SATA`, `SCSI`, `USB` (at most 64 bytes).
 */
interface_type: string, 
/**
 * Drive media type.
 */
media_type: DiskMediaType, 
/**
 * Total disk capacity in KiB.
 */
size_kib: number, 
/**
 * SMART health classification.
 */
smart_status: SmartStatus, 
/**
 * Optional stable SMART warning/status text (at most 256 bytes; never monotonic counters).
 */
smart_detail?: string, 
/**
 * SSD/NVMe wear percentage (0..=100), when reported.
 */
wear_percent?: number, };

export type BitLockerConversionStatus = "fully_decrypted" | "fully_encrypted" | "encryption_in_progress" | "decryption_in_progress" | "encryption_paused" | "decryption_paused" | "unknown";

export type BitLockerProtectionStatus = "off" | "on" | "unknown";

export type BitLockerLockStatus = "unlocked" | "locked" | "unknown";

export type BitLockerVolume = { 
/**
 * Encryption conversion state.
 */
conversion_status: BitLockerConversionStatus, 
/**
 * Whether key protection is on or suspended.
 */
protection_status: BitLockerProtectionStatus, 
/**
 * Cipher method name such as `XtsAes256` (at most 64 bytes), when reported.
 */
encryption_method?: string, 
/**
 * Percentage encrypted (0..=100), when reported.
 */
encryption_percentage?: number, 
/**
 * Lock status.
 */
lock_status: BitLockerLockStatus, };

export type VolumeInfo = { 
/**
 * Mount point such as `C:\` or `/` (1..=128 bytes).
 */
mount: string, 
/**
 * Filesystem name such as `NTFS` or `ReFS` (at most 64 bytes).
 */
filesystem?: string, 
/**
 * Total volume capacity in KiB.
 */
total_kib: number, 
/**
 * BitLocker state for this volume, or `not_applicable` / `access_denied` / `unavailable`.
 */
bitlocker: Observed<BitLockerVolume>, };

export type TpmInfo = { 
/**
 * Whether a TPM device is present.
 */
present: boolean, 
/**
 * Whether the TPM is enabled.
 */
enabled: TriState, 
/**
 * Whether the TPM is activated.
 */
activated: TriState, 
/**
 * Whether the TPM is owned.
 */
owned: TriState, 
/**
 * Specification version such as `2.0` (at most 64 bytes).
 */
spec_version?: string, 
/**
 * Manufacturer identifier text (at most 64 bytes).
 */
manufacturer_id?: string, 
/**
 * Firmware version text (at most 64 bytes).
 */
firmware_version?: string, };

export type FirmwareKind = "uefi" | "bios" | "unknown";

export type FirmwareInfo = { 
/**
 * UEFI or legacy BIOS.
 */
kind: FirmwareKind, 
/**
 * Whether the firmware supports Secure Boot.
 */
secure_boot_capable: TriState, 
/**
 * Whether Secure Boot is currently enabled.
 */
secure_boot_enabled: TriState, };

export type HardwareInventory = { 
/**
 * System manufacturer (at most 128 bytes).
 */
manufacturer: Observed<string>, 
/**
 * System model (at most 128 bytes).
 */
model: Observed<string>, 
/**
 * System serial number (at most 128 bytes).
 */
serial_number: Observed<string>, 
/**
 * BIOS / UEFI release info.
 */
bios: Observed<BiosInfo>, 
/**
 * Processor details.
 */
cpu: Observed<CpuInfo>, 
/**
 * Physical memory summary.
 */
memory: Observed<MemoryInfo>, 
/**
 * Physical disks with SMART health (at most 64, sorted).
 */
disks: Observed<Array<PhysicalDisk>>, 
/**
 * Logical volumes with BitLocker state (at most 64, sorted).
 */
volumes: Observed<Array<VolumeInfo>>, 
/**
 * TPM state.
 */
tpm: Observed<TpmInfo>, 
/**
 * Firmware and Secure Boot state.
 */
firmware: Observed<FirmwareInfo>, };

export type OsDetail = { 
/**
 * OS family (`windows`, `macos`, `linux`).
 */
family: OsFamily, 
/**
 * Product name (at most 128 bytes).
 */
name: string, 
/**
 * Version string (at most 128 bytes).
 */
version: string, 
/**
 * Feature release display version such as `24H2` or `22H2` (at most 64 bytes).
 */
display_version?: string, 
/**
 * Build number text such as `26100` or `19045` (at most 128 bytes).
 */
build: string, 
/**
 * Update Build Revision (UBR) integer, when reported on Windows.
 */
ubr?: number, 
/**
 * Edition name such as `Pro`, `Enterprise`, `IoT Enterprise LTSC` (at most 128 bytes).
 */
edition: string, 
/**
 * Processor architecture.
 */
arch: Arch, };

export type ActivationStatus = "licensed" | "unlicensed" | "grace" | "notification" | "extended_grace" | "unknown";

export type LicenseChannel = "oem" | "retail" | "volume_kms" | "volume_mak" | "subscription" | "unknown";

export type OsActivation = { 
/**
 * Activation status.
 */
status: ActivationStatus, 
/**
 * Licensing channel.
 */
license_channel: LicenseChannel, 
/**
 * Non-secret licensing description (at most 128 bytes).
 */
description?: string, };

export type JoinKind = "workgroup" | "active_directory" | "entra_id" | "hybrid_entra_id" | "unknown";

export type DirectoryJoin = { 
/**
 * Workgroup, Active Directory, Entra ID or hybrid.
 */
kind: JoinKind, 
/**
 * Active Directory DNS domain name (at most 255 bytes), when domain-joined.
 */
domain_name?: string, 
/**
 * Microsoft Entra tenant UUID, when Entra-joined.
 */
entra_tenant_id?: string, 
/**
 * Workgroup name (at most 128 bytes), when in a workgroup.
 */
workgroup_name?: string, };

export type PendingRebootReason = "cbs" | "computer_rename" | "domain_join" | "file_rename" | "other" | "windows_update";

export type PendingReboot = { 
/**
 * Whether a reboot is pending.
 */
required: boolean, 
/**
 * Sorted, deduplicated reasons (empty when `required == false`).
 */
reasons: Array<PendingRebootReason>, };

export type OsInventory = { 
/**
 * Machine hostname (at most 255 bytes; untrusted display data, PR-66).
 */
hostname: string, 
/**
 * Operating system identity and build.
 */
os: OsDetail, 
/**
 * Activation status.
 */
activation: Observed<OsActivation>, 
/**
 * Domain, Entra or workgroup join state.
 */
join: Observed<DirectoryJoin>, 
/**
 * Boot timestamp in Unix milliseconds (constant for the boot session, PR-15).
 */
boot_time_ms: Observed<number>, 
/**
 * Pending reboot state and reasons.
 */
pending_reboot: Observed<PendingReboot>, 
/**
 * Machine timezone (same shape as `hello.timezone`, PR-65).
 */
timezone: Timezone, 
/**
 * D-9 / PR-67 capability flags (at most 64).
 */
capabilities: Record<string, Capability>, };

export type AdapterKind = "ethernet" | "loopback" | "other" | "tunnel" | "virtual" | "wifi";

export type AdapterStatus = "disconnected" | "down" | "unknown" | "up";

export type NetworkAdapter = { 
/**
 * Interface name (1..=128 bytes).
 */
name: string, 
/**
 * Adapter description / hardware name (at most 256 bytes).
 */
description?: string, 
/**
 * Canonical lowercase colon-separated MAC address (`xx:xx:xx:xx:xx:xx`), when present.
 */
mac_address?: string, 
/**
 * Interface kind.
 */
kind: AdapterKind, 
/**
 * Link status.
 */
status: AdapterStatus, 
/**
 * Whether DHCP is enabled, when known.
 */
dhcp_enabled?: boolean, 
/**
 * Sorted, deduplicated IPv4 addresses or CIDRs (at most 32, each 1..=64 bytes).
 */
ipv4_addresses: Array<string>, 
/**
 * Sorted, deduplicated IPv6 addresses or CIDRs (at most 32, each 1..=64 bytes).
 */
ipv6_addresses: Array<string>, 
/**
 * Sorted, deduplicated default gateways (at most 16, each 1..=64 bytes).
 */
gateways: Array<string>, 
/**
 * Sorted, deduplicated DNS servers (at most 16, each 1..=64 bytes).
 */
dns_servers: Array<string>, 
/**
 * Whether the network is metered, when reported.
 */
metered?: boolean, };

export type NetworkInventory = { 
/**
 * Network adapters (at most 64, sorted).
 */
adapters: Observed<Array<NetworkAdapter>>, };

export type SoftwareScope = "machine" | "unknown" | "user";

export type SoftwareArch = "aarch64" | "neutral" | "unknown" | "x86" | "x86_64";

export type SoftwareSource = "msi" | "msix" | "other" | "registry_uninstall" | "winget";

export type SoftwarePackage = { 
/**
 * Product display name (1..=256 bytes).
 */
name: string, 
/**
 * Installed version text (0..=128 bytes; empty when the installer recorded none).
 */
version: string, 
/**
 * Publisher / vendor name (at most 256 bytes).
 */
publisher?: string, 
/**
 * UTC midnight of install date in Unix milliseconds (PR-15), when reported.
 */
install_date_ms?: number, 
/**
 * Machine-wide or per-user scope.
 */
scope: SoftwareScope, 
/**
 * Package architecture.
 */
arch: SoftwareArch, 
/**
 * Discovery source.
 */
source: SoftwareSource, 
/**
 * Account name for `scope == user` installs (at most 128 bytes; always absent for `machine`).
 */
account_name?: string, 
/**
 * Account SID for `scope == user` installs (at most 128 bytes; always absent for `machine`).
 */
account_sid?: string, };

export type UnloadedProfilesSummary = { 
/**
 * Whether unloaded user hives were scanned cleanly, partially, denied or unavailable.
 */
status: ObservationStatus, 
/**
 * Number of unloaded user profiles successfully inspected.
 */
scanned_count: number, 
/**
 * Number of unloaded user profiles that could not be loaded or read.
 */
failed_count: number, 
/**
 * Diagnostic explanation when partial, denied, unavailable or not applicable (at most 256 bytes).
 */
detail?: string, };

export type SoftwareInventory = { 
/**
 * Installed software packages (at most 4,096, sorted).
 */
packages: Observed<Array<SoftwarePackage>>, 
/**
 * Status of unloaded user profile inspection.
 */
unloaded_profiles: UnloadedProfilesSummary, };

export type ServiceState = "running" | "stopped" | "start_pending" | "stop_pending" | "paused" | "unknown";

export type ServiceStartType = "auto" | "auto_delayed" | "manual" | "disabled" | "boot" | "system" | "unknown";

export type ServiceInfo = { 
/**
 * Internal service name (1..=256 bytes).
 */
name: string, 
/**
 * Human-readable display name (0..=256 bytes).
 */
display_name: string, 
/**
 * Current service state.
 */
state: ServiceState, 
/**
 * Configured start type.
 */
start_type: ServiceStartType, 
/**
 * Service logon account name (at most 128 bytes; never a password, IN-12).
 */
account?: string, 
/**
 * Executable path only, with command-line arguments stripped (at most 512 bytes, IN-12).
 */
executable_path?: string, };

export type ServicesInventory = { 
/**
 * OS services (at most 2,048, sorted by `name`).
 */
services: Observed<Array<ServiceInfo>>, };

export type PrincipalType = "domain_user" | "entra_user" | "group" | "local_user" | "unknown" | "well_known";

export type AccountSource = "active_directory" | "entra_id" | "local_sam" | "unknown";

export type LocalAdmin = { 
/**
 * Account name (1..=256 bytes).
 */
name: string, 
/**
 * Security Identifier (at most 128 bytes), when resolved.
 */
sid?: string, 
/**
 * Principal kind.
 */
principal_type: PrincipalType, 
/**
 * Whether the account is enabled, when applicable and readable.
 */
enabled?: boolean, 
/**
 * Account authority.
 */
source: AccountSource, };

export type SessionKind = "console" | "other" | "rdp";

export type SessionState = "active" | "disconnected" | "locked" | "unknown";

export type SignedInUser = { 
/**
 * Username (1..=128 bytes).
 */
username: string, 
/**
 * Domain or machine name (at most 128 bytes).
 */
domain?: string, 
/**
 * Security Identifier (at most 128 bytes).
 */
sid?: string, 
/**
 * Console, RDP or other session kind.
 */
session_kind: SessionKind, 
/**
 * Session state.
 */
session_state: SessionState, 
/**
 * Session logon time in Unix milliseconds (PR-15), when reported.
 */
logon_time_ms?: number, };

export type LastSignedInUser = { 
/**
 * Username (1..=128 bytes).
 */
username: string, 
/**
 * Domain or machine name (at most 128 bytes).
 */
domain?: string, 
/**
 * Security Identifier (at most 128 bytes).
 */
sid?: string, 
/**
 * Last logon time in Unix milliseconds (PR-15), when reported.
 */
last_logon_ms?: number, };

export type LastSignedInRecord = { 
/**
 * The last signed-in user, or `null` if no user logon record exists on the machine.
 */
user: LastSignedInUser | null, };

export type AccountsInventory = { 
/**
 * Local Administrators group members (at most 256, sorted).
 */
local_administrators: Observed<Array<LocalAdmin>>, 
/**
 * Currently signed-in sessions (at most 128, sorted).
 */
signed_in_users: Observed<Array<SignedInUser>>, 
/**
 * Last signed-in user record.
 */
last_signed_in_user: Observed<LastSignedInRecord>, };

export type ReadinessCheckStatus = "pass" | "fail" | "unknown" | "not_applicable";

export type ReadinessCheck = { 
/**
 * Pass, fail, unknown or not applicable.
 */
status: ReadinessCheckStatus, 
/**
 * Concise observed hardware value such as `TPM 2.0` or `16384 MiB` (at most 128 bytes).
 */
observed?: string, 
/**
 * Additional context or failure reason (at most 256 bytes).
 */
detail?: string, };

export type Windows11Checks = { 
/**
 * TPM 2.0 present and enabled.
 */
tpm_2_0: ReadinessCheck, 
/**
 * UEFI firmware capable of Secure Boot.
 */
uefi_secure_boot: ReadinessCheck, 
/**
 * Supported 64-bit processor (≥ 1 GHz, ≥ 2 cores, supported model).
 */
cpu_supported: ReadinessCheck, 
/**
 * Physical RAM ≥ 4 GiB.
 */
memory_4gib: ReadinessCheck, 
/**
 * System storage ≥ 64 GB.
 */
storage_64gb: ReadinessCheck, };

export type Windows11Readiness = { 
/**
 * `true` on Windows 10; `false` on Windows 11, Windows Server, macOS and Linux.
 */
applicable: boolean, 
/**
 * Overall hardware eligibility (`not_applicable` when `applicable == false`).
 */
eligible: TriState, 
/**
 * Individual check outcomes.
 */
checks: Windows11Checks, 
/**
 * Optional explanation (e.g. `already_windows_11` or `windows_server`; at most 256 bytes).
 */
detail?: string, };

export type EsuStatus = "activated" | "expired" | "absent" | "unknown" | "not_applicable";

export type EsuReadiness = { 
/**
 * `true` on Windows 10 editions where ESU applies; `false` elsewhere.
 */
applicable: boolean, 
/**
 * Explicit licence status.
 */
status: EsuStatus, 
/**
 * ESU year (`1`, `2` or `3`) when `status` is `activated` or `expired`; absent otherwise.
 */
licensed_year?: number, 
/**
 * Observed public Windows Software Licensing Activation ID UUID, when present.
 */
activation_id?: string, 
/**
 * Optional diagnostic explanation (at most 256 bytes).
 */
detail?: string, };

export type SecureBootServicingStatus = "not_started" | "in_progress" | "updated" | "unknown" | "not_applicable";

export type SecureBoot2023Readiness = { 
/**
 * Whether the machine's UEFI firmware supports Secure Boot / 2023 CA updates.
 */
firmware_capable: TriState, 
/**
 * Whether `Windows UEFI CA 2023` is actually present in the UEFI `db`.
 */
certificates_present: TriState, 
/**
 * Windows Secure Boot servicing status (`UEFICA2023Status`).
 */
servicing_status: SecureBootServicingStatus, 
/**
 * Non-zero `UEFICA2023Error` code, when reported.
 */
error_code?: number, 
/**
 * Optional diagnostic detail (at most 256 bytes).
 */
detail?: string, };

export type ReadinessInventory = { 
/**
 * Windows 11 hardware eligibility.
 */
windows_11: Windows11Readiness, 
/**
 * Windows 10 ESU licence entitlement.
 */
esu: EsuReadiness, 
/**
 * 2023 Secure Boot certificate readiness.
 */
secure_boot_2023: SecureBoot2023Readiness, };

export type InventorySectionData = { "section": "hardware", "data": HardwareInventory } | { "section": "os", "data": OsInventory } | { "section": "network", "data": NetworkInventory } | { "section": "software", "data": SoftwareInventory } | { "section": "services", "data": ServicesInventory } | { "section": "accounts", "data": AccountsInventory } | { "section": "readiness", "data": ReadinessInventory };

export type InventorySectionSnapshot<T> = { 
/**
 * Monotonic per-device, per-section generation.
 */
generation: number, 
/**
 * Domain-separated SHA-256 of the canonical section bytes (IN-6).
 */
section_sha256: string, 
/**
 * Endpoint collection time in Unix milliseconds (IN-10).
 */
collected_at_ms: number, 
/**
 * Whether `collected_at_ms` came from the PR-53 server estimate or the device's wall clock (IN-10).
 */
time_source: InventoryTimeSource, 
/**
 * Server receipt time in Unix milliseconds (IN-10).
 */
received_at_ms: number, 
/**
 * The section's typed inventory payload.
 */
data: T, };

export type DeviceInventory = { 
/**
 * The device's identifier.
 */
device_id: string, 
/**
 * Its site.
 */
site_id: string, 
/**
 * Whether the device holds an active channel on the server's current presence epoch (MT-40).
 */
connected: boolean, 
/**
 * When the server last heard from the device, or `null`.
 */
last_seen_ms: number | null, 
/**
 * Latest `hardware` section, or `null`.
 */
hardware: InventorySectionSnapshot<HardwareInventory> | null, 
/**
 * Latest `os` section, or `null`.
 */
os: InventorySectionSnapshot<OsInventory> | null, 
/**
 * Latest `network` section, or `null`.
 */
network: InventorySectionSnapshot<NetworkInventory> | null, 
/**
 * Latest `software` section, or `null`.
 */
software: InventorySectionSnapshot<SoftwareInventory> | null, 
/**
 * Latest `services` section, or `null`.
 */
services: InventorySectionSnapshot<ServicesInventory> | null, 
/**
 * Latest `accounts` section, or `null`.
 */
accounts: InventorySectionSnapshot<AccountsInventory> | null, 
/**
 * Latest `readiness` section, or `null`.
 */
readiness: InventorySectionSnapshot<ReadinessInventory> | null, };

export type InventorySnapshot = { 
/**
 * Monotonic per-device, per-section generation.
 */
generation: number, 
/**
 * Domain-separated SHA-256 of the canonical section bytes (IN-6).
 */
section_sha256: string, 
/**
 * Endpoint collection time in Unix milliseconds (IN-10).
 */
collected_at_ms: number, 
/**
 * Source clock classification (IN-10).
 */
time_source: InventoryTimeSource, 
/**
 * Server receipt time in Unix milliseconds (IN-10).
 */
received_at_ms: number, 
/**
 * Tagged section payload.
 */
payload: InventorySectionData, };

export type DeviceInventorySection = { 
/**
 * The device's identifier.
 */
device_id: string, 
/**
 * Which section was requested.
 */
section: InventorySection, 
/**
 * Latest stored snapshot for this section, or `null` if never reported.
 */
snapshot: InventorySnapshot | null, };

export type InventoryHistoryEntry = { 
/**
 * Opaque history entry identifier (also the pagination cursor).
 */
id: string, 
/**
 * Which section changed.
 */
section: InventorySection, 
/**
 * Generation at which this change was recorded.
 */
generation: number, 
/**
 * Domain-separated SHA-256 of the canonical section bytes (IN-6).
 */
section_sha256: string, 
/**
 * Endpoint collection time in Unix milliseconds (IN-10).
 */
collected_at_ms: number, 
/**
 * Source clock classification (IN-10).
 */
time_source: InventoryTimeSource, 
/**
 * Server receipt time in Unix milliseconds (IN-10).
 */
received_at_ms: number, 
/**
 * Tagged section payload recorded at this revision.
 */
payload: InventorySectionData, };

export type SoftwareSearchHit = { 
/**
 * Opaque row identifier (used as pagination cursor `after`, never endpoint text, IN-13).
 */
id: string, 
/**
 * The device that reported this package.
 */
device_id: string, 
/**
 * Endpoint-reported hostname, or `null`.
 */
hostname: string | null, 
/**
 * The device's site.
 */
site_id: string, 
/**
 * The site's name.
 */
site_name: string, 
/**
 * Whether the device is currently connected (MT-40).
 */
connected: boolean, 
/**
 * The matched installed software package.
 */
package: SoftwarePackage, 
/**
 * Endpoint collection time of the `software` section in Unix milliseconds (IN-10).
 */
collected_at_ms: number, 
/**
 * Source clock classification (IN-10).
 */
time_source: InventoryTimeSource, 
/**
 * Server receipt time of the `software` section in Unix milliseconds (IN-10).
 */
received_at_ms: number, };

export type Interpreter = "powershell" | "cmd" | "bash" | "sh" | "zsh" | "python3" | "osascript";

export type Stream = "stdout" | "stderr";

export type ScriptLibrary = "global" | "tenant";

export type ParameterType = "string" | "integer" | "boolean" | "choice";

export type ScriptParameter = { 
/**
 * Environment variable name (PR-71; never a PR-150 reserved name).
 */
name: string, 
/**
 * Declared value type.
 */
type: ParameterType, 
/**
 * Human-readable description (0..=256 UTF-8 bytes, no NUL).
 */
description: string, 
/**
 * Whether callers must supply a value (or a non-secret `default` must exist).
 */
required: boolean, 
/**
 * Whether values are secret (`PR-144`, `TM-50`: sealed at rest, audited by name only).
 * Secret parameters may not declare a `default`.
 */
secret: boolean, 
/**
 * Optional default value (forbidden when `secret` is `true`).
 */
default?: string | null, 
/**
 * Inclusive lower bound for `integer` parameters (forbidden for other types).
 */
min?: number | null, 
/**
 * Inclusive upper bound for `integer` parameters (forbidden for other types; `min <= max`).
 */
max?: number | null, 
/**
 * Maximum UTF-8 byte length for `string` parameters (`1..=4096`, forbidden for other types).
 */
max_len?: number | null, 
/**
 * Allowed values for `choice` parameters (`1..=64` distinct values, forbidden for other types).
 */
choices?: Array<string> | null, };

export type CreateScriptRequest = { 
/**
 * Script name: 1 to 128 UTF-8 bytes, trimmed, no control characters.
 */
name: string, 
/**
 * Script description: 0 to 2,048 UTF-8 bytes, no NUL.
 */
description: string, 
/**
 * Interpreter that runs version 1.
 */
interpreter: Interpreter, 
/**
 * Script text: at most 262,144 UTF-8 bytes, no NUL.
 */
body: string, 
/**
 * Declared typed parameters (at most 64; none reserved by PR-150).
 */
parameters: Array<ScriptParameter>, 
/**
 * Allowed operating-system families (non-empty, compatible with `interpreter`).
 */
os_families: Array<OsFamily>, 
/**
 * Default timeout in seconds (1..=86,400).
 */
timeout_s: number, 
/**
 * Default output cap in bytes (0..=262,144).
 */
output_cap_bytes: number, };

export type CreateScriptVersionRequest = { 
/**
 * Interpreter that runs this version.
 */
interpreter: Interpreter, 
/**
 * Script text: at most 262,144 UTF-8 bytes, no NUL.
 */
body: string, 
/**
 * Declared typed parameters (at most 64; none reserved by PR-150).
 */
parameters: Array<ScriptParameter>, 
/**
 * Allowed operating-system families (non-empty, compatible with `interpreter`).
 */
os_families: Array<OsFamily>, 
/**
 * Default timeout in seconds (1..=86,400).
 */
timeout_s: number, 
/**
 * Default output cap in bytes (0..=262,144).
 */
output_cap_bytes: number, };

export type SetScriptApprovalRequest = { 
/**
 * Whether technicians may read and run this script version.
 */
approved_for_technicians: boolean, };

export type ScriptInfo = { 
/**
 * The script's identifier.
 */
id: string, 
/**
 * Which library holds this script.
 */
library: ScriptLibrary, 
/**
 * Unique name within its library.
 */
name: string, 
/**
 * Description.
 */
description: string, 
/**
 * Author operator.
 */
created_by: string, 
/**
 * Creation time in Unix milliseconds.
 */
created_ms: number, 
/**
 * When archived, or `null` if active.
 */
archived_ms: number | null, };

export type ScriptVersionInfo = { 
/**
 * Version identifier.
 */
id: string, 
/**
 * Parent script identifier.
 */
script_id: string, 
/**
 * Which library holds this version.
 */
library: ScriptLibrary, 
/**
 * Monotonic version number starting at 1.
 */
version: number, 
/**
 * Interpreter.
 */
interpreter: Interpreter, 
/**
 * Script body text.
 */
body: string, 
/**
 * Lowercase hex SHA-256 of `body`.
 */
body_sha256: string, 
/**
 * Declared typed parameters.
 */
parameters: Array<ScriptParameter>, 
/**
 * Allowed operating-system families.
 */
os_families: Array<OsFamily>, 
/**
 * Default timeout in seconds.
 */
timeout_s: number, 
/**
 * Default output cap in bytes.
 */
output_cap_bytes: number, 
/**
 * Whether technicians may read and run this version.
 */
approved_for_technicians: boolean, 
/**
 * Operator who approved this version, or `null`.
 */
approved_by: string | null, 
/**
 * Approval time in Unix milliseconds, or `null`.
 */
approved_ms: number | null, 
/**
 * Author operator.
 */
created_by: string, 
/**
 * Creation time in Unix milliseconds.
 */
created_ms: number, };

export type CreatedScript = { 
/**
 * The newly created script header.
 */
script: ScriptInfo, 
/**
 * Its initial unapproved version 1.
 */
version: ScriptVersionInfo, };

export type JobState = "queued" | "sent" | "acknowledged" | "granted" | "running" | "finished" | "timed_out" | "cancelled" | "failed_to_start" | "interrupted" | "expired" | "refused" | "lost" | "revoked";

export type RunLibraryScriptRequest = { 
/**
 * Client-generated idempotency key (UUID, `PR-16`, `PR-158`).
 */
request_id: string, 
/**
 * Whether `script_version_id` names a version in this tenant's library or the global library.
 */
library: ScriptLibrary, 
/**
 * Pinned script version identifier (MT-99).
 */
script_version_id: string, 
/**
 * Distinct active target device identifiers in this tenant (`1..=100`).
 */
device_ids: Array<string>, 
/**
 * Parameter values keyed by declared parameter name (public and secret alike; split by the version's
 * parameter declarations so secrets are sealed and audited by name only, PR-144 / TM-50).
 */
parameters: { [key in string]: string }, 
/**
 * Optional timeout override in seconds (`1..=86,400`), or `null` to use the version's default.
 */
timeout_s: number | null, 
/**
 * Optional output cap override in bytes (`0..=262,144`), or `null` to use the version's default.
 */
output_cap_bytes: number | null, 
/**
 * How long the queued jobs stay eligible in seconds (`60..=2,592,000`), or `null` for 24 hours.
 */
expires_in_s: number | null, };

export type RunAdHocScriptRequest = { 
/**
 * Client-generated idempotency key (UUID, `PR-16`, `PR-158`).
 */
request_id: string, 
/**
 * Distinct active target device identifiers in this tenant (`1..=100`).
 */
device_ids: Array<string>, 
/**
 * Interpreter.
 */
interpreter: Interpreter, 
/**
 * Script body: at most 262,144 UTF-8 bytes, no NUL.
 */
body: string, 
/**
 * Positional arguments (must be empty for `powershell` and `cmd` on Windows, PR-135).
 */
args: Array<string>, 
/**
 * Environment variables (public and secret together; none may use a PR-150 reserved name).
 */
env: { [key in string]: string }, 
/**
 * Names in `env` whose values are secret (`PR-144`, `TM-50`: sealed at rest, audited by name only).
 */
secret_env: Array<string>, 
/**
 * Optional standard input encoded as unpadded base64url (at most 65,536 decoded bytes, PR-71), or `null`.
 */
stdin: string | null, 
/**
 * Timeout in seconds (`1..=86,400`).
 */
timeout_s: number, 
/**
 * Output cap in bytes (`0..=262,144`).
 */
output_cap_bytes: number, 
/**
 * How long the queued jobs stay eligible in seconds (`60..=2,592,000`), or `null` for 24 hours.
 */
expires_in_s: number | null, };

export type SignAdHocScriptRequest = { 
/**
 * Distinct active target device identifiers in this tenant (`1..=100`).
 */
device_ids: Array<string>, 
/**
 * Interpreter.
 */
interpreter: Interpreter, 
/**
 * Script body: at most 262,144 UTF-8 bytes, no NUL.
 */
body: string, 
/**
 * Positional arguments (must be empty for `powershell` and `cmd` on Windows, PR-135).
 */
args: Array<string>, 
/**
 * Public environment variables (none may use a PR-150 reserved name).
 */
env: { [key in string]: string }, 
/**
 * Names of the secret environment variables. None of them is in `env`.
 */
secret_env: Array<string>, 
/**
 * Optional standard input encoded as unpadded base64url (at most 65,536 decoded bytes, PR-71), or `null`.
 */
stdin: string | null, 
/**
 * Timeout in seconds (`1..=86,400`).
 */
timeout_s: number, 
/**
 * Output cap in bytes (`0..=262,144`).
 */
output_cap_bytes: number, 
/**
 * How long the queued jobs stay eligible in seconds (`60..=2,592,000`), or `null` for 24 hours.
 */
expires_in_s: number | null, };

export type JobKind = "script" | "install_updates" | "restart";

export type JobUpdate = { 
/**
 * `UpdateID`.
 */
update_id: string, 
/**
 * The revision.
 */
revision: number, 
/**
 * The outcome that the request began. A report says what became of it. `null` if nothing began, or nothing is known.
 */
outcome_id: string | null, 
/**
 * Why nothing was tried (`WU-141`, `WU-143`), or `null`.
 */
reason: string | null, 
/**
 * What stood in the way last, for `out_of_time`, or `null`.
 */
blocked: string | null, 
/**
 * How the outcome stands by the device's last report. Only the view of one job has it (`MT-198`), and `null` there means
 * that no report has named it.
 */
outcome: JobUpdateOutcome | null, };

export type JobUpdateOutcome = { 
/**
 * What was done.
 */
operation: OutcomeOperation, 
/**
 * What became of it. Only `verified` says that the update is installed.
 */
state: OutcomeState, 
/**
 * The error, as Windows gave it, or `null`.
 */
hresult: number | null, 
/**
 * When the state last changed, by the device's report.
 */
changed_ms: number, };

export type OutcomeOperation = "download" | "install" | "observed";

export type OutcomeState = "not_started" | "downloaded" | "failed" | "unknown" | "installed_unverified" | "restart_pending" | "verified" | "not_installed" | "superseded" | "unresolved";

export type JobSummary = { 
/**
 * The job's identifier.
 */
id: string, 
/**
 * Target device identifier.
 */
device_id: string, 
/**
 * Operator who created the job, or with whose authority a rule did (`MT-89`).
 */
author_operator_id: string, 
/**
 * Pinned tenant script version, or `null`.
 */
tenant_script_version_id: string | null, 
/**
 * Pinned global script version, or `null`.
 */
global_script_version_id: string | null, 
/**
 * Operator request idempotency key, or `null`.
 */
request_id: string | null, 
/**
 * The rule that made the job, or `null` for one that an operator started (`MT-155`).
 */
rule_id: string | null, 
/**
 * Current job state (`PR-155`).
 */
state: JobState, 
/**
 * What it does. What only a script has is `null` in a job of another kind (`MT-198`).
 */
kind: JobKind, 
/**
 * The updates that it installs, and what became of each. `null` for a script.
 */
updates: Array<JobUpdate> | null, 
/**
 * What a request to restart says, and what it came to. `null` for any other kind.
 */
restart: JobRestart | null, 
/**
 * Interpreter, or `null`.
 */
interpreter: Interpreter | null, 
/**
 * Lowercase hex SHA-256 of the script body, or `null`.
 */
body_sha256: string | null, 
/**
 * Timeout in seconds, or `null`.
 */
timeout_s: number | null, 
/**
 * Output cap in bytes.
 */
output_cap_bytes: number, 
/**
 * Creation timestamp (Unix ms).
 */
created_ms: number, 
/**
 * Expiry timestamp (Unix ms).
 */
expires_ms: number, 
/**
 * Process start timestamp (Unix ms), or `null`.
 */
started_ms: number | null, 
/**
 * Final completion timestamp (Unix ms), or `null`.
 */
finished_ms: number | null, 
/**
 * Cancellation request timestamp (Unix ms), or `null`.
 */
cancelled_ms: number | null, 
/**
 * Process exit code, or `null`.
 */
exit_code: number | null, 
/**
 * Stored output bytes on the server.
 */
output_kept_bytes: number, 
/**
 * Server-computed lowercase hex SHA-256 of stored output bytes (PR-129), or `null`.
 */
output_sha256: string | null, 
/**
 * Whether server-computed output hash or count differed from the agent's report (PR-129).
 */
output_mismatch: boolean, 
/**
 * Short 16-hex identifier of the operator key that signed this script job, or `null` (`MT-279`).
 */
signed_key_id: string | null, 
/**
 * Display name of the signing key from the tenant's stored key list, or `null` (`MT-279`).
 */
signed_signer: string | null, };

export type JobInfo = { 
/**
 * Declared secret parameter names only (never values, PR-144 / TM-50).
 */
secret_env: Array<string>, 
/**
 * When offered to the device, or `null`.
 */
sent_ms: number | null, 
/**
 * When acknowledged by the device, or `null`.
 */
acknowledged_ms: number | null, 
/**
 * When the single-use start grant was recorded, or `null` (PR-153).
 */
granted_ms: number | null, 
/**
 * Operator who requested cancellation, or `null` (PR-156).
 */
cancelled_by: string | null, 
/**
 * When cancellation was resolved, or `null` (PR-148, PR-156).
 */
cancel_resolved_ms: number | null, 
/**
 * When the agent's `job.result` was recorded, or `null`.
 */
result_received_ms: number | null, 
/**
 * When restore quarantine ended the job as `lost`, or `null` (PR-148).
 */
restore_lost_ms: number | null, 
/**
 * Agent refusal reason when `state == "refused"`, or `null`.
 */
refusal_reason: string | null, 
/**
 * Why the check of the signature on the device ended the job before it started, or `null`: a name, and the device's own
 * word (`MT-167`, `SI-30`).
 */
check_reason: string | null, 
/**
 * The clock or the member of the job that it is about, or `null`.
 */
check_detail: string | null, 
/**
 * Total output bytes produced by the job, or `null`.
 */
output_bytes: number | null, 
/**
 * Agent-reported lowercase hex SHA-256 of kept output bytes, or `null`.
 */
agent_output_sha256: string | null, 
/**
 * The job's identifier.
 */
id: string, 
/**
 * Target device identifier.
 */
device_id: string, 
/**
 * Operator who created the job, or with whose authority a rule did (`MT-89`).
 */
author_operator_id: string, 
/**
 * Pinned tenant script version, or `null`.
 */
tenant_script_version_id: string | null, 
/**
 * Pinned global script version, or `null`.
 */
global_script_version_id: string | null, 
/**
 * Operator request idempotency key, or `null`.
 */
request_id: string | null, 
/**
 * The rule that made the job, or `null` for one that an operator started (`MT-155`).
 */
rule_id: string | null, 
/**
 * Current job state (`PR-155`).
 */
state: JobState, 
/**
 * What it does. What only a script has is `null` in a job of another kind (`MT-198`).
 */
kind: JobKind, 
/**
 * The updates that it installs, and what became of each. `null` for a script.
 */
updates: Array<JobUpdate> | null, 
/**
 * What a request to restart says, and what it came to. `null` for any other kind.
 */
restart: JobRestart | null, 
/**
 * Interpreter, or `null`.
 */
interpreter: Interpreter | null, 
/**
 * Lowercase hex SHA-256 of the script body, or `null`.
 */
body_sha256: string | null, 
/**
 * Timeout in seconds, or `null`.
 */
timeout_s: number | null, 
/**
 * Output cap in bytes.
 */
output_cap_bytes: number, 
/**
 * Creation timestamp (Unix ms).
 */
created_ms: number, 
/**
 * Expiry timestamp (Unix ms).
 */
expires_ms: number, 
/**
 * Process start timestamp (Unix ms), or `null`.
 */
started_ms: number | null, 
/**
 * Final completion timestamp (Unix ms), or `null`.
 */
finished_ms: number | null, 
/**
 * Cancellation request timestamp (Unix ms), or `null`.
 */
cancelled_ms: number | null, 
/**
 * Process exit code, or `null`.
 */
exit_code: number | null, 
/**
 * Stored output bytes on the server.
 */
output_kept_bytes: number, 
/**
 * Server-computed lowercase hex SHA-256 of stored output bytes (PR-129), or `null`.
 */
output_sha256: string | null, 
/**
 * Whether server-computed output hash or count differed from the agent's report (PR-129).
 */
output_mismatch: boolean, 
/**
 * Short 16-hex identifier of the operator key that signed this script job, or `null` (`MT-279`).
 */
signed_key_id: string | null, 
/**
 * Display name of the signing key from the tenant's stored key list, or `null` (`MT-279`).
 */
signed_signer: string | null, };

export type CreatedJobs = { 
/**
 * The request's idempotency key (PR-158).
 */
request_id: string, 
/**
 * Created jobs (or the exact jobs from the first call on an idempotent repeat), ordered by `device_id`.
 */
jobs: Array<JobSummary>, };

export type CancelJobResponse = { 
/**
 * Updated job metadata.
 */
job: JobInfo, 
/**
 * Whether a `job.cancel` frame is still owed to the device (PR-156).
 */
cancel_owed: boolean, 
/**
 * `true` if this request recorded a new cancellation; `false` on an already-final or already-requested no-op.
 */
changed: boolean, };

export type SigningKeyInfo = { 
/**
 * The key's short name (`PR-97`): 16 hexadecimal characters.
 */
key_id: string, 
/**
 * Whose it is, as the root holder wrote it.
 */
name: string, };

export type SigningKeyListInfo = { 
/**
 * The list's number.
 */
serial: number, 
/**
 * When the root holder signed it.
 */
signed_ms: number, 
/**
 * When it ends. After that no script of this tenant can be signed.
 */
expires_ms: number, 
/**
 * The keys that may sign scripts.
 */
keys: Array<SigningKeyInfo>, 
/**
 * The list as it was signed, for the root holder's tool (`SI-52`). It holds no trust line.
 */
envelope: string, };

export type TenantSigningInfo = { 
/**
 * Whether the server records this tenant as being in signed-script mode. It says nothing about any PC.
 */
signed_script_mode: boolean, 
/**
 * The list, or `null` when the tenant has none.
 */
key_list: SigningKeyListInfo | null, };

export type UpdateTenantSigningRequest = { 
/**
 * The text of the file that the root holder's tool wrote (`SI-52`).
 */
file: string, 
/**
 * Whether a list under another root key may take the place of the stored one.
 */
replace_root: boolean, };

export type RequireSignaturesRequest = { 
/**
 * Whether every script needs an operator's signature.
 */
required: boolean, };

export type Containment = "unknown" | "not_in_mode" | "needs_repair" | "other_anchor" | "not_enforcing" | "no_key_list" | "contained";

export type TenantSignedModeInfo = { 
/**
 * They reported nothing about the mode.
 */
unknown: number, 
/**
 * They hold no root key.
 */
not_in_mode: number, 
/**
 * They are in the mode and need somebody at the PC. Nothing new runs there.
 */
needs_repair: number, 
/**
 * They trust another root key or another tenant.
 */
other_anchor: number, 
/**
 * They hold the root key and do not check scripts.
 */
not_enforcing: number, 
/**
 * They hold no key list that is good now. They run nothing.
 */
no_key_list: number, 
/**
 * They run only what an operator of this tenant signed.
 */
contained: number, 
/**
 * Subset of `contained` that also report enforcing `protection` (`PF-22`, `MT-286` item 3).
 */
protection_enforced: number, 
/**
 * Those of them, in whatever state, that hold an older key list than the tenant's newest.
 */
older_list: number, };

export type DeviceSignedModeInfo = { 
/**
 * The state it counts as now.
 */
state: Containment, 
/**
 * Whether this PC is `Contained` and also reports enforcing `protection` (`PF-22`, `MT-286` item 3).
 */
enforces_protection: boolean, 
/**
 * When the server heard it last, or `null` when it never did.
 */
reported_ms: number | null, 
/**
 * The number of the key list that it holds.
 */
list_serial: number | null, 
/**
 * When that list ends.
 */
list_expires_ms: number | null, 
/**
 * Whether that is the tenant's newest. `null` when it holds none of this tenant's.
 */
newest_list: boolean | null, 
/**
 * The time before which nothing that was signed counts on the PC (`SI-5`).
 */
mark_ms: number | null, 
/**
 * The last trust change that was stored for it, or `null` (`MT-175`).
 */
change: TrustChangeInfo | null, };

export type TrustChangeKind = "leave" | "replace_root";

export type TrustChangeState = "carried_out" | "refused" | "ended" | "overtaken" | "held_back" | "waiting";

export type TrustChangeInfo = { 
/**
 * The PC.
 */
device_id: string, 
/**
 * The name it has now.
 */
hostname: string, 
/**
 * The name of its site, in a list of them.
 */
site_name: string | null, 
/**
 * What it does.
 */
kind: TrustChangeKind, 
/**
 * How far it has come.
 */
state: TrustChangeState, 
/**
 * When the root holder signed it, by their clock.
 */
signed_ms: number, 
/**
 * When this server was given it.
 */
stored_ms: number, 
/**
 * When it was sent to the PC first, or `null`.
 */
sent_ms: number | null, 
/**
 * When it ends.
 */
expires_ms: number, 
/**
 * When the PC said that it had carried it out, or `null`.
 */
done_ms: number | null, 
/**
 * Why the PC did not take it when it was sent last: one of the names of `PR-201`.
 */
reason: string | null, 
/**
 * The clock that the reason is about.
 */
detail: string | null, };

export type TrustChangesPage = { 
/**
 * How many are carried out.
 */
carried_out: number, 
/**
 * How many were refused for good.
 */
refused: number, 
/**
 * How many ended before that.
 */
ended: number, 
/**
 * How many can not be carried out any more.
 */
overtaken: number, 
/**
 * How many are held back.
 */
held_back: number, 
/**
 * How many wait.
 */
waiting: number, 
/**
 * A page of them, by name.
 */
items: Array<TrustChangeInfo>, 
/**
 * The `after` of the next page, or `null` on the last.
 */
next_cursor: string | null, };

export type TrustPcsDownload = { 
/**
 * The text of the file for the root holder's tool (`SI-91`).
 */
file: string, 
/**
 * How many PCs are in it.
 */
pcs: number, };

export type StoreTrustChangesRequest = { 
/**
 * The text of the file that the root holder's tool wrote (`SI-96`).
 */
file: string, };

export type TrustChangeLeftOutReason = "no_such_pc" | "wrong_device" | "not_in_mode" | "no_record" | "other_root" | "too_old" | "stale_serial" | "wrong_hostname";

export type TrustChangeLeftOut = { 
/**
 * The PC that the change names.
 */
device_id: string, 
/**
 * The name that was signed.
 */
hostname: string, 
/**
 * Why.
 */
reason: TrustChangeLeftOutReason, };

export type TrustChangeRemoval = { 
/**
 * The PC.
 */
device_id: string, 
/**
 * Its name.
 */
hostname: string, };

export type StoredTrustChanges = { 
/**
 * What the changes do.
 */
kind: TrustChangeKind, 
/**
 * When they end.
 */
expires_ms: number, 
/**
 * How many are stored, those that were stored before included.
 */
stored: number, 
/**
 * The others.
 */
left_out: Array<TrustChangeLeftOut>, 
/**
 * The PCs that will remove their agent once they have left the mode, because somebody asked for it before (`SI-62`).
 */
removals: Array<TrustChangeRemoval>, };

export type SignedStatementsDownload = { 
/**
 * The text of the file for the signing tool (`SI-101`, item 2).
 */
file: string, 
/**
 * How many statements are in it.
 */
statements: number, 
/**
 * How many did not fit.
 */
left_out: number, };

export type WithdrawSignaturesRequest = { 
/**
 * The text of the file that the signing tool wrote (`SI-103`).
 */
file: string, };

export type RuleWithdrawalOutcome = "stopped" | "dropped" | "unsigned" | "later" | "unknown";

export type RuleWithdrawalInfo = { 
/**
 * The rule.
 */
rule_id: string, 
/**
 * Its name, if this server knows it.
 */
name: string | null, 
/**
 * What became of it.
 */
outcome: RuleWithdrawalOutcome, };

export type WithdrawnSignatures = { 
/**
 * How many are stored, those that were stored before included.
 */
stored: number, 
/**
 * How many take back what has ended already.
 */
over: number, 
/**
 * How many are for a PC that this tenant does not have, or whose agent is gone.
 */
no_such_pc: number, 
/**
 * How many jobs were cancelled with them.
 */
cancelled_jobs: number, 
/**
 * The rules.
 */
rules: Array<RuleWithdrawalInfo>, };

export type WithdrawalPendingPc = { 
/**
 * The PC.
 */
device_id: string, 
/**
 * Its name.
 */
hostname: string, 
/**
 * Why it did not take it, in its own words, if it was sent one.
 */
reason: string | null, };

export type SignatureWithdrawalInfo = { 
/**
 * This entry.
 */
id: string, 
/**
 * The PC of a run, or null for a rule.
 */
device_id: string | null, 
/**
 * The job of a run, or null for a rule. This server may not know it.
 */
job_id: string | null, 
/**
 * The rule, or null for a run. This server may not know it.
 */
rule_id: string | null, 
/**
 * The name of the PC or of the rule, where this server knows it.
 */
name: string | null, 
/**
 * When it was signed what is taken back. For a rule, the last moment that is covered.
 */
withdrawn_signed_ms: number, 
/**
 * Until when the withdrawal is of use.
 */
ends_ms: number, 
/**
 * When the withdrawal was signed.
 */
signed_ms: number, 
/**
 * Who signed it, by the tenant's list, or null when that key has left it. No PC would take it then.
 */
signer: string | null, 
/**
 * The number of that key.
 */
key_id: string, 
/**
 * When it was stored.
 */
stored_ms: number, 
/**
 * How many PCs reporting an anchor for this tenant have accepted this withdrawal at their current mark.
 */
accepted: number, 
/**
 * How many PCs reporting an unreadable record or an anchor for this tenant do not have this withdrawal at their current mark.
 */
pending: number, 
/**
 * How many PCs explicitly reported that they are not in signed-script mode and check no signature.
 */
outside: number, 
/**
 * How many PCs have not reported whether they are in signed-script mode (`SI-38`).
 */
unknown: number, 
/**
 * How many PCs reported an anchor for another tenant, so this tenant's withdrawal is not sent there.
 */
other_tenant: number, 
/**
 * Some of those that do not have it, by name.
 */
pending_pcs: Array<WithdrawalPendingPc>, };

export type SignatureWithdrawalsPage = { 
/**
 * At most 100, the last stored first.
 */
items: Array<SignatureWithdrawalInfo>, 
/**
 * The entry to ask for more with, or null at the end.
 */
next_cursor: string | null, };

export type SigningRequestState = "waiting" | "opened" | "signed" | "ran";

export type CreatedSigningRequest = { 
/**
 * The request.
 */
id: string, 
/**
 * The code to type into the signing tool. It is shown once.
 */
code: string, 
/**
 * When the request and its code end.
 */
ends_ms: number, 
/**
 * How many devices it is for. 0 for a rule that is signed for every device of the tenant.
 */
devices: number, };

export type SigningRequestInfo = { 
/**
 * The request.
 */
id: string, 
/**
 * What became of it.
 */
state: SigningRequestState, 
/**
 * When it ends.
 */
ends_ms: number, 
/**
 * How many devices it is for. 0 for a rule that is signed for every device of the tenant.
 */
devices: number, };

export type JobOutputPiece = { 
/**
 * Chunk identifier.
 */
id: string, 
/**
 * Byte offset of the first byte of this piece in the job's kept output.
 */
offset_bytes: number, 
/**
 * Which stream produced this piece (`stdout` or `stderr`).
 */
stream: Stream, 
/**
 * Raw chunk bytes encoded as unpadded base64url.
 */
data_b64: string, 
/**
 * Server receipt timestamp in Unix milliseconds.
 */
received_ms: number, };

export type JobOutputPage = { 
/**
 * The job's identifier.
 */
job_id: string, 
/**
 * Stored chunks in ascending `offset_bytes` order.
 */
items: Array<JobOutputPiece>, 
/**
 * Next byte offset to pass as `?from_offset=...` when another page may follow, or `null`.
 */
next_offset: number | null, };

export type JobStreamEnd = { 
/**
 * The job's identifier.
 */
job_id: string, 
/**
 * Final job state (`PR-77`, `PR-139`).
 */
state: JobState, 
/**
 * Process exit code, or `null` when no agent result or no process exit code exists.
 */
exit_code: number | null, 
/**
 * Total bytes emitted by the script before capping, or `null` when no agent result exists.
 */
output_bytes: number | null, 
/**
 * Bytes stored by the server up to `output_cap_bytes`.
 */
output_kept_bytes: number, 
/**
 * Server-computed SHA-256 over the stored output bytes (64 lowercase hex), or `null` when no
 * agent result has been recorded (`PR-129`, `D-15`).
 */
output_sha256: string | null, 
/**
 * `true` when the server's stored output count or SHA-256 disagreed with the agent's `job.result`
 * (`PR-129`).
 */
output_mismatch: boolean, };

export type JobOutputStreamFrame = { "type": "piece" } & JobOutputPiece | { "type": "caught_up", 
/**
 * Byte offset immediately following the last delivered chunk (or the requested `from_offset`).
 */
next_offset: number, 
/**
 * Current non-final state of the job when replay completed.
 */
state: JobState, } | { "type": "lagged", 
/**
 * Byte offset from which the server is catching up from the store.
 */
next_offset: number, } | { "type": "end" } & JobStreamEnd;

export type TerminalBytes = string;

export type TerminalFromBrowser = { "type": "open", 
/**
 * Which shell.
 */
shell: TerminalShellName, 
/**
 * The first width, in characters.
 */
cols: number, 
/**
 * The first height.
 */
rows: number, } | { "type": "input", 
/**
 * How many bytes came before these, those of `answer` included.
 */
offset: number, 
/**
 * 1 to 4,096 bytes.
 */
data_b64: TerminalBytes, } | { "type": "answer", 
/**
 * How many bytes came before these, those of `input` included.
 */
offset: number, 
/**
 * One of the forms of `RT-28`.
 */
data_b64: TerminalBytes, } | { "type": "keep", } | { "type": "resize", 
/**
 * The width, in characters.
 */
cols: number, 
/**
 * The height.
 */
rows: number, } | { "type": "ack", 
/**
 * How many bytes in all.
 */
received: number, } | { "type": "close", };

export type TerminalToBrowser = { "type": "refused", 
/**
 * A word of `RT-48`'s last list, a reason of `RT-15`, `invalid` or `no_answer`.
 */
reason: string, } | { "type": "opened", 
/**
 * The terminal's name, as the audit log has it.
 */
terminal_id: string, 
/**
 * Which shell.
 */
shell: TerminalShellName, 
/**
 * When it was opened.
 */
opened_ms: number, 
/**
 * The idle limit, in seconds (`RT-27`).
 */
idle_s: number, 
/**
 * The longest life, in seconds.
 */
life_s: number, } | { "type": "output", 
/**
 * How many bytes came before these.
 */
offset: number, 
/**
 * The bytes.
 */
data_b64: TerminalBytes, } | { "type": "ack", 
/**
 * How many bytes in all.
 */
received: number, } | { "type": "ending_soon", 
/**
 * `idle`, `life_over` or `session_expired`.
 */
reason: string, 
/**
 * When it ends.
 */
at_ms: number, } | { "type": "ended", 
/**
 * The recorded reason.
 */
reason: string, 
/**
 * How the shell exited, with `exited` only.
 */
exit_code: number | null, 
/**
 * Whether output was lost.
 */
output_dropped: boolean, };

export type TenantTerminalPolicy = { 
/**
 * Whether technicians may open terminals.
 */
technician_terminals: boolean, 
/**
 * Whether the tenant runs signed scripts only. No terminal opens there at all.
 */
signed_script_mode: boolean, 
/**
 * Whether this server opens terminals at all (`MT-243`). While it does not, the console says nothing of them.
 */
offered: boolean, };

export type TerminalShellName = "powershell" | "cmd";

export type SetTerminalPolicyRequest = { 
/**
 * Whether technicians may open terminals. Turning it on asks for a fresh proof.
 */
technician_terminals: boolean, };

export type PolicyRefusal = "hash_mismatch" | "invalid" | "unsupported_schema" | "below_floor";

export type ApiPolicyTarget = { "level": "tenant", } | { "level": "site", 
/**
 * Site identifier.
 */
site_id: string, } | { "level": "ring", 
/**
 * Update ring (`canary`, `standard`, `critical`).
 */
ring: DeviceRing, } | { "level": "tag", 
/**
 * Tag identifier.
 */
tag_id: string, } | { "level": "device", 
/**
 * Device identifier.
 */
device_id: string, };

export type RuleWeekday = "monday" | "tuesday" | "wednesday" | "thursday" | "friday" | "saturday" | "sunday";

export type RuleTriggerInfo = { "kind": "schedule", 
/**
 * The days, each at most once.
 */
weekdays: Array<RuleWeekday>, 
/**
 * The minute of the local day: 0 to 1439.
 */
local_minute: number, 
/**
 * `UTC`, or a name of the IANA time-zone database with a `/`.
 */
time_zone: string, } | { "kind": "enrollment", } | { "kind": "alert", 
/**
 * The kind.
 */
alert_kind: AlertKind, };

export type RuleInput = { 
/**
 * Its name, unique among the tenant's rules.
 */
name: string, 
/**
 * Whether `script_version_id` names a version of the tenant's library or of the global one.
 */
library: ScriptLibrary, 
/**
 * The version of the script it runs, which must be approved for technicians.
 */
script_version_id: string, 
/**
 * The values of the script's declared parameters, by name. None may be secret (`MT-151`).
 */
parameters: { [key in string]: string }, 
/**
 * What sets it off.
 */
trigger: RuleTriggerInfo, 
/**
 * The devices it runs on, or answers for.
 */
target: ApiPolicyTarget, 
/**
 * How long a device is left alone after a job of this rule, in seconds (`MT-150`).
 */
cooldown_s: number, 
/**
 * How many jobs for one device in 24 hours stop the rule when one more is due (`MT-150`).
 */
cutoff_runs: number, 
/**
 * How late it may still start, in seconds (`MT-147`).
 */
late_limit_s: number, 
/**
 * How long a job waits for a device that is offline, in seconds (`PR-84`).
 */
job_life_s: number, 
/**
 * Whether it can be set off.
 */
enabled: boolean, };

export type SaveRuleRequest = { 
/**
 * The revision that was read. Another one by now is answered `409 rule_changed`.
 */
revision: number, 
/**
 * The whole rule as it is to be.
 */
rule: RuleInput, };

export type EnableRuleRequest = { 
/**
 * The revision that was read. Another one by now is answered `409 rule_changed`.
 */
revision: number, };

export type RuleStopCause = "author_disabled" | "author_not_permitted" | "version_not_approved" | "script_archived" | "loop_cutoff" | "time_zone_unknown" | "parameters_refused" | "refused_by_server" | "not_signed" | "signature_ended" | "signature_refused" | "signature_withdrawn";

export type RuleStop = { 
/**
 * Why.
 */
reason: RuleStopCause, 
/**
 * When.
 */
stopped_ms: number, };

export type RuleSignatureInfo = { 
/**
 * When it was signed, by the signer's clock.
 */
signed_ms: number, 
/**
 * Its end date. The rule stops then.
 */
ends_ms: number, 
/**
 * The short name of the signing key.
 */
key_id: string, 
/**
 * Whose key that is, by the tenant's list. `null` when the key is not on it.
 */
signer: string | null, 
/**
 * Whether it is for every device of the tenant, also for later ones.
 */
every_device: boolean, 
/**
 * How many devices of the rule's target it leaves out: they came later, or have another name now. `null` in a list.
 */
left_out: number | null, };

export type PrepareRuleSigningRequest = { 
/**
 * The revision that was read. Another one by now is answered `409 rule_changed`.
 */
revision: number, 
/**
 * How many days the signature is good for: 7 to 365.
 */
days: number, };

export type SignRuleRequest = { 
/**
 * The signing request, which the tool has signed.
 */
request_id: string, };

export type RuleSummary = { 
/**
 * Its identifier.
 */
id: string, 
/**
 * Its name.
 */
name: string, 
/**
 * The library of its script.
 */
library: ScriptLibrary, 
/**
 * Its script.
 */
script_id: string, 
/**
 * The script's name.
 */
script_name: string, 
/**
 * The version it runs.
 */
script_version_id: string, 
/**
 * That version's number.
 */
script_version: number, 
/**
 * The names of the parameters it gives the script.
 */
parameter_names: Array<string>, 
/**
 * What sets it off.
 */
trigger: RuleTriggerInfo, 
/**
 * The devices it runs on, or answers for.
 */
target: ApiPolicyTarget, 
/**
 * The name of the target's site or tag, or the hostname of its device, which is an endpoint's text.
 * `null` for the other levels, and for a device that never gave a hostname.
 */
target_name: string | null, 
/**
 * How long a device is left alone after a job of this rule, in seconds.
 */
cooldown_s: number, 
/**
 * How many jobs for one device in 24 hours stop the rule when one more is due.
 */
cutoff_runs: number, 
/**
 * How late it may still start, in seconds.
 */
late_limit_s: number, 
/**
 * How long a job waits for a device that is offline, in seconds.
 */
job_life_s: number, 
/**
 * Whether it can be set off.
 */
enabled: boolean, 
/**
 * Why the server stopped it, or `null`.
 */
stop: RuleStop | null, 
/**
 * The signature that covers it, or `null`.
 */
signature: RuleSignatureInfo | null, 
/**
 * When a schedule is due next, or `null`: it is no schedule, or is not enabled.
 */
next_due_ms: number | null, 
/**
 * Grows with every change. A save and an enabling name it.
 */
revision: number, 
/**
 * Who created it.
 */
created_by: string, 
/**
 * When.
 */
created_ms: number, 
/**
 * The operator with whose authority it runs: the last who saved or enabled it (`MT-89`).
 */
author_operator_id: string, 
/**
 * When it last changed.
 */
updated_ms: number, };

export type RuleInfo = { 
/**
 * The values of its parameters, by name, or `null` for a role that may not read the audit log.
 */
parameters: { [key in string]: string } | null, 
/**
 * Its identifier.
 */
id: string, 
/**
 * Its name.
 */
name: string, 
/**
 * The library of its script.
 */
library: ScriptLibrary, 
/**
 * Its script.
 */
script_id: string, 
/**
 * The script's name.
 */
script_name: string, 
/**
 * The version it runs.
 */
script_version_id: string, 
/**
 * That version's number.
 */
script_version: number, 
/**
 * The names of the parameters it gives the script.
 */
parameter_names: Array<string>, 
/**
 * What sets it off.
 */
trigger: RuleTriggerInfo, 
/**
 * The devices it runs on, or answers for.
 */
target: ApiPolicyTarget, 
/**
 * The name of the target's site or tag, or the hostname of its device, which is an endpoint's text.
 * `null` for the other levels, and for a device that never gave a hostname.
 */
target_name: string | null, 
/**
 * How long a device is left alone after a job of this rule, in seconds.
 */
cooldown_s: number, 
/**
 * How many jobs for one device in 24 hours stop the rule when one more is due.
 */
cutoff_runs: number, 
/**
 * How late it may still start, in seconds.
 */
late_limit_s: number, 
/**
 * How long a job waits for a device that is offline, in seconds.
 */
job_life_s: number, 
/**
 * Whether it can be set off.
 */
enabled: boolean, 
/**
 * Why the server stopped it, or `null`.
 */
stop: RuleStop | null, 
/**
 * The signature that covers it, or `null`.
 */
signature: RuleSignatureInfo | null, 
/**
 * When a schedule is due next, or `null`: it is no schedule, or is not enabled.
 */
next_due_ms: number | null, 
/**
 * Grows with every change. A save and an enabling name it.
 */
revision: number, 
/**
 * Who created it.
 */
created_by: string, 
/**
 * When.
 */
created_ms: number, 
/**
 * The operator with whose authority it runs: the last who saved or enabled it (`MT-89`).
 */
author_operator_id: string, 
/**
 * When it last changed.
 */
updated_ms: number, };

export type RuleRunTrigger = { "kind": "schedule", 
/**
 * The time.
 */
scheduled_ms: number, 
/**
 * The earliest time it stands for, when earlier ones passed without a run; `null` otherwise.
 */
first_missed_ms: number | null, } | { "kind": "enrollment", 
/**
 * The device.
 */
device_id: string, } | { "kind": "alert", 
/**
 * The device it is about.
 */
device_id: string, 
/**
 * The alert.
 */
alert_id: string, };

export type RuleRunState = "pending" | "dispatched" | "missed" | "stopped" | "cancelled";

export type RuleRunInfo = { 
/**
 * Its identifier.
 */
id: string, 
/**
 * The revision of the rule that was set off.
 */
rule_revision: number, 
/**
 * What set it off.
 */
trigger: RuleRunTrigger, 
/**
 * Where it stands.
 */
state: RuleRunState, 
/**
 * When it was recorded.
 */
created_ms: number, 
/**
 * When it ended, or `null`.
 */
closed_ms: number | null, 
/**
 * How many devices it considered.
 */
devices_considered: number, 
/**
 * How many jobs it made.
 */
jobs_made: number, 
/**
 * How many devices had run the rule too recently (`MT-150`).
 */
skipped_cooldown: number, 
/**
 * How many devices could not run the script, or had left the target (`MT-148`).
 */
skipped_ineligible: number, 
/**
 * How many devices the rule's signature does not cover (`MT-170`).
 */
skipped_unsigned: number, };

export type PolicyWeakeningPass = "effective" | "locks_ignored" | "global_document";

export type PolicyWeakeningKind = "value_weakened" | "builtin_floor_to_explicit" | "enforcement_scope_relaxed" | "choice_changed" | "set_gained_members" | "lock_removed" | "lock_weakened" | "lock_scope_narrowed" | "unknown_setting_changed";

export type WindowsUpdateWarning = "no_window" | "no_restart_in_window" | "one_install_per_window" | "never_restarts";

export type PolicyCompileErrorKind = "set_limit_exceeded" | "document_too_large";

export type PolicySummary = { 
/**
 * Policy identifier.
 */
id: string, 
/**
 * Policy family (e.g. `"defender"`).
 */
family: string, 
/**
 * Unique policy name within `(tenant, family)`.
 */
name: string, 
/**
 * Policy document version (`>= 1`).
 */
version: number, 
/**
 * Operator who last created or modified this policy.
 */
updated_by: string, 
/**
 * Server timestamp of last update (ms).
 */
updated_ms: number, };

export type PolicyInfo = { 
/**
 * Policy identifier.
 */
id: string, 
/**
 * Policy family (`"defender"` or `"windows_update"`).
 */
family: string, 
/**
 * Unique policy name within `(tenant, family)`.
 */
name: string, 
/**
 * Policy document version (`>= 1`).
 */
version: number, 
/**
 * Source policy JSON document (`PR-170`).
 */
document: Record<string, unknown>, 
/**
 * Operator who last created or modified this policy.
 */
updated_by: string, 
/**
 * Server timestamp of last update (ms).
 */
updated_ms: number, 
/**
 * Tenant's `policy_revision` as of this response (`MT-117`).
 */
tenant_revision: number, 
/**
 * What to know about a policy for Windows updates that says only this (`WU-119`). A device can have it differently.
 */
warnings: Array<WindowsUpdateWarning>, };

export type CreatePolicyRequest = { 
/**
 * Policy family (`"defender"` or `"windows_update"`).
 */
family: string, 
/**
 * Policy name (1–128 UTF-8 bytes, trimmed, no control characters).
 */
name: string, 
/**
 * Source policy JSON document (`PR-170`).
 */
document: Record<string, unknown>, };

export type UpdatePolicyRequest = { 
/**
 * Expected current `policies.version` (`409 conflict` if stale).
 */
base_version: number, 
/**
 * Optional expected `tenants.policy_revision` from a preview (`null` to skip tenant-revision check).
 */
base_tenant_revision: number | null, 
/**
 * Optional expected `platform_state.global_policy_version` from a preview (`null` to skip check).
 */
base_global_version: number | null, 
/**
 * Policy name (1–128 UTF-8 bytes, trimmed, no control characters).
 */
name: string, 
/**
 * Source policy JSON document (`PR-170`).
 */
document: Record<string, unknown>, };

export type PolicyUpdateResponse = { 
/**
 * Updated policy representation.
 */
policy: PolicyInfo, 
/**
 * Whether this change weakened Defender (`MT-63`, `MT-96`).
 */
weakened: boolean, 
/**
 * Whether this change begins or stops patching for some device or target (`WU-58`, `WU-127`).
 */
changes_patching: boolean, 
/**
 * What to know about the policies for Windows updates that the change reaches (`WU-119`).
 */
warnings: Array<WindowsUpdateWarning>, 
/**
 * Active devices recompiled by this commit.
 */
compiled_devices: number, 
/**
 * Active devices that miss this change for now: more is set for them than a limit allows, already before it. Each is
 * compiled as soon as that is possible again (`MT-186`, item 8).
 */
kept_devices: number, 
/**
 * Active devices whose persisted `compiled_policies.sha256` changed (`MT-115`).
 */
changed_devices: number, };

export type PolicyAssignmentInfo = { 
/**
 * Assignment identifier.
 */
id: string, 
/**
 * Assigned policy identifier.
 */
policy_id: string, 
/**
 * Policy family (`"defender"` or `"windows_update"`).
 */
family: string, 
/**
 * Cascade target slot.
 */
target: ApiPolicyTarget, 
/**
 * Operator who made this assignment.
 */
assigned_by: string, 
/**
 * Server timestamp of assignment (ms).
 */
assigned_ms: number, };

export type AssignPolicyRequest = { 
/**
 * Policy to assign.
 */
policy_id: string, 
/**
 * Cascade target slot.
 */
target: ApiPolicyTarget, 
/**
 * Expected current `policies.version` of `policy_id` (`409 conflict` if stale).
 */
base_policy_version: number, 
/**
 * Optional expected `tenants.policy_revision` from a preview (`null` to skip).
 */
base_tenant_revision: number | null, 
/**
 * Optional expected `platform_state.global_policy_version` from a preview (`null` to skip).
 */
base_global_version: number | null, };

export type PolicyAssignmentResponse = { 
/**
 * Committed policy assignment.
 */
assignment: PolicyAssignmentInfo, 
/**
 * Tenant's `policy_revision` after this request.
 */
tenant_revision: number, 
/**
 * Whether this assignment weakened Defender (`MT-63`, `MT-96`).
 */
weakened: boolean, 
/**
 * Whether this change begins or stops patching for some device or target (`WU-58`, `WU-127`).
 */
changes_patching: boolean, 
/**
 * What to know about the policies for Windows updates that the change reaches (`WU-119`).
 */
warnings: Array<WindowsUpdateWarning>, 
/**
 * Active devices recompiled by this commit.
 */
compiled_devices: number, 
/**
 * Active devices that miss this change for now: more is set for them than a limit allows, already before it. Each is
 * compiled as soon as that is possible again (`MT-186`, item 8).
 */
kept_devices: number, 
/**
 * Active devices whose persisted `compiled_policies.sha256` changed (`MT-115`).
 */
changed_devices: number, };

export type PolicyLevel = "builtin" | "global" | "tenant" | "site" | "ring" | "tag" | "device";

export type AttentionReason = "licence_terms" | "user_input" | "hidden_locally" | "repeated_failure" | "low_disk";

export type Classification = "application" | "connectors" | "critical_updates" | "definition_updates" | "developer_kits" | "feature_packs" | "guidance" | "security_updates" | "service_packs" | "tools" | "update_rollups" | "updates" | "upgrades" | "unknown";

export type EvidenceKind = "published" | "server_deployed";

export type IncompleteReason = "cut" | "paused" | "restart" | "source" | "unreadable";

export type PatchDecision = "eligible" | "excluded" | "held" | "declined" | "superseded" | "awaiting_approval" | "release_unknown" | "waiting";

export type PatchSeverity = "critical" | "important" | "moderate" | "low";

export type ScanResult = "succeeded" | "incomplete" | "failed" | "aborted" | "timed_out";

export type ScanTrigger = "schedule" | "startup" | "request" | "window" | "verify" | "retry";

export type SourceKind = "windows_update" | "microsoft_update" | "wsus" | "other" | "unknown";

export type UpdateDecisionKind = "approve" | "hold" | "decline";

export type UpdateDecisionEnd = "withdrawn" | "replaced" | "target_deleted";

export type UpdateOuterEffect = "widens" | "narrows" | "same";

export type UpdateDecisionInfo = { 
/**
 * The decision. Another one for the same key never has this identifier.
 */
id: string, 
/**
 * `kb:<number>` or `update:<UpdateID>` (`WU-60`).
 */
key: string, 
/**
 * The devices it is for, or `null` for every tenant.
 */
target: ApiPolicyTarget | null, 
/**
 * What it says.
 */
decision: UpdateDecisionKind, 
/**
 * The last revision that an approval of an identifier covers.
 */
through_revision: number | null, 
/**
 * The last release that an approval of a KB number covers.
 */
released_through_ms: number | null, 
/**
 * Whether it binds narrower levels (`MT-56`).
 */
locked: boolean, 
/**
 * Why, in an operator's words.
 */
reason: string, 
/**
 * One more than that of the decision whose place it took.
 */
version: number, 
/**
 * Who decided.
 */
decided_by: string, 
/**
 * When.
 */
decided_ms: number, };

export type EndedUpdateDecisionInfo = { 
/**
 * The decision.
 */
id: string, 
/**
 * `kb:<number>` or `update:<UpdateID>` (`WU-60`).
 */
key: string, 
/**
 * The level it was made at.
 */
level: PolicyLevel, 
/**
 * The site, tag or device by its identifier, or the ring by its name. `null` for a whole tenant and for all of them.
 */
target: string | null, 
/**
 * What it said.
 */
decision: UpdateDecisionKind, 
/**
 * The last revision that an approval of an identifier covers.
 */
through_revision: number | null, 
/**
 * The last release that an approval of a KB number covers.
 */
released_through_ms: number | null, 
/**
 * Whether it bound narrower levels.
 */
locked: boolean, 
/**
 * Why it was made.
 */
reason: string, 
/**
 * Its version.
 */
version: number, 
/**
 * Who decided.
 */
decided_by: string, 
/**
 * When.
 */
decided_ms: number, 
/**
 * How it ended.
 */
ended: UpdateDecisionEnd, 
/**
 * Who ended it.
 */
ended_by: string, 
/**
 * When.
 */
ended_ms: number, 
/**
 * Why it was withdrawn.
 */
ended_reason: string | null, };

export type DecideUpdateRequest = { 
/**
 * `kb:<number>` or `update:<UpdateID>` (`WU-60`).
 */
key: string, 
/**
 * The devices it is for.
 */
target: ApiPolicyTarget, 
/**
 * What it says.
 */
decision: UpdateDecisionKind, 
/**
 * For an approval of an identifier: one of the limits that the preview lists (`WU-121`). `null` otherwise.
 */
through_revision: number | null, 
/**
 * For an approval of a KB number: one of the limits that the preview lists. `null` otherwise.
 */
released_through_ms: number | null, 
/**
 * Whether it binds narrower levels (`WU-123`).
 */
locked: boolean, 
/**
 * Why: 1 to 500 characters.
 */
reason: string, 
/**
 * The tenant's `policy_revision` that the preview named (`WU-95`).
 */
base_tenant_revision: number, 
/**
 * The platform's global version that the preview named.
 */
base_global_version: number, };

export type WithdrawUpdateDecisionRequest = { 
/**
 * Why: 1 to 500 characters.
 */
reason: string, 
/**
 * The tenant's `policy_revision` that the preview named (`WU-95`).
 */
base_tenant_revision: number, 
/**
 * The platform's global version that the preview named.
 */
base_global_version: number, };

export type DecideGlobalUpdateRequest = { 
/**
 * `kb:<number>` or `update:<UpdateID>` (`WU-60`).
 */
key: string, 
/**
 * What it says.
 */
decision: UpdateDecisionKind, 
/**
 * For an approval of an identifier: one of the limits that the preview lists (`WU-121`). `null` otherwise.
 */
through_revision: number | null, 
/**
 * For an approval of a KB number: one of the limits that the preview lists. `null` otherwise.
 */
released_through_ms: number | null, 
/**
 * Whether it binds narrower levels (`WU-123`).
 */
locked: boolean, 
/**
 * Why: 1 to 500 characters.
 */
reason: string, 
/**
 * The platform's global version that the preview named.
 */
base_global_version: number, };

export type WithdrawGlobalUpdateDecisionRequest = { 
/**
 * Why: 1 to 500 characters.
 */
reason: string, 
/**
 * The platform's global version that the preview named.
 */
base_global_version: number, };

export type PreviewUpdateDecisionRequest = { "kind": "decide", 
/**
 * `kb:<number>` or `update:<UpdateID>`.
 */
key: string, 
/**
 * The devices it is for.
 */
target: ApiPolicyTarget, 
/**
 * What it says.
 */
decision: UpdateDecisionKind, 
/**
 * The limit of an approval of an identifier. `null` asks for the one that most devices report (`WU-129`).
 */
through_revision: number | null, 
/**
 * The limit of an approval of a KB number. `null` asks for the one that most devices report.
 */
released_through_ms: number | null, 
/**
 * Whether it binds narrower levels.
 */
locked: boolean, } | { "kind": "withdraw", 
/**
 * The decision.
 */
decision_id: string, };

export type PreviewGlobalUpdateDecisionRequest = { "kind": "decide", 
/**
 * `kb:<number>` or `update:<UpdateID>`.
 */
key: string, 
/**
 * What it says.
 */
decision: UpdateDecisionKind, 
/**
 * The limit of an approval of an identifier. `null` asks for the one that most devices report (`WU-129`).
 */
through_revision: number | null, 
/**
 * The limit of an approval of a KB number. `null` asks for the one that most devices report.
 */
released_through_ms: number | null, 
/**
 * Whether it binds narrower levels.
 */
locked: boolean, } | { "kind": "withdraw", 
/**
 * The decision.
 */
decision_id: string, };

export type RingCounts = { 
/**
 * In the ring `canary`.
 */
canary: number, 
/**
 * In the ring `standard`.
 */
standard: number, 
/**
 * In the ring `critical`.
 */
critical: number, };

export type ApprovalLimitInfo = { 
/**
 * This revision and earlier ones, for an identifier.
 */
through_revision: number | null, 
/**
 * Releases until this time, for a KB number.
 */
released_through_ms: number | null, 
/**
 * How many devices report exactly this.
 */
device_count: number, 
/**
 * How many of these get their updates from a WSUS server. Its date is later than the release (`WU-48`).
 */
wsus_device_count: number, };

export type OfferedUpdateInfo = { 
/**
 * Its identifier, which all its revisions share.
 */
update_id: string, 
/**
 * Its revision.
 */
revision: number, 
/**
 * Its title. Plain text.
 */
title: string, 
/**
 * Its KB numbers.
 */
kbs: Array<number>, 
/**
 * Whether it has more numbers than fit.
 */
kbs_truncated: boolean, 
/**
 * What kind of update it is.
 */
classification: Classification, 
/**
 * Microsoft's rating, if it has one.
 */
severity: PatchSeverity | null, 
/**
 * Whether Windows calls it optional.
 */
optional: boolean, 
/**
 * Whether it is a beta.
 */
beta: boolean, 
/**
 * When it was released, as far as that is known.
 */
evidence: ReleaseEvidenceInfo | null, };

export type ReleaseEvidenceInfo = { 
/**
 * What kind of date it is.
 */
kind: EvidenceKind, 
/**
 * The date.
 */
at_ms: number, };

export type UpdateDecisionChange = { 
/**
 * The update.
 */
update: OfferedUpdateInfo, 
/**
 * What the policy says about it now.
 */
from: PatchDecision, 
/**
 * What it would say.
 */
to: PatchDecision, 
/**
 * On how many devices.
 */
device_count: number, };

export type UpdateDecisionVoided = { 
/**
 * The level that holds the lock.
 */
level: PolicyLevel, 
/**
 * On how many devices.
 */
device_count: number, };

export type UpdateDecisionEffect = { 
/**
 * Active devices that the decision is for.
 */
device_count: number, 
/**
 * These devices by ring.
 */
rings: RingCounts, 
/**
 * Those that never sent what they are offered.
 */
without_snapshot_count: number, 
/**
 * Those whose last snapshot is not current (`WU-25`).
 */
stale_snapshot_count: number, 
/**
 * Those whose policy or report the server cannot read, or whose policy is past a limit. The counts below leave them out.
 */
not_judged_count: number, 
/**
 * Those whose agent takes no policy for Windows updates, so that nothing is sent to them yet.
 */
unsupported_agent_count: number, 
/**
 * Those whose policy only observes, so that nothing installs there.
 */
observing_count: number, 
/**
 * Those that were offered an update that the key matches.
 */
offered_count: number, 
/**
 * The updates whose decision changes, those on the most devices first.
 */
changes: Array<UpdateDecisionChange>, 
/**
 * Whether there are more.
 */
changes_truncated: boolean, 
/**
 * Where a wider lock voids the decision, by level.
 */
voided: Array<UpdateDecisionVoided>, 
/**
 * For an approval: the limits that it can have, those that the most devices report first. With none it cannot be made.
 */
limits: Array<ApprovalLimitInfo>, 
/**
 * Whether there are more.
 */
limits_truncated: boolean, };

export type UpdateDecisionPreviewResponse = { 
/**
 * To send back as `base_tenant_revision`.
 */
tenant_revision: number, 
/**
 * To send back as `base_global_version`.
 */
global_version: number, 
/**
 * The decision in force that would be withdrawn or replaced.
 */
decision: UpdateDecisionInfo | null, 
/**
 * Whether the same is in force already, so that a request changes nothing (`WU-124`).
 */
is_in_force: boolean, 
/**
 * The limit that was judged.
 */
through_revision: number | null, 
/**
 * The limit that was judged.
 */
released_through_ms: number | null, 
/**
 * What it does to what the wider levels say, or `null` if they say nothing (`WU-96`).
 */
outer_effect: UpdateOuterEffect | null, 
/**
 * The level whose lock voids it on every device it is for.
 */
refused_by: PolicyLevel | null, 
/**
 * What it does.
 */
effect: UpdateDecisionEffect, 
/**
 * Devices that would be sent another policy.
 */
changed_device_count: number, 
/**
 * Devices that would keep the policy they have for now (`MT-186`, item 8).
 */
kept_device_count: number, 
/**
 * Protection-floor analysis for holding or declining updates in signed-script mode (`MT-287` item 1).
 */
protection: PolicyProtectionPreview, };

export type GlobalUpdateDecisionPreviewResponse = { 
/**
 * To send back as `base_global_version`.
 */
global_version: number, 
/**
 * The decision in force that would be withdrawn or replaced.
 */
decision: UpdateDecisionInfo | null, 
/**
 * Whether the same is in force already.
 */
is_in_force: boolean, 
/**
 * The limit that was judged.
 */
through_revision: number | null, 
/**
 * The limit that was judged.
 */
released_through_ms: number | null, 
/**
 * What it does in the tenants that were read.
 */
effect: UpdateDecisionEffect, 
/**
 * How many tenants were read.
 */
tenant_count: number, 
/**
 * Whether there may be tenants or devices that were not read.
 */
has_more_tenants: boolean, };

export type UpdateDecisionResponse = { 
/**
 * The decision that is in force.
 */
decision: UpdateDecisionInfo, 
/**
 * `false` if the same was in force already. Then nothing was written.
 */
changed: boolean, 
/**
 * The tenant's `policy_revision` now.
 */
tenant_revision: number, 
/**
 * What it does to what the wider levels say.
 */
outer_effect: UpdateOuterEffect | null, 
/**
 * The level whose lock voids it.
 */
refused_by: PolicyLevel | null, 
/**
 * Devices that were compiled again.
 */
compiled_devices: number, 
/**
 * Devices that miss this change for now (`MT-186`, item 8).
 */
kept_devices: number, 
/**
 * Devices that have another policy now.
 */
changed_devices: number, };

export type UpdateName = { 
/**
 * `UpdateID`.
 */
update_id: string, 
/**
 * The revision.
 */
revision: number, };

export type InstallUpdatesRequest = { 
/**
 * Made once for one decision, and sent again unchanged with a repeat (`PR-158`).
 */
request_id: string, 
/**
 * 1 to 64 updates, none twice.
 */
updates: Array<UpdateName>, 
/**
 * How long the request lives: 300 to 86,400 seconds, and 14,400 if it is left out.
 */
expires_in_s?: number, };

export type InstallUpdatesResponse = { 
/**
 * The job.
 */
job: JobSummary, };

export type JobRestart = { 
/**
 * What becomes of somebody who is signed in and away: `wait` or `after_notice` (`WU-77`).
 */
away_sessions: string, 
/**
 * `restarted`, `not_observed` or `not_restarted`. `null` while there is no end. **Only `restarted` says that the PC was
 * restarted**, and the state of the job never does.
 */
result: string | null, 
/**
 * Why it was not restarted, or `null`.
 */
reason: string | null, 
/**
 * What stood in the way last, for `out_of_time`, or `null`.
 */
blocked: string | null, 
/**
 * Windows' last refusal, or `null`.
 */
error: number | null, };

export type RestartDeviceRequest = { 
/**
 * Made once for one decision, and sent again unchanged with a repeat (`PR-158`).
 */
request_id: string, 
/**
 * `wait`, which is what counts if it is left out, or `after_notice` (`WU-77`).
 */
away_sessions?: string, 
/**
 * How long the request lives: 900 to 86,400 seconds, and 14,400 if it is left out.
 */
expires_in_s?: number, };

export type RestartDeviceResponse = { 
/**
 * The job.
 */
job: JobSummary, };

export type UpdateDecisionWithdrawalResponse = { 
/**
 * The tenant's `policy_revision` now.
 */
tenant_revision: number, 
/**
 * What counts from now on, compared with what counted until now.
 */
outer_effect: UpdateOuterEffect | null, 
/**
 * Devices that were compiled again.
 */
compiled_devices: number, 
/**
 * Devices that miss this change for now.
 */
kept_devices: number, 
/**
 * Devices that have another policy now.
 */
changed_devices: number, };

export type GlobalUpdateDecisionResponse = { 
/**
 * The decision that is in force.
 */
decision: UpdateDecisionInfo, 
/**
 * `false` if the same was in force already.
 */
changed: boolean, 
/**
 * The platform's global version now.
 */
global_version: number, };

export type GlobalUpdateDecisionWithdrawalResponse = { 
/**
 * The platform's global version now.
 */
global_version: number, };

export type CreateUpdateExceptionRequest = { 
/**
 * `kb:<number>` or `update:<UpdateID>` (`WU-60`).
 */
key: string, 
/**
 * A device, a site or the whole tenant.
 */
target: ApiPolicyTarget, 
/**
 * Why the update was late or is absent: 1 to 500 characters.
 */
reason: string, 
/**
 * When `true`, closes matching no-longer-offered missing update evidence rows in scope (`WU-112` item 3, `MT-291`).
 */
close_missing?: boolean, };

export type UpdateExceptionInfo = { 
/**
 * The exception.
 */
id: string, 
/**
 * `kb:<number>` or `update:<UpdateID>` (`WU-60`).
 */
key: string, 
/**
 * `tenant`, `site` or `device`.
 */
level: PolicyLevel, 
/**
 * The site or the device, which may be gone. `null` for the whole tenant.
 */
target_id: string | null, 
/**
 * Why, in an operator's words.
 */
reason: string, 
/**
 * Who recorded it.
 */
recorded_by: string, 
/**
 * When.
 */
recorded_ms: number, 
/**
 * Whether this exception closed no-longer-offered missing updates (`WU-112` item 3, `MT-291`).
 */
closes_missing: boolean, };

export type PatchLatencyTargetsResponse = { 
/**
 * Target in days (`1..=365`) for `critical` updates (and unrated `security_updates`/`critical_updates`, `Q-125`), or `null`.
 */
critical_days: number | null, 
/**
 * Target in days (`1..=365`) for `important` updates, or `null`.
 */
important_days: number | null, 
/**
 * Target in days (`1..=365`) for `moderate` updates, or `null`.
 */
moderate_days: number | null, 
/**
 * Target in days (`1..=365`) for `low` updates, or `null`.
 */
low_days: number | null, 
/**
 * Target in days (`1..=365`) for other unrated updates, or `null`.
 */
not_rated_days: number | null, };

export type SetPatchLatencyTargetsRequest = { 
/**
 * Target in days (`1..=365`) for `critical` updates (and unrated `security_updates`/`critical_updates`), or `null`.
 */
critical_days: number | null, 
/**
 * Target in days (`1..=365`) for `important` updates, or `null`.
 */
important_days: number | null, 
/**
 * Target in days (`1..=365`) for `moderate` updates, or `null`.
 */
moderate_days: number | null, 
/**
 * Target in days (`1..=365`) for `low` updates, or `null`.
 */
low_days: number | null, 
/**
 * Target in days (`1..=365`) for other unrated updates, or `null`.
 */
not_rated_days: number | null, };

export type TenantUpdateInfo = { 
/**
 * The update, in the words of the device with the lowest identifier.
 */
update: OfferedUpdateInfo, 
/**
 * On how many devices, by ring.
 */
offered: RingCounts, 
/**
 * How many of these devices report each decision.
 */
decisions: { [key in PatchDecision]?: number }, };

export type UpdateCause = { "kind": "never_installed" } | { "kind": "unknown_classification" } | { "kind": "unreadable" } | { "kind": "decision", 
/**
 * The key.
 */
key: string, 
/**
 * The level it was made at.
 */
level: PolicyLevel, 
/**
 * The decision.
 */
decision_id: string, } | { "kind": "replaced_by", 
/**
 * That update.
 */
update_id: string, } | { "kind": "setting", 
/**
 * Its name.
 */
setting: string, } | { "kind": "no_evidence" };

export type DeviceUpdateInfo = { 
/**
 * The update.
 */
update: OfferedUpdateInfo, 
/**
 * What the device says about it.
 */
decision: PatchDecision, 
/**
 * When the ring's wait ends.
 */
eligible_at_ms: number | null, 
/**
 * What decided, or `null` if the server does not come to the device's answer (`WU-64`).
 */
cause: UpdateCause | null, 
/**
 * Why it needs a person.
 */
attention: AttentionReason | null, 
/**
 * Whether somebody hid it on the device.
 */
hidden: boolean, 
/**
 * Whether it is downloaded.
 */
downloaded: boolean, 
/**
 * Why a request to install it now would be refused (`WU-141`), judged on the policy in force, or `null`.
 */
install_refusal: string | null, };

export type DeviceSnapshotInfo = { 
/**
 * When the device saw it, by its own statement.
 */
observed_ms: number, 
/**
 * When the server first received it.
 */
received_ms: number, 
/**
 * Whether it is current.
 */
current: boolean, 
/**
 * Where the updates came from.
 */
source: SourceKind, 
/**
 * Why something can be missing.
 */
incomplete: Array<IncompleteReason>, 
/**
 * How many updates there were. The device sends at most 128.
 */
offered: number, 
/**
 * The updates.
 */
updates: Array<DeviceUpdateInfo>, };

export type DeviceScanAttempt = { 
/**
 * Why it began.
 */
trigger: ScanTrigger, 
/**
 * When it ended.
 */
finished_ms: number, 
/**
 * What became of it.
 */
result: ScanResult, 
/**
 * Windows' own code, if it failed.
 */
hresult: number | null, };

export type DeviceUpdateWindow = { 
/**
 * When it begins.
 */
start_ms: number, 
/**
 * When it ends.
 */
end_ms: number, };

export type RequestedRestartInfo = { 
/**
 * `pending`, `noticing`, `snoozed` or `restarting` (`WU-75`).
 */
state: string, 
/**
 * When the notice or the snooze ends, or `null`.
 */
until_ms: number | null, 
/**
 * How often somebody asked for more time.
 */
snoozes_used: number, 
/**
 * What went wrong last, or `null`.
 */
problem: string | null, 
/**
 * How many people are signed in, or `null` while the PC does not know.
 */
signed_in: number | null, 
/**
 * How many of them are away.
 */
away: number | null, };

export type LastRestartInfo = { 
/**
 * `policy`, or `request` if an operator asked for it.
 */
kind: string, 
/**
 * When Windows was asked.
 */
asked_ms: number, 
/**
 * `restarted`, or `not_observed` if the agent did not see the PC restart.
 */
result: string, 
/**
 * Whether the PC has started once more since then. OwnRMM did not ask Windows for that. `null` while nobody can tell.
 */
started_again: boolean | null, };

export type UpdateAgentsResponse = { 
/**
 * The PCs with an agent that is neither revoked nor removed.
 */
pcs: number, 
/**
 * Those whose agent acts on them. The others only report.
 */
acting: number, };

export type DeviceUpdatesResponse = { 
/**
 * The device.
 */
device_id: string, 
/**
 * Whether the device is active. Nothing is shown of one that is revoked or whose agent was removed.
 */
active: boolean, 
/**
 * Whether its agent acts on policies for Windows updates (`MT-265`). Otherwise it only reports.
 */
acts_on_policy: boolean, 
/**
 * Whether its agent installs updates by name (`MT-195`). No agent that ships does yet.
 */
can_install: boolean, 
/**
 * Whether its agent restarts by request (`MT-260`). No agent that ships does yet.
 */
can_restart: boolean, 
/**
 * Why a request to restart would be refused now (`MT-261`, item 3), or `null`.
 */
restart_refusal: string | null, 
/**
 * How many requests the PC would take up, by its last report (`WU-176`), or `null` if it has said nothing of it.
 */
restarts_left: number | null, 
/**
 * The restart that an operator asked for and that runs now, or `null`.
 */
requested_restart: RequestedRestartInfo | null, 
/**
 * The last restart that was OwnRMM's own, or `null` if the agent knows of none.
 */
last_restart: LastRestartInfo | null, 
/**
 * Whether there is a report that this server cannot read. Nothing of it is shown.
 */
unreadable: boolean, 
/**
 * When the last report was received, or `null` if there is none.
 */
received_ms: number | null, 
/**
 * The last attempt to scan.
 */
attempt: DeviceScanAttempt | null, 
/**
 * What the device was offered last.
 */
snapshot: DeviceSnapshotInfo | null, 
/**
 * The next maintenance window.
 */
next_window: DeviceUpdateWindow | null, 
/**
 * The hold on Windows' own updating, or `null` from an agent that says nothing of it.
 */
hold: WindowsHoldInfo | null, };

export type WindowsHoldState = "none" | "held" | "ending" | "gone" | "unheard" | "overdue";

export type WindowsHoldInfo = { 
/**
 * How it stands.
 */
state: WindowsHoldState, 
/**
 * When it ends (`ending`, `unheard`), when it went (`gone`), or when it should have ended (`overdue`).
 */
at_ms: number | null, 
/**
 * Why, in the words of `PR-290`: `update_missing` or `no_complete_scan` for `ending`, and `limit`, `removed` or
 * `record_lost` for `gone`.
 */
reason: string | null, };

export type WindowsHoldDevice = { 
/**
 * The device.
 */
device_id: string, 
/**
 * Its name, as it said.
 */
hostname: string | null, 
/**
 * How its hold stands. Never `none` or `held`.
 */
hold: WindowsHoldInfo, };

export type WindowsHoldResponse = { 
/**
 * How many devices there are, also beyond the list.
 */
total: number, 
/**
 * The first of them, those that are `gone` or `overdue` before the others, and the earliest day first.
 */
devices: Array<WindowsHoldDevice>, };

export type TagInfo = { 
/**
 * Tag identifier.
 */
id: string, 
/**
 * Unique tag name within the tenant (1–64 UTF-8 bytes).
 */
name: string, 
/**
 * Unique cascade priority within the tenant (ascending order; higher applies later).
 */
priority: number, 
/**
 * Server creation timestamp (ms).
 */
created_ms: number, };

export type CreateTagRequest = { 
/**
 * Tag name (1–64 UTF-8 bytes, trimmed, no control characters).
 */
name: string, 
/**
 * Unique signed 32-bit cascade priority.
 */
priority: number, };

export type UpdateTagRequest = { 
/**
 * Tag name (1–64 UTF-8 bytes, trimmed, no control characters).
 */
name: string, 
/**
 * Unique signed 32-bit cascade priority.
 */
priority: number, 
/**
 * Optional expected `tenants.policy_revision` from a preview (`null` to skip).
 */
base_tenant_revision: number | null, 
/**
 * Optional expected `platform_state.global_policy_version` from a preview (`null` to skip).
 */
base_global_version: number | null, };

export type TagUpdateResponse = { 
/**
 * Updated tag.
 */
tag: TagInfo, 
/**
 * Tenant's `policy_revision` after this request.
 */
tenant_revision: number, 
/**
 * Whether this change weakened Defender (`MT-63`, `MT-96`).
 */
weakened: boolean, 
/**
 * Whether this change begins or stops patching for some device or target (`WU-58`, `WU-127`).
 */
changes_patching: boolean, 
/**
 * What to know about the policies for Windows updates that the change reaches (`WU-119`).
 */
warnings: Array<WindowsUpdateWarning>, 
/**
 * Active devices recompiled by this commit.
 */
compiled_devices: number, 
/**
 * Active devices that miss this change for now: more is set for them than a limit allows, already before it. Each is
 * compiled as soon as that is possible again (`MT-186`, item 8).
 */
kept_devices: number, 
/**
 * Active devices whose persisted `compiled_policies.sha256` changed (`MT-115`).
 */
changed_devices: number, };

export type DevicePlacementInfo = { 
/**
 * Device identifier.
 */
device_id: string, 
/**
 * Current site identifier.
 */
site_id: string, 
/**
 * Current update ring.
 */
ring: DeviceRing, 
/**
 * Tags currently attached to this device, ordered by `priority ASC`.
 */
tags: Array<TagInfo>, 
/**
 * Tenant's `policy_revision` as of this snapshot.
 */
tenant_revision: number, };

export type UpdateDevicePlacementRequest = { 
/**
 * Target site identifier within the same tenant.
 */
site_id: string, 
/**
 * Target update ring.
 */
ring: DeviceRing, 
/**
 * Complete replacement list of tag identifiers (`<= 64`, no duplicates).
 */
tag_ids: Array<string>, 
/**
 * Optional expected `tenants.policy_revision` from a preview (`null` to skip).
 */
base_tenant_revision: number | null, 
/**
 * Optional expected `platform_state.global_policy_version` from a preview (`null` to skip).
 */
base_global_version: number | null, };

export type DevicePlacementResponse = { 
/**
 * Updated device placement.
 */
placement: DevicePlacementInfo, 
/**
 * Whether this move weakened Defender (`MT-63`, `MT-96`).
 */
weakened: boolean, 
/**
 * Whether this change begins or stops patching for some device or target (`WU-58`, `WU-127`).
 */
changes_patching: boolean, 
/**
 * What to know about the policies for Windows updates that the change reaches (`WU-119`).
 */
warnings: Array<WindowsUpdateWarning>, 
/**
 * Active devices that miss this change for now: more is set for them than a limit allows, already before it. Each is
 * compiled as soon as that is possible again (`MT-186`, item 8).
 */
kept_devices: number, 
/**
 * Whether the device's persisted `compiled_policies.sha256` changed (`MT-115`).
 */
hash_changed: boolean, 
/**
 * Persisted `compiled_policies.version` after compilation (or existing version on no-op).
 */
compiled_version: number | null, 
/**
 * Persisted `compiled_policies.sha256` hex after compilation, if any.
 */
compiled_sha256: string | null, };

export type DeviceEffectivePolicy = { 
/**
 * Device identifier.
 */
device_id: string, 
/**
 * Full effective policy document with provenance, Defender and every other family that the agent takes, compiled on this snapshot (`null` if `MT-55`/`PR-92` overflowed).
 */
effective_document: Record<string, unknown> | null, 
/**
 * Lowercase hex SHA-256 of canonical `effective_document` (`null` if `MT-55`/`PR-92` overflowed).
 */
effective_sha256: string | null, 
/**
 * Present if compiling the current cascade overflowed `MT-55`/`PR-92`.
 */
compile_error: PolicyCompileErrorKind | null, 
/**
 * Persisted `compiled_policies.version` (`null` if never compiled yet).
 */
compiled_version: number | null, 
/**
 * Persisted `compiled_policies.sha256` hex (`null` if never compiled yet).
 */
compiled_sha256: string | null, 
/**
 * Persisted `compiled_policies.compiled_at` timestamp (ms).
 */
compiled_ms: number | null, 
/**
 * Server-supported families omitted from the persisted document due to `hello.policy_schemas` (`PR-95`).
 */
unsupported_families: Array<string>, 
/**
 * Snapshot `platform_state.global_policy_version`.
 */
global_policy_version: number, 
/**
 * Snapshot `platform_state.builtin_policy_version`.
 */
builtin_policy_version: number, 
/**
 * Snapshot `tenants.policy_revision`.
 */
tenant_revision: number, 
/**
 * Agent's last reported `policy_sha256` hex, if any.
 */
reported_policy_sha256: string | null, 
/**
 * Last refused policy document hash hex, if any (`PR-95`).
 */
policy_refused_sha256: string | null, 
/**
 * Reason for the last policy refusal, if any (`PR-93`).
 */
policy_refused_reason: PolicyRefusal | null, 
/**
 * Weakened setting names reported in a `below_floor` refusal (at most 32 names, zero values; `MT-282`, `PR-273`).
 */
policy_refused_settings: Array<string> | null, 
/**
 * Total count of weakened settings in a `below_floor` refusal (`0` when refused before diff; `PR-273`).
 */
policy_refused_count: number | null, 
/**
 * Short refusal check name when a `below_floor` refusal occurred before diff (`PR-273`).
 */
policy_refused_check: string | null, 
/**
 * Optional clock or member name on a `below_floor` refusal (zero values; `PR-273`).
 */
policy_refused_detail: string | null, };

export type PolicyPreviewRequest = { "kind": "update_policy", 
/**
 * Policy identifier.
 */
policy_id: string, 
/**
 * Proposed source policy JSON document (`PR-170`).
 */
document: Record<string, unknown>, } | { "kind": "delete_policy", 
/**
 * Policy identifier.
 */
policy_id: string, } | { "kind": "assign_policy", 
/**
 * Policy identifier.
 */
policy_id: string, 
/**
 * Target slot.
 */
target: ApiPolicyTarget, } | { "kind": "unassign_policy", 
/**
 * Assignment identifier.
 */
assignment_id: string, } | { "kind": "place_device", 
/**
 * Device identifier.
 */
device_id: string, 
/**
 * Proposed site identifier.
 */
site_id: string, 
/**
 * Proposed update ring.
 */
ring: DeviceRing, 
/**
 * Proposed replacement tag identifiers (`<= 64`, no duplicates).
 */
tag_ids: Array<string>, } | { "kind": "update_tag", 
/**
 * Tag identifier.
 */
tag_id: string, 
/**
 * Proposed cascade priority.
 */
priority: number, } | { "kind": "delete_tag", 
/**
 * Tag identifier.
 */
tag_id: string, };

export type PolicyPreviewFinding = { 
/**
 * Canonical setting path (e.g. `"network_protection"`, `"asr_rules.<guid>"`, or `"*"` on overflow recovery).
 */
setting: string, 
/**
 * Comparison pass (`effective` or `locks_ignored`).
 */
pass: PolicyWeakeningPass, 
/**
 * Reason this transition requires step-up.
 */
kind: PolicyWeakeningKind, 
/**
 * Number of affected active devices that produced this finding.
 */
device_count: number, 
/**
 * Whether an imagined target-baseline evaluation also produced this finding.
 */
includes_target_baseline: boolean, };

export type DevicePolicyPreview = { 
/**
 * Device identifier.
 */
device_id: string, 
/**
 * Effective policy hash before the change, in every family (`null` if `before` overflowed `MT-55`/`PR-92`).
 */
before_sha256: string | null, 
/**
 * Effective policy hash after the change.
 */
after_sha256: string, 
/**
 * Whether that hash changed (`true` if `before_sha256 != Some(after_sha256)`).
 */
hash_changed: boolean, 
/**
 * Whether this device weakened in either pass.
 */
weakens: boolean, 
/**
 * Whether patching begins or stops for this device.
 */
changes_patching: boolean, 
/**
 * Complete compiled document with provenance after the change (`PR-168`).
 */
after_document: Record<string, unknown>, };

export type TargetPolicyPreview = { 
/**
 * Evaluated target slot.
 */
target: ApiPolicyTarget, 
/**
 * `true` when this target currently matches zero active devices.
 */
empty_scope: boolean, 
/**
 * Compiled baseline hash before the change (`null` if `before` overflowed `MT-55`/`PR-92`).
 */
before_sha256: string | null, 
/**
 * Compiled baseline hash after the change.
 */
after_sha256: string, 
/**
 * Whether the baseline hash changed.
 */
hash_changed: boolean, 
/**
 * Whether this target baseline weakened in either pass.
 */
weakens: boolean, 
/**
 * Whether patching begins or stops at this target, alone or combined with a site or a ring.
 */
changes_patching: boolean, 
/**
 * Complete compiled document with provenance for the imagined target device.
 */
after_document: Record<string, unknown>, };

export type PolicyPreviewResponse = { 
/**
 * Snapshot `tenants.policy_revision` to send back as `base_tenant_revision` on commit.
 */
tenant_revision: number, 
/**
 * Snapshot `platform_state.global_policy_version` to send back as `base_global_version` on commit.
 */
global_policy_version: number, 
/**
 * Snapshot `platform_state.builtin_policy_version`.
 */
builtin_policy_version: number, 
/**
 * Current `policies.version` of the named policy (`UpdatePolicy`, `DeletePolicy`, `AssignPolicy`).
 */
policy_version: number | null, 
/**
 * `true` iff any affected active device or evaluated target baseline weakened.
 */
weakens_defender: boolean, 
/**
 * Whether it begins or stops patching for some affected device or target (`WU-58`, `WU-127`).
 */
changes_patching: boolean, 
/**
 * `true` iff committing this change requires a fresh step-up proof: it weakens Defender or changes patching.
 */
requires_step_up: boolean, 
/**
 * What to know about the policies for Windows updates that the change reaches (`WU-119`).
 */
warnings: Array<WindowsUpdateWarning>, 
/**
 * Total active devices affected by this change.
 */
affected_device_count: number, 
/**
 * Active devices whose effective policy changes: Defender, and every other family that their agents take.
 */
changed_device_count: number, 
/**
 * Active devices that weaken.
 */
weakened_device_count: number, 
/**
 * Active devices for which patching begins or stops.
 */
patching_device_count: number, 
/**
 * Active devices that go on with the policy they have: more is set for them than a limit allows, already before the change.
 */
kept_device_count: number, 
/**
 * Decisions about Windows updates that end with a tag that is deleted (`WU-124`). 0 for every other change.
 */
ended_decision_count: number, 
/**
 * `true` when at least one affected target currently reaches zero active devices.
 */
empty_target_evaluated: boolean, 
/**
 * `true` when at least one empty target weakened.
 */
empty_target_weakened: boolean, 
/**
 * Deduplicated weakening findings, capped at `policy_preview_findings_max`.
 */
findings: Array<PolicyPreviewFinding>, 
/**
 * `true` when more deduplicated findings existed than `policy_preview_findings_max`.
 */
findings_truncated: boolean, 
/**
 * Bounded sample of affected active devices ordered by `device_id ASC`.
 */
sample_devices: Array<DevicePolicyPreview>, 
/**
 * `true` when more affected devices existed than `policy_preview_sample_devices_max`.
 */
sample_devices_truncated: boolean, 
/**
 * Bounded evaluated target baselines ordered by `(level_rank, target)`.
 */
target_previews: Array<TargetPolicyPreview>, 
/**
 * `true` when more target baselines existed than `policy_preview_targets_max`.
 */
target_previews_truncated: boolean, 
/**
 * Protection-floor weakening analysis and required signed exceptions (`MT-287` item 1).
 */
protection: PolicyProtectionPreview, };

export type GlobalPolicyInfo = { 
/**
 * Global policy row identifier (`null` before first save).
 */
id: string | null, 
/**
 * Policy family (`"defender"` or `"windows_update"`).
 */
family: string, 
/**
 * Document version (`0` before first save, `>= 1` once persisted).
 */
version: number, 
/**
 * Platform-wide `platform_state.global_policy_version`.
 */
global_policy_version: number, 
/**
 * Platform-wide `platform_state.builtin_policy_version`.
 */
builtin_policy_version: number, 
/**
 * Source policy JSON document (`{}` before first save).
 */
document: Record<string, unknown>, 
/**
 * Operator who last modified the global policy (`null` before first save).
 */
updated_by: string | null, 
/**
 * Timestamp of last modification (`null` before first save).
 */
updated_ms: number | null, 
/**
 * What to know about a policy for Windows updates that says only this (`WU-119`).
 */
warnings: Array<WindowsUpdateWarning>, };

export type PreviewGlobalPolicyRequest = { 
/**
 * Proposed global policy JSON document (`PR-170`).
 */
document: Record<string, unknown>, };

export type GlobalPolicyPreviewFinding = { 
/**
 * Canonical setting path.
 */
setting: string, 
/**
 * Always `global_document`.
 */
pass: PolicyWeakeningPass, 
/**
 * Reason this transition requires step-up.
 */
kind: PolicyWeakeningKind, };

export type GlobalPolicyPreviewResponse = { 
/**
 * Policy family (`"defender"` or `"windows_update"`).
 */
family: string, 
/**
 * Current `global_policies.version` (`0` before first save), to send back as `base_version`.
 */
current_version: number, 
/**
 * Current `platform_state.global_policy_version`.
 */
global_policy_version: number, 
/**
 * Current `platform_state.builtin_policy_version`.
 */
builtin_policy_version: number, 
/**
 * Whether this edit weakens Defender setting-by-setting (`MT-63`).
 */
weakens_defender: boolean, 
/**
 * Whether it changes `enforcement_mode` of the family `windows_update`, its lock included (`WU-127`).
 */
changes_patching: boolean, 
/**
 * What to know about a policy for Windows updates that says only this (`WU-119`).
 */
warnings: Array<WindowsUpdateWarning>, 
/**
 * Whether committing requires a fresh `super_admin` step-up proof.
 */
requires_step_up: boolean, 
/**
 * Setting-level weakening findings.
 */
findings: Array<GlobalPolicyPreviewFinding>, };

export type UpdateGlobalPolicyRequest = { 
/**
 * Expected current `global_policies.version` (`0` before first save; `409 conflict` if stale).
 */
base_version: number, 
/**
 * Proposed global policy JSON document (`PR-170`).
 */
document: Record<string, unknown>, };

export type GlobalPolicyUpdateResponse = { 
/**
 * Updated global policy representation.
 */
policy: GlobalPolicyInfo, 
/**
 * Whether this change weakened Defender (`MT-63`).
 */
weakened: boolean, 
/**
 * Whether it changes `enforcement_mode` of the family `windows_update`, its lock included (`WU-127`).
 */
changes_patching: boolean, };

export type ExclusionKind = "exclusion_paths" | "exclusion_extensions" | "exclusion_processes" | "exclusion_ip_addresses" | "asr_exclusions";

export type ComplianceState = "not_applicable" | "not_enforced" | "defender_off" | "managed_elsewhere" | "not_auditable" | "error" | "compliant" | "repaired" | "drift";

export type PolicyOwner = "other_antivirus" | "controlled_configuration" | "group_policy" | "tamper_protection" | "mdm" | "unknown";

export type DefenderRunningMode = "active" | "passive" | "off";

export type AntivirusRegistrationState = "on" | "off" | "snoozed" | "expired";

export type RegisteredAntivirus = { 
/**
 * Display name reported by Security Center: 1..=128 bytes, no control chars.
 */
name: string, 
/**
 * Protection state (`DF-48`).
 */
state: AntivirusRegistrationState, 
/**
 * Whether WSC reports its definitions as up to date, if known.
 */
signatures_up_to_date: boolean | null, };

export type UnlistedExclusionEntry = { 
/**
 * Unlisted exclusion string, truncated on a UTF-8 char boundary to at most 1,024 bytes, no NUL.
 */
value: string, 
/**
 * Authority that wrote the exclusion, if known (`DF-59`).
 */
owner: PolicyOwner | null, };

export type UnlistedExclusionBucket = { 
/**
 * True count of unlisted exclusions of this kind observed on the machine (`1..=2^53-1`).
 */
total_count: number, 
/**
 * Up to 64 sampled entries (`0..=64` allowed when frame budget leaves room for `total_count` only).
 */
entries: Array<UnlistedExclusionEntry>, };

export type DefenderReportObservation = { 
/**
 * Classified Defender running mode (`DF-12`).
 */
running_mode: DefenderRunningMode, 
/**
 * Raw `AMRunningMode` string when reported (`DF-12`).
 */
raw_running_mode: string | null, 
/**
 * Whether `DisableAntiSpyware` exists under Group Policy (`DF-46`).
 */
disable_antispyware_gpo: boolean | null, 
/**
 * `IsTamperProtected` (`None` means unknown, `DF-13`).
 */
tamper_protected: boolean | null, 
/**
 * `TamperProtectionSource` (`DF-13`).
 */
tamper_protection_source: string | null, 
/**
 * Whole UTC hours since last signature update (`None` when unknown or `signature_never_updated == true`, `DF-14`).
 */
signature_age_hours: number | null, 
/**
 * `true` when `AntivirusSignatureLastUpdated` is null or age is `65535` (`DF-14`).
 */
signature_never_updated: boolean, 
/**
 * `AntivirusSignatureVersion` (`DF-57`).
 */
signature_version: string | null, 
/**
 * `AMProductVersion` (`DF-57`).
 */
product_version: string | null, 
/**
 * `AMEngineVersion` (`DF-57`).
 */
engine_version: string | null, 
/**
 * `ManagedDefenderProductType` (`DF-57`, section 3).
 */
managed_defender_product_type: number | null, 
/**
 * `ControlledConfigurationState` (`DF-57`, section 3).
 */
controlled_configuration_state: string | null, 
/**
 * Whether Windows Security Center could be read (`DF-48`).
 */
security_center_available: boolean | null, 
/**
 * Registered antivirus products (`DF-48`, at most 32).
 */
registered_antivirus: Array<RegisteredAntivirus>, 
/**
 * Extra ASR rule GUIDs present on the machine outside the managed catalog (`DF-26`, at most 64).
 */
unmanaged_asr_rules: Record<string, string>, 
/**
 * Unlisted exclusions grouped by kind (`DF-59`, `DF-62`).
 */
unlisted_exclusions: Partial<Record<ExclusionKind, UnlistedExclusionBucket>>, };

export type ComplianceStatus = "compliant" | "drifting" | "failing" | "not_applicable" | "stale" | "unknown";

export type ComplianceStaleReason = "receipt_expired" | "ambiguous_observation_time" | "observation_expired" | "offline_buffered" | "policy_superseded";

export type ComplianceUnknownReason = "never_reported" | "no_policy_applied";

export type Df56Counts = { 
/**
 * `not_applicable` (`DF-2`, `DF-7`, `DF-24`, `DF-29`).
 */
not_applicable: number, 
/**
 * `not_enforced` (`DF-19`, `DF-22`, `DF-60`, `DF-64`).
 */
not_enforced: number, 
/**
 * `defender_off` (`DF-46`).
 */
defender_off: number, 
/**
 * `managed_elsewhere` (`DF-39`, `DF-42`).
 */
managed_elsewhere: number, 
/**
 * `not_auditable` (`DF-36`).
 */
not_auditable: number, 
/**
 * `error` (`DF-10`, `DF-16`).
 */
error: number, 
/**
 * `compliant` (`DF-56`, `DF-61`).
 */
compliant: number, 
/**
 * `repaired` (`DF-53`, `DF-56`).
 */
repaired: number, 
/**
 * `drift` (`DF-56`).
 */
drift: number, };

export type ComplianceRollupCounts = { 
/**
 * Total devices in this scope (`compliant + drifting + failing + not_applicable + stale + unknown`).
 */
total_devices: number, 
/**
 * Devices currently compliant with their compiled policy.
 */
compliant: number, 
/**
 * Devices currently drifting (`drift` or `repaired` with no `failing` setting).
 */
drifting: number, 
/**
 * Devices currently failing (`defender_off`, `error`, `not_auditable`, `managed_elsewhere`, or blocking `not_enforced`).
 */
failing: number, 
/**
 * Devices currently not applicable (all non-applicable or `observation_only` with no failing/drifting setting).
 */
not_applicable: number, 
/**
 * Devices with an existing Defender report that is stale under `Q-50` / `DF-65`.
 */
stale: number, 
/**
 * Devices with no Defender compliance report or an empty/unapplied report (`DF-55`, `DF-65`).
 */
unknown: number, 
/**
 * Current (non-stale) device counts for each of the nine `DF-56` states (`DF-65.3`).
 */
df56: Df56Counts, };

export type ComplianceTenantSummary = { 
/**
 * Tenant identifier.
 */
tenant_id: string, 
/**
 * Tenant display name.
 */
tenant_name: string, 
/**
 * Aggregated device compliance counts for this tenant.
 */
counts: ComplianceRollupCounts, };

export type ComplianceSiteSummary = { 
/**
 * Owning tenant identifier.
 */
tenant_id: string, 
/**
 * Owning tenant display name.
 */
tenant_name: string, 
/**
 * Site identifier.
 */
site_id: string, 
/**
 * Site display name.
 */
site_name: string, 
/**
 * Aggregated device compliance counts for this site.
 */
counts: ComplianceRollupCounts, };

export type ComplianceSettingDiff = { 
/**
 * Canonical Defender setting key (e.g. `"realtime_protection"` or `"asr_rules.<guid>"`).
 */
setting: string, 
/**
 * Reported `DF-56` compliance state.
 */
state: ComplianceState, 
/**
 * Machine-readable reason (`not_enforced`, `not_auditable`, `error`, optional on `defender_off`/`drift`).
 */
reason: string | null, 
/**
 * Controlling authority (`DF-39`, present iff `state == ManagedElsewhere`).
 */
owner: PolicyOwner | null, 
/**
 * Desired policy value reported for this setting, if any.
 */
desired: unknown, 
/**
 * Actual value observed on the device (or pre-repair value for `repaired`), if any.
 */
actual: unknown, 
/**
 * Unmet dependency codes reported beside this setting (`DF-18`, `DF-23`, `DF-27`).
 */
unmet_dependencies: Array<string>, };

export type ComplianceDeviceSummary = { 
/**
 * Owning tenant identifier.
 */
tenant_id: string, 
/**
 * Owning tenant name.
 */
tenant_name: string, 
/**
 * Device's current site identifier.
 */
site_id: string, 
/**
 * Device's current site name.
 */
site_name: string, 
/**
 * Device identifier.
 */
device_id: string, 
/**
 * Endpoint-reported hostname, if known (untrusted text, `PR-66`).
 */
hostname: string | null, 
/**
 * Device's update ring.
 */
ring: DeviceRing, 
/**
 * Whether the agent channel is connected now (heartbeats/presence, distinct from Defender report freshness).
 */
connected: boolean, 
/**
 * Server timestamp of the last agent heartbeat/activity, if any.
 */
last_seen_ms: number | null, 
/**
 * Revocation timestamp if revoked (`null` for active devices; non-null on archived tenant inspection).
 */
revoked_ms: number | null, 
/**
 * Computed 6-bucket compliance status at `evaluated_at_ms` (`DF-65`).
 */
status: ComplianceStatus, 
/**
 * Present iff `status == Stale` (`Q-50`, `DF-65`).
 */
stale_reason: ComplianceStaleReason | null, 
/**
 * Present iff `status == Unknown` (`DF-55`, `DF-65`).
 */
unknown_reason: ComplianceUnknownReason | null, 
/**
 * Effective `drift_interval_minutes` (`15..=60`, default `30`) governing `stale_after_ms`.
 */
drift_interval_minutes: number, 
/**
 * Exact `Q-50` staleness threshold in milliseconds (`drift_interval_minutes * 132_000`).
 */
stale_after_ms: number, 
/**
 * Server receipt timestamp (ms) of the last Defender `policy.report`, if any.
 */
last_observation_received_ms: number | null, 
/**
 * Agent observation timestamp (ms) of the last Defender `policy.report`, if any.
 */
last_observation_collected_ms: number | null, 
/**
 * Time source reported by the agent for `last_observation_collected_ms`.
 */
last_observation_time_source: InventoryTimeSource | null, 
/**
 * Whether the latest report's `policy_sha256` equals the device's current `compiled_policies.sha256`.
 */
policy_sha256_matches: boolean, 
/**
 * Last reported Defender running mode (`DF-12`), if known.
 */
defender_running_mode: DefenderRunningMode | null, 
/**
 * Last reported `IsTamperProtected` (`DF-13`), if known.
 */
tamper_protected: boolean | null, 
/**
 * Last reported `TamperProtectionSource` (`DF-13`), if known.
 */
tamper_protection_source: string | null, 
/**
 * Last reported signature age in whole UTC hours (`DF-14`), if known.
 */
signature_age_hours: number | null, 
/**
 * Whether Defender reported signatures were never updated (`DF-14`).
 */
signature_never_updated: boolean, 
/**
 * Per-`DF-56`-state setting counts from the latest Defender report.
 */
df56_counts: Df56Counts, 
/**
 * Sorted distinct `DF-39` authorities currently owning one or more settings on this device.
 */
owners: Array<PolicyOwner>, 
/**
 * Number of settings with `state NOT IN ('compliant', 'not_applicable')` in the latest report.
 */
differing_count: number, 
/**
 * Field-by-field desired vs actual diffs for non-compliant/non-applicable settings on this device.
 */
differing_fields: Array<ComplianceSettingDiff>, };

export type DefenderComplianceMatrixResponse = { 
/**
 * Server wall-clock timestamp (ms) at which freshness and staleness were evaluated (`MT-128`).
 */
evaluated_at_ms: number, 
/**
 * Exact compliance counts across all devices in the `(tenant_id, site_id)` scope.
 */
totals: ComplianceRollupCounts, 
/**
 * Per-tenant compliance rollups across authorized tenants in scope (derived from returned sites).
 */
tenants: Array<ComplianceTenantSummary>, 
/**
 * Per-site compliance rollups across authorized sites in scope (capped at `compliance_summary_sites_max`).
 */
sites: Array<ComplianceSiteSummary>, 
/**
 * `true` if more than `compliance_summary_sites_max` sites exist in scope (`totals` remains exact).
 */
sites_truncated: boolean, 
/**
 * One paginated slice of devices matching all active filters, ordered by `device_id ASC`.
 */
devices: Array<ComplianceDeviceSummary>, 
/**
 * Keyset cursor (`device_id`) to pass as `after=` for the next page, or `null` at end.
 */
next_cursor: string | null, };

export type DeviceComplianceSettingDetail = { 
/**
 * Canonical Defender setting key.
 */
setting: string, 
/**
 * Reported `DF-56` compliance state.
 */
state: ComplianceState, 
/**
 * Machine-readable reason, if any.
 */
reason: string | null, 
/**
 * Controlling authority (`DF-39`, present iff `state == ManagedElsewhere`).
 */
owner: PolicyOwner | null, 
/**
 * Desired policy value reported for this setting, if any.
 */
desired: unknown, 
/**
 * Actual value observed on the device (or pre-repair value for `repaired`), if any.
 */
actual: unknown, 
/**
 * Unmet dependency codes reported beside this setting (`DF-18`, `DF-23`, `DF-27`).
 */
unmet_dependencies: Array<string>, 
/**
 * Observation timestamp (ms) stored on this setting row, if any.
 */
collected_ms: number | null, 
/**
 * Time source stored on this setting row, if any.
 */
time_source: InventoryTimeSource | null, 
/**
 * Server receipt timestamp (ms) stored on this setting row.
 */
reported_ms: number, };

export type DeviceDefenderComplianceDetail = { 
/**
 * Server wall-clock timestamp (ms) at which freshness and staleness were evaluated (`MT-128`).
 */
evaluated_at_ms: number, 
/**
 * Owning tenant identifier.
 */
tenant_id: string, 
/**
 * Owning tenant display name.
 */
tenant_name: string, 
/**
 * Device's current site identifier.
 */
site_id: string, 
/**
 * Device's current site display name.
 */
site_name: string, 
/**
 * Device identifier.
 */
device_id: string, 
/**
 * Endpoint-reported hostname, if known (untrusted text, `PR-66`).
 */
hostname: string | null, 
/**
 * Device's update ring.
 */
ring: DeviceRing, 
/**
 * Whether the agent channel is connected now.
 */
connected: boolean, 
/**
 * Server timestamp of the last agent heartbeat/activity, if any.
 */
last_seen_ms: number | null, 
/**
 * Revocation timestamp if revoked (`null` for active devices).
 */
revoked_ms: number | null, 
/**
 * Computed 6-bucket compliance status at `evaluated_at_ms` (`DF-65`).
 */
status: ComplianceStatus, 
/**
 * Present iff `status == Stale` (`Q-50`, `DF-65`).
 */
stale_reason: ComplianceStaleReason | null, 
/**
 * Present iff `status == Unknown` (`DF-55`, `DF-65`).
 */
unknown_reason: ComplianceUnknownReason | null, 
/**
 * Effective `drift_interval_minutes` (`15..=60`, default `30`) governing `stale_after_ms`.
 */
drift_interval_minutes: number, 
/**
 * Exact `Q-50` staleness threshold in milliseconds (`drift_interval_minutes * 132_000`).
 */
stale_after_ms: number, 
/**
 * Lowercase hex SHA-256 of the device's current `compiled_policies.sha256`, if compiled.
 */
compiled_policy_sha256: string | null, 
/**
 * Monotonic sequence number of the latest Defender `policy.report`, if any.
 */
report_sequence: number | null, 
/**
 * Schema version of the latest Defender `policy.report`, if any.
 */
report_schema_version: string | null, 
/**
 * Lowercase hex SHA-256 of the policy evaluated by the latest report, if any.
 */
report_policy_sha256: string | null, 
/**
 * Whether `report_policy_sha256` equals `compiled_policy_sha256`.
 */
policy_sha256_matches: boolean, 
/**
 * Server receipt timestamp (ms) of the latest Defender report, if any.
 */
last_observation_received_ms: number | null, 
/**
 * Agent observation timestamp (ms) of the latest Defender report, if any.
 */
last_observation_collected_ms: number | null, 
/**
 * Time source reported by the agent for `last_observation_collected_ms`.
 */
last_observation_time_source: InventoryTimeSource | null, 
/**
 * Full Defender family observation (`DF-57`), if a report exists.
 */
observation: DefenderReportObservation | null, 
/**
 * Per-`DF-56`-state setting counts for this device.
 */
df56_counts: Df56Counts, 
/**
 * Sorted distinct `DF-39` authorities currently owning one or more settings on this device.
 */
owners: Array<PolicyOwner>, 
/**
 * Number of settings with `state NOT IN ('compliant', 'not_applicable')`.
 */
differing_count: number, 
/**
 * All stored `DF-56` setting rows ordered by `setting ASC`.
 */
settings: Array<DeviceComplianceSettingDetail>, };

export type AlertSeverity = "info" | "warning" | "high" | "critical";

export type AlertChannel = "smtp" | "webhook" | "discord" | "slack" | "ntfy" | "pushover";

export type AlertDeliveryStatus = "pending" | "retrying" | "delivered" | "permanent_failure" | "cancelled";

export type AlertState = "open" | "acknowledged" | "resolved";

export type AlertEffectiveStatus = "open" | "acknowledged" | "suppressed" | "resolved";

export type AlertEventKind = "opened" | "reopened" | "acknowledged" | "flapping_suppressed" | "flap_cleared" | "authority_changed" | "recovered" | "resolved" | "stale_marked" | "stale_cleared" | "site_group_updated";

export type AlertResolvedReason = "recovered" | "device_revoked" | "tenant_archived" | "monitor_disabled" | "stale_quiet_window";

export type AlertActorKind = "system" | "operator" | "device" | "rule";

export type MonitorKind = "disk_space" | "service_state" | "event_log_match" | "unexpected_local_admin" | "defender_signature_age" | "defender_unauthorized_exclusion" | "defender_managed_elsewhere" | "defender_off" | "defender_tamper_protection" | "defender_server_undeclared" | "pending_reboot" | "secure_boot_2023_missing" | "device_offline" | "unapproved_remote_access" | "backup_status";

export type AlertKind = "disk_space" | "service_state" | "event_log_match" | "unexpected_local_admin" | "defender_signature_age" | "defender_unauthorized_exclusion" | "defender_managed_elsewhere" | "defender_off" | "defender_tamper_protection" | "defender_server_undeclared" | "pending_reboot" | "secure_boot_2023_missing" | "device_offline" | "duplicate_identity" | "policy_compile_limit" | "device_journal_full" | "job_secret_unreadable" | "agent_removed" | "unapproved_remote_access" | "rule_stopped" | "backup_status";

export type AlertStatusCounts = { 
/**
 * Active, unacknowledged, non-flapping incidents (`effective_status == open`).
 */
open: number, 
/**
 * Active, acknowledged, non-flapping incidents (`effective_status == acknowledged`).
 */
acknowledged: number, 
/**
 * Active incidents suppressed while flapping (`effective_status == suppressed`).
 */
suppressed: number, 
/**
 * Resolved incidents (`effective_status == resolved`).
 */
resolved: number, };

export type AlertSummary = { 
/**
 * Incident identifier (`app.alerts.id`, `AL-4`).
 */
id: string, 
/**
 * Owning tenant identifier.
 */
tenant_id: string, 
/**
 * Owning tenant display name.
 */
tenant_name: string, 
/**
 * Associated site identifier (always set for `device_offline`, set from device's site for device alerts).
 */
site_id: string | null, 
/**
 * Associated site display name, if any.
 */
site_name: string | null, 
/**
 * Associated device identifier (`null` for site-grouped `device_offline` incidents).
 */
device_id: string | null, 
/**
 * Untrusted endpoint-reported hostname, if device-scoped and known (`AL-2`, `PR-66`).
 */
device_hostname: string | null, 
/**
 * Machine-readable incident kind (`disk_space`, `device_offline`, `duplicate_identity`, etc.).
 */
kind: string, 
/**
 * Incident severity (`info`, `warning`, `high`, `critical`).
 */
severity: AlertSeverity, 
/**
 * Persisted lifecycle state (`open`, `acknowledged`, `resolved`).
 */
state: AlertState, 
/**
 * Operator-facing derived status combining `state` and `flapping` (`AL-5`).
 */
effective_status: AlertEffectiveStatus, 
/**
 * Whether outbound transition notifications are currently suppressed due to flapping (`AL-7`).
 */
flapping: boolean, 
/**
 * Server timestamp (ms) when flapping suppression began, if `flapping == true`.
 */
flapping_since_ms: number | null, 
/**
 * Whether fresh monitor observations stopped arriving past `stale_after_ms` (`Q-50`, `AL-8`).
 */
observation_stale: boolean, 
/**
 * Server timestamp (ms) when `observation_stale` was set, if `true`.
 */
observation_stale_ms: number | null, 
/**
 * Short human-readable title (untrusted endpoint text escaped on display, `AL-2`).
 */
title: string, 
/**
 * Deduplicated occurrence count (`>= 1`, saturating at `i32::MAX`).
 */
occurrences: number, 
/**
 * Number of times this incident reopened in place within `reopen_window_ms` (`AL-6.3`).
 */
reopen_count: number, 
/**
 * Server timestamp (ms) when this incident first opened.
 */
opened_ms: number, 
/**
 * Server timestamp (ms) of the latest failing observation.
 */
last_seen_ms: number, 
/**
 * Operator who acknowledged this incident, if any.
 */
acknowledged_by: string | null, 
/**
 * Server timestamp (ms) when this incident was acknowledged, if any.
 */
acknowledged_ms: number | null, 
/**
 * Server timestamp (ms) when this incident resolved, if `state == resolved`.
 */
resolved_ms: number | null, 
/**
 * Machine-readable resolution reason, if known.
 */
resolved_reason: AlertResolvedReason | null, 
/**
 * Latest immutable event identifier (`AL-4`), if any event has been recorded.
 */
last_event_id: string | null, 
/**
 * Latest immutable event sequence number (`0` for legacy pre-`0014` rows with no event yet).
 */
last_event_seq: number, 
/**
 * Monotonic lifecycle revision bumped on every transition (`>= 1`, `AL-5`).
 */
version: number, 
/**
 * Active (`recovered_at IS NULL`) offline device count for `device_offline` incidents (`0` otherwise).
 */
offline_member_count: number, };

export type AlertEventInfo = { 
/**
 * Deterministic, restart-stable event identifier (`AL-4`).
 */
id: string, 
/**
 * Parent incident identifier (`app.alerts.id`).
 */
alert_id: string, 
/**
 * Strictly sequential per-incident event sequence (`>= 1`).
 */
seq: number, 
/**
 * Transition kind.
 */
event_kind: AlertEventKind, 
/**
 * Incident lifecycle state immediately after this transition.
 */
state_after: AlertState, 
/**
 * Incident severity at this transition.
 */
severity: AlertSeverity, 
/**
 * Whether the incident was flapping immediately after this transition.
 */
flapping: boolean, 
/**
 * Whether outbound notification was suppressed by flapping/coalescing.
 */
suppressed: boolean, 
/**
 * Actor category that caused this transition.
 */
actor_kind: AlertActorKind, 
/**
 * Actor identifier (`null` iff `actor_kind == system`).
 */
actor_id: string | null, 
/**
 * Structured transition metadata (untrusted strings rendered strictly as text, `AL-2`).
 */
detail: Record<string, unknown>, 
/**
 * Server timestamp (ms) when this transition occurred.
 */
occurred_ms: number, 
/**
 * Whether this transition is eligible for outbound notification delivery (`P2.6d`, `P2.6e`).
 */
notify_eligible: boolean, };

export type SiteOfflineMemberInfo = { 
/**
 * Affected device identifier.
 */
device_id: string, 
/**
 * Untrusted endpoint-reported hostname, if known (`PR-66`).
 */
hostname: string | null, 
/**
 * Site identifier at which connectivity was lost.
 */
site_id: string, 
/**
 * Server timestamp (ms) when this device was marked offline on this incident.
 */
offline_since_ms: number, 
/**
 * Device's `last_seen_at` timestamp (ms) when it dropped offline.
 */
last_seen_ms: number, 
/**
 * Server timestamp (ms) when this device recovered (`null` while still offline).
 */
recovered_ms: number | null, 
/**
 * Number of times this device dropped during this incident lifecycle (`>= 1`).
 */
drop_count: number, };

export type AlertListResponse = { 
/**
 * Page of incidents ordered by `(opened_ms DESC, id DESC)`.
 */
alerts: Array<AlertSummary>, 
/**
 * Validated `<opened_ms>:<uuid>` cursor for the next page, if more rows exist.
 */
next_cursor: string | null, 
/**
 * Exact status rollup counts for the non-state filters.
 */
totals: AlertStatusCounts, };

export type AlertDetailResponse = { 
/**
 * Incident summary fields.
 */
alert: AlertSummary, 
/**
 * Canonical structured detail object (`app.alerts.detail`, untrusted endpoint strings escaped on display).
 */
detail: Record<string, unknown>, 
/**
 * Operator acknowledgement note, if provided (`AL-9`).
 */
acknowledged_note: string | null, 
/**
 * Immutable transition history ordered by `seq DESC` (up to `100` inline).
 */
events: Array<AlertEventInfo>, 
/**
 * `true` when more than `100` events exist for this incident.
 */
events_truncated: boolean, 
/**
 * Affected devices for `device_offline` incidents (active first, then `offline_since DESC, device_id ASC`,
 * up to `200` inline; empty for non-site-grouped alerts).
 */
offline_members: Array<SiteOfflineMemberInfo>, 
/**
 * `true` when more than `200` offline members exist (fetch full set via `/members`).
 */
offline_members_truncated: boolean, };

export type SiteOfflineMembersPage = { 
/**
 * Page of site-offline members ordered active first, then `offline_since DESC, device_id ASC`.
 */
members: Array<SiteOfflineMemberInfo>, 
/**
 * Validated `<0|1>:<offline_since_ms>:<device_id>` cursor for the next page, if more rows exist.
 */
next_cursor: string | null, };

export type AcknowledgeAlertRequest = { 
/**
 * Optional operator note (`1..=512` UTF-8 bytes when present; empty string rejected `400`).
 */
note?: string, };

export type AcknowledgeAlertResponse = { 
/**
 * Updated incident summary (`state == acknowledged`).
 */
alert: AlertSummary, 
/**
 * Newly recorded immutable `acknowledged` event with its stable `event_id`.
 */
event: AlertEventInfo, };

export type SmtpTlsMode = "implicit_tls" | "starttls";

export type AlertRouteConfig = { "channel": "webhook", 
/**
 * HTTPS destination URL (`1..=2_048` B, validated against `AL-23` and `AL-24`).
 */
url: string, } | { "channel": "discord", 
/**
 * Optional trimmed display username (`1..=80` UTF-8 B, no control characters).
 */
username?: string, } | { "channel": "slack", } | { "channel": "ntfy", 
/**
 * HTTPS ntfy server base URL normalized with no trailing `/` (`AL-23`/`AL-24`).
 */
server_url: string, 
/**
 * Target ntfy topic (`1..=64` ASCII `[A-Za-z0-9_-]`).
 */
topic: string, } | { "channel": "pushover", 
/**
 * Optional Pushover device name (`1..=25` ASCII `[A-Za-z0-9_-]`).
 */
device?: string, 
/**
 * Optional Pushover sound name (`1..=32` ASCII `[a-z0-9_-]`).
 */
sound?: string, } | { "channel": "smtp", 
/**
 * Mail server hostname or public IP literal (`AL-23.4`, `AL-24`).
 */
host: string, 
/**
 * Mail submission port: strictly `465` (`implicit_tls`) or `587` (`starttls`).
 */
port: number, 
/**
 * TLS negotiation mode matching `port`.
 */
tls_mode: SmtpTlsMode, 
/**
 * Sender mailbox (`local@domain`, `3..=254` ASCII).
 */
from_address: string, 
/**
 * `1..=20` distinct recipient mailboxes.
 */
to_addresses: Array<string>, 
/**
 * Optional SMTP AUTH username (`1..=256` UTF-8 B; requires sealed password when present).
 */
username?: string, };

export type AlertRouteSecretInput = { "channel": "webhook", 
/**
 * Non-empty signing secret (`1..=512` UTF-8 B, no ASCII control characters).
 */
signing_secret: string, } | { "channel": "discord", 
/**
 * Full Discord webhook HTTPS URL (`https://discord.com/api/webhooks/<id>/<token>`).
 */
webhook_url: string, } | { "channel": "slack", 
/**
 * Full Slack incoming webhook HTTPS URL (`https://hooks.slack.com/services/...`).
 */
webhook_url: string, } | { "channel": "ntfy", 
/**
 * ntfy Bearer access token (`1..=512` visible ASCII bytes).
 */
access_token: string, } | { "channel": "pushover", 
/**
 * Pushover application API token (`1..=64` ASCII `[A-Za-z0-9]`).
 */
api_token: string, 
/**
 * Pushover user or group key (`1..=64` ASCII `[A-Za-z0-9]`).
 */
user_key: string, } | { "channel": "smtp", 
/**
 * SMTP AUTH password (`1..=512` UTF-8 B, no control characters).
 */
password: string, };

export type AlertRouteSecretUpdate = { "action": "keep", } | { "action": "clear", } | { "action": "replace", 
/**
 * New secret payload matching the route's channel.
 */
secret: AlertRouteSecretInput, };

export type CreateAlertRouteRequest = { 
/**
 * Tenant-unique route name (`1..=128` trimmed UTF-8 B, no control characters).
 */
name: string, 
/**
 * Minimum incident severity delivered by this route.
 */
min_severity: AlertSeverity, 
/**
 * Whether the route starts enabled.
 */
enabled: boolean, 
/**
 * Channel-tagged non-secret configuration (`AL-31`).
 */
config: AlertRouteConfig, 
/**
 * Optional (or channel-required) write-only secret payload matching `config.channel()`.
 */
secret?: AlertRouteSecretInput, };

export type UpdateAlertRouteRequest = { 
/**
 * Replacement tenant-unique route name (`1..=128` trimmed UTF-8 B, no control characters).
 */
name?: string, 
/**
 * Replacement minimum severity threshold.
 */
min_severity?: AlertSeverity, 
/**
 * Replacement enabled flag.
 */
enabled?: boolean, 
/**
 * Replacement non-secret configuration (must match the route's existing channel).
 */
config?: AlertRouteConfig, 
/**
 * Secret retention, clearing, or replacement directive.
 */
secret_update?: AlertRouteSecretUpdate, };

export type AlertRouteInfo = { 
/**
 * Route identifier (`app.alert_routes.id`).
 */
id: string, 
/**
 * Tenant-unique route display name.
 */
name: string, 
/**
 * Channel kind (immutable after creation).
 */
channel: AlertChannel, 
/**
 * Whether live delivery and test-send are enabled for `channel` in this server build (`AL-31.7`).
 */
channel_supported: boolean, 
/**
 * Minimum incident severity delivered by this route.
 */
min_severity: AlertSeverity, 
/**
 * Whether this route receives new alert deliveries.
 */
enabled: boolean, 
/**
 * Channel-tagged non-secret configuration (`AL-31`).
 */
config: AlertRouteConfig, 
/**
 * Whether a sealed secret is currently stored for this route (`secret_sealed IS NOT NULL`).
 */
has_secret: boolean, 
/**
 * Latest delivery health status (`delivered`, `retrying`, `permanent_failure`, or `null`).
 */
last_delivery_status: string | null, 
/**
 * Server timestamp (ms) of the last successful delivery, if any.
 */
last_delivery_ms: number | null, 
/**
 * Server timestamp (ms) of the last permanent failure, if any.
 */
last_permanent_failure_ms: number | null, 
/**
 * Consecutive failures since last success (`>= 0`).
 */
consecutive_failures: number, 
/**
 * Total permanent failures recorded on this route (`>= 0`).
 */
permanent_failure_count: number, 
/**
 * Latest redacted closed-vocabulary error code, if any (`AL-28`).
 */
last_error_code: string | null, 
/**
 * Latest redacted static diagnostic summary, if any (`AL-28`).
 */
last_error_summary: string | null, 
/**
 * Server timestamp (ms) when this route was last updated.
 */
updated_ms: number, };

export type TestAlertRouteResponse = { 
/**
 * `true` iff the test notification was accepted by the remote receiver (`200..=299`).
 */
delivered: boolean, 
/**
 * HTTP status code returned by the remote receiver, if an HTTP response was received.
 */
http_status: number | null, 
/**
 * Closed-vocabulary redacted error code when `delivered == false` (`AL-28`).
 */
error_code: string | null, 
/**
 * Static redacted diagnostic summary when `delivered == false` (`AL-28`).
 */
error_summary: string | null, };

export type AlertDeliveryInfo = { 
/**
 * Deterministic delivery identifier (`app.alert_deliveries.id`).
 */
id: string, 
/**
 * Parent incident identifier.
 */
alert_id: string, 
/**
 * Immutable alert event identifier.
 */
alert_event_id: string, 
/**
 * Target alert route identifier.
 */
alert_route_id: string, 
/**
 * Display name of the target alert route.
 */
route_name: string, 
/**
 * Channel kind of the target alert route.
 */
channel: AlertChannel, 
/**
 * Current delivery lifecycle status.
 */
status: AlertDeliveryStatus, 
/**
 * Completed delivery attempts so far.
 */
attempt_count: number, 
/**
 * Maximum attempts permitted for this delivery.
 */
max_attempts: number, 
/**
 * Rate-limit deferrals recorded so far.
 */
rate_limit_deferrals: number, 
/**
 * Next scheduled attempt timestamp (ms), if `pending` or `retrying`.
 */
next_attempt_ms: number | null, 
/**
 * HTTP status from the latest attempt, if any.
 */
last_http_status: number | null, 
/**
 * Latest redacted closed-vocabulary error code, if any (`AL-28`).
 */
last_error_code: string | null, 
/**
 * Latest redacted static diagnostic summary, if any (`AL-28`).
 */
last_error_summary: string | null, 
/**
 * Server timestamp (ms) when this delivery was queued.
 */
created_ms: number, 
/**
 * Server timestamp (ms) when this delivery was last updated.
 */
updated_ms: number, 
/**
 * Server timestamp (ms) when this delivery reached a terminal state, if terminal.
 */
completed_ms: number | null, };

export type AlertDeliveryListResponse = { 
/**
 * Delivery rows ordered by `(created_ms DESC, id DESC)`.
 */
deliveries: Array<AlertDeliveryInfo>, 
/**
 * `true` when more delivery rows exist beyond the requested `limit`.
 */
truncated: boolean, };

export type UninstallSource = "local" | "remote_operator";

export type UninstallMechanism = "cli" | "script" | "msi" | "service_command" | "unknown";

export type UninstallRecordActorKind = "operator" | "windows_account" | "unix_user" | "system" | "unknown";

export type DeviceUninstallRequestStatus = "pending" | "confirmed" | "superseded_local" | "device_revoked" | "tenant_archived";

export type UninstallActorInfo = { 
/**
 * Actor classification (`operator`, `windows_account`, `unix_user`, `system`, `unknown`).
 */
kind: UninstallRecordActorKind, 
/**
 * Requesting operator identifier when `kind == "operator"`, or `null`.
 */
operator_id: string | null, 
/**
 * Requesting operator display name (never email or credentials) when `kind == "operator"`, or `null`.
 */
operator_display_name: string | null, 
/**
 * Untrusted endpoint account name when `kind` is `windows_account`, `unix_user`, or `system`, or `null`.
 */
name: string | null, 
/**
 * Untrusted endpoint Windows SID when `kind` is `windows_account` or `system`, or `null`.
 */
sid: string | null, };

export type DeviceUninstallRequestInfo = { 
/**
 * Request identifier.
 */
id: string, 
/**
 * Target device identifier.
 */
device_id: string, 
/**
 * Operator who initiated the request with step-up.
 */
requested_by: string, 
/**
 * Requesting operator display name (never email), if known.
 */
requested_by_display_name: string | null, 
/**
 * Current lifecycle state of this request.
 */
status: DeviceUninstallRequestStatus, 
/**
 * When the request was created, in Unix milliseconds.
 */
requested_at_ms: number, 
/**
 * When `agent.uninstall` was first dispatched over the device channel, or `null` if not yet dispatched.
 */
dispatched_at_ms: number | null, 
/**
 * When the request reached a terminal status, or `null` while `pending`.
 */
resolved_at_ms: number | null, };

export type UninstallDeviceRequest = { 
/**
 * Optional signed `ownrmm.v1.protection` (`kind = "remove_agent"`) envelope (`PF-23`, `PR-274`).
 */
statement?: Record<string, unknown> | undefined, };

export type ProtectionExceptionsRequest = { 
/**
 * Signed `ownrmm.v1.protection` (`kind = "tenant"`) envelope (`PF-13`).
 */
exceptions_list: Record<string, unknown>, };

export type ProtectionExceptionsResponse = { 
/**
 * Signer timestamp from the stored exceptions list (ms).
 */
signed_ms: number, 
/**
 * Expiration timestamp from the stored exceptions list (ms).
 */
expires_ms: number, 
/**
 * Short 16-hex identifier of the signing operator key.
 */
key_id: string, 
/**
 * Number of exceptions in the list.
 */
exception_count: number, };

export type PolicyStatementRequest = { 
/**
 * Exact lowercase hex SHA-256 of the device's compiled effective policy this statement covers.
 */
policy_sha256: string, 
/**
 * Signed `ownrmm.v1.protection` (`kind = "pc"`) envelope (`PF-14`).
 */
statement: Record<string, unknown>, };

export type PolicyStatementResponse = { 
/**
 * Statement identifier from the stored `kind = "pc"` envelope.
 */
statement_id: string, 
/**
 * Short 16-hex identifier of the signing operator key.
 */
key_id: string, 
/**
 * Exact lowercase hex SHA-256 of the compiled policy it is bound to.
 */
policy_sha256: string, 
/**
 * Signer timestamp (ms).
 */
signed_ms: number, 
/**
 * Expiration timestamp (ms).
 */
expires_ms: number, 
/**
 * Number of exceptions in the statement.
 */
exception_count: number, };

export type Exception = { 
/**
 * The policy family.
 */
family: string, 
/**
 * A name of `protection-floor.md`, section 3.
 */
setting: string, 
/**
 * What it may be lowered to: a string, an integer, or an object for the update plan. For a list, one member.
 */
value: unknown, 
/**
 * When it ends by itself, if it does (`PF-16`).
 */
until_ms?: number | null, };

export type TenantExceptionItemStatus = { 
/**
 * The exception item (family, setting, value, optional `until_ms`).
 */
item: Exception, 
/**
 * `true` iff at least one active device, refusing device, or assigned target baseline currently needs this item.
 */
needed: boolean, 
/**
 * `true` iff `item.until_ms` is present and `<= now_ms`.
 */
expired: boolean, };

export type TenantExceptionsStatus = { 
/**
 * Signer timestamp from the stored exceptions list (ms).
 */
signed_ms: number, 
/**
 * Expiration timestamp from the stored exceptions list (ms).
 */
expires_ms: number, 
/**
 * Short 16-hex identifier of the signing operator key.
 */
key_id: string, 
/**
 * Display name of the signing key from the current stored key list, or `null` if removed.
 */
signer: string | null, 
/**
 * `true` iff `key_id` is currently active on the tenant's non-expired `signing_key_list` and verifies the list
 * (`PF-13` item 3).
 */
signer_key_active: boolean, 
/**
 * `true` iff `expires_ms <= now_ms` (`PF-13` item 4).
 */
expired: boolean, 
/**
 * `true` iff `!expired` and `expires_ms - now_ms <= 30 days` (`PF-13` item 4, `Q-155`).
 */
expiring_soon: boolean, 
/**
 * Every item on the stored list in canonical order, annotated with `needed` and `expired` (`PF-17`).
 */
items: Array<TenantExceptionItemStatus>, 
/**
 * Count of items on the stored list with `needed == false` (`PF-17`).
 */
unneeded_count: number, 
/**
 * Raw canonical envelope JSON text as stored on the server (`SI-118`).
 */
envelope: string, };

export type ProtectionRefusingDevice = { 
/**
 * Device identifier.
 */
device_id: string, 
/**
 * Last reported hostname (`null` before first `hello`).
 */
hostname: string | null, 
/**
 * Lowercase hex SHA-256 of the device's current compiled policy, if any (for per-PC `PF-14` statements).
 */
policy_sha256: string | null, 
/**
 * Lowercase hex SHA-256 of the policy hash the device actually refused, if any.
 */
refused_policy_sha256: string | null, 
/**
 * Whether this device currently reports `protection` enforced (`PF-22`).
 */
enforces_protection: boolean, 
/**
 * Weakened setting names reported by the device (at most 32 names, zero values; `PF-3`).
 */
refused_settings: Array<string>, 
/**
 * Total count of weakened settings reported (`0` when refused before setting diff).
 */
refused_count: number, 
/**
 * Short refusal check name if refused before setting diff (`PR-273`).
 */
refused_check: string | null, 
/**
 * Optional clock or member detail (zero values; `PR-273`).
 */
refused_detail: string | null, 
/**
 * Whether a per-PC `kind = "pc"` statement is currently attached for `policy_sha256`.
 */
has_matching_statement: boolean, };

export type ProtectionRaisedDevice = { 
/**
 * Device identifier.
 */
device_id: string, 
/**
 * Last reported hostname (`null` before first `hello`).
 */
hostname: string | null, 
/**
 * Defender setting names currently raised to the floor (at most 32 names, zero values).
 */
policy_raised_settings: Array<string>, 
/**
 * Windows Update setting names currently raised to the floor (at most 32 names, zero values).
 */
patch_raised_settings: Array<string>, };

export type ProtectionAwaitingDevice = { 
/**
 * Device identifier.
 */
device_id: string, 
/**
 * Last reported hostname (`null` before first `hello`).
 */
hostname: string | null, 
/**
 * Lowercase hex SHA-256 of the compiled policy awaiting a signature.
 */
policy_sha256: string, 
/**
 * Whether this device currently reports `protection` enforced (`PF-22`).
 */
enforces_protection: boolean, 
/**
 * Setting names below `Floor::start` not covered by active exceptions (at most 32 names, zero values).
 */
missing_settings: Array<string>, 
/**
 * Total count of uncovered settings below `Floor::start`.
 */
missing_count: number, };

export type TenantProtectionStatus = { 
/**
 * Whether the tenant is in signed-script mode.
 */
signed_script_mode: boolean, 
/**
 * Total count of active (non-revoked, non-removed) devices in the tenant.
 */
active_device_count: number, 
/**
 * Active devices reporting `Containment::Contained` with `protection` enforced (`PF-22`).
 */
protection_enforced_count: number, 
/**
 * Stored tenant exceptions list status, or `null` if none is stored.
 */
exceptions_list: TenantExceptionsStatus | null, 
/**
 * Active devices currently refusing their policy with `below_floor`, capped at 500.
 */
refusing_devices: Array<ProtectionRefusingDevice>, 
/**
 * Total count of active devices refusing with `below_floor`.
 */
refusing_device_count: number, 
/**
 * Active devices currently enforcing raised settings, capped at 500.
 */
raised_devices: Array<ProtectionRaisedDevice>, 
/**
 * Total count of active devices enforcing raised settings.
 */
raised_device_count: number, 
/**
 * Active devices whose initial compiled policy is withheld awaiting a signature, capped at 500.
 */
awaiting_signature_devices: Array<ProtectionAwaitingDevice>, 
/**
 * Total count of active devices awaiting a signature.
 */
awaiting_signature_device_count: number, };

export type ProtectionWeakenedDevice = { 
/**
 * Device identifier.
 */
device_id: string, 
/**
 * Last reported hostname (`null` before first `hello`).
 */
hostname: string | null, 
/**
 * Whether this device currently reports `protection` enforced (`PF-22`).
 */
enforces_protection: boolean, 
/**
 * Canonical `<family>.<setting>` names needing a signature (at most 32 names, zero values).
 */
weakened_settings: Array<string>, 
/**
 * Total count of uncovered weakened settings on this device.
 */
weakened_count: number, };

export type PolicyProtectionPreview = { 
/**
 * Whether the tenant is in signed-script mode.
 */
signed_script_mode: boolean, 
/**
 * Whether the tenant currently holds a valid, unexpired `protection_exceptions` list signed by an active key.
 */
exceptions_list_valid: boolean, 
/**
 * `true` iff `signed_script_mode` is on and at least one device or target baseline weakens relative to `before`
 * without being covered by the active valid tenant exceptions list (always `false` on strengthening-only changes).
 */
needs_signature: boolean, 
/**
 * `true` iff `signed_script_mode` is on, at least one setting weakened relative to `before`, and every weakened
 * setting is already covered by the active valid tenant exceptions list (`needs_signature == false`).
 */
covered_by_tenant_exceptions: boolean, 
/**
 * Active devices with at least one uncovered weakened setting needing a signature (`0` when covered).
 */
weakened_device_count: number, 
/**
 * Subset of `weakened_device_count` currently reporting `protection` enforced (`PF-22`).
 */
protected_weakened_device_count: number, 
/**
 * Bounded sample of affected devices needing a signature, ordered by `device_id ASC`.
 */
affected_devices: Array<ProtectionWeakenedDevice>, 
/**
 * `true` when more devices needed a signature than `policy_preview_sample_devices_max`.
 */
affected_devices_truncated: boolean, 
/**
 * Deduplicated minimum set of `Exception` items not yet covered by the active valid tenant exceptions list.
 */
required_exceptions: Array<Exception>, 
/**
 * `true` when more required exceptions existed than `EXCEPTION_ITEMS` (1,024).
 */
required_exceptions_truncated: boolean, 
/**
 * Setting names with unknown/unclassified candidate values (`PF-4` item 1) that no exception can cover (<= 32).
 */
unsignable_settings: Array<string>, };

export type PrepareProtectionExceptionsRequest = { 
/**
 * Full desired tenant exceptions list (0..=1,024 valid items).
 */
exceptions: Array<Exception>, };

export type PreparePolicyStatementRequest = { 
/**
 * Exact lowercase hex SHA-256 of the device's compiled policy.
 */
policy_sha256: string, 
/**
 * One or more exceptions (1..=1,024 valid items).
 */
exceptions: Array<Exception>, 
/**
 * Statement lifetime in days (`1..=30`, default `7`).
 */
expires_in_days: number | null, };

export type PrepareRemoveAgentRequest = { 
/**
 * Statement lifetime in days (`1..=30`, default `7`).
 */
expires_in_days: number | null, };

export type DeviceUninstallRequestResponse = { 
/**
 * The persisted pending uninstall request.
 */
request: DeviceUninstallRequestInfo, 
/**
 * `true` when an identical pending request already existed for this device (no duplicate audit entry).
 */
already_pending: boolean, 
/**
 * `true` when an `agent.uninstall` frame was queued onto the live device channel immediately.
 */
dispatched: boolean, 
/**
 * Whether the device held a live channel on this server when the request completed.
 */
device_connected: boolean, 
/**
 * Whether the live channel negotiated `uninstall.v1` (`null` if disconnected or pre-`hello`).
 */
agent_supports_uninstall: boolean | null, };

export type DeviceUninstallRecord = { 
/**
 * Server-generated history record identifier (`MT-12`).
 */
id: string, 
/**
 * Agent-supplied `report_id` from `agent.uninstall_report` (`PR-184`).
 */
report_id: string, 
/**
 * Device's site at confirmation time.
 */
site_id: string, 
/**
 * Device identifier.
 */
device_id: string, 
/**
 * Device hostname snapshot at confirmation time (untrusted display data), or `null`.
 */
device_hostname: string | null, 
/**
 * Agent version snapshot at confirmation time (untrusted display data), or `null`.
 */
agent_version: string | null, 
/**
 * Whether removal was local or operator-initiated.
 */
source: UninstallSource, 
/**
 * Uninstaller mechanism reported by the endpoint.
 */
mechanism: UninstallMechanism, 
/**
 * Who removed the agent (server operator for remote, endpoint account or `unknown` for local).
 */
actor: UninstallActorInfo, 
/**
 * Correlated remote uninstall request identifier when `source == "remote_operator"`, or `null`.
 */
uninstall_request_id: string | null, 
/**
 * Endpoint collection timestamp in Unix milliseconds (`PR-184`).
 */
reported_at_ms: number, 
/**
 * Source of `reported_at_ms` (`server_estimate` or `device_wall_clock`).
 */
time_source: InventoryTimeSource, 
/**
 * Server confirmation timestamp in Unix milliseconds (`PR-185`).
 */
confirmed_at_ms: number, };

export type DeviceUninstallHistoryResponse = { 
/**
 * Confirmed uninstall records ordered by `(confirmed_at DESC, id DESC)`.
 */
items: Array<DeviceUninstallRecord>, 
/**
 * Composite `<confirmed_ms>:<id>` cursor for the next page, or `null` on the last page.
 */
next_cursor: string | null, };

export type RustDeskObservationStatus = "not_installed" | "configured" | "unconfigured" | "ambiguous" | "unreadable" | "parse_error" | "unavailable";

export type RustDeskConfigSource = "local_service" | "system_profile" | "user_profile" | "multiple_consistent" | "unknown";

export type RustDeskRelayVerdictCode = "trusted_match" | "no_tenant_relay_configured" | "observation_missing" | "observation_stale" | "relay_unknown" | "host_mismatch" | "port_mismatch" | "key_mismatch";

export type RustDeskServiceState = "not_registered" | "running" | "stopped" | "start_pending" | "stop_pending" | "paused" | "unknown";

export type RustDeskIdProblem = "no_service" | "not_trusted" | "no_answer" | "not_canonical";

export type RustDeskRelayConfig = { 
/**
 * Canonical lowercased DNS hostname or canonical IPv4/IPv6 literal (`1..=253` ASCII bytes).
 */
host: string, 
/**
 * RustDesk `hbbs` port (`1..=65535`; default UI value is `21116`).
 */
port: number, 
/**
 * Non-secret RustDesk server public key (`1..=128` ASCII `[A-Za-z0-9+/=_-]`).
 */
public_key: string, };

export type RemoteAccessCatalogEntry = { 
/**
 * Canonical lowercase product identifier (`^[a-z][a-z0-9_]{0,63}$`).
 */
product_id: string, 
/**
 * Static human-readable product display name.
 */
display_name: string, 
/**
 * Whether this product has a built-in `D-19` tenant-relay default exception (`true` for `rustdesk` only).
 */
supports_tenant_relay_exception: boolean, };

export type TenantRemoteAccessPolicyResponse = { 
/**
 * Date version of the built-in remote-access catalog (e.g. `"2026-12-22"`).
 */
catalog_version: string, 
/**
 * Full sorted list of monitored remote-access catalog products.
 */
catalog: Array<RemoteAccessCatalogEntry>, 
/**
 * Canonical sorted product IDs explicitly allowlisted for this tenant.
 */
allowed_products: Array<string>, 
/**
 * Configured tenant RustDesk relay identity (`D-19`), or `null` if not configured.
 */
rustdesk_relay: RustDeskRelayConfig | null, 
/**
 * Last update timestamp of `app.tenant_settings` in milliseconds since Unix epoch.
 */
updated_ms: number, };

export type UpdateTenantRemoteAccessPolicyRequest = { 
/**
 * Complete replacement list of allowlisted catalog `product_id`s (no duplicates, `<= 64`, valid catalog IDs).
 */
allowed_products: Array<string>, 
/**
 * Tenant RustDesk relay identity, or explicit `null` to clear (`deserialize_with = "present"` refuses omission).
 */
rustdesk_relay: RustDeskRelayConfig | null, };

export type DeviceRemoteAccessSummary = { 
/**
 * Endpoint collection timestamp (`PR-15`, `PR-188`).
 */
collected_at_ms: number, 
/**
 * Whether `collected_at_ms` used `server_estimate` or `device_wall_clock`.
 */
time_source: InventoryTimeSource, 
/**
 * Server receipt timestamp (`MT-143.2`, used for `AL-43`/`AL-44` freshness).
 */
received_at_ms: number, 
/**
 * Collection status for running-process executable basenames.
 */
processes_status: ObservationStatus, 
/**
 * Number of running-process executable basenames reported in the latest snapshot.
 */
running_process_count: number, 
/**
 * Observed RustDesk local configuration status.
 */
rustdesk_status: RustDeskObservationStatus, 
/**
 * Observed canonical RustDesk `custom-rendezvous-server` host, or `null`.
 */
rustdesk_server_host: string | null, 
/**
 * Observed RustDesk `custom-rendezvous-server` port, or `null`.
 */
rustdesk_server_port: number | null, 
/**
 * Observed explicit `relay-server` host when set in `RustDesk2.toml`, or `null`.
 */
rustdesk_relay_host: string | null, 
/**
 * Observed non-secret RustDesk server public key (`id_ed25519.pub`), or `null`.
 */
rustdesk_public_key: string | null, 
/**
 * Flat deterministic verdict code from `AL-44` against the tenant's configured relay.
 */
rustdesk_relay_verdict: RustDeskRelayVerdictCode, 
/**
 * The RustDesk ID of this PC (`6..=16` ASCII digits), or `null` if it is not known or withheld.
 */
rustdesk_client_id: string | null, 
/**
 * There is an ID, and this operator may not start a session, or nobody may any more (`MT-271`).
 */
rustdesk_client_id_withheld: boolean, 
/**
 * Why the PC could not say its ID, or `null` (`PR-312`).
 */
rustdesk_client_id_problem: RustDeskIdProblem | null, 
/**
 * The version of the service's program, or `null` (`PR-311`).
 */
rustdesk_service_version: string | null, 
/**
 * What the service does, or `null` from an agent that does not say it (`PR-311`).
 */
rustdesk_service_state: RustDeskServiceState | null, };

export type RustDeskConnectRequest = { 
/**
 * Optional canonical RustDesk client ID currently shown to the operator (`6..=16` ASCII digits).
 * When present, the server refuses with `409 rustdesk_id_changed` if the device's current ID differs (`MT-274`).
 */
expected_rustdesk_client_id?: string | null, };

export type RustDeskConnectResponse = { 
/**
 * Target device identifier.
 */
device_id: string, 
/**
 * Canonical RustDesk client ID (`6..=16` ASCII digits, preserving leading zeros).
 */
rustdesk_client_id: string, 
/**
 * Canonical RustDesk launch URI (`^rustdesk://[0-9]{6,16}$`).
 */
launch_uri: string, 
/**
 * Timestamp recorded on the `device.rustdesk_launch_request` audit entry in milliseconds since Unix epoch.
 */
audit_recorded_ms: number, 
/**
 * Latest observed RustDesk local configuration status.
 */
rustdesk_status: RustDeskObservationStatus, 
/**
 * Latest observed RustDesk Windows service state, or `null` when unreported.
 */
rustdesk_service_state: RustDeskServiceState | null, 
/**
 * Flat deterministic relay trust verdict evaluated against the tenant's configured relay.
 */
rustdesk_relay_verdict: RustDeskRelayVerdictCode, 
/**
 * Whether the latest remote-access observation is stale at `audit_recorded_ms`, independent of relay configuration.
 */
observation_stale: boolean, };

export type AgentReleaseInfo = { 
/**
 * The version.
 */
version: string, 
/**
 * The target triples that it has a program for.
 */
targets: Array<string>, 
/**
 * The lowest version that can take it. A PC below it needs a release in between.
 */
min_version: string, };

export type AgentReleasesResponse = { 
/**
 * Whether this server can hand releases out at all: it has a store and holds a release key.
 */
can_serve: boolean, 
/**
 * The highest version first.
 */
releases: Array<AgentReleaseInfo>, };

export type AgentRolloutState = "running" | "paused" | "finished" | "ended";

export type RolloutTargetState = "waiting" | "offered" | "installed" | "failed" | "refused" | "missing" | "rolled_back" | "went_back" | "passed_over";

export type RolloutPassedOver = "newer" | "too_old" | "no_program" | "by_hand";

export type PreviewAgentRolloutRequest = { 
/**
 * The version.
 */
version: string, };

export type AgentRolloutReachRing = { 
/**
 * The ring.
 */
ring: DeviceRing, 
/**
 * Those that will be offered the version.
 */
waiting: number, 
/**
 * Those that run it already.
 */
installed: number, 
/**
 * Those that rolled back from it before. They stop the rollout until somebody sets them aside.
 */
rolled_back: number, };

export type AgentRolloutPassedOver = { 
/**
 * The reason.
 */
reason: RolloutPassedOver, 
/**
 * How many.
 */
pcs: number, };

export type AgentRolloutBegins = { 
/**
 * They begin to install in their maintenance windows.
 */
install: number, 
/**
 * They begin to restart by their policy.
 */
restart: number, 
/**
 * Nobody can say it of these.
 */
not_known: number, };

export type AgentRolloutPreviewResponse = { 
/**
 * `canary`, `standard` and `critical`.
 */
rings: Array<AgentRolloutReachRing>, 
/**
 * Those passed over. A reason without a PC is left out.
 */
passed_over: Array<AgentRolloutPassedOver>, 
/**
 * Whether there is a PC in `canary` that could prove the version. Without one it does not start.
 */
has_canary: boolean, 
/**
 * What the policies of these PCs begin with, once their agent acts on them (`UP-44`). `null` in the answer to a start.
 */
begins: AgentRolloutBegins | null, };

export type StartAgentRolloutRequest = { 
/**
 * The version.
 */
version: string, 
/**
 * How many hours a PC has to be seen on the version before it has passed: 0 to 168.
 */
waiting_hours: number, 
/**
 * Why: 1 to 500 characters on one line.
 */
reason: string, };

export type AgentRolloutInfo = { 
/**
 * Its identifier.
 */
id: string, 
/**
 * The version.
 */
version: string, 
/**
 * Its state.
 */
state: AgentRolloutState, 
/**
 * How many hours a PC has to be seen on the version.
 */
waiting_hours: number, 
/**
 * Why it was started.
 */
reason: string, 
/**
 * Who started it.
 */
started_by: string, 
/**
 * When.
 */
started_ms: number, 
/**
 * Who changed its state last, or `null` for the server itself, and if nobody has.
 */
changed_by: string | null, 
/**
 * When that was, or when it started.
 */
changed_ms: number, };

export type AgentRolloutStartedResponse = { 
/**
 * The rollout.
 */
rollout: AgentRolloutInfo, 
/**
 * The PCs that were written down.
 */
reach: AgentRolloutPreviewResponse, };

export type AgentRolloutCount = { 
/**
 * Their state.
 */
state: RolloutTargetState, 
/**
 * Whether they have passed (`UP-33`). An `installed` PC that has not was not seen for long enough.
 */
has_passed: boolean, 
/**
 * Whether somebody set them aside.
 */
is_set_aside: boolean, 
/**
 * How many.
 */
pcs: number, };

export type AgentRolloutRing = { 
/**
 * The ring.
 */
ring: DeviceRing, 
/**
 * When it opened, or `null` while it is closed.
 */
opened_ms: number | null, 
/**
 * Its PCs, those passed over among them.
 */
counts: Array<AgentRolloutCount>, 
/**
 * How many of them hold the next ring up.
 */
blocking: number, };

export type AgentRolloutResponse = { 
/**
 * The rollout.
 */
rollout: AgentRolloutInfo, 
/**
 * `canary`, `standard` and `critical`.
 */
rings: Array<AgentRolloutRing>, 
/**
 * Whether offers are stopped by a rollback: includes a version-level stop after a matched connection rollback or a
 * pause under a stopped higher version, even if every PC of this rollout was set aside or another rollout caused
 * the stop (`UP-32`, `UP-36`, `MT-193`).
 */
is_stopped: boolean, 
/**
 * Whether a PC of `canary` has passed. Until then no other ring opens.
 */
is_proven: boolean, 
/**
 * Whether the store lacks a program of this rollout at the moment, so that some PCs are offered nothing.
 */
is_program_missing: boolean, };

export type AgentRolloutTargetInfo = { 
/**
 * Its tenant.
 */
tenant_id: string, 
/**
 * The tenant's name.
 */
tenant_name: string, 
/**
 * The PC.
 */
device_id: string, 
/**
 * Its name.
 */
hostname: string | null, 
/**
 * The version that runs there.
 */
agent_version: string | null, 
/**
 * When it was seen last.
 */
last_seen_ms: number | null, 
/**
 * Its ring when the rollout started.
 */
ring: DeviceRing, 
/**
 * Its state.
 */
state: RolloutTargetState, 
/**
 * The reason of that state.
 */
reason: string | null, 
/**
 * How many offers it had, of three.
 */
offers: number, 
/**
 * When its last try began.
 */
offered_ms: number | null, 
/**
 * Since when it runs the version.
 */
installed_ms: number | null, 
/**
 * Whether it has passed.
 */
has_passed: boolean, 
/**
 * Whether it was revoked, lost its agent, or belongs to an archived tenant.
 */
is_gone: boolean, 
/**
 * Whether it holds the next ring up.
 */
is_blocking: boolean, 
/**
 * Who set it aside, or `null`.
 */
aside_by: string | null, 
/**
 * When.
 */
aside_ms: number | null, 
/**
 * Why.
 */
aside_reason: string | null, };

export type AgentRolloutAsidePc = { 
/**
 * Its tenant.
 */
tenant_id: string, 
/**
 * The PC.
 */
device_id: string, 
/**
 * The state that the operator saw.
 */
state: RolloutTargetState, 
/**
 * And its reason, or `null`. The member must be there.
 */
state_reason: string | null, };

export type SetAgentRolloutAsideRequest = { 
/**
 * 1 to 100 PCs, each once. All of them are set aside, or none.
 */
pcs: Array<AgentRolloutAsidePc>, 
/**
 * Why: 1 to 500 characters on one line.
 */
reason: string, };

export type AgentUpdateOutcomeInfo = { 
/**
 * `installed`, `failed` or `rolled_back`.
 */
state: "installed" | "failed" | "rolled_back", 
/**
 * The version that it was about.
 */
version: string, 
/**
 * The reason.
 */
reason: string | null, 
/**
 * When the server first heard of it.
 */
reported_ms: number, };

export type DeviceRolloutInfo = { 
/**
 * The version.
 */
version: string, 
/**
 * The state of the rollout.
 */
rollout_state: AgentRolloutState, 
/**
 * The PC's ring when it started.
 */
ring: DeviceRing, 
/**
 * The PC's state.
 */
state: RolloutTargetState, 
/**
 * The reason of that state.
 */
reason: string | null, 
/**
 * How many offers it had, of three.
 */
offers: number, };

export type DeviceAgentUpdateResponse = { 
/**
 * The version that runs.
 */
agent_version: string | null, 
/**
 * Whether the agent cannot update itself, so that its package has to be installed by hand (`PR-209`). `null` until it
 * has connected to a server that asks.
 */
needs_package: boolean | null, 
/**
 * How its last update ended.
 */
outcome: AgentUpdateOutcomeInfo | null, 
/**
 * The highest version that it rolled back from. Nothing up to this one is offered to it again: the cure is a higher
 * release (`UP-27`).
 */
barred_version: string | null, 
/**
 * Its place in the last rollout that has it.
 */
rollout: DeviceRolloutInfo | null, };

export type UpdateManager = "none" | "source_only" | "elsewhere" | "unknown";

export type PatchControlState = "observe" | "enforce" | "held";

export type HeldReason = "managed_elsewhere" | "manager_unknown" | "wua_stuck" | "wua_unavailable";

export type RestartState = "none" | "unknown" | "pending" | "noticing" | "snoozed" | "restarting";

export type RestartCause = "ownrmm" | "operator" | "other";

export type RestartProblem = "session_away" | "notice_failed" | "restart_not_observed" | "restart_refused" | "still_required";

export type PatchDeviceState = "out_of_servicing" | "never_scanned" | "stale" | "unverified" | "behind" | "restart_pending" | "waiting" | "current";

export type PatchServicingStatus = "serviced" | "esu_covered" | "out_of_servicing" | "unknown_servicing";

export type PatchUnknownServicingReason = "non_windows" | "unknown_edition" | "unknown_build" | "contradictory_metadata" | "unmatched_release";

export type PatchStoredEvidenceKind = "microsoft_dated" | "published" | "server_deployed";

export type PatchEvidenceLifecycleState = "missing" | "verified" | "superseded" | "no_longer_offered" | "closed_by_operator" | "out_of_scope";

export type PatchLatencyBucket = "met" | "missed" | "not_due" | "outside";

export type PatchLatencyOutsideReason = "out_of_scope" | "no_release_date" | "outside_rolling_window" | "no_target" | "released_before_enrollment" | "closed_before_target" | "superseded_without_verified_time";

export type PatchRestartPolicy = "suppress" | "notify" | "window_only";

export type PendingRebootCause = "ownrmm" | "operator" | "other" | "unknown";

export type PatchExceptionSource = "exception" | "hold" | "decline";

export type PatchStateCounts = { 
/**
 * Total scoped devices (always equals the sum of all 8 states).
 */
total_devices: number, 
/**
 * Line 1: `out_of_servicing`.
 */
out_of_servicing: number, 
/**
 * Line 2: `never_scanned`.
 */
never_scanned: number, 
/**
 * Line 3: `stale`.
 */
stale: number, 
/**
 * Line 4: `unverified`.
 */
unverified: number, 
/**
 * Line 5: `behind`.
 */
behind: number, 
/**
 * Line 6: `restart_pending`.
 */
restart_pending: number, 
/**
 * Line 7: `waiting`.
 */
waiting: number, 
/**
 * Line 8: `current`.
 */
current: number, };

export type PatchServicingCounts = { 
/**
 * Devices within standard/mainstream/extended lifecycle.
 */
serviced: number, 
/**
 * Windows 10 `22H2` devices with verified commercial ESU coverage for the current year.
 */
esu_covered: number, 
/**
 * Devices past the end of applicable Microsoft servicing.
 */
out_of_servicing: number, 
/**
 * Devices whose OS/edition/build could not be matched to a verified lifecycle row.
 */
unknown_servicing: number, };

export type PatchLatencyCounts = { 
/**
 * Updates verified at or before target deadline.
 */
met: number, 
/**
 * Updates verified late, still missing past target, or closed past target.
 */
missed: number, 
/**
 * Updates still missing and inside target.
 */
not_due: number, 
/**
 * Updates kept outside verified targets (no date, no target, pre-enrollment, closed before target, etc.).
 */
outside: number, 
/**
 * Subset of `missed` updates covered by at least one exception or hold/decline (`WU-107`).
 */
missed_with_exception: number, 
/**
 * Exact compliance share in basis points (`0..=10_000` where `10_000 = 100.00%`), or `null` ("no data",
 * never 100%) when `met + missed == 0` (`WU-106`).
 */
share_basis_points: number | null, };

export type PatchLatencyBySeverity = { 
/**
 * Exact sum of the five severity buckets below.
 */
overall: PatchLatencyCounts, 
/**
 * Updates with `severity == critical`.
 */
critical: PatchLatencyCounts, 
/**
 * Updates with `severity == important`.
 */
important: PatchLatencyCounts, 
/**
 * Updates with `severity == moderate`.
 */
moderate: PatchLatencyCounts, 
/**
 * Updates with `severity == low`.
 */
low: PatchLatencyCounts, 
/**
 * Updates with `severity == None` (including unrated `security_updates`/`critical_updates` judged against
 * `critical_days` per `Q-125`).
 */
not_rated: PatchLatencyCounts, };

export type PatchTenantRollup = { 
/**
 * Tenant identifier.
 */
tenant_id: string, 
/**
 * Tenant display name.
 */
tenant_name: string, 
/**
 * Tenant's `policy_revision` on the evaluated snapshot (`WU-109`).
 */
policy_revision: number, 
/**
 * Eight-state `WU-104` device counts.
 */
counts: PatchStateCounts, 
/**
 * Four-bucket servicing/ESU device counts.
 */
servicing: PatchServicingCounts, 
/**
 * Rolling 12-month overall latency summary.
 */
latency: PatchLatencyCounts, };

export type PatchSiteRollup = { 
/**
 * Owning tenant identifier.
 */
tenant_id: string, 
/**
 * Owning tenant display name.
 */
tenant_name: string, 
/**
 * Site identifier.
 */
site_id: string, 
/**
 * Site display name.
 */
site_name: string, 
/**
 * Eight-state `WU-104` device counts.
 */
counts: PatchStateCounts, 
/**
 * Four-bucket servicing/ESU device counts.
 */
servicing: PatchServicingCounts, 
/**
 * Rolling 12-month overall latency summary.
 */
latency: PatchLatencyCounts, };

export type PatchRingRollup = { 
/**
 * Update ring (`canary`, `standard`, or `critical`).
 */
ring: DeviceRing, 
/**
 * Eight-state `WU-104` device counts.
 */
counts: PatchStateCounts, 
/**
 * Four-bucket servicing/ESU device counts.
 */
servicing: PatchServicingCounts, 
/**
 * Rolling 12-month overall latency summary.
 */
latency: PatchLatencyCounts, };

export type PatchComplianceSummaryResponse = { 
/**
 * Server evaluation timestamp in Unix milliseconds.
 */
evaluated_at_ms: number, 
/**
 * Embedded Microsoft lifecycle table version (`WU-101`).
 */
lifecycle_table_version: string, 
/**
 * Platform global policy version on the evaluated snapshot (`WU-109`).
 */
global_policy_version: number, 
/**
 * Tenant's `policy_revision` on tenant-scoped summary (`null` on fleet summary where each tenant row carries it).
 */
policy_revision: number | null, 
/**
 * Exact 8-state `WU-104` totals across all scoped devices.
 */
totals: PatchStateCounts, 
/**
 * Exact 4-bucket servicing/ESU totals across all scoped devices.
 */
servicing: PatchServicingCounts, 
/**
 * Exact 12-month rolling latency summary by severity across all scoped devices.
 */
latency: PatchLatencyBySeverity, 
/**
 * Per-tenant rollups ordered by `(tenant_name, tenant_id)`.
 */
tenants: Array<PatchTenantRollup>, 
/**
 * Per-site rollups ordered by `(tenant_name, tenant_id, site_name, site_id)` (capped at 2,000).
 */
sites: Array<PatchSiteRollup>, 
/**
 * `true` when more than 2,000 sites matched (`totals`, `servicing`, `latency`, and `rings` remain exact).
 */
sites_truncated: boolean, 
/**
 * Per-ring rollups in fixed order: `canary`, `standard`, `critical`.
 */
rings: Array<PatchRingRollup>, };

export type PatchServicingInfo = { 
/**
 * Four-bucket servicing status.
 */
status: PatchServicingStatus, 
/**
 * Matched Windows product family (`windows_10`, `windows_11`, `windows_server`), if matched.
 */
product: string | null, 
/**
 * Matched edition group (`home`, `pro`, `enterprise`, `education`, `ltsc`, `iot_ltsc`, `server`), if matched.
 */
edition_group: string | null, 
/**
 * Matched Windows release version label (e.g. `22H2`, `2021`, `24H2`), if matched.
 */
version: string | null, 
/**
 * Reported OS build string, if available.
 */
build: string | null, 
/**
 * Inclusive last calendar day of standard Microsoft updates in Pacific Time (`YYYY-MM-DD`), if matched.
 */
servicing_end_date: string | null, 
/**
 * Exclusive Unix-ms timestamp when current coverage (standard or ESU) ends, if matched.
 */
coverage_ends_exclusive_ms: number | null, 
/**
 * Active commercial ESU year (`1..=3`) when `status == esu_covered`.
 */
esu_year: number | null, 
/**
 * Current commercial ESU program year (`1..=3`) when Win10 `22H2` is eligible and out of servicing.
 */
esu_current_program_year: number | null, 
/**
 * ESU licence status observed in `readiness.esu` (`IN-11`), if inventory exists.
 */
esu_observed_status: EsuStatus | null, 
/**
 * ESU licence year observed in `readiness.esu` (`IN-11`), if present.
 */
esu_observed_year: number | null, 
/**
 * `true` during the Win10 `22H2` ESU window (`2025-10-15`..=`2028-10-10` PT) when a Win10 `22H2` device
 * is `out_of_servicing`: reminds operators that `IN-11` detects commercial ESU licences only (`WU-102`).
 */
consumer_esu_caveat: boolean, 
/**
 * Reason why servicing is unknown when `status == unknown_servicing`.
 */
unknown_reason: PatchUnknownServicingReason | null, };

export type PatchComplianceDeviceRow = { 
/**
 * Owning tenant identifier.
 */
tenant_id: string, 
/**
 * Owning tenant display name.
 */
tenant_name: string, 
/**
 * Current site identifier.
 */
site_id: string, 
/**
 * Current site display name.
 */
site_name: string, 
/**
 * Device identifier.
 */
device_id: string, 
/**
 * Untrusted endpoint hostname, if known.
 */
hostname: string | null, 
/**
 * Effective update ring.
 */
ring: DeviceRing, 
/**
 * Whether the device channel is connected right now.
 */
connected: boolean, 
/**
 * Last seen timestamp in Unix ms.
 */
last_seen_ms: number | null, 
/**
 * Device enrollment timestamp in Unix ms.
 */
enrolled_ms: number, 
/**
 * Device revocation timestamp in Unix ms, if revoked.
 */
revoked_ms: number | null, 
/**
 * Confirmed agent removal timestamp in Unix ms, if removed.
 */
agent_removed_ms: number | null, 
/**
 * Exact single `WU-104` compliance state.
 */
state: PatchDeviceState, 
/**
 * Microsoft servicing and commercial ESU status (`WU-101`, `WU-102`).
 */
servicing: PatchServicingInfo, 
/**
 * `true` when the device's stored `device_patch_reports` row failed to parse (`MT-293` item 4).
 */
unreadable_report: boolean, 
/**
 * Observation timestamp of the last complete scan (`snapshot.last_complete`, `WU-22`, `WU-111`).
 */
last_complete_scan_observed_ms: number | null, 
/**
 * Clock source of `last_complete_scan_observed_ms`.
 */
last_complete_scan_time_source: InventoryTimeSource | null, 
/**
 * Server receipt time of the latest snapshot when it is complete (`snapshot.incomplete.is_empty()`).
 */
last_complete_scan_received_ms: number | null, 
/**
 * Observation time of the latest snapshot (complete or incomplete).
 */
last_snapshot_observed_ms: number | null, 
/**
 * First server receipt time of the latest snapshot (`WU-25`).
 */
last_snapshot_received_ms: number | null, 
/**
 * Whether the latest snapshot is current under `WU-25`.
 */
snapshot_current: boolean, 
/**
 * Reasons why the latest snapshot is incomplete (empty when complete).
 */
snapshot_incomplete: Array<IncompleteReason>, 
/**
 * Latest scan attempt and its outcome/error (`WU-21`).
 */
latest_attempt: DeviceScanAttempt | null, 
/**
 * Update scan source (`snapshot.source.kind`, or `report.source.kind` if no snapshot).
 */
source: SourceKind | null, 
/**
 * Update manager detected on the machine (`WU-14`).
 */
manager: UpdateManager | null, 
/**
 * Patch control state (`observe`, `enforce`, `held`).
 */
control: PatchControlState | null, 
/**
 * Why control is held when `control == held`.
 */
control_held_reason: HeldReason | null, 
/**
 * Effective restart policy from compiled `windows_update` policy, if compiled.
 */
restart_policy: PatchRestartPolicy | null, 
/**
 * Next eligible maintenance window (`WU-70`).
 */
next_window: DeviceUpdateWindow | null, 
/**
 * Latest missed maintenance window while an update was eligible (`WU-70`).
 */
missed_window: DeviceUpdateWindow | null, 
/**
 * Last restart initiated by OwnRMM (`WU-180`).
 */
last_restart: LastRestartInfo | null, 
/**
 * Count of distinct in-scope `UpdateID`s currently missing (`WU-112`).
 */
missing_count: number, 
/**
 * Count of missing in-scope `UpdateID`s with release evidence past their target (`WU-104` line 5).
 */
missing_past_target_count: number, 
/**
 * Whether the device has a pending reboot (by patch report, open `restart_pending` outcome, or heartbeat).
 */
restart_pending: boolean, 
/**
 * Latest `WU-75` restart state from `patch.report`.
 */
restart_state: RestartState | null, 
/**
 * Latest restart problem from `patch.report`, if any.
 */
restart_problem: RestartProblem | null, 
/**
 * Rolling 12-month patch latency summary for this device (`WU-106`, `WU-107`).
 */
latency: PatchLatencyCounts, };

export type PatchComplianceDevicesResponse = { 
/**
 * Server evaluation timestamp in Unix ms.
 */
evaluated_at_ms: number, 
/**
 * Embedded Microsoft lifecycle table version (`WU-101`).
 */
lifecycle_table_version: string, 
/**
 * Exact total number of matching devices across all pages (before `after`/`limit` pagination).
 */
total_matching: number, 
/**
 * Matching devices on this page, ordered by `device_id ASC`.
 */
devices: Array<PatchComplianceDeviceRow>, 
/**
 * Keyset cursor (`device_id`) for the next page, or `null` on the final page.
 */
next_cursor: string | null, };

export type PendingRebootDeviceRow = { 
/**
 * Owning tenant identifier.
 */
tenant_id: string, 
/**
 * Owning tenant display name.
 */
tenant_name: string, 
/**
 * Current site identifier.
 */
site_id: string, 
/**
 * Current site display name.
 */
site_name: string, 
/**
 * Device identifier.
 */
device_id: string, 
/**
 * Untrusted endpoint hostname, if known.
 */
hostname: string | null, 
/**
 * Effective update ring.
 */
ring: DeviceRing, 
/**
 * Whether the device channel is connected right now.
 */
connected: boolean, 
/**
 * Last seen timestamp in Unix ms.
 */
last_seen_ms: number | null, 
/**
 * Whether heartbeat (`AL-15` `pending_reboot` monitor) currently indicates a pending reboot.
 */
reported_by_heartbeat: boolean, 
/**
 * Whether the patch report or an open `restart_pending` outcome indicates a pending reboot.
 */
reported_by_patch_report: boolean, 
/**
 * Clock-normalized earliest timestamp since the reboot has been pending (Unix ms), if known.
 */
since_ms: number | null, 
/**
 * Whether OwnRMM, an operator request, or something else caused the pending reboot.
 */
cause: PendingRebootCause, 
/**
 * Sorted deduplicated pending-reboot reasons from OS inventory / monitor detail, when available.
 */
reasons: Array<PendingRebootReason>, 
/**
 * Effective restart policy from compiled `windows_update` policy, if compiled.
 */
restart_policy: PatchRestartPolicy | null, 
/**
 * `WU-75` restart state (`pending` when reported by heartbeat or outcome alone).
 */
wu75_state: RestartState, 
/**
 * Active restart problem (`restart_not_observed` sorts first per `WU-110` / `WU-157`).
 */
problem: RestartProblem | null, 
/**
 * Notice or snooze deadline in Unix ms, when `noticing` or `snoozed`.
 */
until_ms: number | null, 
/**
 * Number of snoozes used against the current restart need (`WU-80`).
 */
snoozes_used: number, 
/**
 * Signed-in session count when reported (`PR-303`).
 */
signed_in: number | null, 
/**
 * Locked/disconnected session count when reported (`PR-303`).
 */
away: number | null, };

export type PendingRebootsResponse = { 
/**
 * Server evaluation timestamp in Unix ms.
 */
evaluated_at_ms: number, 
/**
 * Exact total number of matching pending-reboot devices before `after`/`limit` pagination.
 */
total_matching: number, 
/**
 * Exact count of matching devices with `problem == restart_not_observed` (`WU-157`).
 */
restart_not_observed_count: number, 
/**
 * Matching devices on this page, ordered `restart_not_observed` first, other problems next, oldest `since_ms` first.
 */
devices: Array<PendingRebootDeviceRow>, 
/**
 * Composite keyset cursor (`<priority>.<since_ms_or_none>.<device_id>`) for the next page, or `null`.
 */
next_cursor: string | null, };

export type PatchExceptionRef = { 
/**
 * Identifier of the exception or decision row.
 */
id: string, 
/**
 * Whether this came from `update_exceptions`, a `hold`, or a `decline`.
 */
source: PatchExceptionSource, 
/**
 * Canonical `kb:<number>` or `update:<UpdateID>` key.
 */
key: string, 
/**
 * Cascade level (`global`, `tenant`, `site`, `ring`, `tag`, `device`).
 */
level: PolicyLevel, 
/**
 * Target identifier or ring name (`null` for `global` or `tenant`).
 */
target_id: string | null, 
/**
 * Operator's recorded reason.
 */
reason: string, 
/**
 * Actor operator identifier.
 */
actor_id: string, 
/**
 * Actor display name (never email or status, `MT-87`), if available.
 */
actor_display_name: string | null, 
/**
 * Timestamp when the exception or decision was recorded (Unix ms).
 */
recorded_ms: number, 
/**
 * `true` for explicit exceptions and active decisions; `false` for withdrawn/replaced historical holds/declines.
 */
active: boolean, 
/**
 * When a historical hold/decline ended (Unix ms), or `null`.
 */
ended_ms: number | null, 
/**
 * `true` when this exception closed no-longer-offered missing update rows (`WU-112` item 3).
 */
closes_missing: boolean, };

export type PatchEvidenceRevisionInfo = { 
/**
 * WUA revision number (`>= 0`).
 */
revision: number, 
/**
 * Lifecycle state of this revision.
 */
state: PatchEvidenceLifecycleState, 
/**
 * Whether this revision is offered in the latest snapshot.
 */
currently_offered: boolean, 
/**
 * Best release evidence kind stored on this revision.
 */
release_evidence_kind: PatchStoredEvidenceKind | null, 
/**
 * Best release evidence timestamp stored on this revision (Unix ms).
 */
release_evidence_ms: number | null, 
/**
 * First server receipt time when this revision was offered.
 */
first_offered_at_ms: number | null, 
/**
 * Latest server receipt time when this revision was offered.
 */
last_offered_at_ms: number | null, 
/**
 * Observation time of the scan that verified this revision (or its superseding successor).
 */
verified_at_ms: number | null, 
/**
 * Clock source of `verified_at_ms`.
 */
verified_time_source: InventoryTimeSource | null, 
/**
 * Server receipt time of the verifying report.
 */
verified_received_at_ms: number | null, 
/**
 * Operation that verified it (`install` or `observed`).
 */
verified_by_operation: OutcomeOperation | null, 
/**
 * Policy SHA-256 that authorized an `install` verification (`PR-213`).
 */
verified_policy_sha256: string | null, 
/**
 * Server timestamp when this revision closed.
 */
closed_at_ms: number | null, 
/**
 * Superseding update ID when closed via `WU-112` item 1.
 */
closed_by_update_id: string | null, 
/**
 * Superseding update revision when closed via `WU-112` item 1.
 */
closed_by_revision: number | null, 
/**
 * Closing exception ID when closed via `WU-112` item 3.
 */
closed_exception_id: string | null, 
/**
 * Last server timestamp when a previously closed revision reopened.
 */
reopened_at_ms: number | null, };

export type DevicePatchHistoryEntry = { 
/**
 * Update identifier (`UpdateID`).
 */
update_id: string, 
/**
 * All stored revisions of this `UpdateID` on this device, ordered `revision ASC`.
 */
revisions: Array<PatchEvidenceRevisionInfo>, 
/**
 * Sorted deduplicated KB numbers across all revisions.
 */
kb_numbers: Array<number>, 
/**
 * Whether any revision had truncated KB numbers (`> 16`).
 */
kb_truncated: boolean, 
/**
 * Untrusted endpoint update title (plain text only).
 */
title: string, 
/**
 * Update classification (`WU-8`).
 */
classification: Classification, 
/**
 * Optional MSRC severity rating (unrated security/critical updates stay `null` here per `WU-9` / `Q-125`).
 */
severity: PatchSeverity | null, 
/**
 * Whether optional.
 */
optional: boolean, 
/**
 * Whether beta.
 */
beta: boolean, 
/**
 * Whether in scope for compliance (`WU-103`).
 */
in_scope: boolean, 
/**
 * Effective collapsed lifecycle state (`WU-112`, `MT-293` item 5).
 */
state: PatchEvidenceLifecycleState, 
/**
 * Whether any revision is currently offered in the latest snapshot.
 */
currently_offered: boolean, 
/**
 * Best release evidence kind across all revisions (`WU-105`).
 */
release_evidence_kind: PatchStoredEvidenceKind | null, 
/**
 * Best release evidence timestamp across all revisions (Unix ms).
 */
release_evidence_ms: number | null, 
/**
 * Earliest server receipt time offered across revisions.
 */
first_offered_at_ms: number | null, 
/**
 * Latest server receipt time offered across revisions.
 */
last_offered_at_ms: number | null, 
/**
 * Effective verified timestamp used for latency (`verified_at`, or `verified_received_at` if `device_wall_clock`).
 */
verified_at_ms: number | null, 
/**
 * Clock source of the underlying verification timestamp.
 */
verified_time_source: InventoryTimeSource | null, 
/**
 * Server receipt time of the verifying report.
 */
verified_received_at_ms: number | null, 
/**
 * Operation that verified it (`install` or `observed`).
 */
verified_by_operation: OutcomeOperation | null, 
/**
 * Policy SHA-256 that authorized an `install` verification (`PR-213`).
 */
verified_policy_sha256: string | null, 
/**
 * Server timestamp when this update closed.
 */
closed_at_ms: number | null, 
/**
 * Superseding update ID when closed via `WU-112` item 1.
 */
closed_by_update_id: string | null, 
/**
 * Superseding update revision when closed via `WU-112` item 1.
 */
closed_by_revision: number | null, 
/**
 * Closing exception ID when closed via `WU-112` item 3.
 */
closed_exception_id: string | null, 
/**
 * Rolling 12-month latency classification (`WU-105`, `WU-106`).
 */
latency_bucket: PatchLatencyBucket, 
/**
 * Why `latency_bucket == outside`, if applicable.
 */
outside_reason: PatchLatencyOutsideReason | null, 
/**
 * Effective tenant target in days for this update (`Q-125`), if configured.
 */
target_days: number | null, 
/**
 * Target deadline in Unix ms (`release_ms + target_days * 86_400_000`), if applicable.
 */
due_ms: number | null, 
/**
 * Elapsed days from release to verified install rounded up (`WU-105`), when verified.
 */
latency_days: number | null, 
/**
 * Latest agent decision reported for this update (`WU-63`).
 */
last_decision: PatchDecision | null, 
/**
 * Policy/decision provenance (`WU-64`, populated for `currently_offered` updates when compiled policy matches).
 */
decision_cause: UpdateCause | null, 
/**
 * Optional attention reason (`WU-42`).
 */
attention: AttentionReason | null, 
/**
 * All matching exceptions and active/historical holds/declines (`WU-107`).
 */
exceptions: Array<PatchExceptionRef>, };

export type DevicePatchOutcomeInfo = { 
/**
 * Outcome identifier.
 */
outcome_id: string, 
/**
 * Operation (`download`, `install`, or `observed`).
 */
operation: OutcomeOperation, 
/**
 * Update identifier.
 */
update_id: string, 
/**
 * Revision number.
 */
revision: number, 
/**
 * Outcome state.
 */
state: OutcomeState, 
/**
 * When the operation started (endpoint moment).
 */
started_ms: number, 
/**
 * Clock source of `started_ms`.
 */
started_time_source: InventoryTimeSource, 
/**
 * When the outcome last changed (endpoint moment).
 */
changed_ms: number, 
/**
 * Clock source of `changed_ms`.
 */
changed_time_source: InventoryTimeSource, 
/**
 * Whether licence terms were accepted.
 */
licence_accepted: boolean, 
/**
 * Windows HRESULT error code, if any.
 */
hresult: number | null, 
/**
 * Policy SHA-256 that authorized this outcome (`PR-213`), if any.
 */
policy_sha256: string | null, 
/**
 * First time the server received this outcome.
 */
first_received_at_ms: number, 
/**
 * Last time the server received this outcome.
 */
last_received_at_ms: number, };

export type DevicePatchHistoryResponse = { 
/**
 * Server evaluation timestamp in Unix ms.
 */
evaluated_at_ms: number, 
/**
 * Embedded Microsoft lifecycle table version (`WU-101`).
 */
lifecycle_table_version: string, 
/**
 * Tenant's `policy_revision` on the evaluated snapshot (`WU-109`).
 */
policy_revision: number, 
/**
 * Platform global policy version on the evaluated snapshot (`WU-109`).
 */
global_policy_version: number, 
/**
 * Full `WU-111` device compliance/servicing/ESU summary (reconciling identically with `/devices`).
 */
device: PatchComplianceDeviceRow, 
/**
 * Tenant latency targets in force (`WU-106`, `Q-125`).
 */
targets: PatchLatencyTargetsResponse, 
/**
 * Rolling 12-month latency summary by severity for this device.
 */
latency_by_severity: PatchLatencyBySeverity, 
/**
 * All stored rolling-year grouped `UpdateID` entries (missing first, then newest descending).
 */
updates: Array<DevicePatchHistoryEntry>, 
/**
 * All applicable tenant/site/device exceptions and active/relevant historical holds/declines for this device.
 */
exceptions: Array<PatchExceptionRef>, 
/**
 * Most recent patch outcomes (`<= 200`, newest `first_received_at` first).
 */
recent_outcomes: Array<DevicePatchOutcomeInfo>, 
/**
 * Total stored outcome count for this device.
 */
outcomes_total: number, 
/**
 * `true` when `outcomes_total > recent_outcomes.len()`.
 */
outcomes_truncated: boolean, };

export type BackupState = "found" | "not_found" | "unavailable";

export type BackupPlace = "program_data" | "system_profile" | "user_local" | "user_roaming";

export type BackupUnknown = "access_denied" | "untrusted_place" | "busy" | "damaged" | "too_large" | "unsupported_version" | "unavailable" | "result_missing" | "not_finished" | "elsewhere" | "shared" | "not_understood" | "time_in_future";

export type BackupOutcome = "success" | "warning" | "error" | "failed" | "interrupted" | "never" | "unknown";

export type BackupErrorCategory = "encryption" | "storage_space" | "authentication" | "locked_or_busy" | "remote_missing_or_corrupt" | "local_database" | "cancelled_or_timeout" | "network" | "source_or_permission" | "configuration" | "other";

export type BackupMonitorMode = "off" | "detected" | "required";

export type BackupRecoveryStatus = "untested" | "verified";

export type BackupScopeLabel = "machine" | "user";

export type BackupJobHealth = "failed" | "error" | "interrupted" | "unknown" | "overdue" | "stuck_running" | "stuck_busy" | "in_progress" | "busy" | "never_ran" | "warning" | "healthy";

export type BackupDeviceHealth = "failed" | "overdue" | "degraded" | "stale" | "unavailable" | "not_found" | "no_report" | "in_progress" | "healthy";

export type BackupMonitorSettingsResponse = { 
/**
 * Active monitoring mode (`off`, `detected`, or `required`).
 */
mode: BackupMonitorMode, 
/**
 * Hours after last completed backup before a job flips to `overdue` (`1..=720`, default `36`).
 */
overdue_after_hours: number, 
/**
 * Hours after server `received_at` before a report flips to `stale` (`1..=168`, default `3`).
 */
report_stale_after_hours: number, 
/**
 * Hours before sustained `not_finished` or `busy` alerts (`1..=72`, default `6`).
 */
transient_after_hours: number, 
/**
 * Hours after device enrollment before `required` mode alerts on `no_report` (`1..=168`, default `3`).
 */
no_report_grace_hours: number, 
/**
 * Server timestamp (ms) of the last backup settings update, or `null` if never changed from defaults.
 */
updated_ms: number | null, };

export type UpdateBackupMonitorSettingsRequest = { 
/**
 * Active monitoring mode (`off`, `detected`, or `required`).
 */
mode: BackupMonitorMode, 
/**
 * Hours after last completed backup before a job flips to `overdue` (`1..=720`).
 */
overdue_after_hours: number, 
/**
 * Hours after server `received_at` before a report flips to `stale` (`1..=168`).
 */
report_stale_after_hours: number, 
/**
 * Hours before sustained `not_finished` or `busy` alerts (`1..=72`).
 */
transient_after_hours: number, 
/**
 * Hours after device enrollment before `required` mode alerts on `no_report` (`1..=168`).
 */
no_report_grace_hours: number, };

export type EvaluatedBackupJob = { 
/**
 * Duplicati's stable local integer ID (`Backup.ID`).
 */
job_id: number, 
/**
 * Evaluated job health (`BK-21`).
 */
health: BackupJobHealth, 
/**
 * Raw outcome from Duplicati (`BK-9`).
 */
outcome: BackupOutcome, 
/**
 * Effective unknown reason when applicable (`time_in_future`, `not_understood`, etc., `BK-18` item 11).
 */
reason: BackupUnknown | null, 
/**
 * Safe age in milliseconds since `last_completed_ms`, or `null` if none / future (`BK-20`).
 */
last_completed_age_ms: number | null, 
/**
 * Derived server-timeline reference timestamp (`now_ms - last_completed_age_ms`), or `null` (`BK-20.4`).
 */
estimated_last_completed_ms: number | null, 
/**
 * Safe age in milliseconds since `last_run.started_ms`, or `null` (`BK-20`).
 */
last_run_started_age_ms: number | null, 
/**
 * Derived server-timeline reference timestamp (`now_ms - last_run_started_age_ms`), or `null`.
 */
estimated_last_run_started_ms: number | null, 
/**
 * Safe age in milliseconds since `last_run.ended_ms`, or `null` (`BK-20`).
 */
last_run_ended_age_ms: number | null, 
/**
 * Derived server-timeline reference timestamp (`now_ms - last_run_ended_age_ms`), or `null`.
 */
estimated_last_run_ended_ms: number | null, 
/**
 * Run duration reported by Duplicati in milliseconds, or `null`.
 */
duration_ms: number | null, 
/**
 * Fixed error category classified locally on the agent (`BK-13`), or `null`.
 */
last_error_category: BackupErrorCategory | null, 
/**
 * Safe age in milliseconds since `last_error.at_ms`, or `null` (`BK-20`).
 */
last_error_age_ms: number | null, 
/**
 * Derived server-timeline reference timestamp (`now_ms - last_error_age_ms`), or `null`.
 */
estimated_last_error_ms: number | null, 
/**
 * `true` iff `last_completed_age_ms >= overdue_after_ms` (`BK-21.2`).
 */
is_overdue: boolean, 
/**
 * Explicit recovery verification status (`"untested"` unless a restore is verified, `BK-28`).
 */
recovery_status: BackupRecoveryStatus, };

export type EvaluatedBackupInstallation = { 
/**
 * Stable 16-hex installation identifier without usernames (`BK-11`).
 */
source_id: string, 
/**
 * Folder category (`program_data`, `system_profile`, `user_local`, `user_roaming`, `BK-2`).
 */
place: BackupPlace, 
/**
 * Machine vs user scope (`"machine"` or `"user"`, displayed as "a user" without usernames, `Q-218`).
 */
scope_label: BackupScopeLabel, 
/**
 * Why this installation could not be read, or `null` (`BK-15`).
 */
unreadable: BackupUnknown | null, 
/**
 * Duplicati server SQLite schema version, or `null`.
 */
database_version: number | null, 
/**
 * Number of additional jobs omitted by report size caps (`BK-18` item 7).
 */
jobs_omitted: number, 
/**
 * Evaluated jobs in ascending `job_id` order.
 */
jobs: Array<EvaluatedBackupJob>, };

export type MissingBackupJobInfo = { 
/**
 * Folder category where the job was last seen.
 */
place: BackupPlace, 
/**
 * Machine vs user scope label (`Q-218`).
 */
scope_label: BackupScopeLabel, 
/**
 * Installation `source_id`.
 */
source_id: string, 
/**
 * Local Duplicati `job_id`.
 */
job_id: number, 
/**
 * Server receipt timestamp (ms) when this job was last seen.
 */
last_seen_ms: number, 
/**
 * Last evaluated health before the report became incomplete.
 */
last_health: BackupJobHealth, };

export type DeviceBackupAlertSummary = { 
/**
 * Active incident identifier.
 */
alert_id: string, 
/**
 * Persisted incident state (`open` or `acknowledged`).
 */
state: AlertState, 
/**
 * Derived operator-facing status (`open`, `acknowledged`, or `suppressed`).
 */
effective_status: AlertEffectiveStatus, 
/**
 * Current alert severity.
 */
severity: AlertSeverity, 
/**
 * Whether flapping suppression is active.
 */
flapping: boolean, 
/**
 * Whether observations are marked stale on the incident.
 */
observation_stale: boolean, 
/**
 * Static plain-text alert title.
 */
title: string, 
/**
 * Server timestamp (ms) when the incident opened.
 */
opened_ms: number, 
/**
 * Server timestamp (ms) when the failing condition was last seen.
 */
last_seen_ms: number, };

export type DeviceBackupResponse = { 
/**
 * Device identifier.
 */
device_id: string, 
/**
 * Owning site identifier.
 */
site_id: string, 
/**
 * Endpoint hostname, or `null`.
 */
hostname: string | null, 
/**
 * Server timestamp (ms) at which this evaluation ran.
 */
evaluated_at_ms: number, 
/**
 * Tenant's active backup monitoring mode.
 */
monitor_mode: BackupMonitorMode, 
/**
 * Tenant's active backup monitor settings.
 */
settings: BackupMonitorSettingsResponse, 
/**
 * Evaluated device backup health (`BK-22`).
 */
status: BackupDeviceHealth, 
/**
 * Explicit recovery verification status (`"untested"` unless a restore is verified, `BK-28`).
 */
recovery_status: BackupRecoveryStatus, 
/**
 * Server receipt timestamp (ms) of the latest stored `backup.report`, or `null` if never reported.
 */
report_received_ms: number | null, 
/**
 * Collection timestamp (ms) reported by the agent, or `null`.
 */
report_collected_ms: number | null, 
/**
 * Clock source of `report_collected_ms`, or `null`.
 */
time_source: InventoryTimeSource | null, 
/**
 * Elapsed server time (ms) since `report_received_ms`, or `null`.
 */
report_age_ms: number | null, 
/**
 * `true` iff a stored report exists and `report_age_ms >= report_stale_after_hours * 3_600_000`.
 */
report_stale: boolean, 
/**
 * Raw top-level `BackupState` from the latest report, or `null`.
 */
report_state: BackupState | null, 
/**
 * Whether Duplicati's program folder was detected (`Q-219`, `BK-18` item 6).
 */
program_present: boolean, 
/**
 * Raw `incomplete` flag from the latest report.
 */
incomplete: boolean, 
/**
 * `true` iff `incomplete`, any `jobs_omitted > 0`, or any installation is `unreadable` (`BK-22.3`).
 */
coverage_incomplete: boolean, 
/**
 * Evaluated installations in ascending `(place, source_id)` order.
 */
installations: Array<EvaluatedBackupInstallation>, 
/**
 * Previously seen jobs absent from an incomplete report (`BK-18` item 8).
 */
missing_jobs: Array<MissingBackupJobInfo>, 
/**
 * Active non-resolved `backup_status` incident on this device, if any.
 */
active_alert: DeviceBackupAlertSummary | null, };

export type DeviceBackupSummary = { 
/**
 * Evaluated device backup health (`BK-22`).
 */
status: BackupDeviceHealth, 
/**
 * Explicit recovery verification status (`"untested"` unless a restore is verified, `BK-28`).
 */
recovery_status: BackupRecoveryStatus, 
/**
 * Server receipt timestamp (ms) of the latest stored report, or `null`.
 */
report_received_ms: number | null, 
/**
 * Elapsed server time (ms) since `report_received_ms`, or `null`.
 */
report_age_ms: number | null, 
/**
 * `true` iff the latest stored report exceeded `report_stale_after_hours`.
 */
report_stale: boolean, 
/**
 * Whether Duplicati's program folder was detected (`Q-219`).
 */
program_present: boolean, 
/**
 * `true` iff coverage is incomplete (`BK-22.3`).
 */
coverage_incomplete: boolean, 
/**
 * Number of reported installations.
 */
installation_count: number, 
/**
 * Total number of reported jobs across installations.
 */
job_count: number, 
/**
 * Number of jobs in `failed` or `error`.
 */
failing_job_count: number, 
/**
 * Number of jobs with `is_overdue == true`.
 */
overdue_job_count: number, 
/**
 * Number of jobs in `warning`, `interrupted`, `unknown`, `stuck_*`, or `never_ran`.
 */
warning_job_count: number, 
/**
 * Number of jobs in `healthy`.
 */
healthy_job_count: number, 
/**
 * Distinct installation places reported, in ascending order (`Q-218`).
 */
places: Array<BackupPlace>, 
/**
 * Most recent valid `last_completed_age_ms` across reported jobs, or `null`.
 */
last_completed_age_ms: number | null, 
/**
 * Derived server-timeline reference timestamp for `last_completed_age_ms`, or `null`.
 */
estimated_last_completed_ms: number | null, 
/**
 * Active non-resolved `backup_status` incident identifier, if any.
 */
active_alert_id: string | null, };

export type BackupStatusCounts = { 
/**
 * Total evaluated devices in scope.
 */
total_devices: number, 
/**
 * Devices in `healthy`.
 */
healthy: number, 
/**
 * Devices in `failed`.
 */
failed: number, 
/**
 * Devices in `overdue`.
 */
overdue: number, 
/**
 * Devices in `degraded`.
 */
degraded: number, 
/**
 * Devices in `in_progress`.
 */
in_progress: number, 
/**
 * Devices in `not_found` (both with and without `program_present`).
 */
not_found: number, 
/**
 * Subset of `not_found` devices where `program_present == true` (moved/unconfigured data folder, `Q-219`).
 */
program_present_not_found: number, 
/**
 * Devices in `unavailable`.
 */
unavailable: number, 
/**
 * Devices in `stale`.
 */
stale: number, 
/**
 * Devices in `no_report`.
 */
no_report: number, 
/**
 * Devices with an active non-resolved `backup_status` alert.
 */
active_alerts: number, };

export type BackupTenantSummaryRow = { 
/**
 * Tenant identifier.
 */
tenant_id: string, 
/**
 * Tenant name.
 */
tenant_name: string, 
/**
 * Tenant's active backup monitoring mode.
 */
monitor_mode: BackupMonitorMode, 
/**
 * Per-state device counts for this tenant.
 */
counts: BackupStatusCounts, };

export type BackupSiteSummaryRow = { 
/**
 * Owning tenant identifier.
 */
tenant_id: string, 
/**
 * Owning tenant name.
 */
tenant_name: string, 
/**
 * Site identifier.
 */
site_id: string, 
/**
 * Site name.
 */
site_name: string, 
/**
 * Per-state device counts for this site.
 */
counts: BackupStatusCounts, };

export type BackupSummaryResponse = { 
/**
 * Server timestamp (ms) at which this summary was evaluated.
 */
evaluated_at_ms: number, 
/**
 * Explicit recovery verification status (`"untested"` unless restores are verified, `BK-28`).
 */
recovery_status: BackupRecoveryStatus, 
/**
 * Aggregate device counts across the requested scope.
 */
totals: BackupStatusCounts, 
/**
 * Per-tenant rollups in ascending `(tenant_name, tenant_id)` order.
 */
tenants: Array<BackupTenantSummaryRow>, 
/**
 * Per-site rollups (capped at `backup_summary_sites_max = 2000`).
 */
sites: Array<BackupSiteSummaryRow>, 
/**
 * `true` iff `sites` was capped at `backup_summary_sites_max`; `totals` and `tenants` remain exact.
 */
sites_truncated: boolean, };

export type BackupDeviceRow = { 
/**
 * Owning tenant identifier.
 */
tenant_id: string, 
/**
 * Owning tenant name.
 */
tenant_name: string, 
/**
 * Owning site identifier.
 */
site_id: string, 
/**
 * Owning site name.
 */
site_name: string, 
/**
 * Device identifier.
 */
device_id: string, 
/**
 * Endpoint hostname, or `null`.
 */
hostname: string | null, 
/**
 * Whether the device currently holds a live channel on the active server epoch.
 */
connected: boolean, 
/**
 * Tenant's active backup monitoring mode.
 */
monitor_mode: BackupMonitorMode, 
/**
 * Evaluated device backup health (`BK-22`).
 */
status: BackupDeviceHealth, 
/**
 * Explicit recovery verification status (`"untested"` unless a restore is verified, `BK-28`).
 */
recovery_status: BackupRecoveryStatus, 
/**
 * Server receipt timestamp (ms) of the latest report, or `null`.
 */
report_received_ms: number | null, 
/**
 * Elapsed server time (ms) since `report_received_ms`, or `null`.
 */
report_age_ms: number | null, 
/**
 * `true` iff the latest stored report exceeded `report_stale_after_hours`.
 */
report_stale: boolean, 
/**
 * Whether Duplicati's program folder was detected (`Q-219`).
 */
program_present: boolean, 
/**
 * `true` iff coverage is incomplete (`BK-22.3`).
 */
coverage_incomplete: boolean, 
/**
 * Number of reported installations.
 */
installation_count: number, 
/**
 * Total number of reported jobs.
 */
job_count: number, 
/**
 * Number of jobs in `failed` or `error`.
 */
failing_job_count: number, 
/**
 * Number of jobs with `is_overdue == true`.
 */
overdue_job_count: number, 
/**
 * Number of jobs in `warning`, `interrupted`, `unknown`, `stuck_*`, or `never_ran`.
 */
warning_job_count: number, 
/**
 * Number of jobs in `healthy`.
 */
healthy_job_count: number, 
/**
 * Distinct installation places reported, in ascending order (`Q-218`).
 */
places: Array<BackupPlace>, 
/**
 * Most recent valid `last_completed_age_ms` across reported jobs, or `null`.
 */
last_completed_age_ms: number | null, 
/**
 * Derived server-timeline reference timestamp for `last_completed_age_ms`, or `null`.
 */
estimated_last_completed_ms: number | null, 
/**
 * Worst fixed error category reported among jobs, if any (`BK-13`).
 */
worst_error_category: BackupErrorCategory | null, 
/**
 * Active non-resolved `backup_status` incident identifier, if any.
 */
active_alert_id: string | null, 
/**
 * Active non-resolved `backup_status` incident effective status, if any.
 */
active_alert_status: AlertEffectiveStatus | null, };

export type BackupDevicesResponse = { 
/**
 * Server timestamp (ms) at which this page was evaluated.
 */
evaluated_at_ms: number, 
/**
 * Explicit recovery verification status (`"untested"` unless restores are verified, `BK-28`).
 */
recovery_status: BackupRecoveryStatus, 
/**
 * Evaluated devices on this page, sorted by severity priority then `device_id`.
 */
items: Array<BackupDeviceRow>, 
/**
 * Opaque keyset cursor (`<priority>.<device_id>`) for the next page, or `null`.
 */
next_cursor: string | null, };
