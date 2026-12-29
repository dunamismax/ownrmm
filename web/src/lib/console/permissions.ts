import type {
	AccountFactors,
	AlertState,
	JobKind,
	JobState,
	Role,
	SessionInfo
} from '#lib/api/types.ts';

/**
 * UI control gating derived from the permission table (docs/spec/multi-tenancy.md, section 10,
 * and OA-76). The server always enforces authority on every route; these helpers ensure the
 * console never shows an operator a control their role cannot use.
 */

export function canSeeOperators(session: SessionInfo | null): boolean {
	return session?.operator.is_super_admin === true;
}

export function canManageOperators(session: SessionInfo | null): boolean {
	return session?.operator.is_super_admin === true;
}

export function canCreateTenant(session: SessionInfo | null): boolean {
	return session?.operator.is_super_admin === true;
}

/** MT-7, MT-100: archiving a tenant is super_admin-only and irreversible. */
export function canArchiveTenant(session: SessionInfo | null, archived = false): boolean {
	return session?.operator.is_super_admin === true && !archived;
}

export function canReadPlatformAudit(session: SessionInfo | null): boolean {
	return session?.operator.is_super_admin === true;
}

/**
 * The operator's effective role in one tenant (MT-5, MT-66). A `super_admin` holds `super_admin`
 * in every tenant; every other operator holds only their role in that specific tenant, never the
 * highest role across their tenants.
 */
export function effectiveTenantRole(
	session: SessionInfo | null,
	tenantId: string | null
): Role | null {
	if (!session || !tenantId) return null;
	if (session.operator.is_super_admin) return 'super_admin';
	return session.tenants.find((membership) => membership.tenant_id === tenantId)?.role ?? null;
}

export function canSeeDevices(session: SessionInfo | null, tenantId: string | null): boolean {
	return effectiveTenantRole(session, tenantId) !== null;
}

/**
 * MT-80, MT-298, Q-32: Action::ExportReports grants CSV/PDF exports to all four roles
 * (super_admin, tenant_admin, technician, auditor) with no step-up. Fleet exports (`tenantId === null`)
 * are available to any signed-in operator (scoped server-side to authorized active tenants);
 * archived tenant exports are available to `super_admin` alone (`MT-7`).
 */
export function canExportReports(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	if (!session) return false;
	if (tenantId === null) return true;
	if (archived) return session.operator.is_super_admin === true;
	return effectiveTenantRole(session, tenantId) !== null;
}

/** AL-20, MT-134: every role in a tenant may view incidents and site-offline members (Action::SeeDevices). */
export function canSeeAlerts(session: SessionInfo | null, tenantId: string | null): boolean {
	return effectiveTenantRole(session, tenantId) !== null;
}

/**
 * AL-9, AL-20, MT-134: Action::AcknowledgeAlert allows super_admin, tenant_admin, and technician on
 * an active tenant (never auditor, never archived). When `state` is supplied, only `open` incidents
 * can be acknowledged.
 */
export function canAcknowledgeAlert(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false,
	state?: AlertState | null
): boolean {
	if (archived) return false;
	if (state !== undefined && state !== null && state !== 'open') return false;
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin' || role === 'technician';
}

/**
 * AL-33, MT-138: tenant alert notification routes require Action::ManageTenantObjects
 * (`super_admin` and `tenant_admin`; never `technician` or `auditor`).
 */
export function canSeeAlertRoutes(session: SessionInfo | null, tenantId: string | null): boolean {
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin';
}

/**
 * AL-33, MT-138: creating, updating, deleting, or testing alert routes requires
 * Action::ManageTenantObjects on an active (non-archived) tenant.
 */
export function canManageAlertRoutes(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	return !archived && canSeeAlertRoutes(session, tenantId);
}

/**
 * MT-145.1: every role in a tenant may view the tenant's remote-access allowlist and RustDesk
 * relay configuration (Action::SeeDevices; super_admin retains read access on archived tenants).
 */
export function canSeeRemoteAccessPolicy(
	session: SessionInfo | null,
	tenantId: string | null
): boolean {
	return effectiveTenantRole(session, tenantId) !== null;
}

/**
 * MT-145.2: updating the tenant's remote-access allowlist or RustDesk relay identity requires
 * Action::ChangeTenantSettings (`super_admin` and `tenant_admin` on an active tenant; never
 * `technician` or `auditor`, never archived).
 */
export function canManageRemoteAccessPolicy(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	if (archived) return false;
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin';
}

/**
 * MT-274, Section 10: starting an audited RustDesk session requires Action::StartRustDesk
 * (`super_admin`, `tenant_admin`, or `technician` on an active, non-archived tenant; never
 * `auditor`, never foreign tenant, never archived).
 */
export function canStartRustDesk(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	if (archived) return false;
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin' || role === 'technician';
}

export function canManageTenantRoles(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	if (archived) return false;
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin';
}

/** MT-100: super_admin and tenant_admin manage sites on active tenants. */
export function canManageSites(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	if (archived) return false;
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin';
}

/** MT-100: enrollment tokens are visible only to super_admin and tenant_admin (never technician/auditor). */
export function canSeeEnrollmentTokens(
	session: SessionInfo | null,
	tenantId: string | null
): boolean {
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin';
}

/** MT-100: creating or revoking enrollment tokens requires admin role on an active tenant. */
export function canManageEnrollmentTokens(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	return !archived && canSeeEnrollmentTokens(session, tenantId);
}

/** MT-71, MT-100: revoking a device requires admin role on an active tenant. */
export function canRevokeDevice(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	if (archived) return false;
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin';
}

/** MT-141, Section 10: Action::UninstallAgent requires admin role on an active tenant (step-up Always). */
export function canUninstallAgent(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	if (archived) return false;
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin';
}

/** MT-48: technicians cannot read a tenant's audit log; auditors, tenant_admins and super_admins can. */
export function canReadTenantAudit(session: SessionInfo | null, tenantId: string | null): boolean {
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin' || role === 'auditor';
}

export function canSeeAnyAudit(session: SessionInfo | null, tenantId: string | null): boolean {
	return canReadPlatformAudit(session) || canReadTenantAudit(session, tenantId);
}

/** MT-80: every role in a tenant may see job metadata (who, script hash, timestamps, status, output hash). */
export function canSeeJobs(session: SessionInfo | null, tenantId: string | null): boolean {
	return effectiveTenantRole(session, tenantId) !== null;
}

/** MT-155.1: whoever may see that a job ran may see the rules that make such jobs (Action::SeeJobs). */
export function canSeeRules(session: SessionInfo | null, tenantId: string | null): boolean {
	return canSeeJobs(session, tenantId);
}

/** MT-71, MT-155.2: rules are changed by super_admin and tenant_admin on an active tenant (Action::EditSchedule). */
export function canManageRules(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	if (archived) return false;
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin';
}

/** MT-70, MT-88: auditors cannot read script text; super_admin, tenant_admin and technician can. */
export function canReadScriptLibrary(
	session: SessionInfo | null,
	tenantId: string | null
): boolean {
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin' || role === 'technician';
}

/** MT-37, MT-70, P1.4l: global library reads require super_admin or at least one active admin/technician tenant role. */
export function canReadGlobalScriptLibrary(session: SessionInfo | null): boolean {
	if (!session) return false;
	if (session.operator.is_super_admin) return true;
	return session.tenants.some((t) => t.role === 'tenant_admin' || t.role === 'technician');
}

/** MT-70, MT-71: editing or approving scripts in a tenant library requires admin role on an active tenant. */
export function canEditTenantLibrary(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	if (archived) return false;
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin';
}

/** MT-71, P1.4l: editing or approving global library scripts is super_admin only. */
export function canEditGlobalLibrary(session: SessionInfo | null): boolean {
	return session?.operator.is_super_admin === true;
}

/** MT-163: storing the root key and the list of signing keys is a tenant setting (Action::ChangeTenantSettings). */
export function canManageSigningKeys(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	return canEditTenantLibrary(session, tenantId, archived);
}

/** MT-116: every role in a tenant may see policies, assignments, tags, and a device's effective policy. */
export function canSeePolicies(session: SessionInfo | null, tenantId: string | null): boolean {
	return effectiveTenantRole(session, tenantId) !== null;
}

/** MT-116: creating, editing, deleting, previewing, or assigning tenant policies requires admin role on an active tenant. */
export function canManagePolicies(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	if (archived) return false;
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin';
}

/**
 * WU-94, Q-122, MT-183: approving, holding, declining and withdrawing, and recording an exception, are Action::DecideUpdate:
 * every role but the auditor, on an active tenant. A locked decision also needs `canManagePolicies` (WU-123).
 */
export function canDecideUpdates(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	if (archived) return false;
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin' || role === 'technician';
}

/**
 * MT-290: editing a tenant's patch latency targets requires Action::ChangeTenantSettings
 * (`super_admin` and `tenant_admin` on an active tenant; never `technician` or `auditor`, never archived).
 */
export function canManagePatchTargets(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	if (archived) return false;
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin';
}

/**
 * MT-307, Q-32: updating a tenant's backup monitor mode and thresholds requires
 * Action::ManageTenantObjects (`super_admin` and `tenant_admin` on an active tenant; never
 * `technician` or `auditor`, never archived).
 */
export function canManageBackupSettings(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	if (archived) return false;
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin';
}

/** MT-116: creating, editing, or deleting tags requires admin role on an active tenant. */
export function canManageTags(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	if (archived) return false;
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin';
}

/** MT-116: moving a device between sites, rings, or tags requires admin role on an active tenant. */
export function canPlaceDevice(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	if (archived) return false;
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin';
}

/** MT-116: reading, previewing, and editing the platform-wide global policy is super_admin only. */
export function canEditGlobalPolicy(session: SessionInfo | null): boolean {
	return session?.operator.is_super_admin === true;
}

/** MT-70: technicians may run approved library scripts; admins may run any library script. */
export function canRunLibraryScript(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	if (archived) return false;
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin' || role === 'technician';
}

/**
 * MT-68, MT-162: administrators, and a technician where the tenant allows it. The server asks for a fresh proof each time
 * (D-14).
 */
export function canOpenTerminal(
	session: SessionInfo | null,
	tenantId: string | null,
	technicianTerminals: boolean,
	archived = false
): boolean {
	if (archived) return false;
	const role = effectiveTenantRole(session, tenantId);
	return (
		role === 'super_admin' ||
		role === 'tenant_admin' ||
		(role === 'technician' && technicianTerminals)
	);
}

/** MT-162: whether technicians may open terminals is a setting of the tenant. */
export function canSetTerminalPolicy(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	if (archived) return false;
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin';
}

/** MT-71: ad-hoc runs and unapproved library versions are admin-only (with step-up). */
export function canRunUnapprovedOrAdHoc(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false
): boolean {
	if (archived) return false;
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin';
}

type JobRefShape = {
	kind?: JobKind;
	tenant_script_version_id: string | null;
	global_script_version_id: string | null;
};

/**
 * MT-88: auditors may never read job output; technicians may only read output of jobs they could
 * have started (library-backed jobs; server also enforces live technician approval on read).
 */
export function canReadJobOutput(
	session: SessionInfo | null,
	tenantId: string | null,
	job?: JobRefShape | null
): boolean {
	const role = effectiveTenantRole(session, tenantId);
	if (role === 'super_admin' || role === 'tenant_admin') return true;
	if (role === 'technician') {
		if (!job) return true;
		return job.tenant_script_version_id !== null || job.global_script_version_id !== null;
	}
	return false;
}

const FINAL_STATES = new Set<JobState>([
	'finished',
	'timed_out',
	'cancelled',
	'failed_to_start',
	'interrupted',
	'expired',
	'refused',
	'lost',
	'revoked'
]);

/** MT-80, PR-156: admins cancel any unfinished job on active tenants; technicians cancel library jobs only. */
export function canCancelJob(
	session: SessionInfo | null,
	tenantId: string | null,
	archived = false,
	job?: (JobRefShape & { state: JobState; cancelled_ms: number | null }) | null
): boolean {
	if (archived) return false;
	if (job && (FINAL_STATES.has(job.state) || job.cancelled_ms !== null)) return false;
	const role = effectiveTenantRole(session, tenantId);
	if (role === 'super_admin' || role === 'tenant_admin') return true;
	if (role === 'technician') {
		// A technician may ask for updates and for a restart, so they may take that back (`MT-198`, `MT-262`).
		if (!job || job.kind === 'install_updates' || job.kind === 'restart') return true;
		return job.tenant_script_version_id !== null || job.global_script_version_id !== null;
	}
	return false;
}

/** OA-22: an operator cannot disable or demote themself. */
export function canModifyOperatorAuthority(
	session: SessionInfo | null,
	targetOperatorId: string
): boolean {
	return canManageOperators(session) && session?.operator.id !== targetOperatorId;
}

/** OA-1 & OA-38: count usable sign-in methods (password+confirmed TOTP counts as 1, each passkey as 1). */
export function usableMethodCount(factors: AccountFactors | null): number {
	if (!factors) return 0;
	const passwordTotp = factors.password && factors.totp ? 1 : 0;
	return passwordTotp + factors.passkeys.length;
}

/** OA-38: a passkey may be removed only while another usable sign-in method remains. */
export function canRemovePasskey(factors: AccountFactors | null): boolean {
	if (!factors || factors.passkeys.length === 0) return false;
	return usableMethodCount(factors) > 1;
}

/** OA-39: a TOTP seed is kept only beside a password. */
export function canManageTotp(factors: AccountFactors | null): boolean {
	return factors?.password === true;
}

/** OA-67: an operator may hold at most ten passkeys. */
export const MAX_PASSKEYS = 10;

export function canAddPasskey(factors: AccountFactors | null): boolean {
	return factors !== null && factors.passkeys.length < MAX_PASSKEYS;
}

export function roleLabel(role: Role): string {
	switch (role) {
		case 'super_admin':
			return 'Super admin';
		case 'tenant_admin':
			return 'Tenant admin';
		case 'technician':
			return 'Technician';
		case 'auditor':
			return 'Auditor';
	}
}
