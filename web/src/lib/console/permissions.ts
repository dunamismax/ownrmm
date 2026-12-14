import type { AccountFactors, Role, SessionInfo } from '#lib/api/types.ts';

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

/** MT-48: technicians cannot read a tenant's audit log; auditors, tenant_admins and super_admins can. */
export function canReadTenantAudit(session: SessionInfo | null, tenantId: string | null): boolean {
	const role = effectiveTenantRole(session, tenantId);
	return role === 'super_admin' || role === 'tenant_admin' || role === 'auditor';
}

export function canSeeAnyAudit(session: SessionInfo | null, tenantId: string | null): boolean {
	return canReadPlatformAudit(session) || canReadTenantAudit(session, tenantId);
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
