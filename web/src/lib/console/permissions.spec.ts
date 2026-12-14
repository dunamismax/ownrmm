import { describe, expect, it } from 'vitest';
import type { AccountFactors, SessionInfo } from '#lib/api/types.ts';
import {
	canAddPasskey,
	canCreateTenant,
	canManageOperators,
	canManageTenantRoles,
	canManageTotp,
	canModifyOperatorAuthority,
	canReadPlatformAudit,
	canReadTenantAudit,
	canRemovePasskey,
	canSeeAnyAudit,
	canSeeOperators,
	effectiveTenantRole,
	MAX_PASSKEYS,
	usableMethodCount
} from './permissions.ts';

function makeSession(
	overrides: Partial<SessionInfo['operator']> = {},
	tenants: SessionInfo['tenants'] = []
): SessionInfo {
	return {
		operator: {
			id: '00000000-0000-4000-8000-000000000001',
			email: 'op@example.test',
			display_name: 'Operator',
			is_super_admin: false,
			...overrides
		},
		tenants,
		expires_ms: Date.now() + 60_000,
		step_up_until_ms: null
	};
}

describe('role gating against docs/spec/multi-tenancy.md section 10', () => {
	it('grants platform and operator controls exclusively to super_admin', () => {
		const superAdmin = makeSession({ is_super_admin: true });
		const tenantAdmin = makeSession({ is_super_admin: false }, [
			{ tenant_id: 't1', name: 'Alpha', role: 'tenant_admin' }
		]);

		expect(canSeeOperators(superAdmin)).toBe(true);
		expect(canManageOperators(superAdmin)).toBe(true);
		expect(canCreateTenant(superAdmin)).toBe(true);
		expect(canReadPlatformAudit(superAdmin)).toBe(true);
		expect(canModifyOperatorAuthority(superAdmin, '00000000-0000-4000-8000-000000000002')).toBe(
			true
		);
		// OA-22: cannot disable or demote self.
		expect(canModifyOperatorAuthority(superAdmin, superAdmin.operator.id)).toBe(false);

		expect(canSeeOperators(tenantAdmin)).toBe(false);
		expect(canManageOperators(tenantAdmin)).toBe(false);
		expect(canCreateTenant(tenantAdmin)).toBe(false);
		expect(canReadPlatformAudit(tenantAdmin)).toBe(false);
		expect(canModifyOperatorAuthority(tenantAdmin, '00000000-0000-4000-8000-000000000002')).toBe(
			false
		);
	});

	it('resolves tenant roles per tenant and never elevates from another tenant (MT-5, MT-48, MT-66)', () => {
		const multi = makeSession({}, [
			{ tenant_id: 't-admin', name: 'Admin Co', role: 'tenant_admin' },
			{ tenant_id: 't-tech', name: 'Tech Co', role: 'technician' },
			{ tenant_id: 't-audit', name: 'Audit Co', role: 'auditor' }
		]);

		expect(effectiveTenantRole(multi, 't-admin')).toBe('tenant_admin');
		expect(canManageTenantRoles(multi, 't-admin')).toBe(true);
		expect(canReadTenantAudit(multi, 't-admin')).toBe(true);

		expect(effectiveTenantRole(multi, 't-tech')).toBe('technician');
		expect(canManageTenantRoles(multi, 't-tech')).toBe(false);
		// MT-48: technicians never read a tenant's audit log.
		expect(canReadTenantAudit(multi, 't-tech')).toBe(false);
		expect(canSeeAnyAudit(multi, 't-tech')).toBe(false);

		expect(effectiveTenantRole(multi, 't-audit')).toBe('auditor');
		expect(canManageTenantRoles(multi, 't-audit')).toBe(false);
		expect(canReadTenantAudit(multi, 't-audit')).toBe(true);
		expect(canSeeAnyAudit(multi, 't-audit')).toBe(true);

		// Foreign tenant: no role at all.
		expect(effectiveTenantRole(multi, 't-other')).toBeNull();
		expect(canManageTenantRoles(multi, 't-other')).toBe(false);
		expect(canReadTenantAudit(multi, 't-other')).toBe(false);

		// MT-66: super_admin has super_admin in every tenant, even if assigned a lower row.
		const sa = makeSession({ is_super_admin: true }, [
			{ tenant_id: 't-tech', name: 'Tech Co', role: 'technician' }
		]);
		expect(effectiveTenantRole(sa, 't-tech')).toBe('super_admin');
		expect(canManageTenantRoles(sa, 't-tech')).toBe(true);
		expect(canReadTenantAudit(sa, 't-tech')).toBe(true);
	});

	it('enforces OA-1, OA-38, OA-39 and OA-67 factor constraints', () => {
		const passkey = (id: string): AccountFactors['passkeys'][number] => ({
			id,
			label: 'Key',
			algorithm: 'ES256',
			backup_eligible: false,
			backup_state: false,
			created_ms: 1,
			last_used_ms: null
		});

		// Password without TOTP is not a usable method (OA-1).
		const passwordOnly: AccountFactors = { password: true, totp: false, passkeys: [passkey('1')] };
		expect(usableMethodCount(passwordOnly)).toBe(1);
		expect(canRemovePasskey(passwordOnly)).toBe(false);
		expect(canManageTotp(passwordOnly)).toBe(true);

		// Password + confirmed TOTP + 1 passkey = 2 usable methods -> passkey removable.
		const both: AccountFactors = { password: true, totp: true, passkeys: [passkey('1')] };
		expect(usableMethodCount(both)).toBe(2);
		expect(canRemovePasskey(both)).toBe(true);

		// Passkey only -> cannot manage TOTP until password is set (OA-39), cannot remove sole passkey.
		const passkeyOnly: AccountFactors = { password: false, totp: false, passkeys: [passkey('1')] };
		expect(canManageTotp(passkeyOnly)).toBe(false);
		expect(canRemovePasskey(passkeyOnly)).toBe(false);

		// 10 passkeys -> cannot add an 11th (OA-67).
		const tenKeys: AccountFactors = {
			password: false,
			totp: false,
			passkeys: Array.from({ length: MAX_PASSKEYS }, (_, index) => passkey(String(index)))
		};
		expect(canAddPasskey(tenKeys)).toBe(false);
		expect(canRemovePasskey(tenKeys)).toBe(true);
	});
});
