import { describe, expect, it } from 'vitest';
import type { AccountFactors, SessionInfo } from '#lib/api/types.ts';
import {
	canAcknowledgeAlert,
	canAddPasskey,
	canArchiveTenant,
	canCancelJob,
	canCreateTenant,
	canDecideUpdates,
	canEditGlobalLibrary,
	canEditGlobalPolicy,
	canEditTenantLibrary,
	canExportReports,
	canManageAlertRoutes,
	canManageBackupSettings,
	canManageEnrollmentTokens,
	canManageOperators,
	canManagePatchTargets,
	canManagePolicies,
	canManageRemoteAccessPolicy,
	canManageRules,
	canManageSites,
	canManageTags,
	canManageTenantRoles,
	canManageTotp,
	canModifyOperatorAuthority,
	canPlaceDevice,
	canReadGlobalScriptLibrary,
	canReadJobOutput,
	canReadPlatformAudit,
	canReadScriptLibrary,
	canReadTenantAudit,
	canRemovePasskey,
	canRevokeDevice,
	canRunLibraryScript,
	canRunUnapprovedOrAdHoc,
	canSeeAlerts,
	canSeeAlertRoutes,
	canSeeAnyAudit,
	canSeeDevices,
	canSeeEnrollmentTokens,
	canSeeJobs,
	canSeeOperators,
	canSeePolicies,
	canSeeRemoteAccessPolicy,
	canSeeRules,
	canStartRustDesk,
	canUninstallAgent,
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

	it('gates sites, enrollment tokens, device revocation and tenant archive by role and archived state (MT-7, MT-100)', () => {
		const sa = makeSession({ is_super_admin: true }, []);
		const multi = makeSession({}, [
			{ tenant_id: 't-admin', name: 'Admin Co', role: 'tenant_admin' },
			{ tenant_id: 't-tech', name: 'Tech Co', role: 'technician' },
			{ tenant_id: 't-audit', name: 'Audit Co', role: 'auditor' }
		]);

		expect(canArchiveTenant(sa, false)).toBe(true);
		expect(canArchiveTenant(sa, true)).toBe(false);
		expect(canArchiveTenant(multi, false)).toBe(false);

		// All roles in assigned tenant can see devices; foreign tenant cannot.
		expect(canSeeDevices(multi, 't-admin')).toBe(true);
		expect(canSeeDevices(multi, 't-tech')).toBe(true);
		expect(canSeeDevices(multi, 't-audit')).toBe(true);
		expect(canSeeDevices(multi, 't-other')).toBe(false);

		// Only super_admin and tenant_admin see/manage sites, enrollment tokens, and device revocation.
		expect(canManageSites(multi, 't-admin', false)).toBe(true);
		expect(canSeeEnrollmentTokens(multi, 't-admin')).toBe(true);
		expect(canManageEnrollmentTokens(multi, 't-admin', false)).toBe(true);
		expect(canRevokeDevice(multi, 't-admin', false)).toBe(true);

		expect(canManageSites(multi, 't-tech', false)).toBe(false);
		expect(canSeeEnrollmentTokens(multi, 't-tech')).toBe(false);
		expect(canManageEnrollmentTokens(multi, 't-tech', false)).toBe(false);
		expect(canRevokeDevice(multi, 't-tech', false)).toBe(false);

		expect(canManageSites(multi, 't-audit', false)).toBe(false);
		expect(canSeeEnrollmentTokens(multi, 't-audit')).toBe(false);
		expect(canManageEnrollmentTokens(multi, 't-audit', false)).toBe(false);
		expect(canRevokeDevice(multi, 't-audit', false)).toBe(false);

		// Archived tenant: super_admin keeps read access to tokens/devices, but all mutations are disabled.
		expect(canSeeEnrollmentTokens(sa, 't-any')).toBe(true);
		expect(canManageSites(sa, 't-any', true)).toBe(false);
		expect(canManageEnrollmentTokens(sa, 't-any', true)).toBe(false);
		expect(canRevokeDevice(sa, 't-any', true)).toBe(false);
		expect(canManageTenantRoles(sa, 't-any', true)).toBe(false);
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

	it('gates script libraries, job creation, job cancellation and output reading per MT-70, MT-71 and MT-88', () => {
		const sa = makeSession({ is_super_admin: true });
		const multi = makeSession({}, [
			{ tenant_id: 't-admin', name: 'Admin Co', role: 'tenant_admin' },
			{ tenant_id: 't-tech', name: 'Tech Co', role: 'technician' },
			{ tenant_id: 't-audit', name: 'Audit Co', role: 'auditor' }
		]);
		const auditorOnly = makeSession({}, [
			{ tenant_id: 't-audit', name: 'Audit Co', role: 'auditor' }
		]);

		const libraryJob = {
			tenant_script_version_id: 'v-1',
			global_script_version_id: null,
			state: 'running' as const,
			cancelled_ms: null
		};
		const adHocJob = {
			tenant_script_version_id: null,
			global_script_version_id: null,
			state: 'running' as const,
			cancelled_ms: null
		};
		const finishedJob = {
			tenant_script_version_id: 'v-1',
			global_script_version_id: null,
			state: 'finished' as const,
			cancelled_ms: null
		};

		// Global library: super_admin edits; tenant_admin/technician read; auditor-only refused.
		expect(canEditGlobalLibrary(sa)).toBe(true);
		expect(canEditGlobalLibrary(multi)).toBe(false);
		expect(canReadGlobalScriptLibrary(sa)).toBe(true);
		expect(canReadGlobalScriptLibrary(multi)).toBe(true);
		expect(canReadGlobalScriptLibrary(auditorOnly)).toBe(false);

		// Tenant admin: full library edit/run/output/cancel on active tenant, none on archived.
		expect(canSeeJobs(multi, 't-admin')).toBe(true);
		expect(canReadScriptLibrary(multi, 't-admin')).toBe(true);
		expect(canEditTenantLibrary(multi, 't-admin', false)).toBe(true);
		expect(canEditTenantLibrary(multi, 't-admin', true)).toBe(false);
		expect(canRunUnapprovedOrAdHoc(multi, 't-admin', false)).toBe(true);
		expect(canReadJobOutput(multi, 't-admin', adHocJob)).toBe(true);
		expect(canCancelJob(multi, 't-admin', false, adHocJob)).toBe(true);
		expect(canCancelJob(multi, 't-admin', false, finishedJob)).toBe(false);

		// Technician: reads approved scripts, runs library scripts, reads/cancels library jobs ONLY.
		expect(canReadScriptLibrary(multi, 't-tech')).toBe(true);
		expect(canEditTenantLibrary(multi, 't-tech', false)).toBe(false);
		expect(canRunLibraryScript(multi, 't-tech', false)).toBe(true);
		expect(canRunUnapprovedOrAdHoc(multi, 't-tech', false)).toBe(false);
		expect(canReadJobOutput(multi, 't-tech', libraryJob)).toBe(true);
		expect(canReadJobOutput(multi, 't-tech', adHocJob)).toBe(false);
		expect(canCancelJob(multi, 't-tech', false, libraryJob)).toBe(true);
		expect(canCancelJob(multi, 't-tech', false, adHocJob)).toBe(false);

		// MT-88: Auditor sees jobs metadata, NEVER script library text, NEVER job output, NEVER runs/cancels.
		expect(canSeeJobs(multi, 't-audit')).toBe(true);
		expect(canReadScriptLibrary(multi, 't-audit')).toBe(false);
		expect(canRunLibraryScript(multi, 't-audit', false)).toBe(false);
		expect(canReadJobOutput(multi, 't-audit', libraryJob)).toBe(false);
		expect(canReadJobOutput(multi, 't-audit', adHocJob)).toBe(false);
		expect(canCancelJob(multi, 't-audit', false, libraryJob)).toBe(false);
	});

	it('gates policies, tags, device placement, and global policy per MT-116', () => {
		const sa = makeSession({ is_super_admin: true }, []);
		const multi = makeSession({}, [
			{ tenant_id: 't-admin', name: 'Admin Co', role: 'tenant_admin' },
			{ tenant_id: 't-tech', name: 'Tech Co', role: 'technician' },
			{ tenant_id: 't-audit', name: 'Audit Co', role: 'auditor' }
		]);

		expect(canEditGlobalPolicy(sa)).toBe(true);
		expect(canEditGlobalPolicy(multi)).toBe(false);

		expect(canSeePolicies(sa, 't-admin')).toBe(true);
		expect(canSeePolicies(multi, 't-admin')).toBe(true);
		expect(canSeePolicies(multi, 't-tech')).toBe(true);
		expect(canSeePolicies(multi, 't-audit')).toBe(true);
		expect(canSeePolicies(multi, 't-other')).toBe(false);

		expect(canManagePolicies(sa, 't-admin', false)).toBe(true);
		expect(canManagePolicies(sa, 't-admin', true)).toBe(false);
		expect(canManagePolicies(multi, 't-admin', false)).toBe(true);
		expect(canManagePolicies(multi, 't-admin', true)).toBe(false);
		expect(canManagePolicies(multi, 't-tech', false)).toBe(false);
		expect(canManagePolicies(multi, 't-audit', false)).toBe(false);

		expect(canManageTags(multi, 't-admin', false)).toBe(true);
		expect(canManageTags(multi, 't-admin', true)).toBe(false);
		expect(canManageTags(multi, 't-tech', false)).toBe(false);

		expect(canPlaceDevice(multi, 't-admin', false)).toBe(true);
		expect(canPlaceDevice(multi, 't-admin', true)).toBe(false);
		expect(canPlaceDevice(multi, 't-tech', false)).toBe(false);
		expect(canPlaceDevice(multi, 't-audit', false)).toBe(false);
	});

	it('gates alert visibility and Action::AcknowledgeAlert across roles, archived tenants, and states (AL-9, AL-20, MT-134)', () => {
		const sa = makeSession({ is_super_admin: true }, []);
		const multi = makeSession({}, [
			{ tenant_id: 't-admin', name: 'Admin Co', role: 'tenant_admin' },
			{ tenant_id: 't-tech', name: 'Tech Co', role: 'technician' },
			{ tenant_id: 't-audit', name: 'Audit Co', role: 'auditor' }
		]);

		expect(canSeeAlerts(null, 't-admin')).toBe(false);
		expect(canSeeAlerts(sa, 't-admin')).toBe(true);
		expect(canSeeAlerts(multi, 't-admin')).toBe(true);
		expect(canSeeAlerts(multi, 't-tech')).toBe(true);
		expect(canSeeAlerts(multi, 't-audit')).toBe(true);
		expect(canSeeAlerts(multi, 't-foreign')).toBe(false);

		// super_admin, tenant_admin, and technician may acknowledge open incidents on active tenants.
		expect(canAcknowledgeAlert(sa, 't-admin', false, 'open')).toBe(true);
		expect(canAcknowledgeAlert(multi, 't-admin', false, 'open')).toBe(true);
		expect(canAcknowledgeAlert(multi, 't-tech', false, 'open')).toBe(true);

		// Auditor and foreign tenants may never acknowledge.
		expect(canAcknowledgeAlert(multi, 't-audit', false, 'open')).toBe(false);
		expect(canAcknowledgeAlert(multi, 't-foreign', false, 'open')).toBe(false);
		expect(canAcknowledgeAlert(null, 't-admin', false, 'open')).toBe(false);

		// Archived tenants are read-only for all roles (including super_admin).
		expect(canAcknowledgeAlert(sa, 't-admin', true, 'open')).toBe(false);
		expect(canAcknowledgeAlert(multi, 't-admin', true, 'open')).toBe(false);
		expect(canAcknowledgeAlert(multi, 't-tech', true, 'open')).toBe(false);

		// Already acknowledged or resolved incidents cannot be acknowledged again.
		expect(canAcknowledgeAlert(sa, 't-admin', false, 'acknowledged')).toBe(false);
		expect(canAcknowledgeAlert(sa, 't-admin', false, 'resolved')).toBe(false);
		expect(canAcknowledgeAlert(multi, 't-tech', false, 'acknowledged')).toBe(false);
		expect(canAcknowledgeAlert(multi, 't-tech', false, 'resolved')).toBe(false);
	});

	it('gates alert routes visibility and management per AL-33 / MT-138 (Action::ManageTenantObjects)', () => {
		const sa = makeSession({ is_super_admin: true }, []);
		const multi = makeSession({}, [
			{ tenant_id: 't-admin', name: 'Admin Co', role: 'tenant_admin' },
			{ tenant_id: 't-tech', name: 'Tech Co', role: 'technician' },
			{ tenant_id: 't-audit', name: 'Audit Co', role: 'auditor' }
		]);

		// super_admin and tenant_admin may view and manage alert routes on active tenants.
		expect(canSeeAlertRoutes(sa, 't-admin')).toBe(true);
		expect(canManageAlertRoutes(sa, 't-admin', false)).toBe(true);
		expect(canSeeAlertRoutes(multi, 't-admin')).toBe(true);
		expect(canManageAlertRoutes(multi, 't-admin', false)).toBe(true);

		// technician, auditor, foreign tenants, and unauthenticated sessions cannot see or manage routes.
		expect(canSeeAlertRoutes(multi, 't-tech')).toBe(false);
		expect(canManageAlertRoutes(multi, 't-tech', false)).toBe(false);
		expect(canSeeAlertRoutes(multi, 't-audit')).toBe(false);
		expect(canManageAlertRoutes(multi, 't-audit', false)).toBe(false);
		expect(canSeeAlertRoutes(multi, 't-foreign')).toBe(false);
		expect(canManageAlertRoutes(multi, 't-foreign', false)).toBe(false);
		expect(canSeeAlertRoutes(null, 't-admin')).toBe(false);
		expect(canManageAlertRoutes(null, 't-admin', false)).toBe(false);

		// Archived tenants: super_admin retains read-only visibility; all mutations/tests are blocked.
		expect(canSeeAlertRoutes(sa, 't-admin')).toBe(true);
		expect(canManageAlertRoutes(sa, 't-admin', true)).toBe(false);
		expect(canManageAlertRoutes(multi, 't-admin', true)).toBe(false);
	});

	it('gates Action::UninstallAgent exclusively to super_admin and tenant_admin on active tenants (MT-141, P2.6f)', () => {
		const sa = makeSession({ is_super_admin: true }, []);
		const multi = makeSession({}, [
			{ tenant_id: 't-admin', name: 'Admin Co', role: 'tenant_admin' },
			{ tenant_id: 't-tech', name: 'Tech Co', role: 'technician' },
			{ tenant_id: 't-audit', name: 'Audit Co', role: 'auditor' }
		]);

		expect(canUninstallAgent(sa, 't-admin', false)).toBe(true);
		expect(canUninstallAgent(multi, 't-admin', false)).toBe(true);

		// technician, auditor, foreign tenant, and unauthenticated sessions are refused.
		expect(canUninstallAgent(multi, 't-tech', false)).toBe(false);
		expect(canUninstallAgent(multi, 't-audit', false)).toBe(false);
		expect(canUninstallAgent(multi, 't-foreign', false)).toBe(false);
		expect(canUninstallAgent(null, 't-admin', false)).toBe(false);
		expect(canUninstallAgent(sa, null, false)).toBe(false);

		// Archived tenants are read-only for all roles including super_admin.
		expect(canUninstallAgent(sa, 't-admin', true)).toBe(false);
		expect(canUninstallAgent(multi, 't-admin', true)).toBe(false);
	});

	it('gates remote-access policy visibility (Action::SeeDevices) and editing (Action::ChangeTenantSettings) per MT-145 (P2.6)', () => {
		const sa = makeSession({ is_super_admin: true }, []);
		const multi = makeSession({}, [
			{ tenant_id: 't-admin', name: 'Admin Co', role: 'tenant_admin' },
			{ tenant_id: 't-tech', name: 'Tech Co', role: 'technician' },
			{ tenant_id: 't-audit', name: 'Audit Co', role: 'auditor' }
		]);

		// All four roles in assigned tenants may read the remote-access policy (Action::SeeDevices).
		expect(canSeeRemoteAccessPolicy(sa, 't-admin')).toBe(true);
		expect(canSeeRemoteAccessPolicy(multi, 't-admin')).toBe(true);
		expect(canSeeRemoteAccessPolicy(multi, 't-tech')).toBe(true);
		expect(canSeeRemoteAccessPolicy(multi, 't-audit')).toBe(true);
		expect(canSeeRemoteAccessPolicy(multi, 't-foreign')).toBe(false);
		expect(canSeeRemoteAccessPolicy(null, 't-admin')).toBe(false);
		expect(canSeeRemoteAccessPolicy(sa, null)).toBe(false);

		// Only super_admin and tenant_admin on active tenants may edit (Action::ChangeTenantSettings).
		expect(canManageRemoteAccessPolicy(sa, 't-admin', false)).toBe(true);
		expect(canManageRemoteAccessPolicy(multi, 't-admin', false)).toBe(true);
		expect(canManageRemoteAccessPolicy(multi, 't-tech', false)).toBe(false);
		expect(canManageRemoteAccessPolicy(multi, 't-audit', false)).toBe(false);
		expect(canManageRemoteAccessPolicy(multi, 't-foreign', false)).toBe(false);
		expect(canManageRemoteAccessPolicy(null, 't-admin', false)).toBe(false);
		expect(canManageRemoteAccessPolicy(sa, null, false)).toBe(false);

		// Archived tenants are strictly read-only for all roles including super_admin.
		expect(canSeeRemoteAccessPolicy(sa, 't-admin')).toBe(true);
		expect(canManageRemoteAccessPolicy(sa, 't-admin', true)).toBe(false);
		expect(canManageRemoteAccessPolicy(multi, 't-admin', true)).toBe(false);
	});

	it('lets every role see rules, and only administrators of an active tenant change them (MT-155)', () => {
		const sa = makeSession({ is_super_admin: true }, []);
		const multi = makeSession({}, [
			{ tenant_id: 't-admin', name: 'Admin Co', role: 'tenant_admin' },
			{ tenant_id: 't-tech', name: 'Tech Co', role: 'technician' },
			{ tenant_id: 't-audit', name: 'Audit Co', role: 'auditor' }
		]);
		expect(canSeeRules(sa, 't-admin')).toBe(true);
		for (const tenant of ['t-admin', 't-tech', 't-audit']) {
			expect(canSeeRules(multi, tenant), tenant).toBe(true);
			expect(canManageRules(multi, tenant, false), tenant).toBe(tenant === 't-admin');
		}
		for (const [session, tenant] of [
			[multi, 't-foreign'],
			[null, 't-admin'],
			[sa, null]
		] as const) {
			expect(canSeeRules(session, tenant)).toBe(false);
			expect(canManageRules(session, tenant, false)).toBe(false);
		}
		expect(canManageRules(sa, 't-admin', false)).toBe(true);
		expect(canManageRules(sa, 't-admin', true)).toBe(false);
		expect(canManageRules(multi, 't-admin', true)).toBe(false);
	});

	it('lets every role but the auditor decide about updates in an active tenant (WU-94, MT-183)', () => {
		const sa = makeSession({ is_super_admin: true }, []);
		const multi = makeSession({}, [
			{ tenant_id: 't-admin', name: 'Admin Co', role: 'tenant_admin' },
			{ tenant_id: 't-tech', name: 'Tech Co', role: 'technician' },
			{ tenant_id: 't-audit', name: 'Audit Co', role: 'auditor' }
		]);
		expect(canDecideUpdates(sa, 't-admin')).toBe(true);
		expect(canDecideUpdates(multi, 't-admin')).toBe(true);
		expect(canDecideUpdates(multi, 't-tech')).toBe(true);
		expect(canDecideUpdates(multi, 't-audit')).toBe(false);
		expect(canDecideUpdates(multi, 't-foreign')).toBe(false);
		expect(canDecideUpdates(null, 't-admin')).toBe(false);
		expect(canDecideUpdates(sa, null)).toBe(false);
		for (const session of [sa, multi])
			expect(canDecideUpdates(session, 't-admin', true)).toBe(false);
	});

	it('lets super_admin, tenant_admin, and technician start RustDesk on active tenants only (MT-274, MT-276)', () => {
		const sa = makeSession({ is_super_admin: true }, []);
		const multi = makeSession({}, [
			{ tenant_id: 't-admin', name: 'Admin Co', role: 'tenant_admin' },
			{ tenant_id: 't-tech', name: 'Tech Co', role: 'technician' },
			{ tenant_id: 't-audit', name: 'Audit Co', role: 'auditor' }
		]);

		expect(canStartRustDesk(sa, 't-admin', false)).toBe(true);
		expect(canStartRustDesk(sa, 't-audit', false)).toBe(true);
		expect(canStartRustDesk(multi, 't-admin', false)).toBe(true);
		expect(canStartRustDesk(multi, 't-tech', false)).toBe(true);
		expect(canStartRustDesk(multi, 't-audit', false)).toBe(false);
		expect(canStartRustDesk(multi, 't-foreign', false)).toBe(false);
		expect(canStartRustDesk(null, 't-admin', false)).toBe(false);
		expect(canStartRustDesk(sa, null, false)).toBe(false);

		// Archived tenant: nobody may start RustDesk, including super_admin.
		expect(canStartRustDesk(sa, 't-admin', true)).toBe(false);
		expect(canStartRustDesk(multi, 't-admin', true)).toBe(false);
		expect(canStartRustDesk(multi, 't-tech', true)).toBe(false);
	});

	it('lets only super_admin and tenant_admin edit patch latency targets on active tenants (MT-290)', () => {
		const sa = makeSession({ is_super_admin: true }, []);
		const multi = makeSession({}, [
			{ tenant_id: 't-admin', name: 'Admin Co', role: 'tenant_admin' },
			{ tenant_id: 't-tech', name: 'Tech Co', role: 'technician' },
			{ tenant_id: 't-audit', name: 'Audit Co', role: 'auditor' }
		]);

		expect(canManagePatchTargets(sa, 't-admin', false)).toBe(true);
		expect(canManagePatchTargets(multi, 't-admin', false)).toBe(true);
		expect(canManagePatchTargets(multi, 't-tech', false)).toBe(false);
		expect(canManagePatchTargets(multi, 't-audit', false)).toBe(false);
		expect(canManagePatchTargets(multi, 't-foreign', false)).toBe(false);
		expect(canManagePatchTargets(null, 't-admin', false)).toBe(false);
		expect(canManagePatchTargets(sa, null, false)).toBe(false);
		expect(canManagePatchTargets(sa, 't-admin', true)).toBe(false);
		expect(canManagePatchTargets(multi, 't-admin', true)).toBe(false);
	});

	it('lets only super_admin and tenant_admin edit backup monitor settings on active tenants (MT-307, Q-32)', () => {
		const sa = makeSession({ is_super_admin: true }, []);
		const multi = makeSession({}, [
			{ tenant_id: 't-admin', name: 'Admin Co', role: 'tenant_admin' },
			{ tenant_id: 't-tech', name: 'Tech Co', role: 'technician' },
			{ tenant_id: 't-audit', name: 'Audit Co', role: 'auditor' }
		]);

		expect(canManageBackupSettings(sa, 't-admin', false)).toBe(true);
		expect(canManageBackupSettings(multi, 't-admin', false)).toBe(true);
		expect(canManageBackupSettings(multi, 't-tech', false)).toBe(false);
		expect(canManageBackupSettings(multi, 't-audit', false)).toBe(false);
		expect(canManageBackupSettings(multi, 't-foreign', false)).toBe(false);
		expect(canManageBackupSettings(null, 't-admin', false)).toBe(false);
		expect(canManageBackupSettings(sa, null, false)).toBe(false);
		expect(canManageBackupSettings(sa, 't-admin', true)).toBe(false);
		expect(canManageBackupSettings(multi, 't-admin', true)).toBe(false);
	});

	it('grants CSV/PDF report exports to all four roles on active tenants, fleet for any signed-in user, and archived tenants for super_admin only (MT-80, MT-298, Q-32)', () => {
		const sa = makeSession({ is_super_admin: true }, []);
		const multi = makeSession({}, [
			{ tenant_id: 't-admin', name: 'Admin Co', role: 'tenant_admin' },
			{ tenant_id: 't-tech', name: 'Tech Co', role: 'technician' },
			{ tenant_id: 't-audit', name: 'Audit Co', role: 'auditor' }
		]);

		expect(canExportReports(null, null)).toBe(false);
		expect(canExportReports(sa, null)).toBe(true);
		expect(canExportReports(multi, null)).toBe(true);

		expect(canExportReports(sa, 't-admin', false)).toBe(true);
		expect(canExportReports(sa, 't-admin', true)).toBe(true);
		expect(canExportReports(multi, 't-admin', false)).toBe(true);
		expect(canExportReports(multi, 't-tech', false)).toBe(true);
		expect(canExportReports(multi, 't-audit', false)).toBe(true);
		expect(canExportReports(multi, 't-foreign', false)).toBe(false);

		expect(canExportReports(multi, 't-admin', true)).toBe(false);
		expect(canExportReports(multi, 't-audit', true)).toBe(false);
	});
});
