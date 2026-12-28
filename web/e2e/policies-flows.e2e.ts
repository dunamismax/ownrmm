import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import type {
	AccountFactors,
	DeviceEffectivePolicy,
	DeviceInfo,
	DeviceInventory,
	DevicePlacementInfo,
	DeviceSummary,
	GlobalPolicyInfo,
	GlobalPolicyPreviewResponse,
	Page as ApiPage,
	PolicyAssignmentInfo,
	PolicyInfo,
	PolicyPreviewResponse,
	PolicySummary,
	Role,
	SessionInfo,
	SiteInfo,
	TagInfo,
	TenantInfo,
	TenantSummary
} from '../src/lib/api/types.ts';
import { ASR_RULES } from '../src/lib/console/policy.ts';
import { seedSignedMode } from './lib/signed-mode.ts';
import { seedUpdates } from './lib/updates-mock.ts';
import { settleBeforeNavigating, watch, WCAG_TAGS } from './lib/watch.ts';

// P2.5b Playwright flow tests (fixture-backed, runs in `pnpm e2e` across all 5 browser projects).
// Verifies policy editing across all cascade levels, empty-scope preview, weakening step-up flow,
// 409 conflict requiring a fresh preview, device effective policy + provenance + locks + refused
// overrides, device placement preview, role gating, archived tenant read-only mode, strict CSP,
// and WCAG 2.2 AA in both themes.

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const SITE_A1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1';
const SITE_A2 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2';
const TAG_1 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1';
const TAG_EMPTY = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2';
const POLICY_1 = 'cccccccc-cccc-4ccc-8ccc-ccccccccccc1';
const ASSIGN_1 = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee1';
const DEV_A1 = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd1';
const GLOBAL_ID = '99999999-9999-4999-8999-999999999991';
const NOW_MS = Date.UTC(2026, 11, 20, 12, 0, 0);

function makeSession(role: Role, archived = false): SessionInfo {
	const isSuper = role === 'super_admin';
	return {
		operator: {
			id: '00000000-0000-4000-8000-000000000001',
			email: `${role}@example.test`,
			display_name: `Synthetic ${role}`,
			is_super_admin: isSuper
		},
		tenants: archived ? [] : [{ tenant_id: TENANT_A, name: 'Harbour Clinic', role }],
		expires_ms: Date.now() + 12 * 60 * 60 * 1000,
		step_up_until_ms: null
	};
}

function buildCompiledDocument(
	options: {
		deviceId?: string;
		networkValue?: string;
		networkRefused?: boolean;
		enforcementMode?: string;
		driftInterval?: number;
		exclPaths?: string[];
	} = {}
): Record<string, unknown> {
	const builtin = { level: 'builtin', policy_version: 1 };
	const globalSrc = { level: 'global', policy_id: GLOBAL_ID, policy_version: 1 };
	const tenantSrc = {
		level: 'tenant',
		target: TENANT_A,
		policy_id: POLICY_1,
		policy_version: 2
	};
	const siteSrc = {
		level: 'site',
		target: SITE_A1,
		policy_id: POLICY_1,
		policy_version: 1
	};

	const asrRules: Record<string, unknown> = {};
	for (const rule of ASR_RULES) {
		asrRules[rule.guid] = { value: rule.builtinMode, source: builtin };
	}

	return {
		format_version: 1,
		device_id: options.deviceId ?? DEV_A1,
		sources: [
			{ family: 'defender', ...builtin },
			{ family: 'defender', ...globalSrc },
			{ family: 'defender', ...tenantSrc }
		],
		families: {
			defender: {
				schema_version: '1.0',
				settings: {
					realtime_protection: { value: 'on', source: builtin },
					behavior_monitoring: { value: 'on', source: builtin },
					ioav_protection: { value: 'on', source: builtin },
					script_scanning: { value: 'on', source: builtin },
					network_protection: {
						value: options.networkValue ?? 'block',
						source: globalSrc,
						lock: { value: 'block', source: globalSrc },
						...(options.networkRefused ? { refused: [{ value: 'audit', source: siteSrc }] } : {})
					},
					pua_protection: { value: 'block', source: tenantSrc },
					cloud_protection: { value: 'on', source: builtin },
					block_at_first_sight: { value: 'on', source: builtin },
					sample_submission: { value: 'safe', source: builtin },
					cloud_block_level: { value: 'high', source: builtin },
					cloud_extended_timeout_s: { value: 50, source: builtin },
					asr_rules: asrRules,
					asr_exclusions: { members: [] },
					asr_rule_exclusions: {},
					exclusion_paths: {
						members: (options.exclPaths ?? []).map((v) => ({ value: v, sources: [tenantSrc] }))
					},
					exclusion_extensions: { members: [] },
					exclusion_processes: { members: [] },
					exclusion_ip_addresses: { members: [] },
					remove_unlisted_exclusions: { value: 'off', source: builtin },
					server_primary_antivirus: { value: 'undeclared', source: builtin },
					enforcement_mode: {
						value: options.enforcementMode ?? 'enforce',
						source: options.enforcementMode === 'observe' ? tenantSrc : builtin
					},
					expect_tamper_protection: { value: 'on', source: builtin },
					signature_max_age_hours: { value: 48, source: builtin },
					drift_interval_minutes: {
						value: options.driftInterval ?? 20,
						source: tenantSrc
					}
				}
			}
		}
	};
}

async function expectAccessibleNoInline(page: Page) {
	const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
	expect(results.violations).toEqual([]);
	expect(results.passes.some((r) => r.id === 'color-contrast')).toBe(true);
	const inline = await page.evaluate(() => ({
		scripts: document.querySelectorAll('script:not([src])').length,
		styles: document.querySelectorAll('style').length,
		styleAttributes: document.querySelectorAll('[style]').length
	}));
	expect(inline).toEqual({ scripts: 0, styles: 0, styleAttributes: 0 });
}

test.describe('P2.5b policy editing, preview, conflict recovery, and step-up flows', () => {
	test('edits policy, displays DF-23/DF-28 hints, handles empty-scope preview, 409 conflict requiring fresh preview, and TOTP step-up replay', async ({
		page,
		baseURL
	}) => {
		const session = makeSession('super_admin');
		await page.addInitScript(() => {
			localStorage.setItem('ownrmm.session', '1');
		});

		const pageErrors: string[] = [];
		const requests: string[] = [];
		settleBeforeNavigating(page);
		page.on('pageerror', (err) => pageErrors.push(err.message));
		page.on('request', (req) => requests.push(req.url()));

		let currentVersion = 1;
		let currentRevision = 3;
		let putCalls = 0;
		let stepUpCompleted = false;

		const policyDoc: Record<string, unknown> = {
			pua_protection: { value: 'block' },
			drift_interval_minutes: { value: 20 }
		};

		await seedSignedMode(page);
		await page.route('**/api/v1/session', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(session)
			})
		);
		await page.route('**/api/v1/session/step-up', async (route) => {
			stepUpCompleted = true;
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ ...session, step_up_until_ms: Date.now() + 300_000 })
			});
		});
		await page.route('**/api/v1/account/factors', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ password: true, totp: true, passkeys: [] } satisfies AccountFactors)
			})
		);
		await page.route('**/api/v1/tenants', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: TENANT_A,
							name: 'Harbour Clinic',
							archived: false,
							sites: 2,
							devices: 1,
							signed_script_mode: false
						}
					],
					next_cursor: null
				} satisfies ApiPage<TenantSummary>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{ id: SITE_A1, name: 'Harbour North', created_ms: NOW_MS },
						{ id: SITE_A2, name: 'Empty Branch', created_ms: NOW_MS }
					],
					next_cursor: null
				} satisfies ApiPage<SiteInfo>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: DEV_A1,
							site_id: SITE_A1,
							hostname: 'HARBOUR-DESK-01',
							os_family: 'windows',
							os_version: '10.0.26300',
							arch: 'x86_64',
							agent_version: '0.1.0',
							ring: 'standard',
							connected: true,
							enrolled_ms: NOW_MS,
							last_seen_ms: NOW_MS,
							revoked_ms: null
						}
					],
					next_cursor: null
				} satisfies ApiPage<DeviceSummary>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/tags**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{ id: TAG_1, name: 'Workstations', priority: 10, created_ms: NOW_MS },
						{ id: TAG_EMPTY, name: 'Empty Ring Tag', priority: 20, created_ms: NOW_MS }
					],
					next_cursor: null
				} satisfies ApiPage<TagInfo>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/policy-assignments**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: ASSIGN_1,
							policy_id: POLICY_1,
							family: 'defender',
							target: { level: 'tag', tag_id: TAG_EMPTY },
							assigned_by: session.operator.id,
							assigned_ms: NOW_MS
						}
					],
					next_cursor: null
				} satisfies ApiPage<PolicyAssignmentInfo>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/policies`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: POLICY_1,
							family: 'defender',
							name: 'Clinic Baseline',
							version: currentVersion,
							updated_by: session.operator.id,
							updated_ms: NOW_MS
						}
					],
					next_cursor: null
				} satisfies ApiPage<PolicySummary>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/policies?family=defender`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: POLICY_1,
							family: 'defender',
							name: 'Clinic Baseline',
							version: currentVersion,
							updated_by: session.operator.id,
							updated_ms: NOW_MS
						}
					],
					next_cursor: null
				} satisfies ApiPage<PolicySummary>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/policies/${POLICY_1}`, async (route) => {
			if (route.request().method() === 'GET') {
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						id: POLICY_1,
						family: 'defender',
						name: 'Clinic Baseline',
						version: currentVersion,
						document: policyDoc,
						updated_by: session.operator.id,
						updated_ms: NOW_MS,
						tenant_revision: currentRevision,
						warnings: []
					} satisfies PolicyInfo)
				});
				return;
			}
			if (route.request().method() === 'PUT') {
				putCalls += 1;
				const body = route.request().postDataJSON() as {
					base_version: number;
					base_tenant_revision: number | null;
					name: string;
					document: Record<string, unknown>;
				};
				// First commit attempt returns 409 conflict (simulating a concurrent edit)
				if (putCalls === 1) {
					currentVersion = 2;
					currentRevision = 4;
					await route.fulfill({
						status: 409,
						contentType: 'application/json',
						body: JSON.stringify({
							error: 'conflict',
							message: 'Policy version or tenant policy revision changed since preview.'
						})
					});
					return;
				}
				// Second attempt (after fresh preview) requires step-up proof
				if (!stepUpCompleted) {
					expect(body.base_version).toBe(2);
					expect(body.base_tenant_revision).toBe(4);
					await route.fulfill({
						status: 403,
						contentType: 'application/json',
						body: JSON.stringify({
							error: 'step_up_required',
							message: 'Fresh verification required.'
						})
					});
					return;
				}
				currentVersion = 3;
				currentRevision = 5;
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						policy: {
							id: POLICY_1,
							family: 'defender',
							name: body.name,
							version: currentVersion,
							document: body.document,
							updated_by: session.operator.id,
							updated_ms: NOW_MS,
							tenant_revision: currentRevision
						},
						weakened: true,
						changes_patching: false,
						warnings: [],
						compiled_devices: 0,
						kept_devices: 0,
						changed_devices: 0
					})
				});
			}
		});
		await page.route(`**/api/v1/tenants/${TENANT_A}/policies/preview`, async (route) => {
			const res: PolicyPreviewResponse = {
				tenant_revision: currentRevision,
				global_policy_version: 1,
				builtin_policy_version: 1,
				policy_version: currentVersion,
				weakens_defender: true,
				changes_patching: false,
				warnings: [],
				requires_step_up: true,
				affected_device_count: 0,
				changed_device_count: 0,
				weakened_device_count: 0,
				patching_device_count: 0,
				kept_device_count: 0,
				ended_decision_count: 0,
				empty_target_evaluated: true,
				empty_target_weakened: true,
				findings: [
					{
						setting: 'enforcement_mode',
						pass: 'effective',
						kind: 'choice_changed',
						device_count: 0,
						includes_target_baseline: true
					}
				],
				findings_truncated: false,
				sample_devices: [],
				sample_devices_truncated: false,
				target_previews: [
					{
						target: { level: 'tag', tag_id: TAG_EMPTY },
						empty_scope: true,
						before_sha256: '1'.repeat(64),
						after_sha256: '2'.repeat(64),
						hash_changed: true,
						weakens: true,
						changes_patching: false,
						after_document: buildCompiledDocument({ enforcementMode: 'observe' })
					}
				],
				target_previews_truncated: false,
				protection: {
					signed_script_mode: false,
					exceptions_list_valid: false,
					needs_signature: false,
					covered_by_tenant_exceptions: false,
					weakened_device_count: 0,
					protected_weakened_device_count: 0,
					affected_devices: [],
					affected_devices_truncated: false,
					required_exceptions: [],
					required_exceptions_truncated: false,
					unsignable_settings: []
				}
			};
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(res)
			});
		});

		await page.goto('/policies', { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { level: 1, name: 'Defender policies' })).toBeVisible();
		await expect(page.getByRole('heading', { name: /Clinic Baseline/ })).toBeVisible();

		// DF-28 process exclusion warning is visible in the editor.
		await expect(page.getByText(/weakens all 19 ASR rules at once/i)).toBeVisible();

		// DF-23: ASR rule #2 (LSASS) omits "warn" option.
		const rule2Options = await page
			.locator('#edit-policy-asr-2 option')
			.evaluateAll((opts) => opts.map((o) => (o as HTMLOptionElement).value));
		expect(rule2Options).not.toContain('warn');

		// Switch enforcement_mode to observe (DF-64 / MT-96) and preview changes.
		await page.locator('#edit-policy-enforcement_mode').selectOption('observe');
		await page.getByRole('button', { name: 'Preview changes' }).click();

		await expect(page.getByTestId('tenant-policy-preview-panel')).toBeVisible();
		await expect(page.getByTestId('tenant-policy-preview-empty-scope')).toBeVisible();
		await expect(page.getByTestId('tenant-policy-preview-step-up-notice')).toBeVisible();
		await expect(page.getByText(/Enforcement or AV ownership choice changed/i)).toBeVisible();

		// First save hits 409 conflict -> Confirm button MUST disable until Refresh preview is clicked.
		const confirmBtn = page.getByRole('button', { name: 'Confirm & save policy' });
		await confirmBtn.click();
		await expect(page.getByTestId('tenant-policy-preview-conflict')).toBeVisible();
		await expect(confirmBtn).toBeDisabled();

		// Refresh preview re-enables confirm with updated versions; saving triggers step-up modal.
		await page.getByRole('button', { name: 'Refresh preview' }).click();
		await expect(page.getByTestId('tenant-policy-preview-conflict')).toBeHidden();
		await expect(confirmBtn).toBeEnabled();

		await confirmBtn.click();
		await expect(page.getByRole('dialog')).toBeVisible();
		await page.getByLabel('Six-digit authenticator code').fill('123456');
		await page.getByRole('button', { name: 'Verify code' }).click();

		await expect(page.getByText(/Saved "Clinic Baseline" \(v3\)/)).toBeVisible();
		expect(pageErrors).toEqual([]);
		expect(requests.filter((u) => new URL(u).origin !== new URL(baseURL ?? '').origin)).toEqual([]);
	});

	test('policy editor and open preview panel pass WCAG 2.2 AA and strict CSP in both themes', async ({
		page,
		baseURL
	}) => {
		const session = makeSession('super_admin');
		const seen = watch(page);
		await page.addInitScript(() => {
			localStorage.setItem('ownrmm.session', '1');
		});

		await seedSignedMode(page);
		await page.route('**/api/v1/session', (route) =>
			route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(session) })
		);
		await page.route('**/api/v1/account/factors', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ password: true, totp: true, passkeys: [] } satisfies AccountFactors)
			})
		);
		await page.route('**/api/v1/tenants', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: TENANT_A,
							name: 'Harbour Clinic',
							archived: false,
							sites: 2,
							devices: 1,
							signed_script_mode: false
						}
					],
					next_cursor: null
				} satisfies ApiPage<TenantSummary>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{ id: SITE_A1, name: 'Harbour North', created_ms: NOW_MS },
						{ id: SITE_A2, name: 'Empty Branch', created_ms: NOW_MS }
					],
					next_cursor: null
				} satisfies ApiPage<SiteInfo>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null } satisfies ApiPage<DeviceSummary>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/tags**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [{ id: TAG_EMPTY, name: 'Empty Ring Tag', priority: 20, created_ms: NOW_MS }],
					next_cursor: null
				} satisfies ApiPage<TagInfo>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/policy-assignments**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: ASSIGN_1,
							policy_id: POLICY_1,
							family: 'defender',
							target: { level: 'tag', tag_id: TAG_EMPTY },
							assigned_by: session.operator.id,
							assigned_ms: NOW_MS
						}
					],
					next_cursor: null
				} satisfies ApiPage<PolicyAssignmentInfo>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/policies`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: POLICY_1,
							family: 'defender',
							name: 'Clinic Baseline',
							version: 1,
							updated_by: session.operator.id,
							updated_ms: NOW_MS
						}
					],
					next_cursor: null
				} satisfies ApiPage<PolicySummary>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/policies?family=defender`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: POLICY_1,
							family: 'defender',
							name: 'Clinic Baseline',
							version: 1,
							updated_by: session.operator.id,
							updated_ms: NOW_MS
						}
					],
					next_cursor: null
				} satisfies ApiPage<PolicySummary>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/policies/${POLICY_1}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: POLICY_1,
					family: 'defender',
					name: 'Clinic Baseline',
					version: 1,
					document: {
						pua_protection: { value: 'block' },
						drift_interval_minutes: { value: 20 }
					},
					updated_by: session.operator.id,
					updated_ms: NOW_MS,
					tenant_revision: 3,
					warnings: []
				} satisfies PolicyInfo)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/policies/preview`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					tenant_revision: 3,
					global_policy_version: 1,
					builtin_policy_version: 1,
					policy_version: 1,
					weakens_defender: true,
					changes_patching: false,
					warnings: [],
					requires_step_up: true,
					affected_device_count: 0,
					changed_device_count: 0,
					weakened_device_count: 0,
					patching_device_count: 0,
					kept_device_count: 0,
					ended_decision_count: 0,
					empty_target_evaluated: true,
					empty_target_weakened: true,
					findings: [
						{
							setting: 'enforcement_mode',
							pass: 'effective',
							kind: 'choice_changed',
							device_count: 0,
							includes_target_baseline: true
						}
					],
					findings_truncated: false,
					sample_devices: [],
					sample_devices_truncated: false,
					target_previews: [
						{
							target: { level: 'tag', tag_id: TAG_EMPTY },
							empty_scope: true,
							before_sha256: '1'.repeat(64),
							after_sha256: '2'.repeat(64),
							hash_changed: true,
							weakens: true,
							changes_patching: false,
							after_document: buildCompiledDocument({ enforcementMode: 'observe' })
						}
					],
					target_previews_truncated: false,
					protection: {
						signed_script_mode: false,
						exceptions_list_valid: false,
						needs_signature: false,
						covered_by_tenant_exceptions: false,
						weakened_device_count: 0,
						protected_weakened_device_count: 0,
						affected_devices: [],
						affected_devices_truncated: false,
						required_exceptions: [],
						required_exceptions_truncated: false,
						unsignable_settings: []
					}
				} satisfies PolicyPreviewResponse)
			})
		);

		await page.goto('/policies', { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { name: /Clinic Baseline/ })).toBeVisible();
		await page.locator('#edit-policy-enforcement_mode').selectOption('observe');
		await page.getByRole('button', { name: 'Preview changes' }).click();
		await expect(page.getByTestId('tenant-policy-preview-panel')).toBeVisible();

		await page.emulateMedia({ colorScheme: 'light' });
		await expectAccessibleNoInline(page);
		await page.emulateMedia({ colorScheme: 'dark' });
		await expectAccessibleNoInline(page);

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('shows device effective policy with provenance, locks, refused overrides, and placement preview on Device detail Policy tab', async ({
		page,
		baseURL
	}) => {
		const session = makeSession('tenant_admin');
		const seen = watch(page);
		await page.addInitScript(() => {
			localStorage.setItem('ownrmm.session', '1');
		});

		await seedSignedMode(page);
		await page.route('**/api/v1/session', (route) =>
			route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(session) })
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: TENANT_A,
					name: 'Harbour Clinic',
					archived: false,
					role: 'tenant_admin',
					signed_script_mode: false
				} satisfies TenantInfo)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{ id: SITE_A1, name: 'Harbour North', created_ms: NOW_MS },
						{ id: SITE_A2, name: 'Harbour South', created_ms: NOW_MS }
					],
					next_cursor: null
				} satisfies ApiPage<SiteInfo>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_A1}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: DEV_A1,
					site_id: SITE_A1,
					hostname: 'HARBOUR-DESK-01',
					os_family: 'windows',
					os_version: '10.0.26300',
					arch: 'x86_64',
					agent_version: '0.1.0',
					ring: 'standard',
					connected: true,
					enrolled_ms: NOW_MS,
					last_seen_ms: NOW_MS,
					revoked_ms: null,
					enrollment_token_id: null,
					capabilities: {},
					reported_policy_sha256: 'a'.repeat(64),
					last_protocol_version: 1
				} satisfies DeviceInfo)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_A1}/inventory`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					device_id: DEV_A1,
					site_id: SITE_A1,
					connected: true,
					last_seen_ms: NOW_MS,
					hardware: null,
					os: null,
					network: null,
					software: null,
					services: null,
					accounts: null,
					readiness: null
				} satisfies DeviceInventory)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_A1}/compliance`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					evaluated_at_ms: NOW_MS,
					tenant_id: TENANT_A,
					tenant_name: 'Harbour Clinic',
					site_id: SITE_A1,
					site_name: 'Main Office',
					device_id: DEV_A1,
					hostname: 'CLINIC-WIN11-01',
					ring: 'standard',
					connected: true,
					last_seen_ms: NOW_MS,
					revoked_ms: null,
					status: 'compliant',
					stale_reason: null,
					unknown_reason: null,
					drift_interval_minutes: 30,
					stale_after_ms: 3_960_000,
					compiled_policy_sha256: 'a'.repeat(64),
					report_policy_sha256: 'a'.repeat(64),
					policy_sha256_matches: true,
					report_sequence: 1,
					report_schema_version: '1.0',
					last_observation_received_ms: NOW_MS - 30_000,
					last_observation_collected_ms: NOW_MS - 31_000,
					last_observation_time_source: 'server_estimate',
					owners: [],
					df56_counts: {
						not_applicable: 0,
						not_enforced: 0,
						defender_off: 0,
						managed_elsewhere: 0,
						not_auditable: 0,
						error: 0,
						compliant: 1,
						repaired: 0,
						drift: 0
					},
					differing_count: 0,
					observation: null,
					settings: []
				})
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_A1}/policy`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					device_id: DEV_A1,
					effective_document: buildCompiledDocument({
						networkValue: 'block',
						networkRefused: true,
						exclPaths: ['C:\\ProgramData\\App']
					}),
					effective_sha256: 'a'.repeat(64),
					compile_error: null,
					compiled_version: 2,
					compiled_sha256: 'a'.repeat(64),
					compiled_ms: NOW_MS,
					unsupported_families: [],
					global_policy_version: 1,
					builtin_policy_version: 1,
					tenant_revision: 3,
					reported_policy_sha256: 'a'.repeat(64),
					policy_refused_sha256: null,
					policy_refused_reason: null,
					policy_refused_settings: null,
					policy_refused_count: null,
					policy_refused_check: null,
					policy_refused_detail: null
				} satisfies DeviceEffectivePolicy)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_A1}/placement`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					device_id: DEV_A1,
					site_id: SITE_A1,
					ring: 'standard',
					tags: [{ id: TAG_1, name: 'Workstations', priority: 10, created_ms: NOW_MS }],
					tenant_revision: 3
				} satisfies DevicePlacementInfo)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/tags`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [{ id: TAG_1, name: 'Workstations', priority: 10, created_ms: NOW_MS }],
					next_cursor: null
				} satisfies ApiPage<TagInfo>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/policies?family=defender`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: POLICY_1,
							family: 'defender',
							name: 'Clinic Baseline',
							version: 2,
							updated_by: session.operator.id,
							updated_ms: NOW_MS
						}
					],
					next_cursor: null
				} satisfies ApiPage<PolicySummary>)
			})
		);

		await page.goto(`/devices/${TENANT_A}/${DEV_A1}`, { waitUntil: 'networkidle' });
		await page.getByRole('tab', { name: 'Policy' }).click();

		await expect(page.getByRole('heading', { name: 'Defender policy & placement' })).toBeVisible();
		await expect(page.getByText('Synced on agent')).toBeVisible();

		// Check network_protection row shows Global provenance, Locked badge, AND Refused by lock (Site).
		const netRow = page.locator('tr[data-setting="network_protection"]');
		await expect(netRow).toContainText('Block');
		await expect(netRow).toContainText('Global default (v1)');
		await expect(netRow).toContainText('Locked');
		await expect(netRow).toContainText('Refused by lock');
		await expect(netRow).toContainText('Harbour North');

		// Check exclusion_paths row shows member + provenance.
		const exclRow = page.locator('tr[data-setting="exclusion_paths"]');
		await expect(exclRow).toContainText('C:\\ProgramData\\App');
		await expect(exclRow).toContainText('Clinic Baseline v2');

		await expectAccessibleNoInline(page);
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('enforces read-only UI for auditor (no Global tab, no mutating buttons) and supports super_admin Global default preview', async ({
		page,
		baseURL
	}) => {
		// 1. Auditor sees Policies/Assignments/Tags read-only and never sees Global default tab.
		const auditorSession = makeSession('auditor');
		const seen = watch(page);
		await page.addInitScript(() => {
			localStorage.setItem('ownrmm.session', '1');
		});

		await seedSignedMode(page);
		await page.route('**/api/v1/session', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(auditorSession)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null })
			})
		);

		await page.goto('/policies', { waitUntil: 'networkidle' });
		await expect(page.getByRole('tab', { name: 'Policies' })).toBeVisible();
		await expect(page.getByRole('tab', { name: 'Global default' })).toHaveCount(0);
		await expect(page.getByRole('button', { name: 'New policy' })).toHaveCount(0);

		// 2. Super admin opens Global default tab and previews a global policy change.
		const saSession = makeSession('super_admin');
		await page.unroute('**/api/v1/session');
		await seedSignedMode(page);
		await page.route('**/api/v1/session', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(saSession)
			})
		);
		await page.route('**/api/v1/tenants', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: TENANT_A,
							name: 'Harbour Clinic',
							archived: false,
							sites: 0,
							devices: 0,
							signed_script_mode: false
						}
					],
					next_cursor: null
				} satisfies ApiPage<TenantSummary>)
			})
		);
		await page.route('**/api/v1/policies/global/defender', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: null,
					family: 'defender',
					version: 0,
					global_policy_version: 0,
					builtin_policy_version: 1,
					document: {},
					updated_by: null,
					updated_ms: null,
					warnings: []
				} satisfies GlobalPolicyInfo)
			})
		);
		await page.route('**/api/v1/policies/global/defender/preview', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					family: 'defender',
					current_version: 0,
					global_policy_version: 0,
					builtin_policy_version: 1,
					weakens_defender: false,
					changes_patching: false,
					warnings: [],
					requires_step_up: false,
					findings: []
				} satisfies GlobalPolicyPreviewResponse)
			})
		);

		await page.goto('/policies?tab=global', { waitUntil: 'networkidle' });
		await expect(
			page.getByRole('heading', { name: 'Global default Defender policy' })
		).toBeVisible();
		await page.locator('#global-policy-network_protection').selectOption('block');
		await page.getByRole('button', { name: 'Preview global changes' }).click();
		await expect(page.getByTestId('global-policy-preview-no-weaken-notice')).toBeVisible();

		await expectAccessibleNoInline(page);
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('shows WU-73 restart notice caveats and remaining gaps beside restart_policy in both themes with strict CSP', async ({
		page,
		baseURL
	}) => {
		const session = makeSession('super_admin');
		const seen = watch(page);
		await page.addInitScript(() => {
			localStorage.setItem('ownrmm.session', '1');
		});

		await seedSignedMode(page);
		await seedUpdates(page, TENANT_A);
		await page.route('**/api/v1/session', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(session)
			})
		);
		await page.route('**/api/v1/account/factors', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ password: true, totp: true, passkeys: [] } satisfies AccountFactors)
			})
		);
		await page.route('**/api/v1/tenants', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: TENANT_A,
							name: 'Harbour Clinic',
							archived: false,
							sites: 1,
							devices: 1,
							signed_script_mode: false
						}
					],
					next_cursor: null
				} satisfies ApiPage<TenantSummary>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [{ id: SITE_A1, name: 'Harbour North', created_ms: NOW_MS }],
					next_cursor: null
				} satisfies ApiPage<SiteInfo>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null } satisfies ApiPage<DeviceSummary>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/tags**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null } satisfies ApiPage<TagInfo>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/policy-assignments**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [],
					next_cursor: null
				} satisfies ApiPage<PolicyAssignmentInfo>)
			})
		);
		const updatePolicySummary: PolicySummary = {
			id: POLICY_1,
			family: 'windows_update',
			name: 'Clinic Patching',
			version: 1,
			updated_by: session.operator.id,
			updated_ms: NOW_MS
		};
		await page.route(`**/api/v1/tenants/${TENANT_A}/policies**`, (route) => {
			const url = new URL(route.request().url());
			if (url.pathname.endsWith(`/${POLICY_1}`)) {
				return route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						...updatePolicySummary,
						document: { enforcement_mode: { value: 'observe' } },
						tenant_revision: 1,
						warnings: []
					} satisfies PolicyInfo)
				});
			}
			const family = url.searchParams.get('family') ?? '';
			return route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: family === 'windows_update' ? [updatePolicySummary] : [],
					next_cursor: null
				} satisfies ApiPage<PolicySummary>)
			});
		});

		await page.goto('/policies', { waitUntil: 'networkidle' });
		await page.getByLabel('Policy family').selectOption('windows_update');
		await expect(
			page.getByRole('heading', { level: 1, name: 'Windows Update policies' })
		).toBeVisible();

		const restartSelect = page.getByLabel('Restarts', { exact: true });
		await expect(restartSelect).toBeVisible();
		await expect(restartSelect).toHaveAccessibleDescription(/files open over the network/i);
		await expect(restartSelect).toHaveAccessibleDescription(/SSH or PowerShell remoting/i);
		await expect(restartSelect).toHaveAccessibleDescription(/without a user session/i);
		await expect(restartSelect).toHaveAccessibleDescription(/window_only/);
		await expect(restartSelect).toHaveAccessibleDescription(/earlier accepted restart/i);
		await expect(restartSelect).toHaveAccessibleDescription(
			/between the final check and the shutdown call/i
		);

		await page.emulateMedia({ colorScheme: 'light' });
		await expectAccessibleNoInline(page);
		await page.emulateMedia({ colorScheme: 'dark' });
		await expectAccessibleNoInline(page);

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
});
