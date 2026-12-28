import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import type {
	AccountFactors,
	CreatedSigningRequest,
	DeviceEffectivePolicy,
	DeviceInfo,
	DeviceInventory,
	DevicePlacementInfo,
	DeviceSignedModeInfo,
	DeviceSummary,
	DeviceUninstallRequestResponse,
	Exception,
	Page as ApiPage,
	PolicyAssignmentInfo,
	PolicyInfo,
	PolicyPreviewResponse,
	PolicyStatementResponse,
	PolicySummary,
	PolicyUpdateResponse,
	PreparePolicyStatementRequest,
	PrepareProtectionExceptionsRequest,
	ProtectionExceptionsResponse,
	SessionInfo,
	SigningKeyListInfo,
	SigningRequestState,
	SiteInfo,
	TenantInfo,
	TenantProtectionStatus,
	TenantSignedModeInfo,
	TenantSigningInfo
} from '../src/lib/api/types.ts';
import { seedSignedMode } from './lib/signed-mode.ts';
import { seedUpdates } from './lib/updates-mock.ts';
import { watch, WCAG_TAGS } from './lib/watch.ts';

// Deterministic mocked browser tests for P4.7 Part 2:
// - Policy editor strengthening (no signing prompt) vs weakening (affected PCs, settings, sign flow + step-up)
// - Update decisions weakening (hold) vs strengthening (approve) in signed-script mode
// - Tenant protection-floor panel (/policies?tab=protection): active list, removed signer key alert (PF-13),
//   30-day expiry warning (PF-13, Q-155), shorter-list offer (PF-17), refusing/awaiting/raised PCs, per-PC signing (PF-14)
// - Device page PF-22 badge ("Protected against weakening" only when enforces_protection), /scripts PF-22 count & alert,
//   device Policy tab below_floor per-PC signing, signed agent removal (PF-23, MT-288)
// - Plain-text untrusted rendering (zero XSS) and axe-core WCAG 2.2 AA in light & dark themes.

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const SITE_A1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1';
const POLICY_1 = '22222222-2222-4222-8222-222222222221';
const ASSIGN_1 = '33333333-3333-4333-8333-333333333331';
const DEV_PROTECTED = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd1';
const DEV_NOT_ENFORCING = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd2';
const DEV_AWAITING = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd3';
const REQ_EX = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee1';
const REQ_PC = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee2';
const REQ_RM = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee3';
const OP_ADMIN = '00000000-0000-4000-8000-000000000001';
const SHA_BEFORE = '1'.repeat(64);
const SHA_AFTER = '2'.repeat(64);
const SHA_REFUSED = '3'.repeat(64);
const SHA_AWAITING = '4'.repeat(64);

const NOW_MS = Date.now();
const DAY_MS = 24 * 60 * 60 * 1000;
const XSS_HOST = 'CLINIC-PC-<script>window.__xss=1</script>';
const XSS_EXCLUSION = 'C:\\Legacy\\<img src=x onerror="window.__xss=1">';

function makeSession(role: 'super_admin' | 'tenant_admin' = 'tenant_admin'): SessionInfo {
	return {
		operator: {
			id: OP_ADMIN,
			email: `${role}@example.test`,
			display_name: 'Ada Operator',
			is_super_admin: role === 'super_admin'
		},
		tenants: [{ tenant_id: TENANT_A, name: 'Harbour Clinic', role }],
		expires_ms: NOW_MS + 12 * 60 * 60 * 1000,
		step_up_until_ms: null
	};
}

function makeCompiledDoc(
	overrides: { realtime?: string; pua?: string } = {}
): Record<string, unknown> {
	const builtin = { level: 'builtin', policy_id: null, policy_version: 1, tag_id: null };
	const tenantSrc = { level: 'tenant', policy_id: POLICY_1, policy_version: 2, tag_id: null };
	return {
		format_version: 1,
		device_id: DEV_PROTECTED,
		tenant_id: TENANT_A,
		compiled_at_ms: NOW_MS,
		sources: [{ family: 'defender', ...tenantSrc }],
		families: {
			defender: {
				schema_version: '1.0',
				settings: {
					realtime_protection: {
						value: overrides.realtime ?? 'on',
						source: overrides.realtime ? tenantSrc : builtin
					},
					behavior_monitoring: { value: 'on', source: builtin },
					ioav_protection: { value: 'on', source: builtin },
					script_scanning: { value: 'on', source: builtin },
					network_protection: { value: 'audit', source: builtin },
					pua_protection: {
						value: overrides.pua ?? 'audit',
						source: overrides.pua ? tenantSrc : builtin
					},
					cloud_protection: { value: 'on', source: builtin },
					block_at_first_sight: { value: 'on', source: builtin },
					sample_submission: { value: 'safe', source: builtin },
					cloud_block_level: { value: 'high', source: builtin },
					cloud_extended_timeout_s: { value: 50, source: builtin },
					remove_unlisted_exclusions: { value: 'off', source: builtin },
					server_primary_antivirus: { value: 'undeclared', source: builtin },
					enforcement_mode: { value: 'enforce', source: builtin },
					expect_tamper_protection: { value: 'on', source: builtin },
					signature_max_age_hours: { value: 48, source: builtin },
					drift_interval_minutes: { value: 30, source: builtin },
					asr_rules: {},
					exclusion_paths: { members: [{ value: XSS_EXCLUSION, sources: [tenantSrc] }] },
					exclusion_extensions: { members: [] },
					exclusion_processes: { members: [] },
					exclusion_ip_addresses: { members: [] },
					asr_exclusions: { members: [] },
					asr_rule_exclusions: {}
				}
			}
		}
	};
}

async function seedSignedIn(page: Page, session: SessionInfo) {
	await page.addInitScript(() => {
		localStorage.setItem('ownrmm.session', '1');
	});
	await seedSignedMode(page);
	await page.route('**/api/v1/session', async (route) => {
		if (route.request().method() === 'GET') {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(session)
			});
			return;
		}
		await route.fallback();
	});
	await page.route('**/api/v1/account/factors', (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				password: true,
				totp: true,
				passkeys: []
			} satisfies AccountFactors)
		})
	);
	await page.route('**/api/v1/session/step-up', (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				...session,
				step_up_until_ms: Date.now() + 5 * 60 * 1000
			} satisfies SessionInfo)
		})
	);
}

async function expectAccessibleBothThemes(page: Page, label: string) {
	for (const scheme of ['light', 'dark'] as const) {
		await page.emulateMedia({ colorScheme: scheme });
		const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
		expect(
			results.violations,
			`WCAG 2.2 AA violations (${label}, ${scheme}):\n${JSON.stringify(results.violations, null, 2)}`
		).toEqual([]);
		expect(results.passes.some((rule) => rule.id === 'color-contrast')).toBe(true);
	}
	await page.emulateMedia({ colorScheme: 'light' });
}

test.describe('P4.7 protection floor console flows (mocked)', () => {
	test('policy editor strengthening needs no signature, weakening requires signing with step-up and auto-refreshes preview', async ({
		page
	}) => {
		const session = makeSession('tenant_admin');
		await seedSignedIn(page, session);
		const seen = watch(page);

		const tenant: TenantInfo = {
			id: TENANT_A,
			name: 'Harbour Clinic',
			archived: false,
			role: 'tenant_admin',
			signed_script_mode: true
		};
		const policySummary: PolicySummary = {
			id: POLICY_1,
			family: 'defender',
			name: 'Clinic Baseline',
			version: 2,
			updated_by: OP_ADMIN,
			updated_ms: NOW_MS - DAY_MS
		};
		let policyDoc: Record<string, unknown> = { pua_protection: { value: 'audit' } };
		let policyVersion = 2;
		let exceptionsSigned = false;
		let steppedUp = false;
		let preparedBody: PrepareProtectionExceptionsRequest | null = null;
		let signingState: SigningRequestState = 'waiting';
		let pollCount = 0;

		const existingLiveItem: Exception = {
			family: 'defender',
			setting: 'exclusion_paths',
			value: 'C:\\ExistingKeep'
		};

		await page.route(`**/api/v1/tenants/${TENANT_A}`, (route) =>
			route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(tenant) })
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [{ id: SITE_A1, name: 'Main Clinic', created_ms: NOW_MS - 20 * DAY_MS }],
					next_cursor: null
				} satisfies ApiPage<SiteInfo>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/tags`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null })
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: DEV_PROTECTED,
							site_id: SITE_A1,
							hostname: XSS_HOST,
							os_family: 'windows',
							os_version: '11 24H2',
							arch: 'x86_64',
							agent_version: '0.2.0',
							ring: 'standard',
							connected: true,
							enrolled_ms: NOW_MS - 10 * DAY_MS,
							last_seen_ms: NOW_MS,
							revoked_ms: null
						}
					],
					next_cursor: null
				} satisfies ApiPage<DeviceSummary>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/policies?family=defender`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [{ ...policySummary, version: policyVersion }],
					next_cursor: null
				} satisfies ApiPage<PolicySummary>)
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
							target: { level: 'tenant' },
							assigned_by: OP_ADMIN,
							assigned_ms: NOW_MS - 5 * DAY_MS
						}
					],
					next_cursor: null
				} satisfies ApiPage<PolicyAssignmentInfo>)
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
						version: policyVersion,
						document: policyDoc,
						tenant_revision: 5,
						updated_by: OP_ADMIN,
						updated_ms: NOW_MS - DAY_MS,
						warnings: []
					} satisfies PolicyInfo)
				});
				return;
			}
			const body = route.request().postDataJSON() as {
				name: string;
				document: Record<string, unknown>;
			};
			policyDoc = body.document;
			policyVersion += 1;
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					policy: {
						id: POLICY_1,
						family: 'defender',
						name: body.name,
						version: policyVersion,
						document: policyDoc,
						tenant_revision: 6,
						updated_by: OP_ADMIN,
						updated_ms: NOW_MS,
						warnings: []
					},
					compiled_devices: 1,
					changed_devices: 1,
					kept_devices: 0,
					weakened: false,
					changes_patching: false,
					warnings: []
				} satisfies PolicyUpdateResponse)
			});
		});
		await page.route(`**/api/v1/tenants/${TENANT_A}/protection-exceptions`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					signed_script_mode: true,
					active_device_count: 2,
					protection_enforced_count: 1,
					exceptions_list: {
						signed_ms: NOW_MS - 5 * DAY_MS,
						expires_ms: NOW_MS + 360 * DAY_MS,
						key_id: 'aaaaaaaaaaaaaaaa',
						signer: 'Ada',
						signer_key_active: true,
						expired: false,
						expiring_soon: false,
						items: [{ item: existingLiveItem, needed: true, expired: false }],
						unneeded_count: 0,
						envelope: '{}'
					},
					refusing_devices: [],
					refusing_device_count: 0,
					raised_devices: [],
					raised_device_count: 0,
					awaiting_signature_devices: [],
					awaiting_signature_device_count: 0
				} satisfies TenantProtectionStatus)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/policies/preview`, async (route) => {
			const req = route.request().postDataJSON() as {
				kind: string;
				document?: Record<string, { value?: string }>;
			};
			const realtime = req.document?.realtime_protection?.value;
			const weakening = realtime === 'off';
			const resp: PolicyPreviewResponse = {
				tenant_revision: 5,
				global_policy_version: 1,
				builtin_policy_version: 1,
				policy_version: policyVersion,
				weakens_defender: weakening,
				changes_patching: false,
				requires_step_up: weakening,
				affected_device_count: 2,
				changed_device_count: 2,
				weakened_device_count: weakening ? 2 : 0,
				patching_device_count: 0,
				kept_device_count: 0,
				ended_decision_count: 0,
				warnings: [],
				empty_target_evaluated: false,
				empty_target_weakened: false,
				findings: weakening
					? [
							{
								setting: 'realtime_protection',
								kind: 'value_weakened',
								pass: 'effective',
								device_count: 2,
								includes_target_baseline: false
							}
						]
					: [],
				findings_truncated: false,
				sample_devices: [
					{
						device_id: DEV_PROTECTED,
						before_sha256: SHA_BEFORE,
						after_sha256: SHA_AFTER,
						hash_changed: true,
						weakens: weakening,
						changes_patching: false,
						after_document: makeCompiledDoc({
							realtime: weakening ? 'off' : 'on',
							pua: req.document?.pua_protection?.value ?? 'audit'
						})
					}
				],
				sample_devices_truncated: false,
				target_previews: [],
				target_previews_truncated: false,
				protection: !weakening
					? {
							signed_script_mode: true,
							exceptions_list_valid: true,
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
					: exceptionsSigned
						? {
								signed_script_mode: true,
								exceptions_list_valid: true,
								needs_signature: false,
								covered_by_tenant_exceptions: true,
								weakened_device_count: 0,
								protected_weakened_device_count: 0,
								affected_devices: [],
								affected_devices_truncated: false,
								required_exceptions: [],
								required_exceptions_truncated: false,
								unsignable_settings: []
							}
						: {
								signed_script_mode: true,
								exceptions_list_valid: true,
								needs_signature: true,
								covered_by_tenant_exceptions: false,
								weakened_device_count: 2,
								protected_weakened_device_count: 1,
								affected_devices: [
									{
										device_id: DEV_PROTECTED,
										hostname: XSS_HOST,
										enforces_protection: true,
										weakened_settings: ['defender.realtime_protection'],
										weakened_count: 1
									},
									{
										device_id: DEV_NOT_ENFORCING,
										hostname: 'LEGACY-PC-2',
										enforces_protection: false,
										weakened_settings: ['defender.realtime_protection'],
										weakened_count: 1
									}
								],
								affected_devices_truncated: false,
								required_exceptions: [
									{
										family: 'defender',
										setting: 'realtime_protection',
										value: 'off'
									}
								],
								required_exceptions_truncated: false,
								unsignable_settings: []
							}
			};
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(resp)
			});
		});
		await page.route(
			`**/api/v1/tenants/${TENANT_A}/protection-exceptions/signing-requests`,
			async (route) => {
				preparedBody = route.request().postDataJSON() as PrepareProtectionExceptionsRequest;
				signingState = 'waiting';
				pollCount = 0;
				await route.fulfill({
					status: 201,
					contentType: 'application/json',
					body: JSON.stringify({
						id: REQ_EX,
						code: 'K7QF-2MXD',
						ends_ms: NOW_MS + 30 * 60_000,
						devices: 0
					} satisfies CreatedSigningRequest)
				});
			}
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/signing-requests/${REQ_EX}`, (route) => {
			pollCount += 1;
			if (pollCount >= 2) signingState = 'signed';
			return route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: REQ_EX,
					state: signingState,
					ends_ms: NOW_MS + 30 * 60_000,
					devices: 0
				})
			});
		});
		await page.route(
			`**/api/v1/tenants/${TENANT_A}/protection-exceptions/signing-requests/${REQ_EX}/apply`,
			async (route) => {
				if (!steppedUp) {
					steppedUp = true;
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
				exceptionsSigned = true;
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						signed_ms: NOW_MS,
						expires_ms: NOW_MS + 365 * DAY_MS,
						key_id: 'aaaaaaaaaaaaaaaa',
						exception_count: preparedBody?.exceptions.length ?? 2
					} satisfies ProtectionExceptionsResponse)
				});
			}
		);

		await page.goto('/policies', { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { name: /Clinic Baseline/ })).toBeVisible();

		// 1. Strengthening change: PUA audit -> block requires NO protection signature.
		await page.locator('#edit-policy-pua_protection').selectOption('block');
		await page.getByRole('button', { name: 'Preview changes' }).click();
		await expect(page.getByTestId('tenant-policy-preview-protection-none')).toContainText(
			'No protection signature required'
		);
		const confirmBtn = page.getByRole('button', { name: 'Confirm & save policy' });
		await expect(confirmBtn).toBeEnabled();
		await confirmBtn.click();
		await expect(page.getByText(/Saved "Clinic Baseline" \(v3\)/)).toBeVisible();

		// 2. Weakening change: Real-time protection -> off requires signature before saving.
		await page.locator('#edit-policy-realtime_protection').selectOption('off');
		await page.getByRole('button', { name: 'Preview changes' }).click();
		await expect(page.getByTestId('tenant-policy-preview-protection-required')).toContainText(
			'2 PCs would weaken below the protection floor (1 currently protected against weakening)'
		);
		await expect(page.getByTestId('tenant-policy-preview-protection-devices')).toContainText(
			XSS_HOST
		);
		await expect(page.getByTestId('tenant-policy-preview-protection-devices')).toContainText(
			'Protected against weakening'
		);
		await expect(page.getByTestId('tenant-policy-preview-protection-devices')).toContainText(
			'Not yet enforcing'
		);
		await expect(page.getByTestId('tenant-policy-preview-protection-exceptions')).toContainText(
			'defender.realtime_protection'
		);
		await expect(confirmBtn).toBeDisabled();

		// WCAG 2.2 AA in light & dark themes on the weakening preview.
		await expectAccessibleBothThemes(page, 'policy weakening preview');

		// 3. Sign tenant exceptions inline -> merges existing live item + required item, verifies SI-45
		// (shows CLI command and code with no copy button), triggers step-up on apply, refreshes preview!
		await page.getByTestId('tenant-policy-preview-sign-exceptions-btn').click();
		const signPanel = page.getByTestId('sign-protection_exceptions');
		await expect(signPanel).toBeVisible();
		await expect(signPanel.getByTestId('signing-command')).toHaveText(
			'ownrmm-cli signing exceptions'
		);
		await expect(signPanel.getByTestId('signing-code')).toHaveText('K7QF-2MXD');
		await expect(signPanel.getByRole('button', { name: /copy/i })).toHaveCount(0);
		expect(preparedBody).toEqual({
			exceptions: [
				existingLiveItem,
				{ family: 'defender', setting: 'realtime_protection', value: 'off' }
			]
		});

		// Step-up dialog opens automatically once poll transitions to signed and apply returns 403.
		const dialog = page.getByRole('dialog');
		await expect(dialog).toBeVisible({ timeout: 10_000 });
		await dialog.getByLabel('Six-digit authenticator code').fill('123456');
		await dialog.getByRole('button', { name: 'Verify code' }).click();
		await expect(dialog).toBeHidden();

		// Preview automatically refreshes to covered_by_tenant_exceptions and enables Confirm & save!
		await expect(page.getByTestId('tenant-policy-preview-protection-covered')).toBeVisible();
		await expect(confirmBtn).toBeEnabled();
		await confirmBtn.click();
		await expect(page.getByText(/Saved "Clinic Baseline" \(v4\)/)).toBeVisible();
		expect(
			await page.evaluate(() => (window as unknown as { __xss?: unknown }).__xss)
		).toBeUndefined();
		expect(seen.errors.filter((error) => !error.includes('403'))).toEqual([]);
	});

	test('update decisions hold requires protection signature while approve requires none (MT-287)', async ({
		page
	}) => {
		const session = makeSession('tenant_admin');
		await seedSignedIn(page, session);
		const seen = watch(page);

		await page.route(`**/api/v1/tenants/${TENANT_A}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: TENANT_A,
					name: 'Harbour Clinic',
					archived: false,
					role: 'tenant_admin',
					signed_script_mode: true
				} satisfies TenantInfo)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null })
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/tags`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null })
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null })
			})
		);

		const updatesMock = await seedUpdates(page, TENANT_A);
		let signedExceptions = false;
		let signingPolls = 0;

		const originalPreviewUrl = `**/api/v1/tenants/${TENANT_A}/update-decisions/preview`;
		await page.route(originalPreviewUrl, async (route) => {
			const req = route.request().postDataJSON() as {
				kind: string;
				decision?: string;
				key?: string;
			};
			const isHold = req.decision === 'hold';
			updatesMock.override = {
				protection: !isHold
					? {
							signed_script_mode: true,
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
					: signedExceptions
						? {
								signed_script_mode: true,
								exceptions_list_valid: true,
								needs_signature: false,
								covered_by_tenant_exceptions: true,
								weakened_device_count: 0,
								protected_weakened_device_count: 0,
								affected_devices: [],
								affected_devices_truncated: false,
								required_exceptions: [],
								required_exceptions_truncated: false,
								unsignable_settings: []
							}
						: {
								signed_script_mode: true,
								exceptions_list_valid: false,
								needs_signature: true,
								covered_by_tenant_exceptions: false,
								weakened_device_count: 1,
								protected_weakened_device_count: 1,
								affected_devices: [
									{
										device_id: DEV_PROTECTED,
										hostname: 'RECEPTION-1',
										enforces_protection: true,
										weakened_settings: ['windows_update.held_updates'],
										weakened_count: 1
									}
								],
								affected_devices_truncated: false,
								required_exceptions: [
									{
										family: 'windows_update',
										setting: 'held_updates',
										value: req.key ?? 'kb:5031234'
									}
								],
								required_exceptions_truncated: false,
								unsignable_settings: []
							}
			};
			await route.fallback();
		});
		await page.route(
			`**/api/v1/tenants/${TENANT_A}/protection-exceptions/signing-requests`,
			(route) =>
				route.fulfill({
					status: 201,
					contentType: 'application/json',
					body: JSON.stringify({
						id: REQ_EX,
						code: 'H0LD-99AA',
						ends_ms: NOW_MS + 30 * 60_000,
						devices: 0
					} satisfies CreatedSigningRequest)
				})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/signing-requests/${REQ_EX}`, (route) => {
			signingPolls += 1;
			return route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: REQ_EX,
					state: signingPolls >= 1 ? 'signed' : 'waiting',
					ends_ms: NOW_MS + 30 * 60_000,
					devices: 0
				})
			});
		});
		await page.route(
			`**/api/v1/tenants/${TENANT_A}/protection-exceptions/signing-requests/${REQ_EX}/apply`,
			(route) => {
				signedExceptions = true;
				return route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						signed_ms: NOW_MS,
						expires_ms: NOW_MS + 365 * DAY_MS,
						key_id: 'aaaaaaaaaaaaaaaa',
						exception_count: 1
					} satisfies ProtectionExceptionsResponse)
				});
			}
		);

		await page.goto('/updates', { waitUntil: 'networkidle' });
		await page.getByRole('button', { name: 'Decide' }).first().click();

		// 1. Approve needs no protection signature.
		await page.getByRole('button', { name: 'Preview' }).click();
		await expect(page.getByTestId('update-decision-protection-none')).toBeVisible();
		await expect(page.getByRole('button', { name: 'Approve it' })).toBeEnabled();

		// 2. Hold requires protection signature until signed.
		await page.getByRole('radio', { name: 'Hold' }).check();
		await page.getByRole('button', { name: 'Preview' }).click();
		await expect(page.getByTestId('update-decision-protection-required')).toBeVisible();
		await expect(page.getByTestId('update-decision-protection-exceptions')).toContainText(
			'windows_update.held_updates'
		);
		await expect(page.getByRole('button', { name: 'Hold it' })).toBeDisabled();

		await page.getByTestId('update-decision-sign-exceptions-btn').click();
		await expect(page.getByTestId('update-decision-protection-covered')).toBeVisible({
			timeout: 10_000
		});
		await expect(page.getByRole('button', { name: 'Hold it' })).toBeEnabled();
		await page.getByLabel('Reason').fill('Known printer issue');
		await page.getByRole('button', { name: 'Hold it' }).click();
		await expect(page.getByText(/On hold:/)).toBeVisible();
		expect(seen.errors).toEqual([]);
	});

	test('protection floor panel shows removed-key alert, 30-day expiry warning, shorter-list offer (PF-17), refusing/awaiting/raised PCs, and per-PC signing (PF-14)', async ({
		page
	}) => {
		const session = makeSession('tenant_admin');
		await seedSignedIn(page, session);
		const seen = watch(page);

		const neededItem: Exception = {
			family: 'defender',
			setting: 'exclusion_paths',
			value: XSS_EXCLUSION
		};
		const unneededItem: Exception = {
			family: 'defender',
			setting: 'pua_protection',
			value: 'off'
		};

		let status: TenantProtectionStatus = {
			signed_script_mode: true,
			active_device_count: 4,
			protection_enforced_count: 3,
			exceptions_list: {
				signed_ms: NOW_MS - 350 * DAY_MS,
				expires_ms: NOW_MS + 15 * DAY_MS,
				key_id: 'deadbeef00112233',
				signer: null,
				signer_key_active: false,
				expired: false,
				expiring_soon: true,
				items: [
					{ item: neededItem, needed: true, expired: false },
					{ item: unneededItem, needed: false, expired: false }
				],
				unneeded_count: 1,
				envelope: '{}'
			},
			refusing_devices: [
				{
					device_id: DEV_PROTECTED,
					hostname: XSS_HOST,
					policy_sha256: SHA_REFUSED,
					refused_policy_sha256: SHA_REFUSED,
					enforces_protection: true,
					refused_settings: ['defender.realtime_protection'],
					refused_count: 1,
					refused_check: null,
					refused_detail: null,
					has_matching_statement: false
				}
			],
			refusing_device_count: 1,
			raised_devices: [
				{
					device_id: DEV_NOT_ENFORCING,
					hostname: 'RAISED-PC-1',
					policy_raised_settings: ['defender.network_protection'],
					patch_raised_settings: ['windows_update.update_plan']
				}
			],
			raised_device_count: 1,
			awaiting_signature_devices: [
				{
					device_id: DEV_AWAITING,
					hostname: 'NEW-PC-3',
					policy_sha256: SHA_AWAITING,
					enforces_protection: true,
					missing_settings: ['defender.realtime_protection'],
					missing_count: 1
				}
			],
			awaiting_signature_device_count: 1
		};

		let lastPreparedExceptions: PrepareProtectionExceptionsRequest | null = null;
		let lastPreparedPc: PreparePolicyStatementRequest | null = null;

		await page.route(`**/api/v1/tenants/${TENANT_A}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: TENANT_A,
					name: 'Harbour Clinic',
					archived: false,
					role: 'tenant_admin',
					signed_script_mode: true
				} satisfies TenantInfo)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/policies**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null })
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/policy-assignments**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null })
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/tags`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null })
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null })
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null })
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/protection-exceptions`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(status)
			})
		);
		await page.route(
			`**/api/v1/tenants/${TENANT_A}/protection-exceptions/signing-requests`,
			async (route) => {
				lastPreparedExceptions = route
					.request()
					.postDataJSON() as PrepareProtectionExceptionsRequest;
				await route.fulfill({
					status: 201,
					contentType: 'application/json',
					body: JSON.stringify({
						id: REQ_EX,
						code: 'SHRT-1111',
						ends_ms: NOW_MS + 30 * 60_000,
						devices: 0
					} satisfies CreatedSigningRequest)
				});
			}
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/signing-requests/${REQ_EX}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: REQ_EX,
					state: 'signed',
					ends_ms: NOW_MS + 30 * 60_000,
					devices: 0
				})
			})
		);
		await page.route(
			`**/api/v1/tenants/${TENANT_A}/protection-exceptions/signing-requests/${REQ_EX}/apply`,
			(route) => {
				status = {
					...status,
					exceptions_list: {
						signed_ms: NOW_MS,
						expires_ms: NOW_MS + 365 * DAY_MS,
						key_id: 'aaaaaaaaaaaaaaaa',
						signer: 'Ada',
						signer_key_active: true,
						expired: false,
						expiring_soon: false,
						items: [{ item: neededItem, needed: true, expired: false }],
						unneeded_count: 0,
						envelope: '{}'
					}
				};
				return route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						signed_ms: NOW_MS,
						expires_ms: NOW_MS + 365 * DAY_MS,
						key_id: 'aaaaaaaaaaaaaaaa',
						exception_count: 1
					} satisfies ProtectionExceptionsResponse)
				});
			}
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_PROTECTED}/policy`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					device_id: DEV_PROTECTED,
					effective_document: makeCompiledDoc({ realtime: 'off' }),
					effective_sha256: SHA_REFUSED,
					compile_error: null,
					compiled_version: 4,
					compiled_sha256: SHA_REFUSED,
					compiled_ms: NOW_MS,
					unsupported_families: [],
					global_policy_version: 1,
					builtin_policy_version: 1,
					tenant_revision: 5,
					reported_policy_sha256: SHA_BEFORE,
					policy_refused_reason: 'below_floor',
					policy_refused_sha256: SHA_REFUSED,
					policy_refused_settings: ['defender.realtime_protection'],
					policy_refused_count: 1,
					policy_refused_check: null,
					policy_refused_detail: null
				} satisfies DeviceEffectivePolicy)
			})
		);
		await page.route(
			`**/api/v1/tenants/${TENANT_A}/devices/${DEV_PROTECTED}/policy-statement/signing-requests`,
			async (route) => {
				lastPreparedPc = route.request().postDataJSON() as PreparePolicyStatementRequest;
				await route.fulfill({
					status: 201,
					contentType: 'application/json',
					body: JSON.stringify({
						id: REQ_PC,
						code: 'PCEX-2222',
						ends_ms: NOW_MS + 30 * 60_000,
						devices: 1
					} satisfies CreatedSigningRequest)
				});
			}
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/signing-requests/${REQ_PC}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: REQ_PC,
					state: 'signed',
					ends_ms: NOW_MS + 30 * 60_000,
					devices: 1
				})
			})
		);
		await page.route(
			`**/api/v1/tenants/${TENANT_A}/devices/${DEV_PROTECTED}/policy-statement/signing-requests/${REQ_PC}/apply`,
			(route) => {
				status = {
					...status,
					refusing_devices: status.refusing_devices.map((d) => ({
						...d,
						has_matching_statement: true
					}))
				};
				return route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						statement_id: 'stmt-1',
						key_id: 'aaaaaaaaaaaaaaaa',
						policy_sha256: SHA_REFUSED,
						signed_ms: NOW_MS,
						expires_ms: NOW_MS + 7 * DAY_MS,
						exception_count: 1
					} satisfies PolicyStatementResponse)
				});
			}
		);

		await page.goto('/policies?tab=protection', { waitUntil: 'networkidle' });
		const panel = page.getByTestId('protection-floor-panel');
		await expect(panel).toBeVisible();
		await expect(panel.getByTestId('protection-enforced-summary')).toContainText(
			'3 of 4 active PCs'
		);

		// All three lifecycle warnings present with role="alert".
		await expect(panel.getByTestId('protection-warning-signer_removed')).toContainText(
			'deadbeef00112233'
		);
		await expect(panel.getByTestId('protection-warning-expiring_soon')).toContainText('15 days');
		await expect(panel.getByTestId('protection-warning-unneeded_items')).toContainText(
			'1 exception is no longer needed'
		);

		// Untrusted exclusion & hostname rendered as plain text.
		await expect(panel.getByTestId('protection-exceptions-table')).toContainText(XSS_EXCLUSION);
		await expect(panel.getByTestId('protection-refusing-table')).toContainText(XSS_HOST);
		await expect(panel.getByTestId('protection-awaiting-table')).toContainText('NEW-PC-3');
		await expect(panel.getByTestId('protection-raised-table')).toContainText('RAISED-PC-1');

		// WCAG 2.2 AA in light & dark themes.
		await expectAccessibleBothThemes(page, 'protection floor panel');

		// 1. Click "Sign shorter list (remove 1)" (PF-17) -> prepares only the needed item.
		await panel.getByTestId('protection-shorten-btn').click();
		await expect(panel.getByTestId('protection-action-notice')).toContainText(
			'Shorter protection exceptions list stored',
			{ timeout: 10_000 }
		);
		expect(lastPreparedExceptions).toEqual({ exceptions: [neededItem] });
		await expect(panel.getByTestId('protection-warning-signer_removed')).toHaveCount(0);
		await expect(panel.getByTestId('protection-warning-expiring_soon')).toHaveCount(0);
		await expect(panel.getByTestId('protection-warning-unneeded_items')).toHaveCount(0);

		// 2. Per-PC exception signing from refusing devices table (PF-14, MT-288).
		await panel.getByTestId(`sign-pc-refusing-${DEV_PROTECTED}`).click();
		const pcSigner = panel.getByTestId('pc-exception-signer');
		await expect(pcSigner).toBeVisible();
		await expect(pcSigner).toContainText(SHA_REFUSED);
		await pcSigner.getByTestId('prepare-pc-exception-btn').click();
		await expect(panel.getByTestId('protection-action-notice')).toContainText(
			'Attached signed per-PC exception statement',
			{ timeout: 10_000 }
		);
		expect(lastPreparedPc).toEqual({
			policy_sha256: SHA_REFUSED,
			exceptions: [{ family: 'defender', setting: 'realtime_protection', value: 'off' }],
			expires_in_days: 7
		});
		await expect(panel.getByTestId('protection-refusing-table')).toContainText(
			'Per-PC statement attached'
		);
		expect(
			await page.evaluate(() => (window as unknown as { __xss?: unknown }).__xss)
		).toBeUndefined();
		expect(seen.errors).toEqual([]);
	});

	test('device page shows PF-22 protection status, /scripts warns on removed signer, and signed agent removal runs PF-23 workflow', async ({
		page
	}) => {
		const session = makeSession('tenant_admin');
		await seedSignedIn(page, session);
		const seen = watch(page);

		const keyList: SigningKeyListInfo = {
			serial: 4,
			signed_ms: NOW_MS - 10 * DAY_MS,
			expires_ms: NOW_MS + 355 * DAY_MS,
			keys: [{ key_id: 'aaaaaaaaaaaaaaaa', name: 'Ada' }],
			envelope: '{}'
		};

		let device: DeviceInfo = {
			id: DEV_PROTECTED,
			site_id: SITE_A1,
			hostname: 'CLINIC-DESK-1',
			os_family: 'windows',
			os_version: '11 24H2',
			arch: 'x86_64',
			agent_version: '0.2.0',
			ring: 'standard',
			connected: true,
			enrolled_ms: NOW_MS - 10 * DAY_MS,
			last_seen_ms: NOW_MS,
			revoked_ms: null,
			enrollment_token_id: null,
			capabilities: {},
			reported_policy_sha256: SHA_BEFORE,
			last_protocol_version: 1,
			pending_uninstall_request: null
		};
		const devNotEnforcing: DeviceInfo = {
			...device,
			id: DEV_NOT_ENFORCING,
			hostname: 'OLD-AGENT-2'
		};

		let stepUpDone = false;
		let rmPolls = 0;

		await page.route(`**/api/v1/tenants/${TENANT_A}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: TENANT_A,
					name: 'Harbour Clinic',
					archived: false,
					role: 'tenant_admin',
					signed_script_mode: true
				} satisfies TenantInfo)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [{ id: SITE_A1, name: 'Main Clinic', created_ms: NOW_MS - 20 * DAY_MS }],
					next_cursor: null
				})
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/signing`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					signed_script_mode: true,
					key_list: keyList
				} satisfies TenantSigningInfo)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/signed-mode`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					unknown: 0,
					not_in_mode: 0,
					needs_repair: 0,
					other_anchor: 0,
					not_enforcing: 0,
					no_key_list: 0,
					contained: 2,
					protection_enforced: 1,
					older_list: 0
				} satisfies TenantSignedModeInfo)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/protection-exceptions`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					signed_script_mode: true,
					active_device_count: 2,
					protection_enforced_count: 1,
					exceptions_list: {
						signed_ms: NOW_MS - 30 * DAY_MS,
						expires_ms: NOW_MS + 335 * DAY_MS,
						key_id: 'bbbbbbbbbbbbbbbb',
						signer: null,
						signer_key_active: false,
						expired: false,
						expiring_soon: false,
						items: [],
						unneeded_count: 0,
						envelope: '{}'
					},
					refusing_devices: [],
					refusing_device_count: 0,
					raised_devices: [],
					raised_device_count: 0,
					awaiting_signature_devices: [],
					awaiting_signature_device_count: 0
				} satisfies TenantProtectionStatus)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/scripts`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null })
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null })
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_PROTECTED}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(device)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_NOT_ENFORCING}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(devNotEnforcing)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/*/inventory`, (route) => {
			const devId = route.request().url().includes(DEV_PROTECTED)
				? DEV_PROTECTED
				: DEV_NOT_ENFORCING;
			return route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					device_id: devId,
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
			});
		});
		await page.route(
			`**/api/v1/tenants/${TENANT_A}/devices/${DEV_PROTECTED}/signed-mode`,
			(route) =>
				route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						state: 'contained',
						enforces_protection: true,
						reported_ms: NOW_MS,
						list_serial: 4,
						list_expires_ms: NOW_MS + 355 * DAY_MS,
						newest_list: true,
						mark_ms: null,
						change: null
					} satisfies DeviceSignedModeInfo)
				})
		);
		await page.route(
			`**/api/v1/tenants/${TENANT_A}/devices/${DEV_NOT_ENFORCING}/signed-mode`,
			(route) =>
				route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						state: 'contained',
						enforces_protection: false,
						reported_ms: NOW_MS,
						list_serial: 4,
						list_expires_ms: NOW_MS + 355 * DAY_MS,
						newest_list: true,
						mark_ms: null,
						change: null
					} satisfies DeviceSignedModeInfo)
				})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_PROTECTED}/policy`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					device_id: DEV_PROTECTED,
					effective_document: makeCompiledDoc({ realtime: 'off' }),
					effective_sha256: SHA_REFUSED,
					compile_error: null,
					compiled_version: 4,
					compiled_sha256: SHA_REFUSED,
					compiled_ms: NOW_MS,
					unsupported_families: [],
					global_policy_version: 1,
					builtin_policy_version: 1,
					tenant_revision: 5,
					reported_policy_sha256: SHA_BEFORE,
					policy_refused_reason: 'below_floor',
					policy_refused_sha256: SHA_REFUSED,
					policy_refused_settings: ['defender.realtime_protection'],
					policy_refused_count: 1,
					policy_refused_check: null,
					policy_refused_detail: null
				} satisfies DeviceEffectivePolicy)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_PROTECTED}/placement`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					device_id: DEV_PROTECTED,
					site_id: SITE_A1,
					ring: 'standard',
					tags: [],
					tenant_revision: 5
				} satisfies DevicePlacementInfo)
			})
		);
		await page.route(
			`**/api/v1/tenants/${TENANT_A}/devices/${DEV_PROTECTED}/compliance/defender`,
			(route) => route.fulfill({ status: 404, contentType: 'application/json', body: '{}' })
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/tags`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null })
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/policies**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null })
			})
		);
		await page.route(
			`**/api/v1/tenants/${TENANT_A}/devices/${DEV_PROTECTED}/uninstall/signing-requests`,
			async (route) => {
				if (!stepUpDone) {
					stepUpDone = true;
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
				rmPolls = 0;
				await route.fulfill({
					status: 201,
					contentType: 'application/json',
					body: JSON.stringify({
						id: REQ_RM,
						code: 'RMVA-7777',
						ends_ms: NOW_MS + 30 * 60_000,
						devices: 1
					} satisfies CreatedSigningRequest)
				});
			}
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/signing-requests/${REQ_RM}`, (route) => {
			rmPolls += 1;
			return route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: REQ_RM,
					state: rmPolls >= 2 ? 'signed' : 'waiting',
					ends_ms: NOW_MS + 30 * 60_000,
					devices: 1
				})
			});
		});
		await page.route(
			`**/api/v1/tenants/${TENANT_A}/devices/${DEV_PROTECTED}/uninstall/signing-requests/${REQ_RM}/apply`,
			(route) => {
				const pending = {
					id: 'uninst-req-1',
					device_id: DEV_PROTECTED,
					requested_by: OP_ADMIN,
					requested_by_display_name: 'Ada Operator',
					status: 'pending' as const,
					requested_at_ms: NOW_MS,
					dispatched_at_ms: NOW_MS,
					resolved_at_ms: null
				};
				device = { ...device, pending_uninstall_request: pending };
				return route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						request: pending,
						already_pending: false,
						dispatched: true,
						device_connected: true,
						agent_supports_uninstall: true
					} satisfies DeviceUninstallRequestResponse)
				});
			}
		);

		// 1. /scripts shows PF-22 protection_enforced count and removed-signer warning.
		await page.goto('/scripts', { waitUntil: 'networkidle' });
		await expect(page.getByTestId('signed-mode-protection-count')).toContainText(
			'1 is protected against weakening'
		);
		await expect(page.getByTestId('signing-keys-protection-warning-signer_removed')).toContainText(
			'bbbbbbbbbbbbbbbb'
		);

		// 2. Device without protection enforcement does NOT claim "Protected against weakening" (PF-22).
		await page.goto(`/devices/${TENANT_A}/${DEV_NOT_ENFORCING}`, { waitUntil: 'networkidle' });
		await expect(page.getByTestId('device-protection-enforced')).toHaveText(
			'Not yet protected against weakening'
		);

		// 3. Device WITH protection enforcement shows "Protected against weakening" (PF-22).
		await page.goto(`/devices/${TENANT_A}/${DEV_PROTECTED}`, { waitUntil: 'networkidle' });
		await expect(page.getByTestId('device-protection-enforced')).toHaveText(
			'Protected against weakening'
		);

		// 4. Signed agent removal flow (PF-23, MT-288).
		await page.getByRole('button', { name: 'Uninstall agent' }).click();
		await expect(page.getByTestId('signed-uninstall-notice')).toContainText(
			'ownrmm-cli signing remove-agent'
		);
		await page.getByTestId('prepare-signed-uninstall-btn').click();
		const stepUp = page.getByRole('dialog');
		await expect(stepUp).toBeVisible();
		await stepUp.getByLabel('Six-digit authenticator code').fill('123456');
		await stepUp.getByRole('button', { name: 'Verify code' }).click();
		await expect(stepUp).toBeHidden();

		const rmPanel = page.getByTestId('sign-remove_agent');
		await expect(rmPanel).toBeVisible();
		await expect(rmPanel.getByTestId('signing-command')).toHaveText(
			'ownrmm-cli signing remove-agent'
		);
		await expect(rmPanel.getByTestId('signing-code')).toHaveText('RMVA-7777');
		await expect(page.locator('[data-pending-uninstall-banner="true"]')).toBeVisible({
			timeout: 10_000
		});

		await expectAccessibleBothThemes(page, 'device PF-22 and signed removal');
		expect(seen.errors.filter((error) => !error.includes('403'))).toEqual([]);
	});
});
