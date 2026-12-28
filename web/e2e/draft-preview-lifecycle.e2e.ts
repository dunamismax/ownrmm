import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page, type Route } from '@playwright/test';
import type {
	CreatedJobs,
	DeviceEffectivePolicy,
	DeviceInfo,
	DeviceInventory,
	DevicePlacementInfo,
	DeviceRing,
	DeviceSummary,
	JobInfo,
	Page as ApiPage,
	PolicyAssignmentInfo,
	PolicyInfo,
	PolicyPreviewResponse,
	PolicySummary,
	SessionInfo,
	SiteInfo,
	TagInfo,
	TenantInfo,
	TenantSigningInfo,
	TenantSummary
} from '../src/lib/api/types.ts';
import { ASR_RULES } from '../src/lib/console/policy.ts';
import { seedSignedMode } from './lib/signed-mode.ts';
import { settleBeforeNavigating, watch, WCAG_TAGS } from './lib/watch.ts';

// Regression suite for high-priority console draft & preview lifecycle defects:
// - H04-01: Device detail placement preview/commit snapshot binding, in-flight edits, and Refresh policy
// - W01-02: Policies page preview dismissal, sequence guards, ID/draft isolation, and tag preview lifecycle
// - F216 (Q-29/TM-50): Ad-hoc runner draft & secret env reset on tenant switch and in-tab session change

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const TENANT_B = '22222222-2222-4222-8222-222222222222';
const SITE_A1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1';
const SITE_A2 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2';
const SITE_B1 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb9';
const TAG_VISIBLE_1 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1';
const TAG_VISIBLE_2 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2';
const TAG_OFFPAGE_1 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb3';
const TAG_OFFPAGE_2 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb4';
const POLICY_A = 'cccccccc-cccc-4ccc-8ccc-ccccccccccc1';
const POLICY_B = 'cccccccc-cccc-4ccc-8ccc-ccccccccccc2';
const POLICY_B_CREATED = 'cccccccc-cccc-4ccc-8ccc-ccccccccccc3';
const DEV_A1 = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd1';
const DEV_B1 = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd2';
const JOB_B1 = '77777777-7777-4777-8777-777777777771';
const OPERATOR_1 = '00000000-0000-4000-8000-000000000001';
const OPERATOR_2 = '00000000-0000-4000-8000-000000000002';
const NOW_MS = Date.UTC(2026, 11, 27, 12, 0, 0);

function makeDeferred() {
	let resolve!: () => void;
	const promise = new Promise<void>((res) => {
		resolve = res;
	});
	return { promise, resolve };
}

function makeDualFamilyCompiledDocument(
	options: {
		deviceId?: string;
		ring?: DeviceRing;
		enforcementMode?: string;
	} = {}
): Record<string, unknown> {
	const builtin = { level: 'builtin', policy_version: 1 };
	const tenantSrc = {
		level: 'tenant',
		target: TENANT_A,
		policy_id: POLICY_A,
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
			{ family: 'defender', ...tenantSrc },
			{ family: 'windows_update', ...tenantSrc }
		],
		families: {
			defender: {
				schema_version: '1.0',
				settings: {
					realtime_protection: { value: 'on', source: builtin },
					behavior_monitoring: { value: 'on', source: builtin },
					ioav_protection: { value: 'on', source: builtin },
					script_scanning: { value: 'on', source: builtin },
					network_protection: { value: 'block', source: tenantSrc },
					pua_protection: { value: 'block', source: tenantSrc },
					cloud_protection: { value: 'on', source: builtin },
					block_at_first_sight: { value: 'on', source: builtin },
					sample_submission: { value: 'safe', source: builtin },
					cloud_block_level: { value: 'high', source: builtin },
					cloud_extended_timeout_s: { value: 50, source: builtin },
					asr_rules: asrRules,
					asr_exclusions: { members: [] },
					asr_rule_exclusions: {},
					exclusion_paths: { members: [] },
					exclusion_extensions: { members: [] },
					exclusion_processes: { members: [] },
					exclusion_ip_addresses: { members: [] },
					remove_unlisted_exclusions: { value: 'off', source: builtin },
					server_primary_antivirus: { value: 'undeclared', source: builtin },
					enforcement_mode: {
						value: options.enforcementMode ?? 'enforce',
						source: tenantSrc
					},
					expect_tamper_protection: { value: 'on', source: builtin },
					signature_max_age_hours: { value: 48, source: builtin },
					drift_interval_minutes: { value: 20, source: tenantSrc }
				}
			},
			windows_update: {
				schema_version: '1.0',
				settings: {
					ring: { value: options.ring ?? 'standard' },
					enforcement_mode: { value: 'enforce', source: tenantSrc },
					scan_interval_hours: { value: 6, source: tenantSrc },
					ring_wait_days: {
						canary: { value: 0, source: builtin },
						standard: { value: 7, source: builtin },
						critical: { value: 14, source: builtin }
					},
					maintenance_windows: { value: [], source: builtin },
					notice_message: { value: '', source: builtin },
					update_decisions: {}
				}
			}
		}
	};
}

function makePlacementPreviewResponse(options: {
	tenantRevision: number;
	globalVersion: number;
	ring: DeviceRing;
}): PolicyPreviewResponse {
	return {
		tenant_revision: options.tenantRevision,
		global_policy_version: options.globalVersion,
		builtin_policy_version: 1,
		policy_version: null,
		weakens_defender: false,
		changes_patching: false,
		warnings: [],
		requires_step_up: false,
		affected_device_count: 1,
		changed_device_count: 1,
		weakened_device_count: 0,
		patching_device_count: 0,
		kept_device_count: 0,
		ended_decision_count: 0,
		empty_target_evaluated: false,
		empty_target_weakened: false,
		findings: [],
		findings_truncated: false,
		sample_devices: [
			{
				device_id: DEV_A1,
				before_sha256: '1'.repeat(64),
				after_sha256: '2'.repeat(64),
				hash_changed: true,
				weakens: false,
				changes_patching: false,
				after_document: makeDualFamilyCompiledDocument({ ring: options.ring })
			}
		],
		sample_devices_truncated: false,
		target_previews: [],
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
}

function makePolicyPreviewResponse(options: {
	tenantRevision: number;
	policyVersion: number | null;
}): PolicyPreviewResponse {
	return {
		tenant_revision: options.tenantRevision,
		global_policy_version: 1,
		builtin_policy_version: 1,
		policy_version: options.policyVersion,
		weakens_defender: false,
		changes_patching: false,
		warnings: [],
		requires_step_up: false,
		affected_device_count: 1,
		changed_device_count: 1,
		weakened_device_count: 0,
		patching_device_count: 0,
		kept_device_count: 0,
		ended_decision_count: 0,
		empty_target_evaluated: false,
		empty_target_weakened: false,
		findings: [],
		findings_truncated: false,
		sample_devices: [],
		sample_devices_truncated: false,
		target_previews: [],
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

// ============================================================================
// H04-01: Device detail placement preview / commit lifecycle
// ============================================================================

async function seedDevicePlacementFixture(
	page: Page,
	options: {
		onPreview?: (route: Route, body: Record<string, unknown>) => Promise<void>;
		getPlacement?: () => DevicePlacementInfo;
		onCommit?: (body: Record<string, unknown>) => void;
	} = {}
) {
	const session: SessionInfo = {
		operator: {
			id: OPERATOR_1,
			email: 'admin@example.test',
			display_name: 'Synthetic Admin',
			is_super_admin: false
		},
		tenants: [{ tenant_id: TENANT_A, name: 'Harbour Clinic', role: 'tenant_admin' }],
		expires_ms: Date.now() + 12 * 60 * 60 * 1000,
		step_up_until_ms: Date.now() + 5 * 60 * 1000
	};

	let currentPlacement: DevicePlacementInfo = {
		device_id: DEV_A1,
		site_id: SITE_A1,
		ring: 'standard',
		tags: [
			{ id: TAG_VISIBLE_1, name: 'Workstations', priority: 10, created_ms: NOW_MS },
			{ id: TAG_OFFPAGE_1, name: 'Off-Page Tag One', priority: 90, created_ms: NOW_MS }
		],
		tenant_revision: 3
	};

	const previewBodies: Array<Record<string, unknown>> = [];
	const commitBodies: Array<Record<string, unknown>> = [];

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
				site_id: (options.getPlacement?.() ?? currentPlacement).site_id,
				hostname: 'HARBOUR-DESK-01',
				os_family: 'windows',
				os_version: '10.0.26300',
				arch: 'x86_64',
				agent_version: '0.1.0',
				ring: (options.getPlacement?.() ?? currentPlacement).ring,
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
				site_name: 'Harbour North',
				device_id: DEV_A1,
				hostname: 'HARBOUR-DESK-01',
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
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_A1}/policy`, (route) => {
		const place = options.getPlacement?.() ?? currentPlacement;
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				device_id: DEV_A1,
				effective_document: makeDualFamilyCompiledDocument({ ring: place.ring }),
				effective_sha256: 'a'.repeat(64),
				compile_error: null,
				compiled_version: 2,
				compiled_sha256: 'a'.repeat(64),
				compiled_ms: NOW_MS,
				unsupported_families: [],
				global_policy_version: 2,
				builtin_policy_version: 1,
				tenant_revision: place.tenant_revision,
				reported_policy_sha256: 'a'.repeat(64),
				policy_refused_sha256: null,
				policy_refused_reason: null,
				policy_refused_settings: null,
				policy_refused_count: null,
				policy_refused_check: null,
				policy_refused_detail: null
			} satisfies DeviceEffectivePolicy)
		});
	});
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_A1}/placement`, async (route) => {
		if (route.request().method() === 'GET') {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(options.getPlacement?.() ?? currentPlacement)
			});
			return;
		}
		if (route.request().method() === 'PUT') {
			const body = route.request().postDataJSON() as {
				site_id: string;
				ring: DeviceRing;
				tag_ids: string[];
				base_tenant_revision: number;
				base_global_version: number;
			};
			commitBodies.push(body);
			options.onCommit?.(body);
			const nextRev = (options.getPlacement?.() ?? currentPlacement).tenant_revision + 1;
			currentPlacement = {
				device_id: DEV_A1,
				site_id: body.site_id,
				ring: body.ring,
				tags: body.tag_ids.map((id, idx) => ({
					id,
					name:
						id === TAG_VISIBLE_1 ? 'Workstations' : id === TAG_VISIBLE_2 ? 'Servers' : 'Off-Page',
					priority: 10 * (idx + 1),
					created_ms: NOW_MS
				})),
				tenant_revision: nextRev
			};
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					placement: currentPlacement,
					weakened: false,
					changes_patching: false,
					warnings: [],
					compiled_version: 3,
					effective_sha256: '2'.repeat(64),
					hash_changed: true
				})
			});
		}
	});
	// Page 1 of tags omits TAG_OFFPAGE_1 / TAG_OFFPAGE_2 to prove off-page tags are preserved.
	await page.route(`**/api/v1/tenants/${TENANT_A}/tags**`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [
					{ id: TAG_VISIBLE_1, name: 'Workstations', priority: 10, created_ms: NOW_MS },
					{ id: TAG_VISIBLE_2, name: 'Servers', priority: 20, created_ms: NOW_MS }
				],
				next_cursor: '20'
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
						id: POLICY_A,
						family: 'defender',
						name: 'Clinic Baseline',
						version: 2,
						updated_by: OPERATOR_1,
						updated_ms: NOW_MS
					}
				],
				next_cursor: null
			} satisfies ApiPage<PolicySummary>)
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/policies/preview`, async (route) => {
		const body = route.request().postDataJSON() as Record<string, unknown>;
		previewBodies.push(body);
		if (options.onPreview) {
			await options.onPreview(route, body);
			return;
		}
		const place = options.getPlacement?.() ?? currentPlacement;
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(
				makePlacementPreviewResponse({
					tenantRevision: place.tenant_revision,
					globalVersion: 2,
					ring: (body.ring as DeviceRing | undefined) ?? place.ring
				})
			)
		});
	});

	return { previewBodies, commitBodies };
}

test.describe('H04-01 device placement preview and commit lifecycle', () => {
	test('H04-01: delayed initial preview and delayed Refresh preview stay stale when form is edited in flight', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		const gate1 = makeDeferred();
		const gate2 = makeDeferred();
		let previewCall = 0;

		const { commitBodies } = await seedDevicePlacementFixture(page, {
			onPreview: async (route, body) => {
				previewCall += 1;
				if (previewCall === 1) await gate1.promise;
				if (previewCall === 2) await gate2.promise;
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify(
						makePlacementPreviewResponse({
							tenantRevision: 3,
							globalVersion: 2,
							ring: (body.ring as DeviceRing) ?? 'standard'
						})
					)
				});
			}
		});

		await page.goto(`/devices/${TENANT_A}/${DEV_A1}`, { waitUntil: 'networkidle' });
		await page.getByRole('tab', { name: 'Policy' }).click();
		await expect(page.getByRole('heading', { name: 'Defender policy & placement' })).toBeVisible();

		// 1. Delayed initial preview for 'canary'; edit ring to 'critical' while in flight.
		await page.locator('#device-placement-ring').selectOption('canary');
		await page.getByRole('button', { name: 'Preview placement change' }).click();
		await expect.poll(() => previewCall).toBe(1);

		await page.locator('#device-placement-ring').selectOption('critical');
		gate1.resolve();

		const staleBanner = page.getByTestId('device-placement-preview-stale');
		const confirmBtn = page.getByRole('button', { name: 'Confirm placement' });
		await expect(page.getByTestId('device-placement-preview-panel')).toBeVisible();
		await expect(staleBanner).toBeVisible();
		await expect(confirmBtn).toBeDisabled();

		// 2. Delayed Refresh preview for 'critical'; toggle a tag while Refresh preview is in flight.
		await page.getByRole('button', { name: 'Refresh preview' }).click();
		await expect.poll(() => previewCall).toBe(2);

		await page.getByRole('checkbox', { name: /Servers/ }).check();
		gate2.resolve();

		await expect(staleBanner).toBeVisible();
		await expect(confirmBtn).toBeDisabled();
		expect(commitBodies).toHaveLength(0);

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('H04-01: Refresh policy invalidates open placement preview on off-page tag and revision drift', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		let livePlacement: DevicePlacementInfo = {
			device_id: DEV_A1,
			site_id: SITE_A1,
			ring: 'standard',
			tags: [
				{ id: TAG_VISIBLE_1, name: 'Workstations', priority: 10, created_ms: NOW_MS },
				{ id: TAG_OFFPAGE_1, name: 'Off-Page Tag One', priority: 90, created_ms: NOW_MS }
			],
			tenant_revision: 3
		};

		const { commitBodies } = await seedDevicePlacementFixture(page, {
			getPlacement: () => livePlacement
		});

		await page.goto(`/devices/${TENANT_A}/${DEV_A1}`, { waitUntil: 'networkidle' });
		await page.getByRole('tab', { name: 'Policy' }).click();
		await expect(page.getByRole('heading', { name: 'Defender policy & placement' })).toBeVisible();

		// Preview a valid change to 'canary'.
		await page.locator('#device-placement-ring').selectOption('canary');
		await page.getByRole('button', { name: 'Preview placement change' }).click();
		const confirmBtn = page.getByRole('button', { name: 'Confirm placement' });
		await expect(confirmBtn).toBeEnabled();

		// Server placement drifts (off-page tag replaced + revision bumped); operator clicks Refresh policy.
		livePlacement = {
			device_id: DEV_A1,
			site_id: SITE_A1,
			ring: 'canary',
			tags: [
				{ id: TAG_VISIBLE_1, name: 'Workstations', priority: 10, created_ms: NOW_MS },
				{ id: TAG_OFFPAGE_2, name: 'Off-Page Tag Two', priority: 95, created_ms: NOW_MS }
			],
			tenant_revision: 4
		};
		await page.getByRole('button', { name: 'Refresh policy' }).click();

		// Open preview must become stale and non-confirmable despite ring matching visually!
		await expect(page.getByTestId('device-placement-preview-stale')).toBeVisible();
		await expect(confirmBtn).toBeDisabled();
		expect(commitBodies).toHaveLength(0);

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('H04-01 healthy control: fresh placement preview and commit preserve off-page tags and render both policy families', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		const { previewBodies, commitBodies } = await seedDevicePlacementFixture(page);

		await page.goto(`/devices/${TENANT_A}/${DEV_A1}`, { waitUntil: 'networkidle' });
		await page.getByRole('tab', { name: 'Policy' }).click();
		await expect(page.getByRole('heading', { name: 'Defender policy & placement' })).toBeVisible();

		await page.locator('#device-placement-site').selectOption(SITE_A2);
		await page.locator('#device-placement-ring').selectOption('canary');
		await page.getByRole('checkbox', { name: /Servers/ }).check();
		await page.getByRole('button', { name: 'Preview placement change' }).click();

		await expect(page.getByTestId('device-placement-preview-panel')).toBeVisible();
		await expect(page.getByTestId('device-placement-preview-stale')).toHaveCount(0);
		// Both Defender and Windows Update predicted views render cleanly (showsBoth).
		await expect(
			page.getByRole('heading', { name: /Predicted effective policy · HARBOUR-DESK-01$/ })
		).toBeVisible();
		await expect(
			page.getByRole('heading', {
				name: /Predicted effective policy · HARBOUR-DESK-01 · Windows Update/
			})
		).toBeVisible();

		const confirmBtn = page.getByRole('button', { name: 'Confirm placement' });
		await expect(confirmBtn).toBeEnabled();
		await confirmBtn.click();
		await expect(page.getByText(/Device placement saved\./)).toBeVisible();

		expect(previewBodies).toHaveLength(1);
		expect(commitBodies).toHaveLength(1);
		expect(commitBodies[0]?.site_id).toBe(SITE_A2);
		expect(commitBodies[0]?.ring).toBe('canary');
		expect(commitBodies[0]?.base_tenant_revision).toBe(3);
		expect(commitBodies[0]?.base_global_version).toBe(2);
		expect([...(commitBodies[0]?.tag_ids as string[])].sort()).toEqual(
			[TAG_VISIBLE_1, TAG_VISIBLE_2, TAG_OFFPAGE_1].sort()
		);

		await expectAccessibleNoInline(page);
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
});

// ============================================================================
// W01-02: Policies page preview dismissal, sequence guards, ID/draft isolation
// ============================================================================

async function seedPoliciesWorkspaceFixture(
	page: Page,
	options: {
		family?: 'defender' | 'windows_update';
		onPreview?: (route: Route, body: Record<string, unknown>) => Promise<void>;
	} = {}
) {
	const family = options.family ?? 'defender';
	const session: SessionInfo = {
		operator: {
			id: OPERATOR_1,
			email: 'admin@example.test',
			display_name: 'Synthetic Admin',
			is_super_admin: false
		},
		tenants: [{ tenant_id: TENANT_A, name: 'Harbour Clinic', role: 'tenant_admin' }],
		expires_ms: Date.now() + 12 * 60 * 60 * 1000,
		step_up_until_ms: Date.now() + 5 * 60 * 1000
	};

	const policiesById = new Map<string, PolicyInfo>([
		[
			POLICY_A,
			{
				id: POLICY_A,
				family,
				name: 'Policy Alpha',
				version: 1,
				document:
					family === 'defender'
						? { pua_protection: { value: 'block' } }
						: { scan_interval_hours: { value: 6 } },
				updated_by: OPERATOR_1,
				updated_ms: NOW_MS,
				tenant_revision: 5,
				warnings: []
			}
		],
		[
			POLICY_B,
			{
				id: POLICY_B,
				family,
				name: 'Policy Beta',
				version: 1,
				document:
					family === 'defender'
						? { drift_interval_minutes: { value: 25 } }
						: { scan_interval_hours: { value: 12 } },
				updated_by: OPERATOR_1,
				updated_ms: NOW_MS,
				tenant_revision: 5,
				warnings: []
			}
		]
	]);

	let tagsList: TagInfo[] = [
		{ id: TAG_VISIBLE_1, name: 'Workstations', priority: 10, created_ms: NOW_MS },
		{ id: TAG_VISIBLE_2, name: 'Servers', priority: 20, created_ms: NOW_MS }
	];

	const previewBodies: Array<Record<string, unknown>> = [];
	const policyPutCalls: Array<{ policyId: string; body: Record<string, unknown> }> = [];
	const tagPutCalls: Array<{ tagId: string; body: Record<string, unknown> }> = [];

	await page.addInitScript(() => {
		localStorage.setItem('ownrmm.session', '1');
	});
	await seedSignedMode(page);

	await page.route('**/api/v1/session', (route) =>
		route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(session) })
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
	await page.route(`**/api/v1/tenants/${TENANT_A}/updates/agents`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({ pcs: 1, acting: 1 })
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
	await page.route(`**/api/v1/tenants/${TENANT_A}/tags`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({ items: tagsList, next_cursor: null } satisfies ApiPage<TagInfo>)
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/tags/*`, async (route) => {
		if (route.request().method() === 'PUT') {
			const tagId = route.request().url().split('/').pop() ?? '';
			const body = route.request().postDataJSON() as { name: string; priority: number };
			tagPutCalls.push({ tagId, body });
			const updated: TagInfo = {
				id: tagId,
				name: body.name,
				priority: body.priority,
				created_ms: NOW_MS
			};
			tagsList = tagsList.map((t) => (t.id === tagId ? updated : t));
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					tag: updated,
					weakened: false,
					changes_patching: false,
					warnings: [],
					compiled_devices: 0,
					kept_devices: 0,
					changed_devices: 0
				})
			});
			return;
		}
		await route.fallback();
	});
	await page.route(`**/api/v1/tenants/${TENANT_A}/policies/preview`, async (route) => {
		const body = route.request().postDataJSON() as Record<string, unknown>;
		previewBodies.push(body);
		if (options.onPreview) {
			await options.onPreview(route, body);
			return;
		}
		const targetPolicy =
			typeof body.policy_id === 'string' ? policiesById.get(body.policy_id) : undefined;
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(
				makePolicyPreviewResponse({
					tenantRevision: targetPolicy?.tenant_revision ?? 5,
					policyVersion: targetPolicy?.version ?? null
				})
			)
		});
	});
	await page.route(`**/api/v1/tenants/${TENANT_A}/policies`, async (route) => {
		if (route.request().method() === 'POST') {
			const body = route.request().postDataJSON() as {
				family: 'defender' | 'windows_update';
				name: string;
				document: Record<string, unknown>;
			};
			const created: PolicyInfo = {
				id: POLICY_B_CREATED,
				family: body.family,
				name: body.name,
				version: 1,
				document: body.document,
				updated_by: OPERATOR_1,
				updated_ms: NOW_MS,
				tenant_revision: 6,
				warnings: []
			};
			policiesById.set(created.id, created);
			await route.fulfill({
				status: 201,
				contentType: 'application/json',
				body: JSON.stringify(created)
			});
			return;
		}
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [...policiesById.values()].map((p) => ({
					id: p.id,
					family: p.family,
					name: p.name,
					version: p.version,
					updated_by: p.updated_by,
					updated_ms: p.updated_ms
				})),
				next_cursor: null
			} satisfies ApiPage<PolicySummary>)
		});
	});
	await page.route(`**/api/v1/tenants/${TENANT_A}/policies?family=${family}`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [...policiesById.values()].map((p) => ({
					id: p.id,
					family: p.family,
					name: p.name,
					version: p.version,
					updated_by: p.updated_by,
					updated_ms: p.updated_ms
				})),
				next_cursor: null
			} satisfies ApiPage<PolicySummary>)
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/policies/*`, async (route) => {
		const url = route.request().url();
		if (url.endsWith('/preview')) {
			await route.fallback();
			return;
		}
		const policyId = url.split('/').pop() ?? '';
		const current = policiesById.get(policyId);
		if (!current) {
			await route.fulfill({
				status: 404,
				contentType: 'application/json',
				body: JSON.stringify({ error: 'not_found', message: 'Not found' })
			});
			return;
		}
		if (route.request().method() === 'GET') {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(current)
			});
			return;
		}
		if (route.request().method() === 'PUT') {
			const body = route.request().postDataJSON() as {
				name: string;
				document: Record<string, unknown>;
			};
			policyPutCalls.push({ policyId, body });
			const updated: PolicyInfo = {
				...current,
				name: body.name,
				document: body.document,
				version: current.version + 1,
				tenant_revision: current.tenant_revision + 1
			};
			policiesById.set(policyId, updated);
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					policy: updated,
					weakened: false,
					changes_patching: false,
					warnings: [],
					compiled_devices: 0,
					kept_devices: 0,
					changed_devices: 0
				})
			});
		}
	});

	return { previewBodies, policyPutCalls, tagPutCalls, policiesById };
}

test.describe('W01-02 policies preview dismissal, sequence guards, and ID isolation', () => {
	test('W01-02: delayed preview for policy A does not resurrect after selecting policy B and never merges A ID with B draft', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		const gateA = makeDeferred();
		let heldA = false;

		const { previewBodies, policyPutCalls } = await seedPoliciesWorkspaceFixture(page, {
			family: 'defender',
			onPreview: async (route, body) => {
				if (body.policy_id === POLICY_A && !heldA) {
					heldA = true;
					await gateA.promise;
				}
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify(makePolicyPreviewResponse({ tenantRevision: 5, policyVersion: 1 }))
				});
			}
		});

		await page.goto('/policies', { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { name: /Policy Alpha/ })).toBeVisible();

		// Start preview for Policy A and hold it in flight.
		await page.locator('#edit-policy-name').fill('Alpha Unsaved');
		await page.getByRole('button', { name: 'Preview changes' }).click();
		await expect.poll(() => heldA).toBe(true);

		// While Policy A preview is in flight, switch to Policy B.
		const betaRow = page.locator('tbody tr', { hasText: 'Policy Beta' });
		await betaRow.getByRole('button', { name: 'Inspect & edit' }).click();
		await expect(page.getByRole('heading', { name: /Policy Beta/ })).toBeVisible();

		// Release delayed preview for Policy A -> preview panel MUST stay hidden!
		gateA.resolve();
		await page.waitForTimeout(150);
		await expect(page.getByTestId('tenant-policy-preview-panel')).toHaveCount(0);

		// Now edit Policy B, preview, edit again, refresh preview, and confirm -> ONLY Policy B is updated!
		await page.locator('#edit-policy-name').fill('Beta Renamed');
		await page.getByRole('button', { name: 'Preview changes' }).click();
		await expect(page.getByTestId('tenant-policy-preview-panel')).toBeVisible();

		await page.locator('#edit-policy-name').fill('Beta Final');
		await expect(page.getByTestId('tenant-policy-preview-stale')).toBeVisible();
		await expect(page.getByRole('button', { name: 'Confirm & save policy' })).toBeDisabled();

		await page.getByRole('button', { name: 'Refresh preview' }).click();
		await expect(page.getByTestId('tenant-policy-preview-stale')).toHaveCount(0);
		await page.getByRole('button', { name: 'Confirm & save policy' }).click();
		await expect(page.getByText(/Saved "Beta Final" \(v2\)/)).toBeVisible();

		expect(policyPutCalls).toHaveLength(1);
		expect(policyPutCalls[0]?.policyId).toBe(POLICY_B);
		expect(policyPutCalls[0]?.body.name).toBe('Beta Final');
		// Preview requests for Policy B never used Policy A's ID.
		const postSwitchPreviews = previewBodies.slice(1);
		expect(postSwitchPreviews.length).toBeGreaterThanOrEqual(2);
		for (const req of postSwitchPreviews) {
			expect(req.policy_id).toBe(POLICY_B);
		}

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('W01-02: creating policy B while policy A preview is open dismisses A preview (Windows Update family)', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		const { policyPutCalls } = await seedPoliciesWorkspaceFixture(page, {
			family: 'windows_update'
		});

		await page.goto('/policies?family=windows_update', { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { name: /Policy Alpha/ })).toBeVisible();

		// Open preview for Policy A (zero delay needed).
		await page.locator('#edit-policy-name').fill('Alpha Changed');
		await page.getByRole('button', { name: 'Preview changes' }).click();
		await expect(page.getByTestId('tenant-policy-preview-panel')).toBeVisible();

		// Create Policy B while A's preview is open.
		await page.getByRole('button', { name: 'New policy' }).click();
		await page.locator('#new-policy-name').fill('Created Update Policy B');
		await page.getByRole('button', { name: 'Create policy' }).click();

		await expect(page.getByRole('heading', { name: /Created Update Policy B/ })).toBeVisible();
		// Policy A's preview panel MUST be dismissed!
		await expect(page.getByTestId('tenant-policy-preview-panel')).toHaveCount(0);

		// Healthy follow-up on newly created Policy B: edit, preview, confirm -> updates POLICY_B_CREATED only.
		await page.locator('#edit-policy-name').fill('Created Update Policy B v2');
		await page.getByRole('button', { name: 'Preview changes' }).click();
		await expect(page.getByTestId('tenant-policy-preview-panel')).toBeVisible();
		await page.getByRole('button', { name: 'Confirm & save policy' }).click();
		await expect(page.getByText(/Saved "Created Update Policy B v2" \(v2\)/)).toBeVisible();

		expect(policyPutCalls).toHaveLength(1);
		expect(policyPutCalls[0]?.policyId).toBe(POLICY_B_CREATED);

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('W01-02: delayed tag edit preview does not resurrect after Cancel or switching tags and stays stale after in-flight edit', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		const gateCancel = makeDeferred();
		const gateSwitch = makeDeferred();
		const gateEdit = makeDeferred();
		let tagPreviewCall = 0;

		const { tagPutCalls } = await seedPoliciesWorkspaceFixture(page, {
			family: 'defender',
			onPreview: async (route, body) => {
				if (body.kind === 'update_tag') {
					tagPreviewCall += 1;
					if (tagPreviewCall === 1) await gateCancel.promise;
					if (tagPreviewCall === 2) await gateSwitch.promise;
					if (tagPreviewCall === 3) await gateEdit.promise;
				}
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify(
						makePolicyPreviewResponse({ tenantRevision: 5, policyVersion: null })
					)
				});
			}
		});

		await page.goto('/policies?tab=tags', { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { name: /Tenant tags/ })).toBeVisible();

		const wsRow = page.locator('tbody tr', { hasText: 'Workstations' });
		const srvRow = page.locator('tbody tr', { hasText: 'Servers' });

		// 1. Delayed tag preview + Cancel -> must not resurrect!
		await wsRow.getByRole('button', { name: 'Edit' }).click();
		await page.locator('#edit-tag-priority').fill('15');
		await page.getByRole('button', { name: 'Preview tag update' }).click();
		await expect.poll(() => tagPreviewCall).toBe(1);

		await page.locator('#policies-tabpanel-tags').getByRole('button', { name: 'Cancel' }).click();
		gateCancel.resolve();
		await page.waitForTimeout(150);
		await expect(page.getByTestId('tenant-policy-preview-panel')).toHaveCount(0);

		// 2. Delayed tag preview + switch to Edit another tag -> must not resurrect!
		await wsRow.getByRole('button', { name: 'Edit' }).click();
		await page.locator('#edit-tag-priority').fill('16');
		await page.getByRole('button', { name: 'Preview tag update' }).click();
		await expect.poll(() => tagPreviewCall).toBe(2);

		await srvRow.getByRole('button', { name: 'Edit' }).click();
		gateSwitch.resolve();
		await page.waitForTimeout(150);
		await expect(page.getByTestId('tenant-policy-preview-panel')).toHaveCount(0);

		// 3. Delayed tag preview + edit priority mid-flight -> resolves as stale with Confirm disabled!
		await wsRow.getByRole('button', { name: 'Edit' }).click();
		await page.locator('#edit-tag-priority').fill('17');
		await page.getByRole('button', { name: 'Preview tag update' }).click();
		await expect.poll(() => tagPreviewCall).toBe(3);

		await page.locator('#edit-tag-priority').fill('18');
		gateEdit.resolve();

		await expect(page.getByTestId('tenant-policy-preview-panel')).toBeVisible();
		await expect(page.getByTestId('tenant-policy-preview-stale')).toBeVisible();
		await expect(page.getByRole('button', { name: 'Confirm tag update' })).toBeDisabled();

		// 4. Refresh preview and confirm -> commits priority 18 cleanly!
		await page.getByRole('button', { name: 'Refresh preview' }).click();
		await expect(page.getByTestId('tenant-policy-preview-stale')).toHaveCount(0);
		await page.getByRole('button', { name: 'Confirm tag update' }).click();
		await expect(page.getByText(/Updated tag "Workstations" \(priority 18\)/)).toBeVisible();

		expect(tagPutCalls).toHaveLength(1);
		expect(tagPutCalls[0]?.tagId).toBe(TAG_VISIBLE_1);
		expect(tagPutCalls[0]?.body.priority).toBe(18);

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('W01-02 healthy control: normal policy edit, stale refresh, and tag update save cleanly', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		const { policyPutCalls, tagPutCalls } = await seedPoliciesWorkspaceFixture(page, {
			family: 'defender'
		});

		await page.goto('/policies', { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { name: /Policy Alpha/ })).toBeVisible();

		await page.locator('#edit-policy-name').fill('Policy Alpha Healthy');
		await page.getByRole('button', { name: 'Preview changes' }).click();
		await expect(page.getByTestId('tenant-policy-preview-panel')).toBeVisible();
		await page.getByRole('button', { name: 'Confirm & save policy' }).click();
		await expect(page.getByText(/Saved "Policy Alpha Healthy" \(v2\)/)).toBeVisible();

		await page.getByRole('tab', { name: 'Tags' }).click();
		const wsRow = page.locator('tbody tr', { hasText: 'Workstations' });
		await wsRow.getByRole('button', { name: 'Edit' }).click();
		await page.locator('#edit-tag-priority').fill('12');
		await page.getByRole('button', { name: 'Preview tag update' }).click();
		await page.getByRole('button', { name: 'Confirm tag update' }).click();
		await expect(page.getByText(/Updated tag "Workstations" \(priority 12\)/)).toBeVisible();

		expect(policyPutCalls).toHaveLength(1);
		expect(policyPutCalls[0]?.policyId).toBe(POLICY_A);
		expect(tagPutCalls).toHaveLength(1);
		expect(tagPutCalls[0]?.tagId).toBe(TAG_VISIBLE_1);

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
});

// ============================================================================
// F216 (Q-29/TM-50): Ad-hoc draft & secret env reset on tenant switch / sign-out
// ============================================================================

async function seedJobsMultiTenantFixture(
	page: Page,
	options: {
		sessionRef?: { current: SessionInfo };
		expireJobsOnNextGet?: () => boolean;
	} = {}
) {
	const defaultSession: SessionInfo = {
		operator: {
			id: OPERATOR_1,
			email: 'operator1@example.test',
			display_name: 'Operator One',
			is_super_admin: false
		},
		tenants: [
			{ tenant_id: TENANT_A, name: 'Alpha Clinic', role: 'tenant_admin' },
			{ tenant_id: TENANT_B, name: 'Beta Clinic', role: 'tenant_admin' }
		],
		expires_ms: Date.now() + 12 * 60 * 60 * 1000,
		step_up_until_ms: Date.now() + 5 * 60 * 1000
	};
	const sessionRef = options.sessionRef ?? { current: defaultSession };

	const devA: DeviceSummary = {
		id: DEV_A1,
		site_id: SITE_A1,
		hostname: 'ALPHA-WIN11-01',
		os_family: 'windows',
		os_version: '10.0.26100',
		arch: 'x86_64',
		agent_version: '0.1.0',
		ring: 'standard',
		connected: true,
		enrolled_ms: NOW_MS,
		last_seen_ms: NOW_MS,
		revoked_ms: null
	};
	const devB: DeviceSummary = {
		id: DEV_B1,
		site_id: SITE_B1,
		hostname: 'BETA-WIN11-01',
		os_family: 'windows',
		os_version: '10.0.26100',
		arch: 'x86_64',
		agent_version: '0.1.0',
		ring: 'standard',
		connected: true,
		enrolled_ms: NOW_MS,
		last_seen_ms: NOW_MS,
		revoked_ms: null
	};

	const adHocPayloads: Array<{ tenantId: string; body: Record<string, unknown> }> = [];

	await page.addInitScript(() => {
		localStorage.setItem('ownrmm.session', '1');
	});
	await seedSignedMode(page);

	await page.route('**/api/v1/session', async (route) => {
		if (route.request().method() === 'POST') {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(sessionRef.current)
			});
			return;
		}
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(sessionRef.current)
		});
	});
	await page.route('**/api/v1/tenants', (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [
					{
						id: TENANT_A,
						name: 'Alpha Clinic',
						archived: false,
						sites: 1,
						devices: 1,
						signed_script_mode: false
					},
					{
						id: TENANT_B,
						name: 'Beta Clinic',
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
	for (const [tenantId, dev] of [
		[TENANT_A, devA],
		[TENANT_B, devB]
	] as const) {
		await page.route(`**/api/v1/tenants/${tenantId}/signing`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					signed_script_mode: false,
					key_list: null
				} satisfies TenantSigningInfo)
			})
		);
		await page.route(`**/api/v1/tenants/${tenantId}/devices**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [dev], next_cursor: null } satisfies ApiPage<DeviceSummary>)
			})
		);
		await page.route(`**/api/v1/tenants/${tenantId}/jobs/ad-hoc`, async (route) => {
			const posted = route.request().postDataJSON() as Record<string, unknown>;
			adHocPayloads.push({ tenantId, body: posted });
			const jobs: JobInfo[] = [
				{
					id: JOB_B1,
					device_id: dev.id,
					author_operator_id: sessionRef.current.operator.id,
					rule_id: null,
					tenant_script_version_id: null,
					global_script_version_id: null,
					request_id: String(posted.request_id ?? ''),
					state: 'queued',
					kind: 'script',
					updates: null,
					restart: null,
					interpreter: (posted.interpreter as JobInfo['interpreter']) ?? 'powershell',
					body_sha256: '1'.repeat(64),
					timeout_s: Number(posted.timeout_s ?? 300),
					output_cap_bytes: Number(posted.output_cap_bytes ?? 262_144),
					created_ms: NOW_MS,
					expires_ms: NOW_MS + 86_400_000,
					started_ms: null,
					finished_ms: null,
					cancelled_ms: null,
					exit_code: null,
					output_kept_bytes: 0,
					output_sha256: null,
					output_mismatch: false,
					signed_key_id: null,
					signed_signer: null,
					secret_env: (posted.secret_env as string[]) ?? [],
					sent_ms: null,
					acknowledged_ms: null,
					granted_ms: null,
					cancelled_by: null,
					cancel_resolved_ms: null,
					result_received_ms: null,
					restore_lost_ms: null,
					refusal_reason: null,
					check_reason: null,
					check_detail: null,
					output_bytes: null,
					agent_output_sha256: null
				},
				{
					id: '77777777-7777-4777-8777-777777777772',
					device_id: dev.id,
					author_operator_id: sessionRef.current.operator.id,
					rule_id: null,
					tenant_script_version_id: null,
					global_script_version_id: null,
					request_id: String(posted.request_id ?? ''),
					state: 'queued',
					kind: 'script',
					updates: null,
					restart: null,
					interpreter: (posted.interpreter as JobInfo['interpreter']) ?? 'powershell',
					body_sha256: '1'.repeat(64),
					timeout_s: Number(posted.timeout_s ?? 300),
					output_cap_bytes: Number(posted.output_cap_bytes ?? 262_144),
					created_ms: NOW_MS,
					expires_ms: NOW_MS + 86_400_000,
					started_ms: null,
					finished_ms: null,
					cancelled_ms: null,
					exit_code: null,
					output_kept_bytes: 0,
					output_sha256: null,
					output_mismatch: false,
					signed_key_id: null,
					signed_signer: null,
					secret_env: (posted.secret_env as string[]) ?? [],
					sent_ms: null,
					acknowledged_ms: null,
					granted_ms: null,
					cancelled_by: null,
					cancel_resolved_ms: null,
					result_received_ms: null,
					restore_lost_ms: null,
					refusal_reason: null,
					check_reason: null,
					check_detail: null,
					output_bytes: null,
					agent_output_sha256: null
				}
			];
			await route.fulfill({
				status: 201,
				contentType: 'application/json',
				body: JSON.stringify({
					request_id: String(posted.request_id ?? ''),
					jobs
				} satisfies CreatedJobs)
			});
		});
		await page.route(`**/api/v1/tenants/${tenantId}/jobs`, async (route) => {
			if (options.expireJobsOnNextGet?.()) {
				await route.fulfill({
					status: 401,
					contentType: 'application/json',
					body: JSON.stringify({ error: 'unauthorized', message: 'Session ended.' })
				});
				return;
			}
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null })
			});
		});
	}

	return { adHocPayloads };
}

test.describe('F216 ad-hoc draft and secret env reset (Q-29, TM-50)', () => {
	test('F216: switching tenants clears ad-hoc script body, secret env values, and runner options', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		await seedJobsMultiTenantFixture(page);

		await page.goto('/jobs', { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { level: 1, name: 'Jobs' })).toBeVisible();

		// Enter an unsent ad-hoc draft with secret env and custom runner options in Tenant A.
		await page.getByRole('button', { name: 'Run ad-hoc script' }).click();
		await page.locator('#adhoc-interpreter').selectOption('cmd');
		await page.locator('#adhoc-timeout').fill('120');
		await page.locator('#adhoc-cap').fill('16384');
		await page.locator('#adhoc-expires').fill('3600');
		await page.locator('#adhoc-body').fill('echo INERT_TENANT_A_DRAFT');
		await page.getByRole('button', { name: 'Add variable' }).click();
		await page.getByLabel('Variable name').fill('INERT_TENANT_A_KEY');
		await page.getByLabel(/^Value/).fill('INERT_TENANT_A_SECRET');
		await page.getByRole('checkbox', { name: 'Secret' }).check();

		// Switch to Tenant B in the top bar without submitting.
		await page.locator('#shell-tenant-select').selectOption(TENANT_B);
		await expect(page.getByRole('button', { name: 'Run ad-hoc script' })).toBeVisible();

		// Reopen ad-hoc runner in Tenant B -> ALL draft fields and secret env MUST be reset!
		await page.getByRole('button', { name: 'Run ad-hoc script' }).click();
		await expect(page.locator('#adhoc-body')).toHaveValue('');
		await expect(page.locator('#adhoc-interpreter')).toHaveValue('powershell');
		await expect(page.locator('#adhoc-timeout')).toHaveValue('300');
		await expect(page.locator('#adhoc-cap')).toHaveValue('262144');
		await expect(page.locator('#adhoc-expires')).toHaveValue('86400');
		await expect(page.getByText('No environment variables added.')).toBeVisible();
		await expect(page.locator('[id^="adhoc-env-name-"]')).toHaveCount(0);
		await expect(page.locator('body')).not.toContainText('INERT_TENANT_A_DRAFT');
		await expect(page.locator('body')).not.toContainText('INERT_TENANT_A_SECRET');

		await expectAccessibleNoInline(page);
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('F216: sign-out and sign-in in the same tab clears ad-hoc script body, secret env, and runner options', async ({
		page,
		baseURL
	}) => {
		const pageErrors: string[] = [];
		const requests: string[] = [];
		settleBeforeNavigating(page);
		page.on('pageerror', (err) => pageErrors.push(err.message));
		page.on('request', (req) => requests.push(req.url()));

		let shouldExpireNext = false;
		const sessionRef: { current: SessionInfo } = {
			current: {
				operator: {
					id: OPERATOR_1,
					email: 'operator1@example.test',
					display_name: 'Operator One',
					is_super_admin: false
				},
				tenants: [{ tenant_id: TENANT_A, name: 'Alpha Clinic', role: 'tenant_admin' }],
				expires_ms: Date.now() + 12 * 60 * 60 * 1000,
				step_up_until_ms: Date.now() + 5 * 60 * 1000
			}
		};

		await seedJobsMultiTenantFixture(page, {
			sessionRef,
			expireJobsOnNextGet: () => {
				if (!shouldExpireNext) return false;
				shouldExpireNext = false;
				return true;
			}
		});

		await page.goto('/jobs', { waitUntil: 'networkidle' });
		await page.getByRole('button', { name: 'Run ad-hoc script' }).click();
		await page.locator('#adhoc-interpreter').selectOption('cmd');
		await page.locator('#adhoc-timeout').fill('90');
		await page.locator('#adhoc-body').fill('echo INERT_SIGNOUT_DRAFT');
		await page.getByRole('button', { name: 'Add variable' }).click();
		await page.getByLabel('Variable name').fill('INERT_SIGNOUT_KEY');
		await page.getByLabel(/^Value/).fill('INERT_SIGNOUT_SECRET');
		await page.getByRole('checkbox', { name: 'Secret' }).check();

		// End session in place (401 on Refresh jobs) -> SignInView mounts inside /jobs without page reload.
		shouldExpireNext = true;
		await page.getByRole('button', { name: 'Refresh jobs' }).click();
		await expect(page.getByRole('heading', { name: 'Sign in to OwnRMM' })).toBeVisible();

		// Sign in as Operator Two in the same tab.
		sessionRef.current = {
			operator: {
				id: OPERATOR_2,
				email: 'operator2@example.test',
				display_name: 'Operator Two',
				is_super_admin: false
			},
			tenants: [{ tenant_id: TENANT_A, name: 'Alpha Clinic', role: 'tenant_admin' }],
			expires_ms: Date.now() + 12 * 60 * 60 * 1000,
			step_up_until_ms: Date.now() + 5 * 60 * 1000
		};
		await page.locator('#sign-in-email').fill('operator2@example.test');
		await page.locator('#sign-in-password').fill('inert-test-passphrase-1');
		await page.locator('#sign-in-totp').fill('123456');
		await page.getByRole('button', { name: 'Sign in with password' }).click();

		await expect(page.getByRole('heading', { level: 1, name: 'Jobs' })).toBeVisible();
		await page.getByRole('button', { name: 'Run ad-hoc script' }).click();

		await expect(page.locator('#adhoc-body')).toHaveValue('');
		await expect(page.locator('#adhoc-interpreter')).toHaveValue('powershell');
		await expect(page.locator('#adhoc-timeout')).toHaveValue('300');
		await expect(page.getByText('No environment variables added.')).toBeVisible();
		await expect(page.locator('[id^="adhoc-env-name-"]')).toHaveCount(0);

		expect(pageErrors).toEqual([]);
		expect(requests.filter((u) => new URL(u).origin !== new URL(baseURL ?? '').origin)).toEqual([]);
	});

	test('F216 healthy control: same-tenant refresh preserves draft and submission sends only active tenant payload and clears secrets', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		const { adHocPayloads } = await seedJobsMultiTenantFixture(page);

		await page.goto('/jobs', { waitUntil: 'networkidle' });
		await page.locator('#shell-tenant-select').selectOption(TENANT_B);
		await page.getByRole('button', { name: 'Run ad-hoc script' }).click();

		await page.getByRole('checkbox', { name: /BETA-WIN11-01/ }).check();
		await page.locator('#adhoc-body').fill('Write-Output "INERT_TENANT_B_ONLY"');
		await page.getByRole('button', { name: 'Add variable' }).click();
		await page.getByLabel('Variable name').fill('INERT_B_TOKEN');
		await page.getByLabel(/^Value/).fill('INERT_SECRET_B');
		await page.getByRole('checkbox', { name: 'Secret' }).check();

		// Same-tenant Refresh jobs keeps the open draft intact.
		await page.getByRole('button', { name: 'Refresh jobs' }).click();
		await expect(page.locator('#adhoc-body')).toHaveValue('Write-Output "INERT_TENANT_B_ONLY"');

		await page.getByRole('button', { name: 'Queue ad-hoc script' }).click();
		await expect(page.getByText('Queued 2 ad-hoc job(s):')).toBeVisible();

		expect(adHocPayloads).toHaveLength(1);
		expect(adHocPayloads[0]?.tenantId).toBe(TENANT_B);
		expect(adHocPayloads[0]?.body.body).toBe('Write-Output "INERT_TENANT_B_ONLY"');
		expect(adHocPayloads[0]?.body.env).toEqual({ INERT_B_TOKEN: 'INERT_SECRET_B' });
		expect(adHocPayloads[0]?.body.secret_env).toEqual(['INERT_B_TOKEN']);
		// Secret value erased immediately after submission (TM-50).
		await expect(page.locator('[id^="adhoc-env-val-"]')).toHaveValue('');

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
});
