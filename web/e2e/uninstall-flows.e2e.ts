import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import type {
	AccountFactors,
	AlertDetailResponse,
	AlertListResponse,
	AlertSummary,
	DeviceInfo,
	DeviceInventory,
	DeviceSummary,
	DeviceUninstallHistoryResponse,
	DeviceUninstallRecord,
	DeviceUninstallRequestInfo,
	DeviceUninstallRequestResponse,
	FleetDeviceInfo,
	Page as ApiPage,
	SessionInfo,
	SiteInfo,
	TenantInfo
} from '../src/lib/api/types.ts';
import { seedSignedMode } from './lib/signed-mode.ts';
import { watch, WCAG_TAGS } from './lib/watch.ts';

// Deterministic mocked browser tests for P2.6f Session 4 (agent_removed status separation,
// confirmed uninstall history pagination, untrusted endpoint plain-text rendering, step-up remote
// uninstall flow, 409 conflicts, disabled job creation on agent_removed devices, role visibility,
// agent_removed alert rendering, light & dark themes, and axe-core WCAG 2.2 AA).

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const SITE_A1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1';
const SITE_A2 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2';
const DEV_ONLINE = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd1';
const DEV_OFFLINE = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd2';
const DEV_REMOVED = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd3';
const DEV_REVOKED = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd4';
const OP_ADMIN = '00000000-0000-4000-8000-000000000001';
const REQ_1 = '99999999-9999-4999-8999-999999999991';
const REC_1 = '88888888-8888-4888-8888-888888888881';
const REC_2 = '88888888-8888-4888-8888-888888888882';
const REC_3 = '88888888-8888-4888-8888-888888888883';
const REP_1 = '77777777-7777-4777-8777-777777777771';
const REP_2 = '77777777-7777-4777-8777-777777777772';
const REP_3 = '77777777-7777-4777-8777-777777777773';
const ALERT_LOCAL = '66666666-6666-4666-8666-666666666661';
const ALERT_REMOTE = '66666666-6666-4666-8666-666666666662';

const BASE_MS = Date.UTC(2026, 11, 21, 14, 0, 0);
const RULE_ID_RE = /\b(?:PR|MT|AL|TM|OA|DF|IN)-\d+/;

function makeSession(
	role: 'super_admin' | 'tenant_admin' | 'technician' | 'auditor',
	tenants: SessionInfo['tenants'] = [{ tenant_id: TENANT_A, name: 'Harbour Clinic', role }]
): SessionInfo {
	return {
		operator: {
			id: OP_ADMIN,
			email: `${role}@example.test`,
			display_name: `Synthetic ${role}`,
			is_super_admin: role === 'super_admin'
		},
		tenants,
		expires_ms: Date.now() + 12 * 60 * 60 * 1000,
		step_up_until_ms: null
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
}

async function expectAccessible(page: Page) {
	const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
	expect(
		results.violations,
		`WCAG 2.2 AA violations:\n${JSON.stringify(results.violations, null, 2)}`
	).toEqual([]);
	expect(results.passes.some((rule) => rule.id === 'color-contrast')).toBe(true);
}

function emptyInventory(deviceId: string, connected: boolean): DeviceInventory {
	return {
		device_id: deviceId,
		site_id: SITE_A1,
		connected,
		last_seen_ms: BASE_MS,
		hardware: null,
		os: null,
		network: null,
		software: null,
		services: null,
		accounts: null,
		readiness: null
	};
}

const TENANT_INFO: TenantInfo = {
	id: TENANT_A,
	name: 'Harbour Clinic',
	archived: false,
	role: 'tenant_admin',
	signed_script_mode: false
};

const SITES: SiteInfo[] = [
	{ id: SITE_A1, name: 'Harbour North', created_ms: BASE_MS - 86_400_000 },
	{ id: SITE_A2, name: 'Harbour South', created_ms: BASE_MS - 86_400_000 }
];

const XSS_ACTOR = 'LAB\\<img src=x onerror="window.__xss=1">';
const XSS_HOST = 'LAB-REMOVED-<script>window.__xss=1</script>';

const LOCAL_REMOVAL_RECORD: DeviceUninstallRecord = {
	id: REC_1,
	report_id: REP_1,
	site_id: SITE_A1,
	device_id: DEV_REMOVED,
	device_hostname: XSS_HOST,
	agent_version: '0.1.0',
	source: 'local',
	mechanism: 'script',
	actor: {
		kind: 'windows_account',
		operator_id: null,
		operator_display_name: null,
		name: XSS_ACTOR,
		sid: 'S-1-5-21-1001'
	},
	uninstall_request_id: null,
	reported_at_ms: BASE_MS - 5_000,
	time_source: 'server_estimate',
	confirmed_at_ms: BASE_MS
};

const UNKNOWN_ACTOR_RECORD: DeviceUninstallRecord = {
	id: REC_2,
	report_id: REP_2,
	site_id: SITE_A2,
	device_id: DEV_OFFLINE,
	device_hostname: 'LAB-KIOSK-02',
	agent_version: '0.1.0',
	source: 'local',
	mechanism: 'cli',
	actor: {
		kind: 'unknown',
		operator_id: null,
		operator_display_name: null,
		name: null,
		sid: null
	},
	uninstall_request_id: null,
	reported_at_ms: BASE_MS - 65_000,
	time_source: 'device_wall_clock',
	confirmed_at_ms: BASE_MS - 60_000
};

const REMOTE_REMOVAL_RECORD: DeviceUninstallRecord = {
	id: REC_3,
	report_id: REP_3,
	site_id: SITE_A1,
	device_id: DEV_ONLINE,
	device_hostname: 'LAB-REMOTE-03',
	agent_version: '0.1.0',
	source: 'remote_operator',
	mechanism: 'service_command',
	actor: {
		kind: 'operator',
		operator_id: OP_ADMIN,
		operator_display_name: 'Alice Admin',
		name: null,
		sid: null
	},
	uninstall_request_id: REQ_1,
	reported_at_ms: BASE_MS - 125_000,
	time_source: 'server_estimate',
	confirmed_at_ms: BASE_MS - 120_000
};

test.describe('P2.6f uninstall console flows (mocked)', () => {
	test('displays Agent removed separately from Offline in tenant & fleet lists, paginates confirmed uninstall history as plain text, and passes WCAG 2.2 AA in both themes', async ({
		page,
		baseURL
	}) => {
		if (!baseURL) throw new Error('baseURL required');
		const session = makeSession('tenant_admin');
		await seedSignedIn(page, session);

		const tenantDevices: DeviceSummary[] = [
			{
				id: DEV_ONLINE,
				site_id: SITE_A1,
				hostname: 'HARBOUR-ONLINE-01',
				os_family: 'windows',
				os_version: '11 24H2',
				arch: 'x86_64',
				agent_version: '0.1.0',
				ring: 'standard',
				connected: true,
				enrolled_ms: BASE_MS - 3_600_000,
				last_seen_ms: BASE_MS,
				revoked_ms: null
			},
			{
				id: DEV_OFFLINE,
				site_id: SITE_A1,
				hostname: 'HARBOUR-OFFLINE-02',
				os_family: 'windows',
				os_version: '11 24H2',
				arch: 'x86_64',
				agent_version: '0.1.0',
				ring: 'standard',
				connected: false,
				enrolled_ms: BASE_MS - 3_600_000,
				last_seen_ms: BASE_MS - 600_000,
				revoked_ms: null
			},
			{
				id: DEV_REMOVED,
				site_id: SITE_A1,
				hostname: XSS_HOST,
				os_family: 'windows',
				os_version: '11 24H2',
				arch: 'x86_64',
				agent_version: '0.1.0',
				ring: 'standard',
				connected: false,
				enrolled_ms: BASE_MS - 3_600_000,
				last_seen_ms: BASE_MS - 10_000,
				revoked_ms: null,
				agent_removed_ms: BASE_MS
			},
			{
				id: DEV_REVOKED,
				site_id: SITE_A2,
				hostname: 'HARBOUR-REVOKED-04',
				os_family: 'windows',
				os_version: '10 22H2',
				arch: 'x86_64',
				agent_version: '0.1.0',
				ring: 'critical',
				connected: false,
				enrolled_ms: BASE_MS - 7_200_000,
				last_seen_ms: BASE_MS - 3_600_000,
				revoked_ms: BASE_MS - 1_800_000
			}
		];

		const fleetDevices: FleetDeviceInfo[] = [
			{
				tenant_id: TENANT_A,
				tenant_name: 'Harbour Clinic',
				device_id: DEV_OFFLINE,
				site_id: SITE_A1,
				hostname: 'HARBOUR-OFFLINE-02',
				ring: 'standard',
				connected: false,
				last_seen_ms: BASE_MS - 600_000,
				revoked: false
			},
			{
				tenant_id: TENANT_A,
				tenant_name: 'Harbour Clinic',
				device_id: DEV_REMOVED,
				site_id: SITE_A1,
				hostname: XSS_HOST,
				ring: 'standard',
				connected: false,
				last_seen_ms: BASE_MS - 10_000,
				revoked: false,
				agent_removed_ms: BASE_MS
			}
		];

		const seenHistoryUrls: string[] = [];

		await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: SITES, next_cursor: null } satisfies ApiPage<SiteInfo>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices**`, (route) => {
			const url = new URL(route.request().url());
			const includeRevoked = url.searchParams.get('include_revoked') === 'true';
			const items = includeRevoked
				? tenantDevices
				: tenantDevices.filter((d) => d.revoked_ms === null);
			return route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items, next_cursor: null } satisfies ApiPage<DeviceSummary>)
			});
		});
		await page.route('**/api/v1/fleet/devices**', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: fleetDevices,
					next_cursor: null
				} satisfies ApiPage<FleetDeviceInfo>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/uninstall-history**`, (route) => {
			const reqUrl = route.request().url();
			seenHistoryUrls.push(reqUrl);
			const url = new URL(reqUrl);
			const after = url.searchParams.get('after');
			const source = url.searchParams.get('source');
			if (source === 'remote_operator') {
				return route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						items: [REMOTE_REMOVAL_RECORD],
						next_cursor: null
					} satisfies DeviceUninstallHistoryResponse)
				});
			}
			if (after === `${BASE_MS - 60_000}:${REC_2}`) {
				return route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						items: [REMOTE_REMOVAL_RECORD],
						next_cursor: null
					} satisfies DeviceUninstallHistoryResponse)
				});
			}
			return route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [LOCAL_REMOVAL_RECORD, UNKNOWN_ACTOR_RECORD],
					next_cursor: `${BASE_MS - 60_000}:${REC_2}`
				} satisfies DeviceUninstallHistoryResponse)
			});
		});

		const seen = watch(page);

		for (const scheme of ['light', 'dark'] as const) {
			await page.emulateMedia({ colorScheme: scheme });
			await page.goto('/devices', { waitUntil: 'networkidle' });

			await expect(
				page
					.locator('tbody tr', { hasText: 'HARBOUR-ONLINE-01' })
					.getByText('Online', { exact: true })
			).toBeVisible();
			await expect(
				page
					.locator('tbody tr', { hasText: 'HARBOUR-OFFLINE-02' })
					.getByText('Offline', { exact: true })
			).toBeVisible();
			await expect(
				page.locator('tbody tr', { hasText: XSS_HOST }).getByText('Agent removed', { exact: true })
			).toBeVisible();
			await expect(page.getByText(/1 online · 1 agent removed\s+of 3 shown/)).toBeVisible();

			await expectAccessible(page);

			// Fleet view also shows Agent removed separately from Offline.
			await page.getByRole('tab', { name: 'All tenants (Fleet)' }).click();
			await expect(page.getByRole('heading', { name: 'Fleet devices' })).toBeVisible();
			await expect(
				page.locator('tbody tr', { hasText: XSS_HOST }).getByText('Agent removed', { exact: true })
			).toBeVisible();
			await expect(
				page
					.locator('tbody tr', { hasText: 'HARBOUR-OFFLINE-02' })
					.getByText('Offline', { exact: true })
			).toBeVisible();
			await expectAccessible(page);

			// Uninstall history tab: untrusted plain-text actor + Unknown fallback + pagination.
			await page.getByRole('tab', { name: 'Uninstall history' }).click();
			await expect(
				page.getByRole('heading', { name: 'Confirmed uninstall history' })
			).toBeVisible();
			await expect(page.getByText(XSS_ACTOR)).toBeVisible();
			await expect(page.getByText('S-1-5-21-1001')).toBeVisible();
			await expect(
				page.locator('tbody tr', { hasText: 'LAB-KIOSK-02' }).getByText('Unknown', { exact: true })
			).toBeVisible();
			await expectAccessible(page);
		}

		// Load next page with composite cursor and test source filter.
		await page.getByRole('button', { name: 'Load more history' }).click();
		await expect(page.getByText('Alice Admin')).toBeVisible();
		await expect(page.getByText('Remote service command')).toBeVisible();
		expect(seenHistoryUrls.some((u) => u.includes('%3A'))).toBe(true);

		await page.getByLabel('Source').selectOption('remote_operator');
		await expect(page.getByText('1 confirmed removal loaded')).toBeVisible();
		await expect(page.getByText('Alice Admin')).toBeVisible();
		await expect(page.getByText('LAB-KIOSK-02')).toHaveCount(0);

		const xssTriggered = await page.evaluate(() => '__xss' in window);
		expect(xssTriggered).toBe(false);
		const bodyText = await page.locator('main').innerText();
		expect(bodyText).not.toMatch(RULE_ID_RE);

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('gates remote uninstall to admins, enforces step-up dialog, handles pending & 409 conflicts, and disables job creation on agent_removed devices', async ({
		page,
		baseURL
	}) => {
		if (!baseURL) throw new Error('baseURL required');
		const adminSession = makeSession('tenant_admin');
		await seedSignedIn(page, adminSession);

		let stepUpVerified = false;
		let conflictOnNextUninstall = false;
		let currentDevice: DeviceInfo = {
			id: DEV_ONLINE,
			site_id: SITE_A1,
			hostname: 'HARBOUR-ONLINE-01',
			os_family: 'windows',
			os_version: '11 24H2',
			arch: 'x86_64',
			agent_version: '0.1.0',
			ring: 'standard',
			connected: true,
			enrolled_ms: BASE_MS - 3_600_000,
			last_seen_ms: BASE_MS,
			revoked_ms: null,
			enrollment_token_id: null,
			capabilities: {},
			reported_policy_sha256: null,
			last_protocol_version: 1
		};

		const pendingRequest: DeviceUninstallRequestInfo = {
			id: REQ_1,
			device_id: DEV_ONLINE,
			requested_by: OP_ADMIN,
			requested_by_display_name: 'Alice Admin',
			status: 'pending',
			requested_at_ms: BASE_MS,
			dispatched_at_ms: BASE_MS + 100,
			resolved_at_ms: null
		};

		await page.route(`**/api/v1/tenants/${TENANT_A}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(TENANT_INFO)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: SITES, next_cursor: null })
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_ONLINE}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(currentDevice)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_ONLINE}/inventory`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(emptyInventory(DEV_ONLINE, currentDevice.connected))
			})
		);
		await page.route('**/api/v1/session/step-up', (route) => {
			stepUpVerified = true;
			return route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					...adminSession,
					step_up_until_ms: Date.now() + 300_000
				} satisfies SessionInfo)
			});
		});
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_ONLINE}/uninstall`, (route) => {
			if (!stepUpVerified) {
				return route.fulfill({
					status: 403,
					contentType: 'application/json',
					body: JSON.stringify({
						error: 'step_up_required',
						message: 'Fresh verification is required.'
					})
				});
			}
			if (conflictOnNextUninstall) {
				currentDevice = {
					...currentDevice,
					connected: false,
					agent_removed_ms: BASE_MS + 5_000,
					agent_removal: {
						...REMOTE_REMOVAL_RECORD,
						device_id: DEV_ONLINE,
						device_hostname: 'HARBOUR-ONLINE-01',
						confirmed_at_ms: BASE_MS + 5_000
					},
					pending_uninstall_request: undefined
				};
				return route.fulfill({
					status: 409,
					contentType: 'application/json',
					body: JSON.stringify({
						error: 'device_already_removed',
						message: 'This device has already been removed.'
					})
				});
			}
			currentDevice = { ...currentDevice, pending_uninstall_request: pendingRequest };
			return route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					request: pendingRequest,
					already_pending: false,
					dispatched: true,
					device_connected: true,
					agent_supports_uninstall: true
				} satisfies DeviceUninstallRequestResponse)
			});
		});

		const seen = watch(page);

		// 1. Open active device as tenant_admin and trigger step-up remote uninstall.
		await page.goto(`/devices/${TENANT_A}/${DEV_ONLINE}`, { waitUntil: 'networkidle' });
		await expect(page.getByRole('button', { name: 'Uninstall agent' })).toBeVisible();

		await page.getByRole('button', { name: 'Uninstall agent' }).click();
		await expect(page.getByRole('heading', { name: 'Uninstall agent' })).toBeVisible();
		await page.getByRole('button', { name: 'Confirm uninstall' }).click();

		// Step-up dialog opens automatically on 403 step_up_required.
		await expect(page.getByRole('heading', { name: 'Confirm your identity' })).toBeVisible();
		await expect(
			page.getByText(
				'A fresh second-factor check is required to uninstall the agent from this device.'
			)
		).toBeVisible();
		await page.getByLabel('Six-digit authenticator code').fill('123456');
		await page.getByRole('button', { name: 'Verify code' }).click();

		// Pending state displays cleanly while device status stays Online until confirmed.
		await expect(page.locator('[data-pending-uninstall-banner="true"]')).toBeVisible();
		await expect(page.locator('[data-pending-uninstall-banner="true"]')).toContainText(
			'Alice Admin'
		);
		await expect(page.getByText('Online', { exact: true })).toBeVisible();

		// 2. Trigger 409 device_already_removed -> UI recovers cleanly into confirmed Agent removed view.
		conflictOnNextUninstall = true;
		await page.getByRole('button', { name: 'Uninstall agent' }).click();
		await page.getByRole('button', { name: 'Confirm uninstall' }).click();

		await expect(
			page.getByText('This device has already reported that its agent was removed.')
		).toBeVisible();
		await expect(page.locator('[data-agent-removed-banner="true"]')).toBeVisible();
		await expect(page.locator('[data-agent-removal-details="true"]')).toBeVisible();
		await expect(page.locator('[data-agent-removal-details="true"]')).toContainText('Alice Admin');
		await expect(page.locator('[data-agent-removal-details="true"]')).toContainText(
			'Remote operator'
		);
		await expect(page.locator('[data-agent-removal-details="true"]')).toContainText(
			'Remote service command'
		);
		// Confirmed agent_removed device MUST NOT show offline banner, hides Uninstall agent, and disables Run script.
		await expect(page.getByText('This device is currently offline.')).toHaveCount(0);
		await expect(page.getByRole('button', { name: 'Uninstall agent' })).toHaveCount(0);
		await expect(page.getByRole('button', { name: 'Run script' })).toBeDisabled();

		for (const scheme of ['light', 'dark'] as const) {
			await page.emulateMedia({ colorScheme: scheme });
			await expectAccessible(page);
		}

		const detailText = await page.locator('main').innerText();
		expect(detailText).not.toMatch(RULE_ID_RE);

		// 3. On /jobs ad-hoc runner, agent_removed devices have disabled target checkboxes.
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: DEV_ONLINE,
							site_id: SITE_A1,
							hostname: 'HARBOUR-ONLINE-01',
							os_family: 'windows',
							os_version: '11 24H2',
							arch: 'x86_64',
							agent_version: '0.1.0',
							ring: 'standard',
							connected: false,
							enrolled_ms: BASE_MS - 3_600_000,
							last_seen_ms: BASE_MS,
							revoked_ms: null,
							agent_removed_ms: BASE_MS + 5_000
						}
					],
					next_cursor: null
				})
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null })
			})
		);
		await page.goto('/jobs', { waitUntil: 'networkidle' });
		await page.getByRole('button', { name: 'Run ad-hoc script' }).click();
		const targetCheckbox = page.getByRole('checkbox', { name: /HARBOUR-ONLINE-01/ });
		await expect(targetCheckbox).toBeDisabled();
		await expect(
			page.getByText('Devices marked Agent removed cannot receive new jobs.')
		).toBeVisible();

		// Note: the mocked 403/409 responses above trigger browser network console errors by design,
		// so assert zero foreign requests here (console error assertions run on clean views).
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('hides Uninstall agent from technician and auditor roles on active devices', async ({
		page,
		baseURL
	}) => {
		if (!baseURL) throw new Error('baseURL required');
		const activeDevice: DeviceInfo = {
			id: DEV_ONLINE,
			site_id: SITE_A1,
			hostname: 'HARBOUR-ONLINE-01',
			os_family: 'windows',
			os_version: '11 24H2',
			arch: 'x86_64',
			agent_version: '0.1.0',
			ring: 'standard',
			connected: true,
			enrolled_ms: BASE_MS - 3_600_000,
			last_seen_ms: BASE_MS,
			revoked_ms: null,
			enrollment_token_id: null,
			capabilities: {},
			reported_policy_sha256: null,
			last_protocol_version: 1
		};

		for (const role of ['technician', 'auditor'] as const) {
			await page.unrouteAll({ behavior: 'ignoreErrors' });
			const session = makeSession(role);
			await seedSignedIn(page, session);
			await page.route(`**/api/v1/tenants/${TENANT_A}`, (route) =>
				route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({ ...TENANT_INFO, role })
				})
			);
			await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
				route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({ items: SITES, next_cursor: null })
				})
			);
			await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_ONLINE}`, (route) =>
				route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify(activeDevice)
				})
			);
			await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_ONLINE}/inventory`, (route) =>
				route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify(emptyInventory(DEV_ONLINE, true))
				})
			);

			const seen = watch(page);
			await page.goto(`/devices/${TENANT_A}/${DEV_ONLINE}`, { waitUntil: 'networkidle' });
			await expect(page.getByRole('heading', { name: 'HARBOUR-ONLINE-01' })).toBeVisible();
			await expect(page.getByRole('button', { name: 'Uninstall agent' })).toHaveCount(0);
			await expect(page.getByRole('button', { name: 'Revoke device' })).toHaveCount(0);
			expect(seen.errors).toEqual([]);
			expect(seen.foreign(baseURL)).toEqual([]);
		}
	});

	test('renders agent_removed alerts cleanly on /alerts in light & dark themes with plain-text detail and zero rule IDs', async ({
		page,
		baseURL
	}) => {
		if (!baseURL) throw new Error('baseURL required');
		const session = makeSession('tenant_admin');
		await seedSignedIn(page, session);

		const localAlert: AlertSummary = {
			id: ALERT_LOCAL,
			tenant_id: TENANT_A,
			tenant_name: 'Harbour Clinic',
			site_id: SITE_A1,
			site_name: 'Harbour North',
			device_id: DEV_REMOVED,
			device_hostname: XSS_HOST,
			kind: 'agent_removed',
			severity: 'high',
			state: 'open',
			effective_status: 'open',
			flapping: false,
			flapping_since_ms: null,
			observation_stale: false,
			observation_stale_ms: null,
			title: 'Agent removed locally',
			occurrences: 1,
			reopen_count: 0,
			opened_ms: BASE_MS,
			last_seen_ms: BASE_MS,
			acknowledged_by: null,
			acknowledged_ms: null,
			resolved_ms: null,
			resolved_reason: null,
			last_event_id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee1',
			last_event_seq: 1,
			version: 1,
			offline_member_count: 0
		};

		const remoteAlert: AlertSummary = {
			...localAlert,
			id: ALERT_REMOTE,
			device_id: DEV_ONLINE,
			device_hostname: 'HARBOUR-ONLINE-01',
			severity: 'warning',
			title: 'Agent removed by operator',
			opened_ms: BASE_MS - 30_000,
			last_seen_ms: BASE_MS - 30_000,
			last_event_id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee2'
		};

		const localDetail: AlertDetailResponse = {
			alert: localAlert,
			detail: {
				actor_kind: 'windows_account',
				actor_name: XSS_ACTOR,
				actor_sid: 'S-1-5-21-1001',
				confirmed_at_ms: BASE_MS,
				mechanism: 'script',
				report_id: REP_1,
				reported_at_ms: BASE_MS - 5_000,
				source: 'local',
				time_source: 'server_estimate'
			},
			acknowledged_note: null,
			events: [
				{
					id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee1',
					alert_id: ALERT_LOCAL,
					seq: 1,
					event_kind: 'opened',
					state_after: 'open',
					severity: 'high',
					flapping: false,
					suppressed: false,
					actor_kind: 'device',
					actor_id: DEV_REMOVED,
					detail: {
						actor_kind: 'windows_account',
						actor_name: XSS_ACTOR,
						source: 'local',
						mechanism: 'script'
					},
					occurred_ms: BASE_MS,
					notify_eligible: true
				}
			],
			events_truncated: false,
			offline_members: [],
			offline_members_truncated: false
		};

		await page.route('**/api/v1/fleet/alerts**', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					totals: { open: 2, acknowledged: 0, suppressed: 0, resolved: 0 },
					alerts: [localAlert, remoteAlert],
					next_cursor: null
				} satisfies AlertListResponse)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/alerts/${ALERT_LOCAL}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(localDetail)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/alerts/${ALERT_LOCAL}/deliveries**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ deliveries: [], truncated: false })
			})
		);

		const seen = watch(page);
		await page.goto('/alerts', { waitUntil: 'networkidle' });

		// Agent removed is selectable in Kind filter dropdown and renders both alerts cleanly.
		await expect(page.locator('#alerts-kind-filter option[value="agent_removed"]')).toHaveText(
			'Agent removed'
		);
		await expect(page.getByText('Agent removed locally')).toBeVisible();
		await expect(page.getByText('Agent removed by operator')).toBeVisible();

		// Open local removal incident detail.
		await page
			.locator(`[data-alert-row="${ALERT_LOCAL}"]`)
			.getByRole('button', { name: 'Inspect' })
			.click();
		const detailPanel = page.locator('[data-alert-detail-panel="true"]');
		await expect(detailPanel).toBeVisible();
		await expect(detailPanel.locator('[data-alert-structured-detail="true"]')).toContainText(
			'Local uninstall'
		);
		await expect(detailPanel.locator('[data-alert-structured-detail="true"]')).toContainText(
			'Uninstall script'
		);
		await expect(detailPanel.locator('[data-alert-structured-detail="true"]')).toContainText(
			'Windows account'
		);
		await expect(detailPanel.locator('[data-alert-structured-detail="true"]')).toContainText(
			XSS_ACTOR
		);
		await expect(detailPanel.locator('[data-alert-structured-detail="true"]')).toContainText(
			'S-1-5-21-1001'
		);

		for (const scheme of ['light', 'dark'] as const) {
			await page.emulateMedia({ colorScheme: scheme });
			await expectAccessible(page);
		}

		const xssTriggered = await page.evaluate(() => '__xss' in window);
		expect(xssTriggered).toBe(false);
		const pageText = await page.locator('main').innerText();
		expect(pageText).not.toMatch(RULE_ID_RE);

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
});
