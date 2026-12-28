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
	FleetDeviceInfo,
	Page as ApiPage,
	RemoteAccessCatalogEntry,
	RustDeskConnectRequest,
	RustDeskConnectResponse,
	SessionInfo,
	SiteInfo,
	TenantInfo,
	TenantRemoteAccessPolicyResponse,
	TenantSummary,
	UpdateTenantRemoteAccessPolicyRequest
} from '../src/lib/api/types.ts';
import { seedSignedMode } from './lib/signed-mode.ts';
import { watch, WCAG_TAGS } from './lib/watch.ts';

// Deterministic mocked browser tests for P2.6 Session 4:
// - Tenant remote-access allowlist & RustDesk relay policy UI (light/dark, axe WCAG 2.2 AA,
//   client-side validation, save, step-up replay on 403 step_up_required, role read-only views).
// - Device detail remote-access summary (fresh trusted match, untrusted/mismatched relay, stale,
//   absent observation, plain-text rendering of untrusted endpoint strings).
// - `unapproved_remote_access` alert filtering & structured plain-text incident detail rendering.

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const TENANT_ARCHIVED = '22222222-2222-4222-8222-222222222222';
const SITE_A1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1';
const DEV_MATCH = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd1';
const DEV_MISMATCH = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd2';
const DEV_EMPTY = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd3';
const OP_ADMIN = '00000000-0000-4000-8000-000000000001';
const ALERT_RA = '66666666-6666-4666-8666-666666666661';

const NOW_MS = Date.now();
const RULE_ID_RE = /\b(?:PR|MT|AL|TM|OA|DF|IN)-\d+/;

const SAMPLE_CATALOG: RemoteAccessCatalogEntry[] = [
	{ product_id: 'action1', display_name: 'Action1', supports_tenant_relay_exception: false },
	{ product_id: 'anydesk', display_name: 'AnyDesk', supports_tenant_relay_exception: false },
	{ product_id: 'atera', display_name: 'Atera', supports_tenant_relay_exception: false },
	{
		product_id: 'beyondtrust_rs',
		display_name: 'BeyondTrust Remote Support',
		supports_tenant_relay_exception: false
	},
	{
		product_id: 'chrome_remote_desktop',
		display_name: 'Chrome Remote Desktop',
		supports_tenant_relay_exception: false
	},
	{ product_id: 'datto_rmm', display_name: 'Datto RMM', supports_tenant_relay_exception: false },
	{ product_id: 'dwservice', display_name: 'DWService', supports_tenant_relay_exception: false },
	{
		product_id: 'goto_resolve',
		display_name: 'GoTo Resolve',
		supports_tenant_relay_exception: false
	},
	{ product_id: 'kaseya_vsa', display_name: 'Kaseya VSA', supports_tenant_relay_exception: false },
	{ product_id: 'logmein', display_name: 'LogMeIn', supports_tenant_relay_exception: false },
	{
		product_id: 'meshcentral',
		display_name: 'MeshCentral',
		supports_tenant_relay_exception: false
	},
	{ product_id: 'ninjaone', display_name: 'NinjaOne', supports_tenant_relay_exception: false },
	{ product_id: 'parsec', display_name: 'Parsec', supports_tenant_relay_exception: false },
	{ product_id: 'realvnc', display_name: 'RealVNC', supports_tenant_relay_exception: false },
	{ product_id: 'rustdesk', display_name: 'RustDesk', supports_tenant_relay_exception: true },
	{
		product_id: 'screenconnect',
		display_name: 'ScreenConnect (ConnectWise Control)',
		supports_tenant_relay_exception: false
	},
	{ product_id: 'simplehelp', display_name: 'SimpleHelp', supports_tenant_relay_exception: false },
	{ product_id: 'splashtop', display_name: 'Splashtop', supports_tenant_relay_exception: false },
	{
		product_id: 'tactical_rmm',
		display_name: 'Tactical RMM',
		supports_tenant_relay_exception: false
	},
	{ product_id: 'teamviewer', display_name: 'TeamViewer', supports_tenant_relay_exception: false },
	{ product_id: 'tightvnc', display_name: 'TightVNC', supports_tenant_relay_exception: false },
	{ product_id: 'ultravnc', display_name: 'UltraVNC', supports_tenant_relay_exception: false },
	{
		product_id: 'zoho_assist',
		display_name: 'Zoho Assist',
		supports_tenant_relay_exception: false
	}
];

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

function emptyAlertList(): AlertListResponse {
	return {
		alerts: [],
		next_cursor: null,
		totals: { open: 0, acknowledged: 0, suppressed: 0, resolved: 0 }
	};
}

function emptyInventory(deviceId: string, connected: boolean): DeviceInventory {
	return {
		device_id: deviceId,
		site_id: SITE_A1,
		connected,
		last_seen_ms: NOW_MS,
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

const SITES: SiteInfo[] = [{ id: SITE_A1, name: 'Harbour North', created_ms: NOW_MS - 86_400_000 }];

test.describe('P2.6 remote-access policy, device summary, and alert UI (mocked)', () => {
	test('lets tenant_admin edit allowlist & RustDesk relay with client-side validation and passes WCAG 2.2 AA in light and dark themes', async ({
		page,
		baseURL
	}) => {
		if (!baseURL) throw new Error('baseURL required');
		const session = makeSession('tenant_admin');
		await seedSignedIn(page, session);

		let policy: TenantRemoteAccessPolicyResponse = {
			catalog_version: '2026-12-22',
			catalog: SAMPLE_CATALOG,
			allowed_products: ['screenconnect'],
			rustdesk_relay: null,
			updated_ms: NOW_MS - 60_000
		};
		const putPayloads: UpdateTenantRemoteAccessPolicyRequest[] = [];

		await page.route('**/api/v1/fleet/alerts**', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(emptyAlertList())
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: SITES, next_cursor: null } satisfies ApiPage<SiteInfo>)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/remote-access-policy`, async (route) => {
			if (route.request().method() === 'GET') {
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify(policy)
				});
				return;
			}
			const body = route.request().postDataJSON() as UpdateTenantRemoteAccessPolicyRequest;
			putPayloads.push(body);
			policy = {
				...policy,
				allowed_products: [...body.allowed_products].sort(),
				rustdesk_relay: body.rustdesk_relay,
				updated_ms: NOW_MS
			};
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(policy)
			});
		});

		const seen = watch(page);

		for (const scheme of ['light', 'dark'] as const) {
			await page.emulateMedia({ colorScheme: scheme });
			await page.goto('/alerts?tab=remote_access', { waitUntil: 'networkidle' });

			await expect(
				page.getByRole('heading', { name: 'Remote-access policy — Harbour Clinic' })
			).toBeVisible();
			await expect(page.locator('[data-catalog-version="2026-12-22"]')).toBeVisible();
			await expect(page.locator('[data-allowlist-count="true"]')).toContainText(
				'1 of 23 monitored products allowlisted'
			);
			await expectAccessible(page);
		}

		// Filter monitored products & check AnyDesk.
		await page.getByLabel('Filter monitored products').fill('anydesk');
		await expect(page.locator('[data-catalog-product="anydesk"]')).toBeVisible();
		await expect(page.locator('[data-catalog-product="teamviewer"]')).toHaveCount(0);
		await page.locator('[data-catalog-product="anydesk"] input[type="checkbox"]').check();
		await page.getByLabel('Filter monitored products').fill('');

		// Enable RustDesk relay and test client-side validation errors first.
		await page.getByLabel('Configure tenant RustDesk relay identity').check();
		await page.getByLabel('Relay host').fill('https://bad.example.com');
		await page.getByLabel('Port', { exact: true }).fill('70000');
		await page.getByLabel('Server public key').fill('');
		await page.getByRole('button', { name: 'Save remote-access policy' }).click();

		await expect(page.locator('#rustdesk-relay-host-error')).toBeVisible();
		await expect(page.locator('#rustdesk-relay-port-error')).toBeVisible();
		await expect(page.locator('#rustdesk-relay-key-error')).toBeVisible();
		expect(putPayloads).toHaveLength(0);

		// Enter valid relay values (uppercase + trailing dot normalized client-side) and save.
		await page.getByLabel('Relay host').fill('Relay.Harbour.Example.');
		await page.getByLabel('Port', { exact: true }).fill('21116');
		await page.getByLabel('Server public key').fill('SyntheticPubKey1234567890+/=');
		await page.getByRole('button', { name: 'Save remote-access policy' }).click();

		await expect(page.locator('[data-remote-access-status-notice="ok"]')).toContainText(
			'Remote-access policy saved.'
		);
		expect(putPayloads).toEqual([
			{
				allowed_products: ['anydesk', 'screenconnect'],
				rustdesk_relay: {
					host: 'relay.harbour.example',
					port: 21116,
					public_key: 'SyntheticPubKey1234567890+/='
				}
			}
		]);

		const bodyText = await page.locator('main').innerText();
		expect(bodyText).not.toMatch(RULE_ID_RE);
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('replays PUT /remote-access-policy cleanly through StepUpDialog when server answers 403 step_up_required', async ({
		page,
		baseURL
	}) => {
		if (!baseURL) throw new Error('baseURL required');
		const session = makeSession('tenant_admin');
		await seedSignedIn(page, session);

		let stepUpDone = false;
		let putCalls = 0;
		let policy: TenantRemoteAccessPolicyResponse = {
			catalog_version: '2026-12-22',
			catalog: SAMPLE_CATALOG,
			allowed_products: [],
			rustdesk_relay: null,
			updated_ms: NOW_MS - 60_000
		};

		await page.route('**/api/v1/fleet/alerts**', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(emptyAlertList())
			})
		);
		await page.route('**/api/v1/session/step-up', (route) => {
			stepUpDone = true;
			return route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					...session,
					step_up_until_ms: Date.now() + 300_000
				} satisfies SessionInfo)
			});
		});
		await page.route(`**/api/v1/tenants/${TENANT_A}/remote-access-policy`, async (route) => {
			if (route.request().method() === 'GET') {
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify(policy)
				});
				return;
			}
			putCalls += 1;
			if (!stepUpDone) {
				await route.fulfill({
					status: 403,
					contentType: 'application/json',
					body: JSON.stringify({
						error: 'step_up_required',
						message: 'Fresh verification is required.'
					})
				});
				return;
			}
			const body = route.request().postDataJSON() as UpdateTenantRemoteAccessPolicyRequest;
			policy = {
				...policy,
				allowed_products: [...body.allowed_products].sort(),
				rustdesk_relay: body.rustdesk_relay,
				updated_ms: NOW_MS
			};
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(policy)
			});
		});

		const seen = watch(page);
		await page.goto('/alerts?tab=remote_access', { waitUntil: 'networkidle' });
		await page.locator('[data-catalog-product="teamviewer"] input[type="checkbox"]').check();
		await page.getByRole('button', { name: 'Save remote-access policy' }).click();

		await expect(page.getByRole('heading', { name: 'Confirm your identity' })).toBeVisible();
		await page.getByLabel('Six-digit authenticator code').fill('123456');
		await page.getByRole('button', { name: 'Verify code' }).click();

		await expect(page.locator('[data-remote-access-status-notice="ok"]')).toContainText(
			'Remote-access policy saved.'
		);
		expect(putCalls).toBe(2);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('shows read-only remote-access policy view for technician, auditor, and archived tenant', async ({
		page,
		baseURL
	}) => {
		if (!baseURL) throw new Error('baseURL required');

		const policy: TenantRemoteAccessPolicyResponse = {
			catalog_version: '2026-12-22',
			catalog: SAMPLE_CATALOG,
			allowed_products: ['screenconnect'],
			rustdesk_relay: {
				host: 'relay.harbour.example',
				port: 21116,
				public_key: 'SyntheticPubKey123456=='
			},
			updated_ms: NOW_MS - 60_000
		};

		for (const role of ['technician', 'auditor'] as const) {
			await page.unrouteAll({ behavior: 'ignoreErrors' });
			const session = makeSession(role);
			await seedSignedIn(page, session);
			await page.route('**/api/v1/fleet/alerts**', (route) =>
				route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify(emptyAlertList())
				})
			);
			await page.route(`**/api/v1/tenants/${TENANT_A}/remote-access-policy`, (route) =>
				route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify(policy)
				})
			);

			const seen = watch(page);
			await page.goto('/alerts?tab=remote_access', { waitUntil: 'networkidle' });
			await expect(page.locator('[data-remote-access-readonly-notice="true"]')).toBeVisible();
			await expect(page.locator('[data-remote-access-policy-form="true"]')).toHaveCount(0);
			await expect(page.locator('[data-ro-rustdesk-relay="true"]')).toContainText(
				'relay.harbour.example'
			);
			await expect(page.locator('[data-remote-access-readonly-table="true"]')).toContainText(
				'Allowlisted'
			);
			await expect(page.locator('[data-remote-access-readonly-table="true"]')).toContainText(
				'Allowed on tenant relay'
			);
			await expectAccessible(page);
			expect(seen.errors).toEqual([]);
			expect(seen.foreign(baseURL)).toEqual([]);
		}

		// Archived tenant viewed by super_admin is also strictly read-only.
		await page.unrouteAll({ behavior: 'ignoreErrors' });
		const saSession = makeSession('super_admin', []);
		await seedSignedIn(page, saSession);
		await page.route('**/api/v1/tenants', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: TENANT_ARCHIVED,
							name: 'Archived Clinic',
							archived: true,
							sites: 1,
							devices: 0,
							signed_script_mode: false
						} satisfies TenantSummary
					],
					next_cursor: null
				})
			})
		);
		await page.route('**/api/v1/fleet/alerts**', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(emptyAlertList())
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_ARCHIVED}/remote-access-policy`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(policy)
			})
		);

		const seen = watch(page);
		await page.goto('/alerts?tab=remote_access', { waitUntil: 'networkidle' });
		await expect(page.locator('[data-remote-access-archived-notice="true"]')).toBeVisible();
		await expect(page.locator('[data-remote-access-policy-form="true"]')).toHaveCount(0);
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('renders device remote-access summary (trusted, mismatched, stale, and empty) strictly as plain text in both themes', async ({
		page,
		baseURL
	}) => {
		if (!baseURL) throw new Error('baseURL required');
		const session = makeSession('tenant_admin');
		await seedSignedIn(page, session);

		const xssVersion = '1.3.9-<img src=x onerror="window.__xss=1">';
		const devices: Record<string, DeviceInfo> = {
			[DEV_MATCH]: {
				id: DEV_MATCH,
				site_id: SITE_A1,
				hostname: 'HARBOUR-RD-TRUSTED',
				os_family: 'windows',
				os_version: '11 24H2',
				arch: 'x86_64',
				agent_version: '0.1.0',
				ring: 'standard',
				connected: true,
				enrolled_ms: NOW_MS - 3_600_000,
				last_seen_ms: NOW_MS,
				revoked_ms: null,
				enrollment_token_id: null,
				capabilities: {},
				reported_policy_sha256: null,
				last_protocol_version: 1,
				remote_access: {
					collected_at_ms: NOW_MS - 5_000,
					time_source: 'server_estimate',
					received_at_ms: NOW_MS - 2_000,
					processes_status: 'ok',
					running_process_count: 64,
					rustdesk_status: 'configured',
					rustdesk_server_host: 'relay.harbour.example',
					rustdesk_server_port: 21116,
					rustdesk_relay_host: null,
					rustdesk_public_key: 'SyntheticPubKey123456==',
					rustdesk_relay_verdict: 'trusted_match',
					rustdesk_client_id: '123456789',
					rustdesk_client_id_withheld: false,
					rustdesk_client_id_problem: null,
					rustdesk_service_version: xssVersion,
					rustdesk_service_state: 'stopped'
				}
			},
			[DEV_MISMATCH]: {
				id: DEV_MISMATCH,
				site_id: SITE_A1,
				hostname: 'HARBOUR-RD-MISMATCH',
				os_family: 'windows',
				os_version: '11 24H2',
				arch: 'x86_64',
				agent_version: '0.1.0',
				ring: 'standard',
				connected: true,
				enrolled_ms: NOW_MS - 3_600_000,
				last_seen_ms: NOW_MS,
				revoked_ms: null,
				enrollment_token_id: null,
				capabilities: {},
				reported_policy_sha256: null,
				last_protocol_version: 1,
				remote_access: {
					collected_at_ms: NOW_MS - 900_000,
					time_source: 'device_wall_clock',
					received_at_ms: NOW_MS - 800_000,
					processes_status: 'partial',
					running_process_count: 512,
					rustdesk_status: 'configured',
					rustdesk_server_host: 'rogue-relay.example.net',
					rustdesk_server_port: 21116,
					rustdesk_relay_host: 'rogue-hbbr.example.net',
					rustdesk_public_key: 'RogueKey999==',
					rustdesk_relay_verdict: 'host_mismatch',
					rustdesk_client_id: null,
					rustdesk_client_id_withheld: false,
					rustdesk_client_id_problem: 'not_trusted',
					rustdesk_service_version: null,
					rustdesk_service_state: null
				}
			},
			[DEV_EMPTY]: {
				id: DEV_EMPTY,
				site_id: SITE_A1,
				hostname: 'HARBOUR-NO-RA',
				os_family: 'windows',
				os_version: '11 24H2',
				arch: 'x86_64',
				agent_version: '0.1.0',
				ring: 'standard',
				connected: true,
				enrolled_ms: NOW_MS - 3_600_000,
				last_seen_ms: NOW_MS,
				revoked_ms: null,
				enrollment_token_id: null,
				capabilities: {},
				reported_policy_sha256: null,
				last_protocol_version: 1
			}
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
		for (const [id, dev] of Object.entries(devices)) {
			await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${id}`, (route) =>
				route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify(dev)
				})
			);
			await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${id}/inventory`, (route) =>
				route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify(emptyInventory(id, true))
				})
			);
		}

		const seen = watch(page);

		// Trusted match in light + dark themes + plain-text untrusted version check.
		for (const scheme of ['light', 'dark'] as const) {
			await page.emulateMedia({ colorScheme: scheme });
			await page.goto(`/devices/${TENANT_A}/${DEV_MATCH}`, { waitUntil: 'networkidle' });
			const raSection = page.locator('[data-device-remote-access="true"]');
			await expect(raSection).toBeVisible();
			await expect(raSection.locator('[data-remote-access-freshness="fresh"]')).toBeVisible();
			await expect(raSection.locator('[data-rustdesk-verdict="trusted_match"]')).toContainText(
				'Trusted tenant relay'
			);
			await expect(raSection).toContainText('relay.harbour.example:21116');
			await expect(raSection).toContainText(xssVersion);
			await expect(raSection.getByTestId('rustdesk-service')).toContainText('Stopped');
			await expect(raSection.getByTestId('rustdesk-id-missing')).toHaveCount(0);
			await expectAccessible(page);
		}

		// Mismatched + stale device shows critical verdict notice and Stale badge.
		await page.goto(`/devices/${TENANT_A}/${DEV_MISMATCH}`, { waitUntil: 'networkidle' });
		const mismatchSection = page.locator('[data-device-remote-access="true"]');
		await expect(mismatchSection.locator('[data-remote-access-freshness="stale"]')).toBeVisible();
		await expect(mismatchSection.locator('[data-rustdesk-verdict="host_mismatch"]')).toContainText(
			'Relay host mismatch'
		);
		await expect(mismatchSection.locator('[data-rustdesk-verdict-notice="true"]')).toBeVisible();
		await expect(mismatchSection).toContainText('rogue-relay.example.net:21116');
		await expect(mismatchSection).toContainText('rogue-hbbr.example.net');
		// Why there is no ID, and nothing about a service that an older agent did not report.
		await expect(mismatchSection.getByTestId('rustdesk-id-missing')).toContainText(
			'did not start RustDesk'
		);
		await expect(mismatchSection.getByTestId('rustdesk-service')).toHaveCount(0);
		await expectAccessible(page);

		// Device with no remote-access observation shows clean empty state.
		await page.goto(`/devices/${TENANT_A}/${DEV_EMPTY}`, { waitUntil: 'networkidle' });
		await expect(page.locator('[data-device-remote-access-empty="true"]')).toBeVisible();

		const xssTriggered = await page.evaluate(() => '__xss' in window);
		expect(xssTriggered).toBe(false);
		const bodyText = await page.locator('main').innerText();
		expect(bodyText).not.toMatch(RULE_ID_RE);
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('renders unapproved_remote_access alert detail cleanly as plain text and links to tenant allowlist', async ({
		page,
		baseURL
	}) => {
		if (!baseURL) throw new Error('baseURL required');
		const session = makeSession('tenant_admin');
		await seedSignedIn(page, session);

		const xssEvidence = 'installed_software: AnyDesk <script>window.__xss=1</script>';
		const raAlert: AlertSummary = {
			id: ALERT_RA,
			tenant_id: TENANT_A,
			tenant_name: 'Harbour Clinic',
			site_id: SITE_A1,
			site_name: 'Harbour North',
			device_id: DEV_MISMATCH,
			device_hostname: 'HARBOUR-RD-MISMATCH',
			kind: 'unapproved_remote_access',
			severity: 'high',
			state: 'open',
			effective_status: 'open',
			flapping: false,
			flapping_since_ms: null,
			observation_stale: false,
			observation_stale_ms: null,
			title: '2 unapproved remote-access products detected',
			occurrences: 1,
			reopen_count: 0,
			opened_ms: NOW_MS - 120_000,
			last_seen_ms: NOW_MS - 30_000,
			acknowledged_by: null,
			acknowledged_ms: null,
			resolved_ms: null,
			resolved_reason: null,
			last_event_id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee1',
			last_event_seq: 1,
			version: 1,
			offline_member_count: 0
		};

		const raDetail: AlertDetailResponse = {
			alert: raAlert,
			detail: {
				catalog_version: '2026-12-22',
				evidence_sources: ['installed_software', 'running_processes', 'services'],
				tracked_sources: ['installed_software', 'running_processes', 'services'],
				unapproved_product_count: 2,
				products: [
					{
						product_id: 'anydesk',
						display_name: 'AnyDesk',
						evidence_sources: ['installed_software', 'running_processes'],
						evidence: [xssEvidence, 'running_processes: anydesk.exe']
					},
					{
						product_id: 'rustdesk',
						display_name: 'RustDesk',
						evidence_sources: ['services'],
						evidence: ['services: RustDesk'],
						rustdesk_relay_verdict: 'host_mismatch',
						rustdesk_observation_status: 'configured'
					}
				]
			},
			acknowledged_note: null,
			events: [
				{
					id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee1',
					alert_id: ALERT_RA,
					seq: 1,
					event_kind: 'opened',
					state_after: 'open',
					severity: 'high',
					flapping: false,
					suppressed: false,
					actor_kind: 'system',
					actor_id: null,
					detail: {
						evidence_sources: ['installed_software', 'running_processes', 'services'],
						unapproved_product_count: 2
					},
					occurred_ms: NOW_MS - 120_000,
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
					alerts: [raAlert],
					next_cursor: null,
					totals: { open: 1, acknowledged: 0, suppressed: 0, resolved: 0 }
				} satisfies AlertListResponse)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/alerts/${ALERT_RA}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(raDetail)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/alerts/${ALERT_RA}/deliveries**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ deliveries: [], truncated: false })
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/remote-access-policy`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					catalog_version: '2026-12-22',
					catalog: SAMPLE_CATALOG,
					allowed_products: [],
					rustdesk_relay: null,
					updated_ms: NOW_MS
				} satisfies TenantRemoteAccessPolicyResponse)
			})
		);

		const seen = watch(page);
		await page.goto('/alerts', { waitUntil: 'networkidle' });

		// Verify Kind dropdown includes `Unapproved remote access`.
		await page.getByLabel('Kind').selectOption('unapproved_remote_access');
		await page.locator(`[data-inspect-alert="${ALERT_RA}"]`).click();

		const raPanel = page.locator('[data-unapproved-remote-access-detail="true"]');
		await expect(raPanel).toBeVisible();
		await expect(raPanel).toContainText('AnyDesk');
		await expect(raPanel).toContainText('RustDesk');
		await expect(raPanel).toContainText('Installed software');
		await expect(raPanel).toContainText('Running processes');
		await expect(raPanel).toContainText('Windows services');
		await expect(raPanel).toContainText('Relay host mismatch');
		await expect(raPanel).toContainText(xssEvidence);

		for (const scheme of ['light', 'dark'] as const) {
			await page.emulateMedia({ colorScheme: scheme });
			await expectAccessible(page);
		}

		// Jump straight to tenant allowlist from the incident detail panel.
		await raPanel.getByRole('button', { name: 'Manage tenant allowlist' }).click();
		await expect(
			page.getByRole('heading', { name: 'Remote-access policy — Harbour Clinic' })
		).toBeVisible();

		const xssTriggered = await page.evaluate(() => '__xss' in window);
		expect(xssTriggered).toBe(false);
		const bodyText = await page.locator('main').innerText();
		expect(bodyText).not.toMatch(RULE_ID_RE);
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
});

async function installRustDeskLaunchCapture(page: Page) {
	await page.addInitScript(() => {
		const w = window as unknown as { __rustdeskLaunches?: string[] };
		w.__rustdeskLaunches = [];
		const origClick = HTMLAnchorElement.prototype.click;
		HTMLAnchorElement.prototype.click = function (...args: unknown[]) {
			const href = this.getAttribute('href') ?? '';
			if (href.startsWith('rustdesk://')) {
				w.__rustdeskLaunches?.push(href);
				return;
			}
			return origClick.apply(this, args as []);
		};
		document.addEventListener(
			'click',
			(event) => {
				const target = event.target as Element | null;
				const anchor = target?.closest?.('a[href^="rustdesk://"]');
				if (anchor) {
					event.preventDefault();
					const href = anchor.getAttribute('href') ?? '';
					if (href) w.__rustdeskLaunches?.push(href);
				}
			},
			true
		);
	});
}

async function readCapturedLaunches(page: Page): Promise<string[]> {
	return await page.evaluate(() => {
		const w = window as unknown as { __rustdeskLaunches?: string[] };
		return [...(w.__rustdeskLaunches ?? [])];
	});
}

test.describe('P4.1b audited RustDesk connect dialog, device rows, and safety invariants (mocked)', () => {
	const TENANT_B = '33333333-3333-4333-8333-333333333333';
	const SITE_B1 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1';
	const DEV_HEALTHY = 'dddddddd-dddd-4ddd-8ddd-dddddddddd11';
	const DEV_STOPPED = 'dddddddd-dddd-4ddd-8ddd-dddddddddd12';
	const DEV_AMBIGUOUS = 'dddddddd-dddd-4ddd-8ddd-dddddddddd13';
	const DEV_REVOKED = 'dddddddd-dddd-4ddd-8ddd-dddddddddd14';
	const DEV_REMOVED = 'dddddddd-dddd-4ddd-8ddd-dddddddddd15';
	const DEV_B_AUDIT = 'dddddddd-dddd-4ddd-8ddd-dddddddddd16';

	function makeDevice(
		id: string,
		hostname: string,
		remoteAccess: DeviceInfo['remote_access'],
		extra: Partial<DeviceInfo> = {}
	): DeviceInfo {
		return {
			id,
			site_id: SITE_A1,
			hostname,
			os_family: 'windows',
			os_version: '11 24H2',
			arch: 'x86_64',
			agent_version: '0.1.0',
			ring: 'standard',
			connected: true,
			enrolled_ms: NOW_MS - 3_600_000,
			last_seen_ms: NOW_MS,
			revoked_ms: null,
			agent_removed_ms: null,
			enrollment_token_id: null,
			capabilities: {},
			reported_policy_sha256: null,
			last_protocol_version: 1,
			remote_access: remoteAccess,
			...extra
		};
	}

	test('supports Connect from Tenant and Fleet rows with per-row Fleet role gating, leading-zero URI launch, WCAG 2.2 AA in light+dark, and Escape close clearing state', async ({
		page,
		baseURL
	}) => {
		if (!baseURL) throw new Error('baseURL required');
		await installRustDeskLaunchCapture(page);

		// Multi-tenant operator: technician in Tenant A (may connect), auditor in Tenant B (must NOT connect).
		const session = makeSession('technician', [
			{ tenant_id: TENANT_A, name: 'Harbour Clinic', role: 'technician' },
			{ tenant_id: TENANT_B, name: 'North Audit Co', role: 'auditor' }
		]);
		await seedSignedIn(page, session);

		const tenantDevices: DeviceSummary[] = [
			{
				id: DEV_HEALTHY,
				site_id: SITE_A1,
				hostname: 'HARBOUR-FRONT-01',
				os_family: 'windows',
				os_version: '11 24H2',
				arch: 'x86_64',
				agent_version: '0.1.0',
				ring: 'standard',
				connected: true,
				enrolled_ms: NOW_MS - 3_600_000,
				last_seen_ms: NOW_MS,
				revoked_ms: null,
				agent_removed_ms: null
			},
			{
				id: DEV_REVOKED,
				site_id: SITE_A1,
				hostname: 'HARBOUR-REVOKED-02',
				os_family: 'windows',
				os_version: '11 24H2',
				arch: 'x86_64',
				agent_version: '0.1.0',
				ring: 'standard',
				connected: false,
				enrolled_ms: NOW_MS - 3_600_000,
				last_seen_ms: NOW_MS - 60_000,
				revoked_ms: NOW_MS - 30_000,
				agent_removed_ms: null
			},
			{
				id: DEV_REMOVED,
				site_id: SITE_A1,
				hostname: 'HARBOUR-REMOVED-03',
				os_family: 'windows',
				os_version: '11 24H2',
				arch: 'x86_64',
				agent_version: '0.1.0',
				ring: 'standard',
				connected: false,
				enrolled_ms: NOW_MS - 3_600_000,
				last_seen_ms: NOW_MS - 60_000,
				revoked_ms: null,
				agent_removed_ms: NOW_MS - 20_000
			}
		];

		const fleetDevices: FleetDeviceInfo[] = [
			{
				tenant_id: TENANT_A,
				tenant_name: 'Harbour Clinic',
				device_id: DEV_HEALTHY,
				site_id: SITE_A1,
				hostname: 'HARBOUR-FRONT-01',
				ring: 'standard',
				connected: true,
				last_seen_ms: NOW_MS,
				revoked: false,
				agent_removed_ms: null
			},
			{
				tenant_id: TENANT_B,
				tenant_name: 'North Audit Co',
				device_id: DEV_B_AUDIT,
				site_id: SITE_B1,
				hostname: 'NORTH-AUDIT-01',
				ring: 'standard',
				connected: true,
				last_seen_ms: NOW_MS,
				revoked: false,
				agent_removed_ms: null
			}
		];

		const healthyInfo = makeDevice(DEV_HEALTHY, 'HARBOUR-FRONT-01', {
			collected_at_ms: NOW_MS - 5_000,
			time_source: 'server_estimate',
			received_at_ms: NOW_MS - 2_000,
			processes_status: 'ok',
			running_process_count: 42,
			rustdesk_status: 'configured',
			rustdesk_server_host: 'relay.harbour.example',
			rustdesk_server_port: 21116,
			rustdesk_relay_host: null,
			rustdesk_public_key: 'HarbourKey==',
			rustdesk_relay_verdict: 'trusted_match',
			rustdesk_client_id: '001234567',
			rustdesk_client_id_withheld: false,
			rustdesk_client_id_problem: null,
			rustdesk_service_version: '1.4.0',
			rustdesk_service_state: 'running'
		});

		const connectPayloads: RustDeskConnectRequest[] = [];
		await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: SITES, next_cursor: null })
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices?*`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: tenantDevices, next_cursor: null })
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: tenantDevices, next_cursor: null })
			})
		);
		await page.route('**/api/v1/fleet/devices**', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: fleetDevices, next_cursor: null })
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_HEALTHY}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(healthyInfo)
			})
		);
		await page.route(
			`**/api/v1/tenants/${TENANT_A}/devices/${DEV_HEALTHY}/rustdesk/connect`,
			async (route) => {
				const body = route.request().postDataJSON() as RustDeskConnectRequest;
				connectPayloads.push(body);
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						device_id: DEV_HEALTHY,
						rustdesk_client_id: '001234567',
						launch_uri: 'rustdesk://001234567',
						audit_recorded_ms: NOW_MS,
						rustdesk_status: 'configured',
						rustdesk_service_state: 'running',
						rustdesk_relay_verdict: 'trusted_match',
						observation_stale: false
					} satisfies RustDeskConnectResponse)
				});
			}
		);

		const seen = watch(page);
		await page.goto('/devices', { waitUntil: 'networkidle' });

		// Tenant tab: Connect shown ONLY on active device row, NEVER on revoked or agent-removed rows.
		await expect(page.locator(`[data-rustdesk-connect-device="${DEV_HEALTHY}"]`)).toBeVisible();
		await expect(page.locator(`[data-rustdesk-connect-device="${DEV_REVOKED}"]`)).toHaveCount(0);
		await expect(page.locator(`[data-rustdesk-connect-device="${DEV_REMOVED}"]`)).toHaveCount(0);

		// Open dialog, verify WCAG 2.2 AA in light and dark themes, then close with Escape.
		await page.locator(`[data-rustdesk-connect-device="${DEV_HEALTHY}"]`).click();
		const dialog = page.locator('[data-rustdesk-connect-dialog="true"]');
		await expect(dialog).toBeVisible();
		await expect(dialog.locator('[data-rustdesk-dialog-id="true"]')).toContainText('001234567');
		await expect(dialog.locator('[data-rustdesk-dialog-service="true"]')).toContainText('Running');
		await expect(dialog.locator('[data-rustdesk-dialog-verdict="trusted_match"]')).toBeVisible();
		await expect(dialog.locator('[data-rustdesk-dialog-security-note="true"]')).toContainText(
			'no RustDesk password'
		);

		for (const scheme of ['light', 'dark'] as const) {
			await page.emulateMedia({ colorScheme: scheme });
			await expectAccessible(page);
		}
		expect(await dialog.innerText()).not.toMatch(RULE_ID_RE);

		// Confirm connect -> sends expected_rustdesk_client_id, launches canonical leading-zero URI,
		// shows post-audit confirmation noting OwnRMM cannot verify connection + direct fallback link.
		await dialog.locator('[data-rustdesk-confirm-connect="true"]').click();
		await expect(dialog.locator('[data-rustdesk-launch-confirmed="true"]')).toContainText(
			'cannot verify whether RustDesk opened or a remote session took place'
		);
		const fallbackLink = dialog.locator('[data-rustdesk-fallback-link="true"]');
		await expect(fallbackLink).toHaveAttribute('href', 'rustdesk://001234567');
		await expect(fallbackLink).toHaveAttribute('rel', 'noopener noreferrer');
		expect(connectPayloads).toEqual([{ expected_rustdesk_client_id: '001234567' }]);
		expect(await readCapturedLaunches(page)).toEqual(['rustdesk://001234567']);

		// Clicking fallback link also captures the same canonical URI cleanly.
		await fallbackLink.click();
		expect(await readCapturedLaunches(page)).toEqual([
			'rustdesk://001234567',
			'rustdesk://001234567'
		]);

		// Pressing Escape closes the dialog and clears the fallback link state.
		await page.keyboard.press('Escape');
		await expect(dialog).toBeHidden();
		await expect(page.locator('[data-rustdesk-fallback-link="true"]')).toHaveCount(0);

		// Fleet tab: per-row role check shows Connect for Tenant A (technician), hides for Tenant B (auditor).
		await page.getByRole('tab', { name: 'All tenants (Fleet)' }).click();
		await expect(page.locator(`[data-rustdesk-connect-device="${DEV_HEALTHY}"]`)).toBeVisible();
		await expect(page.locator(`[data-rustdesk-connect-device="${DEV_B_AUDIT}"]`)).toHaveCount(0);

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('surfaces stopped service, --silent-install mismatch, and ambiguous user-profile file guidance, handles 409 rustdesk_id_changed refresh, and blocks launch on 403/500/unexpected URI', async ({
		page,
		baseURL
	}) => {
		if (!baseURL) throw new Error('baseURL required');
		await installRustDeskLaunchCapture(page);

		const session = makeSession('technician');
		await seedSignedIn(page, session);

		let stoppedId = '111222333';
		let connectMode: 'id_changed' | 'unexpected_uri' | 'forbidden' | 'server_error' | 'ok' =
			'id_changed';

		const buildStoppedDevice = (id: string) =>
			makeDevice(DEV_STOPPED, 'HARBOUR-STOPPED-MISMATCH', {
				collected_at_ms: NOW_MS - 5_000,
				time_source: 'server_estimate',
				received_at_ms: NOW_MS - 2_000,
				processes_status: 'ok',
				running_process_count: 20,
				rustdesk_status: 'configured',
				rustdesk_server_host: 'public.rustdesk.example',
				rustdesk_server_port: 21116,
				rustdesk_relay_host: null,
				rustdesk_public_key: 'OtherKey==',
				rustdesk_relay_verdict: 'host_mismatch',
				rustdesk_client_id: id,
				rustdesk_client_id_withheld: false,
				rustdesk_client_id_problem: null,
				rustdesk_service_version: '1.4.0',
				rustdesk_service_state: 'stopped'
			});

		const ambiguousDevice = makeDevice(DEV_AMBIGUOUS, 'HARBOUR-AMBIGUOUS', {
			collected_at_ms: NOW_MS - 5_000,
			time_source: 'server_estimate',
			received_at_ms: NOW_MS - 2_000,
			processes_status: 'ok',
			running_process_count: 15,
			rustdesk_status: 'ambiguous',
			rustdesk_server_host: null,
			rustdesk_server_port: null,
			rustdesk_relay_host: null,
			rustdesk_public_key: null,
			rustdesk_relay_verdict: 'relay_unknown',
			rustdesk_client_id: '555666777',
			rustdesk_client_id_withheld: false,
			rustdesk_client_id_problem: null,
			rustdesk_service_version: '1.4.0',
			rustdesk_service_state: 'running'
		});

		await page.route(`**/api/v1/tenants/${TENANT_A}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ ...TENANT_INFO, role: 'technician' })
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: SITES, next_cursor: null })
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_STOPPED}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(buildStoppedDevice(stoppedId))
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_STOPPED}/inventory`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(emptyInventory(DEV_STOPPED, true))
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_AMBIGUOUS}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(ambiguousDevice)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_AMBIGUOUS}/inventory`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(emptyInventory(DEV_AMBIGUOUS, true))
			})
		);
		await page.route(
			`**/api/v1/tenants/${TENANT_A}/devices/${DEV_STOPPED}/rustdesk/connect`,
			async (route) => {
				if (connectMode === 'id_changed') {
					stoppedId = '444555666';
					await route.fulfill({
						status: 409,
						contentType: 'application/json',
						body: JSON.stringify({
							error: 'rustdesk_id_changed',
							message: 'ID changed.'
						})
					});
					return;
				}
				if (connectMode === 'unexpected_uri') {
					await route.fulfill({
						status: 200,
						contentType: 'application/json',
						body: JSON.stringify({
							device_id: DEV_STOPPED,
							rustdesk_client_id: '444555666',
							launch_uri: 'rustdesk://444555666?password=leak',
							audit_recorded_ms: NOW_MS,
							rustdesk_status: 'configured',
							rustdesk_service_state: 'stopped',
							rustdesk_relay_verdict: 'host_mismatch',
							observation_stale: false
						} satisfies RustDeskConnectResponse)
					});
					return;
				}
				if (connectMode === 'forbidden') {
					await route.fulfill({
						status: 403,
						contentType: 'application/json',
						body: JSON.stringify({
							error: 'permission_denied',
							message: 'Your role does not allow this.'
						})
					});
					return;
				}
				if (connectMode === 'server_error') {
					await route.fulfill({
						status: 500,
						contentType: 'application/json',
						body: JSON.stringify({
							error: 'internal',
							message: 'The server failed to do this.'
						})
					});
					return;
				}
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						device_id: DEV_STOPPED,
						rustdesk_client_id: stoppedId,
						launch_uri: `rustdesk://${stoppedId}`,
						audit_recorded_ms: NOW_MS,
						rustdesk_status: 'configured',
						rustdesk_service_state: 'stopped',
						rustdesk_relay_verdict: 'host_mismatch',
						observation_stale: false
					} satisfies RustDeskConnectResponse)
				});
			}
		);

		const seen = watch(page);

		// 1. Ambiguous device page + dialog both name leftover user-profile RustDesk2.toml.
		await page.goto(`/devices/${TENANT_A}/${DEV_AMBIGUOUS}`, { waitUntil: 'networkidle' });
		await expect(page.locator('[data-rustdesk-verdict-notice="true"]')).toContainText(
			'AppData\\Roaming\\RustDesk\\config\\RustDesk2.toml'
		);
		await page.locator('[data-rustdesk-connect-header="true"]').click();
		const dialog = page.locator('[data-rustdesk-connect-dialog="true"]');
		await expect(dialog.locator('[data-rustdesk-dialog-relay-notice="true"]')).toContainText(
			'AppData\\Roaming\\RustDesk\\config\\RustDesk2.toml'
		);
		await page.keyboard.press('Escape');
		await expect(dialog).toBeHidden();

		// 2. Stopped + host_mismatch device page + dialog name stopped service and --silent-install.
		await page.goto(`/devices/${TENANT_A}/${DEV_STOPPED}`, { waitUntil: 'networkidle' });
		await expect(page.locator('[data-rustdesk-verdict-notice="true"]')).toContainText(
			'--silent-install'
		);
		await expect(page.locator('[data-rustdesk-service-notice="true"]')).toContainText('stopped');
		await page.locator('[data-rustdesk-connect-section="true"]').click();
		await expect(dialog.locator('[data-rustdesk-dialog-service-notice="true"]')).toContainText(
			'stopped'
		);
		await expect(dialog.locator('[data-rustdesk-dialog-relay-notice="true"]')).toContainText(
			'--silent-install'
		);
		await expect(dialog.locator('[data-rustdesk-dialog-id="true"]')).toContainText('111222333');

		// 3. 409 rustdesk_id_changed -> ZERO launch, shows alert, refreshes GET device to 444555666.
		await dialog.locator('[data-rustdesk-confirm-connect="true"]').click();
		await expect(dialog.locator('[data-rustdesk-dialog-error="true"]')).toContainText('changed');
		await expect(dialog.locator('[data-rustdesk-dialog-id="true"]')).toContainText('444555666');
		expect(await readCapturedLaunches(page)).toEqual([]);

		// 4. Unexpected URI component (`?password=leak`) -> blocked, ZERO launch.
		connectMode = 'unexpected_uri';
		await dialog.locator('[data-rustdesk-confirm-connect="true"]').click();
		await expect(dialog.locator('[data-rustdesk-dialog-error="true"]')).toContainText(
			'unexpected RustDesk launch URI'
		);
		expect(await readCapturedLaunches(page)).toEqual([]);

		// 5. 403 permission_denied and 500 internal -> ZERO launch.
		connectMode = 'forbidden';
		await dialog.locator('[data-rustdesk-confirm-connect="true"]').click();
		await expect(dialog.locator('[data-rustdesk-dialog-error="true"]')).toContainText(
			'does not allow'
		);
		expect(await readCapturedLaunches(page)).toEqual([]);

		connectMode = 'server_error';
		await dialog.locator('[data-rustdesk-confirm-connect="true"]').click();
		await expect(dialog.locator('[data-rustdesk-dialog-error="true"]')).toBeVisible();
		expect(await readCapturedLaunches(page)).toEqual([]);

		// 6. Valid 200 OK after refresh -> launches refreshed URI `rustdesk://444555666`.
		connectMode = 'ok';
		await dialog.locator('[data-rustdesk-confirm-connect="true"]').click();
		await expect(dialog.locator('[data-rustdesk-launch-confirmed="true"]')).toBeVisible();
		expect(await readCapturedLaunches(page)).toEqual(['rustdesk://444555666']);

		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('hides Connect actions on /devices and device detail for auditors', async ({
		page,
		baseURL
	}) => {
		if (!baseURL) throw new Error('baseURL required');
		const session = makeSession('auditor');
		await seedSignedIn(page, session);

		await page.route(`**/api/v1/tenants/${TENANT_A}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ ...TENANT_INFO, role: 'auditor' })
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: SITES, next_cursor: null })
			})
		);
		const auditorDevicesPage = {
			items: [
				{
					id: DEV_HEALTHY,
					site_id: SITE_A1,
					hostname: 'HARBOUR-FRONT-01',
					os_family: 'windows',
					os_version: '11 24H2',
					arch: 'x86_64',
					agent_version: '0.1.0',
					ring: 'standard',
					connected: true,
					enrolled_ms: NOW_MS - 3_600_000,
					last_seen_ms: NOW_MS,
					revoked_ms: null,
					agent_removed_ms: null
				} satisfies DeviceSummary
			],
			next_cursor: null
		};
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices?*`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(auditorDevicesPage)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(auditorDevicesPage)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_HEALTHY}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(
					makeDevice(DEV_HEALTHY, 'HARBOUR-FRONT-01', {
						collected_at_ms: NOW_MS - 5_000,
						time_source: 'server_estimate',
						received_at_ms: NOW_MS - 2_000,
						processes_status: 'ok',
						running_process_count: 10,
						rustdesk_status: 'configured',
						rustdesk_server_host: 'relay.harbour.example',
						rustdesk_server_port: 21116,
						rustdesk_relay_host: null,
						rustdesk_public_key: 'HarbourKey==',
						rustdesk_relay_verdict: 'trusted_match',
						rustdesk_client_id: null,
						rustdesk_client_id_withheld: true,
						rustdesk_client_id_problem: null,
						rustdesk_service_version: '1.4.0',
						rustdesk_service_state: 'running'
					})
				)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_HEALTHY}/inventory`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(emptyInventory(DEV_HEALTHY, true))
			})
		);

		const seen = watch(page);
		await page.goto('/devices', { waitUntil: 'networkidle' });
		await expect(page.getByRole('link', { name: 'HARBOUR-FRONT-01' })).toBeVisible();
		await expect(page.locator('[data-rustdesk-connect-device]')).toHaveCount(0);

		await page.goto(`/devices/${TENANT_A}/${DEV_HEALTHY}`, { waitUntil: 'networkidle' });
		await expect(page.locator('[data-rustdesk-connect-header="true"]')).toHaveCount(0);
		await expect(page.locator('[data-rustdesk-connect-section="true"]')).toHaveCount(0);
		await expect(page.getByTestId('rustdesk-id-missing')).toContainText('Not shown');

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
});
