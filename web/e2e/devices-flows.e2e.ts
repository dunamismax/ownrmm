import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import type {
	AccountFactors,
	ArchivedTenant,
	CreatedEnrollmentToken,
	DeviceInfo,
	DeviceInventory,
	DeviceSummary,
	EnrollmentTokenInfo,
	FleetDeviceInfo,
	InventoryHistoryEntry,
	Page as ApiPage,
	SessionInfo,
	SiteInfo,
	SoftwareSearchHit,
	TenantInfo,
	TenantSummary
} from '../src/lib/api/types.ts';
import { seedSignedMode } from './lib/signed-mode.ts';
import { watch, WCAG_TAGS } from './lib/watch.ts';

// Deterministic browser tests for P1.8c (sites, enrollment tokens, fleet, devices, software search,
// offline last-observed services, pending-response tenant switch isolation, live disconnection,
// tenant archive, text-only rendering of untrusted endpoint data, role gating, and WCAG 2.2 AA).

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const TENANT_B = '22222222-2222-4222-8222-222222222222';
const SITE_A1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1';
const SITE_A2 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2';
const SITE_B1 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1';
const DEV_A1 = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd1';
const DEV_A2 = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd2';
const DEV_A3_AWAITING = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd3';
const DEV_B1 = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee1';

function makeSession(
	role: 'super_admin' | 'tenant_admin' | 'technician' | 'auditor',
	tenants: SessionInfo['tenants']
): SessionInfo {
	return {
		operator: {
			id: '00000000-0000-4000-8000-000000000001',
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
}

async function expectAccessible(page: Page) {
	const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
	expect(
		results.violations,
		`WCAG 2.2 AA violations:\n${JSON.stringify(results.violations, null, 2)}`
	).toEqual([]);
	expect(results.passes.some((rule) => rule.id === 'color-contrast')).toBe(true);
}

const COLLECTED_MS = Date.UTC(2026, 11, 14, 15, 30, 0);
const RECEIVED_MS = Date.UTC(2026, 11, 14, 15, 30, 2);

const SAMPLE_INVENTORY_OFFLINE: DeviceInventory = {
	device_id: DEV_A1,
	site_id: SITE_A1,
	connected: false,
	last_seen_ms: RECEIVED_MS,
	hardware: {
		generation: 1,
		section_sha256: 'a'.repeat(64),
		collected_at_ms: COLLECTED_MS,
		time_source: 'server_estimate',
		received_at_ms: RECEIVED_MS,
		data: {
			manufacturer: { status: 'ok', value: 'Synthetic Systems' },
			model: { status: 'ok', value: 'LabStation 900' },
			serial_number: { status: 'access_denied', detail: 'SMBIOS restricted' },
			bios: { status: 'ok', value: { vendor: 'LabBIOS', version: '1.4.2' } },
			cpu: {
				status: 'ok',
				value: {
					name: 'Synthetic x64 CPU',
					manufacturer: 'Synthetic',
					arch: 'x86_64',
					physical_cores: 4,
					logical_cores: 8
				}
			},
			memory: {
				status: 'ok',
				value: { total_kib: 16 * 1024 * 1024, slots_total: 2, slots_used: 2 }
			},
			disks: {
				status: 'ok',
				value: [
					{
						disk_index: 0,
						device_id: '\\\\.\\PHYSICALDRIVE0',
						model: 'NVMe Lab 512G',
						interface_type: 'NVMe',
						media_type: 'nvme',
						size_kib: 512 * 1024 * 1024,
						smart_status: 'healthy'
					}
				]
			},
			volumes: {
				status: 'ok',
				value: [
					{
						mount: 'C:\\',
						filesystem: 'NTFS',
						total_kib: 500 * 1024 * 1024,
						bitlocker: { status: 'not_applicable', detail: 'Home edition' }
					}
				]
			},
			tpm: {
				status: 'ok',
				value: {
					present: true,
					enabled: 'yes',
					activated: 'yes',
					owned: 'yes',
					spec_version: '2.0'
				}
			},
			firmware: {
				status: 'ok',
				value: { kind: 'uefi', secure_boot_capable: 'yes', secure_boot_enabled: 'yes' }
			}
		}
	},
	os: {
		generation: 1,
		section_sha256: 'b'.repeat(64),
		collected_at_ms: COLLECTED_MS,
		time_source: 'server_estimate',
		received_at_ms: RECEIVED_MS,
		data: {
			hostname: 'FRONT-DESK-01',
			os: {
				family: 'windows',
				name: 'Windows 10 Pro',
				version: '10.0',
				display_version: '22H2',
				build: '19045',
				ubr: 5011,
				edition: 'Pro',
				arch: 'x86_64'
			},
			activation: { status: 'ok', value: { status: 'licensed', license_channel: 'oem' } },
			join: {
				status: 'ok',
				value: { kind: 'entra_id', entra_tenant_id: '00000000-0000-4000-8000-000000000099' }
			},
			boot_time_ms: { status: 'ok', value: COLLECTED_MS - 7_200_000 },
			pending_reboot: { status: 'ok', value: { required: true, reasons: ['windows_update'] } },
			timezone: { iana: 'America/New_York', utc_offset_s: -18000 },
			capabilities: { conpty: { available: true } }
		}
	},
	network: {
		generation: 1,
		section_sha256: 'c'.repeat(64),
		collected_at_ms: COLLECTED_MS,
		time_source: 'server_estimate',
		received_at_ms: RECEIVED_MS,
		data: {
			adapters: {
				status: 'ok',
				value: [
					{
						name: 'Ethernet0',
						kind: 'ethernet',
						status: 'up',
						mac_address: '00:11:22:33:44:55',
						ipv4_addresses: ['192.0.2.10/24'],
						ipv6_addresses: [],
						gateways: ['192.0.2.1'],
						dns_servers: ['192.0.2.53']
					}
				]
			}
		}
	},
	software: {
		generation: 1,
		section_sha256: 'd'.repeat(64),
		collected_at_ms: COLLECTED_MS,
		time_source: 'server_estimate',
		received_at_ms: RECEIVED_MS,
		data: {
			packages: {
				status: 'ok',
				value: [
					{
						name: 'Contoso PDF Reader',
						version: '1.0.0',
						publisher: 'Contoso Synthetic',
						scope: 'machine',
						arch: 'x86_64',
						source: 'msi'
					}
				]
			},
			unloaded_profiles: { status: 'ok', scanned_count: 1, failed_count: 0 }
		}
	},
	services: {
		generation: 1,
		section_sha256: 'e'.repeat(64),
		collected_at_ms: COLLECTED_MS,
		time_source: 'server_estimate',
		received_at_ms: RECEIVED_MS,
		data: {
			services: {
				status: 'ok',
				value: [
					{
						name: 'Spooler',
						display_name: 'Print Spooler',
						state: 'stopped',
						start_type: 'manual',
						account: 'LocalSystem',
						executable_path: 'C:\\Windows\\System32\\spoolsv.exe'
					},
					{
						name: 'WinDefend',
						display_name: 'Microsoft Defender Antivirus Service',
						state: 'running',
						start_type: 'auto',
						account: 'LocalSystem',
						executable_path: 'C:\\ProgramData\\Microsoft\\Windows Defender\\MsMpEng.exe'
					}
				]
			}
		}
	},
	accounts: {
		generation: 1,
		section_sha256: 'f'.repeat(64),
		collected_at_ms: COLLECTED_MS,
		time_source: 'server_estimate',
		received_at_ms: RECEIVED_MS,
		data: {
			local_administrators: {
				status: 'ok',
				value: [
					{
						name: 'Administrator',
						principal_type: 'local_user',
						enabled: false,
						source: 'local_sam'
					}
				]
			},
			signed_in_users: { status: 'ok', value: [] },
			last_signed_in_user: {
				status: 'ok',
				value: { user: { username: 'frontdesk', last_logon_ms: COLLECTED_MS - 300_000 } }
			}
		}
	},
	readiness: {
		generation: 1,
		section_sha256: '1'.repeat(64),
		collected_at_ms: COLLECTED_MS,
		time_source: 'server_estimate',
		received_at_ms: RECEIVED_MS,
		data: {
			windows_11: {
				applicable: true,
				eligible: 'no',
				checks: {
					tpm_2_0: { status: 'pass', observed: 'TPM 2.0' },
					uefi_secure_boot: { status: 'pass', observed: 'UEFI' },
					cpu_supported: { status: 'fail', detail: 'Unsupported model' },
					memory_4gib: { status: 'pass', observed: '16 GiB' },
					storage_64gb: { status: 'pass', observed: '512 GB' }
				}
			},
			esu: { applicable: true, status: 'activated', licensed_year: 1 },
			secure_boot_2023: {
				firmware_capable: 'yes',
				certificates_present: 'no',
				servicing_status: 'not_started'
			}
		}
	}
};

test.describe('P1.8c accessibility, software search, offline services, and XSS safety', () => {
	test('devices, software search, sites, and device detail pass WCAG 2.2 AA in both themes and render endpoint text safely', async ({
		page,
		baseURL
	}) => {
		const xssHostname = '<img src=x onerror="window.__xss=1">LAB-HOST';
		const xssSoftware = '<script>window.__xss=1</script>Untrusted Tool';
		const xssService = '<svg onload="window.__xss=1">Custom Agent</svg>';

		const session = makeSession('super_admin', [
			{ tenant_id: TENANT_A, name: 'Harbour Clinic', role: 'super_admin' }
		]);
		await seedSignedIn(page, session);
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
							devices: 3,
							signed_script_mode: false
						}
					] satisfies TenantSummary[],
					next_cursor: null
				})
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: TENANT_A,
					name: 'Harbour Clinic',
					archived: false,
					role: 'super_admin',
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
						{ id: SITE_A1, name: 'Harbour Street', created_ms: COLLECTED_MS },
						{ id: SITE_A2, name: 'Mill Lane', created_ms: COLLECTED_MS }
					] satisfies SiteInfo[],
					next_cursor: null
				})
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/enrollment-tokens**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: '99999999-9999-4999-8999-999999999991',
							site_id: SITE_A1,
							max_uses: 5,
							uses: 1,
							created_by: session.operator.id,
							created_ms: COLLECTED_MS,
							expires_ms: Date.now() + 86_400_000,
							revoked_ms: null
						}
					] satisfies EnrollmentTokenInfo[],
					next_cursor: null
				})
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: DEV_A1,
							site_id: SITE_A1,
							hostname: xssHostname,
							os_family: 'windows',
							os_version: '10.0',
							arch: 'x86_64',
							agent_version: '0.1.0',
							ring: 'standard',
							connected: false,
							enrolled_ms: COLLECTED_MS,
							last_seen_ms: RECEIVED_MS,
							revoked_ms: null
						},
						{
							id: DEV_A3_AWAITING,
							site_id: SITE_A2,
							hostname: 'NEW-PC-03',
							os_family: null,
							os_version: null,
							arch: null,
							agent_version: null,
							ring: 'standard',
							connected: true,
							enrolled_ms: COLLECTED_MS,
							last_seen_ms: RECEIVED_MS,
							revoked_ms: null
						}
					] satisfies DeviceSummary[],
					next_cursor: null
				})
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/inventory/software**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: '77777777-7777-4777-8777-777777777771',
							device_id: DEV_A1,
							hostname: xssHostname,
							site_id: SITE_A1,
							site_name: 'Harbour Street',
							connected: false,
							package: {
								name: xssSoftware,
								version: '1.0.0',
								publisher: 'Untrusted Publisher',
								scope: 'machine',
								arch: 'x86_64',
								source: 'msi'
							},
							collected_at_ms: COLLECTED_MS,
							time_source: 'server_estimate',
							received_at_ms: RECEIVED_MS
						}
					] satisfies SoftwareSearchHit[],
					next_cursor: null
				})
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_A1}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: DEV_A1,
					site_id: SITE_A1,
					hostname: xssHostname,
					os_family: 'windows',
					os_version: '10.0',
					arch: 'x86_64',
					agent_version: '0.1.0',
					ring: 'standard',
					connected: false,
					enrolled_ms: COLLECTED_MS,
					last_seen_ms: RECEIVED_MS,
					revoked_ms: null,
					enrollment_token_id: null,
					capabilities: { conpty: { available: true }, tpm: { available: false, detail: 'none' } },
					reported_policy_sha256: null,
					last_protocol_version: 1
				} satisfies DeviceInfo)
			})
		);
		const invWithXss: DeviceInventory = {
			...SAMPLE_INVENTORY_OFFLINE,
			services: {
				...SAMPLE_INVENTORY_OFFLINE.services!,
				data: {
					services: {
						status: 'ok',
						value: [
							...(SAMPLE_INVENTORY_OFFLINE.services!.data.services.value ?? []),
							{
								name: 'CustomSvc',
								display_name: xssService,
								state: 'running',
								start_type: 'auto'
							}
						]
					}
				}
			}
		};
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_A1}/inventory`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(invWithXss)
			})
		);
		await page.route(
			`**/api/v1/tenants/${TENANT_A}/devices/${DEV_A1}/inventory/services/history`,
			(route) =>
				route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						items: [
							{
								id: '66666666-6666-4666-8666-666666666661',
								section: 'services',
								generation: 1,
								section_sha256: 'e'.repeat(64),
								collected_at_ms: COLLECTED_MS,
								time_source: 'server_estimate',
								received_at_ms: RECEIVED_MS,
								payload: { section: 'services', data: invWithXss.services!.data }
							}
						] satisfies InventoryHistoryEntry[],
						next_cursor: null
					})
				})
		);

		const seen = watch(page);
		for (const scheme of ['light', 'dark'] as const) {
			await page.emulateMedia({ colorScheme: scheme });

			const viewportWidth = page.viewportSize()?.width ?? 1280;

			await page.goto('/sites', { waitUntil: 'networkidle' });
			await expect(page.getByRole('heading', { name: 'Sites & enrollment tokens' })).toBeVisible();
			expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
				viewportWidth
			);
			await expectAccessible(page);

			await page.goto('/devices', { waitUntil: 'networkidle' });
			await expect(page.getByRole('heading', { name: 'Devices', exact: true })).toBeVisible();
			await expect(page.getByText(xssHostname)).toBeVisible();
			await expect(page.getByText('Awaiting inventory')).toBeVisible();
			expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
				viewportWidth
			);
			await expectAccessible(page);

			await page.goto('/software', { waitUntil: 'networkidle' });
			await expect(page.getByRole('heading', { name: 'Software inventory' })).toBeVisible();
			await expect(page.locator('tbody').getByText(xssSoftware)).toBeVisible();
			await expect(page.locator('tbody').getByText('Harbour Street')).toBeVisible();
			expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
				viewportWidth
			);
			await expectAccessible(page);

			await page.goto(`/devices/${TENANT_A}/${DEV_A1}`, { waitUntil: 'networkidle' });
			await expect(page.getByRole('heading', { name: xssHostname })).toBeVisible();
			// Offline device clearly displays last-observed services while offline.
			await expect(page.getByText('This device is currently offline.')).toBeVisible();
			await expect(page.getByText('Print Spooler')).toBeVisible();
			await expect(page.getByText(xssService)).toBeVisible();
			expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
				viewportWidth
			);
			await expectAccessible(page);
		}

		// Keyboard tab navigation across inventory tabs (ArrowRight / End / Home) and history drawer.
		const servicesTab = page.getByRole('tab', { name: 'Services' });
		await servicesTab.focus();
		await page.keyboard.press('Home');
		await expect(page.getByRole('tab', { name: 'Hardware' })).toHaveAttribute(
			'aria-selected',
			'true'
		);
		await expect(page.getByText('SMBIOS restricted')).toBeVisible();
		await page.keyboard.press('ArrowRight');
		await expect(page.getByRole('tab', { name: 'OS & readiness' })).toHaveAttribute(
			'aria-selected',
			'true'
		);
		await expect(page.getByText('Unsupported model')).toBeVisible();
		await page.getByRole('tab', { name: 'Services' }).click();
		await page.getByRole('button', { name: 'View history' }).click();
		await expect(page.getByRole('heading', { name: 'Inventory history: services' })).toBeVisible();

		// Untrusted endpoint strings never executed any markup or script.
		const xssTriggered = await page.evaluate(() => '__xss' in window);
		expect(xssTriggered).toBe(false);

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('tenant switch while responses are pending drops previous-tenant rows on /devices and /software', async ({
		page
	}) => {
		const session = makeSession('super_admin', [
			{ tenant_id: TENANT_A, name: 'Harbour Clinic', role: 'super_admin' },
			{ tenant_id: TENANT_B, name: 'Cedar Dental', role: 'super_admin' }
		]);
		await seedSignedIn(page, session);
		await page.route('**/api/v1/tenants', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{ id: TENANT_A, name: 'Harbour Clinic', archived: false, sites: 1, devices: 1 },
						{ id: TENANT_B, name: 'Cedar Dental', archived: false, sites: 1, devices: 1 }
					],
					next_cursor: null
				})
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [{ id: SITE_A1, name: 'Harbour Main', created_ms: COLLECTED_MS }],
					next_cursor: null
				})
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_B}/sites`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [{ id: SITE_B1, name: 'Cedar Main', created_ms: COLLECTED_MS }],
					next_cursor: null
				})
			})
		);

		// Delay Tenant A's device response until AFTER we switch to Tenant B.
		let releaseTenantADevices!: () => void;
		let tenantADevicesStartedResolve!: () => void;
		const tenantADevicesStarted = new Promise<void>((resolve) => {
			tenantADevicesStartedResolve = resolve;
		});
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices**`, async (route) => {
			tenantADevicesStartedResolve();
			await new Promise<void>((done) => {
				releaseTenantADevices = done;
			});
			try {
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						items: [
							{
								id: DEV_A1,
								site_id: SITE_A1,
								hostname: 'HARBOUR-SECRET-PC',
								os_family: 'windows',
								os_version: '10.0',
								arch: 'x86_64',
								agent_version: '0.1.0',
								ring: 'standard',
								connected: true,
								enrolled_ms: COLLECTED_MS,
								last_seen_ms: RECEIVED_MS,
								revoked_ms: null
							}
						] satisfies DeviceSummary[],
						next_cursor: null
					})
				});
			} catch {
				// Aborted by ApiClient.switchTenantEpoch().
			}
		});
		await page.route(`**/api/v1/tenants/${TENANT_B}/devices**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: DEV_B1,
							site_id: SITE_B1,
							hostname: 'CEDAR-FRONT-PC',
							os_family: 'windows',
							os_version: '11',
							arch: 'x86_64',
							agent_version: '0.1.0',
							ring: 'standard',
							connected: true,
							enrolled_ms: COLLECTED_MS,
							last_seen_ms: RECEIVED_MS,
							revoked_ms: null
						}
					] satisfies DeviceSummary[],
					next_cursor: null
				})
			})
		);

		// Because Cedar sorts before Harbour alphabetically, pick Harbour Clinic first via UI after initial load,
		// or go directly to /devices, switch to Harbour (held!), then switch back to Cedar before releasing Harbour.
		await page.goto('/devices', { waitUntil: 'networkidle' });
		await expect(page.getByText('CEDAR-FRONT-PC')).toBeVisible();

		await page.getByLabel('Active tenant').selectOption(TENANT_A);
		await tenantADevicesStarted;
		await page.getByLabel('Active tenant').selectOption(TENANT_B);
		releaseTenantADevices();

		await expect(page.getByText('CEDAR-FRONT-PC')).toBeVisible();
		await expect(page.getByText('HARBOUR-SECRET-PC')).toHaveCount(0);

		// Same race test on /software with identical product names across two tenants:
		let releaseTenantASoftware!: () => void;
		let tenantASoftwareStartedResolve!: () => void;
		const tenantASoftwareStarted = new Promise<void>((resolve) => {
			tenantASoftwareStartedResolve = resolve;
		});
		await page.route(`**/api/v1/tenants/${TENANT_A}/inventory/software**`, async (route) => {
			tenantASoftwareStartedResolve();
			await new Promise<void>((done) => {
				releaseTenantASoftware = done;
			});
			try {
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						items: [
							{
								id: '77777777-7777-4777-8777-777777777772',
								device_id: DEV_A1,
								hostname: 'HARBOUR-SECRET-PC',
								site_id: SITE_A1,
								site_name: 'Harbour Main',
								connected: true,
								package: {
									name: 'Contoso PDF Reader',
									version: '2.0.0',
									scope: 'machine',
									arch: 'x86_64',
									source: 'msi'
								},
								collected_at_ms: COLLECTED_MS,
								time_source: 'server_estimate',
								received_at_ms: RECEIVED_MS
							}
						] satisfies SoftwareSearchHit[],
						next_cursor: null
					})
				});
			} catch {
				// Aborted by ApiClient.switchTenantEpoch().
			}
		});
		await page.route(`**/api/v1/tenants/${TENANT_B}/inventory/software**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: '77777777-7777-4777-8777-777777777773',
							device_id: DEV_B1,
							hostname: 'CEDAR-FRONT-PC',
							site_id: SITE_B1,
							site_name: 'Cedar Main',
							connected: true,
							package: {
								name: 'Contoso PDF Reader',
								version: '1.0.0',
								scope: 'machine',
								arch: 'x86_64',
								source: 'msi'
							},
							collected_at_ms: COLLECTED_MS,
							time_source: 'server_estimate',
							received_at_ms: RECEIVED_MS
						}
					] satisfies SoftwareSearchHit[],
					next_cursor: null
				})
			})
		);

		await page.getByRole('link', { name: 'Software' }).click();
		await expect(page.getByText('CEDAR-FRONT-PC')).toBeVisible();

		await page.getByLabel('Active tenant').selectOption(TENANT_A);
		await tenantASoftwareStarted;
		await page.getByLabel('Active tenant').selectOption(TENANT_B);
		releaseTenantASoftware();

		await expect(page.getByText('CEDAR-FRONT-PC')).toBeVisible();
		await expect(page.getByText('HARBOUR-SECRET-PC')).toHaveCount(0);
	});

	test('live disconnection updates without reload and sends zero activity pings (Q-45)', async ({
		page
	}) => {
		const session = makeSession('technician', [
			{ tenant_id: TENANT_A, name: 'Harbour Clinic', role: 'technician' }
		]);
		let connected = true;
		let activityCalls = 0;

		await seedSignedIn(page, session);
		await page.route('**/api/v1/session/activity', (route) => {
			activityCalls += 1;
			return route.fulfill({ status: 204, body: '' });
		});
		await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [{ id: SITE_A1, name: 'Harbour Street', created_ms: COLLECTED_MS }],
					next_cursor: null
				})
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/devices**`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: DEV_A2,
							site_id: SITE_A1,
							hostname: 'LAB-LIVE-02',
							os_family: 'windows',
							os_version: '11',
							arch: 'x86_64',
							agent_version: '0.1.0',
							ring: 'standard',
							connected,
							enrolled_ms: COLLECTED_MS,
							last_seen_ms: RECEIVED_MS,
							revoked_ms: null
						}
					] satisfies DeviceSummary[],
					next_cursor: null
				})
			})
		);

		await page.goto('/devices', { waitUntil: 'networkidle' });
		const row = page.locator('tbody tr', { hasText: 'LAB-LIVE-02' });
		await expect(row.getByText('Online', { exact: true })).toBeVisible();

		// Flip server state to disconnected; live poll updates the badge without any page reload.
		connected = false;
		await expect(row.getByText('Offline', { exact: true })).toBeVisible({ timeout: 8_000 });
		expect(activityCalls).toBe(0);
	});

	test('technician cannot view or request enrollment tokens; super_admin can issue, revoke, and archive tenant', async ({
		page
	}) => {
		// Part 1: technician visiting /sites never triggers GET .../enrollment-tokens
		const techSession = makeSession('technician', [
			{ tenant_id: TENANT_A, name: 'Harbour Clinic', role: 'technician' }
		]);
		let tokenRouteCalled = false;

		await seedSignedIn(page, techSession);
		await page.route(`**/api/v1/tenants/${TENANT_A}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: TENANT_A,
					name: 'Harbour Clinic',
					archived: false,
					role: 'technician',
					signed_script_mode: false
				} satisfies TenantInfo)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [{ id: SITE_A1, name: 'Harbour Street', created_ms: COLLECTED_MS }],
					next_cursor: null
				})
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/enrollment-tokens**`, (route) => {
			tokenRouteCalled = true;
			return route.fulfill({ status: 403, body: '{"error":"permission_denied","message":"no"}' });
		});

		await page.goto('/sites', { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { level: 1, name: 'Sites', exact: true })).toBeVisible();
		await expect(page.getByText('Harbour Street')).toBeVisible();
		await expect(page.getByRole('heading', { name: 'Enrollment tokens', exact: true })).toHaveCount(
			0
		);
		await expect(page.getByRole('button', { name: 'Create site' })).toHaveCount(0);
		expect(tokenRouteCalled).toBe(false);

		// Part 2: super_admin issues token (with reactive step-up), revokes it, and archives tenant.
		const adminSession = makeSession('super_admin', [
			{ tenant_id: TENANT_A, name: 'Harbour Clinic', role: 'super_admin' }
		]);
		let archivedState = false;
		let tokenStepUpRequired = true;
		let storedTokens: EnrollmentTokenInfo[] = [];

		await page.unrouteAll();
		await seedSignedIn(page, adminSession);
		await page.route('**/api/v1/account/factors', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ password: true, totp: true, passkeys: [] } satisfies AccountFactors)
			})
		);
		await page.route('**/api/v1/session/step-up', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					...adminSession,
					step_up_until_ms: Date.now() + 300_000
				})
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
							archived: archivedState,
							sites: 1,
							devices: archivedState ? 0 : 1,
							signed_script_mode: false
						}
					],
					next_cursor: null
				})
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: TENANT_A,
					name: 'Harbour Clinic',
					archived: archivedState,
					role: 'super_admin',
					signed_script_mode: false
				} satisfies TenantInfo)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [{ id: SITE_A1, name: 'Harbour Street', created_ms: COLLECTED_MS }],
					next_cursor: null
				})
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/enrollment-tokens`, async (route) => {
			if (route.request().method() === 'GET') {
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({ items: storedTokens, next_cursor: null })
				});
				return;
			}
			if (tokenStepUpRequired) {
				tokenStepUpRequired = false;
				await route.fulfill({
					status: 403,
					contentType: 'application/json',
					body: JSON.stringify({ error: 'step_up_required', message: 'Fresh proof needed.' })
				});
				return;
			}
			const created: CreatedEnrollmentToken = {
				enrollment_token: {
					id: '88888888-8888-4888-8888-888888888881',
					site_id: SITE_A1,
					max_uses: 2,
					uses: 0,
					created_by: adminSession.operator.id,
					created_ms: Date.now(),
					expires_ms: Date.now() + 86_400_000,
					revoked_ms: null
				},
				token: 'ownrmm-enroll-v1.' + 'a'.repeat(43)
			};
			storedTokens = [created.enrollment_token];
			await route.fulfill({
				status: 201,
				contentType: 'application/json',
				body: JSON.stringify(created)
			});
		});
		await page.route(
			`**/api/v1/tenants/${TENANT_A}/enrollment-tokens/88888888-8888-4888-8888-888888888881/revoke`,
			async (route) => {
				const revoked: EnrollmentTokenInfo = {
					...storedTokens[0]!,
					revoked_ms: Date.now()
				};
				storedTokens = [revoked];
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify(revoked)
				});
			}
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/archive`, async (route) => {
			archivedState = true;
			const response: ArchivedTenant = {
				tenant: {
					id: TENANT_A,
					name: 'Harbour Clinic',
					archived: true,
					role: 'super_admin',
					signed_script_mode: false
				},
				tokens_revoked: 1,
				devices_revoked: 1,
				jobs_revoked: 0
			};
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(response)
			});
		});
		await page.route('**/api/v1/fleet/devices**', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [] satisfies FleetDeviceInfo[],
					next_cursor: null
				} satisfies ApiPage<FleetDeviceInfo>)
			})
		);

		await page.goto('/sites', { waitUntil: 'networkidle' });
		await page.getByLabel('Max uses').fill('2');
		await page.getByRole('button', { name: 'Create enrollment token' }).click();

		// Reactive step-up dialog opens ONLY on 403 step_up_required.
		const stepUp = page.getByRole('dialog');
		await expect(stepUp).toBeVisible();
		await stepUp.getByLabel('Six-digit authenticator code').fill('123456');
		await stepUp.getByRole('button', { name: 'Verify code' }).click();

		await expect(page.getByTestId('issued-enrollment-token')).toContainText('ownrmm-enroll-v1.');
		const tokenRow = page.locator('tbody tr', { hasText: '88888888' });
		await tokenRow.getByRole('button', { name: 'Revoke' }).click();
		await expect(tokenRow.getByText('Revoked', { exact: true }).first()).toBeVisible();

		// Archive tenant from Overview.
		await page.getByRole('link', { name: 'Overview', exact: true }).click();
		await page.getByRole('button', { name: 'Archive tenant' }).click();
		await page.getByRole('button', { name: 'Confirm archive' }).click();
		await expect(
			page.getByText(
				'Tenant "Harbour Clinic" archived (revoked 1 token(s), 1 device(s), 0 job(s)).'
			)
		).toBeVisible();
		await expect(page.getByText('This tenant is archived and read-only.')).toBeVisible();
		await expect(page.getByRole('button', { name: 'Archive tenant' })).toHaveCount(0);
	});
});
