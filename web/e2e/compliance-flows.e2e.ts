import { expect, test, type Page } from '@playwright/test';
import type {
	ComplianceDeviceSummary,
	ComplianceState,
	ComplianceStatus,
	DefenderComplianceMatrixResponse,
	DeviceDefenderComplianceDetail,
	PolicyOwner,
	SessionInfo,
	TenantSummary
} from '../src/lib/api/types.ts';
import { watch } from './lib/watch.ts';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const TENANT_B = '22222222-2222-4222-8222-222222222222';
const SITE_A1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1';
const SITE_B1 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1';
const NOW_MS = Date.UTC(2026, 11, 21, 12, 0, 0);

const ADMIN_SESSION: SessionInfo = {
	operator: {
		id: '00000000-0000-4000-8000-000000000001',
		email: 'admin@example.test',
		display_name: 'Synthetic Admin',
		is_super_admin: true
	},
	tenants: [
		{ tenant_id: TENANT_A, name: 'Harbour Clinic', role: 'super_admin' },
		{ tenant_id: TENANT_B, name: 'Northwood Dental', role: 'super_admin' }
	],
	expires_ms: Date.now() + 12 * 60 * 60 * 1000,
	step_up_until_ms: null
};

const ALL_DEVICES: ComplianceDeviceSummary[] = [
	{
		tenant_id: TENANT_A,
		tenant_name: 'Harbour Clinic',
		site_id: SITE_A1,
		site_name: 'Main Clinic',
		device_id: 'dddddddd-dddd-4ddd-8ddd-000000000001',
		hostname: 'CLINIC-OK-01',
		ring: 'standard',
		connected: true,
		last_seen_ms: NOW_MS - 15_000,
		revoked_ms: null,
		status: 'compliant',
		stale_reason: null,
		unknown_reason: null,
		drift_interval_minutes: 30,
		stale_after_ms: 3_960_000,
		last_observation_received_ms: NOW_MS - 120_000,
		last_observation_collected_ms: NOW_MS - 121_000,
		last_observation_time_source: 'server_estimate',
		policy_sha256_matches: true,
		defender_running_mode: 'active',
		tamper_protected: true,
		tamper_protection_source: 'ATP',
		signature_age_hours: 1,
		signature_never_updated: false,
		owners: [],
		df56_counts: {
			not_applicable: 0,
			not_enforced: 0,
			defender_off: 0,
			managed_elsewhere: 0,
			not_auditable: 0,
			error: 0,
			compliant: 2,
			repaired: 0,
			drift: 0
		},
		differing_count: 0,
		differing_fields: []
	},
	{
		tenant_id: TENANT_A,
		tenant_name: 'Harbour Clinic',
		site_id: SITE_A1,
		site_name: 'Main Clinic',
		device_id: 'dddddddd-dddd-4ddd-8ddd-000000000002',
		hostname: 'CLINIC-STALE-HB',
		ring: 'standard',
		// Heartbeats resumed 10s ago, but last Defender report was 2 hours ago (> 66 min stale threshold).
		connected: true,
		last_seen_ms: NOW_MS - 10_000,
		revoked_ms: null,
		status: 'stale',
		stale_reason: 'receipt_expired',
		unknown_reason: null,
		drift_interval_minutes: 30,
		stale_after_ms: 3_960_000,
		last_observation_received_ms: NOW_MS - 7_200_000,
		last_observation_collected_ms: NOW_MS - 7_201_000,
		last_observation_time_source: 'server_estimate',
		policy_sha256_matches: true,
		defender_running_mode: 'active',
		tamper_protected: true,
		tamper_protection_source: 'ATP',
		signature_age_hours: 2,
		signature_never_updated: false,
		owners: [],
		df56_counts: {
			not_applicable: 0,
			not_enforced: 0,
			defender_off: 0,
			managed_elsewhere: 0,
			not_auditable: 0,
			error: 0,
			compliant: 2,
			repaired: 0,
			drift: 0
		},
		differing_count: 0,
		differing_fields: []
	},
	{
		tenant_id: TENANT_B,
		tenant_name: 'Northwood Dental',
		site_id: SITE_B1,
		site_name: 'Northwood HQ',
		device_id: 'dddddddd-dddd-4ddd-8ddd-000000000003',
		hostname: 'DENTAL-FAIL-01',
		ring: 'critical',
		connected: true,
		last_seen_ms: NOW_MS - 5_000,
		revoked_ms: null,
		status: 'failing',
		stale_reason: null,
		unknown_reason: null,
		drift_interval_minutes: 15,
		stale_after_ms: 1_980_000,
		last_observation_received_ms: NOW_MS - 90_000,
		last_observation_collected_ms: NOW_MS - 91_000,
		last_observation_time_source: 'server_estimate',
		policy_sha256_matches: true,
		defender_running_mode: 'passive',
		tamper_protected: true,
		tamper_protection_source: 'ATP',
		signature_age_hours: 2,
		signature_never_updated: false,
		owners: ['mdm', 'group_policy'],
		df56_counts: {
			not_applicable: 0,
			not_enforced: 1,
			defender_off: 1,
			managed_elsewhere: 1,
			not_auditable: 1,
			error: 1,
			compliant: 0,
			repaired: 0,
			drift: 1
		},
		differing_count: 2,
		differing_fields: [
			{
				setting: 'cloud_protection',
				state: 'managed_elsewhere',
				reason: 'intune_mdm_controls_setting',
				owner: 'mdm',
				desired: 'high',
				actual: 'default',
				unmet_dependencies: []
			},
			{
				setting: 'network_protection',
				state: 'drift',
				reason: 'value_mismatch',
				owner: null,
				desired: 'block',
				actual: 'audit',
				unmet_dependencies: ['cloud_protection_off']
			}
		]
	},
	{
		tenant_id: TENANT_B,
		tenant_name: 'Northwood Dental',
		site_id: SITE_B1,
		site_name: 'Northwood HQ',
		device_id: 'dddddddd-dddd-4ddd-8ddd-000000000004',
		hostname: 'DENTAL-UNKNOWN-01',
		ring: 'canary',
		connected: false,
		last_seen_ms: null,
		revoked_ms: null,
		status: 'unknown',
		stale_reason: null,
		unknown_reason: 'never_reported',
		drift_interval_minutes: 30,
		stale_after_ms: 3_960_000,
		last_observation_received_ms: null,
		last_observation_collected_ms: null,
		last_observation_time_source: null,
		policy_sha256_matches: false,
		defender_running_mode: null,
		tamper_protected: null,
		tamper_protection_source: null,
		signature_age_hours: null,
		signature_never_updated: false,
		owners: [],
		df56_counts: {
			not_applicable: 0,
			not_enforced: 0,
			defender_off: 0,
			managed_elsewhere: 0,
			not_auditable: 0,
			error: 0,
			compliant: 0,
			repaired: 0,
			drift: 0
		},
		differing_count: 0,
		differing_fields: []
	}
];

function buildResponse(url: URL): DefenderComplianceMatrixResponse {
	const tenantId = url.searchParams.get('tenant_id') ?? '';
	const siteId = url.searchParams.get('site_id') ?? '';
	const status = (url.searchParams.get('status') ?? '') as ComplianceStatus | '';
	const df56 = (url.searchParams.get('df56_state') ?? '') as ComplianceState | '';
	const owner = (url.searchParams.get('owner') ?? '') as PolicyOwner | '';
	const q = (url.searchParams.get('q') ?? '').toLowerCase();

	const scoped = ALL_DEVICES.filter(
		(d) => (tenantId === '' || d.tenant_id === tenantId) && (siteId === '' || d.site_id === siteId)
	);
	const filtered = scoped.filter((d) => {
		if (status !== '' && d.status !== status) return false;
		if (df56 !== '') {
			if (d.status === 'stale' || d.status === 'unknown') return false;
			if (d.df56_counts[df56] === 0) return false;
		}
		if (owner !== '') {
			if (d.status === 'stale' || d.status === 'unknown') return false;
			if (!d.owners.includes(owner)) return false;
		}
		if (q !== '' && !(d.hostname ?? '').toLowerCase().includes(q)) return false;
		return true;
	});

	const countOf = (list: ComplianceDeviceSummary[]) => {
		const c = {
			total_devices: list.length,
			compliant: 0,
			drifting: 0,
			failing: 0,
			not_applicable: 0,
			stale: 0,
			unknown: 0,
			df56: {
				not_applicable: 0,
				not_enforced: 0,
				defender_off: 0,
				managed_elsewhere: 0,
				not_auditable: 0,
				error: 0,
				compliant: 0,
				repaired: 0,
				drift: 0
			}
		};
		for (const d of list) {
			c[d.status] += 1;
			if (d.status !== 'stale' && d.status !== 'unknown') {
				for (const k of Object.keys(c.df56) as Array<keyof typeof c.df56>) {
					if (d.df56_counts[k] > 0) c.df56[k] += 1;
				}
			}
		}
		return c;
	};

	const tenantIds = Array.from(new Set(scoped.map((d) => d.tenant_id)));
	const siteIds = Array.from(new Set(scoped.map((d) => d.site_id)));

	return {
		evaluated_at_ms: NOW_MS,
		totals: countOf(scoped),
		tenants: tenantIds.map((tid) => {
			const group = scoped.filter((d) => d.tenant_id === tid);
			return {
				tenant_id: tid,
				tenant_name: group[0]!.tenant_name,
				counts: countOf(group)
			};
		}),
		sites: siteIds.map((sid) => {
			const group = scoped.filter((d) => d.site_id === sid);
			return {
				tenant_id: group[0]!.tenant_id,
				tenant_name: group[0]!.tenant_name,
				site_id: sid,
				site_name: group[0]!.site_name,
				counts: countOf(group)
			};
		}),
		sites_truncated: false,
		devices: filtered,
		next_cursor: null
	};
}

async function mountRoutes(page: Page) {
	const seenQueries: string[] = [];
	await page.route('**/api/v1/session', (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(ADMIN_SESSION)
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
						devices: 2,
						signed_script_mode: false
					},
					{
						id: TENANT_B,
						name: 'Northwood Dental',
						archived: false,
						sites: 1,
						devices: 2,
						signed_script_mode: false
					}
				] satisfies TenantSummary[],
				next_cursor: null
			})
		})
	);
	await page.route('**/api/v1/fleet/compliance/defender**', (route) => {
		const url = new URL(route.request().url());
		seenQueries.push(url.search);
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(buildResponse(url))
		});
	});
	await page.route(
		`**/api/v1/tenants/${TENANT_B}/devices/dddddddd-dddd-4ddd-8ddd-000000000003/compliance`,
		(route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					evaluated_at_ms: NOW_MS,
					tenant_id: TENANT_B,
					tenant_name: 'Northwood Dental',
					site_id: SITE_B1,
					site_name: 'Northwood HQ',
					device_id: 'dddddddd-dddd-4ddd-8ddd-000000000003',
					hostname: 'DENTAL-FAIL-01',
					ring: 'critical',
					connected: true,
					last_seen_ms: NOW_MS - 5_000,
					revoked_ms: null,
					status: 'failing',
					stale_reason: null,
					unknown_reason: null,
					drift_interval_minutes: 15,
					stale_after_ms: 1_980_000,
					compiled_policy_sha256: 'a'.repeat(64),
					report_policy_sha256: 'a'.repeat(64),
					policy_sha256_matches: true,
					report_sequence: 4,
					report_schema_version: '1.0',
					last_observation_received_ms: NOW_MS - 90_000,
					last_observation_collected_ms: NOW_MS - 91_000,
					last_observation_time_source: 'server_estimate',
					owners: ['mdm', 'group_policy'],
					df56_counts: ALL_DEVICES[2]!.df56_counts,
					differing_count: 2,
					observation: {
						running_mode: 'passive',
						raw_running_mode: 'Passive',
						disable_antispyware_gpo: false,
						tamper_protected: true,
						tamper_protection_source: 'ATP',
						signature_age_hours: 2,
						signature_never_updated: false,
						signature_version: '1.421.100.0',
						product_version: '4.18.25010.11',
						engine_version: '1.1.25010.7',
						managed_defender_product_type: 6,
						controlled_configuration_state: null,
						security_center_available: true,
						registered_antivirus: [],
						unmanaged_asr_rules: {},
						unlisted_exclusions: {}
					},
					settings: [
						{
							setting: 'cloud_protection',
							state: 'managed_elsewhere',
							reason: 'intune_mdm_controls_setting',
							owner: 'mdm',
							desired: 'high',
							actual: 'default',
							unmet_dependencies: [],
							collected_ms: NOW_MS - 91_000,
							time_source: 'server_estimate',
							reported_ms: NOW_MS - 90_000
						}
					]
				} satisfies DeviceDefenderComplianceDetail)
			})
	);
	return seenQueries;
}

test('compliance matrix displays all 6 buckets, heartbeat-resumed stale separation, DF-56 & DF-39 drilldowns, and differing values', async ({
	page,
	baseURL
}) => {
	const seen = watch(page);
	const queries = await mountRoutes(page);

	await page.goto('/compliance', { waitUntil: 'networkidle' });
	await expect(page.getByRole('heading', { level: 1, name: 'Defender compliance' })).toBeVisible();

	// 1. All 6 buckets rendered distinctly with exact counts (stale device excluded from compliant!).
	await expect(page.locator('[data-status-count="compliant"]')).toHaveText('1');
	await expect(page.locator('[data-status-count="drifting"]')).toHaveText('0');
	await expect(page.locator('[data-status-count="failing"]')).toHaveText('1');
	await expect(page.locator('[data-status-count="not_applicable"]')).toHaveText('0');
	await expect(page.locator('[data-status-count="stale"]')).toHaveText('1');
	await expect(page.locator('[data-status-count="unknown"]')).toHaveText('1');

	// 2. Heartbeat-resumed stale device shows Online AND Stale (Receipt expired) simultaneously.
	const staleRow = page.locator('[data-device-row="dddddddd-dddd-4ddd-8ddd-000000000002"]');
	await expect(staleRow).toContainText('CLINIC-STALE-HB');
	await expect(staleRow).toContainText('Online');
	await expect(staleRow).toContainText('Stale');
	await expect(staleRow).toContainText('Receipt expired');

	// 3. Click Stale card vs Unknown card — kept strictly separate.
	await page.locator('[data-status-card="stale"]').click();
	await expect(page.locator('[data-device-row]')).toHaveCount(1);
	await expect(staleRow).toBeVisible();

	await page.locator('[data-status-card="unknown"]').click();
	await expect(page.locator('[data-device-row]')).toHaveCount(1);
	await expect(
		page.locator('[data-device-row="dddddddd-dddd-4ddd-8ddd-000000000004"]')
	).toContainText('Never reported');

	// Reset filters.
	await page.locator('[data-reset-filters="true"]').click();
	await expect(page.locator('[data-device-row]')).toHaveCount(4);

	// 4. Drill into DF-56 managed_elsewhere and DF-39 authority MDM / Intune.
	await page.locator('[data-df56-pill="managed_elsewhere"]').click();
	await expect(page.locator('[data-device-row]')).toHaveCount(1);
	const failRow = page.locator('[data-device-row="dddddddd-dddd-4ddd-8ddd-000000000003"]');
	await expect(failRow).toContainText('DENTAL-FAIL-01');
	await expect(failRow).toContainText('MDM / Intune');

	// 5. Expand inline differing fields -> desired vs actual + authority + unmet dependencies.
	await failRow.getByRole('button', { name: /Show 2 diffs/ }).click();
	const diffRow = page.locator('[data-diff-row="dddddddd-dddd-4ddd-8ddd-000000000003"]');
	await expect(diffRow).toContainText('cloud_protection');
	await expect(diffRow).toContainText('high');
	await expect(diffRow).toContainText('default');
	await expect(diffRow).toContainText('network_protection');
	await expect(diffRow).toContainText('block');
	await expect(diffRow).toContainText('audit');
	await expect(diffRow).toContainText('cloud_protection_off');

	// 6. Load full Defender observation report inline.
	await failRow.getByRole('button', { name: 'Full report' }).click();
	await expect(diffRow).toContainText('Full Defender observation');
	await expect(diffRow).toContainText('Passive');
	await expect(diffRow).toContainText('4.18.25010.11');

	// 7. Open published Q-50 staleness threshold reference.
	await page.getByText('When reports become stale').click();
	await expect(page.getByText('33 min (1,980 s)')).toBeVisible();
	await expect(page.getByText('66 min (3,960 s)')).toBeVisible();
	await expect(page.getByText('132 min (7,920 s)')).toBeVisible();

	// 8. With everything open, no rule or decision number of ours reaches the operator.
	expect(await page.locator('body').innerText()).not.toMatch(
		/\b(?:AL|D|DF|IN|MT|OA|PR|Q|TM)-\d+\b/
	);

	expect(queries.some((q) => q.includes('df56_state=managed_elsewhere'))).toBe(true);
	expect(seen.errors).toEqual([]);
	expect(seen.foreign(baseURL)).toEqual([]);
});

test('every status badge stays inside its card at every width', async ({ page }) => {
	await mountRoutes(page);
	await page.goto('/compliance', { waitUntil: 'networkidle' });
	const badges = page.locator('[data-status-card] .badge');
	await expect(badges).toHaveCount(6);

	for (const width of [320, 390, 640, 768, 1024, 1180, 1280, 1440, 1920]) {
		await page.setViewportSize({ width, height: 900 });
		const spilled = await badges.evaluateAll((elements) =>
			elements
				.filter((badge) => {
					const card = badge.closest('[data-status-card]')!.getBoundingClientRect();
					const box = badge.getBoundingClientRect();
					return box.left < card.left || box.right > card.right;
				})
				.map((badge) => badge.textContent!.trim())
		);
		expect(spilled, `badges outside their card at ${width}px`).toEqual([]);
	}
});
