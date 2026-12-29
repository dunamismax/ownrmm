import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page, type Route } from '@playwright/test';
import type {
	DeviceInfo,
	DeviceInventory,
	DevicePatchHistoryResponse,
	PatchComplianceDeviceRow,
	PatchComplianceDevicesResponse,
	PatchComplianceSummaryResponse,
	PatchLatencyTargetsResponse,
	PendingRebootDeviceRow,
	PendingRebootsResponse,
	Role,
	SessionInfo,
	SetPatchLatencyTargetsRequest,
	TenantInfo,
	UpdateExceptionInfo
} from '../src/lib/api/types.ts';
import { seedSignedMode } from './lib/signed-mode.ts';
import { seedUpdates } from './lib/updates-mock.ts';
import { watch, WCAG_TAGS } from './lib/watch.ts';

// P3.3b Part 2 mocked browser verification:
// 1. Patch compliance dashboard (/compliance?tab=patching): all 8 WU-104 states reconciling to
//    total scoped devices, WSUS unverified "Nothing missing that its server offers", out-of-servicing
//    never green, ESU-covered shown distinctly with commercial ESU caveat, failed scan attempt never
//    turning state green, 12-month latency "No data" vs percentage, tenant latency target editor
//    (editable for admin, read-only for technician/auditor), clickable ring/tenant/site rollups,
//    search, and cursor pagination.
// 2. Fleet-wide pending reboots (/compliance?tab=reboots): restart_not_observed banner and first-row
//    ordering with plain manual-restart guidance, cause, policy, WU-75 state, snoozes, and link to
//    device Updates tab.
// 3. Per-device rolling-year patch history (/devices/[tenantId]/[deviceId]?tab=updates): WU-111
//    summary, last complete scan vs failed attempt, next/missed windows, unknown-date update kept
//    visible outside targets, expandable revisions, exceptions with actor & reason, and close_missing.
// 4. Plain-text XSS resistance, zero internal rule IDs in visible UI, and WCAG 2.2 AA in light & dark.

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const TENANT_B = '22222222-2222-4222-8222-222222222222';
const SITE_A1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1';
const SITE_B1 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1';

const DEV_CURRENT = 'dddddddd-dddd-4ddd-8ddd-000000000001';
const DEV_WSUS = 'dddddddd-dddd-4ddd-8ddd-000000000002';
const DEV_OOS = 'dddddddd-dddd-4ddd-8ddd-000000000003';
const DEV_BEHIND = 'dddddddd-dddd-4ddd-8ddd-000000000004';
const DEV_NEVER = 'dddddddd-dddd-4ddd-8ddd-000000000005';

const UPD_MISSED = 'f1111111-1111-4111-8111-111111111111';
const UPD_UNKNOWN_DATE = 'f2222222-2222-4222-8222-222222222222';
const UPD_NO_LONGER = 'f3333333-3333-4333-8333-333333333333';

const NOW_MS = Date.UTC(2026, 11, 29, 12, 0, 0);
const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;

const HOSTILE_HOST = 'CLINIC-BEHIND <img src=x onerror="window.__xss=1">';
const HOSTILE_TITLE = 'Security Update <script>window.__xss=2</script> KB5039999';
const HOSTILE_REASON = 'Vendor app check <b>pending</b> <img src=x onerror="window.__xss=3">';

function makeSession(role: Role): SessionInfo {
	return {
		operator: {
			id: '00000000-0000-4000-8000-000000000001',
			email: `${role}@example.test`,
			display_name: `Synthetic ${role}`,
			is_super_admin: role === 'super_admin'
		},
		tenants: [
			{ tenant_id: TENANT_A, name: 'Harbour Clinic', role },
			...(role === 'super_admin'
				? [{ tenant_id: TENANT_B, name: 'Cedar Dental', role: 'super_admin' as Role }]
				: [])
		],
		expires_ms: Date.now() + 12 * HOUR_MS,
		step_up_until_ms: null
	};
}

const ALL_DEVICES: PatchComplianceDeviceRow[] = [
	{
		tenant_id: TENANT_A,
		tenant_name: 'Harbour Clinic',
		site_id: SITE_A1,
		site_name: 'Main Clinic',
		device_id: DEV_CURRENT,
		hostname: 'CLINIC-ESU-01',
		ring: 'canary',
		connected: true,
		last_seen_ms: NOW_MS - 30_000,
		enrolled_ms: NOW_MS - 90 * DAY_MS,
		revoked_ms: null,
		agent_removed_ms: null,
		state: 'current',
		servicing: {
			status: 'esu_covered',
			product: 'windows_10',
			edition_group: 'pro',
			version: '22H2',
			build: '19045.6466',
			servicing_end_date: '2025-10-14',
			coverage_ends_exclusive_ms: Date.UTC(2027, 9, 13, 7, 0, 0),
			esu_year: 2,
			esu_current_program_year: 2,
			esu_observed_status: 'activated',
			esu_observed_year: 2,
			consumer_esu_caveat: false,
			unknown_reason: null
		},
		unreadable_report: false,
		last_complete_scan_observed_ms: NOW_MS - 2 * HOUR_MS,
		last_complete_scan_time_source: 'server_estimate',
		last_complete_scan_received_ms: NOW_MS - 2 * HOUR_MS,
		last_snapshot_observed_ms: NOW_MS - 2 * HOUR_MS,
		last_snapshot_received_ms: NOW_MS - 2 * HOUR_MS,
		snapshot_current: true,
		snapshot_incomplete: [],
		latest_attempt: {
			trigger: 'schedule',
			finished_ms: NOW_MS - 2 * HOUR_MS,
			result: 'succeeded',
			hresult: null
		},
		source: 'microsoft_update',
		manager: 'none',
		control: 'enforce',
		control_held_reason: null,
		restart_policy: 'notify',
		next_window: { start_ms: NOW_MS + DAY_MS, end_ms: NOW_MS + DAY_MS + 4 * HOUR_MS },
		missed_window: null,
		last_restart: null,
		missing_count: 0,
		missing_past_target_count: 0,
		restart_pending: false,
		restart_state: 'none',
		restart_problem: null,
		latency: {
			met: 4,
			missed: 0,
			not_due: 0,
			outside: 0,
			missed_with_exception: 0,
			share_basis_points: 10_000
		}
	},
	{
		tenant_id: TENANT_A,
		tenant_name: 'Harbour Clinic',
		site_id: SITE_A1,
		site_name: 'Main Clinic',
		device_id: DEV_WSUS,
		hostname: 'CLINIC-WSUS-02',
		ring: 'standard',
		connected: true,
		last_seen_ms: NOW_MS - 60_000,
		enrolled_ms: NOW_MS - 60 * DAY_MS,
		revoked_ms: null,
		agent_removed_ms: null,
		state: 'unverified',
		servicing: {
			status: 'serviced',
			product: 'windows_11',
			edition_group: 'pro',
			version: '26H2',
			build: '26300.10253',
			servicing_end_date: '2028-10-10',
			coverage_ends_exclusive_ms: null,
			esu_year: null,
			esu_current_program_year: null,
			esu_observed_status: null,
			esu_observed_year: null,
			consumer_esu_caveat: false,
			unknown_reason: null
		},
		unreadable_report: false,
		last_complete_scan_observed_ms: NOW_MS - 3 * HOUR_MS,
		last_complete_scan_time_source: 'server_estimate',
		last_complete_scan_received_ms: NOW_MS - 3 * HOUR_MS,
		last_snapshot_observed_ms: NOW_MS - 3 * HOUR_MS,
		last_snapshot_received_ms: NOW_MS - 3 * HOUR_MS,
		snapshot_current: true,
		snapshot_incomplete: [],
		latest_attempt: {
			trigger: 'schedule',
			finished_ms: NOW_MS - 3 * HOUR_MS,
			result: 'succeeded',
			hresult: null
		},
		source: 'wsus',
		manager: 'source_only',
		control: 'enforce',
		control_held_reason: null,
		restart_policy: 'window_only',
		next_window: null,
		missed_window: null,
		last_restart: null,
		missing_count: 0,
		missing_past_target_count: 0,
		restart_pending: false,
		restart_state: 'none',
		restart_problem: null,
		latency: {
			met: 0,
			missed: 0,
			not_due: 0,
			outside: 2,
			missed_with_exception: 0,
			share_basis_points: null
		}
	},
	{
		tenant_id: TENANT_A,
		tenant_name: 'Harbour Clinic',
		site_id: SITE_A1,
		site_name: 'Main Clinic',
		device_id: DEV_OOS,
		hostname: 'CLINIC-WIN10-OOS',
		ring: 'standard',
		connected: true,
		last_seen_ms: NOW_MS - 45_000,
		enrolled_ms: NOW_MS - 120 * DAY_MS,
		revoked_ms: null,
		agent_removed_ms: null,
		state: 'out_of_servicing',
		servicing: {
			status: 'out_of_servicing',
			product: 'windows_10',
			edition_group: 'pro',
			version: '22H2',
			build: '19045.6456',
			servicing_end_date: '2025-10-14',
			coverage_ends_exclusive_ms: Date.UTC(2025, 9, 15, 7, 0, 0),
			esu_year: null,
			esu_current_program_year: 2,
			esu_observed_status: 'absent',
			esu_observed_year: null,
			consumer_esu_caveat: true,
			unknown_reason: null
		},
		unreadable_report: false,
		last_complete_scan_observed_ms: NOW_MS - HOUR_MS,
		last_complete_scan_time_source: 'server_estimate',
		last_complete_scan_received_ms: NOW_MS - HOUR_MS,
		last_snapshot_observed_ms: NOW_MS - HOUR_MS,
		last_snapshot_received_ms: NOW_MS - HOUR_MS,
		snapshot_current: true,
		snapshot_incomplete: [],
		latest_attempt: {
			trigger: 'schedule',
			finished_ms: NOW_MS - HOUR_MS,
			result: 'succeeded',
			hresult: null
		},
		source: 'windows_update',
		manager: 'none',
		control: 'observe',
		control_held_reason: null,
		restart_policy: 'suppress',
		next_window: null,
		missed_window: null,
		last_restart: null,
		missing_count: 0,
		missing_past_target_count: 0,
		restart_pending: false,
		restart_state: 'none',
		restart_problem: null,
		latency: {
			met: 0,
			missed: 0,
			not_due: 0,
			outside: 0,
			missed_with_exception: 0,
			share_basis_points: null
		}
	},
	{
		tenant_id: TENANT_A,
		tenant_name: 'Harbour Clinic',
		site_id: SITE_A1,
		site_name: 'Main Clinic',
		device_id: DEV_BEHIND,
		hostname: HOSTILE_HOST,
		ring: 'critical',
		connected: true,
		last_seen_ms: NOW_MS - 15_000,
		enrolled_ms: NOW_MS - 90 * DAY_MS,
		revoked_ms: null,
		agent_removed_ms: null,
		state: 'behind',
		servicing: {
			status: 'serviced',
			product: 'windows_11',
			edition_group: 'pro',
			version: '26H2',
			build: '26300.10253',
			servicing_end_date: '2028-10-10',
			coverage_ends_exclusive_ms: null,
			esu_year: null,
			esu_current_program_year: null,
			esu_observed_status: null,
			esu_observed_year: null,
			consumer_esu_caveat: false,
			unknown_reason: null
		},
		unreadable_report: false,
		last_complete_scan_observed_ms: NOW_MS - 4 * HOUR_MS,
		last_complete_scan_time_source: 'server_estimate',
		last_complete_scan_received_ms: NOW_MS - 4 * HOUR_MS,
		last_snapshot_observed_ms: NOW_MS - 4 * HOUR_MS,
		last_snapshot_received_ms: NOW_MS - 4 * HOUR_MS,
		snapshot_current: true,
		snapshot_incomplete: [],
		latest_attempt: {
			trigger: 'schedule',
			finished_ms: NOW_MS - 10 * 60_000,
			result: 'failed',
			hresult: 0x8024_402c
		},
		source: 'microsoft_update',
		manager: 'none',
		control: 'enforce',
		control_held_reason: null,
		restart_policy: 'notify',
		next_window: { start_ms: NOW_MS + 6 * HOUR_MS, end_ms: NOW_MS + 10 * HOUR_MS },
		missed_window: { start_ms: NOW_MS - 2 * DAY_MS, end_ms: NOW_MS - 2 * DAY_MS + 4 * HOUR_MS },
		last_restart: null,
		missing_count: 2,
		missing_past_target_count: 1,
		restart_pending: true,
		restart_state: 'pending',
		restart_problem: 'restart_not_observed',
		latency: {
			met: 1,
			missed: 1,
			not_due: 0,
			outside: 1,
			missed_with_exception: 1,
			share_basis_points: 5_000
		}
	},
	{
		tenant_id: TENANT_B,
		tenant_name: 'Cedar Dental',
		site_id: SITE_B1,
		site_name: 'Cedar HQ',
		device_id: DEV_NEVER,
		hostname: 'CEDAR-LAPTOP-01',
		ring: 'standard',
		connected: false,
		last_seen_ms: NOW_MS - 10 * DAY_MS,
		enrolled_ms: NOW_MS - 12 * DAY_MS,
		revoked_ms: null,
		agent_removed_ms: null,
		state: 'never_scanned',
		servicing: {
			status: 'unknown_servicing',
			product: null,
			edition_group: null,
			version: null,
			build: null,
			servicing_end_date: null,
			coverage_ends_exclusive_ms: null,
			esu_year: null,
			esu_current_program_year: null,
			esu_observed_status: null,
			esu_observed_year: null,
			consumer_esu_caveat: false,
			unknown_reason: 'unknown_edition'
		},
		unreadable_report: false,
		last_complete_scan_observed_ms: null,
		last_complete_scan_time_source: null,
		last_complete_scan_received_ms: null,
		last_snapshot_observed_ms: null,
		last_snapshot_received_ms: null,
		snapshot_current: false,
		snapshot_incomplete: [],
		latest_attempt: null,
		source: null,
		manager: null,
		control: null,
		control_held_reason: null,
		restart_policy: null,
		next_window: null,
		missed_window: null,
		last_restart: null,
		missing_count: 0,
		missing_past_target_count: 0,
		restart_pending: false,
		restart_state: null,
		restart_problem: null,
		latency: {
			met: 0,
			missed: 0,
			not_due: 0,
			outside: 0,
			missed_with_exception: 0,
			share_basis_points: null
		}
	}
];

const PENDING_REBOOTS: PendingRebootDeviceRow[] = [
	{
		tenant_id: TENANT_A,
		tenant_name: 'Harbour Clinic',
		site_id: SITE_A1,
		site_name: 'Main Clinic',
		device_id: DEV_BEHIND,
		hostname: HOSTILE_HOST,
		ring: 'critical',
		connected: true,
		last_seen_ms: NOW_MS - 15_000,
		reported_by_heartbeat: true,
		reported_by_patch_report: true,
		since_ms: NOW_MS - 3 * HOUR_MS,
		cause: 'ownrmm',
		reasons: ['windows_update', 'cbs'],
		restart_policy: 'notify',
		wu75_state: 'pending',
		problem: 'restart_not_observed',
		until_ms: null,
		snoozes_used: 2,
		signed_in: 1,
		away: 0
	},
	{
		tenant_id: TENANT_B,
		tenant_name: 'Cedar Dental',
		site_id: SITE_B1,
		site_name: 'Cedar HQ',
		device_id: DEV_NEVER,
		hostname: 'CEDAR-SRV-02',
		ring: 'standard',
		connected: true,
		last_seen_ms: NOW_MS - 25_000,
		reported_by_heartbeat: true,
		reported_by_patch_report: false,
		since_ms: NOW_MS - 18 * HOUR_MS,
		cause: 'other',
		reasons: ['file_rename'],
		restart_policy: 'window_only',
		wu75_state: 'pending',
		problem: null,
		until_ms: null,
		snoozes_used: 0,
		signed_in: null,
		away: null
	}
];

function summarize(rows: PatchComplianceDeviceRow[]): PatchComplianceSummaryResponse {
	const counts = (subset: PatchComplianceDeviceRow[]) => ({
		total_devices: subset.length,
		out_of_servicing: subset.filter((d) => d.state === 'out_of_servicing').length,
		never_scanned: subset.filter((d) => d.state === 'never_scanned').length,
		stale: subset.filter((d) => d.state === 'stale').length,
		unverified: subset.filter((d) => d.state === 'unverified').length,
		behind: subset.filter((d) => d.state === 'behind').length,
		restart_pending: subset.filter((d) => d.state === 'restart_pending').length,
		waiting: subset.filter((d) => d.state === 'waiting').length,
		current: subset.filter((d) => d.state === 'current').length
	});
	const servicing = (subset: PatchComplianceDeviceRow[]) => ({
		serviced: subset.filter((d) => d.servicing.status === 'serviced').length,
		esu_covered: subset.filter((d) => d.servicing.status === 'esu_covered').length,
		out_of_servicing: subset.filter((d) => d.servicing.status === 'out_of_servicing').length,
		unknown_servicing: subset.filter((d) => d.servicing.status === 'unknown_servicing').length
	});
	const sumLatency = (subset: PatchComplianceDeviceRow[]) => {
		const met = subset.reduce((a, d) => a + d.latency.met, 0);
		const missed = subset.reduce((a, d) => a + d.latency.missed, 0);
		const not_due = subset.reduce((a, d) => a + d.latency.not_due, 0);
		const outside = subset.reduce((a, d) => a + d.latency.outside, 0);
		const missed_with_exception = subset.reduce((a, d) => a + d.latency.missed_with_exception, 0);
		const denom = met + missed;
		return {
			met,
			missed,
			not_due,
			outside,
			missed_with_exception,
			share_basis_points: denom === 0 ? null : Math.floor((met * 10_000) / denom)
		};
	};
	const overall = sumLatency(rows);
	const empty = {
		met: 0,
		missed: 0,
		not_due: 0,
		outside: 0,
		missed_with_exception: 0,
		share_basis_points: null
	};

	const tenantIds = Array.from(new Set(rows.map((r) => r.tenant_id)));
	const tenants = tenantIds.map((id) => {
		const sub = rows.filter((r) => r.tenant_id === id);
		return {
			tenant_id: id,
			tenant_name: sub[0]!.tenant_name,
			policy_revision: 5,
			counts: counts(sub),
			servicing: servicing(sub),
			latency: sumLatency(sub)
		};
	});
	const siteIds = Array.from(new Set(rows.map((r) => r.site_id)));
	const sites = siteIds.map((id) => {
		const sub = rows.filter((r) => r.site_id === id);
		return {
			tenant_id: sub[0]!.tenant_id,
			tenant_name: sub[0]!.tenant_name,
			site_id: id,
			site_name: sub[0]!.site_name,
			counts: counts(sub),
			servicing: servicing(sub),
			latency: sumLatency(sub)
		};
	});
	const rings = (['canary', 'standard', 'critical'] as const).map((ring) => {
		const sub = rows.filter((r) => r.ring === ring);
		return { ring, counts: counts(sub), servicing: servicing(sub), latency: sumLatency(sub) };
	});

	return {
		evaluated_at_ms: NOW_MS,
		lifecycle_table_version: '2026-12-29.1',
		global_policy_version: 2,
		policy_revision: tenantIds.length === 1 ? 5 : null,
		totals: counts(rows),
		servicing: servicing(rows),
		latency: {
			overall,
			critical: overall,
			important: empty,
			moderate: empty,
			low: empty,
			not_rated: empty
		},
		tenants,
		sites,
		sites_truncated: false,
		rings
	};
}

function json(route: Route, body: unknown, status = 200) {
	return route.fulfill({
		status,
		contentType: 'application/json',
		body: JSON.stringify(body)
	});
}

async function mountMock(page: Page, role: Role, opts: { failExportTooLarge?: boolean } = {}) {
	const savedTargets: SetPatchLatencyTargetsRequest[] = [];
	const closedExceptions: Array<Record<string, unknown>> = [];
	const exportRequests: string[] = [];
	let currentTargets: PatchLatencyTargetsResponse = {
		critical_days: 14,
		important_days: 30,
		moderate_days: null,
		low_days: null,
		not_rated_days: null
	};
	let closedNoLonger = false;

	const visibleDevices =
		role === 'super_admin' ? ALL_DEVICES : ALL_DEVICES.filter((d) => d.tenant_id === TENANT_A);
	const visibleReboots =
		role === 'super_admin'
			? PENDING_REBOOTS
			: PENDING_REBOOTS.filter((d) => d.tenant_id === TENANT_A);

	await page.addInitScript(() => localStorage.setItem('ownrmm.session', '1'));
	await page.route('**/api/v1/**', (route) =>
		json(route, { error: 'unmocked', message: `Unmocked ${route.request().url()}` }, 502)
	);
	await seedSignedMode(page);
	await page.route('**/api/v1/session', (route) => json(route, makeSession(role)));
	await page.route('**/api/v1/tenants', (route) =>
		json(route, {
			items: [
				{
					id: TENANT_A,
					name: 'Harbour Clinic',
					archived: false,
					sites: 1,
					devices: 4,
					signed_script_mode: true
				},
				...(role === 'super_admin'
					? [
							{
								id: TENANT_B,
								name: 'Cedar Dental',
								archived: false,
								sites: 1,
								devices: 1,
								signed_script_mode: true
							}
						]
					: [])
			],
			next_cursor: null
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}`, (route) =>
		json(route, {
			id: TENANT_A,
			name: 'Harbour Clinic',
			archived: false,
			role,
			signed_script_mode: true
		} satisfies TenantInfo)
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
		json(route, {
			items: [{ id: SITE_A1, name: 'Main Clinic', created_ms: NOW_MS }],
			next_cursor: null
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_B}/sites`, (route) =>
		json(route, {
			items: [{ id: SITE_B1, name: 'Cedar HQ', created_ms: NOW_MS }],
			next_cursor: null
		})
	);

	// Mock Defender compliance & device directory endpoints so Export CSV / PDF can be tested on all three pages.
	const emptyDf56 = {
		not_applicable: 0,
		not_enforced: 0,
		defender_off: 0,
		managed_elsewhere: 0,
		not_auditable: 0,
		error: 0,
		compliant: 0,
		repaired: 0,
		drift: 0
	};
	const defenderMatrix = {
		evaluated_at_ms: NOW_MS,
		totals: {
			total_devices: 1,
			compliant: 1,
			drifting: 0,
			failing: 0,
			not_applicable: 0,
			stale: 0,
			unknown: 0,
			df56: { ...emptyDf56, compliant: 1 }
		},
		tenants: [
			{
				tenant_id: TENANT_A,
				tenant_name: 'Harbour Clinic',
				counts: {
					total_devices: 1,
					compliant: 1,
					drifting: 0,
					failing: 0,
					not_applicable: 0,
					stale: 0,
					unknown: 0,
					df56: { ...emptyDf56, compliant: 1 }
				}
			}
		],
		sites: [
			{
				tenant_id: TENANT_A,
				tenant_name: 'Harbour Clinic',
				site_id: SITE_A1,
				site_name: 'Main Clinic',
				counts: {
					total_devices: 1,
					compliant: 1,
					drifting: 0,
					failing: 0,
					not_applicable: 0,
					stale: 0,
					unknown: 0,
					df56: { ...emptyDf56, compliant: 1 }
				}
			}
		],
		devices: [],
		next_cursor: null
	};
	await page.route('**/api/v1/fleet/compliance/defender', (route) => json(route, defenderMatrix));
	await page.route('**/api/v1/fleet/compliance/defender?*', (route) => json(route, defenderMatrix));
	await page.route('**/api/v1/tenants/*/compliance/defender', (route) =>
		json(route, defenderMatrix)
	);
	await page.route('**/api/v1/tenants/*/compliance/defender?*', (route) =>
		json(route, defenderMatrix)
	);
	await page.route('**/api/v1/tenants/*/devices', (route) =>
		json(route, { items: [], next_cursor: null })
	);
	await page.route('**/api/v1/tenants/*/devices?*', (route) =>
		json(route, { items: [], next_cursor: null })
	);
	await page.route('**/api/v1/fleet/devices**', (route) =>
		json(route, { items: [], next_cursor: null })
	);

	// Mock all 6 frozen-scope CSV/PDF export routes (MT-298).
	const handleExport = (slug: string) => (route: Route) => {
		const url = new URL(route.request().url());
		exportRequests.push(`${url.pathname}${url.search}`);
		if (opts.failExportTooLarge) {
			return json(
				route,
				{
					error: 'export_too_large',
					message:
						'This export has 6000 rows, which exceeds the 5000-row PDF limit. Narrow the scope and try again.'
				},
				409
			);
		}
		const fmt = url.searchParams.get('format') === 'pdf' ? 'pdf' : 'csv';
		return route.fulfill({
			status: 200,
			headers: {
				'content-type': fmt === 'pdf' ? 'application/pdf' : 'text/csv; charset=utf-8',
				'content-disposition': `attachment; filename="ownrmm-${slug}-20261229T120000Z.${fmt}"`
			},
			body: fmt === 'pdf' ? '%PDF-1.4\n%%EOF\n' : '"record_type"\r\n"summary"\r\n'
		});
	};
	await page.route('**/api/v1/patch-compliance/export**', handleExport('patch-compliance'));
	await page.route(
		'**/api/v1/tenants/*/patch-compliance/export**',
		handleExport('patch-compliance')
	);
	await page.route(
		'**/api/v1/fleet/compliance/defender/export**',
		handleExport('defender-compliance')
	);
	await page.route(
		'**/api/v1/tenants/*/compliance/defender/export**',
		handleExport('defender-compliance')
	);
	await page.route('**/api/v1/fleet/inventory/export**', handleExport('inventory'));
	await page.route('**/api/v1/tenants/*/inventory/export**', handleExport('inventory'));

	function filterRows(url: URL, fixedTenant?: string): PatchComplianceDeviceRow[] {
		const tenantId = fixedTenant ?? url.searchParams.get('tenant_id') ?? '';
		const siteId = url.searchParams.get('site_id') ?? '';
		const ring = url.searchParams.get('ring') ?? '';
		const state = url.searchParams.get('state') ?? '';
		const servicing = url.searchParams.get('servicing') ?? '';
		const q = (url.searchParams.get('q') ?? '').toLowerCase();
		return visibleDevices.filter((d) => {
			if (tenantId && d.tenant_id !== tenantId) return false;
			if (siteId && d.site_id !== siteId) return false;
			if (ring && d.ring !== ring) return false;
			if (state && d.state !== state) return false;
			if (servicing && d.servicing.status !== servicing) return false;
			if (q && !(d.hostname ?? '').toLowerCase().includes(q)) return false;
			return true;
		});
	}

	await page.route('**/api/v1/patch-compliance/summary**', (route) => {
		const url = new URL(route.request().url());
		return json(route, summarize(filterRows(url)));
	});
	await page.route('**/api/v1/tenants/*/patch-compliance/summary**', (route) => {
		const url = new URL(route.request().url());
		const tenantId = url.pathname.split('/')[4] ?? '';
		return json(route, summarize(filterRows(url, tenantId)));
	});
	await page.route('**/api/v1/patch-compliance/devices**', (route) => {
		const url = new URL(route.request().url());
		const rows = filterRows(url);
		return json(route, {
			evaluated_at_ms: NOW_MS,
			lifecycle_table_version: '2026-12-29.1',
			total_matching: rows.length,
			devices: rows,
			next_cursor: null
		} satisfies PatchComplianceDevicesResponse);
	});
	await page.route('**/api/v1/tenants/*/patch-compliance/devices**', (route) => {
		const url = new URL(route.request().url());
		const tenantId = url.pathname.split('/')[4] ?? '';
		const rows = filterRows(url, tenantId);
		return json(route, {
			evaluated_at_ms: NOW_MS,
			lifecycle_table_version: '2026-12-29.1',
			total_matching: rows.length,
			devices: rows,
			next_cursor: null
		} satisfies PatchComplianceDevicesResponse);
	});
	await page.route('**/api/v1/patch-compliance/pending-reboots**', (route) => {
		const url = new URL(route.request().url());
		const tenantId = url.searchParams.get('tenant_id') ?? '';
		const ring = url.searchParams.get('ring') ?? '';
		const q = (url.searchParams.get('q') ?? '').toLowerCase();
		const rows = visibleReboots.filter((d) => {
			if (tenantId && d.tenant_id !== tenantId) return false;
			if (ring && d.ring !== ring) return false;
			if (q && !(d.hostname ?? '').toLowerCase().includes(q)) return false;
			return true;
		});
		return json(route, {
			evaluated_at_ms: NOW_MS,
			total_matching: rows.length,
			restart_not_observed_count: rows.filter((r) => r.problem === 'restart_not_observed').length,
			devices: rows,
			next_cursor: null
		} satisfies PendingRebootsResponse);
	});
	await page.route('**/api/v1/tenants/*/patch-compliance/pending-reboots**', (route) => {
		const url = new URL(route.request().url());
		const tenantId = url.pathname.split('/')[4] ?? '';
		const ring = url.searchParams.get('ring') ?? '';
		const rows = visibleReboots.filter((d) => {
			if (d.tenant_id !== tenantId) return false;
			if (ring && d.ring !== ring) return false;
			return true;
		});
		return json(route, {
			evaluated_at_ms: NOW_MS,
			total_matching: rows.length,
			restart_not_observed_count: rows.filter((r) => r.problem === 'restart_not_observed').length,
			devices: rows,
			next_cursor: null
		} satisfies PendingRebootsResponse);
	});

	await page.route('**/api/v1/tenants/*/patch-targets', (route) => {
		if (route.request().method() === 'PUT') {
			const body = route.request().postDataJSON() as SetPatchLatencyTargetsRequest;
			savedTargets.push(body);
			currentTargets = { ...body };
			return json(route, currentTargets);
		}
		return json(route, currentTargets);
	});

	// Device detail mocks for /devices/[tenantId]/[deviceId]?tab=updates
	await seedUpdates(page, TENANT_A);
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_BEHIND}`, (route) =>
		json(route, {
			id: DEV_BEHIND,
			site_id: SITE_A1,
			hostname: HOSTILE_HOST,
			os_family: 'windows',
			os_version: '10.0.26300',
			arch: 'x86_64',
			agent_version: '0.1.0',
			ring: 'critical',
			connected: true,
			enrolled_ms: NOW_MS - 90 * DAY_MS,
			last_seen_ms: NOW_MS - 15_000,
			revoked_ms: null,
			enrollment_token_id: null,
			capabilities: {},
			reported_policy_sha256: 'a'.repeat(64),
			last_protocol_version: 1,
			agent_removed_ms: null,
			terminal_tree_left_ms: null,
			agent_removal: null,
			pending_uninstall_request: null,
			remote_access: null
		} satisfies DeviceInfo)
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_BEHIND}/inventory`, (route) =>
		json(route, {
			device_id: DEV_BEHIND,
			site_id: SITE_A1,
			connected: true,
			last_seen_ms: NOW_MS - 15_000,
			hardware: null,
			os: null,
			network: null,
			software: null,
			services: null,
			accounts: null,
			readiness: null
		} satisfies DeviceInventory)
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_BEHIND}/policy`, (route) =>
		json(route, {
			device_id: DEV_BEHIND,
			compiled_version: 1,
			compiled_sha256: 'a'.repeat(64),
			compiled_at_ms: NOW_MS - DAY_MS,
			reported_sha256: 'a'.repeat(64),
			reported_at_ms: NOW_MS - HOUR_MS,
			refused_sha256: null,
			refused_reason: null,
			refused_settings: null,
			refused_count: null,
			refused_check: null,
			refused_detail: null,
			raised_settings: [],
			patch_raised_settings: [],
			unsupported_families: [],
			effective_document: null,
			provenance: {}
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_BEHIND}/compliance`, (route) =>
		json(route, {
			device_id: DEV_BEHIND,
			status: 'unknown',
			stale_reason: null,
			unknown_reason: 'never_reported',
			drift_interval_minutes: 30,
			stale_after_ms: 3_960_000,
			last_observation_received_ms: null,
			last_observation_collected_ms: null,
			last_observation_time_source: null,
			policy_sha256_matches: null,
			observation: null,
			settings: []
		})
	);
	await page.route(
		`**/api/v1/tenants/${TENANT_A}/devices/${DEV_BEHIND}/uninstall-history`,
		(route) => json(route, { pending: null, history: [] })
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_BEHIND}/remote-access`, (route) =>
		json(route, { device_id: DEV_BEHIND, observation: null, allowlist: [], rustdesk_relay: null })
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_BEHIND}/backup`, (route) =>
		json(route, { device_id: DEV_BEHIND, report: null })
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/update-exceptions**`, (route) => {
		if (route.request().method() === 'POST') {
			const body = route.request().postDataJSON() as Record<string, unknown>;
			closedExceptions.push(body);
			if (body.close_missing) closedNoLonger = true;
			return json(
				route,
				{
					id: 'e1111111-1111-4111-8111-111111111111',
					key: String(body.key),
					level: 'device',
					target_id: DEV_BEHIND,
					reason: String(body.reason),
					recorded_by: '00000000-0000-4000-8000-000000000001',
					recorded_ms: NOW_MS,
					closes_missing: Boolean(body.close_missing)
				} satisfies UpdateExceptionInfo,
				201
			);
		}
		return json(route, { items: [], next_cursor: null });
	});

	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_BEHIND}/patch-history`, (route) => {
		const behindDev = ALL_DEVICES.find((d) => d.device_id === DEV_BEHIND)!;
		const emptyLat = {
			met: 0,
			missed: 0,
			not_due: 0,
			outside: 0,
			missed_with_exception: 0,
			share_basis_points: null
		};
		const ex = {
			id: 'ex-1',
			source: 'exception' as const,
			key: 'kb:5039999',
			level: 'device' as const,
			target_id: DEV_BEHIND,
			reason: HOSTILE_REASON,
			actor_id: '00000000-0000-4000-8000-000000000001',
			actor_display_name: 'Pat Operator',
			recorded_ms: NOW_MS - DAY_MS,
			active: true,
			ended_ms: null,
			closes_missing: false
		};
		return json(route, {
			evaluated_at_ms: NOW_MS,
			lifecycle_table_version: '2026-12-29.1',
			policy_revision: 5,
			global_policy_version: 2,
			device: behindDev,
			targets: currentTargets,
			latency_by_severity: {
				overall: behindDev.latency,
				critical: behindDev.latency,
				important: emptyLat,
				moderate: emptyLat,
				low: emptyLat,
				not_rated: {
					met: 0,
					missed: 0,
					not_due: 0,
					outside: 1,
					missed_with_exception: 0,
					share_basis_points: null
				}
			},
			updates: [
				{
					update_id: UPD_MISSED,
					revisions: [
						{
							revision: 201,
							state: 'missing',
							currently_offered: true,
							release_evidence_kind: 'published',
							release_evidence_ms: NOW_MS - 20 * DAY_MS,
							first_offered_at_ms: NOW_MS - 19 * DAY_MS,
							last_offered_at_ms: NOW_MS - 4 * HOUR_MS,
							verified_at_ms: null,
							verified_time_source: null,
							verified_received_at_ms: null,
							verified_by_operation: null,
							verified_policy_sha256: null,
							closed_at_ms: null,
							closed_by_update_id: null,
							closed_by_revision: null,
							closed_exception_id: null,
							reopened_at_ms: null
						}
					],
					kb_numbers: [5_039_999],
					kb_truncated: false,
					title: HOSTILE_TITLE,
					classification: 'security_updates',
					severity: 'critical',
					optional: false,
					beta: false,
					in_scope: true,
					state: 'missing',
					currently_offered: true,
					release_evidence_kind: 'published',
					release_evidence_ms: NOW_MS - 20 * DAY_MS,
					first_offered_at_ms: NOW_MS - 19 * DAY_MS,
					last_offered_at_ms: NOW_MS - 4 * HOUR_MS,
					verified_at_ms: null,
					verified_time_source: null,
					verified_received_at_ms: null,
					verified_by_operation: null,
					verified_policy_sha256: null,
					closed_at_ms: null,
					closed_by_update_id: null,
					closed_by_revision: null,
					closed_exception_id: null,
					latency_bucket: 'missed',
					outside_reason: null,
					target_days: currentTargets.critical_days,
					due_ms: NOW_MS - 6 * DAY_MS,
					latency_days: 20,
					last_decision: 'eligible',
					decision_cause: { kind: 'setting', setting: 'ring_wait_days' },
					attention: null,
					exceptions: [ex]
				},
				{
					update_id: UPD_UNKNOWN_DATE,
					revisions: [
						{
							revision: 1,
							state: 'missing',
							currently_offered: true,
							release_evidence_kind: null,
							release_evidence_ms: null,
							first_offered_at_ms: NOW_MS - 3 * DAY_MS,
							last_offered_at_ms: NOW_MS - 4 * HOUR_MS,
							verified_at_ms: null,
							verified_time_source: null,
							verified_received_at_ms: null,
							verified_by_operation: null,
							verified_policy_sha256: null,
							closed_at_ms: null,
							closed_by_update_id: null,
							closed_by_revision: null,
							closed_exception_id: null,
							reopened_at_ms: null
						}
					],
					kb_numbers: [5_040_001],
					kb_truncated: false,
					title: 'Unrated Cumulative Update Without Release Date',
					classification: 'security_updates',
					severity: null,
					optional: false,
					beta: false,
					in_scope: true,
					state: 'missing',
					currently_offered: true,
					release_evidence_kind: null,
					release_evidence_ms: null,
					first_offered_at_ms: NOW_MS - 3 * DAY_MS,
					last_offered_at_ms: NOW_MS - 4 * HOUR_MS,
					verified_at_ms: null,
					verified_time_source: null,
					verified_received_at_ms: null,
					verified_by_operation: null,
					verified_policy_sha256: null,
					closed_at_ms: null,
					closed_by_update_id: null,
					closed_by_revision: null,
					closed_exception_id: null,
					latency_bucket: 'outside',
					outside_reason: 'no_release_date',
					target_days: currentTargets.critical_days,
					due_ms: null,
					latency_days: null,
					last_decision: 'release_unknown',
					decision_cause: null,
					attention: null,
					exceptions: []
				},
				{
					update_id: UPD_NO_LONGER,
					revisions: [
						{
							revision: 100,
							state: closedNoLonger ? 'closed_by_operator' : 'missing',
							currently_offered: false,
							release_evidence_kind: 'published',
							release_evidence_ms: NOW_MS - 35 * DAY_MS,
							first_offered_at_ms: NOW_MS - 34 * DAY_MS,
							last_offered_at_ms: NOW_MS - 10 * DAY_MS,
							verified_at_ms: null,
							verified_time_source: null,
							verified_received_at_ms: null,
							verified_by_operation: null,
							verified_policy_sha256: null,
							closed_at_ms: closedNoLonger ? NOW_MS : null,
							closed_by_update_id: null,
							closed_by_revision: null,
							closed_exception_id: closedNoLonger ? 'e1111111-1111-4111-8111-111111111111' : null,
							reopened_at_ms: null
						}
					],
					kb_numbers: [5_038_888],
					kb_truncated: false,
					title: 'Withdrawn WSUS Package',
					classification: 'updates',
					severity: 'important',
					optional: false,
					beta: false,
					in_scope: true,
					state: closedNoLonger ? 'closed_by_operator' : 'missing',
					currently_offered: false,
					release_evidence_kind: 'published',
					release_evidence_ms: NOW_MS - 35 * DAY_MS,
					first_offered_at_ms: NOW_MS - 34 * DAY_MS,
					last_offered_at_ms: NOW_MS - 10 * DAY_MS,
					verified_at_ms: null,
					verified_time_source: null,
					verified_received_at_ms: null,
					verified_by_operation: null,
					verified_policy_sha256: null,
					closed_at_ms: closedNoLonger ? NOW_MS : null,
					closed_by_update_id: null,
					closed_by_revision: null,
					closed_exception_id: closedNoLonger ? 'e1111111-1111-4111-8111-111111111111' : null,
					latency_bucket: 'missed',
					outside_reason: null,
					target_days: currentTargets.important_days,
					due_ms: NOW_MS - 5 * DAY_MS,
					latency_days: null,
					last_decision: null,
					decision_cause: null,
					attention: null,
					exceptions: closedNoLonger
						? [
								{
									id: 'e1111111-1111-4111-8111-111111111111',
									source: 'exception',
									key: `update:${UPD_NO_LONGER}`,
									level: 'device',
									target_id: DEV_BEHIND,
									reason: 'Withdrawn from WSUS after superseding rollup',
									actor_id: '00000000-0000-4000-8000-000000000001',
									actor_display_name: 'Synthetic super_admin',
									recorded_ms: NOW_MS,
									active: true,
									ended_ms: null,
									closes_missing: true
								}
							]
						: []
				}
			],
			exceptions: [ex],
			recent_outcomes: [
				{
					outcome_id: '01010101-1111-4111-8111-111111111111',
					operation: 'install',
					update_id: UPD_MISSED,
					revision: 201,
					state: 'failed',
					started_ms: NOW_MS - 2 * HOUR_MS,
					changed_ms: NOW_MS - HOUR_MS,
					started_time_source: 'server_estimate',
					changed_time_source: 'server_estimate',
					licence_accepted: true,
					hresult: 0x8007_0643,
					policy_sha256: 'a'.repeat(64),
					first_received_at_ms: NOW_MS - HOUR_MS,
					last_received_at_ms: NOW_MS - HOUR_MS
				}
			],
			outcomes_total: 1,
			outcomes_truncated: false
		} satisfies DevicePatchHistoryResponse);
	});

	return { savedTargets, closedExceptions, exportRequests };
}

async function expectAccessible(page: Page, label: string) {
	const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
	expect(results.violations, `${label} axe violations`).toEqual([]);
	const state = await page.evaluate(() => ({
		inline: document.querySelectorAll('script:not([src]), style, [style]').length,
		overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth
	}));
	expect(state.inline, `${label}: inline script/style`).toBe(0);
	expect(state.overflow, `${label}: horizontal overflow`).toBeLessThanOrEqual(0);
}

test.describe('P3.3b Part 2 patch compliance dashboard, pending reboots, and device history', () => {
	test('renders 8-state summary, WSUS/ESU/OOS/failed-scan semantics, latency No data & target editor, rollups, pending reboots, and device patch history', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		const mock = await mountMock(page, 'super_admin');

		// 1. Open Patch compliance tab on /compliance.
		await page.goto('/compliance?tab=patching', { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { level: 1, name: 'Patch compliance' })).toBeVisible();

		// Exact 8-state reconciliation (1+1+0+1+1+0+0+1 = 5 total).
		await expect(page.locator('[data-patch-state-count="out_of_servicing"]')).toHaveText('1');
		await expect(page.locator('[data-patch-state-count="never_scanned"]')).toHaveText('1');
		await expect(page.locator('[data-patch-state-count="stale"]')).toHaveText('0');
		await expect(page.locator('[data-patch-state-count="unverified"]')).toHaveText('1');
		await expect(page.locator('[data-patch-state-count="behind"]')).toHaveText('1');
		await expect(page.locator('[data-patch-state-count="restart_pending"]')).toHaveText('0');
		await expect(page.locator('[data-patch-state-count="waiting"]')).toHaveText('0');
		await expect(page.locator('[data-patch-state-count="current"]')).toHaveText('1');
		await expect(page.locator('[data-patch-totals-meta="true"]')).toContainText(
			'5 devices in scope'
		);

		// Only `current` badge uses green badge-ok; out_of_servicing is never green!
		const greenCards = await page.locator('[data-patch-state-card] .badge-ok').count();
		expect(greenCards).toBe(1);
		await expect(
			page.locator('[data-patch-state-card="out_of_servicing"] .badge-critical')
		).toBeVisible();

		// Servicing buckets + commercial ESU caveat.
		await expect(page.locator('[data-servicing-count="serviced"]')).toHaveText('2');
		await expect(page.locator('[data-servicing-count="esu_covered"]')).toHaveText('1');
		await expect(page.locator('[data-servicing-count="out_of_servicing"]')).toHaveText('1');
		await expect(page.locator('[data-servicing-count="unknown_servicing"]')).toHaveText('1');
		await expect(page.getByTestId('esu-commercial-caveat')).toContainText(
			'Commercial ESU licences only'
		);

		// WSUS unverified device explains "Nothing missing that its server offers".
		const wsusRow = page.locator(`[data-patch-device-row="${DEV_WSUS}"]`);
		await expect(wsusRow).toContainText('Unverified');
		await expect(wsusRow).toContainText('Nothing missing that its server offers');
		await expect(wsusRow).toContainText('No data');

		// ESU-covered device shows ESU Year 2 distinctly beside Current.
		const esuRow = page.locator(`[data-patch-device-row="${DEV_CURRENT}"]`);
		await expect(esuRow).toContainText('Current');
		await expect(esuRow).toContainText('ESU-covered · Year 2');

		// Failed scan attempt does NOT turn behind device green; hostile hostname is plain text only.
		const behindRow = page.locator(`[data-patch-device-row="${DEV_BEHIND}"]`);
		await expect(behindRow).toContainText('Behind');
		await expect(behindRow).toContainText('Failed');
		await expect(behindRow).toContainText('0x8024402C');
		await expect(behindRow).toContainText(HOSTILE_HOST);
		expect(await page.evaluate(() => '__xss' in window)).toBe(false);

		// 12-month latency table shows 83.33% for overall (5 / 6) and "No data" (never 100%) for Important.
		await expect(page.locator('[data-latency-share="overall"]')).toHaveText('83.33%');
		await expect(page.locator('[data-latency-share="important"]')).toHaveText('No data');

		// Click tenant rollup to drill into Harbour Clinic and edit latency targets.
		await page.locator(`[data-tenant-rollup="${TENANT_A}"] button`).click();
		await expect(page.locator('[data-patch-device-row]')).toHaveCount(4);
		await page.getByTestId('edit-latency-targets').click();
		await page.getByLabel('Critical (days)').fill('0');
		await page.getByRole('button', { name: 'Save targets' }).click();
		await expect(page.getByText(/between 1 and 365/)).toBeVisible();

		await page.getByLabel('Critical (days)').fill('7');
		await page.getByLabel('Important (days)').fill('21');
		await page.getByRole('button', { name: 'Save targets' }).click();
		await expect(page.getByTestId('latency-targets-notice')).toContainText(
			'Saved patch latency targets'
		);
		expect(mock.savedTargets).toEqual([
			{
				critical_days: 7,
				important_days: 21,
				moderate_days: null,
				low_days: null,
				not_rated_days: null
			}
		]);

		// Click ring rollup to drill into Critical ring and expand inline per-device latency & exceptions.
		await page.locator('[data-ring-rollup="critical"] button').click();
		await expect(page.locator('[data-patch-device-row]')).toHaveCount(1);
		await expect(behindRow).toBeVisible();
		await page.locator(`[data-patch-device-detail-toggle="${DEV_BEHIND}"]`).click();
		const detailPanel = page.locator(`[data-patch-device-detail="${DEV_BEHIND}"]`);
		await expect(detailPanel).toContainText('12-month latency by severity');
		await expect(detailPanel).toContainText('20 days');
		await expect(detailPanel).toContainText('Pat Operator');
		await expect(detailPanel).toContainText(HOSTILE_REASON);

		// Trigger Export CSV & Export PDF on Patch compliance (with active tenant + ring filters).
		const [patchCsvDl] = await Promise.all([
			page.waitForEvent('download'),
			page.locator('[data-export-csv="patch-compliance"]').click()
		]);
		expect(patchCsvDl.suggestedFilename()).toBe('ownrmm-patch-compliance-20261229T120000Z.csv');
		await expect(page.locator('[data-export-notice="patch-compliance"]')).toContainText(
			'ownrmm-patch-compliance-20261229T120000Z.csv'
		);

		const [patchPdfDl] = await Promise.all([
			page.waitForEvent('download'),
			page.locator('[data-export-pdf="patch-compliance"]').click()
		]);
		expect(patchPdfDl.suggestedFilename()).toBe('ownrmm-patch-compliance-20261229T120000Z.pdf');
		expect(mock.exportRequests).toContain(
			`/api/v1/tenants/${TENANT_A}/patch-compliance/export?format=csv&ring=critical`
		);
		expect(mock.exportRequests).toContain(
			`/api/v1/tenants/${TENANT_A}/patch-compliance/export?format=pdf&ring=critical`
		);

		// No internal rule IDs reach the operator.
		expect(await page.locator('body').innerText()).not.toMatch(
			/\b(?:AL|D|DF|IN|MT|OA|PR|Q|TM|WU)-\d+\b/
		);

		// 2. Switch to Pending reboots tab.
		await page.getByRole('tab', { name: 'Pending reboots' }).click();
		await expect(page.getByRole('heading', { level: 1, name: 'Pending reboots' })).toBeVisible();
		await expect(page.getByTestId('restart-not-observed-banner')).toContainText(
			'Somebody has to restart this PC'
		);
		await expect(page.getByTestId('pending-reboots-total')).toHaveText('2');
		await expect(page.getByTestId('pending-reboots-not-observed')).toHaveText('1');

		const rebootRows = page.locator('[data-pending-reboot-row]');
		await expect(rebootRows).toHaveCount(2);
		await expect(rebootRows.first()).toHaveAttribute('data-reboot-problem', 'restart_not_observed');
		await expect(rebootRows.first()).toContainText('OwnRMM update install');
		await expect(rebootRows.first()).toContainText('2 snoozes used');
		await expect(rebootRows.last()).toContainText('Other software or Windows');

		// 3. Follow link from pending reboots straight to the device's Updates tab & patch history.
		await rebootRows.first().getByRole('link').click();
		await expect(page.getByTestId('device-patch-history')).toBeVisible();
		await expect(page.getByTestId('device-patch-state-badge')).toHaveText('Behind');
		await expect(page.getByTestId('device-latest-attempt')).toContainText('Failed');
		await expect(page.getByTestId('device-next-window')).not.toContainText('None known');
		await expect(page.getByTestId('device-missed-window')).not.toContainText('None');

		// Unknown-date update stays visible and marked outside verified targets.
		const unknownRow = page.locator(`[data-history-update-row="${UPD_UNKNOWN_DATE}"]`);
		await expect(unknownRow).toContainText('Unknown date (outside verified targets)');
		await expect(unknownRow).toContainText('Outside targets');
		await expect(unknownRow).toContainText('Uses Critical target');

		// Hostile update title and exception reason stay plain text; expand revisions.
		const missedRow = page.locator(`[data-history-update-row="${UPD_MISSED}"]`);
		await expect(missedRow).toContainText(HOSTILE_TITLE);
		await expect(missedRow).toContainText('Pat Operator');
		await expect(missedRow).toContainText(HOSTILE_REASON);
		await missedRow.getByRole('button', { name: /Show 1 revision/ }).click();
		await expect(page.locator(`[data-revision-row="${UPD_MISSED}"]`)).toContainText('201');

		// Close a no-longer-offered missing update via closing exception (`MT-291`).
		await page.locator(`[data-close-missing="${UPD_NO_LONGER}"]`).click();
		await expect(page.getByTestId('close-missing-form')).toBeVisible();
		await page.getByLabel('Reason').fill('Withdrawn from WSUS after superseding rollup');
		await page.getByRole('button', { name: 'Record exception & close missing' }).click();
		await expect(page.getByTestId('close-missing-notice')).toContainText('Closed missing update');
		expect(mock.closedExceptions).toEqual([
			{
				key: `update:${UPD_NO_LONGER}`,
				target: { level: 'device', device_id: DEV_BEHIND },
				reason: 'Withdrawn from WSUS after superseding rollup',
				close_missing: true
			}
		]);
		await expect(page.locator(`[data-history-update-row="${UPD_NO_LONGER}"]`)).toContainText(
			'Closed by operator'
		);

		expect(await page.evaluate(() => '__xss' in window)).toBe(false);
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('keeps latency targets and close-missing actions read-only for auditor while allowing CSV/PDF exports across patching, Defender, and inventory', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		const mock = await mountMock(page, 'auditor');

		await page.goto(`/compliance?tab=patching&tenant_id=${TENANT_A}`, { waitUntil: 'networkidle' });
		await expect(page.getByTestId('latency-targets-readonly')).toBeVisible();
		await expect(page.getByTestId('edit-latency-targets')).toHaveCount(0);

		const [audPatchDl] = await Promise.all([
			page.waitForEvent('download'),
			page.locator('[data-export-csv="patch-compliance"]').click()
		]);
		expect(audPatchDl.suggestedFilename()).toContain('ownrmm-patch-compliance');

		await page.getByRole('tab', { name: 'Defender compliance' }).click();
		const [audDefDl] = await Promise.all([
			page.waitForEvent('download'),
			page.locator('[data-export-pdf="defender-compliance"]').click()
		]);
		expect(audDefDl.suggestedFilename()).toContain('ownrmm-defender-compliance');

		await page.goto('/devices', { waitUntil: 'networkidle' });
		const [audInvDl] = await Promise.all([
			page.waitForEvent('download'),
			page.locator('[data-export-csv="inventory"]').click()
		]);
		expect(audInvDl.suggestedFilename()).toContain('ownrmm-inventory');
		expect(mock.exportRequests.some((r) => r.includes('/inventory/export?format=csv'))).toBe(true);

		await page.goto(`/devices/${TENANT_A}/${DEV_BEHIND}?tab=updates`, { waitUntil: 'networkidle' });
		await expect(page.getByTestId('device-patch-history')).toBeVisible();
		await expect(page.getByTestId('device-exceptions-summary')).toContainText('Pat Operator');
		await expect(page.locator(`[data-close-missing="${UPD_NO_LONGER}"]`)).toHaveCount(0);

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('surfaces 409 export_too_large cleanly without CSP or page errors', async ({
		page,
		baseURL
	}) => {
		const pageErrors: string[] = [];
		const requests: string[] = [];
		page.on('pageerror', (err) => pageErrors.push(err.message));
		page.on('request', (req) => requests.push(req.url()));
		await mountMock(page, 'auditor', { failExportTooLarge: true });

		await page.goto(`/compliance?tab=patching&tenant_id=${TENANT_A}`, { waitUntil: 'networkidle' });
		await page.locator('[data-export-pdf="patch-compliance"]').click();
		await expect(page.locator('[data-export-error="patch-compliance"]')).toContainText(
			'exceeds the 5000-row PDF limit'
		);

		expect(pageErrors).toEqual([]);
		expect(requests.filter((u) => new URL(u).origin !== new URL(baseURL ?? '').origin)).toEqual([]);
	});

	test('passes WCAG 2.2 AA in light and dark themes across patch compliance, pending reboots, and device history', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		await mountMock(page, 'super_admin');

		for (const colorScheme of ['light', 'dark'] as const) {
			await page.emulateMedia({ colorScheme });

			await page.goto('/compliance?tab=patching', { waitUntil: 'networkidle' });
			await expect(page.locator('[data-patch-device-row]')).toHaveCount(5);
			await expectAccessible(page, `patch compliance (${colorScheme})`);

			await page.goto('/compliance?tab=reboots', { waitUntil: 'networkidle' });
			await expect(page.locator('[data-pending-reboot-row]')).toHaveCount(2);
			await expectAccessible(page, `pending reboots (${colorScheme})`);

			await page.goto(`/devices/${TENANT_A}/${DEV_BEHIND}?tab=updates`, {
				waitUntil: 'networkidle'
			});
			await expect(page.getByTestId('device-patch-history')).toBeVisible();
			await expectAccessible(page, `device patch history (${colorScheme})`);
		}

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
});
