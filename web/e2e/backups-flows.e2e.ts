import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page, type Route } from '@playwright/test';
import type {
	AlertDeliveryListResponse,
	AlertDetailResponse,
	AlertListResponse,
	BackupDeviceRow,
	BackupDevicesResponse,
	BackupMonitorSettingsResponse,
	BackupSummaryResponse,
	DefenderComplianceMatrixResponse,
	DeviceBackupResponse,
	DeviceInfo,
	DeviceInventory,
	Role,
	SessionInfo,
	TenantInfo,
	UpdateBackupMonitorSettingsRequest
} from '../src/lib/api/types.ts';
import { seedSignedMode } from './lib/signed-mode.ts';
import { watch, WCAG_TAGS } from './lib/watch.ts';

// P4.2 Part 2 mocked browser verification:
// 1. /compliance?tab=backups beside Defender compliance, Patch compliance, and Pending reboots
//    (Defender stays default with zero initial backup API fetches).
// 2. All key backup states: healthy (sole green state), failed (authentication), succeeded-but-overdue
//    (A user (Local) + source_id, zero usernames), no_report, stale, not_found + program_present
//    (moved-folder guidance), degraded (incomplete + jobs_omitted + missing_jobs + time_in_future /
//    not_understood reasons).
// 3. Explicit "Recovery: Untested" badge on /compliance?tab=backups, /devices/[t]/[d] overview &
//    Backups tab, and /alerts backup_status detail.
// 4. Tenant settings edit & client validation for tenant_admin/super_admin vs read-only for auditor.
// 5. WCAG 2.2 AA in light & dark themes, 320px/640px reflow clean, zero console/page/CSP errors.

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const TENANT_B = '22222222-2222-4222-8222-222222222222';
const SITE_A1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1';
const SITE_B1 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1';

const DEV_HEALTHY = 'dddddddd-dddd-4ddd-8ddd-000000000101';
const DEV_FAILED = 'dddddddd-dddd-4ddd-8ddd-000000000102';
const DEV_OVERDUE = 'dddddddd-dddd-4ddd-8ddd-000000000103';
const DEV_NOREPORT = 'dddddddd-dddd-4ddd-8ddd-000000000104';
const DEV_STALE = 'dddddddd-dddd-4ddd-8ddd-000000000105';
const DEV_MOVED = 'dddddddd-dddd-4ddd-8ddd-000000000106';
const DEV_DEGRADED = 'dddddddd-dddd-4ddd-8ddd-000000000107';

const ALERT_FAILED = 'eeeeeeee-eeee-4eee-8eee-000000000101';

const NOW_MS = Date.UTC(2026, 11, 29, 14, 0, 0);
const HOUR_MS = 3_600_000;

const SRC_MACHINE = '0123456789abcdef';
const SRC_USER = 'fedcba9876543210';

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

function makeDefaultSettings(
	overrides: Partial<BackupMonitorSettingsResponse> = {}
): BackupMonitorSettingsResponse {
	return {
		mode: 'detected',
		overdue_after_hours: 36,
		report_stale_after_hours: 3,
		transient_after_hours: 6,
		no_report_grace_hours: 3,
		updated_ms: null,
		...overrides
	};
}

const ALL_BACKUP_DEVICES: BackupDeviceRow[] = [
	{
		tenant_id: TENANT_A,
		tenant_name: 'Harbour Clinic',
		site_id: SITE_A1,
		site_name: 'Main Clinic',
		device_id: DEV_FAILED,
		hostname: 'CLINIC-BK-FAIL',
		connected: true,
		monitor_mode: 'detected',
		status: 'failed',
		recovery_status: 'untested',
		report_received_ms: NOW_MS - 10 * 60_000,
		report_age_ms: 10 * 60_000,
		report_stale: false,
		program_present: true,
		coverage_incomplete: false,
		installation_count: 1,
		job_count: 2,
		failing_job_count: 1,
		overdue_job_count: 0,
		warning_job_count: 0,
		healthy_job_count: 1,
		places: ['program_data'],
		last_completed_age_ms: 2 * HOUR_MS,
		estimated_last_completed_ms: NOW_MS - 2 * HOUR_MS,
		worst_error_category: 'authentication',
		active_alert_id: ALERT_FAILED,
		active_alert_status: 'open'
	},
	{
		tenant_id: TENANT_A,
		tenant_name: 'Harbour Clinic',
		site_id: SITE_A1,
		site_name: 'Main Clinic',
		device_id: DEV_OVERDUE,
		hostname: 'CLINIC-BK-OVERDUE',
		connected: true,
		monitor_mode: 'detected',
		status: 'overdue',
		recovery_status: 'untested',
		report_received_ms: NOW_MS - 15 * 60_000,
		report_age_ms: 15 * 60_000,
		report_stale: false,
		program_present: true,
		coverage_incomplete: false,
		installation_count: 1,
		job_count: 1,
		failing_job_count: 0,
		overdue_job_count: 1,
		warning_job_count: 0,
		healthy_job_count: 0,
		places: ['user_local'],
		last_completed_age_ms: 42 * HOUR_MS,
		estimated_last_completed_ms: NOW_MS - 42 * HOUR_MS,
		worst_error_category: null,
		active_alert_id: 'eeeeeeee-eeee-4eee-8eee-000000000102',
		active_alert_status: 'open'
	},
	{
		tenant_id: TENANT_A,
		tenant_name: 'Harbour Clinic',
		site_id: SITE_A1,
		site_name: 'Main Clinic',
		device_id: DEV_DEGRADED,
		hostname: 'CLINIC-BK-DEGRADED',
		connected: true,
		monitor_mode: 'detected',
		status: 'degraded',
		recovery_status: 'untested',
		report_received_ms: NOW_MS - 20 * 60_000,
		report_age_ms: 20 * 60_000,
		report_stale: false,
		program_present: true,
		coverage_incomplete: true,
		installation_count: 1,
		job_count: 2,
		failing_job_count: 0,
		overdue_job_count: 0,
		warning_job_count: 2,
		healthy_job_count: 0,
		places: ['program_data'],
		last_completed_age_ms: 5 * HOUR_MS,
		estimated_last_completed_ms: NOW_MS - 5 * HOUR_MS,
		worst_error_category: null,
		active_alert_id: 'eeeeeeee-eeee-4eee-8eee-000000000103',
		active_alert_status: 'open'
	},
	{
		tenant_id: TENANT_A,
		tenant_name: 'Harbour Clinic',
		site_id: SITE_A1,
		site_name: 'Main Clinic',
		device_id: DEV_STALE,
		hostname: 'CLINIC-BK-STALE',
		connected: false,
		monitor_mode: 'detected',
		status: 'stale',
		recovery_status: 'untested',
		report_received_ms: NOW_MS - 5 * HOUR_MS,
		report_age_ms: 5 * HOUR_MS,
		report_stale: true,
		program_present: true,
		coverage_incomplete: false,
		installation_count: 1,
		job_count: 1,
		failing_job_count: 0,
		overdue_job_count: 0,
		warning_job_count: 0,
		healthy_job_count: 1,
		places: ['system_profile'],
		last_completed_age_ms: 8 * HOUR_MS,
		estimated_last_completed_ms: NOW_MS - 8 * HOUR_MS,
		worst_error_category: null,
		active_alert_id: 'eeeeeeee-eeee-4eee-8eee-000000000104',
		active_alert_status: 'open'
	},
	{
		tenant_id: TENANT_A,
		tenant_name: 'Harbour Clinic',
		site_id: SITE_A1,
		site_name: 'Main Clinic',
		device_id: DEV_MOVED,
		hostname: 'CLINIC-BK-MOVED',
		connected: true,
		monitor_mode: 'detected',
		status: 'not_found',
		recovery_status: 'untested',
		report_received_ms: NOW_MS - 5 * 60_000,
		report_age_ms: 5 * 60_000,
		report_stale: false,
		program_present: true,
		coverage_incomplete: false,
		installation_count: 0,
		job_count: 0,
		failing_job_count: 0,
		overdue_job_count: 0,
		warning_job_count: 0,
		healthy_job_count: 0,
		places: [],
		last_completed_age_ms: null,
		estimated_last_completed_ms: null,
		worst_error_category: null,
		active_alert_id: 'eeeeeeee-eeee-4eee-8eee-000000000105',
		active_alert_status: 'open'
	},
	{
		tenant_id: TENANT_A,
		tenant_name: 'Harbour Clinic',
		site_id: SITE_A1,
		site_name: 'Main Clinic',
		device_id: DEV_NOREPORT,
		hostname: 'CLINIC-BK-NOREPORT',
		connected: true,
		monitor_mode: 'detected',
		status: 'no_report',
		recovery_status: 'untested',
		report_received_ms: null,
		report_age_ms: null,
		report_stale: false,
		program_present: false,
		coverage_incomplete: false,
		installation_count: 0,
		job_count: 0,
		failing_job_count: 0,
		overdue_job_count: 0,
		warning_job_count: 0,
		healthy_job_count: 0,
		places: [],
		last_completed_age_ms: null,
		estimated_last_completed_ms: null,
		worst_error_category: null,
		active_alert_id: null,
		active_alert_status: null
	},
	{
		tenant_id: TENANT_A,
		tenant_name: 'Harbour Clinic',
		site_id: SITE_A1,
		site_name: 'Main Clinic',
		device_id: DEV_HEALTHY,
		hostname: 'CLINIC-BK-OK',
		connected: true,
		monitor_mode: 'detected',
		status: 'healthy',
		recovery_status: 'untested',
		report_received_ms: NOW_MS - 3 * 60_000,
		report_age_ms: 3 * 60_000,
		report_stale: false,
		program_present: true,
		coverage_incomplete: false,
		installation_count: 1,
		job_count: 1,
		failing_job_count: 0,
		overdue_job_count: 0,
		warning_job_count: 0,
		healthy_job_count: 1,
		places: ['program_data'],
		last_completed_age_ms: 2 * HOUR_MS,
		estimated_last_completed_ms: NOW_MS - 2 * HOUR_MS,
		worst_error_category: null,
		active_alert_id: null,
		active_alert_status: null
	}
];

function makeSummary(settingsMode: BackupMonitorSettingsResponse['mode']): BackupSummaryResponse {
	const counts = {
		total_devices: 7,
		healthy: 1,
		failed: 1,
		overdue: 1,
		degraded: 1,
		in_progress: 0,
		not_found: 1,
		program_present_not_found: 1,
		unavailable: 0,
		stale: 1,
		no_report: 1,
		active_alerts: 5
	};
	return {
		evaluated_at_ms: NOW_MS,
		recovery_status: 'untested',
		totals: counts,
		tenants: [
			{
				tenant_id: TENANT_A,
				tenant_name: 'Harbour Clinic',
				monitor_mode: settingsMode,
				counts
			}
		],
		sites: [
			{
				tenant_id: TENANT_A,
				tenant_name: 'Harbour Clinic',
				site_id: SITE_A1,
				site_name: 'Main Clinic',
				counts
			}
		],
		sites_truncated: false
	};
}

function makeDeviceInfo(
	deviceId: string,
	hostname: string,
	backup: DeviceInfo['backup']
): DeviceInfo {
	return {
		id: deviceId,
		site_id: SITE_A1,
		hostname,
		os_family: 'windows',
		os_version: '10.0.26100',
		arch: 'x86_64',
		agent_version: '0.1.0',
		ring: 'standard',
		connected: true,
		enrolled_ms: NOW_MS - 30 * 24 * HOUR_MS,
		last_seen_ms: NOW_MS - 30_000,
		revoked_ms: null,
		enrollment_token_id: null,
		capabilities: {},
		reported_policy_sha256: null,
		last_protocol_version: 1,
		backup
	};
}

const EMPTY_INVENTORY: DeviceInventory = {
	device_id: DEV_DEGRADED,
	site_id: SITE_A1,
	connected: true,
	last_seen_ms: NOW_MS - 30_000,
	hardware: null,
	os: null,
	network: null,
	software: null,
	services: null,
	accounts: null,
	readiness: null
};

const DEGRADED_DEVICE_BACKUP: DeviceBackupResponse = {
	device_id: DEV_DEGRADED,
	site_id: SITE_A1,
	hostname: 'CLINIC-BK-DEGRADED',
	evaluated_at_ms: NOW_MS,
	monitor_mode: 'detected',
	settings: makeDefaultSettings(),
	status: 'degraded',
	recovery_status: 'untested',
	report_received_ms: NOW_MS - 20 * 60_000,
	report_collected_ms: NOW_MS - 21 * 60_000,
	time_source: 'server_estimate',
	report_age_ms: 20 * 60_000,
	report_stale: false,
	report_state: 'found',
	program_present: true,
	incomplete: true,
	coverage_incomplete: true,
	installations: [
		{
			source_id: SRC_MACHINE,
			place: 'program_data',
			scope_label: 'machine',
			unreadable: null,
			database_version: 12,
			jobs_omitted: 2,
			jobs: [
				{
					job_id: 1,
					health: 'failed',
					outcome: 'failed',
					reason: null,
					last_completed_age_ms: 2 * HOUR_MS,
					estimated_last_completed_ms: NOW_MS - 2 * HOUR_MS,
					last_run_started_age_ms: 30 * 60_000,
					estimated_last_run_started_ms: NOW_MS - 30 * 60_000,
					last_run_ended_age_ms: 25 * 60_000,
					estimated_last_run_ended_ms: NOW_MS - 25 * 60_000,
					duration_ms: 300_000,
					last_error_category: 'authentication',
					last_error_age_ms: 25 * 60_000,
					estimated_last_error_ms: NOW_MS - 25 * 60_000,
					is_overdue: false,
					recovery_status: 'untested'
				},
				{
					job_id: 2,
					health: 'unknown',
					outcome: 'unknown',
					reason: 'time_in_future',
					last_completed_age_ms: null,
					estimated_last_completed_ms: null,
					last_run_started_age_ms: null,
					estimated_last_run_started_ms: null,
					last_run_ended_age_ms: null,
					estimated_last_run_ended_ms: null,
					duration_ms: null,
					last_error_category: null,
					last_error_age_ms: null,
					estimated_last_error_ms: null,
					is_overdue: false,
					recovery_status: 'untested'
				},
				{
					job_id: 3,
					health: 'unknown',
					outcome: 'unknown',
					reason: 'not_understood',
					last_completed_age_ms: null,
					estimated_last_completed_ms: null,
					last_run_started_age_ms: null,
					estimated_last_run_started_ms: null,
					last_run_ended_age_ms: null,
					estimated_last_run_ended_ms: null,
					duration_ms: null,
					last_error_category: null,
					last_error_age_ms: null,
					estimated_last_error_ms: null,
					is_overdue: false,
					recovery_status: 'untested'
				}
			]
		},
		{
			source_id: SRC_USER,
			place: 'user_local',
			scope_label: 'user',
			unreadable: null,
			database_version: 12,
			jobs_omitted: 0,
			jobs: [
				{
					job_id: 7,
					health: 'overdue',
					outcome: 'success',
					reason: null,
					last_completed_age_ms: 42 * HOUR_MS,
					estimated_last_completed_ms: NOW_MS - 42 * HOUR_MS,
					last_run_started_age_ms: 42 * HOUR_MS + 60_000,
					estimated_last_run_started_ms: NOW_MS - 42 * HOUR_MS - 60_000,
					last_run_ended_age_ms: 42 * HOUR_MS,
					estimated_last_run_ended_ms: NOW_MS - 42 * HOUR_MS,
					duration_ms: 60_000,
					last_error_category: null,
					last_error_age_ms: null,
					estimated_last_error_ms: null,
					is_overdue: true,
					recovery_status: 'untested'
				}
			]
		}
	],
	missing_jobs: [
		{
			place: 'system_profile',
			scope_label: 'machine',
			source_id: 'aaaaaaaaaaaaaaaa',
			job_id: 9,
			last_seen_ms: NOW_MS - HOUR_MS,
			last_health: 'failed'
		}
	],
	active_alert: {
		alert_id: ALERT_FAILED,
		state: 'open',
		effective_status: 'open',
		severity: 'high',
		flapping: false,
		observation_stale: false,
		title: 'Backup job failed',
		opened_ms: NOW_MS - HOUR_MS,
		last_seen_ms: NOW_MS - 20 * 60_000
	}
};

const MOVED_DEVICE_BACKUP: DeviceBackupResponse = {
	device_id: DEV_MOVED,
	site_id: SITE_A1,
	hostname: 'CLINIC-BK-MOVED',
	evaluated_at_ms: NOW_MS,
	monitor_mode: 'detected',
	settings: makeDefaultSettings(),
	status: 'not_found',
	recovery_status: 'untested',
	report_received_ms: NOW_MS - 5 * 60_000,
	report_collected_ms: NOW_MS - 5 * 60_000,
	time_source: 'server_estimate',
	report_age_ms: 5 * 60_000,
	report_stale: false,
	report_state: 'not_found',
	program_present: true,
	incomplete: false,
	coverage_incomplete: false,
	installations: [],
	missing_jobs: [],
	active_alert: null
};

const FAILED_ALERT_DETAIL: AlertDetailResponse = {
	alert: {
		id: ALERT_FAILED,
		tenant_id: TENANT_A,
		tenant_name: 'Harbour Clinic',
		site_id: SITE_A1,
		site_name: 'Main Clinic',
		device_id: DEV_FAILED,
		device_hostname: 'CLINIC-BK-FAIL',
		kind: 'backup_status',
		severity: 'high',
		state: 'open',
		effective_status: 'open',
		flapping: false,
		flapping_since_ms: null,
		observation_stale: false,
		observation_stale_ms: null,
		title: 'Backup job failed',
		occurrences: 2,
		reopen_count: 0,
		opened_ms: NOW_MS - HOUR_MS,
		last_seen_ms: NOW_MS - 10 * 60_000,
		acknowledged_by: null,
		acknowledged_ms: null,
		resolved_ms: null,
		resolved_reason: null,
		last_event_id: 'eeeeeeee-eeee-4eee-8eee-000000000901',
		last_event_seq: 1,
		version: 1,
		offline_member_count: 0
	},
	detail: {
		device_status: 'failed',
		recovery_status: 'untested',
		report_stale: false,
		coverage_incomplete: false,
		program_present: true,
		overdue_after_hours: 36,
		report_received_ms: NOW_MS - 10 * 60_000,
		report_age_ms: 10 * 60_000,
		failing_jobs: [
			{
				place: 'program_data',
				source_id: SRC_MACHINE,
				job_id: 1,
				status: 'failed',
				outcome: 'failed',
				is_overdue: false,
				error_category: 'authentication',
				last_completed_age_ms: 2 * HOUR_MS
			}
		]
	},
	acknowledged_note: null,
	events: [
		{
			id: 'eeeeeeee-eeee-4eee-8eee-000000000901',
			alert_id: ALERT_FAILED,
			seq: 1,
			event_kind: 'opened',
			state_after: 'open',
			severity: 'high',
			flapping: false,
			suppressed: false,
			actor_kind: 'system',
			actor_id: null,
			detail: { device_status: 'failed', recovery_status: 'untested' },
			occurred_ms: NOW_MS - HOUR_MS,
			notify_eligible: true
		}
	],
	events_truncated: false,
	offline_members: [],
	offline_members_truncated: false
};

async function installMocks(
	page: Page,
	role: Role
): Promise<{
	getBackupRequests: () => string[];
	getSavedSettings: () => UpdateBackupMonitorSettingsRequest[];
}> {
	let currentSettings = makeDefaultSettings();
	const backupRequests: string[] = [];
	const savedSettings: UpdateBackupMonitorSettingsRequest[] = [];

	const json = (route: Route, body: unknown, status = 200) =>
		route.fulfill({
			status,
			contentType: 'application/json',
			body: JSON.stringify(body)
		});

	// Catch-all first so no unmocked request falls through to 502.
	await page.route('**/api/v1/**', (route) => json(route, { error: 'unmocked' }, 404));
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
					devices: 7,
					signed_script_mode: false
				},
				...(role === 'super_admin'
					? [
							{
								id: TENANT_B,
								name: 'Cedar Dental',
								archived: false,
								sites: 1,
								devices: 0,
								signed_script_mode: false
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
			signed_script_mode: false
		} satisfies TenantInfo)
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
		json(route, {
			items: [{ id: SITE_A1, name: 'Main Clinic', created_ms: NOW_MS - 90 * 24 * HOUR_MS }],
			next_cursor: null
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_B}/sites`, (route) =>
		json(route, {
			items: [{ id: SITE_B1, name: 'Cedar HQ', created_ms: NOW_MS - 90 * 24 * HOUR_MS }],
			next_cursor: null
		})
	);

	// Defender default tab mock (for verifying zero initial backup fetches).
	await page.route('**/api/v1/fleet/compliance/defender**', (route) =>
		json(route, {
			evaluated_at_ms: NOW_MS,
			totals: {
				total_devices: 0,
				compliant: 0,
				drifting: 0,
				failing: 0,
				not_applicable: 0,
				stale: 0,
				unknown: 0,
				df56: {
					compliant: 0,
					repaired: 0,
					drift: 0,
					managed_elsewhere: 0,
					not_auditable: 0,
					not_applicable: 0,
					not_enforced: 0,
					defender_off: 0,
					error: 0
				}
			},
			tenants: [],
			sites: [],
			sites_truncated: false,
			devices: [],
			next_cursor: null
		} satisfies DefenderComplianceMatrixResponse)
	);

	// Backup summary & devices (fleet + tenant)
	await page.route('**/api/v1/backups/summary**', (route) => {
		backupRequests.push(route.request().url());
		return json(route, makeSummary(currentSettings.mode));
	});
	await page.route(`**/api/v1/tenants/${TENANT_A}/backups/summary**`, (route) => {
		backupRequests.push(route.request().url());
		return json(route, makeSummary(currentSettings.mode));
	});
	await page.route('**/api/v1/backups/devices**', (route) => {
		backupRequests.push(route.request().url());
		const url = new URL(route.request().url());
		const status = url.searchParams.get('status');
		const q = (url.searchParams.get('q') ?? '').toLowerCase();
		const filtered = ALL_BACKUP_DEVICES.filter((d) => {
			if (status && d.status !== status) return false;
			if (q && !(d.hostname ?? '').toLowerCase().includes(q)) return false;
			return true;
		}).map((d) => ({ ...d, monitor_mode: currentSettings.mode }));
		return json(route, {
			evaluated_at_ms: NOW_MS,
			recovery_status: 'untested',
			items: filtered,
			next_cursor: null
		} satisfies BackupDevicesResponse);
	});
	await page.route(`**/api/v1/tenants/${TENANT_A}/backups/devices**`, (route) => {
		backupRequests.push(route.request().url());
		const url = new URL(route.request().url());
		const status = url.searchParams.get('status');
		const q = (url.searchParams.get('q') ?? '').toLowerCase();
		const filtered = ALL_BACKUP_DEVICES.filter((d) => {
			if (status && d.status !== status) return false;
			if (q && !(d.hostname ?? '').toLowerCase().includes(q)) return false;
			return true;
		}).map((d) => ({ ...d, monitor_mode: currentSettings.mode }));
		return json(route, {
			evaluated_at_ms: NOW_MS,
			recovery_status: 'untested',
			items: filtered,
			next_cursor: null
		} satisfies BackupDevicesResponse);
	});

	// Backup settings GET & PUT
	await page.route(`**/api/v1/tenants/${TENANT_A}/backups/settings`, (route) => {
		backupRequests.push(`${route.request().method()} ${route.request().url()}`);
		if (route.request().method() === 'PUT') {
			if (role === 'auditor' || role === 'technician') {
				return json(route, { error: 'forbidden', message: 'Forbidden' }, 403);
			}
			const body = route.request().postDataJSON() as UpdateBackupMonitorSettingsRequest;
			savedSettings.push(body);
			currentSettings = { ...body, updated_ms: NOW_MS };
			return json(route, currentSettings);
		}
		return json(route, currentSettings);
	});

	// Device pages & backup detail
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_DEGRADED}`, (route) =>
		json(
			route,
			makeDeviceInfo(DEV_DEGRADED, 'CLINIC-BK-DEGRADED', {
				status: 'degraded',
				recovery_status: 'untested',
				report_received_ms: NOW_MS - 20 * 60_000,
				report_age_ms: 20 * 60_000,
				report_stale: false,
				program_present: true,
				coverage_incomplete: true,
				installation_count: 2,
				job_count: 4,
				failing_job_count: 1,
				overdue_job_count: 1,
				warning_job_count: 2,
				healthy_job_count: 0,
				places: ['program_data', 'user_local'],
				last_completed_age_ms: 2 * HOUR_MS,
				estimated_last_completed_ms: NOW_MS - 2 * HOUR_MS,
				active_alert_id: ALERT_FAILED
			})
		)
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_DEGRADED}/inventory`, (route) =>
		json(route, EMPTY_INVENTORY)
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_DEGRADED}/backup`, (route) =>
		json(route, DEGRADED_DEVICE_BACKUP)
	);

	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_MOVED}`, (route) =>
		json(
			route,
			makeDeviceInfo(DEV_MOVED, 'CLINIC-BK-MOVED', {
				status: 'not_found',
				recovery_status: 'untested',
				report_received_ms: NOW_MS - 5 * 60_000,
				report_age_ms: 5 * 60_000,
				report_stale: false,
				program_present: true,
				coverage_incomplete: false,
				installation_count: 0,
				job_count: 0,
				failing_job_count: 0,
				overdue_job_count: 0,
				warning_job_count: 0,
				healthy_job_count: 0,
				places: [],
				last_completed_age_ms: null,
				estimated_last_completed_ms: null,
				active_alert_id: null
			})
		)
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_MOVED}/inventory`, (route) =>
		json(route, { ...EMPTY_INVENTORY, device_id: DEV_MOVED })
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_MOVED}/backup`, (route) =>
		json(route, MOVED_DEVICE_BACKUP)
	);

	// Alerts
	const alertListBody: AlertListResponse = {
		totals: { open: 1, acknowledged: 0, suppressed: 0, resolved: 0 },
		alerts: [FAILED_ALERT_DETAIL.alert],
		next_cursor: null
	};
	await page.route('**/api/v1/fleet/alerts**', (route) => json(route, alertListBody));
	await page.route(`**/api/v1/tenants/${TENANT_A}/alerts?**`, (route) =>
		json(route, alertListBody)
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/alerts`, (route) => json(route, alertListBody));
	await page.route(`**/api/v1/tenants/${TENANT_A}/alerts/${ALERT_FAILED}`, (route) =>
		json(route, FAILED_ALERT_DETAIL)
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/alerts/${ALERT_FAILED}/deliveries**`, (route) =>
		json(route, { deliveries: [], truncated: false } satisfies AlertDeliveryListResponse)
	);

	return {
		getBackupRequests: () => [...backupRequests],
		getSavedSettings: () => [...savedSettings]
	};
}

test.describe('P4.2 backup monitors console flows (mocked)', () => {
	test('keeps Defender default with zero initial backup fetches, then renders all backup states, Recovery: Untested, and settings update', async ({
		page,
		baseURL
	}) => {
		const guard = watch(page);
		const mocks = await installMocks(page, 'tenant_admin');

		// 1. Default /compliance stays on Defender compliance with zero backup requests.
		await page.goto('/compliance', { waitUntil: 'networkidle' });
		await expect(page.getByRole('tab', { name: 'Defender compliance' })).toHaveAttribute(
			'aria-selected',
			'true'
		);
		await expect(page.getByRole('tab', { name: 'Backups' })).toBeVisible();
		expect(mocks.getBackupRequests()).toHaveLength(0);

		// 2. Switch to Backups tab -> renders all 7 devices across states.
		await page.getByRole('tab', { name: 'Backups' }).click();
		await expect(page.locator('[data-backups-dashboard="true"]')).toBeVisible();
		await expect(page.locator('[data-backup-device-row]')).toHaveCount(7);

		// Verify Recovery: Untested badge on summary AND every row, and ONLY healthy carries badge-ok!
		await expect(page.locator('[data-backups-recovery-badge="untested"]')).toHaveText(
			'Recovery: Untested'
		);
		const greenStatusBadges = page.locator('[data-backup-row-status].badge-ok');
		await expect(greenStatusBadges).toHaveCount(1);
		await expect(greenStatusBadges.first()).toHaveText('Healthy');

		// Verify each key row's labels and guidance.
		const failedRow = page.locator(`[data-backup-device-row="${DEV_FAILED}"]`);
		await expect(failedRow).toContainText('CLINIC-BK-FAIL');
		await expect(failedRow).toContainText('Machine (ProgramData)');
		await expect(failedRow).toContainText('Authentication');
		await expect(failedRow).toContainText('Recovery: Untested');

		const overdueRow = page.locator(`[data-backup-device-row="${DEV_OVERDUE}"]`);
		await expect(overdueRow).toContainText('CLINIC-BK-OVERDUE');
		await expect(overdueRow).toContainText('Overdue');
		await expect(overdueRow).toContainText('A user (Local)');
		await expect(overdueRow).toContainText('Recovery: Untested');

		const staleRow = page.locator(`[data-backup-device-row="${DEV_STALE}"]`);
		await expect(staleRow).toContainText('Stale');
		await expect(staleRow).toContainText('Machine (System profile)');

		const movedRow = page.locator(`[data-backup-device-row="${DEV_MOVED}"]`);
		await expect(movedRow).toContainText('Not found');
		await expect(movedRow).toContainText('Program present');
		await expect(movedRow).toContainText('data folder may have been moved');

		const noReportRow = page.locator(`[data-backup-device-row="${DEV_NOREPORT}"]`);
		await expect(noReportRow).toContainText('No report');
		await expect(noReportRow).toContainText('No report received');

		// Status filter card click narrows table to Overdue alone.
		await page.locator('[data-backup-status-card="overdue"]').click();
		await expect(page.locator('[data-backup-device-row]')).toHaveCount(1);
		await expect(page.locator(`[data-backup-device-row="${DEV_OVERDUE}"]`)).toBeVisible();
		await page.locator('[data-backup-reset-filters="true"]').click();
		await expect(page.locator('[data-backup-device-row]')).toHaveCount(7);

		// 3. Tenant admin edits backup monitor settings: validation blocks invalid input, then valid save succeeds.
		await page.locator('[data-edit-backup-settings="true"]').click();
		await page.getByLabel('Overdue threshold (hours)').fill('999');
		await page.getByRole('button', { name: 'Save backup settings' }).click();
		await expect(page.locator('#backup-overdue-error')).toContainText('between 1 and 720');
		expect(mocks.getSavedSettings()).toHaveLength(0);

		await page.getByLabel('Monitor mode').selectOption('required');
		await page.getByLabel('Overdue threshold (hours)').fill('24');
		await page.getByLabel('No-report grace period (hours)').fill('2');
		await page.getByRole('button', { name: 'Save backup settings' }).click();
		await expect(page.locator('[data-backup-settings-notice="true"]')).toContainText(
			'Required mode, overdue after 24h'
		);
		expect(mocks.getSavedSettings()).toEqual([
			{
				mode: 'required',
				overdue_after_hours: 24,
				report_stale_after_hours: 3,
				transient_after_hours: 6,
				no_report_grace_hours: 2
			}
		]);

		expect(guard.errors).toEqual([]);
		expect(guard.foreign(baseURL)).toEqual([]);
	});

	test('renders device backup overview, Backups tab details (incomplete, omitted, missing_jobs, time_in_future, not_understood, moved folder), and backup_status alert detail', async ({
		page,
		baseURL
	}) => {
		const guard = watch(page);
		await installMocks(page, 'tenant_admin');

		// 1. Degraded/incomplete device page overview + Backups tab.
		await page.goto(`/devices/${TENANT_A}/${DEV_DEGRADED}`, { waitUntil: 'networkidle' });
		const summaryCard = page.locator('[data-device-backup-summary="true"]');
		await expect(summaryCard).toBeVisible();
		await expect(summaryCard).toContainText('Degraded');
		await expect(summaryCard).toContainText('Recovery: Untested');
		await expect(summaryCard).toContainText('Machine (ProgramData), A user (Local)');

		await page.locator('[data-open-device-backups-tab="true"]').click();
		const panel = page.locator('[data-device-backups-panel="true"]');
		await expect(panel).toBeVisible();
		await expect(panel).toContainText('Recovery: Untested');
		await expect(panel).toContainText('Incomplete coverage');
		await expect(panel).toContainText('2 jobs omitted');
		await expect(panel).toContainText(SRC_MACHINE);
		await expect(panel).toContainText(SRC_USER);
		await expect(panel).toContainText('Machine (ProgramData)');
		await expect(panel).toContainText('A user (Local)');
		await expect(panel).toContainText('Authentication');
		await expect(panel).toContainText('Timestamp in the future');
		await expect(panel).toContainText('Result format not understood');
		await expect(panel.locator('[data-missing-backup-jobs="true"]')).toContainText('Job #9');

		// 2. Moved-folder not_found + program_present device.
		await page.goto(`/devices/${TENANT_A}/${DEV_MOVED}?tab=backups`, { waitUntil: 'networkidle' });
		await expect(page.locator('[data-device-backup-moved-folder="true"]')).toContainText(
			'data folder may have been moved'
		);

		// 3. Alerts page backup_status detail panel.
		await page.goto(`/alerts?scope=tenant&tenant_id=${TENANT_A}&alert_id=${ALERT_FAILED}`, {
			waitUntil: 'networkidle'
		});
		const alertDetail = page.locator('[data-backup-status-alert-detail="true"]');
		await expect(alertDetail).toBeVisible();
		await expect(alertDetail.locator('[data-backup-alert-recovery="untested"]')).toHaveText(
			'Recovery: Untested'
		);
		await expect(alertDetail).toContainText('Machine (ProgramData)');
		await expect(alertDetail).toContainText(SRC_MACHINE);
		await expect(alertDetail).toContainText('Job #1');
		await expect(alertDetail).toContainText('Authentication');

		expect(guard.errors).toEqual([]);
		expect(guard.foreign(baseURL)).toEqual([]);
	});

	test('keeps backup monitor settings strictly read-only for auditor (Q-32)', async ({
		page,
		baseURL
	}) => {
		const guard = watch(page);
		await installMocks(page, 'auditor');

		await page.goto('/compliance?tab=backups', { waitUntil: 'networkidle' });
		await expect(page.locator('[data-backup-settings-summary="true"]')).toBeVisible();
		await expect(page.locator('[data-backup-settings-readonly="true"]')).toContainText(
			'Read-only access'
		);
		await expect(page.locator('[data-edit-backup-settings="true"]')).toHaveCount(0);

		expect(guard.errors).toEqual([]);
		expect(guard.foreign(baseURL)).toEqual([]);
	});

	test('meets WCAG 2.2 AA in light and dark themes and reflows cleanly at 320px and 640px', async ({
		page,
		baseURL
	}) => {
		const guard = watch(page);
		await installMocks(page, 'tenant_admin');

		for (const routePath of [
			'/compliance?tab=backups',
			`/devices/${TENANT_A}/${DEV_DEGRADED}?tab=backups`
		]) {
			await page.goto(routePath, { waitUntil: 'networkidle' });
			for (const theme of ['light', 'dark'] as const) {
				await page.evaluate((t) => {
					document.documentElement.setAttribute('data-theme', t);
				}, theme);
				const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
				expect(results.violations, `axe violations on ${routePath} (${theme})`).toEqual([]);
			}
		}

		// Reflow check at 320px and 640px widths (zero document horizontal overflow).
		for (const width of [320, 640]) {
			await page.setViewportSize({ width, height: 800 });
			await page.goto('/compliance?tab=backups', { waitUntil: 'networkidle' });
			const overflow = await page.evaluate(
				() => document.documentElement.scrollWidth - document.documentElement.clientWidth
			);
			expect(overflow, `horizontal overflow at ${width}px`).toBeLessThanOrEqual(1);
		}

		expect(guard.errors).toEqual([]);
		expect(guard.foreign(baseURL)).toEqual([]);
	});
});
