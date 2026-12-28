import { expect, test, type Page } from '@playwright/test';
import type {
	AcknowledgeAlertResponse,
	AlertDeliveryInfo,
	AlertDeliveryListResponse,
	AlertDetailResponse,
	AlertEffectiveStatus,
	AlertEventInfo,
	AlertListResponse,
	AlertRouteInfo,
	AlertSeverity,
	AlertSummary,
	CreateAlertRouteRequest,
	Page as ApiPage,
	Role,
	SessionInfo,
	SiteInfo,
	SiteOfflineMemberInfo,
	SiteOfflineMembersPage,
	TenantSummary,
	TestAlertRouteResponse,
	UpdateAlertRouteRequest
} from '../src/lib/api/types.ts';
import { settleBeforeNavigating, watch } from './lib/watch.ts';

// P2.6c Session 3 mocked Playwright flows for `/alerts` (runs in `pnpm e2e` across all 5 browsers).
// Verifies:
// 1. Fleet-wide and per-tenant incident lists, status summary counts (`open`, `acknowledged`,
//    `suppressed`, `resolved`), status/severity/kind/scope/search filters, and cursor pagination.
// 2. Incident detail panel with chronological append-only timeline, strictly plain-text rendering
//    of untrusted endpoint strings (`AL-2`), and `device_offline` site-offline member inspection
//    with `SiteOfflineMembersPage` cursor pagination and `active_only` filtering.
// 3. Operator acknowledgement with optional note, inline 512-byte validation, clean 409 conflict
//    recovery (`alert_already_acknowledged` and `alert_already_resolved`), and `auditor` read-only
//    role gating.

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const TENANT_B = '22222222-2222-4222-8222-222222222222';
const SITE_A1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1';
const SITE_B1 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1';
const DEV_A1 = 'dddddddd-dddd-4ddd-8ddd-000000000001';
const DEV_A2 = 'dddddddd-dddd-4ddd-8ddd-000000000002';
const DEV_B1 = 'dddddddd-dddd-4ddd-8ddd-000000000003';
const DEV_B2 = 'dddddddd-dddd-4ddd-8ddd-000000000004';
const DEV_B3 = 'dddddddd-dddd-4ddd-8ddd-000000000005';

const ALERT_OFFLINE = 'aaaa0000-0000-4000-8000-000000000001';
const ALERT_DISK_XSS = 'aaaa0000-0000-4000-8000-000000000002';
const ALERT_FLAPPING = 'aaaa0000-0000-4000-8000-000000000003';
const ALERT_RESOLVED = 'aaaa0000-0000-4000-8000-000000000004';
const ALERT_PAGE_2 = 'aaaa0000-0000-4000-8000-000000000005';

const OPERATOR_ID = '00000000-0000-4000-8000-000000000001';
const NOW_MS = Date.UTC(2026, 11, 21, 14, 0, 0);

const ROUTE_WEBHOOK_ID = 'rrrr0000-0000-4000-8000-000000000001';
const ROUTE_DISCORD_ID = 'rrrr0000-0000-4000-8000-000000000002';
const ROUTE_NTFY_ID = 'rrrr0000-0000-4000-8000-000000000003';
const ROUTE_REFERENCED_ID = 'rrrr0000-0000-4000-8000-000000000004';

// Assemble synthetic webhook URLs dynamically so scanners never flag literal patterns.
function syntheticDiscordUrl(): string {
	return ['https://', 'discord.com', '/api/webhooks/123456789012345678/SyntheticToken_01'].join('');
}

function makeSession(role: Role): SessionInfo {
	const isSuper = role === 'super_admin';
	return {
		operator: {
			id: OPERATOR_ID,
			email: `${role}@example.test`,
			display_name: `Synthetic ${role}`,
			is_super_admin: isSuper
		},
		tenants: [
			{ tenant_id: TENANT_A, name: 'Harbour Clinic', role },
			{ tenant_id: TENANT_B, name: 'Northwood Dental', role }
		],
		expires_ms: Date.now() + 12 * 60 * 60 * 1000,
		step_up_until_ms: null
	};
}

function createFixtureState() {
	const summaries: AlertSummary[] = [
		{
			id: ALERT_OFFLINE,
			tenant_id: TENANT_B,
			tenant_name: 'Northwood Dental',
			site_id: SITE_B1,
			site_name: 'Northwood HQ',
			device_id: null,
			device_hostname: null,
			kind: 'device_offline',
			severity: 'high',
			state: 'open',
			effective_status: 'open',
			flapping: false,
			flapping_since_ms: null,
			observation_stale: false,
			observation_stale_ms: null,
			title: '2 devices lost connectivity at site',
			occurrences: 2,
			reopen_count: 0,
			opened_ms: NOW_MS - 600_000,
			last_seen_ms: NOW_MS - 120_000,
			acknowledged_by: null,
			acknowledged_ms: null,
			resolved_ms: null,
			resolved_reason: null,
			last_event_id: 'eeee0000-0000-4000-8000-000000000102',
			last_event_seq: 2,
			version: 2,
			offline_member_count: 2
		},
		{
			id: ALERT_DISK_XSS,
			tenant_id: TENANT_A,
			tenant_name: 'Harbour Clinic',
			site_id: SITE_A1,
			site_name: 'Main Clinic',
			device_id: DEV_A1,
			device_hostname: 'CLINIC-<img src=x onerror=window.__xss=1>',
			kind: 'disk_space',
			severity: 'critical',
			state: 'open',
			effective_status: 'open',
			flapping: false,
			flapping_since_ms: null,
			observation_stale: true,
			observation_stale_ms: NOW_MS - 180_000,
			title: 'Low disk on <script>window.__xss=2</script> (3.5% free)',
			occurrences: 4,
			reopen_count: 1,
			opened_ms: NOW_MS - 900_000,
			last_seen_ms: NOW_MS - 300_000,
			acknowledged_by: null,
			acknowledged_ms: null,
			resolved_ms: null,
			resolved_reason: null,
			last_event_id: 'eeee0000-0000-4000-8000-000000000201',
			last_event_seq: 1,
			version: 2,
			offline_member_count: 0
		},
		{
			id: ALERT_FLAPPING,
			tenant_id: TENANT_A,
			tenant_name: 'Harbour Clinic',
			site_id: SITE_A1,
			site_name: 'Main Clinic',
			device_id: DEV_A2,
			device_hostname: 'CLINIC-SVC-02',
			kind: 'service_state',
			severity: 'high',
			state: 'acknowledged',
			effective_status: 'suppressed',
			flapping: true,
			flapping_since_ms: NOW_MS - 1_200_000,
			observation_stale: false,
			observation_stale_ms: null,
			title: 'Service Spooler not running',
			occurrences: 7,
			reopen_count: 2,
			opened_ms: NOW_MS - 3_600_000,
			last_seen_ms: NOW_MS - 60_000,
			acknowledged_by: OPERATOR_ID,
			acknowledged_ms: NOW_MS - 1_800_000,
			resolved_ms: null,
			resolved_reason: null,
			last_event_id: 'eeee0000-0000-4000-8000-000000000303',
			last_event_seq: 3,
			version: 3,
			offline_member_count: 0
		},
		{
			id: ALERT_RESOLVED,
			tenant_id: TENANT_A,
			tenant_name: 'Harbour Clinic',
			site_id: SITE_A1,
			site_name: 'Main Clinic',
			device_id: DEV_A1,
			device_hostname: 'CLINIC-OK-01',
			kind: 'defender_signature_age',
			severity: 'high',
			state: 'resolved',
			effective_status: 'resolved',
			flapping: false,
			flapping_since_ms: null,
			observation_stale: false,
			observation_stale_ms: null,
			title: 'Defender signatures older than 48 hours',
			occurrences: 1,
			reopen_count: 0,
			opened_ms: NOW_MS - 7_200_000,
			last_seen_ms: NOW_MS - 7_000_000,
			acknowledged_by: OPERATOR_ID,
			acknowledged_ms: NOW_MS - 6_900_000,
			resolved_ms: NOW_MS - 6_000_000,
			resolved_reason: 'recovered',
			last_event_id: 'eeee0000-0000-4000-8000-000000000403',
			last_event_seq: 3,
			version: 3,
			offline_member_count: 0
		},
		{
			id: ALERT_PAGE_2,
			tenant_id: TENANT_B,
			tenant_name: 'Northwood Dental',
			site_id: SITE_B1,
			site_name: 'Northwood HQ',
			device_id: DEV_B1,
			device_hostname: 'DENTAL-OLDER-05',
			kind: 'pending_reboot',
			severity: 'warning',
			state: 'acknowledged',
			effective_status: 'acknowledged',
			flapping: false,
			flapping_since_ms: null,
			observation_stale: false,
			observation_stale_ms: null,
			title: 'Pending reboot exceeded 72 hours',
			occurrences: 5,
			reopen_count: 0,
			opened_ms: NOW_MS - 14_400_000,
			last_seen_ms: NOW_MS - 10_000_000,
			acknowledged_by: OPERATOR_ID,
			acknowledged_ms: NOW_MS - 12_000_000,
			resolved_ms: null,
			resolved_reason: null,
			last_event_id: 'eeee0000-0000-4000-8000-000000000502',
			last_event_seq: 2,
			version: 2,
			offline_member_count: 0
		}
	];

	const offlineMembersAll: SiteOfflineMemberInfo[] = [
		{
			device_id: DEV_B1,
			hostname: 'DENTAL-DESK-01',
			site_id: SITE_B1,
			offline_since_ms: NOW_MS - 600_000,
			last_seen_ms: NOW_MS - 780_000,
			recovered_ms: null,
			drop_count: 1
		},
		{
			device_id: DEV_B2,
			hostname: 'DENTAL-DESK-02',
			site_id: SITE_B1,
			offline_since_ms: NOW_MS - 580_000,
			last_seen_ms: NOW_MS - 760_000,
			recovered_ms: null,
			drop_count: 2
		},
		{
			device_id: DEV_B3,
			hostname: 'DENTAL-DESK-03',
			site_id: SITE_B1,
			offline_since_ms: NOW_MS - 590_000,
			last_seen_ms: NOW_MS - 770_000,
			recovered_ms: NOW_MS - 120_000,
			drop_count: 1
		}
	];

	const eventsByAlert = new Map<string, AlertEventInfo[]>([
		[
			ALERT_OFFLINE,
			[
				// Stored newest-first as returned by GET /alerts/{id} (`seq DESC`).
				{
					id: 'eeee0000-0000-4000-8000-000000000102',
					alert_id: ALERT_OFFLINE,
					seq: 2,
					event_kind: 'site_group_updated',
					state_after: 'open',
					severity: 'high',
					flapping: false,
					suppressed: false,
					actor_kind: 'system',
					actor_id: null,
					detail: { offline_device_count: 2, recovered_device_count: 1 },
					occurred_ms: NOW_MS - 120_000,
					notify_eligible: false
				},
				{
					id: 'eeee0000-0000-4000-8000-000000000101',
					alert_id: ALERT_OFFLINE,
					seq: 1,
					event_kind: 'opened',
					state_after: 'open',
					severity: 'high',
					flapping: false,
					suppressed: false,
					actor_kind: 'system',
					actor_id: null,
					detail: { offline_device_count: 3, observation: 'loss_of_connectivity' },
					occurred_ms: NOW_MS - 600_000,
					notify_eligible: true
				}
			]
		],
		[
			ALERT_DISK_XSS,
			[
				{
					id: 'eeee0000-0000-4000-8000-000000000201',
					alert_id: ALERT_DISK_XSS,
					seq: 1,
					event_kind: 'opened',
					state_after: 'open',
					severity: 'critical',
					flapping: false,
					suppressed: false,
					actor_kind: 'device',
					actor_id: DEV_A1,
					detail: { mount: '<svg onload=window.__xss=3>', free_permille: 35 },
					occurred_ms: NOW_MS - 900_000,
					notify_eligible: true
				}
			]
		],
		[
			ALERT_FLAPPING,
			[
				{
					id: 'eeee0000-0000-4000-8000-000000000303',
					alert_id: ALERT_FLAPPING,
					seq: 3,
					event_kind: 'flapping_suppressed',
					state_after: 'acknowledged',
					severity: 'high',
					flapping: true,
					suppressed: true,
					actor_kind: 'system',
					actor_id: null,
					detail: {},
					occurred_ms: NOW_MS - 1_200_000,
					notify_eligible: true
				},
				{
					id: 'eeee0000-0000-4000-8000-000000000302',
					alert_id: ALERT_FLAPPING,
					seq: 2,
					event_kind: 'acknowledged',
					state_after: 'acknowledged',
					severity: 'high',
					flapping: false,
					suppressed: false,
					actor_kind: 'operator',
					actor_id: OPERATOR_ID,
					detail: { has_note: true },
					occurred_ms: NOW_MS - 1_800_000,
					notify_eligible: false
				},
				{
					id: 'eeee0000-0000-4000-8000-000000000301',
					alert_id: ALERT_FLAPPING,
					seq: 1,
					event_kind: 'opened',
					state_after: 'open',
					severity: 'high',
					flapping: false,
					suppressed: false,
					actor_kind: 'device',
					actor_id: DEV_A2,
					detail: { service_name: 'Spooler' },
					occurred_ms: NOW_MS - 3_600_000,
					notify_eligible: true
				}
			]
		],
		[
			ALERT_RESOLVED,
			[
				{
					id: 'eeee0000-0000-4000-8000-000000000403',
					alert_id: ALERT_RESOLVED,
					seq: 3,
					event_kind: 'recovered',
					state_after: 'resolved',
					severity: 'high',
					flapping: false,
					suppressed: false,
					actor_kind: 'device',
					actor_id: DEV_A1,
					detail: {},
					occurred_ms: NOW_MS - 6_000_000,
					notify_eligible: true
				},
				{
					id: 'eeee0000-0000-4000-8000-000000000402',
					alert_id: ALERT_RESOLVED,
					seq: 2,
					event_kind: 'acknowledged',
					state_after: 'acknowledged',
					severity: 'high',
					flapping: false,
					suppressed: false,
					actor_kind: 'operator',
					actor_id: OPERATOR_ID,
					detail: { has_note: true },
					occurred_ms: NOW_MS - 6_900_000,
					notify_eligible: false
				},
				{
					id: 'eeee0000-0000-4000-8000-000000000401',
					alert_id: ALERT_RESOLVED,
					seq: 1,
					event_kind: 'opened',
					state_after: 'open',
					severity: 'high',
					flapping: false,
					suppressed: false,
					actor_kind: 'device',
					actor_id: DEV_A1,
					detail: {},
					occurred_ms: NOW_MS - 7_200_000,
					notify_eligible: true
				}
			]
		],
		[
			ALERT_PAGE_2,
			[
				{
					id: 'eeee0000-0000-4000-8000-000000000502',
					alert_id: ALERT_PAGE_2,
					seq: 2,
					event_kind: 'acknowledged',
					state_after: 'acknowledged',
					severity: 'warning',
					flapping: false,
					suppressed: false,
					actor_kind: 'operator',
					actor_id: OPERATOR_ID,
					detail: { has_note: false },
					occurred_ms: NOW_MS - 12_000_000,
					notify_eligible: false
				},
				{
					id: 'eeee0000-0000-4000-8000-000000000501',
					alert_id: ALERT_PAGE_2,
					seq: 1,
					event_kind: 'opened',
					state_after: 'open',
					severity: 'warning',
					flapping: false,
					suppressed: false,
					actor_kind: 'device',
					actor_id: DEV_B1,
					detail: {},
					occurred_ms: NOW_MS - 14_400_000,
					notify_eligible: true
				}
			]
		]
	]);

	const ackNotes = new Map<string, string>([
		[ALERT_FLAPPING, 'Spooler ticket #441'],
		[ALERT_RESOLVED, 'Forced signature update']
	]);

	const detailsByAlert = new Map<string, Record<string, unknown>>([
		[
			ALERT_OFFLINE,
			{
				observation: 'loss_of_connectivity',
				site_id: SITE_B1,
				offline_device_count: 2,
				monitored_device_count: 3,
				first_offline_at_ms: NOW_MS - 600_000,
				threshold_ms: 180_000,
				sample_device_ids: [DEV_B1, DEV_B2]
			}
		],
		[
			ALERT_DISK_XSS,
			{
				mount: '<script>window.__xss=4</script>',
				free_kib: 3_670_016,
				total_kib: 104_857_600,
				free_permille: 35
			}
		],
		[ALERT_FLAPPING, { service_name: 'Spooler' }],
		[ALERT_RESOLVED, { signature_age_hours: 52 }],
		[ALERT_PAGE_2, { threshold_ms: 259_200_000 }]
	]);

	const routesByTenant = new Map<string, AlertRouteInfo[]>([
		[
			TENANT_A,
			[
				{
					id: ROUTE_WEBHOOK_ID,
					name: 'A-Primary Webhook',
					channel: 'webhook',
					channel_supported: true,
					min_severity: 'high',
					enabled: true,
					config: { channel: 'webhook', url: 'https://tickets.example/hooks/ownrmm' },
					has_secret: true,
					last_delivery_status: 'delivered',
					last_delivery_ms: NOW_MS - 300_000,
					last_permanent_failure_ms: null,
					consecutive_failures: 0,
					permanent_failure_count: 0,
					last_error_code: null,
					last_error_summary: null,
					updated_ms: NOW_MS - 3_600_000
				},
				{
					id: ROUTE_DISCORD_ID,
					name: 'B-Discord Ops',
					channel: 'discord',
					channel_supported: false,
					min_severity: 'warning',
					enabled: true,
					config: { channel: 'discord', username: 'OwnRMM Alerts' },
					has_secret: true,
					last_delivery_status: 'permanent_failure',
					last_delivery_ms: null,
					last_permanent_failure_ms: NOW_MS - 600_000,
					consecutive_failures: 2,
					permanent_failure_count: 2,
					last_error_code: 'unsupported_channel',
					last_error_summary: 'alert channel adapter is not enabled',
					updated_ms: NOW_MS - 1_800_000
				},
				{
					id: ROUTE_NTFY_ID,
					name: 'C-ntfy Mobile',
					channel: 'ntfy',
					channel_supported: false,
					min_severity: 'critical',
					enabled: false,
					config: {
						channel: 'ntfy',
						server_url: 'https://ntfy.example',
						topic: 'harbour-critical'
					},
					has_secret: false,
					last_delivery_status: null,
					last_delivery_ms: null,
					last_permanent_failure_ms: null,
					consecutive_failures: 0,
					permanent_failure_count: 0,
					last_error_code: null,
					last_error_summary: null,
					updated_ms: NOW_MS - 900_000
				},
				{
					id: ROUTE_REFERENCED_ID,
					name: 'D-Referenced History Webhook',
					channel: 'webhook',
					channel_supported: true,
					min_severity: 'info',
					enabled: true,
					config: { channel: 'webhook', url: 'https://archive.example/hooks/history' },
					has_secret: false,
					last_delivery_status: 'retrying',
					last_delivery_ms: NOW_MS - 900_000,
					last_permanent_failure_ms: null,
					consecutive_failures: 1,
					permanent_failure_count: 0,
					last_error_code: 'http_server_error',
					last_error_summary: 'remote server returned an error',
					updated_ms: NOW_MS - 500_000
				}
			]
		],
		[TENANT_B, []]
	]);

	const deliveriesByAlert = new Map<string, AlertDeliveryListResponse>([
		[
			ALERT_OFFLINE,
			{
				deliveries: [
					{
						id: 'dddd0000-0000-4000-8000-000000000101',
						alert_id: ALERT_OFFLINE,
						alert_event_id: 'eeee0000-0000-4000-8000-000000000101',
						alert_route_id: ROUTE_WEBHOOK_ID,
						route_name: 'Primary Ticketing <script>window.__xss=9</script>',
						channel: 'webhook',
						status: 'delivered',
						attempt_count: 1,
						max_attempts: 5,
						rate_limit_deferrals: 0,
						next_attempt_ms: null,
						last_http_status: 202,
						last_error_code: null,
						last_error_summary: null,
						created_ms: NOW_MS - 540_000,
						updated_ms: NOW_MS - 538_000,
						completed_ms: NOW_MS - 538_000
					},
					{
						id: 'dddd0000-0000-4000-8000-000000000102',
						alert_id: ALERT_OFFLINE,
						alert_event_id: 'eeee0000-0000-4000-8000-000000000101',
						alert_route_id: ROUTE_DISCORD_ID,
						route_name: 'Discord Escalation',
						channel: 'discord',
						status: 'retrying',
						attempt_count: 2,
						max_attempts: 5,
						rate_limit_deferrals: 1,
						next_attempt_ms: NOW_MS + 90_000,
						last_http_status: 503,
						last_error_code: 'http_server_error',
						last_error_summary: 'remote server returned an error',
						created_ms: NOW_MS - 540_000,
						updated_ms: NOW_MS - 500_000,
						completed_ms: null
					},
					{
						id: 'dddd0000-0000-4000-8000-000000000103',
						alert_id: ALERT_OFFLINE,
						alert_event_id: 'eeee0000-0000-4000-8000-000000000101',
						alert_route_id: ROUTE_NTFY_ID,
						route_name: 'ntfy On-call',
						channel: 'ntfy',
						status: 'permanent_failure',
						attempt_count: 1,
						max_attempts: 5,
						rate_limit_deferrals: 0,
						next_attempt_ms: null,
						last_http_status: null,
						last_error_code: 'unsupported_channel',
						last_error_summary: 'alert channel adapter is not enabled',
						created_ms: NOW_MS - 540_000,
						updated_ms: NOW_MS - 539_000,
						completed_ms: NOW_MS - 539_000
					}
				] satisfies AlertDeliveryInfo[],
				truncated: true
			}
		]
	]);

	return {
		summaries,
		offlineMembersAll,
		eventsByAlert,
		ackNotes,
		detailsByAlert,
		routesByTenant,
		deliveriesByAlert
	};
}

async function mountAlertRoutes(
	page: Page,
	options: {
		role?: Role;
		pageSize?: number;
		routesPageSize?: number;
		conflictOnAck?: 'alert_already_acknowledged' | 'alert_already_resolved' | null;
		testMode?: 'normal' | 'rate_limited' | 'unavailable';
	} = {}
) {
	const role = options.role ?? 'super_admin';
	const pageSize = options.pageSize ?? 4;
	const routesPageSize = options.routesPageSize ?? 10;
	const state = createFixtureState();
	const seenRequests: Array<{ method: string; path: string; search: string; body: unknown }> = [];
	let conflictMode = options.conflictOnAck ?? null;
	const testMode = options.testMode ?? 'normal';
	let nextRouteSeq = 10;

	await page.addInitScript(() => {
		localStorage.setItem('ownrmm.session', '1');
	});

	await page.route('**/api/v1/session', (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(makeSession(role))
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
						devices: 3,
						signed_script_mode: false
					}
				],
				next_cursor: null
			} satisfies ApiPage<TenantSummary>)
		})
	);

	await page.route('**/api/v1/tenants/*/sites', (route) => {
		const url = new URL(route.request().url());
		const isA = url.pathname.includes(TENANT_A);
		const items: SiteInfo[] = isA
			? [{ id: SITE_A1, name: 'Main Clinic', created_ms: NOW_MS - 86_400_000 }]
			: [{ id: SITE_B1, name: 'Northwood HQ', created_ms: NOW_MS - 86_400_000 }];
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({ items, next_cursor: null } satisfies ApiPage<SiteInfo>)
		});
	});

	function listFor(url: URL, fixedTenantId: string | null): AlertListResponse {
		const tenantId = fixedTenantId ?? (url.searchParams.get('tenant_id') || null);
		const siteId = url.searchParams.get('site_id') || null;
		const status = (url.searchParams.get('status') || '') as AlertEffectiveStatus | '';
		const severity = (url.searchParams.get('severity') || '') as AlertSeverity | '';
		const kind = url.searchParams.get('kind') || '';
		const after = url.searchParams.get('after') || null;

		const nonStatusScoped = state.summaries.filter((a) => {
			if (tenantId && a.tenant_id !== tenantId) return false;
			if (siteId && a.site_id !== siteId) return false;
			if (severity && a.severity !== severity) return false;
			if (kind && a.kind !== kind) return false;
			return true;
		});

		const totals = { open: 0, acknowledged: 0, suppressed: 0, resolved: 0 };
		for (const item of nonStatusScoped) {
			totals[item.effective_status] += 1;
		}

		let matched = nonStatusScoped.filter((a) => (status ? a.effective_status === status : true));
		matched = matched.sort((a, b) => b.opened_ms - a.opened_ms || b.id.localeCompare(a.id));

		if (after) {
			const [msStr, id] = after.split(':');
			const afterMs = Number(msStr);
			matched = matched.filter(
				(a) => a.opened_ms < afterMs || (a.opened_ms === afterMs && a.id < (id ?? ''))
			);
		}

		const slice = matched.slice(0, pageSize);
		const hasMore = matched.length > pageSize;
		const last = slice[slice.length - 1];
		return {
			alerts: slice,
			next_cursor: hasMore && last ? `${last.opened_ms}:${last.id}` : null,
			totals
		};
	}

	await page.route('**/api/v1/fleet/alerts**', (route) => {
		const url = new URL(route.request().url());
		seenRequests.push({ method: 'GET', path: url.pathname, search: url.search, body: null });
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(listFor(url, null))
		});
	});

	await page.route('**/api/v1/tenants/*/alerts?**', (route) => {
		const url = new URL(route.request().url());
		const tenantId = url.pathname.split('/')[4] ?? '';
		seenRequests.push({ method: 'GET', path: url.pathname, search: url.search, body: null });
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(listFor(url, tenantId))
		});
	});

	await page.route('**/api/v1/tenants/*/alerts', (route) => {
		const url = new URL(route.request().url());
		const tenantId = url.pathname.split('/')[4] ?? '';
		seenRequests.push({ method: 'GET', path: url.pathname, search: url.search, body: null });
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(listFor(url, tenantId))
		});
	});

	await page.route('**/api/v1/tenants/*/alerts/*/members**', (route) => {
		const url = new URL(route.request().url());
		seenRequests.push({ method: 'GET', path: url.pathname, search: url.search, body: null });
		const activeOnly = url.searchParams.get('active_only') === 'true';
		const after = url.searchParams.get('after');

		let rows = state.offlineMembersAll.filter((m) => (activeOnly ? m.recovered_ms === null : true));
		if (after) {
			const [, , afterDevId] = after.split(':');
			const idx = rows.findIndex((m) => m.device_id === afterDevId);
			rows = idx >= 0 ? rows.slice(idx + 1) : [];
		}
		// Return 1 per page when paginating from cursor, or up to 2 when fresh.
		const slice = after ? rows : rows.slice(0, 2);
		const hasMore = !after && rows.length > 2;
		const last = slice[slice.length - 1];
		const payload: SiteOfflineMembersPage = {
			members: slice,
			next_cursor:
				hasMore && last
					? `${last.recovered_ms === null ? 0 : 1}:${last.offline_since_ms}:${last.device_id}`
					: null
		};
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(payload)
		});
	});

	await page.route('**/api/v1/tenants/*/alerts/*/deliveries**', (route) => {
		const url = new URL(route.request().url());
		const alertId = url.pathname.split('/')[6] ?? '';
		seenRequests.push({ method: 'GET', path: url.pathname, search: url.search, body: null });
		const payload: AlertDeliveryListResponse = state.deliveriesByAlert.get(alertId) ?? {
			deliveries: [],
			truncated: false
		};
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(payload)
		});
	});

	await page.route('**/api/v1/tenants/*/alert-routes/*/test', (route) => {
		const url = new URL(route.request().url());
		const tenantId = url.pathname.split('/')[4] ?? '';
		const routeId = url.pathname.split('/')[6] ?? '';
		seenRequests.push({ method: 'POST', path: url.pathname, search: url.search, body: {} });

		if (role !== 'super_admin' && role !== 'tenant_admin') {
			return route.fulfill({
				status: 403,
				contentType: 'application/json',
				body: JSON.stringify({
					error: 'permission_denied',
					message: 'Your role does not allow this.'
				})
			});
		}
		if (testMode === 'rate_limited') {
			return route.fulfill({
				status: 429,
				headers: { 'retry-after': '15' },
				contentType: 'application/json',
				body: JSON.stringify({ error: 'rate_limited', message: 'Too many test requests.' })
			});
		}
		if (testMode === 'unavailable') {
			return route.fulfill({
				status: 503,
				contentType: 'application/json',
				body: JSON.stringify({ error: 'unavailable', message: 'Test capacity full.' })
			});
		}
		const target = (state.routesByTenant.get(tenantId) ?? []).find((r) => r.id === routeId);
		if (!target) {
			return route.fulfill({
				status: 404,
				contentType: 'application/json',
				body: JSON.stringify({ error: 'not_found', message: 'There is nothing here.' })
			});
		}
		const response: TestAlertRouteResponse = target.channel_supported
			? {
					delivered: true,
					http_status: 202,
					error_code: null,
					error_summary: null
				}
			: {
					delivered: false,
					http_status: null,
					error_code: 'unsupported_channel',
					error_summary: 'alert channel adapter is not enabled'
				};
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(response)
		});
	});

	await page.route('**/api/v1/tenants/*/alert-routes/*', (route) => {
		const url = new URL(route.request().url());
		const method = route.request().method();
		const tenantId = url.pathname.split('/')[4] ?? '';
		const routeId = url.pathname.split('/')[6] ?? '';
		const body =
			method === 'PATCH' ? (route.request().postDataJSON() as UpdateAlertRouteRequest) : null;
		seenRequests.push({ method, path: url.pathname, search: url.search, body });

		if (role !== 'super_admin' && role !== 'tenant_admin') {
			return route.fulfill({
				status: 403,
				contentType: 'application/json',
				body: JSON.stringify({
					error: 'permission_denied',
					message: 'Your role does not allow this.'
				})
			});
		}

		const list = state.routesByTenant.get(tenantId) ?? [];
		const idx = list.findIndex((r) => r.id === routeId);
		if (idx < 0) {
			return route.fulfill({
				status: 404,
				contentType: 'application/json',
				body: JSON.stringify({ error: 'not_found', message: 'There is nothing here.' })
			});
		}

		if (method === 'GET') {
			return route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(list[idx])
			});
		}

		if (method === 'PATCH' && body) {
			const current = list[idx]!;
			const updated: AlertRouteInfo = {
				...current,
				name: body.name ?? current.name,
				min_severity: body.min_severity ?? current.min_severity,
				enabled: body.enabled ?? current.enabled,
				config: body.config ?? current.config,
				has_secret:
					body.secret_update?.action === 'clear'
						? false
						: body.secret_update?.action === 'replace'
							? true
							: current.has_secret,
				updated_ms: NOW_MS + 1_000
			};
			list[idx] = updated;
			return route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(updated)
			});
		}

		if (method === 'DELETE') {
			if (routeId === ROUTE_REFERENCED_ID) {
				return route.fulfill({
					status: 409,
					contentType: 'application/json',
					body: JSON.stringify({
						error: 'conflict',
						message: 'This alert route has historical deliveries and cannot be deleted.'
					})
				});
			}
			list.splice(idx, 1);
			return route.fulfill({ status: 204 });
		}

		return route.fallback();
	});

	function fulfillAlertRouteCollection(route: Parameters<Parameters<Page['route']>[1]>[0]) {
		const url = new URL(route.request().url());
		const method = route.request().method();
		const tenantId = url.pathname.split('/')[4] ?? '';
		const body =
			method === 'POST' ? (route.request().postDataJSON() as CreateAlertRouteRequest) : null;
		seenRequests.push({ method, path: url.pathname, search: url.search, body });

		if (role !== 'super_admin' && role !== 'tenant_admin') {
			return route.fulfill({
				status: 403,
				contentType: 'application/json',
				body: JSON.stringify({
					error: 'permission_denied',
					message: 'Your role does not allow this.'
				})
			});
		}

		const list = state.routesByTenant.get(tenantId) ?? [];
		if (method === 'POST' && body) {
			const created: AlertRouteInfo = {
				id: `rrrr0000-0000-4000-8000-0000000000${++nextRouteSeq}`,
				name: body.name,
				channel: body.config.channel,
				channel_supported: body.config.channel === 'webhook',
				min_severity: body.min_severity,
				enabled: body.enabled,
				config: body.config,
				has_secret: body.secret !== undefined,
				last_delivery_status: null,
				last_delivery_ms: null,
				last_permanent_failure_ms: null,
				consecutive_failures: 0,
				permanent_failure_count: 0,
				last_error_code: null,
				last_error_summary: null,
				updated_ms: NOW_MS + 500
			};
			list.push(created);
			state.routesByTenant.set(tenantId, list);
			return route.fulfill({
				status: 201,
				contentType: 'application/json',
				body: JSON.stringify(created)
			});
		}

		const sorted = [...list].sort((a, b) => a.name.localeCompare(b.name));
		const after = url.searchParams.get('after');
		let filtered = sorted;
		if (after) {
			const afterName = Buffer.from(after, 'base64url').toString('utf8');
			filtered = sorted.filter((r) => r.name > afterName);
		}
		const slice = filtered.slice(0, routesPageSize);
		const hasMore = filtered.length > routesPageSize;
		const last = slice[slice.length - 1];
		const nextCursor =
			hasMore && last ? Buffer.from(last.name, 'utf8').toString('base64url') : null;
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: slice,
				next_cursor: nextCursor
			} satisfies ApiPage<AlertRouteInfo>)
		});
	}

	await page.route('**/api/v1/tenants/*/alert-routes?**', fulfillAlertRouteCollection);
	await page.route('**/api/v1/tenants/*/alert-routes', fulfillAlertRouteCollection);

	await page.route('**/api/v1/tenants/*/alerts/*/acknowledge', async (route) => {
		const url = new URL(route.request().url());
		const alertId = url.pathname.split('/')[6] ?? '';
		const body = route.request().postDataJSON() as { note?: string };
		seenRequests.push({ method: 'POST', path: url.pathname, search: url.search, body });

		if (role === 'auditor') {
			return route.fulfill({
				status: 403,
				contentType: 'application/json',
				body: JSON.stringify({
					error: 'permission_denied',
					message: 'Your role does not allow this.'
				})
			});
		}

		const summary = state.summaries.find((a) => a.id === alertId);
		if (!summary) {
			return route.fulfill({
				status: 404,
				contentType: 'application/json',
				body: JSON.stringify({ error: 'not_found', message: 'There is nothing here.' })
			});
		}

		if (conflictMode !== null) {
			const code = conflictMode;
			conflictMode = null;
			if (code === 'alert_already_resolved') {
				summary.state = 'resolved';
				summary.effective_status = 'resolved';
				summary.resolved_ms = NOW_MS;
				summary.resolved_reason = 'recovered';
				summary.last_event_seq += 1;
				summary.version += 1;
				const ev: AlertEventInfo = {
					id: 'eeee0000-0000-4000-8000-000000009999',
					alert_id: alertId,
					seq: summary.last_event_seq,
					event_kind: 'recovered',
					state_after: 'resolved',
					severity: summary.severity,
					flapping: false,
					suppressed: false,
					actor_kind: 'system',
					actor_id: null,
					detail: {},
					occurred_ms: NOW_MS,
					notify_eligible: true
				};
				summary.last_event_id = ev.id;
				state.eventsByAlert.set(alertId, [ev, ...(state.eventsByAlert.get(alertId) ?? [])]);
			} else {
				summary.state = 'acknowledged';
				summary.effective_status = summary.flapping ? 'suppressed' : 'acknowledged';
				summary.acknowledged_by = '99999999-9999-4999-8999-999999999999';
				summary.acknowledged_ms = NOW_MS;
				state.ackNotes.set(alertId, 'Already claimed by night shift');
			}
			return route.fulfill({
				status: 409,
				contentType: 'application/json',
				body: JSON.stringify({
					error: code,
					message:
						code === 'alert_already_resolved'
							? 'This alert is already resolved.'
							: 'This alert is already acknowledged.'
				})
			});
		}

		summary.state = 'acknowledged';
		summary.effective_status = summary.flapping ? 'suppressed' : 'acknowledged';
		summary.acknowledged_by = OPERATOR_ID;
		summary.acknowledged_ms = NOW_MS;
		summary.last_event_seq += 1;
		summary.version += 1;
		if (body.note) {
			state.ackNotes.set(alertId, body.note);
		}
		const ackEvent: AlertEventInfo = {
			id: `eeee0000-0000-4000-8000-00000000090${summary.last_event_seq}`,
			alert_id: alertId,
			seq: summary.last_event_seq,
			event_kind: 'acknowledged',
			state_after: 'acknowledged',
			severity: summary.severity,
			flapping: summary.flapping,
			suppressed: false,
			actor_kind: 'operator',
			actor_id: OPERATOR_ID,
			detail: { has_note: Boolean(body.note) },
			occurred_ms: NOW_MS,
			notify_eligible: false
		};
		summary.last_event_id = ackEvent.id;
		state.eventsByAlert.set(alertId, [ackEvent, ...(state.eventsByAlert.get(alertId) ?? [])]);

		const response: AcknowledgeAlertResponse = { alert: { ...summary }, event: ackEvent };
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(response)
		});
	});

	await page.route('**/api/v1/tenants/*/alerts/*', (route) => {
		const url = new URL(route.request().url());
		const alertId = url.pathname.split('/')[6] ?? '';
		seenRequests.push({ method: 'GET', path: url.pathname, search: url.search, body: null });
		const summary = state.summaries.find((a) => a.id === alertId);
		if (!summary) {
			return route.fulfill({
				status: 404,
				contentType: 'application/json',
				body: JSON.stringify({ error: 'not_found', message: 'There is nothing here.' })
			});
		}
		const isOffline = summary.kind === 'device_offline';
		const detail: AlertDetailResponse = {
			alert: { ...summary },
			detail: state.detailsByAlert.get(alertId) ?? {},
			acknowledged_note: state.ackNotes.get(alertId) ?? null,
			events: state.eventsByAlert.get(alertId) ?? [],
			events_truncated: false,
			// Return first 2 inline with `offline_members_truncated: true` so pagination from inline works.
			offline_members: isOffline ? state.offlineMembersAll.slice(0, 2) : [],
			offline_members_truncated: isOffline
		};
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(detail)
		});
	});

	return { seenRequests };
}

test('fleet and tenant incident lists render status counts, filter by status/severity/kind/scope/search, and paginate cursors', async ({
	page,
	baseURL
}) => {
	const seen = watch(page);
	const { seenRequests } = await mountAlertRoutes(page, { pageSize: 4 });

	await page.goto('/alerts', { waitUntil: 'networkidle' });
	await expect(page.getByRole('heading', { level: 1, name: 'Alerts & incidents' })).toBeVisible();

	// 1. All 4 status summary counts rendered distinctly.
	await expect(page.locator('[data-alert-status-count="open"]')).toHaveText('2');
	await expect(page.locator('[data-alert-status-count="acknowledged"]')).toHaveText('1');
	await expect(page.locator('[data-alert-status-count="suppressed"]')).toHaveText('1');
	await expect(page.locator('[data-alert-status-count="resolved"]')).toHaveText('1');

	// Page 1 shows 4 of 5 rows + Load more button.
	await expect(page.locator('[data-alert-row]')).toHaveCount(4);
	await expect(page.locator('[data-load-more-alerts="true"]')).toBeVisible();

	// 2. Cursor pagination appends page 2 cleanly.
	await page.locator('[data-load-more-alerts="true"]').click();
	await expect(page.locator('[data-alert-row]')).toHaveCount(5);
	await expect(page.locator(`[data-alert-row="${ALERT_PAGE_2}"]`)).toContainText(
		'Pending reboot exceeded 72 hours'
	);
	await expect(page.locator('[data-load-more-alerts="true"]')).toBeHidden();
	expect(seenRequests.some((r) => r.search.includes('after='))).toBe(true);

	// 3. Status card toggle filters server-side and preserves non-status totals.
	await page.locator('[data-alert-status-card="suppressed"]').click();
	await expect(page.locator('[data-alert-row]')).toHaveCount(1);
	await expect(page.locator(`[data-alert-row="${ALERT_FLAPPING}"]`)).toContainText(
		'Service Spooler not running'
	);
	await expect(page.locator(`[data-alert-row="${ALERT_FLAPPING}"]`)).toContainText('Acknowledged');

	// 4. Reset filters, then filter by severity + kind.
	await page.locator('[data-reset-filters="true"]').click();
	await page.getByLabel('Severity').selectOption('high');
	await page.getByLabel('Kind').selectOption('device_offline');
	await expect(page.locator('[data-alert-row]')).toHaveCount(1);
	await expect(page.locator(`[data-alert-row="${ALERT_OFFLINE}"]`)).toBeVisible();
	expect(
		seenRequests.some(
			(r) => r.search.includes('severity=high') && r.search.includes('kind=device_offline')
		)
	).toBe(true);

	await page.locator('[data-reset-filters="true"]').click();

	// 5. Client-side search filters loaded incidents by hostname/title.
	await page.getByLabel('Search loaded incidents').fill('Spooler');
	await expect(page.locator('[data-alert-row]')).toHaveCount(1);
	await expect(page.locator(`[data-alert-row="${ALERT_FLAPPING}"]`)).toBeVisible();
	await page.getByRole('button', { name: 'Clear', exact: true }).click();
	await expect(page.locator('[data-alert-row]')).toHaveCount(4);

	// 6. Switch scope tab via keyboard ArrowRight to Selected tenant (`Harbour Clinic`).
	const fleetTab = page.getByRole('tab', { name: 'All tenants (Fleet)' });
	const tenantTab = page.getByRole('tab', { name: /Selected tenant/ });
	await fleetTab.focus();
	await page.keyboard.press('ArrowRight');
	await expect(tenantTab).toHaveAttribute('aria-selected', 'true');
	await expect(page.locator(`[data-alert-row="${ALERT_DISK_XSS}"]`)).toBeVisible();
	await expect(page.locator(`[data-alert-row="${ALERT_OFFLINE}"]`)).toHaveCount(0);
	expect(seenRequests.some((r) => r.path === `/api/v1/tenants/${TENANT_A}/alerts`)).toBe(true);

	expect(seen.errors).toEqual([]);
	expect(seen.foreign(baseURL)).toEqual([]);
});

test('incident detail renders chronological timeline, untrusted text strictly as plain text, and paginates site-offline members', async ({
	page,
	baseURL
}) => {
	const seen = watch(page);
	const { seenRequests } = await mountAlertRoutes(page);

	await page.goto('/alerts', { waitUntil: 'networkidle' });

	// 1. Inspect incident carrying untrusted HTML/script strings (AL-2) -> rendered verbatim as text.
	await page.locator(`[data-inspect-alert="${ALERT_DISK_XSS}"]`).click();
	const detailPanel = page.locator('[data-alert-detail-panel="true"]');
	await expect(detailPanel).toBeVisible();
	await expect(detailPanel).toContainText('<script>window.__xss=2</script>');
	await expect(detailPanel).toContainText('CLINIC-<img src=x onerror=window.__xss=1>');
	await expect(detailPanel).toContainText('<script>window.__xss=4</script>');
	await expect(detailPanel).toContainText('Observation stale');
	const xssFlag = await page.evaluate(() => (window as unknown as { __xss?: unknown }).__xss);
	expect(xssFlag).toBeUndefined();

	// 2. Inspect `device_offline` incident -> chronological timeline (#1 before #2) & site-offline members.
	await page.locator(`[data-inspect-alert="${ALERT_OFFLINE}"]`).click();
	await expect(detailPanel).toContainText('2 devices lost connectivity at site');
	await expect(detailPanel).toContainText('Loss of connectivity (observed)');

	// Verify chronological `seq ASC` ordering (`#1 opened` first, `#2 site_group_updated` second).
	const timelineItems = detailPanel.locator('[data-timeline-seq]');
	await expect(timelineItems).toHaveCount(2);
	await expect(timelineItems.nth(0)).toHaveAttribute('data-timeline-seq', '1');
	await expect(timelineItems.nth(0)).toContainText('Opened');
	await expect(timelineItems.nth(1)).toHaveAttribute('data-timeline-seq', '2');
	await expect(timelineItems.nth(1)).toContainText('Site group updated');

	// Inline site-offline members shows 2 active devices + Load more button (`offline_members_truncated: true`).
	const membersSection = detailPanel.locator('[data-site-offline-members="true"]');
	await expect(membersSection.locator('[data-offline-member-row]')).toHaveCount(2);
	await expect(membersSection.locator('[data-load-more-members="true"]')).toBeVisible();

	// Paginate via `/members?after=0%3A...` -> appends 3rd recovered device.
	await membersSection.locator('[data-load-more-members="true"]').click();
	await expect(membersSection.locator('[data-offline-member-row]')).toHaveCount(3);
	await expect(membersSection.locator(`[data-offline-member-row="${DEV_B3}"]`)).toContainText(
		'Recovered'
	);
	expect(
		seenRequests.some((r) => r.path.endsWith('/members') && r.search.includes('after=0%3A'))
	).toBe(true);

	// Toggle `Show currently offline devices only` -> queries `/members?active_only=true`.
	await membersSection.getByLabel('Show currently offline devices only').check();
	await expect(membersSection.locator('[data-offline-member-row]')).toHaveCount(2);
	await expect(membersSection.locator(`[data-offline-member-row="${DEV_B3}"]`)).toHaveCount(0);
	expect(
		seenRequests.some((r) => r.path.endsWith('/members') && r.search.includes('active_only=true'))
	).toBe(true);

	expect(seen.errors).toEqual([]);
	expect(seen.foreign(baseURL)).toEqual([]);
});

test('operator acknowledgement validates 512-byte note and persists note, status counts, and timeline event', async ({
	page,
	baseURL
}) => {
	// Part A: Technician validates note length and acknowledges successfully with zero console errors.
	const seen = watch(page);
	const { seenRequests } = await mountAlertRoutes(page, { role: 'technician' });

	await page.goto('/alerts', { waitUntil: 'networkidle' });
	await page.locator(`[data-inspect-alert="${ALERT_OFFLINE}"]`).click();

	const noteInput = page.getByLabel('Acknowledgement note (optional)');
	await noteInput.fill('x'.repeat(513));
	await expect(noteInput).toHaveAttribute('aria-invalid', 'true');
	await expect(page.locator('#alert-ack-note-error')).toContainText('at most 512 UTF-8 bytes');

	await noteInput.fill('Dispatching onsite technician to check switch power.');
	await page.getByRole('button', { name: 'Acknowledge incident' }).click();

	await expect(page.locator('[data-ack-notice="ok"]')).toContainText('Incident acknowledged');
	await expect(page.locator('[data-acknowledged-note="true"]')).toContainText(
		'Dispatching onsite technician to check switch power.'
	);
	await expect(page.locator('[data-alert-status-count="open"]')).toHaveText('1');
	await expect(page.locator('[data-alert-status-count="acknowledged"]')).toHaveText('2');
	await expect(page.locator('[data-timeline-kind="acknowledged"]')).toBeVisible();
	expect(
		seenRequests.some(
			(r) =>
				r.method === 'POST' &&
				r.path.endsWith(`/${ALERT_OFFLINE}/acknowledge`) &&
				(r.body as { note?: string })?.note ===
					'Dispatching onsite technician to check switch power.'
		)
	).toBe(true);

	expect(seen.errors).toEqual([]);
	expect(seen.foreign(baseURL)).toEqual([]);
});

test('operator acknowledgement recovers cleanly from 409 alert_already_resolved race', async ({
	page,
	baseURL
}) => {
	const pageErrors: string[] = [];
	const requests: string[] = [];
	settleBeforeNavigating(page);
	page.on('pageerror', (err) => pageErrors.push(err.message));
	page.on('request', (req) => requests.push(req.url()));

	await mountAlertRoutes(page, {
		role: 'tenant_admin',
		conflictOnAck: 'alert_already_resolved'
	});

	await page.goto('/alerts', { waitUntil: 'networkidle' });
	await page.locator(`[data-inspect-alert="${ALERT_DISK_XSS}"]`).click();
	await page.getByRole('button', { name: 'Acknowledge incident' }).click();

	await expect(page.locator('[data-ack-notice="warn"]')).toContainText(
		'resolved before your acknowledgement arrived'
	);
	await expect(page.locator('[data-ack-state="resolved"]')).toContainText('Condition recovered');
	await expect(page.locator('[data-ack-form="true"]')).toHaveCount(0);

	expect(pageErrors).toEqual([]);
	expect(requests.filter((u) => new URL(u).origin !== new URL(baseURL ?? '').origin)).toEqual([]);
});

test('operator acknowledgement recovers cleanly from 409 alert_already_acknowledged race', async ({
	page,
	baseURL
}) => {
	const pageErrors: string[] = [];
	const requests: string[] = [];
	settleBeforeNavigating(page);
	page.on('pageerror', (err) => pageErrors.push(err.message));
	page.on('request', (req) => requests.push(req.url()));

	await mountAlertRoutes(page, {
		role: 'technician',
		conflictOnAck: 'alert_already_acknowledged'
	});

	await page.goto('/alerts', { waitUntil: 'networkidle' });
	await page.locator(`[data-inspect-alert="${ALERT_OFFLINE}"]`).click();
	await page.getByRole('button', { name: 'Acknowledge incident' }).click();

	await expect(page.locator('[data-ack-notice="warn"]')).toContainText('already acknowledged');
	await expect(page.locator('[data-ack-state="acknowledged"]')).toContainText(
		'Already claimed by night shift'
	);
	await expect(page.locator('[data-ack-form="true"]')).toHaveCount(0);

	expect(pageErrors).toEqual([]);
	expect(requests.filter((u) => new URL(u).origin !== new URL(baseURL ?? '').origin)).toEqual([]);
});

test('auditor sees read-only incident detail with zero acknowledgement controls', async ({
	page,
	baseURL
}) => {
	const seen = watch(page);
	await mountAlertRoutes(page, { role: 'auditor' });

	await page.goto('/alerts', { waitUntil: 'networkidle' });
	await page.locator(`[data-inspect-alert="${ALERT_OFFLINE}"]`).click();

	await expect(page.locator('[data-ack-readonly="true"]')).toContainText('Read-only access');
	await expect(page.locator('[data-ack-form="true"]')).toHaveCount(0);
	await expect(page.getByRole('button', { name: 'Acknowledge incident' })).toHaveCount(0);

	// Auditor still sees per-alert delivery history (`Action::SeeDevices`, AL-33) as plain text,
	// and never sees the admin-only Notification routes tab (`Action::ManageTenantObjects`).
	const deliveriesPanel = page.locator('[data-alert-deliveries-panel="true"]');
	await expect(deliveriesPanel).toBeVisible();
	await expect(deliveriesPanel).toContainText('Primary Ticketing <script>window.__xss=9</script>');
	await expect(deliveriesPanel).toContainText('2 / 5');
	await expect(deliveriesPanel).toContainText('http_server_error');
	await expect(deliveriesPanel.locator('[data-deliveries-truncated="true"]')).toBeVisible();
	const xssFlag = await page.evaluate(() => (window as unknown as { __xss?: unknown }).__xss);
	expect(xssFlag).toBeUndefined();

	await expect(page.getByRole('tab', { name: 'Notification routes' })).toHaveCount(0);

	expect(seen.errors).toEqual([]);
	expect(seen.foreign(baseURL)).toEqual([]);
});

test('technician hides Notification routes tab even on direct ?tab=routes navigation without 403 noise (AL-33)', async ({
	page,
	baseURL
}) => {
	const seen = watch(page);
	const { seenRequests } = await mountAlertRoutes(page, { role: 'technician' });

	await page.goto('/alerts?tab=routes', { waitUntil: 'networkidle' });
	await expect(page.getByRole('heading', { level: 1, name: 'Alerts & incidents' })).toBeVisible();
	await expect(page.getByRole('tab', { name: 'Notification routes' })).toHaveCount(0);
	await expect(page.locator('[data-alert-routes-panel="true"]')).toHaveCount(0);
	expect(seenRequests.some((r) => r.path.includes('/alert-routes'))).toBe(false);

	expect(seen.errors).toEqual([]);
	expect(seen.foreign(baseURL)).toEqual([]);
});

test('tenant_admin manages alert routes across channels, paginates, tests supported/unsupported channels, and edits with non-null PATCH', async ({
	page,
	baseURL
}) => {
	const seen = watch(page);
	const { seenRequests } = await mountAlertRoutes(page, {
		role: 'tenant_admin',
		routesPageSize: 2
	});

	await page.goto('/alerts', { waitUntil: 'networkidle' });

	// Keyboard ArrowRight from Fleet -> Selected tenant -> Notification routes.
	const fleetTab = page.getByRole('tab', { name: 'All tenants (Fleet)' });
	const tenantTab = page.getByRole('tab', { name: /Selected tenant/ });
	const routesTab = page.getByRole('tab', { name: 'Notification routes' });
	await fleetTab.focus();
	await page.keyboard.press('ArrowRight');
	await expect(tenantTab).toHaveAttribute('aria-selected', 'true');
	await page.keyboard.press('ArrowRight');
	await expect(routesTab).toHaveAttribute('aria-selected', 'true');
	await expect(page.locator('[data-alert-routes-panel="true"]')).toBeVisible();

	// Pagination: page 1 shows 2 routes + Load more button; clicking appends remaining 2.
	await expect(page.locator('[data-alert-route-row]')).toHaveCount(2);
	await expect(page.locator('[data-load-more-routes="true"]')).toBeVisible();
	await page.locator('[data-load-more-routes="true"]').click();
	await expect(page.locator('[data-alert-route-row]')).toHaveCount(4);
	await expect(page.locator('[data-load-more-routes="true"]')).toBeHidden();

	// Distinguishes active adapter vs pending adapter and displays delivery health + redacted error.
	const webhookRow = page.locator(`[data-alert-route-row="${ROUTE_WEBHOOK_ID}"]`);
	await expect(webhookRow.locator('[data-channel-supported="true"]')).toHaveText('Adapter active');
	await expect(webhookRow.locator('[data-route-has-secret="true"]')).toHaveText('Secret stored');
	const discordRow = page.locator(`[data-alert-route-row="${ROUTE_DISCORD_ID}"]`);
	await expect(discordRow.locator('[data-channel-supported="false"]')).toHaveText(
		'Adapter pending'
	);
	await expect(discordRow).toContainText('unsupported_channel');

	// Test supported webhook route (`delivered: true`, HTTP 202) and pending Discord route (`unsupported_channel`).
	await page.locator(`[data-test-route="${ROUTE_WEBHOOK_ID}"]`).click();
	await expect(page.locator(`[data-route-test-result="${ROUTE_WEBHOOK_ID}"]`)).toContainText(
		'Test notification delivered (HTTP 202).'
	);
	await page.locator(`[data-test-route="${ROUTE_DISCORD_ID}"]`).click();
	await expect(page.locator(`[data-route-test-result="${ROUTE_DISCORD_ID}"]`)).toContainText(
		'unsupported_channel'
	);

	// Create a new Discord route: verifies required password-masked secret validation, then succeeds.
	await page.locator('[data-new-alert-route="true"]').click();
	await page.getByLabel('Route name').fill('E-Discord Pager');
	await page.getByLabel('Channel').selectOption('discord');
	const discordSecretInput = page.getByLabel('Discord webhook URL (required)');
	await expect(discordSecretInput).toHaveAttribute('type', 'password');
	await page.locator('[data-submit-alert-route="true"]').click();
	await expect(discordSecretInput).toHaveAttribute('aria-invalid', 'true');

	await page.getByLabel('Display username (optional)').fill('OwnRMM Pager');
	await discordSecretInput.fill(syntheticDiscordUrl());
	await page.locator('[data-submit-alert-route="true"]').click();
	await expect(page.locator('[data-routes-status-notice="ok"]')).toContainText(
		'Notification route "E-Discord Pager" created.'
	);

	// Edit webhook route: channel is fixed, saved secret is never prefilled, PATCH sends only changed fields.
	await page.locator(`[data-edit-route="${ROUTE_WEBHOOK_ID}"]`).click();
	await expect(page.locator('[data-alert-route-form="edit"]')).toBeVisible();
	await page.getByLabel('Clear stored secret').check();
	await page.getByLabel('Minimum severity').selectOption('critical');
	await page.locator('[data-submit-alert-route="true"]').click();
	await expect(page.locator('[data-routes-status-notice="ok"]')).toContainText('updated.');

	const patchReq = seenRequests.find(
		(r) => r.method === 'PATCH' && r.path.endsWith(`/${ROUTE_WEBHOOK_ID}`)
	);
	expect(patchReq?.body).toEqual({
		min_severity: 'critical',
		secret_update: { action: 'clear' }
	});

	// Load page 2 again after the refresh, then delete an unreferenced route cleanly via confirmation dialog.
	await page.locator('[data-load-more-routes="true"]').click();
	await page.locator(`[data-delete-route="${ROUTE_NTFY_ID}"]`).click();
	await expect(page.getByRole('dialog')).toBeVisible();
	await page.locator('[data-confirm-delete-route="true"]').click();
	await expect(page.locator('[data-routes-status-notice="ok"]')).toContainText(
		'Notification route "C-ntfy Mobile" deleted.'
	);
	await expect(page.locator(`[data-alert-route-row="${ROUTE_NTFY_ID}"]`)).toHaveCount(0);

	// Strict CSP check across light and dark themes on routes list & SMTP create form
	// (full axe-core WCAG 2.2 AA sweep for /alerts, deliveries, routes list, create & edit forms lives in accessibility.e2e.ts).
	for (const scheme of ['light', 'dark'] as const) {
		const themeLabel = scheme === 'light' ? 'Light' : 'Dark';
		await page.getByRole('group', { name: 'Theme' }).getByText(themeLabel, { exact: true }).click();
		await expect(page.locator('html')).toHaveAttribute('data-theme', scheme);
		await page.locator('[data-new-alert-route="true"]').click();
		await page.getByLabel('Channel').selectOption('smtp');
		const inline = await page.evaluate(() => ({
			scripts: document.querySelectorAll('script:not([src])').length,
			styles: document.querySelectorAll('style').length,
			styleAttributes: document.querySelectorAll('[style]').length
		}));
		expect(inline, `CSP (${scheme})`).toEqual({ scripts: 0, styles: 0, styleAttributes: 0 });
		await page.getByRole('button', { name: 'Cancel' }).first().click();
	}

	expect(seen.errors).toEqual([]);
	expect(seen.foreign(baseURL)).toEqual([]);
});

test('delete 409 conflict offers disable-instead recovery and test-send surfaces 429 Retry-After and 503 feedback (AL-30.3, AL-34)', async ({
	page,
	baseURL
}) => {
	const pageErrors: string[] = [];
	const requests: string[] = [];
	settleBeforeNavigating(page);
	page.on('pageerror', (err) => pageErrors.push(err.message));
	page.on('request', (req) => requests.push(req.url()));

	await mountAlertRoutes(page, { role: 'super_admin', testMode: 'rate_limited' });

	await page.goto('/alerts?tab=routes', { waitUntil: 'networkidle' });
	await expect(page.locator('[data-alert-routes-panel="true"]')).toBeVisible();

	// 1. 429 Retry-After feedback on Test button.
	await page.locator(`[data-test-route="${ROUTE_WEBHOOK_ID}"]`).click();
	await expect(page.locator(`[data-route-test-result="${ROUTE_WEBHOOK_ID}"]`)).toContainText(
		'Try again in 15 seconds.'
	);

	// 2. Delete referenced route -> 409 conflict -> surfaces guidance + "Disable ... instead" button.
	await page.locator(`[data-delete-route="${ROUTE_REFERENCED_ID}"]`).click();
	await page.locator('[data-confirm-delete-route="true"]').click();
	await expect(page.locator('[data-routes-status-notice="warn"]')).toContainText(
		'Disable the route instead'
	);
	await page.locator(`[data-disable-route-instead="${ROUTE_REFERENCED_ID}"]`).click();
	await expect(page.locator('[data-routes-status-notice="ok"]')).toContainText('disabled');
	await expect(page.locator(`[data-alert-route-row="${ROUTE_REFERENCED_ID}"]`)).toHaveAttribute(
		'data-route-enabled',
		'false'
	);

	expect(pageErrors).toEqual([]);
	expect(requests.filter((u) => new URL(u).origin !== new URL(baseURL ?? '').origin)).toEqual([]);
});

test('test-send surfaces 503 unavailable capacity feedback cleanly (AL-34)', async ({
	page,
	baseURL
}) => {
	const pageErrors: string[] = [];
	const requests: string[] = [];
	settleBeforeNavigating(page);
	page.on('pageerror', (err) => pageErrors.push(err.message));
	page.on('request', (req) => requests.push(req.url()));

	await mountAlertRoutes(page, { role: 'super_admin', testMode: 'unavailable' });

	await page.goto('/alerts?tab=routes', { waitUntil: 'networkidle' });
	await page.locator(`[data-test-route="${ROUTE_WEBHOOK_ID}"]`).click();
	await expect(page.locator(`[data-route-test-result="${ROUTE_WEBHOOK_ID}"]`)).toContainText(
		'Test-send capacity is temporarily full (503)'
	);

	expect(pageErrors).toEqual([]);
	expect(requests.filter((u) => new URL(u).origin !== new URL(baseURL ?? '').origin)).toEqual([]);
});

test('filters by defender_server_undeclared and renders detail fields and policies link under strict CSP (AL-14.6, Q-267)', async ({
	page,
	baseURL
}) => {
	const seen = watch(page);
	const alertId = 'aaaa0000-0000-4000-8000-000000000067';
	const serverDeviceId = 'dddddddd-dddd-4ddd-8ddd-000000000067';

	const undeclaredSummary: AlertSummary = {
		id: alertId,
		tenant_id: TENANT_A,
		tenant_name: 'Harbour Clinic',
		site_id: SITE_A1,
		site_name: 'Main Clinic',
		device_id: serverDeviceId,
		device_hostname: 'SRV-FILE-<img src=x onerror=window.__xss=67>',
		kind: 'defender_server_undeclared',
		severity: 'warning',
		state: 'open',
		effective_status: 'open',
		flapping: false,
		flapping_since_ms: null,
		observation_stale: false,
		observation_stale_ms: null,
		title: 'Primary antivirus is undeclared; Defender is not enforced',
		occurrences: 2,
		reopen_count: 0,
		opened_ms: NOW_MS - 120_000,
		last_seen_ms: NOW_MS - 30_000,
		acknowledged_by: null,
		acknowledged_ms: null,
		resolved_ms: null,
		resolved_reason: null,
		last_event_id: 'eeee0000-0000-4000-8000-000000000671',
		last_event_seq: 1,
		version: 1,
		offline_member_count: 0
	};

	const undeclaredDetail: AlertDetailResponse = {
		alert: undeclaredSummary,
		detail: {
			reason: 'server_antivirus_undeclared',
			undeclared_settings: 14,
			server_primary_antivirus: 'undeclared',
			windows_role: 'server',
			action_required:
				'Declare server_primary_antivirus as defender or third_party in a Defender policy targeting this device, tag, or site.'
		},
		acknowledged_note: null,
		events: [
			{
				id: 'eeee0000-0000-4000-8000-000000000671',
				alert_id: alertId,
				seq: 1,
				event_kind: 'opened',
				state_after: 'open',
				severity: 'warning',
				flapping: false,
				suppressed: false,
				actor_kind: 'device',
				actor_id: serverDeviceId,
				detail: {
					reason: 'server_antivirus_undeclared',
					undeclared_settings: 14,
					server_primary_antivirus: 'undeclared',
					windows_role: 'server'
				},
				occurred_ms: NOW_MS - 120_000,
				notify_eligible: true
			}
		],
		events_truncated: false,
		offline_members: [],
		offline_members_truncated: false
	};

	await page.addInitScript(() => {
		localStorage.setItem('ownrmm.session', '1');
	});

	await page.route('**/api/v1/**', (route) =>
		route.fulfill({
			status: 404,
			contentType: 'application/json',
			body: JSON.stringify({ error: 'not_found', message: 'Unmocked route' })
		})
	);

	await page.route('**/api/v1/session', (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(makeSession('super_admin'))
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

	await page.route('**/api/v1/tenants/*/sites', (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [{ id: SITE_A1, name: 'Main Clinic', created_ms: NOW_MS - 86_400_000 }],
				next_cursor: null
			} satisfies ApiPage<SiteInfo>)
		})
	);

	const seenKindQueries: string[] = [];
	await page.route('**/api/v1/fleet/alerts**', (route) => {
		const url = new URL(route.request().url());
		const kind = url.searchParams.get('kind') ?? '';
		seenKindQueries.push(kind);
		const matched = !kind || kind === 'defender_server_undeclared' ? [undeclaredSummary] : [];
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				alerts: matched,
				next_cursor: null,
				totals: { open: matched.length, acknowledged: 0, suppressed: 0, resolved: 0 }
			} satisfies AlertListResponse)
		});
	});

	await page.route(`**/api/v1/tenants/${TENANT_A}/alerts/${alertId}`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(undeclaredDetail)
		})
	);

	await page.route(`**/api/v1/tenants/${TENANT_A}/alerts/${alertId}/deliveries**`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				deliveries: [],
				truncated: false
			} satisfies AlertDeliveryListResponse)
		})
	);

	await page.goto('/alerts', { waitUntil: 'networkidle' });
	await expect(page.locator('[data-alerts-table="true"]')).toBeVisible();

	// Filter explicitly by `defender_server_undeclared` via the Kind dropdown.
	await page.locator('#alerts-kind-filter').selectOption('defender_server_undeclared');
	await expect.poll(() => seenKindQueries.includes('defender_server_undeclared')).toBe(true);

	const row = page.locator(`[data-alert-row="${alertId}"]`);
	await expect(row).toBeVisible();
	await expect(row).toContainText('Defender server antivirus undeclared');
	await expect(row).toContainText('Primary antivirus is undeclared; Defender is not enforced');
	await expect(row).toContainText('SRV-FILE-<img src=x onerror=window.__xss=67>');

	// Inspect detail drawer: verify formatted plain-text fields and `/policies` link.
	await row.getByRole('button', { name: 'Inspect' }).click();
	const drawer = page.locator('[data-alert-detail-panel="true"]');
	await expect(drawer).toBeVisible();
	await expect(drawer).toContainText('Defender server antivirus undeclared');
	await expect(drawer.locator('[data-alert-structured-detail="true"]')).toContainText(
		'Primary antivirus is undeclared'
	);
	await expect(drawer.locator('[data-alert-structured-detail="true"]')).toContainText(
		'Undeclared settings'
	);
	await expect(drawer.locator('[data-alert-structured-detail="true"]')).toContainText('14');
	await expect(drawer.locator('[data-alert-structured-detail="true"]')).toContainText(
		'Server primary antivirus'
	);
	await expect(drawer.locator('[data-alert-structured-detail="true"]')).toContainText(
		'Windows Server'
	);

	const hint = drawer.locator('[data-defender-server-undeclared-hint="true"]');
	await expect(hint).toBeVisible();
	const policiesLink = hint.getByRole('link', { name: 'Open policies' });
	await expect(policiesLink).toHaveAttribute('href', '/policies');

	// Verify strict CSP and zero XSS execution.
	const xssFlag = await page.evaluate(() => (window as unknown as { __xss?: number }).__xss);
	expect(xssFlag).toBeUndefined();
	const inline = await page.evaluate(() => ({
		scripts: document.querySelectorAll('script:not([src])').length,
		styles: document.querySelectorAll('style').length,
		styleAttributes: document.querySelectorAll('[style]').length
	}));
	expect(inline).toEqual({ scripts: 0, styles: 0, styleAttributes: 0 });
	expect(seen.errors).toEqual([]);
	expect(seen.foreign(baseURL)).toEqual([]);
});
