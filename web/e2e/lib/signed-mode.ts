import type { Page } from '@playwright/test';
import type {
	DeviceBackupResponse,
	DeviceSignedModeInfo,
	SignatureWithdrawalsPage,
	TenantProtectionStatus,
	TenantSignedModeInfo,
	TenantSigningInfo,
	TenantTerminalPolicy,
	TrustChangesPage
} from '../../src/lib/api/types.ts';
import { NOTHING_KNOWN } from './rollouts-mock.ts';

/** What a PC that has never spoken of signed-script mode is shown as (MT-165). */
export const NEVER_SAID: DeviceSignedModeInfo = {
	state: 'unknown',
	enforces_protection: false,
	reported_ms: null,
	list_serial: null,
	list_expires_ms: null,
	newest_list: null,
	mark_ms: null,
	change: null
};

export const NO_PCS: TenantSignedModeInfo = {
	unknown: 0,
	not_in_mode: 0,
	needs_repair: 0,
	other_anchor: 0,
	not_enforcing: 0,
	no_key_list: 0,
	contained: 0,
	older_list: 0,
	protection_enforced: 0
};

export const NO_CHANGES: TrustChangesPage = {
	carried_out: 0,
	refused: 0,
	ended: 0,
	overtaken: 0,
	held_back: 0,
	waiting: 0,
	items: [],
	next_cursor: null
};

export const NOTHING_TAKEN_BACK: SignatureWithdrawalsPage = { items: [], next_cursor: null };

/** What a server says that opens no terminals (MT-243). */
export const NO_TERMINALS: TenantTerminalPolicy = {
	technician_terminals: false,
	signed_script_mode: false,
	offered: false
};

/** Default protection-floor status for tests that are about something else (MT-286). */
export const NO_PROTECTION_EXCEPTIONS: TenantProtectionStatus = {
	signed_script_mode: false,
	active_device_count: 0,
	protection_enforced_count: 0,
	exceptions_list: null,
	refusing_devices: [],
	refusing_device_count: 0,
	raised_devices: [],
	raised_device_count: 0,
	awaiting_signature_devices: [],
	awaiting_signature_device_count: 0
};

/** Default backup detail response for tests that are about something else (`MT-305`). */
export const NO_BACKUP_REPORT: DeviceBackupResponse = {
	device_id: '00000000-0000-4000-8000-000000000000',
	site_id: '00000000-0000-4000-8000-000000000000',
	hostname: null,
	evaluated_at_ms: 0,
	monitor_mode: 'detected',
	settings: {
		mode: 'detected',
		overdue_after_hours: 36,
		report_stale_after_hours: 3,
		transient_after_hours: 6,
		no_report_grace_hours: 3,
		updated_ms: null
	},
	status: 'no_report',
	recovery_status: 'untested',
	report_received_ms: null,
	report_collected_ms: null,
	time_source: null,
	report_age_ms: null,
	report_stale: false,
	report_state: null,
	program_present: false,
	incomplete: false,
	coverage_incomplete: false,
	installations: [],
	missing_jobs: [],
	active_alert: null
};

/**
 * Answers how a tenant signs (MT-163, MT-165), and what is known of the updates of a PC's agent (MT-194), on pages that
 * are about something else. A later route wins over it.
 */
export async function seedSignedMode(page: Page) {
	const answer = (body: unknown) => ({
		status: 200,
		contentType: 'application/json',
		body: JSON.stringify(body)
	});
	await page.route('**/api/v1/tenants/*/signing', (route) =>
		route.fulfill(answer({ signed_script_mode: false, key_list: null } satisfies TenantSigningInfo))
	);
	await page.route('**/api/v1/tenants/*/signed-mode', (route) => route.fulfill(answer(NO_PCS)));
	await page.route('**/api/v1/tenants/*/trust-changes', (route) =>
		route.fulfill(answer(NO_CHANGES))
	);
	await page.route('**/api/v1/tenants/*/signature-withdrawals', (route) =>
		route.fulfill(answer(NOTHING_TAKEN_BACK))
	);
	await page.route('**/api/v1/tenants/*/devices/*/signed-mode', (route) =>
		route.fulfill(answer(NEVER_SAID))
	);
	await page.route('**/api/v1/tenants/*/devices/*/agent-update', (route) =>
		route.fulfill(answer(NOTHING_KNOWN))
	);
	await page.route('**/api/v1/tenants/*/devices/*/backup', (route) =>
		route.fulfill(answer(NO_BACKUP_REPORT))
	);
	await page.route('**/api/v1/tenants/*/terminal-policy', (route) =>
		route.fulfill(answer(NO_TERMINALS))
	);
	await page.route('**/api/v1/tenants/*/protection-exceptions', (route) =>
		route.fulfill(answer(NO_PROTECTION_EXCEPTIONS))
	);
}
