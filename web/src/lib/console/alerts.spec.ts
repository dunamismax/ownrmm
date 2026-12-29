import { describe, expect, it } from 'vitest';
import type { AlertEventInfo, AlertSummary, SiteOfflineMemberInfo } from '#lib/api/types.ts';
import {
	ACK_NOTE_MAX_BYTES,
	acknowledgeConflictMessage,
	ALERT_EFFECTIVE_STATUSES,
	ALERT_KINDS,
	ALERT_SEVERITIES,
	alertActorLabel,
	alertEffectiveStatusMeta,
	alertEventKindMeta,
	alertKindLabel,
	alertResolvedReasonLabel,
	alertSeverityMeta,
	alertStateLabel,
	filterAlertsBySearch,
	formatDetailEntries,
	formatDetailValue,
	formatDurationMs,
	orderEventsChronologically,
	siteOfflineMemberCursor,
	validateAcknowledgeNote
} from './alerts.ts';
import { formatDateTime } from './format.ts';

function makeAlert(overrides: Partial<AlertSummary> = {}): AlertSummary {
	return {
		id: 'aaaa1111-1111-4111-8111-111111111111',
		tenant_id: '11111111-1111-4111-8111-111111111111',
		tenant_name: 'Harbour Clinic',
		site_id: 'bbbb1111-1111-4111-8111-111111111111',
		site_name: 'Main Clinic',
		device_id: 'cccc1111-1111-4111-8111-111111111111',
		device_hostname: 'CLINIC-WS-01',
		kind: 'disk_space',
		severity: 'critical',
		state: 'open',
		effective_status: 'open',
		flapping: false,
		flapping_since_ms: null,
		observation_stale: false,
		observation_stale_ms: null,
		title: 'Disk space critical on C:\\ (4.1% free)',
		occurrences: 3,
		reopen_count: 0,
		opened_ms: 1_800_000_000_000,
		last_seen_ms: 1_800_000_120_000,
		acknowledged_by: null,
		acknowledged_ms: null,
		resolved_ms: null,
		resolved_reason: null,
		last_event_id: 'eeee1111-1111-4111-8111-111111111111',
		last_event_seq: 1,
		version: 1,
		offline_member_count: 0,
		...overrides
	};
}

function makeEvent(seq: number, overrides: Partial<AlertEventInfo> = {}): AlertEventInfo {
	return {
		id: `eeee0000-0000-4000-8000-00000000000${seq}`,
		alert_id: 'aaaa1111-1111-4111-8111-111111111111',
		seq,
		event_kind: 'opened',
		state_after: 'open',
		severity: 'high',
		flapping: false,
		suppressed: false,
		actor_kind: 'system',
		actor_id: null,
		detail: {},
		occurred_ms: 1_800_000_000_000 + seq * 1_000,
		notify_eligible: true,
		...overrides
	};
}

describe('alert formatting, filtering, and validation helpers (AL-1 to AL-20)', () => {
	it('covers all 4 effective statuses, 3 lifecycle states, 4 severities, and built-in/direct kinds', () => {
		expect(ALERT_EFFECTIVE_STATUSES.map((s) => s.status)).toEqual([
			'open',
			'acknowledged',
			'suppressed',
			'resolved'
		]);
		expect(alertEffectiveStatusMeta('open').tone).toBe('critical');
		expect(alertEffectiveStatusMeta('acknowledged').tone).toBe('info');
		expect(alertEffectiveStatusMeta('suppressed').tone).toBe('warn');
		expect(alertEffectiveStatusMeta('resolved').tone).toBe('ok');

		expect(alertStateLabel('open')).toBe('Open');
		expect(alertStateLabel('acknowledged')).toBe('Acknowledged');
		expect(alertStateLabel('resolved')).toBe('Resolved');

		expect(ALERT_SEVERITIES.map((s) => s.severity)).toEqual([
			'critical',
			'high',
			'warning',
			'info'
		]);
		expect(alertSeverityMeta('critical').label).toBe('Critical');
		expect(alertSeverityMeta('high').label).toBe('High');
		expect(alertSeverityMeta('warning').tone).toBe('warn');
		expect(alertSeverityMeta('info').tone).toBe('info');

		expect(ALERT_KINDS.some((k) => k.kind === 'device_offline')).toBe(true);
		expect(ALERT_KINDS.some((k) => k.kind === 'secure_boot_2023_missing')).toBe(true);
		expect(ALERT_KINDS.some((k) => k.kind === 'duplicate_identity')).toBe(true);
		expect(alertKindLabel('device_offline')).toBe('Device offline (site)');
		expect(alertKindLabel('secure_boot_2023_missing')).toBe('Secure Boot 2023 missing');
		expect(alertKindLabel('custom.future_check')).toBe('Custom Future Check');
	});

	it('formats all event kinds, resolved reasons, and actors', () => {
		expect(alertEventKindMeta('opened').label).toBe('Opened');
		expect(alertEventKindMeta('reopened').label).toBe('Reopened');
		expect(alertEventKindMeta('acknowledged').tone).toBe('info');
		expect(alertEventKindMeta('flapping_suppressed').tone).toBe('warn');
		expect(alertEventKindMeta('flap_cleared').label).toBe('Flap cleared');
		expect(alertEventKindMeta('authority_changed').label).toBe('Authority changed');
		expect(alertEventKindMeta('recovered').tone).toBe('ok');
		expect(alertEventKindMeta('resolved').tone).toBe('ok');
		expect(alertEventKindMeta('stale_marked').tone).toBe('warn');
		expect(alertEventKindMeta('stale_cleared').tone).toBe('ok');
		expect(alertEventKindMeta('site_group_updated').label).toBe('Site group updated');

		expect(alertResolvedReasonLabel('recovered')).toBe('Condition recovered');
		expect(alertResolvedReasonLabel('device_revoked')).toBe('Device revoked');
		expect(alertResolvedReasonLabel('tenant_archived')).toBe('Tenant archived');
		expect(alertResolvedReasonLabel('monitor_disabled')).toBe('Monitor disabled');
		expect(alertResolvedReasonLabel('stale_quiet_window')).toBe('Quiet window elapsed');

		expect(alertActorLabel('system', null)).toBe('System');
		expect(alertActorLabel('operator', '12345678-1111-4111-8111-111111111111')).toBe(
			'Operator (12345678)'
		);
		expect(alertActorLabel('device', 'abcdef12-1111-4111-8111-111111111111')).toBe(
			'Device (abcdef12)'
		);
		expect(alertActorLabel('rule', '99999999-1111-4111-8111-111111111111')).toBe('Rule (99999999)');
	});

	it('validates operator acknowledgement notes at exact AL-9 UTF-8 byte boundaries and control characters', () => {
		// Empty or whitespace-only omits note (never sends empty string "").
		expect(validateAcknowledgeNote('')).toEqual({ valid: true, note: undefined, byteLength: 0 });
		expect(validateAcknowledgeNote('   \n\t  ')).toEqual({
			valid: true,
			note: undefined,
			byteLength: 0
		});

		// Permitted tabs and newlines inside text; CRLF normalized to LF.
		expect(validateAcknowledgeNote('Checking disk\r\n\tstep 1')).toEqual({
			valid: true,
			note: 'Checking disk\n\tstep 1',
			byteLength: 21
		});

		// Exact 512-byte ASCII boundary passes; 513 bytes fails.
		const exact512 = 'a'.repeat(ACK_NOTE_MAX_BYTES);
		expect(validateAcknowledgeNote(exact512)).toEqual({
			valid: true,
			note: exact512,
			byteLength: 512
		});
		const over513 = 'a'.repeat(ACK_NOTE_MAX_BYTES + 1);
		const overResult = validateAcknowledgeNote(over513);
		expect(overResult.valid).toBe(false);
		expect(overResult.byteLength).toBe(513);

		// Multi-byte UTF-8 boundary (each 'é' is 2 bytes: 256 * 2 = 512 valid, 257 * 2 = 514 invalid).
		expect(validateAcknowledgeNote('é'.repeat(256)).valid).toBe(true);
		const multiOver = validateAcknowledgeNote('é'.repeat(257));
		expect(multiOver.valid).toBe(false);
		expect(multiOver.byteLength).toBe(514);

		// Disallowed NUL and control characters rejected.
		expect(validateAcknowledgeNote('bad\0nul').valid).toBe(false);
		expect(validateAcknowledgeNote('bad\x1besc').valid).toBe(false);
		expect(validateAcknowledgeNote('bad\x07bell').valid).toBe(false);
	});

	it('maps 409 conflict codes to recovery messages and orders timeline events strictly by seq', () => {
		expect(acknowledgeConflictMessage('alert_already_acknowledged')).toContain(
			'already acknowledged'
		);
		expect(acknowledgeConflictMessage('alert_already_resolved')).toContain('resolved');
		expect(acknowledgeConflictMessage('conflict')).toContain('refreshed');
		expect(acknowledgeConflictMessage('not_found')).toBeNull();

		const reversed = [makeEvent(3), makeEvent(1), makeEvent(2)];
		expect(orderEventsChronologically(reversed, 'oldest_first').map((e) => e.seq)).toEqual([
			1, 2, 3
		]);
		expect(orderEventsChronologically(reversed, 'newest_first').map((e) => e.seq)).toEqual([
			3, 2, 1
		]);
	});

	it('formats site-offline member keyset cursors matching AL-19 wire syntax', () => {
		const activeMember: SiteOfflineMemberInfo = {
			device_id: 'dddd0000-0000-4000-8000-000000000001',
			hostname: 'PC-01',
			site_id: 'bbbb1111-1111-4111-8111-111111111111',
			offline_since_ms: 1_800_000_000_000,
			last_seen_ms: 1_799_999_800_000,
			recovered_ms: null,
			drop_count: 1
		};
		const recoveredMember: SiteOfflineMemberInfo = {
			...activeMember,
			device_id: 'dddd0000-0000-4000-8000-000000000002',
			recovered_ms: 1_800_000_300_000
		};

		expect(siteOfflineMemberCursor(activeMember)).toBe(
			'0:1800000000000:dddd0000-0000-4000-8000-000000000001'
		);
		expect(siteOfflineMemberCursor(recoveredMember)).toBe(
			'1:1800000000000:dddd0000-0000-4000-8000-000000000002'
		);
	});

	it('filters loaded incidents client-side across title, kind, tenant, site, hostname, and id', () => {
		const diskAlert = makeAlert();
		const siteAlert = makeAlert({
			id: 'aaaa2222-2222-4222-8222-222222222222',
			tenant_name: 'Northwood Dental',
			site_name: 'Northwood HQ',
			device_id: null,
			device_hostname: null,
			kind: 'device_offline',
			title: '10 devices lost connectivity at site'
		});
		const all = [diskAlert, siteAlert];

		expect(filterAlertsBySearch(all, '')).toHaveLength(2);
		expect(filterAlertsBySearch(all, 'CLINIC-WS-01').map((a) => a.id)).toEqual([diskAlert.id]);
		expect(filterAlertsBySearch(all, 'northwood').map((a) => a.id)).toEqual([siteAlert.id]);
		expect(filterAlertsBySearch(all, 'lost connectivity').map((a) => a.id)).toEqual([siteAlert.id]);
		expect(filterAlertsBySearch(all, 'disk space').map((a) => a.id)).toEqual([diskAlert.id]);
		expect(filterAlertsBySearch(all, 'aaaa2222').map((a) => a.id)).toEqual([siteAlert.id]);
		expect(filterAlertsBySearch(all, 'no-such-match')).toEqual([]);
	});

	it('formats structured detail objects deterministically as plain text without losing untrusted strings', () => {
		expect(formatDurationMs(500)).toBe('500 ms');
		expect(formatDurationMs(45_000)).toBe('45 s');
		expect(formatDurationMs(180_000)).toBe('3 min');
		expect(formatDurationMs(90_000)).toBe('1m 30s');
		expect(formatDurationMs(3_600_000)).toBe('1 h');
		expect(formatDurationMs(5_400_000)).toBe('1h 30m');

		expect(formatDetailValue('observation', 'loss_of_connectivity')).toBe(
			'Loss of connectivity (observed)'
		);
		expect(formatDetailValue('free_permille', 45)).toBe('4.5%');
		expect(formatDetailValue('free_kib', 2 * 1024 * 1024)).toBe('2.0 GiB');
		expect(formatDetailValue('mount', '<script>alert(1)</script>')).toBe(
			'<script>alert(1)</script>'
		);

		const entries = formatDetailEntries({
			threshold_ms: 180_000,
			observation: 'loss_of_connectivity',
			offline_device_count: 10,
			sample_device_ids: ['d1', 'd2']
		});
		expect(entries.map((e) => e.key)).toEqual([
			'observation',
			'offline_device_count',
			'sample_device_ids',
			'threshold_ms'
		]);
		expect(entries[0]?.value).toBe('Loss of connectivity (observed)');
		expect(entries[2]?.monospace).toBe(true);
		expect(entries[3]?.value).toBe('3 min');
	});

	it('includes agent_removed in ALERT_KINDS and formats AL-42 detail fields cleanly as plain text (P2.6f, AL-42)', () => {
		expect(ALERT_KINDS.some((k) => k.kind === 'agent_removed')).toBe(true);
		expect(alertKindLabel('agent_removed')).toBe('Agent removed');

		const localEntries = formatDetailEntries({
			source: 'local',
			mechanism: 'script',
			actor_kind: 'windows_account',
			actor_name: 'LAB\\<img src=x onerror=alert(1)>',
			actor_sid: 'S-1-5-21-1001',
			report_id: '11111111-1111-4111-8111-111111111111',
			reported_at_ms: 1_800_000_000_000,
			confirmed_at_ms: 1_800_000_001_000,
			time_source: 'server_estimate'
		});
		const byKey = new Map(localEntries.map((entry) => [entry.key, entry]));
		expect(byKey.get('source')?.label).toBe('Removal source');
		expect(byKey.get('source')?.value).toBe('Local uninstall');
		expect(byKey.get('mechanism')?.label).toBe('Uninstall mechanism');
		expect(byKey.get('mechanism')?.value).toBe('Uninstall script');
		expect(byKey.get('actor_kind')?.value).toBe('Windows account');
		expect(byKey.get('actor_name')?.value).toBe('LAB\\<img src=x onerror=alert(1)>');
		expect(byKey.get('actor_sid')?.monospace).toBe(true);
		expect(byKey.get('report_id')?.monospace).toBe(true);
		expect(byKey.get('time_source')?.value).toBe('Server-estimated time');

		const remoteEntries = formatDetailEntries({
			source: 'remote_operator',
			mechanism: 'service_command',
			actor_kind: 'operator',
			operator_id: '22222222-2222-4222-8222-222222222222',
			uninstall_request_id: '33333333-3333-4333-8333-333333333333',
			report_id: '44444444-4444-4444-8444-444444444444',
			reported_at_ms: 1_800_000_000_000,
			confirmed_at_ms: 1_800_000_001_000,
			time_source: 'device_wall_clock'
		});
		const remoteByKey = new Map(remoteEntries.map((entry) => [entry.key, entry]));
		expect(remoteByKey.get('source')?.value).toBe('Remote operator');
		expect(remoteByKey.get('mechanism')?.value).toBe('Remote service command');
		expect(remoteByKey.get('actor_kind')?.value).toBe('Operator');
		expect(remoteByKey.get('operator_id')?.monospace).toBe(true);
		expect(remoteByKey.get('uninstall_request_id')?.monospace).toBe(true);
		expect(remoteByKey.get('time_source')?.value).toBe('Device clock');

		// Zero internal rule IDs in formatted labels or values.
		for (const entry of [...localEntries, ...remoteEntries]) {
			expect(entry.label).not.toMatch(/\b(?:PR|MT|AL|TM|OA|DF|IN)-\d+/);
			expect(entry.value).not.toMatch(/\b(?:PR|MT|AL|TM|OA|DF|IN)-\d+/);
		}
	});

	it('includes rule_stopped in ALERT_KINDS and formats AL-45 detail fields cleanly as plain text (P2.7b)', () => {
		expect(ALERT_KINDS.some((k) => k.kind === 'rule_stopped')).toBe(true);
		expect(alertKindLabel('rule_stopped')).toBe('Automation rule stopped');

		const detail = {
			reason: 'version_not_approved',
			rule_id: '11111111-1111-4111-8111-111111111111',
			rule_name: 'Nightly <script>alert(1)</script>',
			rule_revision: 2,
			trigger: 'schedule',
			author_operator_id: '22222222-2222-4222-8222-222222222222',
			created_by: '33333333-3333-4333-8333-333333333333',
			occurrence_id: '44444444-4444-4444-8444-444444444444',
			device_id: '55555555-5555-4555-8555-555555555555',
			stopped_at_ms: 1_800_000_000_000
		};
		const entries = formatDetailEntries(detail);
		const byKey = new Map(entries.map((entry) => [entry.key, entry]));
		expect(byKey.size).toBe(Object.keys(detail).length);
		expect(byKey.get('reason')?.value).toBe(
			'The script version is no longer approved for technicians'
		);
		expect(byKey.get('rule_name')?.value).toBe('Nightly <script>alert(1)</script>');
		expect(byKey.get('stopped_at_ms')?.value).toBe(formatDateTime(1_800_000_000_000));
		for (const key of [
			'rule_id',
			'author_operator_id',
			'created_by',
			'occurrence_id',
			'device_id'
		]) {
			expect(byKey.get(key)?.monospace, key).toBe(true);
		}
		for (const entry of entries) {
			expect(entry.label, entry.key).not.toBe(entry.key);
			expect(entry.label).not.toMatch(/\b(?:PR|MT|AL|TM|OA|DF|IN)-\d+/);
		}

		// Each reason the server can give reads as a sentence; an unknown one is shown as it came.
		for (const reason of [
			'author_disabled',
			'author_not_permitted',
			'version_not_approved',
			'script_archived',
			'loop_cutoff',
			'time_zone_unknown',
			'parameters_refused',
			'refused_by_server'
		]) {
			expect(formatDetailValue('reason', reason)).not.toBe(reason);
		}
		expect(formatDetailValue('reason', 'constructor')).toBe('constructor');
	});

	it('includes unapproved_remote_access in ALERT_KINDS and formats AL-43/AL-44 detail fields cleanly as plain text (P2.6)', () => {
		expect(ALERT_KINDS.some((k) => k.kind === 'unapproved_remote_access')).toBe(true);
		expect(alertKindLabel('unapproved_remote_access')).toBe('Unapproved remote access');

		const entries = formatDetailEntries({
			catalog_version: '2026-12-22',
			evidence_sources: ['installed_software', 'running_processes', 'services'],
			tracked_sources: ['installed_software', 'running_processes'],
			unapproved_product_count: 2,
			products: [
				{
					product_id: 'anydesk',
					display_name: 'AnyDesk',
					evidence_sources: ['installed_software', 'running_processes'],
					evidence: ['installed_software: AnyDesk <script>alert(1)</script>']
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
		});

		const byKey = new Map(entries.map((entry) => [entry.key, entry]));
		expect(byKey.get('catalog_version')?.label).toBe('Catalog version');
		expect(byKey.get('catalog_version')?.monospace).toBe(true);
		expect(byKey.get('evidence_sources')?.label).toBe('Evidence sources');
		expect(byKey.get('evidence_sources')?.value).toBe(
			'Installed software, Running processes, Windows services'
		);
		expect(byKey.get('evidence_sources')?.monospace).toBe(false);
		expect(byKey.get('tracked_sources')?.value).toBe('Installed software, Running processes');
		expect(byKey.get('unapproved_product_count')?.label).toBe('Unapproved products');
		expect(byKey.get('unapproved_product_count')?.value).toBe('2');
		expect(byKey.get('products')?.label).toBe('Detected products');
		expect(byKey.get('products')?.value).toBe(
			'AnyDesk (Installed software, Running processes); RustDesk (Windows services — Relay host mismatch)'
		);
		expect(byKey.get('products')?.monospace).toBe(false);

		expect(formatDetailValue('rustdesk_relay_verdict', 'key_mismatch')).toBe('Public key mismatch');
		expect(formatDetailValue('rustdesk_observation_status', 'unconfigured')).toBe(
			'Unconfigured (public relay)'
		);

		// Zero internal rule IDs in formatted labels or values.
		for (const entry of entries) {
			expect(entry.label).not.toMatch(/\b(?:PR|MT|AL|TM|OA|DF|IN)-\d+/);
			expect(entry.value).not.toMatch(/\b(?:PR|MT|AL|TM|OA|DF|IN)-\d+/);
		}
	});

	it('includes defender_server_undeclared in ALERT_KINDS and formats AL-14.6 detail fields cleanly as plain text (Q-267)', () => {
		expect(ALERT_KINDS.some((k) => k.kind === 'defender_server_undeclared')).toBe(true);
		expect(alertKindLabel('defender_server_undeclared')).toBe(
			'Defender server antivirus undeclared'
		);

		const serverEntries = formatDetailEntries({
			reason: 'server_antivirus_undeclared',
			undeclared_settings: 14,
			server_primary_antivirus: 'undeclared',
			windows_role: 'server',
			action_required:
				'Declare server_primary_antivirus as defender or third_party in a Defender policy targeting this device, tag, or site.'
		});
		const byKey = new Map(serverEntries.map((entry) => [entry.key, entry]));
		expect(byKey.get('reason')?.label).toBe('Reason');
		expect(byKey.get('reason')?.value).toBe('Primary antivirus is undeclared');
		expect(byKey.get('undeclared_settings')?.label).toBe('Undeclared settings');
		expect(byKey.get('undeclared_settings')?.value).toBe('14');
		expect(byKey.get('server_primary_antivirus')?.label).toBe('Server primary antivirus');
		expect(byKey.get('server_primary_antivirus')?.value).toBe('Undeclared');
		expect(byKey.get('windows_role')?.label).toBe('Windows role');
		expect(byKey.get('windows_role')?.value).toBe('Windows Server');
		expect(byKey.get('action_required')?.label).toBe('Action required');
		expect(byKey.get('action_required')?.value).toContain('server_primary_antivirus');

		const clientEntries = formatDetailEntries({
			reason: 'server_antivirus_undeclared',
			undeclared_settings: 1,
			server_primary_antivirus: 'unknown',
			security_center_available: false,
			windows_role: 'client',
			action_required:
				'Restore the Windows Security Center service on this client, or declare server_primary_antivirus as defender or third_party in a Defender policy targeting this device, tag, or site.'
		});
		const clientByKey = new Map(clientEntries.map((entry) => [entry.key, entry]));
		expect(clientByKey.get('server_primary_antivirus')?.value).toBe('Unknown');
		expect(clientByKey.get('security_center_available')?.label).toBe(
			'Windows Security Center available'
		);
		expect(clientByKey.get('security_center_available')?.value).toBe('No');
		expect(clientByKey.get('windows_role')?.value).toBe('Windows client');

		for (const entry of [...serverEntries, ...clientEntries]) {
			expect(entry.label).not.toMatch(/\b(?:PR|MT|AL|TM|OA|DF|IN)-\d+/);
			expect(entry.value).not.toMatch(/\b(?:PR|MT|AL|TM|OA|DF|IN)-\d+/);
		}
	});

	it('includes backup_status in ALERT_KINDS and formats AL-47 detail fields with Recovery: Untested and zero secrets', () => {
		expect(ALERT_KINDS.some((k) => k.kind === 'backup_status')).toBe(true);
		expect(alertKindLabel('backup_status')).toBe('Backup status');

		const entries = formatDetailEntries({
			device_status: 'failed',
			recovery_status: 'untested',
			report_stale: false,
			coverage_incomplete: true,
			program_present: true,
			overdue_after_hours: 36,
			report_received_ms: 1_800_000_000_000,
			report_age_ms: 90_000,
			failing_jobs: [
				{
					place: 'program_data',
					source_id: '0123456789abcdef',
					job_id: 1,
					status: 'failed',
					outcome: 'failed',
					is_overdue: false,
					error_category: 'authentication'
				}
			],
			unreadable_installations: [
				{
					place: 'user_local',
					source_id: 'fedcba9876543210',
					reason: 'access_denied'
				}
			],
			missing_jobs: [
				{
					place: 'program_data',
					source_id: '0123456789abcdef',
					job_id: 4,
					last_seen_ms: 1_799_999_000_000,
					last_health: 'overdue'
				}
			]
		});
		const byKey = new Map(entries.map((entry) => [entry.key, entry]));
		expect(byKey.get('device_status')?.value).toBe('Failed');
		expect(byKey.get('recovery_status')?.value).toBe('Recovery: Untested');
		expect(byKey.get('overdue_after_hours')?.value).toBe('36 hours');
		expect(byKey.get('report_received_ms')?.value).toBe(formatDateTime(1_800_000_000_000));
		expect(byKey.get('failing_jobs')?.value).toBe(
			'Machine (ProgramData) · 0123456789abcdef · Job #1 · Failed · Authentication'
		);
		expect(byKey.get('failing_jobs')?.monospace).toBe(false);
		expect(byKey.get('unreadable_installations')?.value).toBe(
			'A user (Local) · fedcba9876543210 · Access denied'
		);
		expect(byKey.get('missing_jobs')?.value).toContain(
			'Machine (ProgramData) · 0123456789abcdef · Job #4 · Overdue'
		);

		for (const entry of entries) {
			expect(entry.label).not.toMatch(/\b(?:PR|MT|AL|TM|OA|DF|IN|BK)-\d+/);
			expect(entry.value).not.toMatch(/\b(?:PR|MT|AL|TM|OA|DF|IN|BK)-\d+/);
		}
	});
});
