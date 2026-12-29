import { describe, expect, it } from 'vitest';
import type {
	BackupDeviceHealth,
	BackupErrorCategory,
	BackupJobHealth,
	BackupOutcome,
	BackupPlace,
	BackupStatusCounts,
	BackupUnknown
} from '#lib/api/types.ts';
import {
	BACKUP_DEVICE_HEALTHS,
	BACKUP_MONITOR_MODES,
	backupDeviceHealthMeta,
	backupErrorCategoryLabel,
	backupJobHealthMeta,
	backupMonitorModeLabel,
	backupOutcomeLabel,
	backupPlaceLabel,
	backupRecoveryBadge,
	backupScopeLabel,
	backupStatusCount,
	backupUnknownReasonLabel,
	formatBackupAgeMs,
	formatBackupPlaces,
	parseBackupAlertDetail,
	validateBackupMonitorSettings
} from './backups.ts';

describe('backup monitor pure formatting, badges, and validation (BK-18 to BK-28, Q-218, Q-247, Q-269)', () => {
	it('keeps green ok tone strictly for healthy device and job states only', () => {
		expect(BACKUP_DEVICE_HEALTHS).toHaveLength(9);
		const greenDeviceStates = BACKUP_DEVICE_HEALTHS.filter((entry) => entry.tone === 'ok').map(
			(entry) => entry.status
		);
		expect(greenDeviceStates).toEqual(['healthy']);

		const allDeviceStates: BackupDeviceHealth[] = [
			'failed',
			'overdue',
			'degraded',
			'stale',
			'unavailable',
			'not_found',
			'no_report',
			'in_progress',
			'healthy'
		];
		for (const status of allDeviceStates) {
			const meta = backupDeviceHealthMeta(status);
			expect(meta.label.length).toBeGreaterThan(0);
			expect(meta.tone === 'ok').toBe(status === 'healthy');
			expect(meta.label).not.toMatch(/\b(?:BK|MT|AL|PR)-\d+/);
		}

		const allJobStates: BackupJobHealth[] = [
			'failed',
			'error',
			'interrupted',
			'unknown',
			'overdue',
			'stuck_running',
			'stuck_busy',
			'in_progress',
			'busy',
			'never_ran',
			'warning',
			'healthy'
		];
		for (const health of allJobStates) {
			const meta = backupJobHealthMeta(health);
			expect(meta.label.length).toBeGreaterThan(0);
			expect(meta.tone === 'ok').toBe(health === 'healthy');
		}
	});

	it('maps BackupStatusCounts cleanly for every device health state', () => {
		const counts: BackupStatusCounts = {
			total_devices: 15,
			healthy: 4,
			failed: 2,
			overdue: 1,
			degraded: 2,
			in_progress: 1,
			not_found: 2,
			program_present_not_found: 1,
			unavailable: 1,
			stale: 1,
			no_report: 1,
			active_alerts: 5
		};
		expect(backupStatusCount(counts, 'healthy')).toBe(4);
		expect(backupStatusCount(counts, 'failed')).toBe(2);
		expect(backupStatusCount(counts, 'overdue')).toBe(1);
		expect(backupStatusCount(counts, 'degraded')).toBe(2);
		expect(backupStatusCount(counts, 'in_progress')).toBe(1);
		expect(backupStatusCount(counts, 'not_found')).toBe(2);
		expect(backupStatusCount(counts, 'unavailable')).toBe(1);
		expect(backupStatusCount(counts, 'stale')).toBe(1);
		expect(backupStatusCount(counts, 'no_report')).toBe(1);
	});

	it('formats places and scopes without ever exposing usernames (Q-218)', () => {
		const places: BackupPlace[] = ['program_data', 'system_profile', 'user_local', 'user_roaming'];
		expect(backupPlaceLabel('program_data')).toBe('Machine (ProgramData)');
		expect(backupPlaceLabel('system_profile')).toBe('Machine (System profile)');
		expect(backupPlaceLabel('user_local')).toBe('A user (Local)');
		expect(backupPlaceLabel('user_roaming')).toBe('A user (Roaming)');
		expect(backupScopeLabel('machine')).toBe('Machine');
		expect(backupScopeLabel('user')).toBe('A user');
		expect(formatBackupPlaces([])).toBe('No source reported');
		expect(formatBackupPlaces(places)).toBe(
			'Machine (ProgramData), Machine (System profile), A user (Local), A user (Roaming)'
		);
	});

	it('formats all 11 fixed BackupErrorCategory values, all 13 BackupUnknown reasons, and all outcomes (BK-13, BK-15, Q-247)', () => {
		const categories: BackupErrorCategory[] = [
			'encryption',
			'storage_space',
			'authentication',
			'locked_or_busy',
			'remote_missing_or_corrupt',
			'local_database',
			'cancelled_or_timeout',
			'network',
			'source_or_permission',
			'configuration',
			'other'
		];
		for (const cat of categories) {
			const label = backupErrorCategoryLabel(cat);
			expect(label.length).toBeGreaterThan(0);
			expect(label).not.toMatch(/\b(?:BK|MT|AL|PR)-\d+/);
		}
		expect(backupErrorCategoryLabel('authentication')).toBe('Authentication');
		expect(backupErrorCategoryLabel('encryption')).toBe('Encryption or passphrase');

		const unknowns: BackupUnknown[] = [
			'access_denied',
			'untrusted_place',
			'busy',
			'damaged',
			'too_large',
			'unsupported_version',
			'unavailable',
			'result_missing',
			'not_finished',
			'elsewhere',
			'shared',
			'not_understood',
			'time_in_future'
		];
		for (const reason of unknowns) {
			const label = backupUnknownReasonLabel(reason);
			expect(label.length).toBeGreaterThan(0);
			expect(label).not.toMatch(/\b(?:BK|MT|AL|PR)-\d+/);
		}
		expect(backupUnknownReasonLabel('time_in_future')).toContain('PC clock');
		expect(backupUnknownReasonLabel('not_understood')).toContain('Duplicati');

		const outcomes: BackupOutcome[] = [
			'success',
			'warning',
			'error',
			'failed',
			'interrupted',
			'never',
			'unknown'
		];
		for (const outcome of outcomes) {
			expect(backupOutcomeLabel(outcome).length).toBeGreaterThan(0);
		}
	});

	it('labels untested recovery explicitly as non-green Recovery: Untested (BK-18 item 12, BK-28)', () => {
		const untested = backupRecoveryBadge('untested');
		expect(untested.label).toBe('Recovery: Untested');
		expect(untested.tone).not.toBe('ok');

		const verified = backupRecoveryBadge('verified');
		expect(verified.label).toBe('Recovery: Verified');
		expect(verified.tone).toBe('ok');
	});

	it('validates backup monitor settings against MT-304 exact integer bounds', () => {
		expect(BACKUP_MONITOR_MODES.map((m) => m.mode)).toEqual(['detected', 'required', 'off']);
		expect(backupMonitorModeLabel('detected')).toBe('Detected');
		expect(backupMonitorModeLabel('required')).toBe('Required');
		expect(backupMonitorModeLabel('off')).toBe('Off');

		const ok = validateBackupMonitorSettings({
			mode: 'required',
			overdue_after_hours: '36',
			report_stale_after_hours: '3',
			transient_after_hours: '6',
			no_report_grace_hours: '3'
		});
		expect(ok).toEqual({
			ok: true,
			value: {
				mode: 'required',
				overdue_after_hours: 36,
				report_stale_after_hours: 3,
				transient_after_hours: 6,
				no_report_grace_hours: 3
			}
		});

		const boundaryMin = validateBackupMonitorSettings({
			mode: 'off',
			overdue_after_hours: '1',
			report_stale_after_hours: '1',
			transient_after_hours: '1',
			no_report_grace_hours: '1'
		});
		expect(boundaryMin.ok).toBe(true);

		const boundaryMax = validateBackupMonitorSettings({
			mode: 'detected',
			overdue_after_hours: '720',
			report_stale_after_hours: '168',
			transient_after_hours: '72',
			no_report_grace_hours: '168'
		});
		expect(boundaryMax.ok).toBe(true);

		const invalid = validateBackupMonitorSettings({
			mode: 'invalid',
			overdue_after_hours: '721',
			report_stale_after_hours: '0',
			transient_after_hours: '73',
			no_report_grace_hours: '1.5'
		});
		expect(invalid.ok).toBe(false);
		if (!invalid.ok) {
			expect(invalid.errors.mode).toBeDefined();
			expect(invalid.errors.overdue_after_hours).toBeDefined();
			expect(invalid.errors.report_stale_after_hours).toBeDefined();
			expect(invalid.errors.transient_after_hours).toBeDefined();
			expect(invalid.errors.no_report_grace_hours).toBeDefined();
		}
	});

	it('formats durations and parses backup_status alert details cleanly without free text', () => {
		expect(formatBackupAgeMs(null)).toBe('—');
		expect(formatBackupAgeMs(-1)).toBe('—');
		expect(formatBackupAgeMs(15_000)).toBe('< 1 min');
		expect(formatBackupAgeMs(12 * 60_000)).toBe('12 min');
		expect(formatBackupAgeMs(3 * 3_600_000)).toBe('3 h');
		expect(formatBackupAgeMs(3 * 3_600_000 + 25 * 60_000)).toBe('3h 25m');
		expect(formatBackupAgeMs(50 * 3_600_000)).toBe('2d 2h');

		expect(parseBackupAlertDetail(null)).toBeNull();
		expect(parseBackupAlertDetail({})).toBeNull();

		const parsed = parseBackupAlertDetail({
			device_status: 'failed',
			recovery_status: 'untested',
			report_stale: false,
			coverage_incomplete: true,
			program_present: true,
			overdue_after_hours: 36,
			report_received_ms: 1_800_000_000_000,
			report_age_ms: 120_000,
			failing_jobs: [
				{
					place: 'program_data',
					source_id: '0123456789abcdef',
					job_id: 1,
					status: 'failed',
					outcome: 'failed',
					is_overdue: false,
					error_category: 'authentication',
					last_completed_age_ms: 7_200_000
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
					job_id: 3,
					last_seen_ms: 1_799_999_000_000,
					last_health: 'overdue'
				}
			]
		});
		expect(parsed).not.toBeNull();
		expect(parsed!.deviceStatus).toBe('failed');
		expect(parsed!.recoveryStatus).toBe('untested');
		expect(parsed!.coverageIncomplete).toBe(true);
		expect(parsed!.failingJobs).toEqual([
			{
				place: 'program_data',
				sourceId: '0123456789abcdef',
				jobId: 1,
				status: 'failed',
				outcome: 'failed',
				isOverdue: false,
				reason: null,
				errorCategory: 'authentication',
				lastCompletedAgeMs: 7_200_000
			}
		]);
		expect(parsed!.unreadableInstallations).toEqual([
			{ place: 'user_local', sourceId: 'fedcba9876543210', reason: 'access_denied' }
		]);
		expect(parsed!.missingJobs).toEqual([
			{
				place: 'program_data',
				sourceId: '0123456789abcdef',
				jobId: 3,
				lastSeenMs: 1_799_999_000_000,
				lastHealth: 'overdue'
			}
		]);
	});
});
