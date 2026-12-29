import type {
	BackupDeviceHealth,
	BackupErrorCategory,
	BackupJobHealth,
	BackupMonitorMode,
	BackupOutcome,
	BackupPlace,
	BackupRecoveryStatus,
	BackupScopeLabel,
	BackupStatusCounts,
	BackupUnknown,
	UpdateBackupMonitorSettingsRequest
} from '#lib/api/types.ts';
import type { BadgeTone } from './format.ts';

/**
 * Pure formatting, labelling, alert-detail parsing, and validation helpers for Duplicati backup
 * monitoring (`BK-11`, `BK-13`, `BK-15`, `BK-18`–`BK-28`, `AL-47`, `MT-304`–`MT-307`,
 * `Q-218`–`Q-220`, `Q-247`, `Q-269`).
 *
 * Invariants:
 * - Only `healthy` carries the green `ok` tone; `warning`, `failed`, `overdue`, `degraded`,
 *   `stale`, `unavailable`, `not_found`, `no_report`, and `in_progress` are never green.
 * - Zero usernames (`Q-218`), zero user-typed job names, and zero free-form error text (`Q-247`).
 * - Recovery is explicitly labelled `Recovery: Untested` unless verified (`BK-18` item 12, `BK-28`).
 * - Every string shown to the operator uses plain English with zero internal rule IDs.
 */

export const BACKUP_OVERDUE_HOURS_MIN = 1;
export const BACKUP_OVERDUE_HOURS_MAX = 720;
export const BACKUP_STALE_HOURS_MIN = 1;
export const BACKUP_STALE_HOURS_MAX = 168;
export const BACKUP_TRANSIENT_HOURS_MIN = 1;
export const BACKUP_TRANSIENT_HOURS_MAX = 72;
export const BACKUP_GRACE_HOURS_MIN = 1;
export const BACKUP_GRACE_HOURS_MAX = 168;

export const MOVED_DATA_FOLDER_GUIDANCE =
	'Duplicati is installed on this PC, but no database was found in the default locations. Its data folder may have been moved or not yet configured.';

export const FAILED_RESTORE_NOTE =
	'Note: a failed restore or repair marks its job as failed until the next backup completes.';

export const RECOVERY_UNTESTED_NOTE =
	'Backup reports confirm jobs ran; they do not prove a backup can be restored until a restore has been verified.';

export type BackupDeviceHealthMeta = {
	status: BackupDeviceHealth;
	label: string;
	shortDescription: string;
	tone: BadgeTone;
	countKey: Exclude<
		keyof BackupStatusCounts,
		'total_devices' | 'program_present_not_found' | 'active_alerts'
	>;
};

/**
 * All nine `BK-22` device backup states in strict severity priority order.
 * Only `healthy` carries `tone: 'ok'` (green).
 */
export const BACKUP_DEVICE_HEALTHS: readonly BackupDeviceHealthMeta[] = [
	{
		status: 'failed',
		label: 'Failed',
		shortDescription: 'One or more Duplicati jobs failed or reported an error.',
		tone: 'critical',
		countKey: 'failed'
	},
	{
		status: 'overdue',
		label: 'Overdue',
		shortDescription: 'Last completed backup is older than the overdue threshold.',
		tone: 'critical',
		countKey: 'overdue'
	},
	{
		status: 'degraded',
		label: 'Degraded',
		shortDescription:
			'Warning, interrupted, unknown, stuck, missing jobs, or incomplete backup coverage.',
		tone: 'warn',
		countKey: 'degraded'
	},
	{
		status: 'stale',
		label: 'Stale',
		shortDescription: 'Latest backup report is older than the report freshness threshold.',
		tone: 'warn',
		countKey: 'stale'
	},
	{
		status: 'unavailable',
		label: 'Unavailable',
		shortDescription: 'The agent could not read Duplicati state on this PC.',
		tone: 'warn',
		countKey: 'unavailable'
	},
	{
		status: 'not_found',
		label: 'Not found',
		shortDescription: 'No Duplicati database found in the standard folders.',
		tone: 'neutral',
		countKey: 'not_found'
	},
	{
		status: 'no_report',
		label: 'No report',
		shortDescription: 'No backup report has been received from this PC yet.',
		tone: 'neutral',
		countKey: 'no_report'
	},
	{
		status: 'in_progress',
		label: 'In progress',
		shortDescription: 'A backup run or database read is currently in progress.',
		tone: 'info',
		countKey: 'in_progress'
	},
	{
		status: 'healthy',
		label: 'Healthy',
		shortDescription: 'Fresh, complete report with every configured job succeeding on time.',
		tone: 'ok',
		countKey: 'healthy'
	}
];

const DEVICE_HEALTH_BY_KEY: Record<BackupDeviceHealth, BackupDeviceHealthMeta> = {
	failed: BACKUP_DEVICE_HEALTHS[0]!,
	overdue: BACKUP_DEVICE_HEALTHS[1]!,
	degraded: BACKUP_DEVICE_HEALTHS[2]!,
	stale: BACKUP_DEVICE_HEALTHS[3]!,
	unavailable: BACKUP_DEVICE_HEALTHS[4]!,
	not_found: BACKUP_DEVICE_HEALTHS[5]!,
	no_report: BACKUP_DEVICE_HEALTHS[6]!,
	in_progress: BACKUP_DEVICE_HEALTHS[7]!,
	healthy: BACKUP_DEVICE_HEALTHS[8]!
};

export function backupDeviceHealthMeta(status: BackupDeviceHealth): BackupDeviceHealthMeta {
	return DEVICE_HEALTH_BY_KEY[status];
}

export function backupStatusCount(counts: BackupStatusCounts, status: BackupDeviceHealth): number {
	return counts[DEVICE_HEALTH_BY_KEY[status].countKey];
}

export function parseBackupDeviceHealth(value: unknown): BackupDeviceHealth | null {
	if (typeof value !== 'string') return null;
	if (value in DEVICE_HEALTH_BY_KEY) {
		return value as BackupDeviceHealth;
	}
	return null;
}

export type BackupJobHealthMeta = {
	health: BackupJobHealth;
	label: string;
	tone: BadgeTone;
};

/**
 * Per-job health metadata (`BK-21`). Only `healthy` carries `tone: 'ok'`.
 */
const JOB_HEALTH_BY_KEY: Record<BackupJobHealth, BackupJobHealthMeta> = {
	failed: { health: 'failed', label: 'Failed', tone: 'critical' },
	error: { health: 'error', label: 'Error', tone: 'critical' },
	overdue: { health: 'overdue', label: 'Overdue', tone: 'critical' },
	stuck_running: { health: 'stuck_running', label: 'Stuck running', tone: 'critical' },
	unknown: { health: 'unknown', label: 'Unknown', tone: 'warn' },
	interrupted: { health: 'interrupted', label: 'Interrupted', tone: 'warn' },
	stuck_busy: { health: 'stuck_busy', label: 'Stuck busy', tone: 'warn' },
	never_ran: { health: 'never_ran', label: 'Never ran', tone: 'warn' },
	warning: { health: 'warning', label: 'Warning', tone: 'warn' },
	in_progress: { health: 'in_progress', label: 'In progress', tone: 'info' },
	busy: { health: 'busy', label: 'Busy', tone: 'info' },
	healthy: { health: 'healthy', label: 'Healthy', tone: 'ok' }
};

export function backupJobHealthMeta(health: BackupJobHealth): BackupJobHealthMeta {
	return JOB_HEALTH_BY_KEY[health];
}

export function parseBackupJobHealth(value: unknown): BackupJobHealth | null {
	if (typeof value !== 'string') return null;
	if (value in JOB_HEALTH_BY_KEY) {
		return value as BackupJobHealth;
	}
	return null;
}

export function backupOutcomeLabel(outcome: BackupOutcome): string {
	switch (outcome) {
		case 'success':
			return 'Success';
		case 'warning':
			return 'Warning';
		case 'error':
			return 'Error';
		case 'failed':
			return 'Failed';
		case 'interrupted':
			return 'Interrupted';
		case 'never':
			return 'Never ran';
		case 'unknown':
			return 'Unknown';
	}
}

export function parseBackupOutcome(value: unknown): BackupOutcome | null {
	switch (value) {
		case 'success':
		case 'warning':
		case 'error':
		case 'failed':
		case 'interrupted':
		case 'never':
		case 'unknown':
			return value;
		default:
			return null;
	}
}

/**
 * Formats a Duplicati installation place without ever exposing Windows usernames (`Q-218`, `BK-2`).
 */
export function backupPlaceLabel(place: BackupPlace): string {
	switch (place) {
		case 'program_data':
			return 'Machine (ProgramData)';
		case 'system_profile':
			return 'Machine (System profile)';
		case 'user_local':
			return 'A user (Local)';
		case 'user_roaming':
			return 'A user (Roaming)';
	}
}

export function parseBackupPlace(value: unknown): BackupPlace | null {
	switch (value) {
		case 'program_data':
		case 'system_profile':
		case 'user_local':
		case 'user_roaming':
			return value;
		default:
			return null;
	}
}

export function backupScopeLabel(scope: BackupScopeLabel): string {
	return scope === 'machine' ? 'Machine' : 'A user';
}

export function formatBackupPlaces(places: readonly BackupPlace[]): string {
	if (places.length === 0) return 'No source reported';
	return places.map((place) => backupPlaceLabel(place)).join(', ');
}

/**
 * Fixed human-readable labels for the 11 closed `BackupErrorCategory` values (`BK-13`, `Q-247`).
 * No free-form error text ever crosses the wire or reaches the console.
 */
export function backupErrorCategoryLabel(category: BackupErrorCategory): string {
	switch (category) {
		case 'encryption':
			return 'Encryption or passphrase';
		case 'storage_space':
			return 'Storage space full';
		case 'authentication':
			return 'Authentication';
		case 'locked_or_busy':
			return 'Locked or busy';
		case 'remote_missing_or_corrupt':
			return 'Remote files missing or corrupt';
		case 'local_database':
			return 'Local database';
		case 'cancelled_or_timeout':
			return 'Cancelled or timed out';
		case 'network':
			return 'Network';
		case 'source_or_permission':
			return 'Source or permission';
		case 'configuration':
			return 'Configuration';
		case 'other':
			return 'Other';
	}
}

export function parseBackupErrorCategory(value: unknown): BackupErrorCategory | null {
	switch (value) {
		case 'encryption':
		case 'storage_space':
		case 'authentication':
		case 'locked_or_busy':
		case 'remote_missing_or_corrupt':
		case 'local_database':
		case 'cancelled_or_timeout':
		case 'network':
		case 'source_or_permission':
		case 'configuration':
		case 'other':
			return value;
		default:
			return null;
	}
}

/**
 * Human-readable explanations for all 13 `BackupUnknown` reasons (`BK-15`, `BK-18` item 11).
 */
export function backupUnknownReasonLabel(reason: BackupUnknown): string {
	switch (reason) {
		case 'access_denied':
			return 'Access denied';
		case 'untrusted_place':
			return 'Untrusted folder owner';
		case 'busy':
			return 'Database busy';
		case 'damaged':
			return 'Database damaged';
		case 'too_large':
			return 'Database exceeds size limit';
		case 'unsupported_version':
			return 'Unsupported Duplicati database version';
		case 'unavailable':
			return 'Unavailable';
		case 'result_missing':
			return 'Last run result missing';
		case 'not_finished':
			return 'Run not finished';
		case 'elsewhere':
			return 'Job database in another folder';
		case 'shared':
			return 'Job database shared with another job';
		case 'not_understood':
			return 'Result format not understood (inspect Duplicati on PC)';
		case 'time_in_future':
			return 'Timestamp in the future (check PC clock and job errors)';
	}
}

export function parseBackupUnknown(value: unknown): BackupUnknown | null {
	switch (value) {
		case 'access_denied':
		case 'untrusted_place':
		case 'busy':
		case 'damaged':
		case 'too_large':
		case 'unsupported_version':
		case 'unavailable':
		case 'result_missing':
		case 'not_finished':
		case 'elsewhere':
		case 'shared':
		case 'not_understood':
		case 'time_in_future':
			return value;
		default:
			return null;
	}
}

/**
 * Explicit recovery verification badge (`BK-18` item 12, `BK-28`).
 * Untested recovery is never green.
 */
export function backupRecoveryBadge(status: BackupRecoveryStatus): {
	label: string;
	tone: BadgeTone;
} {
	if (status === 'verified') {
		return { label: 'Recovery: Verified', tone: 'ok' };
	}
	return { label: 'Recovery: Untested', tone: 'warn' };
}

export function parseBackupRecoveryStatus(value: unknown): BackupRecoveryStatus | null {
	if (value === 'untested' || value === 'verified') return value;
	return null;
}

export const BACKUP_MONITOR_MODES: readonly {
	mode: BackupMonitorMode;
	label: string;
	description: string;
}[] = [
	{
		mode: 'detected',
		label: 'Detected',
		description:
			'Alert on PCs where Duplicati is installed, its program folder is present, or a report was previously seen. Avoids false alarms on PCs without Duplicati.'
	},
	{
		mode: 'required',
		label: 'Required',
		description:
			'Monitor every active PC in the tenant and alert if no backup report arrives past the enrolment grace window or if Duplicati is missing.'
	},
	{
		mode: 'off',
		label: 'Off',
		description:
			'Disable backup status alerts for this tenant and close any open backup status alerts.'
	}
];

export function backupMonitorModeLabel(mode: BackupMonitorMode): string {
	switch (mode) {
		case 'detected':
			return 'Detected';
		case 'required':
			return 'Required';
		case 'off':
			return 'Off';
	}
}

/** Formats an age duration in milliseconds into concise plain-English tabular units. */
export function formatBackupAgeMs(ms: number | null | undefined): string {
	if (ms === null || ms === undefined || !Number.isFinite(ms) || ms < 0) return '—';
	const totalMinutes = Math.floor(ms / 60_000);
	if (totalMinutes < 1) return '< 1 min';
	if (totalMinutes < 60) return `${totalMinutes} min`;
	const totalHours = Math.floor(totalMinutes / 60);
	const remMinutes = totalMinutes % 60;
	if (totalHours < 48) {
		return remMinutes > 0 ? `${totalHours}h ${remMinutes}m` : `${totalHours} h`;
	}
	const days = Math.floor(totalHours / 24);
	const remHours = totalHours % 24;
	return remHours > 0 ? `${days}d ${remHours}h` : `${days} d`;
}

export type BackupSettingsDraft = {
	mode: string;
	overdue_after_hours: string | number | null | undefined;
	report_stale_after_hours: string | number | null | undefined;
	transient_after_hours: string | number | null | undefined;
	no_report_grace_hours: string | number | null | undefined;
};

export type BackupSettingsValidation =
	| { ok: true; value: UpdateBackupMonitorSettingsRequest }
	| { ok: false; errors: Partial<Record<keyof BackupSettingsDraft, string>> };

function parseBoundedHours(
	raw: string | number | null | undefined,
	min: number,
	max: number,
	label: string
): { ok: true; value: number } | { ok: false; error: string } {
	const trimmed = String(raw ?? '').trim();
	if (!/^\d+$/.test(trimmed)) {
		return { ok: false, error: `${label} must be a whole number between ${min} and ${max} hours.` };
	}
	const num = Number(trimmed);
	if (!Number.isSafeInteger(num) || num < min || num > max) {
		return { ok: false, error: `${label} must be between ${min} and ${max} hours.` };
	}
	return { ok: true, value: num };
}

/**
 * Validates tenant backup monitor settings against exact `MT-304` / `BK-19` bounds before sending
 * `PUT /api/v1/tenants/{tenant_id}/backups/settings`.
 */
export function validateBackupMonitorSettings(
	draft: BackupSettingsDraft
): BackupSettingsValidation {
	const errors: Partial<Record<keyof BackupSettingsDraft, string>> = {};

	const mode: BackupMonitorMode | null =
		draft.mode === 'off' || draft.mode === 'detected' || draft.mode === 'required'
			? draft.mode
			: null;
	if (mode === null) {
		errors.mode = 'Choose Detected, Required, or Off.';
	}

	const overdue = parseBoundedHours(
		draft.overdue_after_hours,
		BACKUP_OVERDUE_HOURS_MIN,
		BACKUP_OVERDUE_HOURS_MAX,
		'Overdue threshold'
	);
	if (!overdue.ok) errors.overdue_after_hours = overdue.error;

	const stale = parseBoundedHours(
		draft.report_stale_after_hours,
		BACKUP_STALE_HOURS_MIN,
		BACKUP_STALE_HOURS_MAX,
		'Stale report threshold'
	);
	if (!stale.ok) errors.report_stale_after_hours = stale.error;

	const transient = parseBoundedHours(
		draft.transient_after_hours,
		BACKUP_TRANSIENT_HOURS_MIN,
		BACKUP_TRANSIENT_HOURS_MAX,
		'Sustained in-progress / busy threshold'
	);
	if (!transient.ok) errors.transient_after_hours = transient.error;

	const grace = parseBoundedHours(
		draft.no_report_grace_hours,
		BACKUP_GRACE_HOURS_MIN,
		BACKUP_GRACE_HOURS_MAX,
		'No-report grace period'
	);
	if (!grace.ok) errors.no_report_grace_hours = grace.error;

	if (mode === null || !overdue.ok || !stale.ok || !transient.ok || !grace.ok) {
		return { ok: false, errors };
	}

	return {
		ok: true,
		value: {
			mode,
			overdue_after_hours: overdue.value,
			report_stale_after_hours: stale.value,
			transient_after_hours: transient.value,
			no_report_grace_hours: grace.value
		}
	};
}

export type BackupAlertFailingJob = {
	place: BackupPlace | null;
	sourceId: string;
	jobId: number;
	status: BackupJobHealth | null;
	outcome: BackupOutcome | null;
	isOverdue: boolean;
	reason: BackupUnknown | null;
	errorCategory: BackupErrorCategory | null;
	lastCompletedAgeMs: number | null;
};

export type BackupAlertUnreadableInst = {
	place: BackupPlace | null;
	sourceId: string;
	reason: BackupUnknown | null;
};

export type BackupAlertMissingJob = {
	place: BackupPlace | null;
	sourceId: string;
	jobId: number;
	lastSeenMs: number | null;
	lastHealth: BackupJobHealth | null;
};

export type BackupAlertDetailView = {
	deviceStatus: BackupDeviceHealth | null;
	recoveryStatus: BackupRecoveryStatus;
	reportStale: boolean;
	coverageIncomplete: boolean;
	programPresent: boolean;
	overdueAfterHours: number | null;
	reportReceivedMs: number | null;
	reportAgeMs: number | null;
	failingJobs: BackupAlertFailingJob[];
	unreadableInstallations: BackupAlertUnreadableInst[];
	missingJobs: BackupAlertMissingJob[];
};

/**
 * Safely parses structured `backup_status` alert `detail` JSON into typed fields for `/alerts`
 * (`AL-47.6`, `BK-27`, `BK-28`). Zero free-form text or usernames are accepted or displayed.
 */
export function parseBackupAlertDetail(
	detail: Record<string, unknown> | null | undefined
): BackupAlertDetailView | null {
	if (!detail || typeof detail !== 'object') return null;

	const deviceStatus = parseBackupDeviceHealth(detail.device_status);
	const recoveryStatus = parseBackupRecoveryStatus(detail.recovery_status) ?? 'untested';
	const reportStale = detail.report_stale === true;
	const coverageIncomplete = detail.coverage_incomplete === true;
	const programPresent = detail.program_present === true;
	const overdueAfterHours =
		typeof detail.overdue_after_hours === 'number' && Number.isFinite(detail.overdue_after_hours)
			? detail.overdue_after_hours
			: null;
	const reportReceivedMs =
		typeof detail.report_received_ms === 'number' && Number.isFinite(detail.report_received_ms)
			? detail.report_received_ms
			: null;
	const reportAgeMs =
		typeof detail.report_age_ms === 'number' && Number.isFinite(detail.report_age_ms)
			? detail.report_age_ms
			: null;

	const failingJobs: BackupAlertFailingJob[] = [];
	if (Array.isArray(detail.failing_jobs)) {
		for (const raw of detail.failing_jobs) {
			if (!raw || typeof raw !== 'object') continue;
			const rec = raw as Record<string, unknown>;
			if (typeof rec.job_id !== 'number' || !Number.isFinite(rec.job_id)) continue;
			failingJobs.push({
				place: parseBackupPlace(rec.place),
				sourceId: typeof rec.source_id === 'string' ? rec.source_id : '',
				jobId: rec.job_id,
				status: parseBackupJobHealth(rec.status),
				outcome: parseBackupOutcome(rec.outcome),
				isOverdue: rec.is_overdue === true,
				reason: parseBackupUnknown(rec.reason),
				errorCategory: parseBackupErrorCategory(rec.error_category),
				lastCompletedAgeMs:
					typeof rec.last_completed_age_ms === 'number' &&
					Number.isFinite(rec.last_completed_age_ms)
						? rec.last_completed_age_ms
						: null
			});
		}
	}

	const unreadableInstallations: BackupAlertUnreadableInst[] = [];
	if (Array.isArray(detail.unreadable_installations)) {
		for (const raw of detail.unreadable_installations) {
			if (!raw || typeof raw !== 'object') continue;
			const rec = raw as Record<string, unknown>;
			unreadableInstallations.push({
				place: parseBackupPlace(rec.place),
				sourceId: typeof rec.source_id === 'string' ? rec.source_id : '',
				reason: parseBackupUnknown(rec.reason)
			});
		}
	}

	const missingJobs: BackupAlertMissingJob[] = [];
	if (Array.isArray(detail.missing_jobs)) {
		for (const raw of detail.missing_jobs) {
			if (!raw || typeof raw !== 'object') continue;
			const rec = raw as Record<string, unknown>;
			if (typeof rec.job_id !== 'number' || !Number.isFinite(rec.job_id)) continue;
			missingJobs.push({
				place: parseBackupPlace(rec.place),
				sourceId: typeof rec.source_id === 'string' ? rec.source_id : '',
				jobId: rec.job_id,
				lastSeenMs:
					typeof rec.last_seen_ms === 'number' && Number.isFinite(rec.last_seen_ms)
						? rec.last_seen_ms
						: null,
				lastHealth: parseBackupJobHealth(rec.last_health)
			});
		}
	}

	if (
		deviceStatus === null &&
		failingJobs.length === 0 &&
		unreadableInstallations.length === 0 &&
		missingJobs.length === 0 &&
		reportReceivedMs === null
	) {
		return null;
	}

	return {
		deviceStatus,
		recoveryStatus,
		reportStale,
		coverageIncomplete,
		programPresent,
		overdueAfterHours,
		reportReceivedMs,
		reportAgeMs,
		failingJobs,
		unreadableInstallations,
		missingJobs
	};
}
