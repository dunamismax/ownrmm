import type {
	HeldReason,
	OutcomeOperation,
	OutcomeState,
	PatchComplianceDeviceRow,
	PatchControlState,
	PatchDeviceState,
	PatchEvidenceLifecycleState,
	PatchExceptionSource,
	PatchLatencyBucket,
	PatchLatencyBySeverity,
	PatchLatencyCounts,
	PatchLatencyOutsideReason,
	PatchLatencyTargetsResponse,
	PatchRestartPolicy,
	PatchServicingCounts,
	PatchServicingInfo,
	PatchServicingStatus,
	PatchStateCounts,
	PatchStoredEvidenceKind,
	PatchUnknownServicingReason,
	PendingRebootCause,
	PendingRebootReason,
	RestartProblem,
	RestartState,
	UpdateManager
} from '#lib/api/types.ts';
import { formatUtcDate, type BadgeTone } from './format.ts';
import { incompleteText } from './updates.ts';

/**
 * Pure formatting, labelling, and validation helpers for the patch compliance dashboard,
 * fleet pending-reboots view, and per-device rolling-year patch history (`WU-21`, `WU-70`,
 * `WU-75`, `WU-100` to `WU-112`, `WU-157`, `MT-290` to `MT-296`, `Q-50`, `Q-125`).
 *
 * Every string shown to the operator uses plain English and never leaks internal rule IDs.
 * Endpoint-supplied text (titles, hostnames, reasons) is always rendered as plain text.
 */

export type PatchDeviceStateMeta = {
	state: PatchDeviceState;
	label: string;
	shortDescription: string;
	tone: BadgeTone;
	countKey: Exclude<keyof PatchStateCounts, 'total_devices'>;
};

/**
 * All eight `WU-104` device states in exact precedence order.
 * Only `current` carries the green `ok` tone; `out_of_servicing` is never green.
 */
export const PATCH_DEVICE_STATES: readonly PatchDeviceStateMeta[] = [
	{
		state: 'out_of_servicing',
		label: 'Out of servicing',
		shortDescription: 'Past end of applicable Microsoft servicing without verified commercial ESU.',
		tone: 'critical',
		countKey: 'out_of_servicing'
	},
	{
		state: 'never_scanned',
		label: 'Never scanned',
		shortDescription: 'No update scan snapshot has been received from this PC yet.',
		tone: 'neutral',
		countKey: 'never_scanned'
	},
	{
		state: 'stale',
		label: 'Stale',
		shortDescription: 'Latest scan snapshot is older than the freshness threshold.',
		tone: 'warn',
		countKey: 'stale'
	},
	{
		state: 'unverified',
		label: 'Unverified',
		shortDescription:
			'Incomplete scan, unknown servicing, external source or manager, unknown date, or unsettled outcome.',
		tone: 'warn',
		countKey: 'unverified'
	},
	{
		state: 'behind',
		label: 'Behind',
		shortDescription: 'One or more in-scope updates are missing past their latency target.',
		tone: 'critical',
		countKey: 'behind'
	},
	{
		state: 'restart_pending',
		label: 'Restart pending',
		shortDescription: 'An installed update or Windows itself is waiting for a restart.',
		tone: 'warn',
		countKey: 'restart_pending'
	},
	{
		state: 'waiting',
		label: 'Waiting',
		shortDescription: 'In-scope updates are missing and still inside their latency target.',
		tone: 'info',
		countKey: 'waiting'
	},
	{
		state: 'current',
		label: 'Current',
		shortDescription: 'Verified complete Microsoft scan with no in-scope updates missing.',
		tone: 'ok',
		countKey: 'current'
	}
];

const PATCH_STATE_BY_KEY: Record<PatchDeviceState, PatchDeviceStateMeta> = {
	out_of_servicing: PATCH_DEVICE_STATES[0]!,
	never_scanned: PATCH_DEVICE_STATES[1]!,
	stale: PATCH_DEVICE_STATES[2]!,
	unverified: PATCH_DEVICE_STATES[3]!,
	behind: PATCH_DEVICE_STATES[4]!,
	restart_pending: PATCH_DEVICE_STATES[5]!,
	waiting: PATCH_DEVICE_STATES[6]!,
	current: PATCH_DEVICE_STATES[7]!
};

export function patchDeviceStateMeta(state: PatchDeviceState): PatchDeviceStateMeta {
	return PATCH_STATE_BY_KEY[state];
}

export function patchStateCount(counts: PatchStateCounts, state: PatchDeviceState): number {
	return counts[PATCH_STATE_BY_KEY[state].countKey];
}

/**
 * Exact `WU-104` explanation for a WSUS / externally managed PC with nothing offered.
 * Such a PC is never shown as green `current`.
 */
export const WSUS_NOTHING_MISSING_NOTE = 'Nothing missing that its server offers';

export function wsusUnverifiedNote(
	row: Pick<PatchComplianceDeviceRow, 'state' | 'missing_count' | 'source' | 'manager'>
): string | null {
	if (row.state !== 'unverified' || row.missing_count > 0) return null;
	const externalSource =
		row.source === 'wsus' || row.source === 'other' || row.source === 'unknown';
	const externalManager = row.manager === 'elsewhere' || row.manager === 'unknown';
	if (externalSource || externalManager) {
		return WSUS_NOTHING_MISSING_NOTE;
	}
	return null;
}

/** Plain-English reasons explaining why a device is `unverified`. */
export function unverifiedDetailNotes(row: PatchComplianceDeviceRow): string[] {
	if (row.state !== 'unverified') return [];
	const notes: string[] = [];
	if (row.unreadable_report) {
		notes.push('The latest patch report could not be read.');
	}
	const wsusNote = wsusUnverifiedNote(row);
	if (wsusNote) {
		notes.push(wsusNote);
	}
	if (row.servicing.status === 'unknown_servicing') {
		notes.push(
			row.servicing.unknown_reason
				? `Servicing status unknown (${unknownServicingReasonLabel(row.servicing.unknown_reason)}).`
				: 'Servicing status is unknown.'
		);
	}
	for (const reason of row.snapshot_incomplete) {
		notes.push(`Incomplete scan: ${incompleteText(reason)}`);
	}
	if (row.restart_state === 'unknown') {
		notes.push('Pending restart status is unknown.');
	}
	return notes;
}

export type PatchServicingMeta = {
	status: PatchServicingStatus;
	label: string;
	shortDescription: string;
	tone: BadgeTone;
	countKey: keyof PatchServicingCounts;
};

/**
 * Four servicing and ESU buckets (`WU-101`, `WU-102`).
 * `esu_covered` uses `info` so ESU coverage is always shown distinctly beside `current`.
 * `out_of_servicing` uses `critical` and is never green.
 */
export const PATCH_SERVICING_STATUSES: readonly PatchServicingMeta[] = [
	{
		status: 'serviced',
		label: 'Serviced',
		shortDescription: 'Within standard Microsoft servicing lifecycle.',
		tone: 'ok',
		countKey: 'serviced'
	},
	{
		status: 'esu_covered',
		label: 'ESU-covered',
		shortDescription: 'Windows 10 22H2 with verified commercial ESU licence for the current year.',
		tone: 'info',
		countKey: 'esu_covered'
	},
	{
		status: 'out_of_servicing',
		label: 'Out of servicing',
		shortDescription: 'Past end of standard Microsoft servicing without verified commercial ESU.',
		tone: 'critical',
		countKey: 'out_of_servicing'
	},
	{
		status: 'unknown_servicing',
		label: 'Unknown servicing',
		shortDescription: 'OS release, edition, or build could not be matched to a lifecycle entry.',
		tone: 'neutral',
		countKey: 'unknown_servicing'
	}
];

const SERVICING_BY_KEY: Record<PatchServicingStatus, PatchServicingMeta> = {
	serviced: PATCH_SERVICING_STATUSES[0]!,
	esu_covered: PATCH_SERVICING_STATUSES[1]!,
	out_of_servicing: PATCH_SERVICING_STATUSES[2]!,
	unknown_servicing: PATCH_SERVICING_STATUSES[3]!
};

export function patchServicingMeta(status: PatchServicingStatus): PatchServicingMeta {
	return SERVICING_BY_KEY[status];
}

export function patchServicingCount(
	counts: PatchServicingCounts,
	status: PatchServicingStatus
): number {
	return counts[SERVICING_BY_KEY[status].countKey];
}

/** Commercial-vs-consumer ESU caveat required beside ESU / out-of-servicing labels (`WU-102`). */
export const COMMERCIAL_ESU_CAVEAT =
	'Commercial ESU licences only: a Windows 10 PC covered by consumer or cloud enrolment reads as out of servicing, and an empty scan cannot establish ESU coverage.';

/**
 * Plain-English ESU licence status detail for Windows 10 22H2 devices that are `out_of_servicing`
 * during the commercial ESU window (`WU-102`), distinguishing unknown vs absent vs non-current ESU.
 */
export function esuCoverageDetail(servicing: PatchServicingInfo): string | null {
	if (servicing.status !== 'out_of_servicing' || !servicing.consumer_esu_caveat) {
		return null;
	}
	switch (servicing.esu_observed_status) {
		case 'unknown':
		case null:
			return 'ESU coverage unknown (an empty scan cannot establish coverage).';
		case 'absent':
			return 'No active commercial ESU licence reported.';
		case 'expired':
			return 'Reported commercial ESU licence has expired.';
		case 'activated':
			return servicing.esu_observed_year !== null && servicing.esu_current_program_year !== null
				? `Commercial ESU Year ${servicing.esu_observed_year} does not cover current Year ${servicing.esu_current_program_year}.`
				: 'Reported commercial ESU licence does not cover the current ESU year.';
		case 'not_applicable':
			return 'Edition is not eligible for commercial ESU.';
	}
}

export function unknownServicingReasonLabel(reason: PatchUnknownServicingReason): string {
	switch (reason) {
		case 'non_windows':
			return 'Non-Windows OS';
		case 'unknown_edition':
			return 'Unknown Windows edition';
		case 'unknown_build':
			return 'Unknown OS build';
		case 'contradictory_metadata':
			return 'Contradictory OS version metadata';
		case 'unmatched_release':
			return 'Release not in lifecycle table';
	}
}

export function formatServicingRelease(servicing: PatchServicingInfo): string {
	const parts: string[] = [];
	if (servicing.product) {
		parts.push(
			servicing.product
				.replace('windows_10', 'Windows 10')
				.replace('windows_11', 'Windows 11')
				.replace('windows_server', 'Windows Server')
		);
	}
	if (servicing.version) parts.push(servicing.version);
	if (servicing.edition_group) {
		const edition =
			servicing.edition_group === 'iot_ltsc'
				? 'IoT LTSC'
				: servicing.edition_group === 'ltsc'
					? 'LTSC'
					: servicing.edition_group.charAt(0).toUpperCase() + servicing.edition_group.slice(1);
		parts.push(edition);
	}
	if (servicing.build) parts.push(`build ${servicing.build}`);
	return parts.length > 0 ? parts.join(' · ') : 'Release unknown';
}

// ---------------------------------------------------------------- Latency & targets (`WU-105`–`WU-107`)

export type LatencySeverityRowKey = keyof PatchLatencyBySeverity;

export const LATENCY_SEVERITY_ROWS: readonly {
	key: LatencySeverityRowKey;
	label: string;
	targetKey: keyof PatchLatencyTargetsResponse | null;
	note?: string;
}[] = [
	{ key: 'overall', label: 'Overall', targetKey: null },
	{ key: 'critical', label: 'Critical', targetKey: 'critical_days' },
	{ key: 'important', label: 'Important', targetKey: 'important_days' },
	{ key: 'moderate', label: 'Moderate', targetKey: 'moderate_days' },
	{ key: 'low', label: 'Low', targetKey: 'low_days' },
	{
		key: 'not_rated',
		label: 'Not rated',
		targetKey: 'not_rated_days',
		note: 'Unrated security and critical updates use the Critical target while staying labelled Not rated.'
	}
];

/**
 * Formats 12-month latency share from exact basis points (`0..=10_000`), or `"No data"` when
 * `share_basis_points` is `null` (`met + missed == 0`). Never displays `"100%"` without data (`WU-106`).
 */
export function formatLatencyShare(counts: Pick<PatchLatencyCounts, 'share_basis_points'>): string {
	const bp = counts.share_basis_points;
	if (bp === null || bp === undefined) return 'No data';
	const clamped = Math.max(0, Math.min(10_000, Math.trunc(bp)));
	const pct = clamped / 100;
	if (clamped % 100 === 0) return `${pct.toFixed(0)}%`;
	if (clamped % 10 === 0) return `${pct.toFixed(1)}%`;
	return `${pct.toFixed(2)}%`;
}

export function latencyShareTone(
	counts: Pick<PatchLatencyCounts, 'share_basis_points' | 'missed'>
): BadgeTone {
	if (counts.share_basis_points === null) return 'neutral';
	if (counts.missed === 0) return 'ok';
	if (counts.share_basis_points >= 8_000) return 'warn';
	return 'critical';
}

export function formatLatencyDays(days: number | null): string {
	if (days === null || days === undefined) return '—';
	return days === 1 ? '1 day' : `${days.toLocaleString()} days`;
}

export function formatTargetDays(days: number | null): string {
	if (days === null || days === undefined) return 'No target';
	return days === 1 ? '1 day' : `${days.toLocaleString()} days`;
}

export function formatExceptionSummary(
	counts: Pick<PatchLatencyCounts, 'missed' | 'missed_with_exception'>
): string {
	if (counts.missed === 0) return '—';
	return `${counts.missed_with_exception.toLocaleString()} of ${counts.missed.toLocaleString()} missed`;
}

/** Validates a tenant latency target input (`""` -> `null`, else integer `1..=365`, `MT-290`). */
export function parseTargetDaysInput(
	raw: string
): { ok: true; value: number | null } | { ok: false; error: string } {
	const trimmed = raw.trim();
	if (trimmed === '') return { ok: true, value: null };
	if (!/^\d+$/.test(trimmed)) {
		return { ok: false, error: 'Enter a whole number of days from 1 to 365, or leave blank.' };
	}
	const n = Number(trimmed);
	if (!Number.isSafeInteger(n) || n < 1 || n > 365) {
		return { ok: false, error: 'Target must be between 1 and 365 days, or left blank.' };
	}
	return { ok: true, value: n };
}

export function latencyBucketMeta(bucket: PatchLatencyBucket): { label: string; tone: BadgeTone } {
	switch (bucket) {
		case 'met':
			return { label: 'Met target', tone: 'ok' };
		case 'missed':
			return { label: 'Missed target', tone: 'critical' };
		case 'not_due':
			return { label: 'Not due yet', tone: 'info' };
		case 'outside':
			return { label: 'Outside targets', tone: 'neutral' };
	}
}

export function outsideReasonLabel(reason: PatchLatencyOutsideReason): string {
	switch (reason) {
		case 'out_of_scope':
			return 'Out of compliance scope';
		case 'no_release_date':
			return 'Unknown release date (kept outside targets and visible)';
		case 'outside_rolling_window':
			return 'Released more than 12 months ago';
		case 'no_target':
			return 'No latency target configured for this severity';
		case 'released_before_enrollment':
			return 'Released before this PC enrolled';
		case 'closed_before_target':
			return 'Closed before its target deadline';
		case 'superseded_without_verified_time':
			return 'Superseded without a verified install timestamp';
	}
}

export function evidenceLifecycleMeta(state: PatchEvidenceLifecycleState): {
	label: string;
	tone: BadgeTone;
} {
	switch (state) {
		case 'missing':
			return { label: 'Missing', tone: 'critical' };
		case 'verified':
			return { label: 'Verified', tone: 'ok' };
		case 'superseded':
			return { label: 'Superseded', tone: 'info' };
		case 'no_longer_offered':
			return { label: 'No longer offered', tone: 'warn' };
		case 'closed_by_operator':
			return { label: 'Closed by operator', tone: 'neutral' };
		case 'out_of_scope':
			return { label: 'Out of scope', tone: 'neutral' };
	}
}

export function storedEvidenceText(
	kind: PatchStoredEvidenceKind | null,
	atMs: number | null
): string {
	if (kind === null || atMs === null) {
		return 'Unknown date (outside verified targets)';
	}
	const date = formatUtcDate(atMs);
	switch (kind) {
		case 'microsoft_dated':
			return `${date} (Microsoft release date)`;
		case 'published':
			return `${date} (published)`;
		case 'server_deployed':
			return `${date} (WSUS deployment date — not a Microsoft release date)`;
	}
}

export function exceptionSourceLabel(source: PatchExceptionSource): string {
	switch (source) {
		case 'exception':
			return 'Exception';
		case 'hold':
			return 'Hold';
		case 'decline':
			return 'Decline';
	}
}

export function outcomeOperationLabel(operation: OutcomeOperation): string {
	switch (operation) {
		case 'download':
			return 'Download';
		case 'install':
			return 'OwnRMM install';
		case 'observed':
			return 'Observed on PC';
	}
}

export function outcomeStateMeta(state: OutcomeState): { label: string; tone: BadgeTone } {
	switch (state) {
		case 'verified':
			return { label: 'Verified', tone: 'ok' };
		case 'downloaded':
			return { label: 'Downloaded', tone: 'info' };
		case 'restart_pending':
			return { label: 'Restart pending', tone: 'warn' };
		case 'installed_unverified':
			return { label: 'Installed (unverified)', tone: 'warn' };
		case 'superseded':
			return { label: 'Superseded', tone: 'info' };
		case 'failed':
			return { label: 'Failed', tone: 'critical' };
		case 'not_installed':
			return { label: 'Not installed', tone: 'warn' };
		case 'not_started':
			return { label: 'Not started', tone: 'neutral' };
		case 'unresolved':
			return { label: 'Unresolved', tone: 'warn' };
		case 'unknown':
			return { label: 'Unknown', tone: 'neutral' };
	}
}

// ---------------------------------------------------------------- Source, manager & restarts (`WU-75`, `WU-110`, `WU-157`)

export function updateManagerLabel(manager: UpdateManager | null): string {
	switch (manager) {
		case 'none':
			return 'None (OwnRMM may manage)';
		case 'source_only':
			return 'Source only (automatic install off)';
		case 'elsewhere':
			return 'Managed elsewhere (GPO / MDM / ConfigMgr)';
		case 'unknown':
			return 'Unknown manager';
		case null:
			return 'Not reported';
	}
}

export function patchControlLabel(
	control: PatchControlState | null,
	heldReason: HeldReason | null
): string {
	if (control === null) return 'Not reported';
	if (control === 'observe') return 'Observe only';
	if (control === 'enforce') return 'Enforce';
	switch (heldReason) {
		case 'managed_elsewhere':
			return 'Held (managed elsewhere)';
		case 'manager_unknown':
			return 'Held (update manager unknown)';
		case 'wua_stuck':
			return 'Held (Windows Update Agent stuck)';
		case 'wua_unavailable':
			return 'Held (Windows Update unavailable)';
		case null:
			return 'Held';
	}
}

export function restartPolicyLabel(policy: PatchRestartPolicy | null): string {
	switch (policy) {
		case 'suppress':
			return 'Suppress restarts';
		case 'notify':
			return 'Notify with snooze';
		case 'window_only':
			return 'Maintenance window only';
		case null:
			return 'No policy compiled';
	}
}

export function pendingRebootCauseLabel(cause: PendingRebootCause): string {
	switch (cause) {
		case 'ownrmm':
			return 'OwnRMM update install';
		case 'operator':
			return 'Operator restart request';
		case 'other':
			return 'Other software or Windows';
		case 'unknown':
			return 'Unknown cause';
	}
}

export function pendingRebootReasonLabel(reason: PendingRebootReason): string {
	switch (reason) {
		case 'cbs':
			return 'Component-Based Servicing';
		case 'windows_update':
			return 'Windows Update';
		case 'file_rename':
			return 'Pending file rename';
		case 'computer_rename':
			return 'Computer rename';
		case 'domain_join':
			return 'Domain join';
		case 'other':
			return 'Other pending reboot';
	}
}

export function restartStateMeta(state: RestartState): { label: string; tone: BadgeTone } {
	switch (state) {
		case 'none':
			return { label: 'None', tone: 'neutral' };
		case 'unknown':
			return { label: 'Unknown', tone: 'warn' };
		case 'pending':
			return { label: 'Pending', tone: 'warn' };
		case 'noticing':
			return { label: 'Showing notice', tone: 'info' };
		case 'snoozed':
			return { label: 'Snoozed', tone: 'info' };
		case 'restarting':
			return { label: 'Restarting', tone: 'warn' };
	}
}

export const RESTART_NOT_OBSERVED_GUIDANCE =
	'Windows accepted a restart request more than 10 minutes ago and has not restarted. Somebody has to restart this PC.';

export function restartProblemMeta(problem: RestartProblem): {
	label: string;
	tone: BadgeTone;
	guidance: string;
} {
	switch (problem) {
		case 'restart_not_observed':
			return {
				label: 'Restart not observed',
				tone: 'critical',
				guidance: RESTART_NOT_OBSERVED_GUIDANCE
			};
		case 'restart_refused':
			return {
				label: 'Restart refused',
				tone: 'critical',
				guidance:
					'Windows refused the shutdown call; OwnRMM will retry after backoff with a fresh notice.'
			};
		case 'still_required':
			return {
				label: 'Still required after restart',
				tone: 'warn',
				guidance:
					'Windows still asks for a restart after a reboot already happened; an operator needs to inspect and restart this PC.'
			};
		case 'session_away':
			return {
				label: 'Waiting for away user',
				tone: 'warn',
				guidance:
					'A signed-in user session is locked or disconnected and policy waits until nobody is away.'
			};
		case 'notice_failed':
			return {
				label: 'Notice failed',
				tone: 'warn',
				guidance:
					'The restart notice could not be shown or was closed; OwnRMM will retry after backoff.'
			};
	}
}
