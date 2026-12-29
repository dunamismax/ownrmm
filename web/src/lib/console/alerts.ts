import type {
	AlertActorKind,
	AlertEffectiveStatus,
	AlertEventInfo,
	AlertEventKind,
	AlertResolvedReason,
	AlertSeverity,
	AlertState,
	AlertSummary,
	SiteOfflineMemberInfo
} from '#lib/api/types.ts';
import { formatDateTime, formatKib, shortId, type BadgeTone } from './format.ts';
import {
	backupDeviceHealthMeta,
	backupErrorCategoryLabel,
	backupJobHealthMeta,
	backupPlaceLabel,
	backupRecoveryBadge,
	backupUnknownReasonLabel,
	parseBackupDeviceHealth,
	parseBackupErrorCategory,
	parseBackupJobHealth,
	parseBackupPlace,
	parseBackupRecoveryStatus,
	parseBackupUnknown
} from './backups.ts';
import {
	evidenceSourceLabel,
	parseRustDeskObservationStatus,
	parseRustDeskVerdictCode,
	rustDeskStatusBadge,
	rustDeskVerdictBadge
} from './remote-access.ts';

/** Maximum UTF-8 byte length of an operator acknowledgement note (AL-9, MT-130). */
export const ACK_NOTE_MAX_BYTES = 512;

export type AlertStatusMeta = {
	status: AlertEffectiveStatus;
	label: string;
	shortDescription: string;
	tone: BadgeTone;
};

export const ALERT_EFFECTIVE_STATUSES: readonly AlertStatusMeta[] = [
	{
		status: 'open',
		label: 'Open',
		shortDescription: 'Active incidents awaiting operator acknowledgement.',
		tone: 'critical'
	},
	{
		status: 'acknowledged',
		label: 'Acknowledged',
		shortDescription: 'Active incidents acknowledged by an operator.',
		tone: 'info'
	},
	{
		status: 'suppressed',
		label: 'Suppressed',
		shortDescription: 'Active flapping incidents with outbound notifications suppressed.',
		tone: 'warn'
	},
	{
		status: 'resolved',
		label: 'Resolved',
		shortDescription: 'Recovered or closed incidents with append-only history.',
		tone: 'ok'
	}
];

const STATUS_META_BY_KEY: Record<AlertEffectiveStatus, AlertStatusMeta> = {
	open: ALERT_EFFECTIVE_STATUSES[0]!,
	acknowledged: ALERT_EFFECTIVE_STATUSES[1]!,
	suppressed: ALERT_EFFECTIVE_STATUSES[2]!,
	resolved: ALERT_EFFECTIVE_STATUSES[3]!
};

export function alertEffectiveStatusMeta(status: AlertEffectiveStatus): AlertStatusMeta {
	return STATUS_META_BY_KEY[status];
}

export function alertStateLabel(state: AlertState): string {
	switch (state) {
		case 'open':
			return 'Open';
		case 'acknowledged':
			return 'Acknowledged';
		case 'resolved':
			return 'Resolved';
	}
}

export type AlertSeverityMeta = {
	severity: AlertSeverity;
	label: string;
	tone: BadgeTone;
};

export const ALERT_SEVERITIES: readonly AlertSeverityMeta[] = [
	{ severity: 'critical', label: 'Critical', tone: 'critical' },
	{ severity: 'high', label: 'High', tone: 'critical' },
	{ severity: 'warning', label: 'Warning', tone: 'warn' },
	{ severity: 'info', label: 'Info', tone: 'info' }
];

const SEVERITY_META_BY_KEY: Record<AlertSeverity, AlertSeverityMeta> = {
	critical: ALERT_SEVERITIES[0]!,
	high: ALERT_SEVERITIES[1]!,
	warning: ALERT_SEVERITIES[2]!,
	info: ALERT_SEVERITIES[3]!
};

export function alertSeverityMeta(severity: AlertSeverity): AlertSeverityMeta {
	return SEVERITY_META_BY_KEY[severity];
}

export type AlertKindOption = {
	kind: string;
	label: string;
};

/** Built-in monitor kinds, direct kinds, agent removal, unapproved remote access, backup status and stopped rules. */
export const ALERT_KINDS: readonly AlertKindOption[] = [
	{ kind: 'backup_status', label: 'Backup status' },
	{ kind: 'agent_removed', label: 'Agent removed' },
	{ kind: 'unapproved_remote_access', label: 'Unapproved remote access' },
	{ kind: 'rule_stopped', label: 'Automation rule stopped' },
	{ kind: 'device_offline', label: 'Device offline (site)' },
	{ kind: 'disk_space', label: 'Disk space' },
	{ kind: 'service_state', label: 'Service state' },
	{ kind: 'event_log_match', label: 'Event log match' },
	{ kind: 'unexpected_local_admin', label: 'Unexpected local admin' },
	{ kind: 'defender_signature_age', label: 'Defender signature age' },
	{ kind: 'defender_unauthorized_exclusion', label: 'Defender unauthorized exclusion' },
	{ kind: 'defender_managed_elsewhere', label: 'Defender managed elsewhere' },
	{ kind: 'defender_off', label: 'Defender off' },
	{ kind: 'defender_tamper_protection', label: 'Defender Tamper Protection' },
	{ kind: 'defender_server_undeclared', label: 'Defender server antivirus undeclared' },
	{ kind: 'pending_reboot', label: 'Pending reboot' },
	{ kind: 'secure_boot_2023_missing', label: 'Secure Boot 2023 missing' },
	{ kind: 'duplicate_identity', label: 'Duplicate device identity' },
	{ kind: 'policy_compile_limit', label: 'Policy compile limit' },
	{ kind: 'device_journal_full', label: 'Device journal full' },
	{ kind: 'job_secret_unreadable', label: 'Job secret unreadable' }
];

const KIND_LABELS = new Map<string, string>(
	ALERT_KINDS.map((entry): [string, string] => [entry.kind, entry.label])
);

export function alertKindLabel(kind: string): string {
	const known = KIND_LABELS.get(kind);
	if (known) return known;
	return kind
		.split(/[_.]+/)
		.filter((part) => part.length > 0)
		.map((part) => part.charAt(0).toUpperCase() + part.slice(1))
		.join(' ');
}

export type AlertEventKindMeta = {
	label: string;
	tone: BadgeTone;
};

export function alertEventKindMeta(kind: AlertEventKind): AlertEventKindMeta {
	switch (kind) {
		case 'opened':
			return { label: 'Opened', tone: 'critical' };
		case 'reopened':
			return { label: 'Reopened', tone: 'critical' };
		case 'acknowledged':
			return { label: 'Acknowledged', tone: 'info' };
		case 'flapping_suppressed':
			return { label: 'Flapping suppressed', tone: 'warn' };
		case 'flap_cleared':
			return { label: 'Flap cleared', tone: 'info' };
		case 'authority_changed':
			return { label: 'Authority changed', tone: 'warn' };
		case 'recovered':
			return { label: 'Recovered', tone: 'ok' };
		case 'resolved':
			return { label: 'Resolved', tone: 'ok' };
		case 'stale_marked':
			return { label: 'Observation stale', tone: 'warn' };
		case 'stale_cleared':
			return { label: 'Observation fresh', tone: 'ok' };
		case 'site_group_updated':
			return { label: 'Site group updated', tone: 'info' };
	}
}

export function alertResolvedReasonLabel(reason: AlertResolvedReason): string {
	switch (reason) {
		case 'recovered':
			return 'Condition recovered';
		case 'device_revoked':
			return 'Device revoked';
		case 'tenant_archived':
			return 'Tenant archived';
		case 'monitor_disabled':
			return 'Monitor disabled';
		case 'stale_quiet_window':
			return 'Quiet window elapsed';
	}
}

export function alertActorLabel(kind: AlertActorKind, actorId: string | null): string {
	const base =
		kind === 'system'
			? 'System'
			: kind === 'operator'
				? 'Operator'
				: kind === 'device'
					? 'Device'
					: 'Rule';
	if (!actorId) return base;
	return `${base} (${shortId(actorId)})`;
}

const utf8Encoder = new TextEncoder();

export type NoteValidationResult =
	| { valid: true; note: string | undefined; byteLength: number }
	| { valid: false; error: string; byteLength: number };

/**
 * Validates an optional operator acknowledgement note against AL-9 / MT-130:
 * - Empty or whitespace-only omits `note` (`undefined`, never `""`).
 * - Otherwise 1..=512 UTF-8 bytes with no NUL or disallowed control characters (`\t` and `\n` permitted).
 */
export function validateAcknowledgeNote(raw: string): NoteValidationResult {
	const normalized = raw.replace(/\r\n/g, '\n');
	if (normalized.trim() === '') {
		return { valid: true, note: undefined, byteLength: 0 };
	}
	const candidate = normalized.trim();
	const byteLength = utf8Encoder.encode(candidate).byteLength;
	if (byteLength > ACK_NOTE_MAX_BYTES) {
		return {
			valid: false,
			error: `Note must be at most ${ACK_NOTE_MAX_BYTES} UTF-8 bytes (currently ${byteLength}).`,
			byteLength
		};
	}
	for (const ch of candidate) {
		const code = ch.codePointAt(0) ?? 0;
		const isControl = (code >= 0x00 && code <= 0x1f) || (code >= 0x7f && code <= 0x9f);
		if (isControl && ch !== '\t' && ch !== '\n') {
			return {
				valid: false,
				error: 'Note must not contain NUL or control characters (tabs and newlines are allowed).',
				byteLength
			};
		}
	}
	return { valid: true, note: candidate, byteLength };
}

/**
 * Maps AL-9 409 conflict codes from `POST .../acknowledge` to operator-friendly recovery messages.
 */
export function acknowledgeConflictMessage(code: string): string | null {
	switch (code) {
		case 'alert_already_acknowledged':
			return 'This incident was already acknowledged. The incident details have been refreshed.';
		case 'alert_already_resolved':
			return 'This incident resolved before your acknowledgement arrived. The incident details have been refreshed.';
		case 'conflict':
			return 'This incident can no longer be acknowledged in its current state. The incident details have been refreshed.';
		default:
			return null;
	}
}

/**
 * Orders immutable incident events strictly by `seq` (oldest-first chronological by default).
 */
export function orderEventsChronologically(
	events: readonly AlertEventInfo[],
	order: 'oldest_first' | 'newest_first' = 'oldest_first'
): AlertEventInfo[] {
	return [...events].sort((a, b) => (order === 'oldest_first' ? a.seq - b.seq : b.seq - a.seq));
}

/**
 * Formats a composite `<0|1>:<offline_since_ms>:<device_id>` keyset cursor matching
 * `SiteOfflineMemberCursor::format` (AL-19) so pagination can continue seamlessly after inline members.
 */
export function siteOfflineMemberCursor(member: SiteOfflineMemberInfo): string {
	const activeFlag = member.recovered_ms === null ? 0 : 1;
	return `${activeFlag}:${member.offline_since_ms}:${member.device_id}`;
}

/**
 * Client-side substring filter over loaded incidents (AL-2: untrusted endpoint strings treated as
 * plain text and never placed in URLs or cursors).
 */
export function filterAlertsBySearch(
	alerts: readonly AlertSummary[],
	query: string
): AlertSummary[] {
	const needle = query.trim().toLowerCase();
	if (needle === '') return [...alerts];
	return alerts.filter((alert) => {
		const haystacks = [
			alert.title,
			alert.kind,
			alertKindLabel(alert.kind),
			alert.tenant_name,
			alert.site_name ?? '',
			alert.device_hostname ?? '',
			alert.id
		];
		return haystacks.some((field) => field.toLowerCase().includes(needle));
	});
}

export type FormattedDetailEntry = {
	key: string;
	label: string;
	value: string;
	monospace: boolean;
};

const DETAIL_LABELS: Record<string, string> = {
	observation: 'Observation',
	site_id: 'Site ID',
	offline_device_count: 'Offline devices',
	monitored_device_count: 'Monitored devices',
	first_offline_at_ms: 'First offline at',
	threshold_ms: 'Offline threshold',
	sample_device_ids: 'Sample device IDs',
	mount: 'Mount point',
	free_kib: 'Free space',
	total_kib: 'Total space',
	free_permille: 'Free ratio',
	service_name: 'Service name',
	total_unexpected_count: 'Unexpected accounts',
	exclusion_kind: 'Exclusion kind',
	total_count: 'Total count',
	owners_digest: 'Owners digest',
	undeclared_settings: 'Undeclared settings',
	server_primary_antivirus: 'Server primary antivirus',
	security_center_available: 'Windows Security Center available',
	windows_role: 'Windows role',
	action_required: 'Action required',
	source: 'Removal source',
	mechanism: 'Uninstall mechanism',
	actor_kind: 'Removed by (type)',
	actor_name: 'Removed by',
	actor_sid: 'Account SID',
	operator_id: 'Requesting operator ID',
	uninstall_request_id: 'Uninstall request ID',
	report_id: 'Report ID',
	reported_at_ms: 'Reported at',
	confirmed_at_ms: 'Confirmed at',
	time_source: 'Time source',
	catalog_version: 'Catalog version',
	evidence_sources: 'Evidence sources',
	tracked_sources: 'Tracked sources',
	unapproved_product_count: 'Unapproved products',
	products: 'Detected products',
	rustdesk_relay_verdict: 'RustDesk relay status',
	rustdesk_observation_status: 'RustDesk configuration status',
	reason: 'Reason',
	rule_id: 'Rule ID',
	rule_name: 'Rule',
	rule_revision: 'Rule revision',
	trigger: 'Trigger',
	author_operator_id: 'Runs as operator ID',
	created_by: 'Created by operator ID',
	occurrence_id: 'Occurrence ID',
	stopped_at_ms: 'Stopped at',
	device_id: 'Device ID',
	device_status: 'Backup status',
	recovery_status: 'Recovery verification',
	report_stale: 'Report stale',
	coverage_incomplete: 'Incomplete coverage',
	program_present: 'Duplicati program present',
	overdue_after_hours: 'Overdue threshold',
	report_received_ms: 'Last report received',
	report_age_ms: 'Report age',
	failing_jobs: 'Failing backup jobs',
	unreadable_installations: 'Unreadable installations',
	missing_jobs: 'Jobs missing from incomplete report'
};

/** Why the server stopped a rule. A reason this console does not know is shown as it came. */
const RULE_STOP_REASONS: ReadonlyMap<string, string> = new Map([
	['author_disabled', 'The operator it runs as is disabled'],
	['author_not_permitted', 'The operator it runs as may no longer run scripts here'],
	['version_not_approved', 'The script version is no longer approved for technicians'],
	['script_archived', 'The script is archived'],
	['loop_cutoff', 'It ran too often for one device'],
	['time_zone_unknown', 'Its time zone is no longer known'],
	['parameters_refused', 'Its parameters no longer fit the script'],
	['refused_by_server', 'The server refused the job']
]);

const MONOSPACE_KEYS = new Set([
	'site_id',
	'device_id',
	'sample_device_ids',
	'mount',
	'service_name',
	'owners_digest',
	'rule_key',
	'dedup_key',
	'event_id',
	'policy_sha256',
	'actor_sid',
	'operator_id',
	'uninstall_request_id',
	'report_id',
	'catalog_version',
	'rule_id',
	'author_operator_id',
	'created_by',
	'occurrence_id'
]);

export function formatDurationMs(ms: number): string {
	if (!Number.isFinite(ms) || ms < 0) return String(ms);
	if (ms < 1_000) return `${ms} ms`;
	const seconds = Math.floor(ms / 1_000);
	if (seconds < 60) return `${seconds} s`;
	const minutes = Math.floor(seconds / 60);
	const remSec = seconds % 60;
	if (minutes < 60) return remSec > 0 ? `${minutes}m ${remSec}s` : `${minutes} min`;
	const hours = Math.floor(minutes / 60);
	const remMin = minutes % 60;
	return remMin > 0 ? `${hours}h ${remMin}m` : `${hours} h`;
}

/**
 * Formats an arbitrary JSON value from `alert.detail` or `event.detail` strictly as plain text (AL-2).
 */
export function formatDetailValue(key: string, value: unknown): string {
	if (value === null || value === undefined) return '—';
	if (typeof value === 'boolean') return value ? 'Yes' : 'No';
	if (typeof value === 'number') {
		if (key.endsWith('_kib')) return formatKib(value);
		if (key.endsWith('_at_ms') || key === 'report_received_ms') return formatDateTime(value);
		if (key.endsWith('_ms')) return formatDurationMs(value);
		if (key === 'overdue_after_hours') return value === 1 ? '1 hour' : `${value} hours`;
		if (key === 'free_permille') return `${(value / 10).toFixed(1)}%`;
		return value.toLocaleString();
	}
	if (typeof value === 'string') {
		if (key === 'observation' && value === 'loss_of_connectivity') {
			return 'Loss of connectivity (observed)';
		}
		if (key === 'source') {
			if (value === 'local') return 'Local uninstall';
			if (value === 'remote_operator') return 'Remote operator';
		}
		if (key === 'mechanism') {
			if (value === 'cli') return 'Command line';
			if (value === 'script') return 'Uninstall script';
			if (value === 'msi') return 'Windows Installer (MSI)';
			if (value === 'service_command') return 'Remote service command';
			if (value === 'unknown') return 'Unknown';
		}
		if (key === 'actor_kind') {
			if (value === 'operator') return 'Operator';
			if (value === 'windows_account') return 'Windows account';
			if (value === 'unix_user') return 'Unix user';
			if (value === 'system') return 'System';
			if (value === 'unknown') return 'Unknown';
		}
		if (key === 'reason') {
			if (value === 'server_antivirus_undeclared') {
				return 'Primary antivirus is undeclared';
			}
			const reason = RULE_STOP_REASONS.get(value);
			if (reason) return reason;
		}
		if (key === 'server_primary_antivirus') {
			if (value === 'undeclared') return 'Undeclared';
			if (value === 'unknown') return 'Unknown';
		}
		if (key === 'windows_role') {
			if (value === 'server') return 'Windows Server';
			if (value === 'client') return 'Windows client';
		}
		if (key === 'time_source') {
			if (value === 'server_estimate') return 'Server-estimated time';
			if (value === 'device_wall_clock') return 'Device clock';
		}
		if (key === 'rustdesk_relay_verdict') {
			const verdict = parseRustDeskVerdictCode(value);
			if (verdict) return rustDeskVerdictBadge(verdict).label;
		}
		if (key === 'rustdesk_observation_status') {
			const status = parseRustDeskObservationStatus(value);
			if (status) return rustDeskStatusBadge(status).label;
		}
		if (key === 'device_status') {
			const status = parseBackupDeviceHealth(value);
			if (status) return backupDeviceHealthMeta(status).label;
		}
		if (key === 'recovery_status') {
			const status = parseBackupRecoveryStatus(value);
			if (status) return backupRecoveryBadge(status).label;
		}
		return value === '' ? '""' : value;
	}
	if (Array.isArray(value)) {
		if (value.length === 0) return 'None';
		if (key === 'failing_jobs') {
			return value
				.map((item) => {
					if (!item || typeof item !== 'object') return String(item);
					const rec = item as Record<string, unknown>;
					const place = parseBackupPlace(rec.place);
					const source = typeof rec.source_id === 'string' ? rec.source_id : '';
					const jobId = typeof rec.job_id === 'number' ? `Job #${rec.job_id}` : 'Job';
					const health = parseBackupJobHealth(rec.status);
					const category = parseBackupErrorCategory(rec.error_category);
					const reason = parseBackupUnknown(rec.reason);
					const parts = [
						place ? backupPlaceLabel(place) : 'Unknown source',
						source,
						jobId,
						health ? backupJobHealthMeta(health).label : String(rec.status ?? '')
					].filter((p) => p !== '');
					if (category) parts.push(backupErrorCategoryLabel(category));
					if (reason) parts.push(backupUnknownReasonLabel(reason));
					return parts.join(' · ');
				})
				.join('; ');
		}
		if (key === 'unreadable_installations') {
			return value
				.map((item) => {
					if (!item || typeof item !== 'object') return String(item);
					const rec = item as Record<string, unknown>;
					const place = parseBackupPlace(rec.place);
					const source = typeof rec.source_id === 'string' ? rec.source_id : '';
					const reason = parseBackupUnknown(rec.reason);
					return [
						place ? backupPlaceLabel(place) : 'Unknown source',
						source,
						reason ? backupUnknownReasonLabel(reason) : 'Unreadable'
					]
						.filter((p) => p !== '')
						.join(' · ');
				})
				.join('; ');
		}
		if (key === 'missing_jobs') {
			return value
				.map((item) => {
					if (!item || typeof item !== 'object') return String(item);
					const rec = item as Record<string, unknown>;
					const place = parseBackupPlace(rec.place);
					const source = typeof rec.source_id === 'string' ? rec.source_id : '';
					const jobId = typeof rec.job_id === 'number' ? `Job #${rec.job_id}` : 'Job';
					const lastHealth = parseBackupJobHealth(rec.last_health);
					const lastSeen =
						typeof rec.last_seen_ms === 'number'
							? `last seen ${formatDateTime(rec.last_seen_ms)}`
							: '';
					return [
						place ? backupPlaceLabel(place) : 'Unknown source',
						source,
						jobId,
						lastHealth ? backupJobHealthMeta(lastHealth).label : '',
						lastSeen
					]
						.filter((p) => p !== '')
						.join(' · ');
				})
				.join('; ');
		}
		if (
			(key === 'evidence_sources' || key === 'tracked_sources') &&
			value.every((item) => typeof item === 'string')
		) {
			return value.map((item) => evidenceSourceLabel(item)).join(', ');
		}
		if (
			key === 'products' &&
			value.every(
				(item) =>
					typeof item === 'object' &&
					item !== null &&
					typeof (item as Record<string, unknown>).display_name === 'string'
			)
		) {
			return value
				.map((item) => {
					const rec = item as Record<string, unknown>;
					const name = String(rec.display_name);
					const sources = Array.isArray(rec.evidence_sources)
						? rec.evidence_sources
								.filter((s): s is string => typeof s === 'string')
								.map((s) => evidenceSourceLabel(s))
								.join(', ')
						: '';
					const verdict = parseRustDeskVerdictCode(rec.rustdesk_relay_verdict);
					const verdictPart = verdict ? ` — ${rustDeskVerdictBadge(verdict).label}` : '';
					return sources ? `${name} (${sources}${verdictPart})` : `${name}${verdictPart}`;
				})
				.join('; ');
		}
		if (value.every((item) => typeof item === 'string' || typeof item === 'number')) {
			return value.map((item) => String(item)).join(', ');
		}
		try {
			return JSON.stringify(value);
		} catch {
			return String(value);
		}
	}
	try {
		return JSON.stringify(value);
	} catch {
		return String(value);
	}
}

/**
 * Extracts deterministic, sorted plain-text key/value entries from a structured `detail` object (AL-2).
 */
export function formatDetailEntries(
	detail: Record<string, unknown> | null | undefined
): FormattedDetailEntry[] {
	if (!detail || typeof detail !== 'object') return [];
	return Object.keys(detail)
		.sort((a, b) => a.localeCompare(b))
		.map((key) => {
			const rawValue = detail[key];
			const label =
				DETAIL_LABELS[key] ??
				key
					.split(/[_.]+/)
					.filter((part) => part.length > 0)
					.map((part) => part.charAt(0).toUpperCase() + part.slice(1))
					.join(' ');
			const isPlainFormattedArray =
				(key === 'evidence_sources' ||
					key === 'tracked_sources' ||
					key === 'products' ||
					key === 'failing_jobs' ||
					key === 'unreadable_installations' ||
					key === 'missing_jobs') &&
				Array.isArray(rawValue);
			const isComplex = typeof rawValue === 'object' && rawValue !== null && !isPlainFormattedArray;
			return {
				key,
				label,
				value: formatDetailValue(key, rawValue),
				monospace: MONOSPACE_KEYS.has(key) || isComplex
			};
		});
}
