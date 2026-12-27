import type {
	ComplianceStaleReason,
	ComplianceState,
	ComplianceStatus,
	ComplianceUnknownReason,
	DefenderRunningMode,
	Df56Counts,
	PolicyOwner
} from '#lib/api/types.ts';
import type { BadgeTone } from './format.ts';

export type ComplianceStatusMeta = {
	status: ComplianceStatus;
	label: string;
	shortDescription: string;
	tone: BadgeTone;
};

export const COMPLIANCE_STATUSES: readonly ComplianceStatusMeta[] = [
	{
		status: 'compliant',
		label: 'Compliant',
		shortDescription: 'Current Defender report matches the compiled policy.',
		tone: 'ok'
	},
	{
		status: 'drifting',
		label: 'Drifting',
		shortDescription: 'Current report shows drift or recent agent remediation.',
		tone: 'warn'
	},
	{
		status: 'failing',
		label: 'Failing',
		shortDescription: 'Defender off, managed elsewhere, not auditable, blocked, or error.',
		tone: 'critical'
	},
	{
		status: 'not_applicable',
		label: 'Not applicable',
		shortDescription: 'All settings are not applicable or non-blocking not enforced.',
		tone: 'neutral'
	},
	{
		status: 'stale',
		label: 'Stale',
		shortDescription:
			'Last Defender report is too old, was collected offline, or a newer policy has replaced the one it covers.',
		tone: 'warn'
	},
	{
		status: 'unknown',
		label: 'Unknown',
		shortDescription: 'No Defender report received yet, or no verified policy applied.',
		tone: 'neutral'
	}
];

export type Df56StateMeta = {
	state: ComplianceState;
	label: string;
	tone: BadgeTone;
	countKey: keyof Df56Counts;
};

export const DF56_STATES: readonly Df56StateMeta[] = [
	{ state: 'defender_off', label: 'Defender off', tone: 'critical', countKey: 'defender_off' },
	{
		state: 'managed_elsewhere',
		label: 'Managed elsewhere',
		tone: 'critical',
		countKey: 'managed_elsewhere'
	},
	{ state: 'not_auditable', label: 'Not auditable', tone: 'critical', countKey: 'not_auditable' },
	{ state: 'error', label: 'Error', tone: 'critical', countKey: 'error' },
	{ state: 'not_enforced', label: 'Not enforced', tone: 'warn', countKey: 'not_enforced' },
	{ state: 'drift', label: 'Drift', tone: 'warn', countKey: 'drift' },
	{ state: 'repaired', label: 'Repaired', tone: 'info', countKey: 'repaired' },
	{ state: 'compliant', label: 'Compliant', tone: 'ok', countKey: 'compliant' },
	{ state: 'not_applicable', label: 'Not applicable', tone: 'neutral', countKey: 'not_applicable' }
];

export type PolicyOwnerMeta = {
	owner: PolicyOwner;
	label: string;
	description: string;
};

export const POLICY_OWNERS: readonly PolicyOwnerMeta[] = [
	{
		owner: 'other_antivirus',
		label: 'Other antivirus',
		description: 'Another active or declared third-party antivirus owns endpoint protection.'
	},
	{
		owner: 'controlled_configuration',
		label: 'Controlled configuration',
		description: 'Windows ControlledConfigurationState enforces this Defender setting.'
	},
	{
		owner: 'group_policy',
		label: 'Group Policy',
		description: 'Managed under HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender.'
	},
	{
		owner: 'tamper_protection',
		label: 'Tamper Protection',
		description: 'Defender Tamper Protection blocked a local write to this setting.'
	},
	{
		owner: 'mdm',
		label: 'MDM / Intune',
		description: 'Intune, Configuration Manager, or Policy Manager MDM controls this setting.'
	},
	{
		owner: 'unknown',
		label: 'Unknown authority',
		description: 'External override or flapping detected without a specific named authority.'
	}
];

export type StaleThresholdRow = {
	signal: string;
	cadence: string;
	staleAfter: string;
	rule: string;
};

/** Published Q-50 / DF-65 freshness thresholds displayed on the compliance screen. */
export const PUBLISHED_STALE_THRESHOLDS: readonly StaleThresholdRow[] = [
	{
		signal: 'Defender policy report (15 min interval)',
		cadence: 'Every 15 min (±10% jitter)',
		staleAfter: '33 min (1,980 s)',
		rule: '2 missed observations × 1.1 jitter on server receipt and observation age; offline-buffered reports stay stale until a fresh connected report arrives'
	},
	{
		signal: 'Defender policy report (30 min default)',
		cadence: 'Every 30 min (±10% jitter)',
		staleAfter: '66 min (3,960 s)',
		rule: '2 missed observations × 1.1 jitter on server receipt and observation age; offline-buffered reports stay stale until a fresh connected report arrives'
	},
	{
		signal: 'Defender policy report (60 min interval)',
		cadence: 'Every 60 min (±10% jitter)',
		staleAfter: '132 min (7,920 s)',
		rule: '2 missed observations × 1.1 jitter on server receipt and observation age; offline-buffered reports stay stale until a fresh connected report arrives'
	},
	{
		signal: 'Agent heartbeat (liveness only)',
		cadence: 'Every 60 s',
		staleAfter: '150 s silence timeout',
		rule: 'Separate signal — resumed heartbeats never refresh Defender report freshness'
	}
];

const STATUS_META_BY_KEY: Record<ComplianceStatus, ComplianceStatusMeta> = {
	compliant: COMPLIANCE_STATUSES[0]!,
	drifting: COMPLIANCE_STATUSES[1]!,
	failing: COMPLIANCE_STATUSES[2]!,
	not_applicable: COMPLIANCE_STATUSES[3]!,
	stale: COMPLIANCE_STATUSES[4]!,
	unknown: COMPLIANCE_STATUSES[5]!
};

const DF56_META_BY_KEY: Record<ComplianceState, Df56StateMeta> = {
	defender_off: DF56_STATES[0]!,
	managed_elsewhere: DF56_STATES[1]!,
	not_auditable: DF56_STATES[2]!,
	error: DF56_STATES[3]!,
	not_enforced: DF56_STATES[4]!,
	drift: DF56_STATES[5]!,
	repaired: DF56_STATES[6]!,
	compliant: DF56_STATES[7]!,
	not_applicable: DF56_STATES[8]!
};

export function complianceStatusMeta(status: ComplianceStatus): ComplianceStatusMeta {
	return STATUS_META_BY_KEY[status];
}

export function df56StateMeta(state: ComplianceState): Df56StateMeta {
	return DF56_META_BY_KEY[state];
}

export function policyOwnerLabel(owner: PolicyOwner): string {
	switch (owner) {
		case 'other_antivirus':
			return 'Other antivirus';
		case 'controlled_configuration':
			return 'Controlled configuration';
		case 'group_policy':
			return 'Group Policy';
		case 'tamper_protection':
			return 'Tamper Protection';
		case 'mdm':
			return 'MDM / Intune';
		case 'unknown':
			return 'Unknown authority';
	}
}

export function staleReasonLabel(reason: ComplianceStaleReason): string {
	switch (reason) {
		case 'receipt_expired':
			return 'Receipt expired (missed 2 scheduled reports)';
		case 'observation_expired':
			return 'Observation expired (collected before freshness window)';
		case 'offline_buffered':
			return 'Collected offline (awaiting fresh connected report)';
		case 'ambiguous_observation_time':
			return 'Ambiguous observation clock (device clock or future skew)';
		case 'policy_superseded':
			return 'Policy superseded (newer compiled policy pending report)';
	}
}

export function unknownReasonLabel(reason: ComplianceUnknownReason): string {
	switch (reason) {
		case 'never_reported':
			return 'Never reported';
		case 'no_policy_applied':
			return 'No verified policy applied';
	}
}

export function runningModeLabel(mode: DefenderRunningMode): string {
	switch (mode) {
		case 'active':
			return 'Active';
		case 'passive':
			return 'Passive';
		case 'off':
			return 'Off';
	}
}

/**
 * Formats an endpoint-reported desired/actual JSON value as plain text (never HTML).
 */
export function formatComplianceValue(value: unknown): string {
	if (value === null || value === undefined) return '—';
	if (typeof value === 'boolean') return value ? 'Enabled (true)' : 'Disabled (false)';
	if (typeof value === 'number') return String(value);
	if (typeof value === 'string') return value === '' ? '""' : value;
	if (Array.isArray(value)) {
		if (value.length === 0) return '[]';
		return value.map((item) => formatComplianceValue(item)).join(', ');
	}
	try {
		return JSON.stringify(value);
	} catch {
		return String(value);
	}
}

/**
 * Formats elapsed time between a timestamp and the server's `evaluated_at_ms`.
 */
export function formatElapsedFrom(timestampMs: number | null, evaluatedAtMs: number): string {
	if (timestampMs === null) return 'Never';
	const deltaMs = evaluatedAtMs - timestampMs;
	if (deltaMs < -5_000) {
		const aheadS = Math.round(Math.abs(deltaMs) / 1000);
		return `${aheadS}s ahead`;
	}
	const seconds = Math.max(0, Math.floor(deltaMs / 1000));
	if (seconds < 60) return `${seconds}s ago`;
	const minutes = Math.floor(seconds / 60);
	if (minutes < 60) return `${minutes}m ago`;
	const hours = Math.floor(minutes / 60);
	const remMin = minutes % 60;
	if (hours < 24) return remMin > 0 ? `${hours}h ${remMin}m ago` : `${hours}h ago`;
	const days = Math.floor(hours / 24);
	return `${days}d ${hours % 24}h ago`;
}

export function formatStaleThresholdMinutes(staleAfterMs: number): string {
	const minutes = Math.round(staleAfterMs / 60_000);
	if (minutes >= 60 && minutes % 60 === 0) {
		return `${minutes / 60}h`;
	}
	return `${minutes} min`;
}

/**
 * Converts a canonical Defender setting key into a human-readable label while keeping ASR GUIDs intact.
 */
export function formatSettingLabel(setting: string): string {
	if (setting.startsWith('asr_rule_')) {
		return `ASR ${setting.slice('asr_rule_'.length)}`;
	}
	return setting
		.split('_')
		.filter((part) => part.length > 0)
		.map((part) => part.charAt(0).toUpperCase() + part.slice(1))
		.join(' ');
}
