import type {
	AlertKind,
	ApiPolicyTarget,
	DeviceRing,
	RuleInfo,
	RuleInput,
	RuleRunInfo,
	RuleRunState,
	RuleRunTrigger,
	RuleStopCause,
	RuleSummary,
	RuleTriggerInfo,
	RuleWeekday,
	ScriptInfo,
	ScriptLibrary,
	ScriptVersionInfo
} from '#lib/api/types.ts';
import { ALERT_KINDS, alertKindLabel } from './alerts.ts';
import {
	parseBoundedIntegerInput,
	ringLabel,
	shortId,
	validateScriptParameterValue,
	type BadgeTone,
	type NumericInputValue
} from './format.ts';

/**
 * What the console knows about rules (MT-146 to MT-156): their limits, their form, and what to say about a run
 * or a stop. The server judges every save again; the checks here only answer sooner.
 */

export const RULE_NAME_MAX_BYTES = 128;

const MINUTE = 60;
const HOUR = 3_600;
const DAY = 86_400;

export type RuleTriggerKind = RuleTriggerInfo['kind'];
export type RuleTargetLevel = ApiPolicyTarget['level'];

export const RULE_TRIGGERS: readonly { kind: RuleTriggerKind; label: string; hint: string }[] = [
	{ kind: 'schedule', label: 'On a schedule', hint: 'At one time of day, on the days you choose.' },
	{
		kind: 'enrollment',
		label: 'When a device enrolls',
		hint: 'Once for each new device, as soon as it is enrolled.'
	},
	{
		kind: 'alert',
		label: 'When an alert opens',
		hint: 'On the device the alert is about, each time one opens or reopens.'
	}
];

export const RULE_WEEKDAYS: readonly { day: RuleWeekday; label: string; short: string }[] = [
	{ day: 'monday', label: 'Monday', short: 'Mon' },
	{ day: 'tuesday', label: 'Tuesday', short: 'Tue' },
	{ day: 'wednesday', label: 'Wednesday', short: 'Wed' },
	{ day: 'thursday', label: 'Thursday', short: 'Thu' },
	{ day: 'friday', label: 'Friday', short: 'Fri' },
	{ day: 'saturday', label: 'Saturday', short: 'Sat' },
	{ day: 'sunday', label: 'Sunday', short: 'Sun' }
];

/** Alerts that name no device a script could run on, or that a rule itself raises (MT-146). */
const KINDS_WITHOUT_RULES: ReadonlySet<string> = new Set([
	'rule_stopped',
	'device_offline',
	'agent_removed'
]);

export const RULE_ALERT_KINDS = ALERT_KINDS.filter((entry) => !KINDS_WITHOUT_RULES.has(entry.kind));

const TARGET_LEVELS: readonly { level: RuleTargetLevel; label: string }[] = [
	{ level: 'tenant', label: 'Every device of the tenant' },
	{ level: 'site', label: 'One site' },
	{ level: 'ring', label: 'One ring' },
	{ level: 'tag', label: 'One tag' },
	{ level: 'device', label: 'One device' }
];

/** A device that has just enrolled is in a site, and has no tag and no ring of its own yet (MT-151). */
export function ruleTargetLevels(kind: RuleTriggerKind) {
	return kind === 'enrollment'
		? TARGET_LEVELS.filter((entry) => entry.level === 'tenant' || entry.level === 'site')
		: TARGET_LEVELS;
}

// ---- Durations ----

export type DurationUnit = 'seconds' | 'minutes' | 'hours' | 'days';

export const DURATION_UNITS: readonly { unit: DurationUnit; seconds: number }[] = [
	{ unit: 'seconds', seconds: 1 },
	{ unit: 'minutes', seconds: MINUTE },
	{ unit: 'hours', seconds: HOUR },
	{ unit: 'days', seconds: DAY }
];

export type DurationDraft = { amount: NumericInputValue; unit: DurationUnit };

/** The largest unit that says it in whole numbers, so that a rule reads as it was written. */
export function durationDraft(seconds: number): DurationDraft {
	const fits = DURATION_UNITS.filter((entry) => seconds > 0 && seconds % entry.seconds === 0);
	const best = fits[fits.length - 1] ?? DURATION_UNITS[1]!;
	return { amount: String(seconds / best.seconds), unit: best.unit };
}

export function durationSeconds(draft: DurationDraft): number | null {
	const parsed = parseBoundedIntegerInput(draft.amount, { min: 0, max: 100_000_000 });
	const unit = DURATION_UNITS.find((entry) => entry.unit === draft.unit);
	return parsed.status === 'ok' && unit ? parsed.value * unit.seconds : null;
}

export function formatDuration(seconds: number): string {
	if (seconds === 0) return 'none';
	const { amount, unit } = durationDraft(seconds);
	return `${amount} ${amount === '1' ? unit.slice(0, -1) : unit}`;
}

export type RuleLimitField = 'cooldown' | 'late_limit' | 'job_life';

/** What each limit may be, by trigger (MT-146, MT-147, MT-150; PR-84). */
export function ruleLimitBounds(
	field: RuleLimitField,
	kind: RuleTriggerKind
): { min: number; max: number } {
	switch (field) {
		case 'cooldown':
			return {
				min: kind === 'alert' ? 5 * MINUTE : 0,
				max: kind === 'schedule' ? 12 * HOUR : 7 * DAY
			};
		case 'late_limit':
			return { min: 5 * MINUTE, max: DAY };
		case 'job_life':
			return { min: MINUTE, max: 30 * DAY };
	}
}

export const CUTOFF_BOUNDS = { min: 2, max: 100 };

export function defaultLateLimit(kind: RuleTriggerKind): number {
	return kind === 'enrollment' ? DAY : HOUR;
}

// ---- Times and time zones ----

export function minuteToTime(minute: number): string {
	const hours = String(Math.floor(minute / 60)).padStart(2, '0');
	return `${hours}:${String(minute % 60).padStart(2, '0')}`;
}

/** Reads what `<input type="time">` gives: `HH:MM`, or `HH:MM:SS` in some browsers. */
export function timeToMinute(time: string): number | null {
	const match = /^(\d{2}):(\d{2})(?::00(?:\.0+)?)?$/.exec(time.trim());
	if (!match) return null;
	const minute = Number(match[1]) * 60 + Number(match[2]);
	return Number(match[1]) < 24 && Number(match[2]) < 60 ? minute : null;
}

/**
 * The names a schedule can have: `UTC`, and those of the browser's list with a `/` (MT-147). A name that a rule
 * has already is kept, whether or not this browser knows it.
 */
export function timeZoneNames(current?: string): string[] {
	let known: string[] = [];
	try {
		known = Intl.supportedValuesOf('timeZone');
	} catch {
		// An old browser has no list. UTC and the rule's own name remain.
	}
	const names = new Set(known.filter((name) => name.includes('/')));
	if (current && current !== 'UTC') names.add(current);
	return ['UTC', ...[...names].sort()];
}

export function browserTimeZone(): string {
	const zone = new Intl.DateTimeFormat().resolvedOptions().timeZone;
	return zone?.includes('/') && !zone.startsWith('Etc/') ? zone : 'UTC';
}

/** A moment as a clock in `zone` shows it, with the zone's name: never the reader's own time unsaid. */
export function formatInZone(ms: number, zone: string, locale?: string): string {
	const options: Intl.DateTimeFormatOptions = {
		weekday: 'short',
		year: 'numeric',
		month: 'short',
		day: 'numeric',
		hour: '2-digit',
		minute: '2-digit'
	};
	try {
		return `${new Intl.DateTimeFormat(locale, { ...options, timeZone: zone }).format(ms)} (${zone})`;
	} catch {
		return `${new Intl.DateTimeFormat(locale, { ...options, timeZone: 'UTC' }).format(ms)} (UTC)`;
	}
}

// ---- Saying what a rule is ----

export function formatWeekdays(days: readonly RuleWeekday[]): string {
	const chosen = RULE_WEEKDAYS.filter((entry) => days.includes(entry.day));
	if (chosen.length === 7) return 'Every day';
	const names = chosen.map((entry) => entry.short).join(', ');
	if (names === 'Mon, Tue, Wed, Thu, Fri') return 'Monday to Friday';
	return chosen.length === 1 ? `Every ${chosen[0]!.label}` : names;
}

export function describeTrigger(trigger: RuleTriggerInfo): string {
	switch (trigger.kind) {
		case 'schedule':
			return `${formatWeekdays(trigger.weekdays)} at ${minuteToTime(trigger.local_minute)} (${trigger.time_zone})`;
		case 'enrollment':
			return 'When a device enrolls';
		case 'alert':
			return `When this alert opens: ${alertKindLabel(trigger.alert_kind)}`;
	}
}

/** The name of a site, a tag or a device is somebody else's text: the caller shows it as text only. */
export function describeTarget(target: ApiPolicyTarget, name: string | null): string {
	switch (target.level) {
		case 'tenant':
			return 'Every device of the tenant';
		case 'site':
			return `Site: ${name ?? shortId(target.site_id)}`;
		case 'ring':
			return `Ring: ${ringLabel(target.ring)}`;
		case 'tag':
			return `Tag: ${name ?? shortId(target.tag_id)}`;
		case 'device':
			return `Device: ${name ?? shortId(target.device_id)}`;
	}
}

export function ruleStatus(rule: Pick<RuleSummary, 'enabled' | 'stop'>): {
	label: string;
	tone: BadgeTone;
} {
	if (rule.stop) return { label: 'Stopped by the server', tone: 'critical' };
	return rule.enabled ? { label: 'Enabled', tone: 'ok' } : { label: 'Disabled', tone: 'neutral' };
}

const STOP_TEXT: Record<RuleStopCause, { why: string; what: string }> = {
	author_disabled: {
		why: 'The operator this rule runs as has been disabled.',
		what: 'Check what the rule does, then enable it. It then runs with your authority.'
	},
	author_not_permitted: {
		why: 'The operator this rule runs as may no longer run scripts in this tenant.',
		what: 'Check what the rule does, then enable it. It then runs with your authority.'
	},
	version_not_approved: {
		why: 'The version of the script it runs is no longer approved for technicians.',
		what: 'Approve that version again on the Scripts page, or edit the rule and choose an approved one. Then enable the rule.'
	},
	script_archived: {
		why: 'The script it runs has been archived.',
		what: 'Edit the rule and choose another script, or delete the rule.'
	},
	loop_cutoff: {
		why: 'It ran too often for one device within 24 hours, so the script is probably not solving the problem.',
		what: 'Look at its latest jobs and repair the cause. Then enable the rule; its count starts again.'
	},
	time_zone_unknown: {
		why: 'The server no longer knows the time zone of its schedule.',
		what: 'Edit the rule and choose another time zone.'
	},
	parameters_refused: {
		why: 'Its parameters no longer fit what the script declares.',
		what: 'Edit the rule, check the version and the parameters, and save it enabled.'
	},
	refused_by_server: {
		why: 'The server could not make its jobs, and trying again would have failed the same way.',
		what: 'Try to enable the rule: if something about it is refused, the answer says what. If it stops again, the server’s log has the reason.'
	},
	not_signed: {
		why: 'This tenant runs signed scripts only, and nobody has signed this rule as it is now.',
		what: 'Sign the rule. That switches it on.'
	},
	signature_ended: {
		why: 'Its signature has ended.',
		what: 'Check that the rule is still needed, then sign it again. That switches it on.'
	},
	signature_refused: {
		why: 'Its signature is no longer good for what the rule would run: the key was taken off this tenant’s list, or the time zone has new rules.',
		what: 'Check what the rule does and who signed it, then sign it again. That switches it on.'
	},
	signature_withdrawn: {
		why: 'An operator took its signature back.',
		what: 'Find out why before anybody signs it again. The audit log says who uploaded the withdrawal.'
	}
};

/** Whether a signature of this rule is for every device of the tenant, and not for those it has now (SI-87, Q-161). */
export function coversEveryDevice(rule: Pick<RuleSummary, 'trigger' | 'target'>): boolean {
	return rule.target.level === 'tenant' || rule.trigger.kind === 'enrollment';
}

/** Why a rule was stopped and what to do. A cause this console does not know is not hidden. */
export function describeStop(cause: RuleStopCause): { why: string; what: string } {
	return (
		STOP_TEXT[cause] ?? {
			why: `The server stopped this rule (${cause}).`,
			what: 'Check the rule, then enable it.'
		}
	);
}

export function runState(state: RuleRunState): { label: string; tone: BadgeTone } {
	switch (state) {
		case 'pending':
			return { label: 'Waiting', tone: 'info' };
		case 'dispatched':
			return { label: 'Done', tone: 'ok' };
		case 'missed':
			return { label: 'Missed: too late', tone: 'warn' };
		case 'stopped':
			return { label: 'Stopped the rule', tone: 'critical' };
		case 'cancelled':
			return { label: 'Cancelled', tone: 'neutral' };
	}
}

/** What set a run off. `zone` is the schedule's own. */
export function describeRunTrigger(trigger: RuleRunTrigger, zone: string, locale?: string): string {
	switch (trigger.kind) {
		case 'schedule': {
			const due = `Due ${formatInZone(trigger.scheduled_ms, zone, locale)}`;
			return trigger.first_missed_ms === null
				? due
				: `${due}, and for every time missed since ${formatInZone(trigger.first_missed_ms, zone, locale)}`;
		}
		case 'enrollment':
			return `Device ${shortId(trigger.device_id)} enrolled`;
		case 'alert':
			return `Alert ${shortId(trigger.alert_id)} on device ${shortId(trigger.device_id)}`;
	}
}

export function describeRunResult(run: RuleRunInfo): string {
	const parts = [`${run.jobs_made} ${run.jobs_made === 1 ? 'job' : 'jobs'} made`];
	if (run.skipped_cooldown > 0) parts.push(`${run.skipped_cooldown} in the cooldown`);
	if (run.skipped_ineligible > 0) parts.push(`${run.skipped_ineligible} could not run it`);
	if (run.skipped_unsigned > 0) parts.push(`${run.skipped_unsigned} not signed for`);
	return parts.join(', ');
}

// ---- The form ----

export type RuleDraft = {
	name: string;
	kind: RuleTriggerKind;
	weekdays: RuleWeekday[];
	time: string;
	timeZone: string;
	alertKind: string;
	level: RuleTargetLevel;
	siteId: string;
	ring: DeviceRing;
	tagId: string;
	deviceId: string;
	library: ScriptLibrary;
	scriptId: string;
	versionId: string;
	parameters: Record<string, string>;
	cooldown: DurationDraft;
	cutoffRuns: NumericInputValue;
	lateLimit: DurationDraft;
	jobLife: DurationDraft;
	enabled: boolean;
};

export type RuleField =
	| 'name'
	| 'weekdays'
	| 'time'
	| 'time_zone'
	| 'alert_kind'
	| 'target'
	| 'script'
	| 'version'
	| 'parameters'
	| 'cooldown'
	| 'cutoff'
	| 'late_limit'
	| 'job_life';

export type RuleFieldErrors = Partial<Record<RuleField, string>>;

export function emptyRuleDraft(timeZone = 'UTC'): RuleDraft {
	return {
		name: '',
		kind: 'schedule',
		weekdays: RULE_WEEKDAYS.map((entry) => entry.day),
		time: '02:00',
		timeZone,
		alertKind: RULE_ALERT_KINDS[0]?.kind ?? '',
		level: 'tenant',
		siteId: '',
		ring: 'standard',
		tagId: '',
		deviceId: '',
		library: 'tenant',
		scriptId: '',
		versionId: '',
		parameters: {},
		cooldown: durationDraft(HOUR),
		cutoffRuns: '5',
		lateLimit: durationDraft(defaultLateLimit('schedule')),
		jobLife: durationDraft(DAY),
		enabled: true
	};
}

export function draftFromRule(rule: RuleInfo): RuleDraft {
	const draft = emptyRuleDraft();
	draft.name = rule.name;
	draft.kind = rule.trigger.kind;
	if (rule.trigger.kind === 'schedule') {
		draft.weekdays = [...rule.trigger.weekdays];
		draft.time = minuteToTime(rule.trigger.local_minute);
		draft.timeZone = rule.trigger.time_zone;
	} else if (rule.trigger.kind === 'alert') {
		draft.alertKind = rule.trigger.alert_kind;
	}
	draft.level = rule.target.level;
	if (rule.target.level === 'site') draft.siteId = rule.target.site_id;
	else if (rule.target.level === 'ring') draft.ring = rule.target.ring;
	else if (rule.target.level === 'tag') draft.tagId = rule.target.tag_id;
	else if (rule.target.level === 'device') draft.deviceId = rule.target.device_id;
	draft.library = rule.library;
	draft.scriptId = rule.script_id;
	draft.versionId = rule.script_version_id;
	draft.parameters = { ...(rule.parameters ?? {}) };
	draft.cooldown = durationDraft(rule.cooldown_s);
	draft.cutoffRuns = String(rule.cutoff_runs);
	draft.lateLimit = durationDraft(rule.late_limit_s);
	draft.jobLife = durationDraft(rule.job_life_s);
	draft.enabled = rule.enabled;
	return draft;
}

/** Another trigger may not allow the target or the lateness limit that was chosen for the last one. */
export function withTrigger(draft: RuleDraft, kind: RuleTriggerKind): RuleDraft {
	const next = { ...draft, kind };
	if (!ruleTargetLevels(kind).some((entry) => entry.level === next.level)) next.level = 'tenant';
	if (durationSeconds(draft.lateLimit) === defaultLateLimit(draft.kind)) {
		next.lateLimit = durationDraft(defaultLateLimit(kind));
	}
	return next;
}

/** Why a rule cannot run a version, or `null` (MT-151, Q-39). */
export function versionProblem(version: ScriptVersionInfo): string | null {
	if (!version.approved_for_technicians) return 'not approved for technicians';
	if (version.parameters.some((parameter) => parameter.secret)) return 'takes a secret';
	return null;
}

/** The values a version starts with: those the rule has, then the script's own defaults. */
export function parameterDraft(
	version: ScriptVersionInfo,
	given: Record<string, string>
): Record<string, string> {
	const values: Record<string, string> = {};
	for (const parameter of version.parameters) {
		values[parameter.name] =
			given[parameter.name] ??
			parameter.default ??
			(parameter.type === 'boolean' ? 'false' : (parameter.choices?.[0] ?? ''));
	}
	return values;
}

function targetOf(draft: RuleDraft): ApiPolicyTarget | null {
	switch (draft.level) {
		case 'tenant':
			return { level: 'tenant' };
		case 'site':
			return draft.siteId === '' ? null : { level: 'site', site_id: draft.siteId };
		case 'ring':
			return { level: 'ring', ring: draft.ring };
		case 'tag':
			return draft.tagId === '' ? null : { level: 'tag', tag_id: draft.tagId };
		case 'device':
			return draft.deviceId === '' ? null : { level: 'device', device_id: draft.deviceId };
	}
}

export type RuleInputResult =
	{ ok: true; rule: RuleInput } | { ok: false; errors: RuleFieldErrors };

export function buildRuleInput(
	draft: RuleDraft,
	version: ScriptVersionInfo | null
): RuleInputResult {
	const errors: RuleFieldErrors = {};
	const name = draft.name.trim();
	const bytes = new TextEncoder().encode(name).byteLength;
	if (name === '') errors.name = 'Give the rule a name.';
	else if (bytes > RULE_NAME_MAX_BYTES) {
		errors.name = `Use at most ${RULE_NAME_MAX_BYTES} bytes (currently ${bytes}).`;
	}

	let trigger: RuleTriggerInfo;
	if (draft.kind === 'schedule') {
		const minute = timeToMinute(draft.time);
		if (minute === null) errors.time = 'Enter a time of day.';
		if (draft.weekdays.length === 0) errors.weekdays = 'Choose at least one day.';
		if (draft.timeZone === '') errors.time_zone = 'Choose a time zone.';
		trigger = {
			kind: 'schedule',
			weekdays: RULE_WEEKDAYS.map((entry) => entry.day).filter((day) =>
				draft.weekdays.includes(day)
			),
			local_minute: minute ?? 0,
			time_zone: draft.timeZone
		};
	} else if (draft.kind === 'alert') {
		if (!RULE_ALERT_KINDS.some((entry) => entry.kind === draft.alertKind)) {
			errors.alert_kind = 'Choose the kind of alert.';
		}
		trigger = { kind: 'alert', alert_kind: draft.alertKind as AlertKind };
	} else {
		trigger = { kind: 'enrollment' };
	}

	const target = targetOf(draft);
	if (!target) errors.target = `Choose the ${draft.level}.`;

	if (draft.scriptId === '') errors.script = 'Choose a script.';
	else if (!version) errors.version = 'Choose a version.';
	else {
		const problem = versionProblem(version);
		if (problem) errors.version = `A rule cannot run this version: ${problem}.`;
	}
	const parameters: Record<string, string> = {};
	for (const parameter of version?.parameters ?? []) {
		const value = draft.parameters[parameter.name] ?? '';
		const problem = validateScriptParameterValue(parameter, value);
		if (problem) errors.parameters ??= problem;
		else if (value !== '') parameters[parameter.name] = value;
	}

	const limit = (field: RuleLimitField, value: DurationDraft): number => {
		const bounds = ruleLimitBounds(field, draft.kind);
		const seconds = durationSeconds(value);
		if (seconds === null || seconds < bounds.min || seconds > bounds.max) {
			const least = bounds.min === 0 ? '0' : formatDuration(bounds.min);
			errors[field] = `Enter from ${least} to ${formatDuration(bounds.max)}.`;
		}
		return seconds ?? 0;
	};
	const cooldown_s = limit('cooldown', draft.cooldown);
	const late_limit_s = limit('late_limit', draft.lateLimit);
	const job_life_s = limit('job_life', draft.jobLife);
	const cutoff = parseBoundedIntegerInput(draft.cutoffRuns, CUTOFF_BOUNDS);
	if (cutoff.status !== 'ok') {
		errors.cutoff = `Enter from ${CUTOFF_BOUNDS.min} to ${CUTOFF_BOUNDS.max} runs.`;
	}

	if (Object.keys(errors).length > 0 || !target || !version || cutoff.status !== 'ok') {
		return { ok: false, errors };
	}
	return {
		ok: true,
		rule: {
			name,
			library: draft.library,
			script_version_id: version.id,
			parameters,
			trigger,
			target,
			cooldown_s,
			cutoff_runs: cutoff.value,
			late_limit_s,
			job_life_s,
			enabled: draft.enabled
		}
	};
}

const REFUSED_FIELDS: Record<string, RuleField> = {
	rule_name: 'name',
	rule_name_taken: 'name',
	rule_schedule: 'time_zone',
	rule_alert_kind: 'alert_kind',
	rule_target: 'target',
	rule_parameters: 'parameters',
	rule_offer_too_large: 'parameters',
	rule_secret_parameter: 'version',
	rule_version_not_found: 'version',
	rule_version_not_approved: 'version',
	rule_script_archived: 'script'
};

/** The field a refusal of the server is about, or `null` when it is about the rule as a whole (MT-155). */
export function refusedField(code: string): RuleField | null {
	return REFUSED_FIELDS[code] ?? null;
}

/** Scripts a rule can run: an archived one is offered only where the rule has it already. */
export function selectableScripts(scripts: readonly ScriptInfo[], current: string): ScriptInfo[] {
	return scripts.filter((script) => script.archived_ms === null || script.id === current);
}
