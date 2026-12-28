import { describe, expect, it } from 'vitest';
import type { RuleInfo, RuleStopCause, ScriptVersionInfo } from '#lib/api/types.ts';
import {
	buildRuleInput,
	describeRunResult,
	describeRunTrigger,
	describeStop,
	describeTarget,
	describeTrigger,
	draftFromRule,
	durationDraft,
	durationSeconds,
	emptyRuleDraft,
	formatDuration,
	formatInZone,
	formatWeekdays,
	minuteToTime,
	parameterDraft,
	refusedField,
	RULE_ALERT_KINDS,
	RULE_WEEKDAYS,
	ruleLimitBounds,
	ruleStatus,
	ruleTargetLevels,
	runState,
	selectableScripts,
	timeToMinute,
	timeZoneNames,
	versionProblem,
	withTrigger
} from './rules.ts';

const VERSION: ScriptVersionInfo = {
	id: 'v1',
	script_id: 's1',
	library: 'tenant',
	version: 3,
	interpreter: 'powershell',
	body: 'Write-Output ok',
	body_sha256: '1'.repeat(64),
	parameters: [
		{
			name: 'SVC',
			type: 'string',
			description: 'Service',
			required: true,
			secret: false,
			max_len: 8
		}
	],
	os_families: ['windows'],
	timeout_s: 60,
	output_cap_bytes: 65_536,
	approved_for_technicians: true,
	approved_by: 'op',
	approved_ms: 1,
	created_by: 'op',
	created_ms: 1
};

const RULE: RuleInfo = {
	id: 'r1',
	name: 'Nightly check',
	library: 'global',
	script_id: 's1',
	script_name: 'Check',
	script_version_id: 'v1',
	script_version: 3,
	parameter_names: ['SVC'],
	parameters: { SVC: 'Spooler' },
	trigger: {
		kind: 'schedule',
		weekdays: ['monday', 'friday'],
		local_minute: 135,
		time_zone: 'America/New_York'
	},
	target: { level: 'site', site_id: 'site-1' },
	target_name: 'Main',
	cooldown_s: 5_400,
	cutoff_runs: 7,
	late_limit_s: 3_600,
	job_life_s: 86_400,
	enabled: false,
	stop: null,
	signature: null,
	next_due_ms: null,
	revision: 4,
	created_by: 'op',
	created_ms: 1,
	author_operator_id: 'op',
	updated_ms: 1
};

function filled() {
	return {
		...emptyRuleDraft('UTC'),
		name: '  Nightly check ',
		scriptId: 's1',
		versionId: 'v1',
		parameters: { SVC: 'Spooler' }
	};
}

describe('rule limits and times (MT-146, MT-147, MT-150)', () => {
	it('bounds each limit by its trigger', () => {
		expect(ruleLimitBounds('cooldown', 'alert').min).toBe(300);
		expect(ruleLimitBounds('cooldown', 'schedule')).toEqual({ min: 0, max: 43_200 });
		expect(ruleLimitBounds('cooldown', 'enrollment').max).toBe(604_800);
		expect(ruleLimitBounds('late_limit', 'schedule')).toEqual({ min: 300, max: 86_400 });
		expect(ruleLimitBounds('job_life', 'schedule')).toEqual({ min: 60, max: 2_592_000 });
	});

	it('writes a duration in its largest whole unit, and reads it back', () => {
		for (const [seconds, text] of [
			[0, 'none'],
			[1, '1 second'],
			[90, '90 seconds'],
			[300, '5 minutes'],
			[3_600, '1 hour'],
			[5_400, '90 minutes'],
			[86_400, '1 day'],
			[604_800, '7 days']
		] as const) {
			expect(formatDuration(seconds)).toBe(text);
			expect(durationSeconds(durationDraft(seconds))).toBe(seconds);
		}
		expect(durationSeconds({ amount: '1.5', unit: 'hours' })).toBeNull();
		expect(durationSeconds({ amount: '', unit: 'hours' })).toBeNull();
	});

	it('reads a time of day as every browser gives it, and nothing else', () => {
		expect(timeToMinute('00:00')).toBe(0);
		expect(timeToMinute('23:59')).toBe(1_439);
		expect(timeToMinute('02:15:00')).toBe(135);
		expect(timeToMinute('02:15:00.000')).toBe(135);
		for (const text of ['', '24:00', '02:60', '2:15', '02:15:30']) {
			expect(timeToMinute(text), text).toBeNull();
		}
		expect(minuteToTime(135)).toBe('02:15');
	});

	it('offers UTC and names with a slash, and keeps a name this browser does not know', () => {
		const names = timeZoneNames('Mars/Olympus_Mons');
		expect(names[0]).toBe('UTC');
		expect(names).toContain('America/New_York');
		expect(names).toContain('Mars/Olympus_Mons');
		expect(names.slice(1).every((name) => name.includes('/'))).toBe(true);
		expect(new Set(names).size).toBe(names.length);
	});

	it('shows a moment on the clock of the rule, through both clock changes, and names the zone', () => {
		const zone = 'America/New_York';
		expect(formatInZone(Date.UTC(2026, 2, 8, 7, 30), zone, 'en-GB')).toMatch(
			/8 Mar 2026.*03:30 \(America\/New_York\)$/
		);
		expect(formatInZone(Date.UTC(2026, 10, 1, 6, 30), zone, 'en-GB')).toMatch(
			/1 Nov 2026.*01:30 \(America\/New_York\)$/
		);
		expect(formatInZone(Date.UTC(2026, 0, 1), 'Mars/Olympus_Mons', 'en-GB')).toMatch(
			/00:00 \(UTC\)$/
		);
	});
});

describe('what a rule says about itself', () => {
	it('names days, triggers and targets', () => {
		const days = RULE_WEEKDAYS.map((entry) => entry.day);
		expect(formatWeekdays(days)).toBe('Every day');
		expect(formatWeekdays(days.slice(0, 5))).toBe('Monday to Friday');
		expect(formatWeekdays(['sunday', 'monday'])).toBe('Mon, Sun');
		expect(formatWeekdays(['sunday'])).toBe('Every Sunday');
		expect(describeTrigger(RULE.trigger)).toBe('Mon, Fri at 02:15 (America/New_York)');
		expect(describeTrigger({ kind: 'enrollment' })).toBe('When a device enrolls');
		expect(describeTrigger({ kind: 'alert', alert_kind: 'disk_space' })).toMatch(
			/^When this alert opens: /
		);
		expect(describeTarget(RULE.target, 'Main')).toBe('Site: Main');
		expect(describeTarget({ level: 'tenant' }, null)).toBe('Every device of the tenant');
		expect(describeTarget({ level: 'device', device_id: 'abcdef0123' }, null)).toMatch(/^Device: /);
	});

	it('gives every stop a reason and something to do, and hides none it does not know (MT-148)', () => {
		const causes: RuleStopCause[] = [
			'author_disabled',
			'author_not_permitted',
			'version_not_approved',
			'script_archived',
			'loop_cutoff',
			'time_zone_unknown',
			'parameters_refused',
			'refused_by_server',
			'not_signed',
			'signature_ended',
			'signature_refused',
			'signature_withdrawn'
		];
		const said = causes.map((cause) => describeStop(cause));
		expect(new Set(said.map((text) => text.why)).size).toBe(causes.length);
		for (const [index, text] of said.entries()) {
			expect(`${text.why} ${text.what}`).not.toContain(causes[index]);
			expect(text.what.length).toBeGreaterThan(20);
		}
		expect(describeStop('something_new' as RuleStopCause).why).toContain('something_new');
	});

	it('puts a stop before "disabled", and says what a run did', () => {
		expect(ruleStatus(RULE).label).toBe('Disabled');
		expect(ruleStatus({ enabled: true, stop: null }).label).toBe('Enabled');
		expect(
			ruleStatus({ enabled: false, stop: { reason: 'loop_cutoff', stopped_ms: 1 } }).tone
		).toBe('critical');
		expect(runState('missed').tone).toBe('warn');
		const run = {
			id: 'o1',
			rule_revision: 1,
			trigger: { kind: 'schedule' as const, scheduled_ms: 0, first_missed_ms: null },
			state: 'dispatched' as const,
			created_ms: 1,
			closed_ms: 2,
			devices_considered: 4,
			jobs_made: 1,
			skipped_cooldown: 2,
			skipped_ineligible: 1,
			skipped_unsigned: 3
		};
		expect(describeRunResult(run)).toBe(
			'1 job made, 2 in the cooldown, 1 could not run it, 3 not signed for'
		);
		expect(
			describeRunResult({
				...run,
				jobs_made: 0,
				skipped_cooldown: 0,
				skipped_ineligible: 0,
				skipped_unsigned: 0
			})
		).toBe('0 jobs made');
		expect(describeRunTrigger(run.trigger, 'UTC', 'en-GB')).toMatch(/^Due .*00:00 \(UTC\)$/);
		expect(
			describeRunTrigger(
				{ kind: 'schedule', scheduled_ms: 86_400_000, first_missed_ms: 0 },
				'UTC',
				'en-GB'
			)
		).toContain('for every time missed since');
	});
});

describe('the form of a rule (MT-146, MT-151, MT-155)', () => {
	it('builds what the server takes', () => {
		const built = buildRuleInput(filled(), VERSION);
		expect(built).toEqual({
			ok: true,
			rule: {
				name: 'Nightly check',
				library: 'tenant',
				script_version_id: 'v1',
				parameters: { SVC: 'Spooler' },
				trigger: {
					kind: 'schedule',
					weekdays: RULE_WEEKDAYS.map((entry) => entry.day),
					local_minute: 120,
					time_zone: 'UTC'
				},
				target: { level: 'tenant' },
				cooldown_s: 3_600,
				cutoff_runs: 5,
				late_limit_s: 3_600,
				job_life_s: 86_400,
				enabled: true
			}
		});
	});

	it('gives back a saved rule unchanged', () => {
		const built = buildRuleInput(draftFromRule(RULE), VERSION);
		if (!built.ok) throw new Error(JSON.stringify(built.errors));
		for (const [key, value] of Object.entries(built.rule)) {
			expect(value, key).toEqual(RULE[key as keyof RuleInfo]);
		}
	});

	it('marks each field that is wrong, all at once', () => {
		const built = buildRuleInput(
			{
				...filled(),
				name: ' ',
				weekdays: [],
				time: '',
				level: 'site',
				parameters: { SVC: '' },
				cooldown: { amount: '13', unit: 'hours' },
				cutoffRuns: '1',
				lateLimit: { amount: '1', unit: 'minutes' },
				jobLife: { amount: '31', unit: 'days' }
			},
			VERSION
		);
		expect(built.ok).toBe(false);
		expect(built.ok ? [] : Object.keys(built.errors).sort()).toEqual([
			'cooldown',
			'cutoff',
			'job_life',
			'late_limit',
			'name',
			'parameters',
			'target',
			'time',
			'weekdays'
		]);
		const long = buildRuleInput({ ...filled(), name: 'é'.repeat(65) }, VERSION);
		expect(long.ok ? '' : long.errors.name).toContain('130');
		const none = buildRuleInput({ ...filled(), scriptId: '' }, null);
		expect(none.ok ? '' : none.errors.script).toBeTruthy();
	});

	it('runs no version that is not approved or takes a secret (Q-39)', () => {
		const unapproved = { ...VERSION, approved_for_technicians: false };
		const secret = {
			...VERSION,
			parameters: [{ ...VERSION.parameters[0]!, secret: true, required: false }]
		};
		expect(versionProblem(VERSION)).toBeNull();
		for (const version of [unapproved, secret]) {
			expect(versionProblem(version)).toBeTruthy();
			const built = buildRuleInput(filled(), version);
			expect(built.ok ? '' : built.errors.version).toBeTruthy();
		}
	});

	it('drops what another trigger does not allow, and keeps a lateness limit that was chosen', () => {
		expect(ruleTargetLevels('enrollment').map((entry) => entry.level)).toEqual(['tenant', 'site']);
		expect(ruleTargetLevels('alert')).toHaveLength(5);
		const enrollment = withTrigger({ ...filled(), level: 'ring' }, 'enrollment');
		expect(enrollment.level).toBe('tenant');
		expect(durationSeconds(enrollment.lateLimit)).toBe(86_400);
		expect(durationSeconds(withTrigger(enrollment, 'alert').lateLimit)).toBe(3_600);
		const chosen = { ...filled(), lateLimit: durationDraft(600) };
		expect(durationSeconds(withTrigger(chosen, 'enrollment').lateLimit)).toBe(600);
	});

	it('offers no alert that may not set off a rule', () => {
		const kinds = RULE_ALERT_KINDS.map((entry) => entry.kind);
		expect(kinds).toContain('disk_space');
		expect(kinds).toContain('defender_server_undeclared');
		for (const kind of ['rule_stopped', 'device_offline', 'agent_removed']) {
			expect(kinds).not.toContain(kind);
		}
		const built = buildRuleInput(
			{ ...filled(), kind: 'alert', alertKind: 'rule_stopped' },
			VERSION
		);
		expect(built.ok ? '' : built.errors.alert_kind).toBeTruthy();
	});

	it('keeps values that another version also takes, and offers an archived script only where it is', () => {
		expect(parameterDraft(VERSION, { SVC: 'a', GONE: 'b' })).toEqual({ SVC: 'a' });
		const script = {
			library: 'tenant' as const,
			name: 'n',
			description: '',
			created_by: 'op',
			created_ms: 1
		};
		const scripts = [
			{ ...script, id: 'a', archived_ms: null },
			{ ...script, id: 'b', archived_ms: 1 },
			{ ...script, id: 'c', archived_ms: 1 }
		];
		expect(selectableScripts(scripts, 'b').map((script) => script.id)).toEqual(['a', 'b']);
	});

	it('puts a refusal beside its field, and one about the whole rule beside none', () => {
		expect(refusedField('rule_name_taken')).toBe('name');
		expect(refusedField('rule_secret_parameter')).toBe('version');
		expect(refusedField('rule_script_archived')).toBe('script');
		for (const code of ['rule_changed', 'rule_limit_reached', 'rule_signed_scripts']) {
			expect(refusedField(code)).toBeNull();
		}
	});
});
