import { describe, expect, it } from 'vitest';
import {
	CLASSIFICATIONS,
	countUpdateOverrides,
	createEmptyUpdateDraft,
	documentToUpdateDraft,
	formatWindow,
	MAX_WINDOWS,
	newWindow,
	parseCompiledUpdatePolicy,
	UPDATE_SETTINGS,
	updateDraftToDocument,
	updateWarningText
} from './update-policy.ts';

const TENANT_ID = '11111111-1111-4111-8111-111111111111';
const POLICY_ID = 'cccccccc-cccc-4ccc-8ccc-ccccccccccc1';

const FULL = {
	enforcement_mode: { value: 'enforce', locked: true },
	scan_interval_hours: { value: 6 },
	windows_automatic_updates: { value: 'leave' },
	classifications: {
		feature_packs: { value: 'include' },
		tools: { value: 'exclude', locked: true }
	},
	optional_updates: { value: 'include' },
	ring_wait_days: { canary: { value: 0 }, critical: { value: 21, locked: true } },
	ring_approval: { critical: { value: 'manual' } },
	maintenance_windows: {
		value: [{ days: ['tuesday', 'saturday'], start_minute: 1_350, length_minutes: 240 }],
		locked: true
	},
	restart_policy: { value: 'window_only' },
	notice_minutes: { value: 45 },
	snooze_minutes: { value: 15 },
	snooze_limit: { value: 0 },
	notice_message: { value: 'Save your work.\nThe IT team', locked: true },
	away_sessions: { value: 'after_notice' },
	metered_downloads: { value: 'allow' },
	minimum_free_disk_mb: { value: 20_480 },
	licence_terms: { value: 'accept' }
};

describe('the form of a Windows Update policy (WU-53)', () => {
	it('gives back every setting of a document, with its lock', () => {
		const built = updateDraftToDocument(documentToUpdateDraft(FULL));
		expect(built).toEqual({ ok: true, document: FULL });
		expect(countUpdateOverrides(FULL)).toBe(19);
	});

	it('leaves out what is not set, and a list that is not set is not an empty list', () => {
		expect(updateDraftToDocument(createEmptyUpdateDraft())).toEqual({ ok: true, document: {} });
		const draft = createEmptyUpdateDraft();
		draft.windows.isSet = true;
		draft.notice.isSet = true;
		expect(updateDraftToDocument(draft)).toEqual({
			ok: true,
			document: { maintenance_windows: { value: [] }, notice_message: { value: '' } }
		});
	});

	it('names all 13 kinds and the three rings, with the built-in values of WU-53', () => {
		expect(CLASSIFICATIONS).toHaveLength(13);
		expect(CLASSIFICATIONS.filter((kind) => kind.wanted).map((kind) => kind.value)).toEqual([
			'critical_updates',
			'security_updates',
			'update_rollups',
			'updates',
			'service_packs'
		]);
		const builtin = new Map(UPDATE_SETTINGS.map((spec) => [spec.path, spec.builtin]));
		expect(
			['canary', 'standard', 'critical'].map((r) => builtin.get(`ring_wait_days.${r}`))
		).toEqual([0, 7, 14]);
		expect(builtin.get('enforcement_mode')).toBe('observe');
		// Each choice has its built-in value among its options.
		for (const spec of UPDATE_SETTINGS) {
			if (spec.options) expect(spec.options.map((o) => o.value)).toContain(spec.builtin);
		}
	});

	it('refuses numbers outside their bounds and takes the bounds', () => {
		for (const spec of UPDATE_SETTINGS) {
			if (spec.min === undefined || spec.max === undefined) continue;
			for (const [value, isGood] of [
				[spec.min, true],
				[spec.max, true],
				[spec.min - 1, false],
				[spec.max + 1, false],
				['1.5', false]
			] as const) {
				const draft = createEmptyUpdateDraft();
				draft.scalars[spec.path] = { value: String(value), locked: false };
				const built = updateDraftToDocument(draft);
				expect(built.ok, `${spec.path} ${value}`).toBe(isGood);
				if (!built.ok) expect(Object.keys(built.errors)).toEqual([spec.path]);
			}
		}
	});

	it('judges each window by itself (WU-120)', () => {
		const draft = createEmptyUpdateDraft();
		const window = (days: string[], start: string, length: string) => {
			const made = newWindow(draft.windows.list);
			for (const day of days) made.days[day as 'monday'] = true;
			draft.windows.list = [...draft.windows.list, { ...made, start, length }];
		};
		draft.windows.isSet = true;
		window([], '22:00', '240');
		window(['monday'], '', '240');
		window(['monday'], '22:00', '59');
		window(['monday'], '22:00', '1441');
		window(['sunday', 'monday'], '00:00', '60');
		window(['monday', 'sunday'], '00:00', '60');
		window(['friday'], '23:59', '1440');
		const built = updateDraftToDocument(draft);
		expect(built.ok).toBe(false);
		if (built.ok) return;
		expect(Object.keys(built.errors).sort()).toEqual(
			['1.days', '2.start', '3.length', '4.length', '6'].map((id) => `maintenance_windows.${id}`)
		);
		expect(built.errors['maintenance_windows.6']).toMatch(/twice/);

		draft.windows.list = draft.windows.list.filter((one) => [5, 7].includes(one.id));
		expect(updateDraftToDocument(draft)).toEqual({
			ok: true,
			document: {
				maintenance_windows: {
					value: [
						{ days: ['monday', 'sunday'], start_minute: 0, length_minutes: 60 },
						{ days: ['friday'], start_minute: 1_439, length_minutes: 1_440 }
					]
				}
			}
		});
	});

	it('takes 14 windows and not 15', () => {
		const draft = createEmptyUpdateDraft();
		draft.windows.isSet = true;
		for (let i = 0; i < MAX_WINDOWS; i += 1) {
			const made = newWindow(draft.windows.list);
			made.days.monday = true;
			made.start = `${String(i).padStart(2, '0')}:00`;
			draft.windows.list = [...draft.windows.list, made];
		}
		expect(updateDraftToDocument(draft).ok).toBe(true);
		const last = newWindow(draft.windows.list);
		last.days.sunday = true;
		draft.windows.list = [...draft.windows.list, last];
		expect(updateDraftToDocument(draft)).toMatchObject({
			ok: false,
			errors: { maintenance_windows: 'At most 14 windows.' }
		});
	});

	it('counts the notice in bytes and takes no control character but a line feed', () => {
		const wordsOf = (text: string) => {
			const draft = createEmptyUpdateDraft();
			draft.notice = { isSet: true, locked: false, text };
			return updateDraftToDocument(draft).ok;
		};
		expect(wordsOf('é'.repeat(250))).toBe(true);
		expect(wordsOf('é'.repeat(250) + 'a')).toBe(false);
		expect(wordsOf('one\ntwo\r\nthree')).toBe(true);
		expect(wordsOf('one\ttwo')).toBe(false);
		expect(wordsOf('one\u0085two')).toBe(false);
	});

	it('has words for windows and for every warning (WU-119)', () => {
		expect(
			formatWindow({ days: ['tuesday', 'saturday'], start_minute: 1_350, length_minutes: 90 })
		).toBe('Tue, Sat from 22:30 for 1 h 30 min');
		const warnings = [
			'no_window',
			'no_restart_in_window',
			'one_install_per_window',
			'never_restarts'
		] as const;
		expect(new Set(warnings.map(updateWarningText)).size).toBe(4);
	});
});

describe('a compiled Windows Update policy (PR-194)', () => {
	const builtin = { level: 'builtin', policy_version: 1 };
	const tenant = { level: 'tenant', target: TENANT_ID, policy_id: POLICY_ID, policy_version: 2 };
	const doc = {
		sources: [
			{ family: 'defender', ...builtin },
			{ family: 'windows_update', ...tenant }
		],
		families: {
			windows_update: {
				schema_version: '1.0',
				settings: {
					ring: { value: 'critical' },
					enforcement_mode: { value: 'enforce', source: tenant },
					scan_interval_hours: {
						value: 6,
						source: tenant,
						lock: { value: 6, source: tenant },
						refused: [{ value: 12, source: builtin }]
					},
					ring_wait_days: { critical: { value: 14, source: builtin } },
					maintenance_windows: { value: [], source: builtin },
					notice_message: { value: '<b>Hello</b>', source: tenant },
					update_decisions: { 'kb:5031234': {}, 'kb:1': {} },
					later_setting: { value: 1, source: builtin }
				}
			}
		}
	};

	it('shows each value with its source, lock and refused values', () => {
		const parsed = parseCompiledUpdatePolicy(doc);
		expect(parsed).toMatchObject({ ring: 'critical', decisionCount: 2, schemaVersion: '1.0' });
		expect(parsed?.sources.map((source) => source.level)).toEqual(['tenant']);
		const rows = new Map(parsed?.rows.map((row) => [row.path, row]));
		expect([...rows.keys()].sort()).toEqual([
			'enforcement_mode',
			'maintenance_windows',
			'notice_message',
			'ring_wait_days.critical',
			'scan_interval_hours'
		]);
		expect(rows.get('enforcement_mode')?.valueText).toBe('Patch by these rules');
		expect(rows.get('scan_interval_hours')).toMatchObject({
			valueText: '6 hours',
			lock: { valueText: '6 hours' },
			refused: [{ valueText: '12 hours' }],
			isOverridden: true
		});
		expect(rows.get('ring_wait_days.critical')?.isOverridden).toBe(false);
		expect(rows.get('maintenance_windows')?.valueText).toBe('None');
		expect(rows.get('notice_message')?.valueText).toBe('<b>Hello</b>');
	});

	it('is null for a device whose agent takes none', () => {
		expect(parseCompiledUpdatePolicy({ families: { defender: {} } })).toBeNull();
		expect(parseCompiledUpdatePolicy(null)).toBeNull();
	});
});
