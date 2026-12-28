import { describe, expect, it } from 'vitest';
import type {
	OfferedUpdateInfo,
	UpdateDecisionEffect,
	UpdateDecisionInfo,
	WindowsHoldInfo
} from '#lib/api/types.ts';
import { ConsoleApiError } from './api.ts';
import {
	agentsText,
	DEPENDS_ON_AGENT,
	blockedText,
	causeText,
	coversUpdate,
	decisionsAbout,
	evidenceText,
	HOLD_WARNING,
	holdLine,
	holdText,
	hresultText,
	kbList,
	keyLabel,
	limitCaution,
	limitText,
	makeTarget,
	notReached,
	outerEffectText,
	parseUpdateKey,
	reasonError,
	refusalText,
	tenantPreview,
	updateTitle
} from './updates.ts';

const UPDATE_ID = 'f0f0f0f0-1111-4222-8333-444444444444';
const DAY = Date.UTC(2026, 11, 8);

const update: OfferedUpdateInfo = {
	update_id: UPDATE_ID,
	revision: 201,
	title: '2026-12 Cumulative Update',
	kbs: [5_031_234],
	kbs_truncated: false,
	classification: 'security_updates',
	severity: 'critical',
	optional: false,
	beta: false,
	evidence: { kind: 'published', at_ms: DAY }
};

const effect: UpdateDecisionEffect = {
	device_count: 5,
	rings: { canary: 1, standard: 3, critical: 1 },
	without_snapshot_count: 0,
	stale_snapshot_count: 0,
	not_judged_count: 0,
	unsupported_agent_count: 0,
	observing_count: 0,
	offered_count: 4,
	changes: [],
	changes_truncated: false,
	voided: [],
	limits: [],
	limits_truncated: false
};

function decision(key: string): UpdateDecisionInfo {
	return {
		id: `id of ${key}`,
		key,
		target: { level: 'tenant' },
		decision: 'hold',
		through_revision: null,
		released_through_ms: null,
		locked: false,
		reason: 'Broke the scanner',
		version: 1,
		decided_by: UPDATE_ID,
		decided_ms: DAY
	};
}

describe('keys (WU-60)', () => {
	it('says on how many PCs a policy counts, and nothing where it counts on all (MT-265)', () => {
		expect(agentsText({ pcs: 0, acting: 0 })).toBe(DEPENDS_ON_AGENT);
		expect(agentsText({ pcs: 12, acting: 0 })).toMatch(/^No agent in this tenant installs/);
		expect(agentsText({ pcs: 12, acting: 5 })).toContain('count on 5 of 12 PCs');
		expect(agentsText({ pcs: 12, acting: 12 })).toBeNull();
	});

	it('reads a number in the usual ways and an identifier in any case', () => {
		for (const text of ['KB5031234', 'kb 5031234', ' 5031234 ', 'Kb5031234']) {
			expect(parseUpdateKey(text)).toBe('kb:5031234');
		}
		expect(parseUpdateKey(UPDATE_ID.toUpperCase())).toBe(`update:${UPDATE_ID}`);
		expect(parseUpdateKey('4294967295')).toBe('kb:4294967295');
	});

	it('refuses everything else', () => {
		for (const text of ['', 'KB', '0', 'KB05031234', '-1', '4294967296', '12a', 'x'.repeat(36)]) {
			expect(parseUpdateKey(text), text).toBeNull();
		}
	});

	it('finds the decisions about an update by its identifier and by its numbers', () => {
		const all = ['kb:5031234', 'kb:1', `update:${UPDATE_ID}`, 'update:other'].map(decision);
		expect(decisionsAbout(update, all).map((one) => one.key)).toEqual([
			'kb:5031234',
			`update:${UPDATE_ID}`
		]);
		expect(keyLabel('kb:5031234')).toBe('KB5031234');
	});
});

describe('what a decision covers (WU-62)', () => {
	it('an approval ends at its limit, and a hold or a decline has none', () => {
		const approve = (limit: Partial<UpdateDecisionInfo>) => ({
			...decision('kb:5031234'),
			decision: 'approve' as const,
			...limit
		});
		expect(coversUpdate(approve({ through_revision: 201 }), update)).toBe('yes');
		expect(coversUpdate(approve({ through_revision: 200 }), update)).toBe('no');
		expect(coversUpdate(approve({ released_through_ms: DAY }), update)).toBe('depends');
		expect(coversUpdate(approve({ released_through_ms: DAY - 1 }), update)).toBe('no');
		const fromWsus = { ...update, evidence: { kind: 'server_deployed' as const, at_ms: DAY } };
		expect(coversUpdate(approve({ released_through_ms: DAY - 1 }), fromWsus)).toBe('depends');
		const undated = { ...update, evidence: null };
		expect(coversUpdate(approve({ released_through_ms: DAY }), undated)).toBe('depends');
		expect(coversUpdate(approve({ through_revision: 201 }), undated)).toBe('yes');
		expect(coversUpdate(decision('kb:5031234'), undated)).toBe('yes');
	});
});

describe('words', () => {
	it('says for a withdrawal what changes, and for a decision how it compares (WU-96)', () => {
		expect(outerEffectText('widens', true)).toMatch(/they allow more than now/);
		expect(outerEffectText('narrows', true)).toMatch(/they allow less than now/);
		expect(outerEffectText('same', true)).toMatch(/they allow as much as now/);
		expect(outerEffectText('widens', false)).toMatch(/more than the wider levels do/);
	});

	it('takes a reason of 1 to 500 characters on one line (WU-59)', () => {
		expect(reasonError('ok')).toBeNull();
		expect(reasonError('😀'.repeat(500))).toBeNull();
		for (const text of ['', '   ', 'a\nb', 'x'.repeat(501)])
			expect(reasonError(text)).not.toBeNull();
	});

	it('says what kind of date a release has (WU-48, WU-121)', () => {
		expect(evidenceText(update.evidence)).toBe('2026-12-08');
		expect(evidenceText({ kind: 'server_deployed', at_ms: DAY })).toMatch(/WSUS/);
		expect(evidenceText(null)).toBe('Unknown');
		expect(limitText({ through_revision: 201, released_through_ms: null })).toBe(
			'up to revision 201'
		);
		expect(limitText({ through_revision: null, released_through_ms: DAY })).toBe(
			'released up to 2026-12-08'
		);
		expect(limitText({ through_revision: null, released_through_ms: null })).toBeNull();
	});

	it('warns of a limit that one PC reports, and of a date from a WSUS server', () => {
		const one = {
			through_revision: 9,
			released_through_ms: null,
			device_count: 1,
			wsus_device_count: 0
		};
		const most = { ...one, through_revision: 2, device_count: 40 };
		expect(limitCaution(most, [most, one])).toBeNull();
		expect(limitCaution(one, [most, one])).toMatch(/Only one PC/);
		expect(limitCaution({ ...most, wsus_device_count: 3 }, [most])).toBeNull();
		const dated = { ...most, through_revision: null, released_through_ms: DAY };
		expect(limitCaution({ ...dated, wsus_device_count: 3 }, [dated])).toMatch(
			/^3 of 40 PCs have this date from a WSUS server/
		);
		expect(limitCaution(dated, [dated])).toBeNull();
	});

	it('names an update without a title and one with many numbers', () => {
		expect(updateTitle({ ...update, title: '' })).toBe('Untitled update f0f0f0f0');
		expect(kbList({ ...update, kbs: [1, 2], kbs_truncated: true })).toBe('KB1, KB2 and more');
		expect(kbList({ ...update, kbs: [] })).toBe('No KB number');
	});

	it('explains a setting that decided, also one that a later server names', () => {
		expect(causeText({ kind: 'setting', setting: 'ring_wait_days' })).toMatch(/wait/);
		expect(causeText({ kind: 'setting', setting: 'optional_updates' })).toBe('Optional updates');
		expect(causeText({ kind: 'setting', setting: 'later' })).toBe('later');
		expect(causeText(null)).toBe('Not known here');
		expect(hresultText(0x8024_402c)).toBe('0x8024402C');
	});

	it('has its own words for each refusal, and keeps the server’s for the rest', () => {
		const codes = [
			'conflict',
			'update_not_reported',
			'update_decisions_full',
			'update_policy_full',
			'update_exceptions_full',
			'update_reason',
			'update_limit',
			'device_revoked',
			'permission_denied',
			'rate_limited'
		];
		const texts = codes.map((code) => refusalText(new ConsoleApiError(409, code, 'server', 7)));
		expect(new Set(texts).size).toBe(codes.length);
		expect(texts).not.toContain('server');
		expect(texts.at(-1)).toMatch(/7 s/);
		expect(refusalText(new ConsoleApiError(503, 'busy', 'server', null))).toBe('server');
	});
});

describe('a preview (WU-95, WU-125)', () => {
	it('says nothing when everything is reached, and names each kind of gap', () => {
		expect(notReached(effect, 0)).toEqual([]);
		const lines = notReached(
			{
				...effect,
				not_judged_count: 1,
				unsupported_agent_count: 2,
				observing_count: 3,
				without_snapshot_count: 4,
				stale_snapshot_count: 1
			},
			6
		);
		expect(lines).toHaveLength(6);
		expect(lines[0]).toMatch(/^6 PCs would keep/);
		expect(lines[1]).toMatch(/^1 PC is not in the counts/);
		expect(lines[2]).toMatch(/^2 PCs are running/);
	});

	it('cannot be confirmed if it changes nothing, or approves what nobody reports', () => {
		const answer = {
			tenant_revision: 4,
			global_version: 2,
			decision: null,
			is_in_force: false,
			through_revision: null,
			released_through_ms: null,
			outer_effect: null,
			refused_by: null,
			effect,
			changed_device_count: 0,
			kept_device_count: 0,
			protection: {
				signed_script_mode: false,
				exceptions_list_valid: false,
				needs_signature: false,
				covered_by_tenant_exceptions: false,
				weakened_device_count: 0,
				protected_weakened_device_count: 0,
				affected_devices: [],
				affected_devices_truncated: false,
				required_exceptions: [],
				required_exceptions_truncated: false,
				unsignable_settings: []
			}
		};
		const seen = tenantPreview(answer);
		expect(seen.base).toEqual({ tenantRevision: 4, globalVersion: 2 });
		expect(blockedText(seen, 'approve')).toMatch(/No PC/);
		expect(blockedText(seen, 'hold')).toBeNull();
		expect(blockedText(seen, 'withdraw')).toBeNull();
		const same = tenantPreview({ ...answer, is_in_force: true });
		expect(blockedText(same, 'decline')).toMatch(/already/);
		expect(blockedText(same, 'withdraw')).toBeNull();
	});

	it('makes no target of an empty choice', () => {
		expect(makeTarget('tenant', '')).toEqual({ level: 'tenant' });
		expect(makeTarget('ring', 'critical')).toEqual({ level: 'ring', ring: 'critical' });
		expect(makeTarget('ring', 'other')).toBeNull();
		for (const level of ['site', 'tag', 'device'] as const) {
			expect(makeTarget(level, '')).toBeNull();
			expect(makeTarget(level, UPDATE_ID)).not.toBeNull();
		}
	});
});

describe("Windows' own updating (WU-169)", () => {
	const at_ms = new Date(2027, 1, 9, 12).getTime();
	const day = /February|2027/;
	const hold = (
		state: WindowsHoldInfo['state'],
		reason: string | null = null
	): WindowsHoldInfo => ({
		state,
		reason,
		at_ms: state === 'none' || state === 'held' ? null : at_ms
	});

	it('says plainly that Windows may restart the PC now, since when, why, and what brings the hold back', () => {
		for (const [reason, why] of [
			['limit', 'installed nothing on it for 45 days'],
			['removed', 'took it away'],
			['a_later_word', 'no longer read']
		] as const) {
			const { tone, label, text } = holdText(hold('gone', reason));
			expect(tone).toBe('critical');
			expect(label).toBe('Windows may restart this PC by itself');
			expect(text).toMatch(day);
			expect(text).toContain(why);
			expect(text).toContain('once OwnRMM has installed an update successfully on this PC');
			expect(text).toContain('A new policy or a new connection does not bring it back');
			expect(holdLine(hold('gone', reason))).toMatch(day);
		}
	});

	it('warns before that, with the day and the reason', () => {
		const missing = holdText(hold('ending', 'update_missing'));
		expect(missing.tone).toBe('warn');
		expect(missing.label).toMatch(day);
		expect(missing.text).toContain('held or declined');
		expect(missing.text).toContain('may restart the PC');
		expect(holdText(hold('ending', 'no_complete_scan')).text).toContain('no search for updates');
		expect(holdLine(hold('ending', 'no_complete_scan'))).toContain('no search');
		const unheard = holdText(hold('unheard'));
		expect(unheard.text).toContain('also without its agent');
		expect(unheard.tone).toBe('warn');
		const overdue = holdText(hold('overdue'));
		expect(overdue.tone).toBe('critical');
		expect(overdue.text).toContain('has not said so itself');
		expect(holdLine(hold('overdue'))).toMatch(day);
		// Nobody knows whose values are left there.
		expect(holdText(hold('gone', 'record_lost')).text).toContain('AUOptions');
	});

	it('does not break on a word of a newer server', () => {
		const later = holdText(hold('a_later_state' as WindowsHoldInfo['state']));
		expect(later.label).toBe('Not known');
	});

	it('is quiet while nothing is near', () => {
		// The hold is against Windows itself, and not against a person who asks for updates.
		expect(holdText(hold('held')).text).toContain('Check for updates');
		expect(holdText(hold('held')).tone).toBe('ok');
		expect(holdText(hold('none')).tone).toBe('neutral');
		expect(holdLine(hold('held'))).toBe('');
	});

	it('says before a hold or a decline what Windows does after 45 days', () => {
		expect(HOLD_WARNING).toContain('45 days');
		expect(HOLD_WARNING).toContain('just this update');
		expect(HOLD_WARNING).toContain('may restart');
	});
});
