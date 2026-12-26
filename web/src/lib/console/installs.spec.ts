import { describe, expect, it } from 'vitest';
import type { JobInfo, JobState, JobUpdate, OutcomeState } from '#lib/api/types.ts';
import { ConsoleApiError } from './api.ts';
import {
	awaitsReports,
	installBlockedText,
	installEnding,
	installJobDescription,
	installReasonText,
	installRefusalText,
	installStateBadge
} from './installs.ts';

const update: JobUpdate = {
	update_id: 'f0f0f0f0-1111-4222-8333-444444444444',
	revision: 1,
	outcome_id: null,
	reason: null,
	blocked: null,
	outcome: null
};

const reported = (state: OutcomeState, operation: 'install' | 'download' = 'install') =>
	installEnding(
		{
			...update,
			outcome_id: 'an outcome',
			outcome: { operation, state, hresult: null, changed_ms: 1 }
		},
		'finished'
	);

describe('installing by name', () => {
	it('says that an update is installed only when a search has found it (WU-35)', () => {
		const states: OutcomeState[] = [
			'not_started',
			'downloaded',
			'failed',
			'unknown',
			'installed_unverified',
			'restart_pending',
			'verified',
			'not_installed',
			'superseded',
			'unresolved'
		];
		const good = states.filter((state) => reported(state).tone === 'ok');
		expect(good).toEqual(['verified']);
		expect(states.filter((state) => reported(state).label === 'Installed')).toEqual(['verified']);
		// The end of a download never says it, whatever it is.
		expect(states.map((state) => reported(state, 'download').tone)).not.toContain('ok');
	});

	it('keeps apart what was tried, what was not, and what nobody has said (MT-198)', () => {
		expect(installEnding({ ...update, outcome_id: 'an outcome' }, 'finished').label).toBe('Tried');
		expect(installEnding(update, 'running').label).toBe('Waiting');
		expect(installEnding(update, 'interrupted').label).toBe('No answer');
		const late = { ...update, reason: 'out_of_time', blocked: 'paused' };
		expect(installEnding(late, 'finished')).toEqual({
			label: 'Not tried',
			tone: 'warn',
			detail:
				'The time was over before it could begin. Last in the way: somebody paused updates on the PC.'
		});
		const failed = { operation: 'install', state: 'failed', changed_ms: 1 } as const;
		const ending = installEnding(
			{ ...update, outcome_id: 'x', outcome: { ...failed, hresult: 0x8024_0022 } },
			'finished'
		);
		expect(ending.detail).toBe('Windows gave the error 0x80240022.');
	});

	it('looks again as long as the PC can still say something new (MT-198)', () => {
		const is = (state: OutcomeState | null) =>
			awaitsReports([
				update,
				{
					...update,
					outcome_id: 'an outcome',
					outcome: state && { operation: 'install', state, hresult: null, changed_ms: 1 }
				}
			]);
		expect([is(null), is('installed_unverified'), is('restart_pending')]).toEqual([
			true,
			true,
			true
		]);
		expect([is('verified'), is('failed'), awaitsReports([update])]).toEqual([false, false, false]);
		expect(installStateBadge('finished').tone).not.toBe('ok');
		expect(installStateBadge('lost').tone).toBe('critical');
	});

	it('shows a reason that a newer agent gives as it came (PR-232)', () => {
		expect(installReasonText('moon_phase')).toBe('The PC gave the reason “moon_phase”');
		expect(installBlockedText('tides')).toBe('the PC says “tides”');
	});

	it('never lets the state of the job speak for the updates (PR-232)', () => {
		const job = { cancelled_ms: null, refusal_reason: null } as JobInfo;
		const states: JobState[] = ['finished', 'cancelled', 'interrupted'];
		for (const state of states)
			expect(installJobDescription(state, job)).not.toMatch(/install(ed)/);
		expect(installJobDescription('running', { ...job, cancelled_ms: 1 })).toContain('goes on');
		expect(installJobDescription('queued', job)).toContain('Queued');
	});

	it('has words for each refusal, and keeps the server’s own for any other (MT-197)', () => {
		const words = (code: string) =>
			installRefusalText(new ConsoleApiError(409, code, 'The server’s own words.'));
		for (const code of [
			'install_refused',
			'install_unsupported',
			'device_agent_removed',
			'conflict'
		])
			expect(words(code)).not.toBe('The server’s own words.');
		expect(words('busy')).toBe('The server’s own words.');
	});
});
