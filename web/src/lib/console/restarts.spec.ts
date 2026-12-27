import { describe, expect, it } from 'vitest';
import type { JobInfo, JobRestart, JobState } from '#lib/api/types.ts';
import { ConsoleApiError } from './api.ts';
import { canCancelJob } from './permissions.ts';
import {
	isServer,
	lastRestartText,
	restartBadge,
	restartBlockedText,
	restartJobDescription,
	restartNowText,
	restartReasonText,
	restartRefusalText
} from './restarts.ts';

const end = (more: Partial<JobRestart>): JobRestart => ({
	away_sessions: 'wait',
	result: null,
	reason: null,
	blocked: null,
	error: null,
	...more
});

const job = (
	state: JobState,
	more: Partial<JobRestart> = {},
	cancelled_ms: number | null = null,
	cancel_resolved_ms: number | null = null
) =>
	({
		state,
		restart: end(more),
		cancelled_ms,
		cancel_resolved_ms,
		refusal_reason: null
	}) as JobInfo;

const STATES: JobState[] = [
	'queued',
	'sent',
	'acknowledged',
	'granted',
	'running',
	'finished',
	'interrupted',
	'failed_to_start',
	'cancelled',
	'expired'
];

describe('restarting on request', () => {
	it('says that the PC has restarted only when the PC said so (MT-264)', () => {
		for (const state of STATES) {
			for (const result of [null, 'not_observed', 'not_restarted', 'something_newer']) {
				const asked = job(state, { result, reason: 'out_of_time' });
				const badge = restartBadge(state, asked.restart);
				expect(badge.label, `${state} ${result}`).not.toBe('Restarted');
				expect(badge.tone, `${state} ${result}`).not.toBe('ok');
				expect(restartJobDescription(state, asked)).not.toContain('has restarted');
			}
		}
		expect(restartBadge('finished', end({ result: 'restarted' }))).toEqual({
			label: 'Restarted',
			tone: 'ok'
		});
		expect(restartJobDescription('finished', job('finished', { result: 'restarted' }))).toBe(
			'The PC has restarted.'
		);
	});

	it('names what was in the way last, and what Windows said', () => {
		const late = { result: 'not_restarted', reason: 'out_of_time' };
		expect(
			restartJobDescription(
				'finished',
				job('finished', { ...late, blocked: 'restart_refused', error: 1190 })
			)
		).toBe(
			'The PC did not restart. The time was over before it could restart. Last in the way: Windows refused to restart. Windows gave the error 0x000004A6.'
		);
	});

	it('says how a request stands, with the people that the PC counts (PR-303)', () => {
		const now = {
			state: 'pending',
			until_ms: null,
			snoozes_used: 0,
			problem: null,
			signed_in: null,
			away: null
		};
		expect(restartNowText(now)).toBe('It waits until it may show the notice.');
		expect(
			restartNowText({ ...now, problem: 'session_away', signed_in: 1, away: 1, snoozes_used: 2 })
		).toBe(
			'It waits for somebody who is away. 1 person is signed in, 1 of them away. More time was asked for 2 times.'
		);
		expect(restartNowText({ ...now, state: 'restarting' })).toBe('The PC is about to restart.');
	});

	it('says which restart was OwnRMM’s and that a later start was not (PR-304)', () => {
		const last = { kind: 'policy', asked_ms: 0, result: 'restarted', started_again: false };
		expect(lastRestartText(null)).toBe('None that its agent knows of');
		expect(lastRestartText(last)).toMatch(/by its policy\.$/);
		for (const started_again of [false, null]) {
			expect(lastRestartText({ ...last, started_again })).not.toContain('OwnRMM did not ask');
		}
		expect(lastRestartText({ ...last, kind: 'request', started_again: true })).toMatch(
			/because an operator asked for it\. The PC has started again since then\. OwnRMM did not ask Windows for that: an update that was finishing, a script or a person can have caused it\.$/
		);
		const unseen = { ...last, result: 'not_observed', started_again: null };
		expect(lastRestartText(unseen)).toMatch(/did not see the PC restart\.$/);
		expect(lastRestartText({ ...unseen, started_again: true })).toMatch(
			/It has started since, and nobody knows why\.$/
		);
	});

	it('has words for every reason and shows one that it does not know as it came', () => {
		const reasons = [
			'observe',
			'no_policy',
			'managed_elsewhere',
			'unknown_setting',
			'too_many',
			'cancelled',
			'out_of_time',
			'notice_too_long'
		];
		const blocked = [
			'settling',
			'boot_unnamed',
			'work_running',
			'windows_busy',
			'session_away',
			'snoozed',
			'notice_failed',
			'restart_refused',
			'too_little_time'
		];
		for (const one of reasons) expect(restartReasonText(one)).not.toContain('“');
		for (const one of blocked) expect(restartBlockedText(one)).not.toContain('“');
		expect(restartReasonText('<b>new</b>')).toContain('“<b>new</b>”');
		expect(restartBlockedText('newer')).toContain('“newer”');
	});

	it('knows a server by the name that the PC gave, and does not guess', () => {
		const named = (name: string) =>
			isServer({ os: { data: { os: { name } } } } as Parameters<typeof isServer>[0]);
		expect(named('Windows Server 2019 Standard')).toBe(true);
		expect(named('Windows 11 Pro')).toBe(false);
		expect(named('Observer OS')).toBe(false);
		expect(named('')).toBeNull();
		expect(isServer({ os: null })).toBeNull();
	});

	it('lets a technician cancel one, and an auditor not (MT-262)', () => {
		const session = (role: 'technician' | 'auditor') =>
			({
				operator: { is_super_admin: false },
				tenants: [{ tenant_id: 't', role }]
			}) as unknown as Parameters<typeof canCancelJob>[0];
		const asked = { ...job('running'), kind: 'restart' as const };
		expect(canCancelJob(session('technician'), 't', false, asked)).toBe(true);
		expect(canCancelJob(session('auditor'), 't', false, asked)).toBe(false);
	});

	it('explains a refusal and keeps the server’s words for what it does not know', () => {
		const text = (code: string) =>
			restartRefusalText(new ConsoleApiError(409, code, 'The server’s own words.'));
		for (const code of ['restart_refused', 'restart_open', 'restart_unsupported', 'conflict'])
			expect(text(code)).not.toBe('The server’s own words.');
		expect(text('something_newer')).toBe('The server’s own words.');
	});

	it('distinguishes cancellation request from delivery/resolution across restart states (F255, PR-148, PR-156, PR-301, WU-177.5)', () => {
		const requestedAt = 1_700_000_000_000;
		const resolvedAt = 1_700_000_005_000;

		// Pending cancel on queued / granted / running must never claim "Cancelled. The PC does not restart".
		const queuedPending = restartJobDescription('queued', job('queued', {}, requestedAt, null));
		expect(queuedPending).toMatch(/cancellation.*requested/i);
		expect(queuedPending).toMatch(/awaiting delivery and resolution/i);

		const grantedPending = restartJobDescription('granted', job('granted', {}, requestedAt, null));
		expect(grantedPending).toMatch(/cancellation has been requested/i);
		expect(grantedPending).toMatch(/awaiting delivery and resolution/i);
		expect(grantedPending).toContain('reaches the PC before Windows accepts it');
		expect(grantedPending).not.toMatch(/^Cancelled\./);

		const runningPending = restartJobDescription('running', job('running', {}, requestedAt, null));
		expect(runningPending).toMatch(/cancellation has been requested/i);
		expect(runningPending).toMatch(/awaiting delivery and resolution/i);
		expect(runningPending).toContain('reaches the PC before Windows accepts it');
		expect(runningPending).not.toMatch(/^Cancelled\./);
		expect(runningPending).not.toContain('The PC does not restart');

		// Late restarted outcome after cancellation request (unresolved and resolved).
		const lateRestartedUnresolved = restartJobDescription(
			'finished',
			job('finished', { result: 'restarted' }, requestedAt, null)
		);
		expect(lateRestartedUnresolved).toContain('The PC has restarted');
		expect(lateRestartedUnresolved).toMatch(/cancellation was requested/i);
		expect(lateRestartedUnresolved).toMatch(/resolution has not been recorded/i);

		const lateRestartedResolved = restartJobDescription(
			'finished',
			job('finished', { result: 'restarted' }, requestedAt, resolvedAt)
		);
		expect(lateRestartedResolved).toContain('The PC has restarted');
		expect(lateRestartedResolved).toMatch(/before a cancellation request took effect/i);

		// Unreadable finished outcome with pending cancel.
		const lateFinishedUnresolved = restartJobDescription(
			'finished',
			job('finished', {}, requestedAt, null)
		);
		expect(lateFinishedUnresolved).toMatch(/cancellation was requested/i);
		expect(lateFinishedUnresolved).toMatch(/resolution has not been recorded/i);

		// Pre-grant cancel: unresolved cleanup vs resolved.
		const cancelledUnresolved = restartJobDescription(
			'cancelled',
			job('cancelled', {}, requestedAt, null)
		);
		expect(cancelledUnresolved).toMatch(/cancelled before starting/i);
		expect(cancelledUnresolved).toMatch(/awaiting delivery and resolution/i);

		const cancelledResolved = restartJobDescription(
			'cancelled',
			job('cancelled', {}, requestedAt, resolvedAt)
		);
		expect(cancelledResolved).toBe('Cancelled.');

		// Healthy non-cancelled controls remain unchanged.
		expect(restartJobDescription('granted', job('granted'))).toBe('The PC may begin.');
		expect(restartJobDescription('running', job('running'))).toBe(
			'The PC is telling the people who are signed in, or waits until it may restart.'
		);
		expect(restartJobDescription('finished', job('finished', { result: 'restarted' }))).toBe(
			'The PC has restarted.'
		);
	});
});
