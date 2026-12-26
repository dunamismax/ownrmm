import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';
import type {
	AgentRolloutResponse,
	AgentRolloutTargetInfo,
	DeviceAgentUpdateResponse,
	RolloutTargetState,
	SessionInfo
} from '#lib/api/types.ts';
import { ApiClient, ConsoleApiError, type StepUpPromptContext } from './api.ts';
import {
	changeRollout,
	listTargets,
	readDeviceAgentUpdate,
	setAside,
	startRollout
} from './rollout-api.ts';
import {
	asidePc,
	barredReason,
	beginsText,
	knowsBeginning,
	CANNOT_SERVE,
	canRollOutAgent,
	canSetAside,
	orderedCounts,
	outcomeLabel,
	parseWaitingHours,
	passedOverText,
	reasonText,
	rolloutRefusal,
	situation,
	startBlocked,
	startWarning,
	targetBadge,
	targetDetail
} from './rollouts.ts';

const START = Date.UTC(2026, 11, 26, 8);
const OPEN = { state: 'running' as const, waiting_hours: 24 };

function rollout(change: Partial<AgentRolloutResponse> = {}): AgentRolloutResponse {
	return {
		rollout: {
			id: 'a0a0a0a0-0000-4000-8000-000000000001',
			version: '1.4.0',
			state: 'running',
			waiting_hours: 24,
			reason: 'Monthly release',
			started_by: 'b0b0b0b0-0000-4000-8000-000000000001',
			started_ms: START,
			changed_by: null,
			changed_ms: START
		},
		rings: [
			{ ring: 'canary', opened_ms: START, counts: [], blocking: 2 },
			{ ring: 'standard', opened_ms: null, counts: [], blocking: 9 },
			{ ring: 'critical', opened_ms: null, counts: [], blocking: 1 }
		],
		is_stopped: false,
		is_proven: false,
		is_program_missing: false,
		...change
	};
}

function pc(change: Partial<AgentRolloutTargetInfo> = {}): AgentRolloutTargetInfo {
	return {
		tenant_id: 'c0c0c0c0-0000-4000-8000-000000000001',
		tenant_name: 'Harbour Clinic',
		device_id: 'd0d0d0d0-0000-4000-8000-000000000001',
		hostname: 'HARBOUR-DESK-01',
		agent_version: '1.3.0',
		last_seen_ms: START,
		ring: 'canary',
		state: 'waiting',
		reason: null,
		offers: 0,
		offered_ms: null,
		installed_ms: null,
		has_passed: false,
		is_gone: false,
		is_blocking: true,
		aside_by: null,
		aside_ms: null,
		aside_reason: null,
		...change
	};
}

const texts = (detail: AgentRolloutResponse, canServe = true) =>
	situation(detail, canServe).map((line) => line.text);

describe('agent rollouts (P4.5d3)', () => {
	it('MT-193: only a super administrator sees them', () => {
		const session = (is_super_admin: boolean) =>
			({ operator: { is_super_admin }, tenants: [{ role: 'tenant_admin' }] }) as SessionInfo;
		expect(canRollOutAgent(session(true))).toBe(true);
		expect(canRollOutAgent(session(false))).toBe(false);
		expect(canRollOutAgent(null)).toBe(false);
	});

	it('UP-33: names the PCs that hold the next ring up, and only those of the open rings', () => {
		expect(texts(rollout())).toEqual([
			'2 PCs hold the ring Standard up. It opens when each of them has passed or is set aside.',
			'No PC of the ring Canary counts as passed at the moment, and one has to.'
		]);
		const [canary, standard, critical] = rollout().rings;
		if (!canary || !standard || !critical) throw new Error('three rings');
		const open = { ...standard, opened_ms: START };
		expect(texts(rollout({ is_proven: true, rings: [canary, open, critical] }))[0]).toMatch(
			/^11 PCs hold the ring Critical up/
		);
		const quiet = { ...canary, blocking: 0 };
		expect(texts(rollout({ is_proven: true, rings: [quiet, standard, critical] }))).toEqual([
			'Nothing holds the ring Standard up. The server opens it by itself, within minutes.'
		]);
		// Every canary was set aside: nothing blocks, and the ring stays closed all the same (Q-200).
		expect(texts(rollout({ rings: [quiet, standard, critical] }))).toEqual([
			'No PC of the ring Canary counts as passed at the moment, so the ring Standard does not open. If none can pass any more, end the rollout.'
		]);
		const last = { ...critical, opened_ms: START };
		expect(
			texts(rollout({ is_proven: true, rings: [quiet, { ...open, blocking: 0 }, last] }))
		).toEqual(['Every ring is open. 1 PC has not passed yet.']);
	});

	it('UP-36, UP-40: a stop comes first, and a pause promises nothing', () => {
		const stopped = rollout({ is_stopped: true });
		expect(situation(stopped, true)[0]).toMatchObject({ tone: 'critical' });
		expect(texts(stopped)[0]).toContain('No PC in any ring is offered anything');
		const paused = rollout({ is_proven: true });
		paused.rollout.state = 'paused';
		paused.rings.forEach((ring) => (ring.blocking = 0));
		expect(texts(paused)).toEqual([
			'Paused. Nothing is offered and no ring opens. Updates that have begun go on.'
		]);
		for (const state of ['finished', 'ended'] as const) {
			const over = rollout({ is_stopped: true });
			over.rollout.state = state;
			expect(situation(over, false)).toHaveLength(1);
		}
	});

	it('UP-37, UP-40: promises what the server does by itself only while it does it', () => {
		const [canary, standard, critical] = rollout().rings;
		if (!canary || !standard || !critical) throw new Error('three rings');
		const quiet = [canary, standard, critical].map((ring) => ({
			...ring,
			opened_ms: START,
			blocking: 0
		}));
		const all = rollout({ is_proven: true, rings: quiet });
		expect(texts(all)).toEqual([
			'Every ring is open, and nothing is left to wait for. The server finishes the rollout by itself.'
		]);
		const closed = rollout({ is_proven: true, rings: [quiet[0] ?? canary, standard, critical] });
		const paused = (detail: AgentRolloutResponse) => ({
			...detail,
			rollout: { ...detail.rollout, state: 'paused' as const }
		});
		for (const detail of [all, closed]) {
			for (const words of [
				texts(detail, false),
				texts(paused(detail)),
				texts(paused(detail), false)
			]) {
				expect(words.join(' ')).not.toMatch(/by itself/);
				expect(words.length).toBeGreaterThan(0);
			}
		}

		// A laptop in a drawer that was set aside keeps the rollout open, and with it the place of the next one.
		const aside = { state: 'waiting' as const, has_passed: false, is_set_aside: true, pcs: 2 };
		const drawer = rollout({
			is_proven: true,
			rings: quiet.map((ring) => (ring.ring === 'standard' ? { ...ring, counts: [aside] } : ring))
		});
		expect(texts(drawer)).toHaveLength(1);
		expect(texts(drawer)[0]).toContain('2 PCs that are set aside may still get the version');
		// One that went back gets nothing any more, so it keeps nothing open.
		const over = rollout({
			is_proven: true,
			rings: quiet.map((ring) => ({ ...ring, counts: [{ ...aside, state: 'rolled_back' }] }))
		});
		expect(texts(over)[0]).toContain('finishes the rollout by itself');
	});

	it('UP-23: a PC that kept the version because the old program was damaged did not go back', () => {
		const kept = pc({ state: 'rolled_back', reason: 'no_predecessor' });
		expect(targetBadge(kept)).toEqual({ label: 'Never proved it', tone: 'critical' });
		expect(targetBadge({ ...kept, reason: 'exited' }).label).toBe('Went back by itself');
		// Where the reason is not known, the words fit both.
		expect(targetBadge({ ...kept, reason: null }).label).toBe('Went back, or never proved it');
		expect(reasonText('rolled_back', null)).toContain(
			'or runs it only because the old program was damaged'
		);
		const outcome = { state: 'installed' as const, version: '1.4.0', reported_ms: START };
		expect(outcomeLabel({ ...outcome, reason: 'no_predecessor' }).tone).toBe('warn');
		expect(outcomeLabel({ ...outcome, reason: null }).tone).toBe('ok');
	});

	it('PR-210: says so when the server can hand out nothing', () => {
		expect(texts(rollout({ is_program_missing: true }), false)).toContain(CANNOT_SERVE);
		expect(texts(rollout({ is_program_missing: true }), true)[0]).toContain(
			'not in the release store'
		);
	});

	it('UP-34: an installed PC has not passed, and says when it can', () => {
		const installed = pc({ state: 'installed', installed_ms: START });
		expect(targetBadge(installed).label).toBe('Installed, not passed yet');
		expect(targetDetail(installed, OPEN)).toContain(new Date(START + 86_400_000).toLocaleString());
		expect(targetBadge({ ...installed, has_passed: true })).toEqual({
			label: 'Passed',
			tone: 'ok'
		});
		expect(targetDetail({ ...installed, has_passed: true }, OPEN)).toBeNull();
		// Seen for long enough, and then not for a week (UP-33, item 4), or gone before that.
		const later = { ...installed, last_seen_ms: START + 2 * 86_400_000 };
		expect(targetDetail(later, OPEN)).toContain('not seen in the last 7 days');
		expect(targetDetail({ ...installed, is_gone: true }, OPEN)).toContain('cannot pass any more');
		// Of one that is over, nothing is promised.
		expect(targetDetail(later, { ...OPEN, state: 'ended' })).toBeNull();
	});

	it('knows every reason that this version of the agent can give, and shows another one as it is', () => {
		const source = (name: string) =>
			readFileSync(
				fileURLToPath(new URL(`../../../../crates/ownrmm-proto/src/${name}.rs`, import.meta.url)),
				'utf8'
			);
		const reasonsOf = (text: string, kind: string) => {
			const block = text.split(`impl ${kind} {`)[1]?.split('\n}\n')[0] ?? '';
			return [...block.matchAll(/Self::\w+(?:\(_\))? => "([a-z_]+)"/g)].map(
				(match) => match[1] ?? ''
			);
		};
		const update = source('update');
		// What a refusal becomes in a rollout (UP-34).
		const refusals = reasonsOf(update, 'UpdateRefusal').filter((name) => name !== 'busy');
		const placeOf = (name: string): RolloutTargetState =>
			name === 'previously_failed'
				? 'rolled_back'
				: ['too_often', 'disk_full', 'record_unreadable'].includes(name)
					? 'failed'
					: 'refused';
		const known: Array<[RolloutTargetState, string]> = [
			...reasonsOf(update, 'UpdateFailure').map((name): [RolloutTargetState, string] => [
				'failed',
				name
			]),
			...reasonsOf(update, 'RollbackReason').map((name): [RolloutTargetState, string] => [
				'rolled_back',
				name
			]),
			...reasonsOf(source('manifest'), 'ManifestError').map(
				(name): [RolloutTargetState, string] => ['refused', name]
			),
			...refusals.map((name): [RolloutTargetState, string] => [placeOf(name), name]),
			['rolled_back', 'no_predecessor'],
			['installed', 'no_predecessor'],
			...['newer', 'too_old', 'no_program', 'by_hand'].map((name): [RolloutTargetState, string] => [
				'passed_over',
				name
			])
		];
		expect(known.length).toBe(12 + 8 + 9 + 6 + 2 + 4);
		for (const [state, name] of known) {
			expect(reasonText(state, name), `${state} ${name}`).not.toMatch(/the PC says|^$/);
		}
		expect(reasonText('failed', 'something_newer')).toBe('the PC says “something_newer”');
		expect(reasonText('failed', 'constructor')).toBe('the PC says “constructor”');
		expect(reasonText('waiting', null)).toBeNull();
	});

	it('UP-35: sets aside what holds something up, as it was seen', () => {
		const failed = pc({ state: 'failed', reason: 'download' });
		expect(canSetAside(failed, 'running')).toBe(true);
		expect(canSetAside(failed, 'paused')).toBe(true);
		expect(canSetAside(failed, 'ended')).toBe(false);
		expect(canSetAside({ ...failed, is_blocking: false }, 'running')).toBe(false);
		expect(asidePc(failed)).toEqual({
			tenant_id: failed.tenant_id,
			device_id: failed.device_id,
			state: 'failed',
			state_reason: 'download'
		});
	});

	it('puts first what needs somebody', () => {
		const count = (state: RolloutTargetState, has_passed = false, is_set_aside = false) => ({
			state,
			has_passed,
			is_set_aside,
			pcs: 1
		});
		const sorted = orderedCounts([
			count('installed', true),
			count('waiting'),
			count('installed'),
			count('rolled_back', false, true),
			count('rolled_back')
		]);
		expect(sorted.map((one) => [one.state, one.has_passed, one.is_set_aside])).toEqual([
			['rolled_back', false, false],
			['rolled_back', false, true],
			['waiting', false, false],
			['installed', false, false],
			['installed', true, false]
		]);
	});

	it('UP-32, UP-33, Q-178, Q-200: what a start needs', () => {
		for (const [text, hours] of [
			['0', 0],
			[' 24 ', 24],
			['168', 168]
		] as const) {
			expect(parseWaitingHours(text)).toBe(hours);
		}
		for (const bad of ['', '169', '-1', '1.5', '1e2', 'a day', '0x10']) {
			expect(parseWaitingHours(bad), bad).toBeNull();
		}
		const ring = { waiting: 3, installed: 0, rolled_back: 0 };
		const preview = {
			rings: [
				{ ring: 'canary' as const, ...ring },
				{ ring: 'standard' as const, ...ring, rolled_back: 1 }
			],
			passed_over: [],
			has_canary: true,
			begins: null
		};
		expect(startBlocked(preview)).toBeNull();
		expect(startBlocked({ ...preview, has_canary: false, begins: null })).toContain(
			'no PC of the ring Canary'
		);
		expect(startWarning(preview)).toMatch(/^1 PC went back .* until it is set aside/);
		expect(startWarning({ ...preview, rings: [] })).toBeNull();
		expect(passedOverText({ reason: 'by_hand', pcs: 2 })).toBe(
			'2 PCs run an agent that cannot update itself. Install the package there by hand.'
		);
	});

	it('UP-27: names the reason of a bar only while the server still knows it', () => {
		const answer: DeviceAgentUpdateResponse = {
			agent_version: '1.3.0',
			needs_package: false,
			outcome: {
				state: 'rolled_back',
				version: '1.4.0',
				reason: 'timeout_connect',
				reported_ms: 1
			},
			barred_version: '1.4.0',
			rollout: null
		};
		expect(barredReason(answer)).toContain('did not reach the server in time');
		const later = {
			...answer,
			outcome: { state: 'failed' as const, version: '1.5.0', reason: 'download', reported_ms: 2 }
		};
		expect(barredReason(later)).toContain('does not know the reason');
		const place = {
			version: '1.4.0',
			rollout_state: 'ended' as const,
			ring: 'canary' as const,
			state: 'rolled_back' as const,
			reason: 'exited',
			offers: 1
		};
		expect(barredReason({ ...later, rollout: place })).toContain('ended by itself');
		expect(barredReason({ ...later, rollout: { ...place, version: '1.3.9' } })).toContain(
			'does not know the reason'
		);
	});

	it('explains a refusal, and leaves the server’s own words where they say more', () => {
		expect(rolloutRefusal(new ConsoleApiError(409, 'conflict', 'x'))).toContain('nothing was done');
		expect(rolloutRefusal(new ConsoleApiError(409, 'rollout_open', 'Another one.'))).toBe(
			'Another one.'
		);
	});
});

describe('the routes of a rollout (MT-193, MT-194)', () => {
	const ID = 'a0a0a0a0-0000-4000-8000-000000000001';
	const client = (answers: Array<[number, unknown]>, agrees = true) => {
		const sent: Array<[string, string, unknown]> = [];
		const onStepUpRequired = vi.fn<(context: StepUpPromptContext) => Promise<boolean>>(
			async () => agrees
		);
		const api = new ApiClient({
			onStepUpRequired,
			fetchFn: async (path, init) => {
				sent.push([
					init?.method ?? '',
					String(path),
					init?.body ? JSON.parse(String(init.body)) : null
				]);
				const [status, body] = answers.shift() ?? [200, {}];
				return new Response(JSON.stringify(body), {
					status,
					headers: { 'content-type': 'application/json' }
				});
			}
		});
		return { api, sent, onStepUpRequired };
	};
	const stepUp: [number, unknown] = [403, { error: 'step_up_required', message: 'x' }];

	it('asks for a fresh proof to start, to go on and to set aside, and for none to hold back', async () => {
		const body = { version: '1.4.0', waiting_hours: 24, reason: 'why' };
		const aside = { pcs: [], reason: 'why' };
		for (const [act, label] of [
			[(api: ApiClient) => startRollout(api, body), 'start the rollout'],
			[(api: ApiClient) => changeRollout(api, ID, 'resume'), 'go on with the rollout'],
			[(api: ApiClient) => setAside(api, ID, aside), 'set these PCs aside']
		] as const) {
			const { api, sent, onStepUpRequired } = client([stepUp]);
			await act(api);
			expect(onStepUpRequired.mock.calls[0]?.[0].actionLabel).toBe(label);
			expect(sent).toHaveLength(2);
			expect(sent[0]).toEqual(sent[1]);
		}
		for (const to of ['pause', 'end'] as const) {
			const { api, sent, onStepUpRequired } = client([stepUp]);
			await expect(changeRollout(api, ID, to)).rejects.toMatchObject({ status: 403 });
			expect(onStepUpRequired).not.toHaveBeenCalled();
			expect(sent).toEqual([['POST', `/api/v1/agent-rollouts/${ID}/${to}`, {}]]);
		}
	});

	it('says what a saved policy begins with, and names what nobody could count (UP-44)', () => {
		expect(beginsText(null)).toBeNull();
		expect(beginsText({ install: 0, restart: 0, not_known: 0 })).toBeNull();
		expect(beginsText({ install: 12, restart: 1, not_known: 3 })).toEqual([
			'At most 12 PCs would begin to install updates in the next maintenance window. Where the policy holds Windows’ own updating, Windows stops installing by itself.',
			'At most 1 PC would begin to restart by policy, with the notice that it promises.',
			'For 3 PCs nobody can say it now.'
		]);
		expect(beginsText({ install: 0, restart: 0, not_known: 1 })).toHaveLength(1);
		expect(knowsBeginning(null)).toBe(false);
		expect(knowsBeginning({ install: 0, restart: 0, not_known: 40 })).toBe(false);
		expect(knowsBeginning({ install: 0, restart: 1, not_known: 0 })).toBe(true);
	});

	it('asks for the PCs as the server reads a query', async () => {
		const { api, sent } = client([]);
		await listTargets(api, ID, 'blocking', 'a.b');
		await listTargets(api, ID, 'all');
		await listTargets(api, ID, 'rolled_back');
		await readDeviceAgentUpdate(api, 't', 'd');
		expect(sent.map(([, path]) => path)).toEqual([
			`/api/v1/agent-rollouts/${ID}/targets?blocking=true&after=a.b`,
			`/api/v1/agent-rollouts/${ID}/targets`,
			`/api/v1/agent-rollouts/${ID}/targets?state=rolled_back`,
			'/api/v1/tenants/t/devices/d/agent-update'
		]);
	});
});
