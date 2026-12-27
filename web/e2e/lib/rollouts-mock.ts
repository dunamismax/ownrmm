import type { Page, Route } from '@playwright/test';
import type {
	AgentReleasesResponse,
	AgentRolloutCount,
	AgentRolloutInfo,
	AgentRolloutPreviewResponse,
	AgentRolloutResponse,
	AgentRolloutTargetInfo,
	DeviceAgentUpdateResponse,
	DeviceRing,
	SetAgentRolloutAsideRequest,
	StartAgentRolloutRequest
} from '../../src/lib/api/types.ts';

/** Answers about the rollouts of the agent (MT-193, MT-194), with one server's rollouts in memory. */

const HOUR_MS = 3_600_000;
export const NOW_MS = Date.UTC(2026, 11, 26, 12);
export const OPERATOR = '00000000-0000-4000-8000-000000000001';
export const HARBOUR = '11111111-1111-4111-8111-111111111111';
export const QUAY = '22222222-2222-4222-8222-222222222222';
const RINGS: DeviceRing[] = ['canary', 'standard', 'critical'];

/** A name that would do harm if it were ever read as anything but text. */
export const HOSTILE_NAME = '<img src=x onerror="document.title=1"><b>PC</b>';

/** A PC of which the server knows nothing yet. */
export const NOTHING_KNOWN: DeviceAgentUpdateResponse = {
	agent_version: '0.1.0',
	needs_package: null,
	outcome: null,
	barred_version: null,
	rollout: null
};

export const deviceId = (n: number) => `dddddddd-dddd-4ddd-8ddd-${String(n).padStart(12, '0')}`;
export const rolloutId = (n: number) => `a0a0a0a0-0000-4000-8000-${String(n).padStart(12, '0')}`;

export function target(
	n: number,
	change: Partial<AgentRolloutTargetInfo> = {}
): AgentRolloutTargetInfo {
	return {
		tenant_id: HARBOUR,
		tenant_name: 'Harbour Clinic',
		device_id: deviceId(n),
		hostname: `HARBOUR-${String(n).padStart(2, '0')}`,
		agent_version: '1.3.0',
		last_seen_ms: NOW_MS,
		ring: 'standard',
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

export type Refusal = { status: number; error: string; message?: string };

export type RolloutsMock = {
	releases: AgentReleasesResponse;
	/** The newest first. */
	rollouts: AgentRolloutInfo[];
	targets: AgentRolloutTargetInfo[];
	/** Which rings are open. */
	opened: DeviceRing[];
	/** UP-36 also covers stops with no matching PC in this rollout. */
	versionStopped: boolean;
	preview: AgentRolloutPreviewResponse;
	sent: Array<{ path: string; body: unknown }>;
	/** The next writes are refused with these, one each. */
	refusals: Refusal[];
	/** What happens on the server right before the next refusal is answered. */
	meanwhile: (() => void) | null;
	pageSize: number;
	/** Every read is answered with this status. */
	broken: number | null;
};

export function info(n: number, change: Partial<AgentRolloutInfo> = {}): AgentRolloutInfo {
	return {
		id: rolloutId(n),
		version: '1.4.0',
		state: 'running',
		waiting_hours: 24,
		reason: 'Monthly release',
		started_by: OPERATOR,
		started_ms: NOW_MS - 30 * HOUR_MS,
		changed_by: null,
		changed_ms: NOW_MS - 30 * HOUR_MS,
		...change
	};
}

const json = (route: Route, body: unknown, status = 200) =>
	route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

const isStopping = (pc: AgentRolloutTargetInfo) =>
	(pc.state === 'rolled_back' || pc.state === 'went_back') && pc.aside_ms === null;

function detailOf(mock: RolloutsMock, rollout: AgentRolloutInfo): AgentRolloutResponse {
	const rings = RINGS.map((ring) => {
		const own = mock.targets.filter((pc) => pc.ring === ring);
		const counts: AgentRolloutCount[] = [];
		for (const pc of own) {
			const alike = counts.find(
				(one) =>
					one.state === pc.state &&
					one.has_passed === pc.has_passed &&
					one.is_set_aside === (pc.aside_ms !== null)
			);
			if (alike) alike.pcs += 1;
			else {
				counts.push({
					state: pc.state,
					has_passed: pc.has_passed,
					is_set_aside: pc.aside_ms !== null,
					pcs: 1
				});
			}
		}
		return {
			ring,
			opened_ms: mock.opened.includes(ring) ? rollout.started_ms : null,
			counts,
			blocking: own.filter((pc) => pc.is_blocking).length
		};
	});
	return {
		rollout,
		rings,
		is_stopped: mock.versionStopped || mock.targets.some(isStopping),
		is_proven: mock.targets.some((pc) => pc.ring === 'canary' && pc.has_passed),
		is_program_missing: false
	};
}

export async function seedRollouts(
	page: Page,
	change: Partial<RolloutsMock> = {}
): Promise<RolloutsMock> {
	const mock: RolloutsMock = {
		releases: {
			can_serve: true,
			releases: [
				{ version: '1.4.0', targets: ['x86_64-pc-windows-msvc'], min_version: '1.2.0' },
				{ version: '1.3.0', targets: ['x86_64-pc-windows-msvc'], min_version: '0.0.0' }
			]
		},
		rollouts: [],
		targets: [],
		opened: ['canary'],
		versionStopped: false,
		preview: {
			rings: [
				{ ring: 'canary', waiting: 2, installed: 0, rolled_back: 0 },
				{ ring: 'standard', waiting: 41, installed: 1, rolled_back: 0 },
				{ ring: 'critical', waiting: 3, installed: 0, rolled_back: 0 }
			],
			passed_over: [
				{ reason: 'by_hand', pcs: 4 },
				{ reason: 'too_old', pcs: 1 }
			],
			has_canary: true,
			begins: { install: 0, restart: 0, not_known: 0 }
		},
		sent: [],
		refusals: [],
		meanwhile: null,
		pageSize: 100,
		broken: null,
		...change
	};

	const failed = (route: Route) =>
		mock.broken === null
			? null
			: json(route, { error: 'broken', message: 'The server did not answer.' }, mock.broken);

	await page.route(
		'**/api/v1/agent-releases',
		(route) => failed(route) ?? json(route, mock.releases)
	);

	await page.route('**/api/v1/agent-rollouts**', (route) => {
		const request = route.request();
		const url = new URL(request.url());
		const [id, part] = url.pathname.split('/agent-rollouts')[1]?.split('/').slice(1) ?? [];
		const slice = <T>(items: T[]) => {
			const from = Number(url.searchParams.get('after') ?? '0');
			const to = from + mock.pageSize;
			return {
				items: items.slice(from, to),
				next_cursor: to < items.length ? String(to) : null
			};
		};
		const found = mock.rollouts.find((one) => one.id === id);
		const missing = () =>
			json(route, { error: 'not_found', message: 'There is nothing here.' }, 404);

		if (request.method() === 'GET') {
			const answer = failed(route);
			if (answer) return answer;
			if (id === undefined) return json(route, slice(mock.rollouts));
			if (!found) return missing();
			if (part === undefined) return json(route, detailOf(mock, found));
			const state = url.searchParams.get('state');
			return json(
				route,
				slice(
					mock.targets.filter(
						(pc) =>
							(url.searchParams.get('blocking') !== 'true' || pc.is_blocking) &&
							(state === null || pc.state === state)
					)
				)
			);
		}

		const body: unknown = request.postDataJSON();
		mock.sent.push({ path: part ?? id ?? 'start', body });
		const refusal = mock.refusals.shift();
		if (refusal) {
			mock.meanwhile?.();
			mock.meanwhile = null;
			const message = refusal.message ?? 'The server’s own words.';
			return json(route, { error: refusal.error, message }, refusal.status);
		}
		if (id === 'preview') return json(route, mock.preview);
		if (id === undefined) {
			const asked = body as StartAgentRolloutRequest;
			const rollout = info(mock.rollouts.length + 1, {
				...asked,
				started_ms: NOW_MS,
				changed_ms: NOW_MS
			});
			mock.rollouts = [rollout, ...mock.rollouts];
			mock.targets = [
				target(1, { ring: 'canary' }),
				target(2, { ring: 'canary' }),
				target(3),
				target(4, { ring: 'critical', tenant_id: QUAY, tenant_name: 'Quay Dental' })
			];
			return json(route, { rollout, reach: mock.preview }, 201);
		}
		if (!found) return missing();
		if (part === 'set-aside') {
			const asked = body as SetAgentRolloutAsideRequest;
			mock.targets = mock.targets.map((pc) =>
				asked.pcs.some((one) => one.device_id === pc.device_id)
					? {
							...pc,
							is_blocking: false,
							aside_by: OPERATOR,
							aside_ms: NOW_MS,
							aside_reason: asked.reason
						}
					: pc
			);
			return json(route, detailOf(mock, found));
		}
		const state = part === 'pause' ? 'paused' : part === 'resume' ? 'running' : 'ended';
		const next: AgentRolloutInfo = {
			...found,
			state,
			changed_by: OPERATOR,
			changed_ms: NOW_MS
		};
		mock.rollouts = mock.rollouts.map((one) => (one.id === id ? next : one));
		return json(route, next);
	});

	return mock;
}
