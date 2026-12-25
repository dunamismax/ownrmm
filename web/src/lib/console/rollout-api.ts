import type {
	AgentReleasesResponse,
	AgentRolloutInfo,
	AgentRolloutPreviewResponse,
	AgentRolloutResponse,
	AgentRolloutStartedResponse,
	AgentRolloutTargetInfo,
	DeviceAgentUpdateResponse,
	Page,
	RolloutTargetState,
	SetAgentRolloutAsideRequest,
	StartAgentRolloutRequest
} from '#lib/api/types.ts';
import type { ApiClient } from './api.ts';

/** The routes of the rollouts of the agent's releases (`MT-193`, `MT-194`). */

const ROLLOUTS = '/api/v1/agent-rollouts';
const one = (id: string) => `${ROLLOUTS}/${encodeURIComponent(id)}`;

function query(params: Record<string, string | undefined>): string {
	const parts = Object.entries(params).flatMap(([name, value]) =>
		value === undefined ? [] : [`${name}=${encodeURIComponent(value)}`]
	);
	return parts.length > 0 ? `?${parts.join('&')}` : '';
}

/** Which PCs of a rollout to list. */
export type TargetFilter = 'blocking' | 'all' | RolloutTargetState;

export function listReleases(api: ApiClient): Promise<AgentReleasesResponse> {
	return api.call({ method: 'GET', path: '/api/v1/agent-releases' });
}

export function listRollouts(api: ApiClient, after?: string): Promise<Page<AgentRolloutInfo>> {
	return api.call({ method: 'GET', path: `${ROLLOUTS}${query({ after })}` });
}

export function previewRollout(
	api: ApiClient,
	version: string
): Promise<AgentRolloutPreviewResponse> {
	return api.call({
		method: 'POST',
		path: `${ROLLOUTS}/preview`,
		body: { version },
		submissionKey: 'preview-agent-rollout'
	});
}

export function startRollout(
	api: ApiClient,
	body: StartAgentRolloutRequest
): Promise<AgentRolloutStartedResponse> {
	return api.call({
		method: 'POST',
		path: ROLLOUTS,
		body,
		allowStepUp: true,
		actionLabel: 'start the rollout',
		submissionKey: 'change-agent-rollout'
	});
}

export function readRollout(api: ApiClient, id: string): Promise<AgentRolloutResponse> {
	return api.call({ method: 'GET', path: one(id) });
}

export function listTargets(
	api: ApiClient,
	id: string,
	filter: TargetFilter,
	after?: string
): Promise<Page<AgentRolloutTargetInfo>> {
	const wanted = {
		blocking: filter === 'blocking' ? 'true' : undefined,
		state: filter === 'blocking' || filter === 'all' ? undefined : filter,
		after
	};
	return api.call({ method: 'GET', path: `${one(id)}/targets${query(wanted)}` });
}

/** A pause and an end only hold something back, so they ask for no fresh proof (`UP-40`). */
export function changeRollout(
	api: ApiClient,
	id: string,
	to: 'pause' | 'resume' | 'end'
): Promise<AgentRolloutInfo> {
	return api.call({
		method: 'POST',
		path: `${one(id)}/${to}`,
		body: {},
		allowStepUp: to === 'resume',
		actionLabel: 'go on with the rollout',
		submissionKey: 'change-agent-rollout'
	});
}

export function setAside(
	api: ApiClient,
	id: string,
	body: SetAgentRolloutAsideRequest
): Promise<AgentRolloutResponse> {
	return api.call({
		method: 'POST',
		path: `${one(id)}/set-aside`,
		body,
		allowStepUp: true,
		actionLabel: 'set these PCs aside',
		submissionKey: 'change-agent-rollout'
	});
}

export function readDeviceAgentUpdate(
	api: ApiClient,
	tenantId: string,
	deviceId: string
): Promise<DeviceAgentUpdateResponse> {
	return api.call({
		method: 'GET',
		path: `/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/agent-update`,
		tenantScoped: true
	});
}
