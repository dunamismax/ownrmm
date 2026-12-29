import type { Page, Route } from '@playwright/test';
import type {
	ApprovalLimitInfo,
	DecideUpdateRequest,
	DevicePatchHistoryResponse,
	DeviceUpdatesResponse,
	EndedUpdateDecisionInfo,
	GlobalUpdateDecisionPreviewResponse,
	InstallUpdatesRequest,
	JobInfo,
	OfferedUpdateInfo,
	Page as ApiPage,
	PreviewUpdateDecisionRequest,
	LastRestartInfo,
	RequestedRestartInfo,
	RestartDeviceRequest,
	TenantUpdateInfo,
	UpdateAgentsResponse,
	UpdateDecisionInfo,
	UpdateDecisionPreviewResponse,
	UpdateDecisionVoided,
	UpdateExceptionInfo,
	WindowsHoldInfo,
	WindowsHoldResponse
} from '../../src/lib/api/types.ts';

/** Answers about Windows updates (MT-183, MT-188), with the decisions of one tenant in memory. */

export const UPDATE_ID = 'f0f0f0f0-1111-4222-8333-444444444444';
export const OLD_UPDATE_ID = 'f0f0f0f0-1111-4222-8333-555555555555';
export const RELEASED_MS = Date.UTC(2026, 11, 8);
const OPERATOR = '00000000-0000-4000-8000-000000000001';

/** A title that would do harm if it were ever read as anything but text. */
export const HOSTILE_TITLE =
	'2026-12 Cumulative Update <img src=x onerror="document.title=1"> <b>approve me</b>';

export const CUMULATIVE: OfferedUpdateInfo = {
	update_id: UPDATE_ID,
	revision: 201,
	title: HOSTILE_TITLE,
	kbs: [5_031_234],
	kbs_truncated: false,
	classification: 'security_updates',
	severity: 'critical',
	optional: false,
	beta: false,
	evidence: { kind: 'published', at_ms: RELEASED_MS }
};

export const OLDER: OfferedUpdateInfo = {
	update_id: OLD_UPDATE_ID,
	revision: 3,
	title: 'Update for the removal tool',
	kbs: [],
	kbs_truncated: false,
	classification: 'update_rollups',
	severity: null,
	optional: true,
	beta: false,
	evidence: null
};

export type UpdatesMock = {
	decisions: UpdateDecisionInfo[];
	ended: EndedUpdateDecisionInfo[];
	globalDecisions: UpdateDecisionInfo[];
	exceptions: UpdateExceptionInfo[];
	previews: unknown[];
	commits: unknown[];
	/** The next commit is answered with this refusal. */
	refuseNext: { status: number; error: string } | null;
	revision: number;
	/** For an identifier. A KB number has dates (WU-121). */
	limits: ApprovalLimitInfo[];
	/** What the next previews say otherwise. */
	override: Partial<UpdateDecisionPreviewResponse>;
	voided: UpdateDecisionVoided[];
	/** Commits wait for this. */
	gate: Promise<void> | null;
	/** On how many PCs the agent acts on policies (MT-265). */
	agents: UpdateAgentsResponse;
	/** Whether the agent installs by name (MT-195), and why not each update (MT-198). */
	canInstall: boolean;
	refusals: { cumulative: string | null; older: string | null };
	/** Requests to install, as they came, and what the next is answered with. */
	installs: InstallUpdatesRequest[];
	installAnswer: 'made' | 'lost' | { status: number; error: string };
	/** The job that the last request made. */
	job: JobInfo | null;
	/** Whether the agent restarts by request, why it would refuse, and how many it takes up (MT-264). */
	canRestart: boolean;
	restartRefusal: string | null;
	restartsLeft: number | null;
	requestedRestart: RequestedRestartInfo | null;
	lastRestart: LastRestartInfo | null;
	/** Requests to restart, as they came, and what the next is answered with. */
	restarts: RestartDeviceRequest[];
	restartAnswer: 'made' | 'lost' | { status: number; error: string };
	/** The hold on Windows' own updating (MT-250): of the one PC, and the list of the tenant. */
	hold: WindowsHoldInfo | null;
	holds: WindowsHoldResponse | 503;
};

const json = (route: Route, body: unknown, status = 200) =>
	route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });

const page_ = <T>(items: T[], next_cursor: string | null = null): ApiPage<T> => ({
	items,
	next_cursor
});

export const INSTALL_JOB_ID = '77777777-7777-4777-8777-777777777701';

/** The job that a request makes (MT-198): what only a script has is `null`. */
function installJob(deviceId: string, body: InstallUpdatesRequest): JobInfo {
	const created = RELEASED_MS + 100_000_000;
	return {
		id: INSTALL_JOB_ID,
		device_id: deviceId,
		author_operator_id: OPERATOR,
		rule_id: null,
		tenant_script_version_id: null,
		global_script_version_id: null,
		request_id: body.request_id,
		state: 'running',
		kind: 'install_updates',
		updates: body.updates.map((name) => ({
			...name,
			outcome_id: null,
			reason: null,
			blocked: null,
			outcome: null
		})),
		restart: null,
		interpreter: null,
		body_sha256: null,
		timeout_s: null,
		output_cap_bytes: 0,
		created_ms: created,
		expires_ms: created + 14_400_000,
		started_ms: created + 2_000,
		finished_ms: null,
		cancelled_ms: null,
		exit_code: null,
		output_kept_bytes: 0,
		output_sha256: null,
		output_mismatch: false,
		signed_key_id: null,
		signed_signer: null,
		secret_env: [],
		sent_ms: created + 1_000,
		acknowledged_ms: created + 1_000,
		granted_ms: created + 2_000,
		cancelled_by: null,
		cancel_resolved_ms: null,
		result_received_ms: null,
		restore_lost_ms: null,
		refusal_reason: null,
		check_reason: null,
		check_detail: null,
		output_bytes: null,
		agent_output_sha256: null
	};
}

/** The job that a request to restart makes. It is at the same address in this mock. */
function restartJob(deviceId: string, body: RestartDeviceRequest): JobInfo {
	return {
		...installJob(deviceId, { request_id: body.request_id, updates: [] }),
		kind: 'restart',
		updates: null,
		restart: {
			away_sessions: body.away_sessions ?? 'wait',
			result: null,
			reason: null,
			blocked: null,
			error: null
		}
	};
}

export async function seedUpdates(page: Page, tenantId: string): Promise<UpdatesMock> {
	const mock: UpdatesMock = {
		decisions: [],
		ended: [],
		globalDecisions: [],
		exceptions: [],
		previews: [],
		commits: [],
		refuseNext: null,
		revision: 7,
		override: {},
		voided: [],
		gate: null,
		agents: { pcs: 12, acting: 0 },
		canInstall: false,
		refusals: { cumulative: 'observe', older: 'observe' },
		installs: [],
		installAnswer: 'made',
		job: null,
		canRestart: false,
		restartRefusal: null,
		restartsLeft: 4,
		requestedRestart: null,
		lastRestart: null,
		restarts: [],
		restartAnswer: 'made',
		hold: null,
		holds: { total: 0, devices: [] },
		limits: [
			{ through_revision: 201, released_through_ms: null, device_count: 11, wsus_device_count: 0 },
			{ through_revision: 900, released_through_ms: null, device_count: 1, wsus_device_count: 0 }
		]
	};
	const root = `**/api/v1/tenants/${tenantId}`;

	await page.route(`${root}/updates**`, (route) => {
		// The second page is empty and is not the last one (MT-188).
		const after = new URL(route.request().url()).searchParams.get('after');
		const first: TenantUpdateInfo = {
			update: CUMULATIVE,
			offered: { canary: 2, standard: 9, critical: 1 },
			decisions: { waiting: 10, eligible: 2 }
		};
		const last: TenantUpdateInfo = {
			update: OLDER,
			offered: { canary: 0, standard: 1, critical: 0 },
			decisions: { excluded: 1 }
		};
		if (after === null) return json(route, page_([first], 'one'));
		if (after === 'one') return json(route, page_([], 'two'));
		return json(route, page_([last]));
	});

	await page.route(`${root}/updates/hold`, (route) =>
		mock.holds === 503
			? json(route, { error: 'busy', message: 'The server is busy.' }, 503)
			: json(route, mock.holds)
	);

	await page.route(`${root}/updates/agents`, (route) => json(route, mock.agents));

	await page.route(`${root}/devices/*/patch-history`, (route) => {
		const deviceId = new URL(route.request().url()).pathname.split('/').at(-2) ?? '';
		const emptyLatency = {
			met: 0,
			missed: 0,
			not_due: 1,
			outside: 1,
			missed_with_exception: 0,
			share_basis_points: null
		};
		return json(route, {
			evaluated_at_ms: RELEASED_MS + 90_000_000,
			lifecycle_table_version: '2026-12-29.1',
			policy_revision: mock.revision,
			global_policy_version: 2,
			device: {
				tenant_id: tenantId,
				tenant_name: 'Harbour Clinic',
				site_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1',
				site_name: 'Harbour North',
				device_id: deviceId,
				hostname: 'HARBOUR-DESK-01',
				ring: 'standard',
				connected: true,
				last_seen_ms: RELEASED_MS + 90_000_000,
				enrolled_ms: RELEASED_MS - 30 * 86_400_000,
				revoked_ms: null,
				agent_removed_ms: null,
				state: 'stale',
				servicing: {
					status: 'serviced',
					product: 'windows_11',
					edition_group: 'pro',
					version: '24H2',
					build: '26100.2000',
					servicing_end_date: '2026-10-13',
					coverage_ends_exclusive_ms: null,
					esu_year: null,
					esu_current_program_year: null,
					esu_observed_status: null,
					esu_observed_year: null,
					consumer_esu_caveat: false,
					unknown_reason: null
				},
				unreadable_report: false,
				last_complete_scan_observed_ms: RELEASED_MS + 80_000_000,
				last_complete_scan_time_source: 'server_estimate',
				last_complete_scan_received_ms: RELEASED_MS + 80_000_000,
				last_snapshot_observed_ms: RELEASED_MS + 80_000_000,
				last_snapshot_received_ms: RELEASED_MS + 80_000_000,
				snapshot_current: false,
				snapshot_incomplete: ['restart'],
				latest_attempt: {
					trigger: 'schedule',
					finished_ms: RELEASED_MS + 90_000_000,
					result: 'failed',
					hresult: 0x8024_402c
				},
				source: 'microsoft_update',
				manager: 'none',
				control: 'observe',
				control_held_reason: null,
				restart_policy: null,
				next_window: null,
				missed_window: null,
				last_restart: mock.lastRestart,
				missing_count: 1,
				missing_past_target_count: 0,
				restart_pending: false,
				restart_state: 'none',
				restart_problem: null,
				latency: emptyLatency
			},
			targets: {
				critical_days: 14,
				important_days: 30,
				moderate_days: null,
				low_days: null,
				not_rated_days: null
			},
			latency_by_severity: {
				overall: emptyLatency,
				critical: emptyLatency,
				important: {
					met: 0,
					missed: 0,
					not_due: 0,
					outside: 0,
					missed_with_exception: 0,
					share_basis_points: null
				},
				moderate: {
					met: 0,
					missed: 0,
					not_due: 0,
					outside: 0,
					missed_with_exception: 0,
					share_basis_points: null
				},
				low: {
					met: 0,
					missed: 0,
					not_due: 0,
					outside: 0,
					missed_with_exception: 0,
					share_basis_points: null
				},
				not_rated: {
					met: 0,
					missed: 0,
					not_due: 0,
					outside: 0,
					missed_with_exception: 0,
					share_basis_points: null
				}
			},
			updates: [],
			exceptions: [],
			recent_outcomes: [],
			outcomes_total: 0,
			outcomes_truncated: false
		} satisfies DevicePatchHistoryResponse);
	});

	await page.route(`${root}/devices/*/updates`, (route) =>
		json(route, {
			device_id: new URL(route.request().url()).pathname.split('/').at(-2) ?? '',
			active: true,
			unreadable: false,
			acts_on_policy: mock.canInstall,
			can_install: mock.canInstall,
			can_restart: mock.canRestart,
			restart_refusal: mock.canRestart ? mock.restartRefusal : null,
			restarts_left: mock.canRestart ? mock.restartsLeft : null,
			requested_restart: mock.requestedRestart,
			last_restart: mock.lastRestart,
			received_ms: RELEASED_MS + 90_000_000,
			attempt: {
				trigger: 'schedule',
				finished_ms: RELEASED_MS + 90_000_000,
				result: 'failed',
				hresult: 0x8024_402c
			},
			snapshot: {
				observed_ms: RELEASED_MS + 80_000_000,
				received_ms: RELEASED_MS + 80_000_000,
				current: false,
				source: 'microsoft_update',
				incomplete: ['restart'],
				offered: 2,
				updates: [
					{
						update: CUMULATIVE,
						decision: 'waiting',
						eligible_at_ms: RELEASED_MS + 7 * 86_400_000,
						cause: { kind: 'setting', setting: 'ring_wait_days' },
						attention: null,
						hidden: false,
						downloaded: true,
						install_refusal: mock.refusals.cumulative
					},
					{
						update: OLDER,
						decision: 'excluded',
						eligible_at_ms: null,
						cause: { kind: 'setting', setting: 'optional_updates' },
						attention: 'licence_terms',
						hidden: true,
						downloaded: false,
						install_refusal: mock.refusals.older
					}
				]
			},
			next_window: null,
			hold: mock.hold
		} satisfies DeviceUpdatesResponse)
	);

	await page.route(`${root}/devices/*/updates/install`, (route) => {
		const body = route.request().postDataJSON() as InstallUpdatesRequest;
		mock.installs.push(body);
		const answer = mock.installAnswer;
		mock.installAnswer = 'made';
		if (typeof answer === 'object') {
			return json(
				route,
				{ error: answer.error, message: 'The server’s own words.' },
				answer.status
			);
		}
		const deviceId = new URL(route.request().url()).pathname.split('/').at(-3) ?? '';
		mock.job ??= installJob(deviceId, body);
		return answer === 'lost' ? route.abort() : json(route, { job: mock.job }, 201);
	});
	await page.route(`${root}/devices/*/restart`, (route) => {
		const body = route.request().postDataJSON() as RestartDeviceRequest;
		mock.restarts.push(body);
		const answer = mock.restartAnswer;
		mock.restartAnswer = 'made';
		if (typeof answer === 'object') {
			return json(
				route,
				{ error: answer.error, message: 'The server’s own words.' },
				answer.status
			);
		}
		const deviceId = new URL(route.request().url()).pathname.split('/').at(-2) ?? '';
		mock.job ??= restartJob(deviceId, body);
		return answer === 'lost' ? route.abort() : json(route, { job: mock.job }, 201);
	});
	await page.route(`${root}/jobs`, (route) => json(route, page_(mock.job ? [mock.job] : [])));
	await page.route(`${root}/jobs?*`, (route) => json(route, page_(mock.job ? [mock.job] : [])));
	await page.route(`${root}/jobs/${INSTALL_JOB_ID}`, (route) => json(route, mock.job));
	await page.route(`${root}/jobs/${INSTALL_JOB_ID}/cancel`, (route) => {
		if (mock.job) mock.job = { ...mock.job, cancelled_ms: RELEASED_MS + 100_100_000 };
		return json(route, { job: mock.job, cancel_owed: true, changed: true });
	});

	function preview(body: PreviewUpdateDecisionRequest): UpdateDecisionPreviewResponse {
		const isWithdrawal = body.kind === 'withdraw';
		const current = isWithdrawal
			? mock.decisions.find((one) => one.id === body.decision_id)
			: mock.decisions.find(
					(one) => one.key === body.key && one.target?.level === body.target.level
				);
		const isApproval = !isWithdrawal && body.decision === 'approve';
		const isKb = !isWithdrawal && body.key.startsWith('kb:');
		const dates: ApprovalLimitInfo[] = [
			{
				through_revision: null,
				released_through_ms: RELEASED_MS,
				device_count: 9,
				wsus_device_count: 0
			},
			{
				through_revision: null,
				released_through_ms: RELEASED_MS + 40_000_000,
				device_count: 3,
				wsus_device_count: 2
			}
		];
		const limits = !isApproval ? [] : isKb && mock.limits.length > 0 ? dates : mock.limits;
		const released = isApproval
			? (body.released_through_ms ?? limits[0]?.released_through_ms ?? null)
			: null;
		const through = isApproval
			? (body.through_revision ?? limits[0]?.through_revision ?? null)
			: null;
		return {
			tenant_revision: mock.revision,
			global_version: 2,
			decision: current ?? null,
			is_in_force:
				!isWithdrawal &&
				current?.decision === body.decision &&
				current.through_revision === through &&
				current.released_through_ms === released &&
				current.locked === body.locked,
			through_revision: through,
			released_through_ms: released,
			outer_effect: null,
			refused_by: null,
			effect: {
				device_count: 14,
				rings: { canary: 2, standard: 11, critical: 1 },
				without_snapshot_count: 1,
				stale_snapshot_count: 1,
				not_judged_count: 2,
				unsupported_agent_count: 14,
				observing_count: 12,
				offered_count: 12,
				changes: [
					{
						update: CUMULATIVE,
						from: 'waiting',
						to: isWithdrawal
							? 'waiting'
							: body.decision === 'approve'
								? 'eligible'
								: body.decision === 'hold'
									? 'held'
									: 'declined',
						device_count: 10
					}
				],
				changes_truncated: false,
				voided: mock.voided,
				limits,
				limits_truncated: false
			},
			changed_device_count: 0,
			kept_device_count: 2,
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
			},
			...mock.override
		};
	}

	const refused = (route: Route) => {
		const refusal = mock.refuseNext;
		if (!refusal) return null;
		mock.refuseNext = null;
		if (refusal.error === 'conflict') mock.revision += 1;
		return json(
			route,
			{ error: refusal.error, message: 'The server’s own words.' },
			refusal.status
		);
	};

	function made(body: Omit<DecideUpdateRequest, 'target' | 'base_tenant_revision'>, id: number) {
		return {
			id: `d0d0d0d0-0000-4000-8000-${String(id).padStart(12, '0')}`,
			key: body.key,
			decision: body.decision,
			through_revision: body.through_revision,
			released_through_ms: body.released_through_ms,
			locked: body.locked,
			reason: body.reason,
			version: 1,
			decided_by: OPERATOR,
			decided_ms: RELEASED_MS + 100_000_000
		};
	}

	function end(decision: UpdateDecisionInfo, how: 'withdrawn' | 'replaced', why: string | null) {
		mock.decisions = mock.decisions.filter((one) => one.id !== decision.id);
		const { target, ...rest } = decision;
		mock.ended = [
			{
				...rest,
				level: target?.level ?? 'global',
				target: null,
				ended: how,
				ended_by: OPERATOR,
				ended_ms: RELEASED_MS + 200_000_000,
				ended_reason: why
			},
			...mock.ended
		];
	}

	await page.route(`${root}/update-decisions**`, async (route) => {
		const request = route.request();
		const url = new URL(request.url());
		if (request.method() === 'GET') {
			return url.searchParams.has('ended')
				? json(route, page_(mock.ended))
				: json(route, page_(mock.decisions));
		}
		const body = request.postDataJSON();
		if (url.pathname.endsWith('/preview')) {
			mock.previews.push(body);
			return json(route, preview(body));
		}
		mock.commits.push(body);
		await mock.gate;
		const refusal = refused(route);
		if (refusal) return refusal;
		mock.revision += 1;
		const counts = {
			tenant_revision: mock.revision,
			outer_effect: null,
			compiled_devices: 12,
			kept_devices: 2,
			changed_devices: 0
		};
		if (url.pathname.endsWith('/withdraw')) {
			const found = mock.decisions.find((one) => url.pathname.includes(one.id));
			if (!found) return json(route, { error: 'not_found', message: 'Gone.' }, 404);
			end(found, 'withdrawn', body.reason);
			return json(route, counts);
		}
		const old = mock.decisions.find(
			(one) => one.key === body.key && one.target?.level === body.target.level
		);
		if (old) end(old, 'replaced', null);
		const decision = { ...made(body, mock.commits.length), target: body.target };
		mock.decisions = [decision, ...mock.decisions];
		return json(route, { ...counts, decision, changed: true, refused_by: null });
	});

	await page.route(`${root}/update-exceptions**`, async (route) => {
		if (route.request().method() === 'GET') return json(route, page_(mock.exceptions));
		const body = route.request().postDataJSON();
		mock.commits.push(body);
		const exception: UpdateExceptionInfo = {
			id: `e0e0e0e0-0000-4000-8000-${String(mock.exceptions.length).padStart(12, '0')}`,
			key: body.key,
			level: body.target.level,
			target_id: body.target.site_id ?? body.target.device_id ?? null,
			reason: body.reason,
			recorded_by: OPERATOR,
			recorded_ms: RELEASED_MS + 100_000_000,
			closes_missing: Boolean(body.close_missing)
		};
		mock.exceptions = [exception, ...mock.exceptions];
		return json(route, exception, 201);
	});

	await page.route('**/api/v1/update-decisions/global**', async (route) => {
		const request = route.request();
		const url = new URL(request.url());
		if (request.method() === 'GET') {
			return json(route, page_(url.searchParams.has('ended') ? [] : mock.globalDecisions));
		}
		const body = request.postDataJSON();
		if (url.pathname.endsWith('/preview')) {
			mock.previews.push(body);
			const one = preview({ ...body, target: { level: 'tenant' } });
			return json(route, {
				global_version: 2,
				decision: null,
				is_in_force: false,
				through_revision: one.through_revision,
				released_through_ms: one.released_through_ms,
				effect: one.effect,
				tenant_count: 3,
				has_more_tenants: true
			} satisfies GlobalUpdateDecisionPreviewResponse);
		}
		mock.commits.push(body);
		await mock.gate;
		if (url.pathname.endsWith('/withdraw')) {
			mock.globalDecisions = mock.globalDecisions.filter((one) => !url.pathname.includes(one.id));
			return json(route, { global_version: 3 });
		}
		const decision = { ...made(body, 900 + mock.commits.length), target: null };
		mock.globalDecisions = [decision, ...mock.globalDecisions];
		return json(route, { decision, changed: true, global_version: 3 });
	});

	return mock;
}
