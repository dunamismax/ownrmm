import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import type {
	CancelJobResponse,
	DeviceInfo,
	DeviceInventory,
	DeviceSummary,
	JobInfo,
	JobOutputStreamFrame,
	SessionInfo,
	TenantInfo,
	TenantSigningInfo
} from '../src/lib/api/types.ts';
import { seedSignedMode } from './lib/signed-mode.ts';
import { INSTALL_JOB_ID, seedUpdates, type UpdatesMock } from './lib/updates-mock.ts';
import { settleBeforeNavigating, watch, WCAG_TAGS } from './lib/watch.ts';

// Regression suite for job detail status freshness & cancellation truthfulness:
// - F204 (PR-83, PR-129, PR-155): Refreshed JobInfo must supersede stale retained streamSnap
//   endSummary (`lost` -> `finished` with exit code, output totals, SHA-256, output_mismatch)
//   and stale non-final streamSnap.jobState (`queued` -> `running`), while delayed older GETs
//   must never regress newer stream events.
// - F255 (PR-148, PR-156, PR-231.3, PR-301, WU-177.5): Across scripts, restarts, installs,
//   RestartPanel, job detail metadata, and /jobs list, distinguish cancellation request
//   (`cancelled_ms`) from resolution (`cancel_resolved_ms`) and final outcome without inferring
//   delivery or completion solely from `cancelled_ms`.

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const SITE_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1';
const DEV_ONLINE = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd1';
const OPERATOR_ID = '00000000-0000-4000-8000-000000000001';
const VERSION_ID = '66666666-6666-4666-8666-666666666661';
const JOB_LOST = '77777711-7777-4777-8777-777777777711';
const JOB_QUEUED = '77777712-7777-4777-8777-777777777712';
const JOB_DELAY_END = '77777713-7777-4777-8777-777777777713';
const JOB_DELAY_LIVE = '77777714-7777-4777-8777-777777777714';
const JOB_CANCEL_RUN = '77777715-7777-4777-8777-777777777715';
const JOB_CANCEL_GRANTED = '77777716-7777-4777-8777-777777777716';
const JOB_CANCEL_PRE_UNRES = '77777717-7777-4777-8777-777777777717';
const JOB_CANCEL_PRE_RES = '77777718-7777-4777-8777-777777777718';
const JOB_HEALTHY = '77777719-7777-4777-8777-777777777719';
const NOW_MS = Date.UTC(2026, 11, 27, 12, 0, 0);
const BODY_SHA = '1'.repeat(64);
const LATE_SHA = 'c'.repeat(64);
const STREAM_SHA = 'd'.repeat(64);

function makeDeferred() {
	let resolve!: () => void;
	const promise = new Promise<void>((res) => {
		resolve = res;
	});
	return { promise, resolve };
}

function makeSession(role: 'tenant_admin' | 'technician' = 'tenant_admin'): SessionInfo {
	return {
		operator: {
			id: OPERATOR_ID,
			email: `${role}@example.test`,
			display_name: `Synthetic ${role}`,
			is_super_admin: false
		},
		tenants: [{ tenant_id: TENANT_A, name: 'Harbour Clinic', role }],
		expires_ms: Date.now() + 12 * 60 * 60 * 1000,
		step_up_until_ms: Date.now() + 5 * 60 * 1000
	};
}

const DEVICE_SUMMARY: DeviceSummary = {
	id: DEV_ONLINE,
	site_id: SITE_A,
	hostname: 'HARBOUR-DESK-01',
	os_family: 'windows',
	os_version: '10.0.26100',
	arch: 'x86_64',
	agent_version: '0.1.0',
	ring: 'standard',
	connected: true,
	enrolled_ms: NOW_MS - 86_400_000,
	last_seen_ms: NOW_MS,
	revoked_ms: null
};

const DEVICE_INFO: DeviceInfo = {
	...DEVICE_SUMMARY,
	enrollment_token_id: null,
	capabilities: {},
	reported_policy_sha256: null,
	last_protocol_version: 1
};

const INVENTORY: DeviceInventory = {
	device_id: DEV_ONLINE,
	site_id: SITE_A,
	connected: true,
	last_seen_ms: NOW_MS,
	hardware: null,
	os: null,
	network: null,
	software: null,
	services: null,
	accounts: null,
	readiness: null
};

function makeScriptJob(overrides: Partial<JobInfo> = {}): JobInfo {
	return {
		id: JOB_HEALTHY,
		device_id: DEV_ONLINE,
		author_operator_id: OPERATOR_ID,
		rule_id: null,
		tenant_script_version_id: VERSION_ID,
		global_script_version_id: null,
		request_id: '88888888-8888-4888-8888-888888888881',
		state: 'running',
		kind: 'script',
		updates: null,
		restart: null,
		interpreter: 'powershell',
		body_sha256: BODY_SHA,
		timeout_s: 120,
		output_cap_bytes: 262_144,
		created_ms: NOW_MS - 60_000,
		expires_ms: NOW_MS + 3_600_000,
		started_ms: NOW_MS - 50_000,
		finished_ms: null,
		cancelled_ms: null,
		exit_code: null,
		output_kept_bytes: 0,
		output_sha256: null,
		output_mismatch: false,
		signed_key_id: null,
		signed_signer: null,
		secret_env: [],
		sent_ms: NOW_MS - 58_000,
		acknowledged_ms: NOW_MS - 55_000,
		granted_ms: NOW_MS - 52_000,
		cancelled_by: null,
		cancel_resolved_ms: null,
		result_received_ms: null,
		restore_lost_ms: null,
		refusal_reason: null,
		check_reason: null,
		check_detail: null,
		output_bytes: null,
		agent_output_sha256: null,
		...overrides
	};
}

async function seedBase(page: Page, role: 'tenant_admin' | 'technician' = 'tenant_admin') {
	const session = makeSession(role);
	await page.addInitScript(() => {
		localStorage.setItem('ownrmm.session', '1');
	});
	// Catch-all first so no unmocked request falls through with 502/401.
	await page.route('**/api/v1/**', async (route) => {
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({ items: [], next_cursor: null })
		});
	});
	await seedSignedMode(page);
	await page.route('**/api/v1/session', async (route) => {
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(session)
		});
	});
	await page.route('**/api/v1/tenants', async (route) => {
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [{ id: TENANT_A, name: 'Harbour Clinic', archived: false, sites: 1, devices: 1 }],
				next_cursor: null
			})
		});
	});
	await page.route(`**/api/v1/tenants/${TENANT_A}`, async (route) => {
		const info: TenantInfo = {
			id: TENANT_A,
			name: 'Harbour Clinic',
			archived: false,
			role,
			signed_script_mode: false
		};
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(info)
		});
	});
	await page.route(`**/api/v1/tenants/${TENANT_A}/signing`, async (route) => {
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				signed_script_mode: false,
				key_list: null
			} satisfies TenantSigningInfo)
		});
	});
	await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, async (route) => {
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [{ id: SITE_A, name: 'Harbour North', created_ms: NOW_MS }],
				next_cursor: null
			})
		});
	});
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices`, async (route) => {
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({ items: [DEVICE_SUMMARY], next_cursor: null })
		});
	});
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices?*`, async (route) => {
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({ items: [DEVICE_SUMMARY], next_cursor: null })
		});
	});
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_ONLINE}`, async (route) => {
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(DEVICE_INFO)
		});
	});
	await page.route(
		`**/api/v1/tenants/${TENANT_A}/devices/${DEV_ONLINE}/inventory`,
		async (route) => {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(INVENTORY)
			});
		}
	);
}

async function expectAccessible(page: Page, label: string) {
	const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
	expect(results.violations, `${label} WCAG 2.2 AA violations`).toEqual([]);
	const state = await page.evaluate(() => ({
		inline: document.querySelectorAll('script:not([src]), style, [style]').length,
		overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth
	}));
	expect(state.inline, `${label}: inline`).toBe(0);
	expect(state.overflow, `${label}: overflow`).toBeLessThanOrEqual(0);
}

test.describe('F204: job detail freshness across retained stream snapshots and refreshed JobInfo', () => {
	test('refreshed JobInfo supersedes retained lost streamSnap.endSummary atomically (PR-83, PR-129)', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		await seedBase(page);

		let currentJob: JobInfo = makeScriptJob({
			id: JOB_LOST,
			state: 'lost',
			finished_ms: NOW_MS - 30_000,
			exit_code: null,
			output_bytes: null,
			output_kept_bytes: 0,
			output_sha256: null,
			output_mismatch: false
		});

		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_LOST}`, async (route) => {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(currentJob)
			});
		});

		await page.routeWebSocket(
			`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_LOST}/output/stream**`,
			(ws) => {
				ws.send(
					JSON.stringify({
						type: 'end',
						job_id: JOB_LOST,
						state: 'lost',
						exit_code: null,
						output_bytes: null,
						output_kept_bytes: 0,
						output_sha256: null,
						output_mismatch: false
					} satisfies JobOutputStreamFrame)
				);
				ws.close({ code: 1000 });
			}
		);

		await page.goto(`/jobs/${TENANT_A}/${JOB_LOST}`, { waitUntil: 'networkidle' });
		await expect(page.getByTestId('job-state-badge')).toHaveText('Lost');
		await expect(page.getByTestId('job-exit-code')).toHaveText('—');
		await expect(page.getByTestId('job-output-sha256')).toHaveText('—');
		await expect(page.getByText('Output integrity mismatch (PR-129):')).toHaveCount(0);

		// Late PR-83 agent result arrives on the server with PR-129 mismatch.
		currentJob = makeScriptJob({
			id: JOB_LOST,
			state: 'finished',
			finished_ms: NOW_MS,
			result_received_ms: NOW_MS,
			exit_code: 2,
			output_bytes: 128,
			output_kept_bytes: 64,
			output_sha256: LATE_SHA,
			output_mismatch: true
		});

		await page.getByRole('button', { name: 'Refresh' }).click();
		await expect(page.getByTestId('job-state-badge')).toHaveText('Finished (exit 2)');
		await expect(page.getByTestId('job-state-description')).toContainText(
			'Completed on the target device.'
		);
		await expect(page.getByTestId('job-exit-code')).toHaveText('2');
		await expect(page.getByTestId('job-output-sha256')).toContainText(LATE_SHA);
		await expect(page.locator('dl')).toContainText('64 B / 128 B');
		await expect(page.getByText('Output integrity mismatch (PR-129):')).toBeVisible();

		await expectAccessible(page, 'F204 refreshed lost->finished');
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('refreshed running JobInfo supersedes retained queued streamSnap.jobState', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		await seedBase(page);

		let currentJob: JobInfo = makeScriptJob({
			id: JOB_QUEUED,
			state: 'queued',
			started_ms: null,
			sent_ms: null,
			acknowledged_ms: null,
			granted_ms: null
		});

		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_QUEUED}`, async (route) => {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(currentJob)
			});
		});

		await page.routeWebSocket(
			`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_QUEUED}/output/stream**`,
			(ws) => {
				ws.send(
					JSON.stringify({
						type: 'caught_up',
						next_offset: 0,
						state: 'queued'
					} satisfies JobOutputStreamFrame)
				);
			}
		);

		await page.goto(`/jobs/${TENANT_A}/${JOB_QUEUED}`, { waitUntil: 'networkidle' });
		await expect(page.getByTestId('job-state-badge')).toHaveText('Queued');

		currentJob = makeScriptJob({
			id: JOB_QUEUED,
			state: 'running',
			started_ms: NOW_MS
		});

		await page.getByRole('button', { name: 'Refresh' }).click();
		await expect(page.getByTestId('job-state-badge')).toHaveText('Running');
		await expect(page.getByTestId('job-state-description')).toContainText(
			'Running on the target device.'
		);

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('healthy control: delayed older GET does not regress newer stream end or caught_up state', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		await seedBase(page);

		// Part A: delayed running GET vs newer stream endSummary (`finished`).
		let endGetCount = 0;
		const delayedRunningGet = makeDeferred();
		const runningGetStarted = makeDeferred();
		const endStreamHook: { sendEndFrame: (() => void) | null } = { sendEndFrame: null };

		const runningJob = makeScriptJob({ id: JOB_DELAY_END, state: 'running' });

		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_DELAY_END}`, async (route) => {
			endGetCount += 1;
			if (endGetCount === 1) {
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify(runningJob)
				});
				return;
			}
			// Hold the manual Refresh (request #2) while returning a stale `running` snapshot.
			// Note: onJobEnded will also fire a subsequent GET (#3); keep #3 returning `running`
			// too so the test proves a non-final GET cannot regress final stream endSummary.
			if (endGetCount === 2) {
				runningGetStarted.resolve();
				await delayedRunningGet.promise;
			}
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(runningJob)
			});
		});

		await page.routeWebSocket(
			`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_DELAY_END}/output/stream**`,
			(ws) => {
				ws.send(
					JSON.stringify({
						type: 'caught_up',
						next_offset: 0,
						state: 'running'
					} satisfies JobOutputStreamFrame)
				);
				endStreamHook.sendEndFrame = () => {
					ws.send(
						JSON.stringify({
							type: 'end',
							job_id: JOB_DELAY_END,
							state: 'finished',
							exit_code: 0,
							output_bytes: 32,
							output_kept_bytes: 32,
							output_sha256: STREAM_SHA,
							output_mismatch: false
						} satisfies JobOutputStreamFrame)
					);
					ws.close({ code: 1000 });
				};
			}
		);

		await page.goto(`/jobs/${TENANT_A}/${JOB_DELAY_END}`, { waitUntil: 'networkidle' });
		await expect(page.getByTestId('job-state-badge')).toHaveText('Running');
		await expect(page.getByTestId('stream-status')).toHaveText('Live stream');

		// Start Refresh (held), emit stream `end`, verify `Finished`, then release stale GET.
		await page.getByRole('button', { name: 'Refresh' }).click();
		await runningGetStarted.promise;
		endStreamHook.sendEndFrame?.();
		await expect(page.getByTestId('job-state-badge')).toHaveText('Finished');
		await expect(page.getByTestId('job-output-sha256')).toContainText(STREAM_SHA);
		delayedRunningGet.resolve();
		await page.waitForTimeout(100);
		await expect(page.getByTestId('job-state-badge')).toHaveText('Finished');
		await expect(page.getByTestId('job-output-sha256')).toContainText(STREAM_SHA);

		// Part B: delayed older `queued` GET vs newer stream `caught_up` (`running`).
		let liveGetCount = 0;
		const delayedQueuedGet = makeDeferred();
		const queuedGetStarted = makeDeferred();
		const liveStreamHook: { sendRunningCaughtUp: (() => void) | null } = {
			sendRunningCaughtUp: null
		};

		const queuedJob = makeScriptJob({
			id: JOB_DELAY_LIVE,
			state: 'queued',
			started_ms: null
		});

		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_DELAY_LIVE}`, async (route) => {
			liveGetCount += 1;
			if (liveGetCount === 2) {
				queuedGetStarted.resolve();
				await delayedQueuedGet.promise;
			}
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(queuedJob)
			});
		});

		await page.routeWebSocket(
			`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_DELAY_LIVE}/output/stream**`,
			(ws) => {
				liveStreamHook.sendRunningCaughtUp = () => {
					ws.send(
						JSON.stringify({
							type: 'caught_up',
							next_offset: 0,
							state: 'running'
						} satisfies JobOutputStreamFrame)
					);
				};
			}
		);

		await settleBeforeNavigating(page);
		await page.goto(`/jobs/${TENANT_A}/${JOB_DELAY_LIVE}`, { waitUntil: 'networkidle' });
		await expect(page.getByTestId('job-state-badge')).toHaveText('Queued');

		await page.getByRole('button', { name: 'Refresh' }).click();
		await queuedGetStarted.promise;
		liveStreamHook.sendRunningCaughtUp?.();
		await expect(page.getByTestId('job-state-badge')).toHaveText('Running');
		delayedQueuedGet.resolve();
		await page.waitForTimeout(100);
		await expect(page.getByTestId('job-state-badge')).toHaveText('Running');

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
});

test.describe('F255: cancellation request vs delivery/resolution across scripts, restarts, installs, detail, and list', () => {
	test('scripts detail, reload, late finished, pre-grant reload, and /jobs list distinguish request from resolution', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		await seedBase(page);

		const CANCEL_REQ_MS = NOW_MS - 10_000;
		const CANCEL_RES_MS = NOW_MS - 4_000;

		let runningJob = makeScriptJob({ id: JOB_CANCEL_RUN, state: 'running' });
		const grantedCancelJob = makeScriptJob({
			id: JOB_CANCEL_GRANTED,
			state: 'granted',
			started_ms: null,
			cancelled_ms: CANCEL_REQ_MS,
			cancelled_by: OPERATOR_ID,
			cancel_resolved_ms: null
		});
		const preGrantUnresolvedJob = makeScriptJob({
			id: JOB_CANCEL_PRE_UNRES,
			state: 'cancelled',
			started_ms: null,
			granted_ms: null,
			finished_ms: CANCEL_REQ_MS,
			cancelled_ms: CANCEL_REQ_MS,
			cancelled_by: OPERATOR_ID,
			cancel_resolved_ms: null
		});
		const preGrantResolvedJob = makeScriptJob({
			id: JOB_CANCEL_PRE_RES,
			state: 'cancelled',
			started_ms: null,
			sent_ms: null,
			acknowledged_ms: null,
			granted_ms: null,
			finished_ms: CANCEL_REQ_MS,
			cancelled_ms: CANCEL_REQ_MS,
			cancelled_by: OPERATOR_ID,
			cancel_resolved_ms: CANCEL_REQ_MS
		});
		const healthyRunningJob = makeScriptJob({ id: JOB_HEALTHY, state: 'running' });

		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs`, async (route) => {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [runningJob, grantedCancelJob, healthyRunningJob, preGrantResolvedJob],
					next_cursor: null
				})
			});
		});

		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_CANCEL_RUN}`, async (route) => {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(runningJob)
			});
		});
		await page.route(
			`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_CANCEL_RUN}/cancel`,
			async (route) => {
				runningJob = {
					...runningJob,
					cancelled_ms: CANCEL_REQ_MS,
					cancelled_by: OPERATOR_ID,
					cancel_resolved_ms: null
				};
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						job: runningJob,
						cancel_owed: true,
						changed: true
					} satisfies CancelJobResponse)
				});
			}
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_CANCEL_GRANTED}`, async (route) => {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(grantedCancelJob)
			});
		});
		await page.route(
			`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_CANCEL_PRE_UNRES}`,
			async (route) => {
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify(preGrantUnresolvedJob)
				});
			}
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_CANCEL_PRE_RES}`, async (route) => {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(preGrantResolvedJob)
			});
		});
		await page.routeWebSocket(`**/api/v1/tenants/${TENANT_A}/jobs/**/output/stream**`, (ws) => {
			const url = ws.url();
			if (url.includes(JOB_CANCEL_RUN)) {
				ws.send(
					JSON.stringify({
						type: 'caught_up',
						next_offset: 0,
						state: runningJob.state
					} satisfies JobOutputStreamFrame)
				);
			} else if (url.includes(JOB_CANCEL_GRANTED)) {
				ws.send(
					JSON.stringify({
						type: 'caught_up',
						next_offset: 0,
						state: 'granted'
					} satisfies JobOutputStreamFrame)
				);
			} else {
				ws.send(
					JSON.stringify({
						type: 'end',
						job_id: url.includes(JOB_CANCEL_PRE_UNRES) ? JOB_CANCEL_PRE_UNRES : JOB_CANCEL_PRE_RES,
						state: 'cancelled',
						exit_code: null,
						output_bytes: null,
						output_kept_bytes: 0,
						output_sha256: null,
						output_mismatch: false
					} satisfies JobOutputStreamFrame)
				);
				ws.close({ code: 1000 });
			}
		});

		// 1. Cancel a running script -> verify wording + metadata survive reload.
		await page.goto(`/jobs/${TENANT_A}/${JOB_CANCEL_RUN}`, { waitUntil: 'networkidle' });
		await page.getByRole('button', { name: 'Cancel job' }).click();
		await expect(page.getByTestId('job-state-badge')).toHaveText('Running');
		await expect(page.getByTestId('job-cancel-pending-badge')).toHaveText('Cancel requested');
		await expect(page.getByTestId('job-state-description')).toContainText(
			'awaiting delivery and resolution'
		);
		await expect(page.getByTestId('job-state-description')).not.toContainText('sent to the device');
		await expect(page.getByText('Cancelled at', { exact: true })).toHaveCount(0);
		await expect(page.getByTestId('job-cancel-requested')).toContainText('Cancellation requested');
		await expect(page.getByTestId('job-cancel-status')).toContainText(
			'Awaiting delivery and resolution on the device'
		);

		await page.reload({ waitUntil: 'networkidle' });
		await expect(page.getByTestId('job-state-description')).toContainText(
			'awaiting delivery and resolution'
		);
		await expect(page.getByTestId('job-state-description')).not.toContainText('sent to the device');
		await expect(page.getByText('Cancelled at', { exact: true })).toHaveCount(0);
		await expect(page.getByTestId('job-cancel-requested')).toContainText('Cancellation requested');
		await expect(page.getByTestId('job-cancel-status')).toContainText(
			'Awaiting delivery and resolution on the device'
		);

		// 2. Late finished after cancel request: first unresolved, then resolved.
		runningJob = {
			...runningJob,
			state: 'finished',
			exit_code: 0,
			finished_ms: NOW_MS,
			result_received_ms: NOW_MS,
			cancel_resolved_ms: null
		};
		await page.getByRole('button', { name: 'Refresh' }).click();
		await expect(page.getByTestId('job-state-badge')).toHaveText('Finished');
		await expect(page.getByTestId('job-cancel-pending-badge')).toHaveCount(0);
		await expect(page.getByTestId('job-state-description')).toContainText(
			'Completed on the target device after a cancellation was requested'
		);
		await expect(page.getByText('Cancelled at', { exact: true })).toHaveCount(0);
		await expect(page.getByTestId('job-cancel-requested')).toContainText('Cancellation requested');
		await expect(page.getByTestId('job-cancel-status')).toContainText(
			'Awaiting delivery and resolution on the device'
		);

		runningJob = { ...runningJob, cancel_resolved_ms: CANCEL_RES_MS };
		await page.getByRole('button', { name: 'Refresh' }).click();
		await expect(page.getByTestId('job-state-description')).toContainText(
			'before a cancellation request took effect'
		);
		await expect(page.getByTestId('job-cancel-status')).toContainText('Cancellation resolved');
		await expect(page.getByTestId('job-cancel-status')).not.toContainText('Awaiting delivery');

		// 3. Granted + pending cancellation.
		await settleBeforeNavigating(page);
		await page.goto(`/jobs/${TENANT_A}/${JOB_CANCEL_GRANTED}`, { waitUntil: 'networkidle' });
		await expect(page.getByTestId('job-state-badge')).toHaveText('Start granted');
		await expect(page.getByTestId('job-cancel-pending-badge')).toHaveText('Cancel requested');
		await expect(page.getByTestId('job-state-description')).toContainText(
			'cancellation has been requested'
		);
		await expect(page.getByTestId('job-cancel-requested')).toContainText('Cancellation requested');
		await expect(page.getByTestId('job-cancel-status')).toContainText(
			'Awaiting delivery and resolution on the device'
		);

		// 4. Pre-grant cancellation on reload: unresolved cleanup vs resolved queued cancel.
		await settleBeforeNavigating(page);
		await page.goto(`/jobs/${TENANT_A}/${JOB_CANCEL_PRE_UNRES}`, { waitUntil: 'networkidle' });
		await expect(page.getByTestId('job-state-badge')).toHaveText('Cancelled');
		await expect(page.getByTestId('job-state-description')).toContainText(
			'Cancelled before starting'
		);
		await expect(page.getByTestId('job-state-description')).toContainText(
			'awaiting delivery and resolution'
		);
		await expect(page.getByTestId('job-cancel-status')).toContainText(
			'Awaiting delivery and resolution on the device'
		);

		await settleBeforeNavigating(page);
		await page.goto(`/jobs/${TENANT_A}/${JOB_CANCEL_PRE_RES}`, { waitUntil: 'networkidle' });
		await expect(page.getByTestId('job-state-badge')).toHaveText('Cancelled');
		await expect(page.getByTestId('job-state-description')).toBeVisible();
		await expect(page.getByTestId('job-state-description')).not.toContainText('awaiting delivery');
		await expect(page.getByTestId('job-cancel-status')).toContainText('Cancellation resolved');

		// 5. /jobs list shows pending Cancel requested badge ONLY on non-final cancelled_ms jobs.
		// Reset runningJob to non-final with cancelled_ms set so both running & granted appear in list.
		runningJob = makeScriptJob({
			id: JOB_CANCEL_RUN,
			state: 'running',
			cancelled_ms: CANCEL_REQ_MS,
			cancel_resolved_ms: null
		});
		await settleBeforeNavigating(page);
		await page.goto('/jobs', { waitUntil: 'networkidle' });
		const runningCancelRow = page.locator('tbody tr', { hasText: JOB_CANCEL_RUN.slice(0, 8) });
		await expect(runningCancelRow).toContainText('Running');
		await expect(runningCancelRow.getByTestId('job-cancel-pending-badge')).toHaveText(
			'Cancel requested'
		);
		const grantedCancelRow = page.locator('tbody tr', {
			hasText: JOB_CANCEL_GRANTED.slice(0, 8)
		});
		await expect(grantedCancelRow).toContainText('Start granted');
		await expect(grantedCancelRow.getByTestId('job-cancel-pending-badge')).toHaveText(
			'Cancel requested'
		);
		const healthyRow = page.locator('tbody tr', { hasText: JOB_HEALTHY.slice(0, 8) });
		await expect(healthyRow).toContainText('Running');
		await expect(healthyRow.getByTestId('job-cancel-pending-badge')).toHaveCount(0);
		const preGrantRow = page.locator('tbody tr', { hasText: JOB_CANCEL_PRE_RES.slice(0, 8) });
		await expect(preGrantRow).toContainText('Cancelled');
		await expect(preGrantRow.getByTestId('job-cancel-pending-badge')).toHaveCount(0);

		await expectAccessible(page, 'F255 /jobs list light');
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('restarts panel, running/granted cancel + reload, and late restarted distinguish request from resolution', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		await seedBase(page, 'technician');
		const mock: UpdatesMock = await seedUpdates(page, TENANT_A);
		mock.canRestart = true;

		// 1. RestartPanel copy clarifies cancellation stops the restart only if it reaches the PC in time.
		await page.goto(`/devices/${TENANT_A}/${DEV_ONLINE}?tab=updates`, {
			waitUntil: 'networkidle'
		});
		await page.getByRole('button', { name: 'Restart this PC…' }).click();
		const panel = page.getByTestId('restart-panel');
		await expect(panel).toContainText('ask to cancel');
		await expect(panel).toContainText('only if the request reaches the PC before Windows begins');
		await expect(panel).not.toContainText('Until Windows begins you can cancel it');

		// 2. Ask for restart, open job, cancel while running, verify wording + metadata survive reload.
		await page.getByRole('button', { name: 'Ask for the restart' }).click();
		await page.getByRole('link', { name: 'Open the job of the restart' }).click();
		await page.getByRole('button', { name: 'Cancel job' }).click();
		await expect(page.getByTestId('job-state-badge')).toHaveText('Running');
		await expect(page.getByTestId('job-cancel-pending-badge')).toHaveText('Cancel requested');
		await expect(page.getByTestId('job-state-description')).toContainText(
			'Cancellation has been requested'
		);
		await expect(page.getByTestId('job-state-description')).toContainText(
			'reaches the PC before Windows accepts it'
		);
		await expect(page.getByTestId('job-state-description')).not.toContainText(
			'Cancelled. The PC does not restart'
		);
		await expect(page.getByText('Cancelled at', { exact: true })).toHaveCount(0);
		await expect(page.getByTestId('job-cancel-requested')).toContainText('Cancellation requested');
		await expect(page.getByTestId('job-cancel-status')).toContainText(
			'Awaiting delivery and resolution on the device'
		);

		await page.reload({ waitUntil: 'networkidle' });
		await expect(page.getByTestId('job-state-description')).toContainText(
			'Cancellation has been requested'
		);
		await expect(page.getByTestId('job-cancel-status')).toContainText(
			'Awaiting delivery and resolution on the device'
		);

		// 3. Granted + pending cancel.
		if (!mock.job) throw new Error('expected mock restart job');
		mock.job = { ...mock.job, state: 'granted', started_ms: null };
		await page.getByRole('button', { name: 'Refresh' }).click();
		await expect(page.getByTestId('job-state-badge')).toHaveText('Start granted');
		await expect(page.getByTestId('job-state-description')).toContainText(
			'Cancellation has been requested'
		);

		// 4. Late restarted outcome after cancel request (unresolved then resolved).
		mock.job = {
			...mock.job,
			state: 'finished',
			finished_ms: NOW_MS,
			cancel_resolved_ms: null,
			restart: {
				away_sessions: 'wait',
				result: 'restarted',
				reason: null,
				blocked: null,
				error: null
			}
		};
		await page.getByRole('button', { name: 'Refresh' }).click();
		await expect(page.getByTestId('job-state-badge')).toHaveText('Restarted');
		await expect(page.getByTestId('job-state-description')).toContainText(
			'The PC has restarted after a cancellation was requested'
		);
		await expect(page.getByText('Cancelled at', { exact: true })).toHaveCount(0);
		await expect(page.getByTestId('job-cancel-status')).toContainText(
			'Awaiting delivery and resolution on the device'
		);

		mock.job = { ...mock.job, cancel_resolved_ms: NOW_MS };
		await page.getByRole('button', { name: 'Refresh' }).click();
		await expect(page.getByTestId('job-state-description')).toContainText(
			'before a cancellation request took effect'
		);
		await expect(page.getByTestId('job-cancel-status')).toContainText('Cancellation resolved');

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('installs running/granted cancel + reload and late finished preserve goes-on warning without claiming cancelled', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		await seedBase(page, 'technician');
		const mock: UpdatesMock = await seedUpdates(page, TENANT_A);
		mock.canInstall = true;
		mock.refusals = { cumulative: null, older: null };

		await page.goto(`/devices/${TENANT_A}/${DEV_ONLINE}?tab=updates`, {
			waitUntil: 'networkidle'
		});
		await page.getByRole('checkbox', { name: /Choose .*approve me/ }).check();
		await page.getByRole('button', { name: 'Install chosen now…' }).click();
		await page.getByRole('button', { name: 'Install now', exact: true }).click();
		await page.getByRole('link', { name: 'Open the job' }).click();
		await expect(page).toHaveURL(new RegExp(INSTALL_JOB_ID));

		await page.getByRole('button', { name: 'Cancel job' }).click();
		await expect(page.getByTestId('job-state-badge')).toHaveText('Running');
		await expect(page.getByTestId('job-cancel-pending-badge')).toHaveText('Cancel requested');
		await expect(page.getByTestId('job-state-description')).toContainText(
			'Cancellation has been requested'
		);
		await expect(page.getByTestId('job-state-description')).toContainText(
			'An install that has begun goes on'
		);
		await expect(page.getByTestId('job-state-description')).toContainText(
			'once the request reaches the PC'
		);
		await expect(page.getByTestId('job-state-description')).not.toContainText(
			'nothing else begins'
		);
		await expect(page.getByText('Cancelled at', { exact: true })).toHaveCount(0);
		await expect(page.getByTestId('job-cancel-requested')).toContainText('Cancellation requested');
		await expect(page.getByTestId('job-cancel-status')).toContainText(
			'Awaiting delivery and resolution on the device'
		);

		await page.reload({ waitUntil: 'networkidle' });
		await expect(page.getByTestId('job-state-description')).toContainText(
			'Cancellation has been requested'
		);
		await expect(page.getByTestId('job-cancel-status')).toContainText(
			'Awaiting delivery and resolution on the device'
		);

		// Granted + pending cancel.
		if (!mock.job) throw new Error('expected mock install job');
		mock.job = { ...mock.job, state: 'granted', started_ms: null };
		await page.getByRole('button', { name: 'Refresh' }).click();
		await expect(page.getByTestId('job-state-badge')).toHaveText('Start granted');
		await expect(page.getByTestId('job-state-description')).toContainText(
			'Cancellation has been requested'
		);

		// Late finished after cancel request (unresolved then resolved).
		mock.job = { ...mock.job, state: 'finished', finished_ms: NOW_MS, cancel_resolved_ms: null };
		await page.getByRole('button', { name: 'Refresh' }).click();
		await expect(page.getByTestId('job-state-badge')).toHaveText('Finished');
		await expect(page.getByTestId('job-state-description')).toContainText(
			'after a cancellation was requested'
		);
		await expect(page.getByTestId('job-cancel-status')).toContainText(
			'Awaiting delivery and resolution on the device'
		);

		mock.job = { ...mock.job, cancel_resolved_ms: NOW_MS };
		await page.getByRole('button', { name: 'Refresh' }).click();
		await expect(page.getByTestId('job-cancel-status')).toContainText('Cancellation resolved');

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('healthy control: non-cancelled script renders cleanly with zero cancellation metadata and passes WCAG 2.2 AA in light and dark themes', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		await seedBase(page);

		const healthyJob = makeScriptJob({
			id: JOB_HEALTHY,
			state: 'finished',
			exit_code: 0,
			finished_ms: NOW_MS,
			output_bytes: 24,
			output_kept_bytes: 24,
			output_sha256: STREAM_SHA,
			cancelled_ms: null,
			cancel_resolved_ms: null
		});

		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_HEALTHY}`, async (route) => {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(healthyJob)
			});
		});
		await page.routeWebSocket(
			`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_HEALTHY}/output/stream**`,
			(ws) => {
				ws.send(
					JSON.stringify({
						type: 'end',
						job_id: JOB_HEALTHY,
						state: 'finished',
						exit_code: 0,
						output_bytes: 24,
						output_kept_bytes: 24,
						output_sha256: STREAM_SHA,
						output_mismatch: false
					} satisfies JobOutputStreamFrame)
				);
				ws.close({ code: 1000 });
			}
		);

		for (const colorScheme of ['light', 'dark'] as const) {
			await page.emulateMedia({ colorScheme });
			await page.goto(`/jobs/${TENANT_A}/${JOB_HEALTHY}`, { waitUntil: 'networkidle' });
			await expect(page.getByTestId('job-state-badge')).toHaveText('Finished');
			await expect(page.getByTestId('job-state-description')).toHaveText(
				'Completed on the target device.'
			);
			await expect(page.getByTestId('job-cancel-requested')).toHaveCount(0);
			await expect(page.getByTestId('job-cancel-status')).toHaveCount(0);
			await expect(page.getByTestId('job-cancel-pending-badge')).toHaveCount(0);
			await expectAccessible(page, `healthy finished job (${colorScheme})`);
		}

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
});
