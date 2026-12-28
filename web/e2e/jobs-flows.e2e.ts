import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import type {
	AuditEvent,
	CancelJobResponse,
	CreatedJobs,
	CreatedScript,
	DeviceInfo,
	DeviceSummary,
	JobInfo,
	JobOutputStreamFrame,
	Page as ApiPage,
	ScriptInfo,
	ScriptVersionInfo,
	SessionInfo,
	TenantInfo,
	TenantSigningInfo
} from '../src/lib/api/types.ts';
import { seedSignedMode } from './lib/signed-mode.ts';
import { watch, WCAG_TAGS } from './lib/watch.ts';

// Deterministic browser tests for P1.8d: script library, technician approval, Q-29 warnings,
// running diagnostics with public + secret parameters, live `ownrmm.operator.v1` output streaming
// with lag/catch-up, browser reopen persistence, queued/completed/expired/lost states (PR-139),
// cancelling a run, MT-88 auditor output restriction + audit hash visibility, strict text-only
// rendering of hostile endpoint data, mobile viewport overflow, and WCAG 2.2 AA in both themes.

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const DEV_ONLINE = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd1';
const DEV_OFFLINE = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd2';
const SCRIPT_ID = '55555555-5555-4555-8555-555555555551';
const VERSION_ID = '66666666-6666-4666-8666-666666666661';
const JOB_LIVE = '77777777-7777-4777-8777-777777777771';
const JOB_QUEUED = '77777777-7777-4777-8777-777777777772';
const JOB_EXPIRED = '77777777-7777-4777-8777-777777777773';
const JOB_LOST = '77777777-7777-4777-8777-777777777774';
const BODY_SHA = '1'.repeat(64);
const OUTPUT_SHA = '9'.repeat(64);

function b64url(text: string): string {
	return Buffer.from(text, 'utf8').toString('base64url');
}

function makeSession(role: 'super_admin' | 'tenant_admin' | 'technician' | 'auditor'): SessionInfo {
	return {
		operator: {
			id: '00000000-0000-4000-8000-000000000001',
			email: `${role}@example.test`,
			display_name: `Synthetic ${role}`,
			is_super_admin: role === 'super_admin'
		},
		tenants: [{ tenant_id: TENANT_A, name: 'Harbour Clinic', role }],
		expires_ms: Date.now() + 12 * 60 * 60 * 1000,
		step_up_until_ms: Date.now() + 5 * 60 * 1000
	};
}

async function seedSignedIn(page: Page, session: SessionInfo) {
	await page.addInitScript(() => {
		localStorage.setItem('ownrmm.session', '1');
	});
	await seedSignedMode(page);
	await page.route('**/api/v1/session', async (route) => {
		if (route.request().method() === 'GET') {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(session)
			});
			return;
		}
		await route.fallback();
	});
	await page.route('**/api/v1/tenants', async (route) => {
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [{ id: TENANT_A, name: 'Harbour Clinic', archived: false, sites: 1, devices: 2 }],
				next_cursor: null
			})
		});
	});
	await page.route(`**/api/v1/tenants/${TENANT_A}`, async (route) => {
		const info: TenantInfo = {
			id: TENANT_A,
			name: 'Harbour Clinic',
			archived: false,
			role: session.tenants[0]?.role ?? 'super_admin',
			signed_script_mode: false
		};
		await route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(info)
		});
	});
	// No list of signing keys: e2e/signing-flows.e2e.ts covers a tenant that has one.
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
}

async function expectAccessible(page: Page) {
	const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
	expect(
		results.violations,
		`WCAG 2.2 AA violations:\n${JSON.stringify(results.violations, null, 2)}`
	).toEqual([]);
	expect(results.passes.some((rule) => rule.id === 'color-contrast')).toBe(true);
	const overflow = await page.evaluate(
		() => document.documentElement.scrollWidth - document.documentElement.clientWidth
	);
	expect(overflow, 'page must not overflow horizontally').toBeLessThanOrEqual(0);
}

const SAMPLE_SCRIPT: ScriptInfo = {
	id: SCRIPT_ID,
	library: 'tenant',
	name: 'Check WinDefend <img src=x onerror=window.__xss=1>',
	description: 'Read-only diagnostic check',
	created_by: '00000000-0000-4000-8000-000000000001',
	created_ms: Date.UTC(2026, 11, 15, 1, 0, 0),
	archived_ms: null
};

const SAMPLE_VERSION: ScriptVersionInfo = {
	id: VERSION_ID,
	script_id: SCRIPT_ID,
	library: 'tenant',
	version: 1,
	interpreter: 'powershell',
	body: 'Write-Output "<script>window.__xss=2</script>WinDefend OK"',
	body_sha256: BODY_SHA,
	parameters: [
		{
			name: 'TARGET_SVC',
			type: 'string',
			description: 'Service name to inspect',
			required: true,
			secret: false,
			default: 'WinDefend',
			max_len: 64
		},
		{
			name: 'DIAG_TOKEN',
			type: 'string',
			description: 'One-time diagnostic token',
			required: true,
			secret: true
		}
	],
	os_families: ['windows'],
	timeout_s: 120,
	output_cap_bytes: 262_144,
	approved_for_technicians: false,
	approved_by: null,
	approved_ms: null,
	created_by: '00000000-0000-4000-8000-000000000001',
	created_ms: Date.UTC(2026, 11, 15, 1, 0, 0)
};

const DEVICES: DeviceSummary[] = [
	{
		id: DEV_ONLINE,
		site_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1',
		hostname: 'LAB-WIN11-<img src=x onerror=window.__xss=3>',
		os_family: 'windows',
		os_version: '10.0.26100',
		arch: 'x86_64',
		agent_version: '0.1.0',
		ring: 'standard',
		connected: true,
		enrolled_ms: Date.UTC(2026, 11, 14, 10, 0, 0),
		last_seen_ms: Date.UTC(2026, 11, 15, 1, 5, 0),
		revoked_ms: null
	},
	{
		id: DEV_OFFLINE,
		site_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1',
		hostname: 'LAB-LAPTOP-OFFLINE',
		os_family: 'windows',
		os_version: '10.0.19045',
		arch: 'x86_64',
		agent_version: '0.1.0',
		ring: 'standard',
		connected: false,
		enrolled_ms: Date.UTC(2026, 11, 14, 10, 0, 0),
		last_seen_ms: Date.UTC(2026, 11, 14, 18, 0, 0),
		revoked_ms: null
	}
];

function makeJobInfo(overrides: Partial<JobInfo> = {}): JobInfo {
	return {
		id: JOB_LIVE,
		device_id: DEV_ONLINE,
		author_operator_id: '00000000-0000-4000-8000-000000000001',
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
		created_ms: Date.UTC(2026, 11, 15, 1, 10, 0),
		expires_ms: Date.UTC(2026, 11, 16, 1, 10, 0),
		started_ms: Date.UTC(2026, 11, 15, 1, 10, 2),
		finished_ms: null,
		cancelled_ms: null,
		exit_code: null,
		output_kept_bytes: 0,
		output_sha256: null,
		output_mismatch: false,
		signed_key_id: null,
		signed_signer: null,
		secret_env: ['DIAG_TOKEN'],
		sent_ms: Date.UTC(2026, 11, 15, 1, 10, 1),
		acknowledged_ms: Date.UTC(2026, 11, 15, 1, 10, 1),
		granted_ms: Date.UTC(2026, 11, 15, 1, 10, 2),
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

test.describe('P1.8d deterministic script library, live output streaming, cancellation and auditor flows', () => {
	test('creates, approves, runs a library script with Q-29 warnings, streams live output with lag catch-up, survives reopen, and renders hostile text safely', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		await seedSignedIn(page, makeSession('tenant_admin'));

		let currentVersion: ScriptVersionInfo = { ...SAMPLE_VERSION };
		let currentJob: JobInfo = makeJobInfo();
		const scripts: ScriptInfo[] = [];

		await page.route(`**/api/v1/tenants/${TENANT_A}/devices**`, async (route) => {
			if (route.request().url().endsWith(`/${DEV_ONLINE}`)) {
				const devInfo: DeviceInfo = {
					...DEVICES[0]!,
					enrollment_token_id: null,
					capabilities: {},
					reported_policy_sha256: null,
					last_protocol_version: 1
				};
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify(devInfo)
				});
				return;
			}
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: DEVICES, next_cursor: null } satisfies ApiPage<DeviceSummary>)
			});
		});

		await page.route(`**/api/v1/tenants/${TENANT_A}/scripts`, async (route) => {
			if (route.request().method() === 'POST') {
				scripts.push(SAMPLE_SCRIPT);
				const created: CreatedScript = { script: SAMPLE_SCRIPT, version: currentVersion };
				await route.fulfill({
					status: 201,
					contentType: 'application/json',
					body: JSON.stringify(created)
				});
				return;
			}
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: scripts, next_cursor: null } satisfies ApiPage<ScriptInfo>)
			});
		});

		await page.route(
			`**/api/v1/tenants/${TENANT_A}/scripts/${SCRIPT_ID}/versions`,
			async (route) => {
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						items: [currentVersion],
						next_cursor: null
					} satisfies ApiPage<ScriptVersionInfo>)
				});
			}
		);

		await page.route(
			`**/api/v1/tenants/${TENANT_A}/scripts/${SCRIPT_ID}/versions/${VERSION_ID}/approval`,
			async (route) => {
				currentVersion = {
					...currentVersion,
					approved_for_technicians: true,
					approved_by: '00000000-0000-4000-8000-000000000001',
					approved_ms: Date.now()
				};
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify(currentVersion)
				});
			}
		);

		const runPayloads: Array<Record<string, unknown>> = [];
		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs`, async (route) => {
			if (route.request().method() === 'POST') {
				const posted = route.request().postDataJSON() as Record<string, unknown>;
				runPayloads.push(posted);
				const created: CreatedJobs = {
					request_id: String(posted.request_id ?? ''),
					jobs: [currentJob]
				};
				await route.fulfill({
					status: 201,
					contentType: 'application/json',
					body: JSON.stringify(created)
				});
				return;
			}
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [currentJob], next_cursor: null })
			});
		});

		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_LIVE}`, async (route) => {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(currentJob)
			});
		});

		// Intercept live `ownrmm.operator.v1` WebSocket stream: emit piece -> caught_up -> lagged ->
		// catch-up stderr piece -> end (with hostile HTML payload proving strict text-only rendering).
		const chunk1 = '<img src=x onerror=window.__xss=4>WinDefend running\n';
		const chunk2 = '<script>window.__xss=5</script>stderr notice\n';
		const chunk1Len = Buffer.byteLength(chunk1, 'utf8');
		const chunk2Len = Buffer.byteLength(chunk2, 'utf8');
		let streamConnections = 0;

		await page.routeWebSocket(
			`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_LIVE}/output/stream**`,
			(ws) => {
				streamConnections += 1;
				const frames: JobOutputStreamFrame[] =
					streamConnections === 1
						? [
								{
									type: 'piece',
									id: 'p1',
									offset_bytes: 0,
									stream: 'stdout',
									data_b64: b64url(chunk1),
									received_ms: Date.now()
								},
								{ type: 'caught_up', next_offset: chunk1Len, state: 'running' },
								{ type: 'lagged', next_offset: chunk1Len },
								{
									type: 'piece',
									id: 'p2',
									offset_bytes: chunk1Len,
									stream: 'stderr',
									data_b64: b64url(chunk2),
									received_ms: Date.now() + 10
								},
								{
									type: 'end',
									job_id: JOB_LIVE,
									state: 'finished',
									exit_code: 0,
									output_bytes: chunk1Len + chunk2Len,
									output_kept_bytes: chunk1Len + chunk2Len,
									output_sha256: OUTPUT_SHA,
									output_mismatch: false
								}
							]
						: [
								{
									type: 'piece',
									id: 'p1',
									offset_bytes: 0,
									stream: 'stdout',
									data_b64: b64url(chunk1),
									received_ms: Date.now()
								},
								{
									type: 'piece',
									id: 'p2',
									offset_bytes: chunk1Len,
									stream: 'stderr',
									data_b64: b64url(chunk2),
									received_ms: Date.now() + 10
								},
								{
									type: 'end',
									job_id: JOB_LIVE,
									state: 'finished',
									exit_code: 0,
									output_bytes: chunk1Len + chunk2Len,
									output_kept_bytes: chunk1Len + chunk2Len,
									output_sha256: OUTPUT_SHA,
									output_mismatch: false
								}
							];

				let idx = 0;
				const sendNext = () => {
					const next = frames[idx++];
					if (!next) {
						currentJob = makeJobInfo({
							state: 'finished',
							exit_code: 0,
							finished_ms: Date.now(),
							output_bytes: chunk1Len + chunk2Len,
							output_kept_bytes: chunk1Len + chunk2Len,
							output_sha256: OUTPUT_SHA
						});
						ws.close({ code: 1000, reason: 'ended' });
						return;
					}
					ws.send(JSON.stringify(next));
					setTimeout(sendNext, 25);
				};
				setTimeout(sendNext, 10);
			}
		);

		// 1. Open /scripts, open New script editor -> verify Q-29 warning in script editor.
		await page.goto('/scripts', { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { level: 1, name: 'Script library' })).toBeVisible();
		await page.getByRole('button', { name: 'New script' }).click();
		await expect(page.getByText(/Security warning \(Q-29\)/)).toBeVisible();

		await page.getByLabel('Script name').fill(SAMPLE_SCRIPT.name);
		await page.getByLabel('Description').fill(SAMPLE_SCRIPT.description);
		await page.getByLabel('Script body').fill(SAMPLE_VERSION.body);
		await page.getByRole('button', { name: 'Save script' }).click();

		// 2. Approve version for technicians, verify Q-29 warning BEFORE parameter entry.
		await expect(page.getByRole('button', { name: 'Approve for technicians' })).toBeVisible();
		await page.getByRole('button', { name: 'Approve for technicians' }).click();
		await expect(page.getByText('Version v1 is now approved for technicians.')).toBeVisible();

		await expect(page.getByTestId('q29-run-warning')).toContainText(
			'Before entering parameters (Q-29)'
		);
		// Secret parameter input must be masked (`type="password"`).
		await expect(page.locator('#run-param-DIAG_TOKEN')).toHaveAttribute('type', 'password');
		await page.locator('#run-param-DIAG_TOKEN').fill('SECRET_VALUE_NEVER_EXPOSED');
		await page.getByRole('checkbox', { name: /LAB-WIN11-/ }).check();

		// 3. Submit run -> navigates to live job detail page and streams live output + lag catch-up!
		await page.getByRole('button', { name: 'Run script' }).click();
		await expect(page).toHaveURL(new RegExp(`/jobs/${TENANT_A}/${JOB_LIVE}$`));
		expect(runPayloads[0]?.script_version_id).toBe(VERSION_ID);

		await expect(page.getByTestId('job-state-badge')).toHaveText('Finished');
		await expect(page.getByTestId('stream-lag-count')).toContainText('Catch-up recoveries: 1');
		await expect(page.getByTestId('job-output-sha256')).toContainText(OUTPUT_SHA);
		await expect(page.getByTestId('job-secret-names')).toContainText('DIAG_TOKEN');
		await expect(page.getByTestId('job-output-log')).toContainText(
			'<img src=x onerror=window.__xss=4>WinDefend running'
		);
		await expect(page.getByTestId('job-output-log')).toContainText(
			'[stderr] <script>window.__xss=5</script>stderr notice'
		);

		// Secret value must NEVER appear anywhere in page text.
		await expect(page.locator('body')).not.toContainText('SECRET_VALUE_NEVER_EXPOSED');

		// Zero XSS execution from hostile script name, hostname, script body, or output chunks!
		const xssCheck = await page.evaluate(() => ({
			flag: (window as unknown as { __xss?: unknown }).__xss,
			injectedImgs: document.querySelectorAll('img[src="x"]').length
		}));
		expect(xssCheck).toEqual({ flag: undefined, injectedImgs: 0 });

		// 4. Simulate closing and reopening the browser on /jobs/[tenantId]/[jobId] -> persists!
		await page.reload({ waitUntil: 'networkidle' });
		await expect(page.getByTestId('job-state-badge')).toHaveText('Finished');
		await expect(page.getByTestId('job-output-log')).toContainText('WinDefend running');
		await expect(page.getByText(VERSION_ID)).toBeVisible();
		expect(streamConnections).toBe(2);

		await expectAccessible(page);
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('exercises queued (offline) + cancel, expired, and lost (PR-139) states, and WCAG 2.2 AA in light and dark themes', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		await seedSignedIn(page, makeSession('tenant_admin'));

		let queuedJob = makeJobInfo({
			id: JOB_QUEUED,
			device_id: DEV_OFFLINE,
			state: 'queued',
			started_ms: null,
			sent_ms: null,
			acknowledged_ms: null,
			granted_ms: null
		});
		const expiredJob = makeJobInfo({
			id: JOB_EXPIRED,
			device_id: DEV_OFFLINE,
			state: 'expired',
			started_ms: null,
			finished_ms: Date.UTC(2026, 11, 15, 2, 0, 0)
		});
		const lostJob = makeJobInfo({
			id: JOB_LOST,
			device_id: DEV_ONLINE,
			state: 'lost',
			finished_ms: Date.UTC(2026, 11, 15, 2, 5, 0)
		});

		await page.route(`**/api/v1/tenants/${TENANT_A}/devices**`, async (route) => {
			if (route.request().url().endsWith(`/${DEV_OFFLINE}`)) {
				await route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify({
						...DEVICES[1]!,
						enrollment_token_id: null,
						capabilities: {},
						reported_policy_sha256: null,
						last_protocol_version: 1
					})
				});
				return;
			}
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: DEVICES, next_cursor: null })
			});
		});

		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs`, async (route) => {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [queuedJob, expiredJob, lostJob], next_cursor: null })
			});
		});

		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_QUEUED}`, async (route) => {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(queuedJob)
			});
		});
		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_QUEUED}/cancel`, async (route) => {
			queuedJob = {
				...queuedJob,
				state: 'cancelled',
				cancelled_ms: Date.now(),
				finished_ms: Date.now()
			};
			const reply: CancelJobResponse = { job: queuedJob, cancel_owed: false, changed: true };
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(reply)
			});
		});
		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_EXPIRED}`, async (route) => {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(expiredJob)
			});
		});
		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_LOST}`, async (route) => {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(lostJob)
			});
		});
		await page.routeWebSocket(`**/api/v1/tenants/${TENANT_A}/jobs/**/output/stream**`, (ws) => {
			const url = ws.url();
			if (url.includes(JOB_QUEUED)) {
				ws.send(JSON.stringify({ type: 'caught_up', next_offset: 0, state: queuedJob.state }));
			} else if (url.includes(JOB_EXPIRED)) {
				ws.send(
					JSON.stringify({
						type: 'end',
						job_id: JOB_EXPIRED,
						state: 'expired',
						exit_code: null,
						output_bytes: null,
						output_kept_bytes: 0,
						output_sha256: null,
						output_mismatch: false
					} satisfies JobOutputStreamFrame)
				);
				ws.close({ code: 1000 });
			} else if (url.includes(JOB_LOST)) {
				ws.send(
					JSON.stringify({
						type: 'end',
						job_id: JOB_LOST,
						state: lostJob.state,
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

		// Browse /jobs -> check light & dark WCAG 2.2 AA and verify all 3 states render.
		await page.goto('/jobs', { waitUntil: 'networkidle' });
		await expect(page.locator('tbody')).toContainText('Queued');
		await expect(page.locator('tbody')).toContainText('Expired');
		await expect(page.locator('tbody')).toContainText('Lost');
		await expectAccessible(page);

		// Switch theme to Dark and verify WCAG 2.2 AA in dark theme too.
		await page.getByRole('group', { name: 'Theme' }).getByText('Dark', { exact: true }).click();
		await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
		await expectAccessible(page);

		// Open queued offline job -> cancel it!
		await page.goto(`/jobs/${TENANT_A}/${JOB_QUEUED}`, { waitUntil: 'networkidle' });
		await expect(page.getByTestId('job-state-badge')).toHaveText('Queued');
		await page.getByRole('button', { name: 'Cancel job' }).click();
		await expect(page.getByText('Job cancelled before starting.')).toBeVisible();
		await expect(page.getByTestId('job-state-badge')).toHaveText('Cancelled');

		// Open expired job -> verify explanation.
		await page.goto(`/jobs/${TENANT_A}/${JOB_EXPIRED}`, { waitUntil: 'networkidle' });
		await expect(page.getByTestId('job-state-badge')).toHaveText('Expired');
		await expect(page.getByTestId('job-state-description')).toContainText('expiry deadline');

		// Open lost job -> verify PR-139 explanation.
		await page.goto(`/jobs/${TENANT_A}/${JOB_LOST}`, { waitUntil: 'networkidle' });
		await expect(page.getByTestId('job-state-badge')).toHaveText('Lost');
		await expect(page.getByTestId('job-state-description')).toContainText('PR-139');
		await expectAccessible(page);

		// MT-167: the check on the PC ended it, and the page says why instead of what the state's name suggests.
		Object.assign(lostJob, {
			state: 'failed_to_start',
			started_ms: null,
			check_reason: 'mismatch',
			check_detail: 'body'
		});
		await page.goto(`/jobs/${TENANT_A}/${JOB_LOST}`, { waitUntil: 'networkidle' });
		await expect(page.getByTestId('job-state-description')).toContainText('did not run it');
		await expect(page.getByTestId('job-check')).toContainText('not what the operator signed');
		await expect(page.getByTestId('job-check')).toContainText('mismatch: body');
		await expectAccessible(page);

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('auditor sees job status, output_sha256 and audit record with secret names only, and never fetches output (MT-88)', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		await seedSignedIn(page, makeSession('auditor'));

		let outputRequests = 0;
		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_LIVE}/output**`, async (route) => {
			outputRequests += 1;
			await route.fulfill({
				status: 403,
				contentType: 'application/json',
				body: JSON.stringify({ error: 'permission_denied', message: 'Denied' })
			});
		});
		await page.routeWebSocket(
			`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_LIVE}/output/stream**`,
			(ws) => {
				outputRequests += 1;
				ws.close({ code: 4403 });
			}
		);

		const completedJob = makeJobInfo({
			state: 'finished',
			exit_code: 0,
			finished_ms: Date.UTC(2026, 11, 15, 1, 10, 5),
			output_bytes: 128,
			output_kept_bytes: 128,
			output_sha256: OUTPUT_SHA
		});

		await page.route(`**/api/v1/tenants/${TENANT_A}/devices**`, async (route) => {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: DEVICES, next_cursor: null })
			});
		});
		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_LIVE}`, async (route) => {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(completedJob)
			});
		});

		const auditEntries: AuditEvent[] = [
			{
				seq: 2,
				time_ms: Date.UTC(2026, 11, 15, 1, 10, 5),
				actor_kind: 'device',
				actor_id: DEV_ONLINE,
				action: 'job.result',
				target_kind: 'job',
				target_id: JOB_LIVE,
				detail: {
					body_sha256: BODY_SHA,
					device_id: DEV_ONLINE,
					env: { TARGET_SVC: 'WinDefend' },
					secret_env: ['DIAG_TOKEN'],
					exit_code: 0,
					output_sha256: OUTPUT_SHA
				},
				entry_hash: 'f'.repeat(64)
			}
		];
		await page.route(`**/api/v1/tenants/${TENANT_A}/audit**`, async (route) => {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: auditEntries, next_cursor: null })
			});
		});

		// 1. Open job detail as auditor -> Scripts nav hidden, output restricted, hash visible, 0 output requests!
		await page.goto(`/jobs/${TENANT_A}/${JOB_LIVE}`, { waitUntil: 'networkidle' });
		const nav = page.getByRole('navigation', { name: 'Console' });
		await expect(nav.getByRole('link', { name: 'Scripts' })).toHaveCount(0);
		await expect(page.getByRole('button', { name: 'Cancel job' })).toHaveCount(0);
		await expect(page.getByTestId('job-output-sha256')).toContainText(OUTPUT_SHA);
		await expect(page.getByTestId('output-restricted-notice')).toContainText('MT-88');
		expect(outputRequests).toBe(0);

		// 2. Navigate to /audit -> verify output_sha256, secret_env name only, and entry_hash are shown.
		await nav.getByRole('link', { name: 'Audit' }).click();
		await expect(page.getByRole('heading', { name: 'Tenant audit entries' })).toBeVisible();
		await expect(page.locator('tbody')).toContainText('job.result');
		await expect(page.locator('tbody')).toContainText(OUTPUT_SHA);
		await expect(page.locator('tbody')).toContainText('DIAG_TOKEN');
		await expect(page.locator('tbody')).toContainText('f'.repeat(64));

		await expectAccessible(page);
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('edits numeric inputs cleanly on /scripts (create, parameter bounds, run overrides) and /jobs (ad-hoc) without .trim() errors', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		await seedSignedIn(page, makeSession('tenant_admin'));

		const createdScriptPayloads: Array<Record<string, unknown>> = [];
		const runPayloads: Array<Record<string, unknown>> = [];
		const adHocPayloads: Array<Record<string, unknown>> = [];
		let savedScript: ScriptInfo | null = null;
		let savedVersion: ScriptVersionInfo | null = null;

		await page.route(`**/api/v1/tenants/${TENANT_A}/devices**`, async (route) => {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: DEVICES, next_cursor: null } satisfies ApiPage<DeviceSummary>)
			});
		});

		await page.route(`**/api/v1/tenants/${TENANT_A}/scripts`, async (route) => {
			if (route.request().method() === 'POST') {
				const posted = route.request().postDataJSON() as Record<string, unknown>;
				createdScriptPayloads.push(posted);
				savedScript = {
					...SAMPLE_SCRIPT,
					name: String(posted.name ?? ''),
					description: String(posted.description ?? '')
				};
				savedVersion = {
					...SAMPLE_VERSION,
					body: String(posted.body ?? ''),
					timeout_s: Number(posted.timeout_s),
					output_cap_bytes: Number(posted.output_cap_bytes),
					parameters: (posted.parameters as ScriptVersionInfo['parameters']) ?? [],
					approved_for_technicians: true
				};
				await route.fulfill({
					status: 201,
					contentType: 'application/json',
					body: JSON.stringify({
						script: savedScript,
						version: savedVersion
					} satisfies CreatedScript)
				});
				return;
			}
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: savedScript ? [savedScript] : [],
					next_cursor: null
				} satisfies ApiPage<ScriptInfo>)
			});
		});

		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs`, async (route) => {
			if (route.request().method() === 'POST') {
				const posted = route.request().postDataJSON() as Record<string, unknown>;
				runPayloads.push(posted);
				const jobs: JobInfo[] = [
					makeJobInfo({ id: JOB_QUEUED, device_id: DEV_ONLINE, state: 'queued' }),
					makeJobInfo({ id: JOB_EXPIRED, device_id: DEV_OFFLINE, state: 'queued' })
				];
				await route.fulfill({
					status: 201,
					contentType: 'application/json',
					body: JSON.stringify({
						request_id: String(posted.request_id ?? ''),
						jobs
					} satisfies CreatedJobs)
				});
				return;
			}
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null })
			});
		});

		await page.route(`**/api/v1/tenants/${TENANT_A}/jobs/ad-hoc`, async (route) => {
			const posted = route.request().postDataJSON() as Record<string, unknown>;
			adHocPayloads.push(posted);
			const jobs: JobInfo[] = [
				makeJobInfo({ id: JOB_QUEUED, device_id: DEV_ONLINE, state: 'queued' }),
				makeJobInfo({ id: JOB_EXPIRED, device_id: DEV_OFFLINE, state: 'queued' })
			];
			await route.fulfill({
				status: 201,
				contentType: 'application/json',
				body: JSON.stringify({
					request_id: String(posted.request_id ?? ''),
					jobs
				} satisfies CreatedJobs)
			});
		});

		// 1. /scripts: edit Default timeout (seconds), Default output cap (bytes), and parameter numeric fields.
		await page.goto('/scripts', { waitUntil: 'networkidle' });
		await page.getByRole('button', { name: 'New script' }).click();
		await page.getByLabel('Script name').fill('Numeric Input Regression');
		await page.getByLabel('Description').fill('Verifies Svelte 5 number input handling');
		await page.getByLabel('Default timeout (seconds)').fill('60');
		await page.getByLabel('Default output cap (bytes)').fill('');
		await page.getByLabel('Script body').fill('Write-Output "ok"');

		// Clearing required output cap must report a validation error instead of throwing or coercing to 0.
		await page.getByRole('button', { name: 'Save script' }).click();
		await expect(page.getByText('Output cap must be between 0 and 262,144 bytes.')).toBeVisible();
		expect(createdScriptPayloads).toHaveLength(0);

		await page.getByLabel('Default output cap (bytes)').fill('65536');

		// Add string param with numeric Max UTF-8 bytes and integer param with numeric Minimum & Maximum.
		await page.getByRole('button', { name: 'Add parameter' }).click();
		await page.getByLabel('Environment variable name').first().fill('SVC_NAME');
		await page.getByLabel('Max UTF-8 bytes (optional)').first().fill('64');

		await page.getByRole('button', { name: 'Add parameter' }).click();
		await page.getByLabel('Environment variable name').nth(1).fill('RETRY_COUNT');
		await page.getByLabel('Type').nth(1).selectOption('integer');
		await page.getByLabel('Minimum (optional)').fill('1');
		await page.getByLabel('Maximum (optional)').fill('10');

		await page.getByRole('button', { name: 'Save script' }).click();
		await expect(
			page.getByText('Script "Numeric Input Regression" created with version 1')
		).toBeVisible();
		await expect(
			page.getByRole('heading', { name: /Version v1 source.*timeout 60s · cap 64\.0 KiB/ })
		).toBeVisible();

		expect(createdScriptPayloads).toHaveLength(1);
		expect(createdScriptPayloads[0]?.timeout_s).toBe(60);
		expect(createdScriptPayloads[0]?.output_cap_bytes).toBe(65_536);
		expect(createdScriptPayloads[0]?.parameters).toEqual([
			{
				name: 'SVC_NAME',
				type: 'string',
				description: '',
				required: true,
				secret: false,
				max_len: 64
			},
			{
				name: 'RETRY_COUNT',
				type: 'integer',
				description: '',
				required: true,
				secret: false,
				min: 1,
				max: 10
			}
		]);

		// 2. /scripts Run version form: edit timeout override, output cap override, and queue expiry.
		await page.getByRole('checkbox', { name: /LAB-WIN11-/ }).check();
		await page.getByRole('checkbox', { name: /LAB-LAPTOP-OFFLINE/ }).check();
		await page.locator('#run-param-SVC_NAME').fill('WinDefend');
		await page.locator('#run-param-RETRY_COUNT').fill('3');
		await page.getByLabel('Timeout override (s, optional)').fill('45');
		await page.getByLabel('Output cap override (bytes, optional)').fill('32768');
		await page.getByLabel('Queue expiry (seconds)').fill('3600');
		await page.getByRole('button', { name: 'Run script' }).click();
		await expect(page.getByText('Queued 2 job(s):')).toBeVisible();

		expect(runPayloads).toHaveLength(1);
		expect(runPayloads[0]?.timeout_s).toBe(45);
		expect(runPayloads[0]?.output_cap_bytes).toBe(32_768);
		expect(runPayloads[0]?.expires_in_s).toBe(3600);

		// 3. /jobs Run ad-hoc script form: edit timeout, output cap, and queue expiry.
		await page.goto('/jobs', { waitUntil: 'networkidle' });
		await page.getByRole('button', { name: 'Run ad-hoc script' }).click();
		await page.getByRole('checkbox', { name: /LAB-WIN11-/ }).check();
		await page.getByRole('checkbox', { name: /LAB-LAPTOP-OFFLINE/ }).check();
		await page.getByLabel('Timeout (seconds)').fill('90');
		await page.getByLabel('Output cap (bytes)').fill('16384');
		await page.getByLabel('Queue expiry (seconds)').fill('7200');
		await page.getByLabel('Script body').fill('Write-Output "adhoc"');
		await page.getByRole('button', { name: 'Queue ad-hoc script' }).click();
		await expect(page.getByText('Queued 2 ad-hoc job(s):')).toBeVisible();

		expect(adHocPayloads).toHaveLength(1);
		expect(adHocPayloads[0]?.timeout_s).toBe(90);
		expect(adHocPayloads[0]?.output_cap_bytes).toBe(16_384);
		expect(adHocPayloads[0]?.expires_in_s).toBe(7200);

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
});
