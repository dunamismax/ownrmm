import { expect, test, type Page } from '@playwright/test';
import type { DeviceEffectivePolicy, UpdateDecisionPreviewResponse } from '../src/lib/api/types.ts';
import { SimulatedAgent } from './lib/sim-agent.ts';
import {
	NO_STACK,
	SERVER_TAG,
	STACK,
	startIsolatedStack,
	type IsolatedStack
} from './lib/stack.ts';
import { settleBeforeNavigating } from './lib/watch.ts';

// P3.2b4 against a real ownrmm-server, PostgreSQL 18 and two simulated PCs: one whose agent takes
// policies for Windows updates, as one will from P3.2d on, and one whose agent does not, as today.
// A policy with rings and a window, an approval, a conflict, a hold and a withdrawal, each seen in what
// the first PC is sent. The first PC also installs by name, as a lab build does (P3.2b5).

const UPDATE_ID = 'f0f0f0f0-1111-4222-8333-444444444444';
const TITLE = '2026-12 Cumulative Update <script>alert(1)</script>';
const OTHER_ID = 'f0f0f0f0-1111-4222-8333-555555555555';
const OTHER_TITLE = 'Update for the removal tool';
const EMPTY_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
const DAY_MS = 86_400_000;

function policyOf(frame: Record<string, unknown>): Record<string, unknown> {
	const document = Buffer.from(String(frame.document), 'base64url').toString('utf8');
	return JSON.parse(document) as Record<string, unknown>;
}

/** The part of a compiled policy that is about Windows updates. */
function settingsOf(document: Record<string, unknown> | null): Record<string, unknown> {
	const families = document?.families as Record<string, { settings: Record<string, unknown> }>;
	return families?.windows_update?.settings ?? {};
}

/** Takes policies as an agent does, one after another, until one says what is waited for. */
async function takePolicyThat(
	agent: SimulatedAgent,
	says: (settings: Record<string, unknown>) => boolean
): Promise<Record<string, unknown>> {
	for (;;) {
		// It is sent at most one a minute.
		const frame = await agent.waitForFrame((one) => one.t === 'policy.set', 75_000);
		agent.sendPolicyAck(String(frame.sha256));
		const settings = settingsOf(policyOf(frame));
		if (says(settings)) return settings;
	}
}

async function signInAndMakeTenant(page: Page, stack: IsolatedStack) {
	await page.goto(stack.origin, { waitUntil: 'networkidle' });
	await page.getByLabel('Email address').fill(stack.operator.email);
	await page.getByLabel('Password').fill(stack.operator.password);
	await page.getByLabel('Authenticator code').fill(await stack.totp.nextCode());
	await page.getByRole('button', { name: 'Sign in with password' }).click();
	await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
	// MT-277: new tenants default to signed-script mode; opt out explicitly to exercise unsigned
	// update holds/decisions (signed protection exceptions are exercised in protection-server.e2e.ts).
	await page.getByLabel('Tenant name').fill('Patch Lab');
	await page.getByRole('checkbox', { name: 'Create without signed-script mode' }).check();
	await page.getByRole('button', { name: 'Create tenant' }).click();
	await expect(page.getByText('Tenant "Patch Lab" created.')).toBeVisible();
	const nav = page.getByRole('navigation', { name: 'Console' });
	await nav.getByRole('link', { name: 'Sites & tokens' }).click();
	await page.getByLabel('New site name').fill('Main Office');
	await page.getByRole('button', { name: 'Create site' }).click();
	await expect(page.getByText('Site "Main Office" created.')).toBeVisible();
	await page.getByLabel('Max uses').fill('2');
	await page.getByRole('button', { name: 'Create enrollment token' }).click();
	const token = (await page.getByTestId('issued-enrollment-token').textContent())?.trim() ?? '';
	return { token, tenantId: await page.getByLabel('Active tenant').inputValue(), nav };
}

test.describe(
	'Windows Update policies and decisions against a real server',
	{ tag: SERVER_TAG },
	() => {
		test.skip(!STACK, NO_STACK);
		let stack: IsolatedStack | undefined;

		test.beforeAll(async () => {
			if (STACK) stack = await startIsolatedStack();
		});
		test.afterAll(async () => {
			await stack?.stop();
			stack = undefined;
		});

		test('sets rings and a window, approves, meets a conflict, holds and withdraws, and the PC is sent each', async ({
			page
		}) => {
			test.setTimeout(240_000);
			if (!stack) throw new Error('isolated stack not started');
			const errors: string[] = [];
			settleBeforeNavigating(page);
			page.on('pageerror', (error) => errors.push(error.message));
			page.on('console', (message) => {
				if (message.type() === 'error') errors.push(message.text());
			});
			const { token, tenantId, nav } = await signInAndMakeTenant(page, stack);

			const taking = new SimulatedAgent(stack, { hostname: 'PATCH-WIN11-01' });
			const today = new SimulatedAgent(stack, { hostname: 'PATCH-WIN11-02' });
			try {
				for (const agent of [taking, today]) expect((await agent.enroll(token)).status).toBe(200);
				// The policy: the standard ring waits three days, and there is one window.
				await nav.getByRole('link', { name: 'Policies' }).click();
				await page.getByLabel('Policy family').selectOption('windows_update');
				await page.getByRole('button', { name: 'New policy' }).click();
				const form = page.getByRole('form', { name: 'Create Windows Update policy' });
				await form.getByLabel('Policy name').fill('Patch by ring');
				await form.locator('#create-policy-enforcement-mode').selectOption('enforce');
				await form.getByLabel('Standard: wait (days)').fill('3');
				await form.getByLabel('Set the windows in this policy').check();
				await form.getByRole('checkbox', { name: 'Tuesday' }).check();
				await form.getByRole('button', { name: 'Create policy' }).click();
				await expect(page.getByText('Policy "Patch by ring" (v1) created')).toBeVisible();
				await expect(page.getByTestId('selected-policy-warnings')).toContainText(
					'never restarts a PC'
				);

				await page.getByRole('tab', { name: 'Assignments' }).click();
				await page.getByRole('button', { name: 'Preview assignment' }).click();
				await expect(page.getByTestId('tenant-policy-preview-changes-patching')).toBeVisible();
				await expect(page.getByTestId('tenant-policy-preview-patching-count')).toHaveText('2');
				await page.getByRole('button', { name: 'Confirm assignment' }).click();
				await expect(page.getByText(/Assigned policy to Tenant/)).toBeVisible();
				// The PCs connect now, because a PC is sent at most one policy a minute (PR-95).
				const features = ['inventory.v1', 'job.start-grant', 'patch.v1'];
				await taking.connect({
					features: [...features, 'install-updates.v1'],
					policySchemas: { defender: 1, windows_update: 1 }
				});
				const settings = await takePolicyThat(taking, (one) =>
					JSON.stringify(one.enforcement_mode ?? null).includes('"enforce"')
				);
				expect(settings.ring_wait_days).toMatchObject({ standard: { value: 3 } });
				expect(settings.maintenance_windows).toMatchObject({
					value: [{ days: ['tuesday'], start_minute: 1_320, length_minutes: 240 }]
				});
				await today.connect({ features, policySchemas: { defender: 1 } });
				const now = Date.now();
				// A release is a day (WU-48).
				const releasedMs = Math.floor(now / DAY_MS) * DAY_MS - 2 * DAY_MS;
				const offered = { updateId: UPDATE_ID, title: TITLE, kb: 5_031_234, releasedMs };
				for (const agent of [taking, today]) {
					const ack = await agent.sendPatchReport({
						sequence: 1,
						observedMs: now,
						updates: [{ ...offered, revision: 201, decision: 'waiting' }]
					});
					expect(ack.status).toBe('accepted');
				}
				// The approval.
				await nav.getByRole('link', { name: 'Updates' }).click();
				await expect(page.getByRole('rowheader', { name: TITLE })).toBeVisible();
				await expect(page.getByRole('cell', { name: /^2 PCs/ })).toBeVisible();
				await page.getByRole('button', { name: `Decide about ${TITLE}` }).click();
				const answered = page.waitForResponse((answer) =>
					answer.url().endsWith(`/tenants/${tenantId}/update-decisions/preview`)
				);
				await page.getByRole('button', { name: 'Preview', exact: true }).click();
				const preview = (await (await answered).json()) as UpdateDecisionPreviewResponse;
				expect(preview).toMatchObject({ through_revision: 201, changed_device_count: 1 });
				await expect(page.getByLabel('up to revision 201 — reported by 2 PCs')).toBeChecked();
				await expect(page.getByTestId('update-decision-not-reached')).toContainText(
					'1 PC is running an agent that takes no update policy yet'
				);

				// Somebody else decides something meanwhile.
				await page.evaluate(
					async ([tenant, body]) => {
						const answer = await fetch(`/api/v1/tenants/${tenant}/update-decisions`, {
							method: 'POST',
							headers: { 'content-type': 'application/json' },
							body
						});
						if (!answer.ok) throw new Error(`${answer.status} ${await answer.text()}`);
					},
					[
						tenantId,
						JSON.stringify({
							key: 'kb:1',
							target: { level: 'tenant' },
							decision: 'hold',
							through_revision: null,
							released_through_ms: null,
							locked: false,
							reason: 'Meanwhile',
							base_tenant_revision: preview.tenant_revision,
							base_global_version: preview.global_version
						})
					] as const
				);
				await page.getByLabel('Reason').fill('Tested on one PC');
				await page.getByRole('button', { name: 'Approve it' }).click();
				await expect(page.getByTestId('update-decision-problem')).toContainText(
					'Something changed since this preview'
				);
				await page.getByRole('button', { name: 'Look at a fresh preview' }).click();
				await expect(page.getByTestId('update-decision-stale')).toBeHidden();
				await page.getByRole('button', { name: 'Approve it' }).click();
				await expect(page.getByTestId('updates-notice')).toContainText('1 PC got another policy');
				const key = `update:${UPDATE_ID}`;
				const compiled = async () => {
					const answer = await page.request.get(
						`${stack?.origin}/api/v1/tenants/${tenantId}/devices/${taking.deviceId}/policy`
					);
					const { effective_document } = (await answer.json()) as DeviceEffectivePolicy;
					return JSON.stringify(settingsOf(effective_document).update_decisions);
				};
				expect(await compiled()).toContain('"through_revision":201');

				// A hold takes its place, and is withdrawn.
				await page.getByRole('button', { name: `Decide about ${TITLE}` }).click();
				await page.getByRole('radio', { name: 'Hold' }).check();
				await page.getByRole('button', { name: 'Preview', exact: true }).click();
				await expect(page.getByText('It takes the place of a decision')).toBeVisible();
				await page.getByLabel('Reason').fill('Breaks the scanner');
				await page.getByRole('button', { name: 'Hold it' }).click();
				await expect(page.getByTestId('updates-notice')).toContainText('On hold');
				expect(await compiled()).toContain('"hold"');
				await takePolicyThat(taking, (one) =>
					JSON.stringify(one.update_decisions ?? null).includes('"hold"')
				);
				const both = await taking.sendPatchReport({
					sequence: 2,
					observedMs: Date.now(),
					updates: [
						{ ...offered, revision: 201, decision: 'held' },
						{
							...offered,
							updateId: OTHER_ID,
							title: OTHER_TITLE,
							kb: 890_830,
							revision: 3,
							decision: 'waiting'
						}
					]
				});
				expect(both.status).toBe('accepted');

				await page.goto(`${stack.origin}/devices/${tenantId}/${taking.deviceId}?tab=updates`, {
					waitUntil: 'networkidle'
				});
				await expect(
					page
						.getByRole('region', { name: 'Updates that this PC was offered' })
						.getByRole('rowheader', { name: TITLE })
				).toBeVisible();
				await expect(page.getByText('Microsoft Update', { exact: true })).toBeVisible();

				// What is held cannot be asked for. The other is asked for, tried, and shown as the PC tells it.
				await expect(page.getByRole('cell', { name: /^It is on hold/ })).toBeVisible();
				await page.getByRole('checkbox', { name: `Choose ${OTHER_TITLE}` }).check();
				await page.getByRole('button', { name: 'Install chosen now…' }).click();
				await page.getByRole('button', { name: 'Install now', exact: true }).click();
				await page.getByRole('link', { name: 'Open the job' }).click();
				const offer = await taking.waitForFrame((one) => one.t === 'job.offer');
				expect(offer).toMatchObject({
					kind: 'install_updates',
					updates: [{ update_id: OTHER_ID, revision: 3 }]
				});
				const jobId = String(offer.job_id);
				taking.sendJobAckAccepted(jobId);
				expect((await taking.requestJobStart(jobId)).granted).toBe(true);
				const startedMs = Date.now();
				taking.sendJobStatusRunning(jobId, startedMs);
				await taking.sendJobResult(jobId, {
					state: 'finished',
					exitCode: null,
					startedMs,
					finishedMs: startedMs + 1,
					outputBytes: 0,
					outputKeptBytes: 0,
					outputSha256: EMPTY_SHA256,
					updates: [{ update_id: OTHER_ID, revision: 3, reason: 'restart_first' }]
				});
				await expect(page.getByTestId('job-state-badge')).toHaveText('Finished', {
					timeout: 15_000
				});
				await expect(page.getByRole('row', { name: new RegExp(OTHER_TITLE) })).toContainText(
					'The PC has to restart first'
				);

				await nav.getByRole('link', { name: 'Updates' }).click();
				await page.getByRole('tab', { name: 'Decisions' }).click();
				await page.getByRole('button', { name: /^Withdraw the decision about Update/ }).click();
				await page.getByRole('button', { name: 'Preview the withdrawal' }).click();
				await page.getByLabel('Reason').fill('The scanner has a new driver');
				await page.getByRole('button', { name: 'Withdraw it' }).click();
				await expect(page.getByTestId('updates-notice')).toContainText('Withdrawn');
				expect(await compiled()).not.toContain(key);
				await page.getByRole('button', { name: 'Show decisions that ended' }).click();
				await expect(page.getByText('Withdrawn: The scanner has a new driver')).toBeVisible();
				await expect(page.getByText('Replaced by another decision')).toBeVisible();

				// The browser reports the conflict above, and nothing else.
				expect(errors.filter((error) => !error.includes('409'))).toEqual([]);
			} finally {
				await taking.disconnect();
				await today.disconnect();
			}
		});
	}
);
