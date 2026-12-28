import { createHash } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';
import { minuteToTime } from '../src/lib/console/rules.ts';
import { SimulatedAgent } from './lib/sim-agent.ts';
import {
	NO_STACK,
	SERVER_TAG,
	STACK,
	startIsolatedStack,
	type IsolatedStack
} from './lib/stack.ts';
import { watch } from './lib/watch.ts';

// P2.7's criterion, against a real ownrmm-server, PostgreSQL 18 and simulated agents (MT-146 to MT-155):
// each trigger is set through the console, set off twice, held back by the cooldown, and disabled, and
// the next occurrence then does not run.
//
// - A schedule is made due by moving its next slot back a day in the database (`makeScheduleDue`), so no
//   test waits for a clock and the server has no path for tests. The second slot is another time of day,
//   saved in the console, because one slot is one occurrence for ever (MT-146, item 3).
// - An enrollment sets a rule off once for a device. Repeating it is the second time, and the answer is
//   the same device and no second job (PR-35); a cooldown has nothing left to hold back.
// - An alert is opened, resolved and reopened by the device's own reports.
//
// That a disabled rule did not run is shown without a guessed wait: a second rule with the same trigger is
// made after it, the trigger is set off once more, and by the time that rule has run, the worker has
// passed over the disabled one too. The worker looks every ten seconds.

const FEATURES = ['inventory.v1', 'job.start-grant', 'remote-access.v1'];
const ZONE = 'America/New_York';
const WORKER_MS = 45_000;

/** The time of day on New York's clock, some minutes ago. */
function clockAgo(minutes: number): string {
	const parts = new Intl.DateTimeFormat('en-GB', {
		timeZone: ZONE,
		hour: '2-digit',
		minute: '2-digit',
		hourCycle: 'h23'
	}).formatToParts(Date.now() - minutes * 60_000);
	const part = (type: string) => Number(parts.find((entry) => entry.type === type)?.value);
	return minuteToTime(part('hour') * 60 + part('minute'));
}

/** A time of day as the browser under test writes it: `13:26` may read `01:26 PM`. */
function shownTime(page: Page, time: string): Promise<string> {
	return page.evaluate(
		(moment) =>
			new Intl.DateTimeFormat(undefined, {
				timeZone: 'UTC',
				hour: '2-digit',
				minute: '2-digit'
			}).format(Date.parse(moment)),
		`2027-01-05T${time}:00Z`
	);
}

type Trigger =
	| { kind: 'schedule'; time: string; device: string }
	| { kind: 'enrollment' }
	| { kind: 'alert'; alert: string };

/** Makes a rule in the console, and gives its id. */
async function createRule(page: Page, name: string, trigger: Trigger): Promise<string> {
	await page.getByRole('button', { name: 'New rule' }).click();
	await page.getByLabel('Name', { exact: true }).fill(name);
	if (trigger.kind === 'schedule') {
		await page.getByLabel('Time of day').fill(trigger.time);
		await page.getByLabel('Time zone').selectOption(ZONE);
		await page.locator('#rule-target-level').selectOption('device');
		await page.locator('#rule-target').selectOption(trigger.device);
	} else if (trigger.kind === 'enrollment') {
		await page.getByLabel('When a device enrolls').check();
	} else {
		await page.getByLabel('When an alert opens').check();
		await page.locator('#rule-alert-kind').selectOption(trigger.alert);
	}
	await page.locator('#rule-script').selectOption({ label: 'Restart a service' });
	await expect(page.locator('#rule-version')).not.toHaveValue('');
	await page.getByLabel('SVC').fill(name);
	await page.getByRole('button', { name: 'Create rule' }).click();
	await expect(page.getByText(`Created “${name}”.`)).toBeVisible();
	return (await page.getByTestId('rule-detail').getAttribute('data-rule-id')) ?? '';
}

async function openRule(page: Page, name: string) {
	await page.getByRole('button', { name: `Open rule ${name}`, exact: true }).click();
	await expect(page.getByRole('heading', { level: 2, name, exact: true })).toBeVisible();
}

/** Waits until the console shows these results of a rule's runs, the newest first. */
async function expectRuns(page: Page, name: string, results: string[]) {
	await openRule(page, name);
	await expect(async () => {
		await page.getByRole('button', { name: 'Refresh runs' }).click();
		await expect(page.locator('[data-rule-run]')).toHaveCount(results.length, { timeout: 1_000 });
		await expect(page.locator('[data-rule-run] td:last-child')).toHaveText(results, {
			timeout: 1_000
		});
		await expect(page.locator('[data-rule-run]').filter({ hasText: 'Waiting' })).toHaveCount(0, {
			timeout: 1_000
		});
	}).toPass({ timeout: WORKER_MS, intervals: [500] });
}

function report(sequence: number, executables: string[]) {
	return {
		sequence,
		processes: { status: 'ok' as const, executables },
		rustdesk: { status: 'not_installed' as const }
	};
}

test.describe(
	'Rules set off by a schedule, an enrollment and an alert',
	{ tag: SERVER_TAG },
	() => {
		test.skip(!STACK, NO_STACK);

		let stack: IsolatedStack | undefined;

		test.beforeAll(async () => {
			if (!STACK) return;
			stack = await startIsolatedStack();
		});

		test.afterAll(async () => {
			await stack?.stop();
			stack = undefined;
		});

		test('runs each trigger, holds it to its cooldown, and does not run it once disabled', async ({
			page,
			baseURL
		}) => {
			test.setTimeout(270_000);
			if (!stack) throw new Error('isolated stack not started');
			const { origin, operator, totp, makeScheduleDue } = stack;
			const seen = watch(page);
			const agents: SimulatedAgent[] = [];
			const agent = (hostname: string) => {
				const made = new SimulatedAgent(stack!, { hostname });
				agents.push(made);
				return made;
			};
			expect(baseURL).toBeTruthy();

			try {
				// 1. A tenant with a site, a token, one device, and an approved script.
				await page.goto(origin, { waitUntil: 'networkidle' });
				await page.getByLabel('Email address').fill(operator.email);
				await page.getByLabel('Password').fill(operator.password);
				await page.getByLabel('Authenticator code').fill(await totp.nextCode());
				await page.getByRole('button', { name: 'Sign in with password' }).click();
				await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
				await page.getByLabel('Tenant name').fill('Rules Lab');
				await page.getByRole('button', { name: 'Create tenant' }).click();
				await expect(page.getByText('Tenant "Rules Lab" created.')).toBeVisible();
				const tenantId = await page.getByLabel('Active tenant').inputValue();
				expect(tenantId).not.toBe('');
				// MT-277: new tenants default to signed-script mode; opt out explicitly to exercise unsigned rule flows.
				const optOutResp = await page.request.fetch(
					`${origin}/api/v1/tenants/${tenantId}/signed-mode`,
					{
						method: 'PUT',
						headers: { origin },
						data: { required: false }
					}
				);
				expect(optOutResp.ok(), `disable signed-mode: ${optOutResp.status()}`).toBe(true);
				const nav = page.getByRole('navigation', { name: 'Console' });
				await nav.getByRole('link', { name: 'Sites & tokens' }).click();
				await page.getByLabel('New site name').fill('Main');
				await page.getByRole('button', { name: 'Create site' }).click();
				await expect(page.getByText('Site "Main" created.')).toBeVisible();
				await page.getByLabel('Max uses').fill('3');
				await page.getByRole('button', { name: 'Create enrollment token' }).click();
				const token =
					(await page.getByTestId('issued-enrollment-token').textContent())?.trim() ?? '';

				const first = agent('RULES-01');
				expect((await first.enroll(token)).status).toBe(200);
				await first.connect({ features: FEATURES });

				await nav.getByRole('link', { name: 'Scripts' }).click();
				await page.getByRole('button', { name: 'New script' }).click();
				await page.getByLabel('Script name').fill('Restart a service');
				await page.getByLabel('Script body').fill('Restart-Service $env:SVC');
				await page.getByRole('button', { name: 'Add parameter' }).click();
				await page.getByLabel('Environment variable name').first().fill('SVC');
				await page.getByRole('button', { name: 'Save script' }).click();
				await expect(page.getByText(/created with version 1/)).toBeVisible();
				await page.getByRole('button', { name: 'Approve for technicians' }).click();
				await expect(page.getByText('Version v1 is now approved for technicians.')).toBeVisible();

				// 2. One rule for each trigger, set through the console.
				await nav.getByRole('link', { name: 'Rules', exact: true }).click();
				await expect(page.getByText('This tenant has no rules yet.')).toBeVisible();
				const time = clockAgo(10);
				const nightly = await createRule(page, 'Nightly', {
					kind: 'schedule',
					time,
					device: first.deviceId!
				});
				await expect(page.getByTestId('rule-next-run')).toContainText(await shownTime(page, time));
				await expect(page.getByTestId('rule-next-run')).toContainText(`(${ZONE})`);
				await createRule(page, 'Onboard', { kind: 'enrollment' });
				await createRule(page, 'Clean up', { kind: 'alert', alert: 'unapproved_remote_access' });

				// 3. Set each off once. Each makes one job, and the devices are offered them.
				makeScheduleDue(nightly);
				const second = agent('RULES-02');
				expect((await second.enroll(token)).status).toBe(200);
				expect((await first.sendRemoteAccessReport(report(1, ['anydesk.exe']))).status).toBe(
					'accepted'
				);
				await expectRuns(page, 'Nightly', ['1 job made']);
				await expectRuns(page, 'Onboard', ['1 job made']);
				await expectRuns(page, 'Clean up', ['1 job made']);

				await second.connect({ features: FEATURES });
				const onboarding = await second.waitForFrame((frame) => frame.t === 'job.offer');
				const jobId = String(onboarding.job_id);
				second.sendJobAckAccepted(jobId);
				expect((await second.requestJobStart(jobId)).granted).toBe(true);
				const startedMs = Date.now();
				second.sendJobStatusRunning(jobId, startedMs);
				const output = Buffer.from('restarted\n', 'utf8');
				await second.sendJobOutput(jobId, 'stdout', 0, output);
				await second.sendJobResult(jobId, {
					state: 'finished',
					exitCode: 0,
					startedMs,
					finishedMs: Date.now(),
					outputBytes: output.length,
					outputKeptBytes: output.length,
					outputSha256: createHash('sha256').update(output).digest('hex')
				});
				const offered = [
					await first.waitForFrame((frame) => frame.t === 'job.offer'),
					await first.waitForFrame((frame) => frame.t === 'job.offer')
				];
				expect(new Set(offered.map((frame) => frame.job_id)).size).toBe(2);

				// The job says which rule made it, and leads back to it.
				await nav.getByRole('link', { name: 'Jobs' }).click();
				await expect(page.locator('tbody tr')).toHaveCount(3);
				await page.locator(`a[href*="${jobId}"]`).first().click();
				await expect(page.getByTestId('job-state-badge')).toHaveText('Finished');
				await page.getByTestId('job-origin').getByRole('link').click();
				await expect(page.getByRole('heading', { level: 2, name: 'Onboard' })).toBeVisible();

				// 4. Set each off a second time, inside its cooldown.
				await openRule(page, 'Nightly');
				await page.getByRole('button', { name: 'Edit rule' }).click();
				await expect(page.locator('#rule-version')).not.toHaveValue('');
				await page.getByLabel('Time of day').fill(clockAgo(5));
				await page.getByRole('button', { name: 'Save rule' }).click();
				await expect(page.getByText('Saved “Nightly”.')).toBeVisible();
				makeScheduleDue(nightly);
				const device = second.deviceId;
				expect(await second.enroll(token)).toMatchObject({ status: 200, deviceId: device });
				expect((await first.sendRemoteAccessReport(report(2, []))).status).toBe('accepted');
				expect((await first.sendRemoteAccessReport(report(3, ['anydesk.exe']))).status).toBe(
					'accepted'
				);
				await expectRuns(page, 'Nightly', ['0 jobs made, 1 in the cooldown', '1 job made']);
				await expectRuns(page, 'Clean up', ['0 jobs made, 1 in the cooldown', '1 job made']);
				await expectRuns(page, 'Onboard', ['1 job made']);

				// 5. Disable all three, and set each trigger off again beside a rule made only now.
				for (const name of ['Nightly', 'Onboard', 'Clean up']) {
					await openRule(page, name);
					await page.getByRole('button', { name: 'Disable rule' }).click();
					await expect(page.getByTestId('rule-status')).toHaveText('Disabled');
					await expect(page.getByRole('button', { name: 'Enable rule' })).toBeEnabled();
				}
				await openRule(page, 'Nightly');
				await expect(page.getByTestId('rule-next-run')).toHaveText('None while it is off');
				const control = await createRule(page, 'Nightly after', {
					kind: 'schedule',
					time: clockAgo(5),
					device: first.deviceId!
				});
				await createRule(page, 'Onboard after', { kind: 'enrollment' });
				await createRule(page, 'Clean up after', {
					kind: 'alert',
					alert: 'unapproved_remote_access'
				});
				makeScheduleDue(control);
				expect((await agent('RULES-03').enroll(token)).status).toBe(200);
				// A device's first incident: one that keeps coming back is held as flapping (AL-7).
				expect((await second.sendRemoteAccessReport(report(1, ['anydesk.exe']))).status).toBe(
					'accepted'
				);
				await expectRuns(page, 'Nightly after', ['1 job made']);
				await expectRuns(page, 'Onboard after', ['1 job made']);
				await expectRuns(page, 'Clean up after', ['1 job made']);
				await expectRuns(page, 'Nightly', ['0 jobs made, 1 in the cooldown', '1 job made']);
				await expectRuns(page, 'Onboard', ['1 job made']);
				await expectRuns(page, 'Clean up', ['0 jobs made, 1 in the cooldown', '1 job made']);

				// 6. Six jobs in all, and the audit log names who set the rules and what they did.
				await nav.getByRole('link', { name: 'Jobs' }).click();
				await expect(page.locator('tbody tr')).toHaveCount(6);
				await nav.getByRole('link', { name: 'Audit' }).click();
				await page.getByRole('button', { name: 'Tenant chain' }).click();
				for (const action of [
					'rule.create',
					'rule.save',
					'rule.disable',
					'rule.occurrence',
					'job.create'
				]) {
					await expect(page.getByText(action, { exact: true }).first()).toBeVisible();
				}

				expect(seen.errors).toEqual([]);
				expect(seen.requests.filter((url) => !url.startsWith(origin))).toEqual([]);
			} finally {
				for (const made of agents) await made.disconnect();
			}
		});
	}
);
