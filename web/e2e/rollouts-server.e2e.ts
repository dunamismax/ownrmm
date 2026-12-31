import { expect, test, type Page } from '@playwright/test';
import type { DeviceRing } from '../src/lib/api/types.ts';
import { SimulatedAgent } from './lib/sim-agent.ts';
import {
	NO_STACK,
	SERVER_TAG,
	STACK,
	startIsolatedStack,
	type IsolatedStack
} from './lib/stack.ts';
import { settleBeforeNavigating } from './lib/watch.ts';

// P4.5d3 against a real ownrmm-server, PostgreSQL 18, a release store with a signed release, and simulated PCs.
// The server offers nothing in its first five minutes (UP-29). Under SR-014 (`Q-310`), only a target that was
// actually offered a version (`offers > 0`) triggers a fleet-wide `connection_rollback` stop; tests that exercise
// connection rollbacks mark the target offered via `stack.markRolloutTargetOffered`, and also verify an unoffered
// (`offers == 0`) target's `timeout_connect` does not trigger a version stop.

const VERSION = '9.1.0';

test.describe('rolling out the agent against a real server', { tag: SERVER_TAG }, () => {
	test.skip(!STACK, NO_STACK);
	let stack: IsolatedStack | undefined;

	test.beforeEach(async () => {
		if (STACK) stack = await startIsolatedStack({ releases: [VERSION, '9.0.0'] });
	});
	test.afterEach(async () => {
		await stack?.stop();
		stack = undefined;
	});

	test('UP-36: a connection rollback keeps the version stopped after set-aside and resume', async ({
		page
	}) => {
		await rollback(page, 'timeout_connect');
	});

	test('UP-35: setting aside a PC that got no answer clears its ordinary stop', async ({
		page
	}) => {
		await rollback(page, 'timeout_ack');
	});

	test('Q-180, Q-248, Q-254: unmatched rollback bars one PC and late matched rollback pauses a lower version across restart', async ({
		page
	}) => {
		test.setTimeout(180_000);
		if (!stack) throw new Error('isolated stack not started');
		const errors: string[] = [];
		settleBeforeNavigating(page);
		page.on('pageerror', (error) => errors.push(error.message));
		page.on('console', (message) => {
			if (message.type() === 'error') errors.push(message.text());
		});

		await page.goto(stack.origin, { waitUntil: 'networkidle' });
		await page.getByLabel('Email address').fill(stack.operator.email);
		await page.getByLabel('Password').fill(stack.operator.password);
		await page.getByLabel('Authenticator code').fill(await stack.totp.nextCode());
		await page.getByRole('button', { name: 'Sign in with password' }).click();
		await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
		await page.getByLabel('Tenant name').fill('Lower Hold Lab');
		await page.getByRole('button', { name: 'Create tenant' }).click();
		await expect(page.getByText('Tenant "Lower Hold Lab" created.')).toBeVisible();
		const nav = page.getByRole('navigation', { name: 'Console' });
		await nav.getByRole('link', { name: 'Sites & tokens' }).click();
		await page.getByLabel('New site name').fill('Main Office');
		await page.getByRole('button', { name: 'Create site' }).click();
		await expect(page.getByText('Site "Main Office" created.')).toBeVisible();
		await page.getByLabel('Max uses').fill('5');
		await page.getByRole('button', { name: 'Create enrollment token' }).click();
		const token = (await page.getByTestId('issued-enrollment-token').textContent())?.trim() ?? '';
		const tenantId = await page.getByLabel('Active tenant').inputValue();

		const genuine = new SimulatedAgent(stack, { hostname: 'ROLL-GENUINE' });
		const peer = new SimulatedAgent(stack, { hostname: 'ROLL-PEER' });
		const unmatched = new SimulatedAgent(stack, { hostname: 'ROLL-UNMATCHED' });
		const unoffered = new SimulatedAgent(stack, { hostname: 'ROLL-UNOFFERED' });
		const standard = new SimulatedAgent(stack, { hostname: 'ROLL-STANDARD' });
		try {
			const features = ['inventory.v1', 'job.start-grant', 'update.v1'];
			for (const agent of [genuine, peer, unmatched, unoffered, standard]) {
				expect((await agent.enroll(token)).status).toBe(200);
				await agent.connect({ features });
			}
			const place = async (agent: SimulatedAgent, ring: DeviceRing) => {
				const status = await page.evaluate(
					async ([path, wanted]) => {
						const sites = await (await fetch(`${path?.split('/devices/')[0]}/sites`)).json();
						const answer = await fetch(`${path}/placement`, {
							method: 'PUT',
							headers: { 'content-type': 'application/json' },
							body: JSON.stringify({
								site_id: sites.items[0].id,
								ring: wanted,
								tag_ids: [],
								base_tenant_revision: null,
								base_global_version: null
							})
						});
						return answer.status;
					},
					[`/api/v1/tenants/${tenantId}/devices/${agent.deviceId}`, ring] as const
				);
				expect(status).toBe(200);
			};
			for (const agent of [genuine, peer, unmatched, unoffered]) await place(agent, 'canary');

			// 1. Unmatched `timeout_connect` for 9.1.0 before any rollout bars only ROLL-UNMATCHED.
			unmatched.sendUpdateStatus(VERSION, 'rolled_back', 'timeout_connect');
			await expect(async () => {
				await page.goto(`${stack!.origin}/devices/${tenantId}/${unmatched.deviceId}`, {
					waitUntil: 'networkidle'
				});
				await expect(page.getByTestId('device-agent-barred')).toContainText(
					`never offered version ${VERSION} or a lower one again`,
					{ timeout: 2_000 }
				);
			}).toPass({ timeout: 30_000 });

			await nav.getByRole('link', { name: 'Agent rollouts' }).click();
			await page.getByLabel('Version', { exact: true }).selectOption(VERSION);
			await expect(async () => {
				await page.getByRole('button', { name: /^(See which PCs it reaches|Look again)$/ }).click();
				await expect(
					page.getByRole('button', { name: `Roll out ${VERSION} to 4 PCs` })
				).toBeVisible({
					timeout: 2_000
				});
			}).toPass({ timeout: 30_000 });
			await page.getByLabel('Waiting time in hours').fill('0');
			await page.getByLabel('Reason').fill('Unmatched check');
			await page.getByRole('button', { name: `Roll out ${VERSION} to 4 PCs` }).click();
			await expect(page.getByTestId('rollouts-notice')).toContainText('has started');

			const view = page.getByTestId('rollout-view');
			const lines = page.getByTestId('rollout-situation');
			// Setting aside ROLL-UNMATCHED clears its individual bar and proves no version stop was set (`Q-180`).
			await page
				.getByRole('row')
				.filter({ hasText: 'ROLL-UNMATCHED' })
				.getByRole('checkbox')
				.check();
			await page.getByRole('button', { name: 'Set aside (1)…' }).click();
			await page.getByLabel('Reason').fill('Unmatched prior bar');
			await page.getByRole('button', { name: 'Set 1 PC aside' }).click();
			await expect(page.getByTestId('rollout-notice')).toHaveText('1 PC set aside.');
			await expect(lines).not.toContainText('Stopped');

			// 1b. SR-014 (`Q-310`): an unoffered (`offers == 0`) target reporting `timeout_connect`
			// bars only itself; setting it aside clears the ordinary stop and leaves no version stop.
			unoffered.sendUpdateStatus(VERSION, 'rolled_back', 'timeout_connect');
			const unofferedRow = page.getByRole('row').filter({ hasText: 'ROLL-UNOFFERED' });
			await expect(async () => {
				await view.getByRole('button', { name: 'Refresh' }).click();
				await expect(unofferedRow).toContainText(
					'the new program did not reach the server in time',
					{ timeout: 2_000 }
				);
			}).toPass({ timeout: 30_000 });
			await unofferedRow.getByRole('checkbox').check();
			await page.getByRole('button', { name: 'Set aside (1)…' }).click();
			await page.getByLabel('Reason').fill('Unoffered target rollback');
			await page.getByRole('button', { name: 'Set 1 PC aside' }).click();
			await expect(page.getByTestId('rollout-notice')).toHaveText('1 PC set aside.');
			await expect(lines).not.toContainText('Stopped');

			// Mark ROLL-GENUINE offered (`offers = 1`) before ending 9.1.0 so it remains a genuinely
			// offered target of an ended 9.1.0 rollout (`SR-014`, `Q-310`).
			stack.markRolloutTargetOffered(genuine.deviceId!, VERSION);
			await view.getByRole('button', { name: 'End…' }).click();
			await view.getByRole('button', { name: 'End the rollout' }).click();
			await expect(lines).toContainText('Ended by a person.');

			// 2. Start lower version 9.0.0; set aside barred PCs so 9.0.0 is unstopped.
			await page.getByLabel('Version', { exact: true }).selectOption('9.0.0');
			await page.getByRole('button', { name: /^(See which PCs it reaches|Look again)$/ }).click();
			await expect(page.getByRole('button', { name: 'Roll out 9.0.0 to 3 PCs' })).toBeVisible();
			await page.getByLabel('Waiting time in hours').fill('0');
			await page.getByLabel('Reason').fill('Lower version check');
			await page.getByRole('button', { name: 'Roll out 9.0.0 to 3 PCs' }).click();
			await expect(page.getByTestId('rollouts-notice')).toContainText('has started');
			for (const name of ['ROLL-UNMATCHED', 'ROLL-UNOFFERED']) {
				await page.getByRole('row').filter({ hasText: name }).getByRole('checkbox').check();
			}
			await page.getByRole('button', { name: 'Set aside (2)…' }).click();
			await page.getByLabel('Reason').fill('Barred from 9.1.0');
			await page.getByRole('button', { name: 'Set 2 PCs aside' }).click();
			await expect(lines).not.toContainText('Stopped');

			// 3. ROLL-GENUINE reports a LATE matched `timeout_connect` for ended 9.1.0 -> pauses lower 9.0.0 (`Q-248`, `Q-254`).
			genuine.sendUpdateStatus(VERSION, 'rolled_back', 'timeout_connect');
			await expect(async () => {
				await view.getByRole('button', { name: 'Refresh' }).click();
				await expect(lines).toContainText('Stopped.', { timeout: 2_000 });
			}).toPass({ timeout: 30_000 });

			// 4. Server restart keeps lower version 9.0.0 paused in the console, and a new 9.0.0 rollout stays stopped.
			// Leave the page before crashing the server so `settleBeforeNavigating` lets Refresh's
			// follow-up requests settle and no page request hits the dead backend during restart.
			const rolloutUrl = page.url();
			await page.goto('about:blank');
			await stack.crash();
			await page.goto(rolloutUrl, { waitUntil: 'networkidle' });
			await expect(lines).toContainText('Stopped.');
			await view.getByRole('button', { name: 'End…' }).click();
			await view.getByRole('button', { name: 'End the rollout' }).click();
			await expect(lines).toContainText('Ended by a person.');

			await page.getByLabel('Version', { exact: true }).selectOption('9.0.0');
			await page.getByRole('button', { name: /^(See which PCs it reaches|Look again)$/ }).click();
			await expect(page.getByRole('button', { name: 'Roll out 9.0.0 to 2 PCs' })).toBeVisible();
			await page.getByLabel('Waiting time in hours').fill('0');
			await page.getByLabel('Reason').fill('Retry lower after restart');
			await page.getByRole('button', { name: 'Roll out 9.0.0 to 2 PCs' }).click();
			await expect(page.getByTestId('rollouts-notice')).toContainText('has started');
			for (const name of ['ROLL-GENUINE', 'ROLL-UNMATCHED', 'ROLL-UNOFFERED']) {
				await page.getByRole('row').filter({ hasText: name }).getByRole('checkbox').check();
			}
			await page.getByRole('button', { name: 'Set aside (3)…' }).click();
			await page.getByLabel('Reason').fill('Barred by 9.1.0');
			await page.getByRole('button', { name: 'Set 3 PCs aside' }).click();
			await expect(page.getByTestId('rollout-notice')).toHaveText('3 PCs set aside.');
			await expect(lines).toContainText('Stopped.');

			expect(errors).toEqual([]);
		} finally {
			for (const agent of [genuine, peer, unmatched, unoffered, standard]) await agent.disconnect();
		}
	});

	async function rollback(page: Page, reason: 'timeout_connect' | 'timeout_ack') {
		test.setTimeout(180_000);
		if (!stack) throw new Error('isolated stack not started');
		const errors: string[] = [];
		settleBeforeNavigating(page);
		page.on('pageerror', (error) => errors.push(error.message));
		page.on('console', (message) => {
			if (message.type() === 'error') errors.push(message.text());
		});
		await page.goto(stack.origin, { waitUntil: 'networkidle' });
		await page.getByLabel('Email address').fill(stack.operator.email);
		await page.getByLabel('Password').fill(stack.operator.password);
		await page.getByLabel('Authenticator code').fill(await stack.totp.nextCode());
		await page.getByRole('button', { name: 'Sign in with password' }).click();
		await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
		await page.getByLabel('Tenant name').fill('Rollout Lab');
		await page.getByRole('button', { name: 'Create tenant' }).click();
		await expect(page.getByText('Tenant "Rollout Lab" created.')).toBeVisible();
		const nav = page.getByRole('navigation', { name: 'Console' });
		await nav.getByRole('link', { name: 'Sites & tokens' }).click();
		await page.getByLabel('New site name').fill('Main Office');
		await page.getByRole('button', { name: 'Create site' }).click();
		await expect(page.getByText('Site "Main Office" created.')).toBeVisible();
		await page.getByLabel('Max uses').fill('3');
		await page.getByRole('button', { name: 'Create enrollment token' }).click();
		const token = (await page.getByTestId('issued-enrollment-token').textContent())?.trim() ?? '';
		const tenantId = await page.getByLabel('Active tenant').inputValue();

		const canary = new SimulatedAgent(stack, { hostname: 'ROLL-CANARY' });
		const standard = new SimulatedAgent(stack, { hostname: 'ROLL-STANDARD' });
		const old = new SimulatedAgent(stack, { hostname: 'ROLL-BY-HAND' });
		try {
			for (const agent of [canary, standard, old]) {
				expect((await agent.enroll(token)).status).toBe(200);
			}
			const features = ['inventory.v1', 'job.start-grant'];
			await canary.connect({ features: [...features, 'update.v1'] });
			await standard.connect({ features: [...features, 'update.v1'] });
			await old.connect({ features });
			const place = async (agent: SimulatedAgent, ring: DeviceRing) => {
				const status = await page.evaluate(
					async ([path, wanted]) => {
						const sites = await (await fetch(`${path?.split('/devices/')[0]}/sites`)).json();
						const answer = await fetch(`${path}/placement`, {
							method: 'PUT',
							headers: { 'content-type': 'application/json' },
							body: JSON.stringify({
								site_id: sites.items[0].id,
								ring: wanted,
								tag_ids: [],
								base_tenant_revision: null,
								base_global_version: null
							})
						});
						return answer.status;
					},
					[`/api/v1/tenants/${tenantId}/devices/${agent.deviceId}`, ring] as const
				);
				expect(status).toBe(200);
			};
			await place(canary, 'canary');

			await nav.getByRole('link', { name: 'Agent rollouts' }).click();
			await expect(page.getByLabel('Version', { exact: true })).toHaveValue(VERSION);
			// What the last PC can do is known once the server has read its hello.
			await expect(async () => {
				await page.getByRole('button', { name: /^(See which PCs it reaches|Look again)$/ }).click();
				await expect(page.getByTestId('start-rollout-passed-over')).toContainText(
					'1 PC runs an agent that cannot update itself.',
					{ timeout: 2_000 }
				);
			}).toPass({ timeout: 30_000 });
			await expect(page.getByRole('row', { name: /^Canary 1 1 0 0$/ })).toBeVisible();
			await expect(page.getByRole('row', { name: /^Standard 1 1 0 0$/ })).toBeVisible();
			await page.getByLabel('Waiting time in hours').fill('0');
			await page.getByLabel('Reason').fill('Browser test');
			// The sign-in was a moment ago, so it is a fresh proof.
			await page.getByRole('button', { name: `Roll out ${VERSION} to 2 PCs` }).click();
			await expect(page.getByTestId('rollouts-notice')).toContainText('has started');
			const view = page.getByTestId('rollout-view');
			const lines = page.getByTestId('rollout-situation');
			await expect(lines).toContainText('1 PC holds the ring Standard up.');

			// The canary goes back. Under SR-014 (`Q-310`), mark it offered (`offers = 1`) for `timeout_connect`
			// so the server treats it as a genuine connection rollback rather than an unoffered claim.
			if (reason === 'timeout_connect') {
				stack.markRolloutTargetOffered(canary.deviceId!, VERSION);
			}
			canary.sendUpdateStatus(VERSION, 'rolled_back', reason);
			await expect(async () => {
				await view.getByRole('button', { name: 'Refresh' }).click();
				await expect(lines).toContainText('Stopped', { timeout: 2_000 });
			}).toPass({ timeout: 30_000 });
			const row = page.getByRole('row').filter({ hasText: 'ROLL-CANARY' });
			const connectionRollback = reason === 'timeout_connect';
			await expect(row).toContainText(
				connectionRollback
					? 'the new program did not reach the server in time'
					: 'the new program got no answer from the server in time'
			);

			// Its page says why it stays on its version, and that of the old one what somebody has to do.
			await row.getByRole('link', { name: 'ROLL-CANARY' }).click();
			await expect(page.getByTestId('device-agent-barred')).toContainText(
				`never offered version ${VERSION} or a lower one again`
			);
			await page.goto(`${stack.origin}/devices/${tenantId}/${old.deviceId}`, {
				waitUntil: 'networkidle'
			});
			await expect(page.getByTestId('device-agent-by-hand')).toBeVisible();
			await expect(page.getByTestId('device-agent-update')).toContainText(
				'so its package has to be installed by hand'
			);

			await page.getByRole('link', { name: 'All agent rollouts' }).click();
			await row.getByRole('checkbox').check();
			await page.getByRole('button', { name: 'Set aside (1)…' }).click();
			await page.getByLabel('Reason').fill('Its network card is broken');
			await page.getByRole('button', { name: 'Set 1 PC aside' }).click();
			await expect(page.getByTestId('rollout-notice')).toHaveText('1 PC set aside.');
			const checkStop = async () => {
				// Neither outcome leaves a canary to prove the next ring (UP-33).
				await expect(lines).toContainText('If none can pass any more, end the rollout.');
				if (connectionRollback) await expect(lines).toContainText('Stopped.');
				else await expect(lines).not.toContainText('Stopped');
			};
			await checkStop();
			await page.reload({ waitUntil: 'networkidle' });
			await checkStop();

			await view.getByRole('button', { name: 'Pause' }).click();
			await expect(lines).toContainText('Paused.');
			await checkStop();
			await view.getByRole('button', { name: 'Go on' }).click();
			await expect(page.getByTestId('rollout-notice')).toContainText(
				connectionRollback ? 'The pause ended. Any stop still applies.' : 'goes on'
			);
			await expect(view.getByRole('button', { name: 'Pause' })).toBeVisible();
			await checkStop();
			await view.getByRole('button', { name: 'End…' }).click();
			await view.getByRole('button', { name: 'End the rollout' }).click();
			await expect(lines).toContainText('Ended by a person.');

			// The same version again: the PC that went back is still known, and no other canary is there.
			await page.getByRole('button', { name: 'See which PCs it reaches' }).click();
			await expect(page.getByTestId('start-rollout-warning')).toContainText('1 PC went back');
			await expect(page.getByTestId('start-rollout-blocked')).toBeVisible();

			await nav.getByRole('link', { name: 'Audit' }).click();
			await expect(page.getByText('agent_rollout.set_aside').first()).toBeVisible();
			expect(errors).toEqual([]);
		} finally {
			for (const agent of [canary, standard, old]) await agent.disconnect();
		}
	}
});
