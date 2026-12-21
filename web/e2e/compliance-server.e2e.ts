import { expect, test } from '@playwright/test';
import { SimulatedAgent } from './lib/sim-agent.ts';
import {
	NO_STACK,
	SERVER_TAG,
	STACK,
	startIsolatedStack,
	type IsolatedStack
} from './lib/stack.ts';
import { settleBeforeNavigating } from './lib/watch.ts';

// Full end-to-end P2.5 verification against a real ownrmm-server, PostgreSQL 18 database, and
// real Ed25519/WebSocket simulated agents. Proves:
// 1. One screen (/compliance) shows authorized tenants, sites, and devices with all 6 DF-65
//    buckets (compliant, drifting, failing, not_applicable, stale, unknown) and desired/actual
//    differing fields.
// 2. Heartbeat-connected agent with an expired Defender observation (> Q-50 threshold) stays
//    visibly `Online` + `Stale` and is excluded from the current `Compliant` count and DF-56
//    drilldowns.
// 3. Operator drills into DF-56 states, DF-39 authorities, tenant/site rollups, full device
//    reports, and device detail Policy tab over real sockets with zero errors.

test.describe(
	'Defender compliance matrix, Q-50 staleness, and DF-56 drilldowns against a real server',
	{ tag: SERVER_TAG },
	() => {
		test.skip(!STACK, NO_STACK);

		let stack: IsolatedStack | undefined;

		test.beforeAll(async () => {
			if (!STACK) return;
			stack = await startIsolatedStack();
		});

		test.afterAll(async () => {
			if (stack) {
				await stack.stop();
				stack = undefined;
			}
		});

		test('displays multi-tenant compliance rollups, excludes stale heartbeat-active device from compliant, and drills into DF-56, authorities, and desired/actual diffs', async ({
			page
		}) => {
			test.setTimeout(180_000);
			if (!stack) throw new Error('isolated stack not started');
			const activeStack = stack;

			const pageErrors: string[] = [];
			const consoleErrors: string[] = [];
			const requests: string[] = [];
			settleBeforeNavigating(page);
			page.on('pageerror', (err) => pageErrors.push(err.message));
			page.on('console', (msg) => {
				if (msg.type() === 'error') consoleErrors.push(msg.text());
			});
			page.on('request', (req) => requests.push(req.url()));

			const agents: SimulatedAgent[] = [];
			try {
				// 1. Sign in as bootstrap super_admin through the real UI.
				await page.goto(activeStack.origin, { waitUntil: 'networkidle' });
				await page.getByLabel('Email address').fill(activeStack.operator.email);
				await page.getByLabel('Password').fill(activeStack.operator.password);
				await page.getByLabel('Authenticator code').fill(await activeStack.totp.nextCode());
				await page.getByRole('button', { name: 'Sign in with password' }).click();
				await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();

				// 2. Create tenant A + site + multi-use enrollment token (max_uses = 3).
				await page.getByLabel('Tenant name').fill('Harbour Health');
				await page.getByRole('button', { name: 'Create tenant' }).click();
				await expect(page.getByText('Tenant "Harbour Health" created.')).toBeVisible();

				const nav = page.getByRole('navigation', { name: 'Console' });
				await nav.getByRole('link', { name: 'Sites & tokens' }).click();
				await page.getByLabel('New site name').fill('East Clinic');
				await page.getByRole('button', { name: 'Create site' }).click();
				await expect(page.getByText('Site "East Clinic" created.')).toBeVisible();

				await page.getByLabel('Max uses').fill('4');
				await page.getByRole('button', { name: 'Create enrollment token' }).click();
				const enrollToken =
					(await page.getByTestId('issued-enrollment-token').textContent())?.trim() ?? '';
				expect(enrollToken).toMatch(/^ownrmm-enroll-v1\./);

				// 3. Enroll 4 real agents and connect the 3 reporting ones with `policy.report.v1`.
				const agentOk = new SimulatedAgent(activeStack, { hostname: 'COMP-OK-01' });
				const agentFail = new SimulatedAgent(activeStack, { hostname: 'COMP-FAIL-01' });
				const agentStale = new SimulatedAgent(activeStack, { hostname: 'COMP-STALE-HB' });
				const agentUnknown = new SimulatedAgent(activeStack, { hostname: 'COMP-UNKNOWN-01' });
				agents.push(agentOk, agentFail, agentStale, agentUnknown);

				for (const a of agents) {
					const res = await a.enroll(enrollToken);
					expect(res.status).toBe(200);
					expect(a.deviceId).toBeTruthy();
				}

				const policyFeatures = ['inventory.v1', 'job.start-grant', 'policy.report.v1'];
				const policySchemas = { defender: 1 };

				// Agent 1: fresh compliant Defender report.
				await agentOk.connect({ features: policyFeatures, policySchemas });
				const setOk = await agentOk.waitForFrame((f) => f.t === 'policy.set');
				const shaOk = String(setOk.sha256);
				agentOk.sendPolicyAck(shaOk);
				const ackOk = await agentOk.sendPolicyReport({
					sequence: 1,
					policy_sha256: shaOk,
					collected_at_ms: Date.now() - 2_000,
					time_source: 'server_estimate',
					settings: {
						realtime_protection: {
							state: 'compliant',
							desired: true,
							actual: true
						}
					}
				});
				expect(ackOk.status).toBe('accepted');

				// Agent 2: failing report with `managed_elsewhere` (group_policy) + `drift` differing fields.
				await agentFail.connect({ features: policyFeatures, policySchemas });
				const setFail = await agentFail.waitForFrame((f) => f.t === 'policy.set');
				const shaFail = String(setFail.sha256);
				agentFail.sendPolicyAck(shaFail);
				const ackFail = await agentFail.sendPolicyReport({
					sequence: 1,
					policy_sha256: shaFail,
					collected_at_ms: Date.now() - 2_000,
					time_source: 'server_estimate',
					settings: {
						network_protection: {
							state: 'managed_elsewhere',
							owner: 'group_policy',
							desired: 'block',
							actual: 'audit'
						},
						cloud_protection: {
							state: 'drift',
							reason: 'value_mismatch',
							desired: 'high',
							actual: 'default',
							unmet_dependencies: ['cloud_protection_off']
						}
					}
				});
				expect(ackFail.status).toBe('accepted');

				// Agent 3: connected + sending heartbeats, but Defender observation collected 2 hours ago
				// (> 66 min Q-50 stale threshold for the default 30 min drift interval) -> visibly Online + Stale.
				await agentStale.connect({ features: policyFeatures, policySchemas });
				const setStale = await agentStale.waitForFrame((f) => f.t === 'policy.set');
				const shaStale = String(setStale.sha256);
				agentStale.sendPolicyAck(shaStale);
				const ackStale = await agentStale.sendPolicyReport({
					sequence: 1,
					policy_sha256: shaStale,
					collected_at_ms: Date.now() - 7_200_000,
					time_source: 'server_estimate',
					settings: {
						realtime_protection: {
							state: 'compliant',
							desired: true,
							actual: true
						}
					}
				});
				expect(ackStale.status).toBe('accepted');

				// 4. Open /compliance via the Console navigation.
				await nav.getByRole('link', { name: 'Compliance' }).click();
				await expect(
					page.getByRole('heading', { level: 1, name: 'Defender compliance' })
				).toBeVisible();

				// Wait for presence flusher so COMP-STALE-HB shows Online alongside Stale.
				const staleRow = page.locator(`[data-device-row="${agentStale.deviceId}"]`);
				await expect(async () => {
					await page.getByRole('button', { name: 'Refresh' }).click();
					await expect(staleRow).toContainText('Online');
				}).toPass({ timeout: 15_000 });

				// 5. Verify all 6 summary bucket counts (stale excluded from compliant!).
				await expect(page.locator('[data-status-count="compliant"]')).toHaveText('1');
				await expect(page.locator('[data-status-count="drifting"]')).toHaveText('0');
				await expect(page.locator('[data-status-count="failing"]')).toHaveText('1');
				await expect(page.locator('[data-status-count="not_applicable"]')).toHaveText('0');
				await expect(page.locator('[data-status-count="stale"]')).toHaveText('1');
				await expect(page.locator('[data-status-count="unknown"]')).toHaveText('1');

				await expect(staleRow).toContainText('Stale');
				await expect(staleRow).toContainText('Observation expired');

				// 6. Click Compliant -> ONLY COMP-OK-01 (COMP-STALE-HB is excluded!).
				await page.locator('[data-status-card="compliant"]').click();
				await expect(page.locator('[data-device-row]')).toHaveCount(1);
				await expect(page.locator(`[data-device-row="${agentOk.deviceId}"]`)).toBeVisible();

				// 7. Click Unknown -> ONLY COMP-UNKNOWN-01 (separate from Stale).
				await page.locator('[data-status-card="unknown"]').click();
				await expect(page.locator('[data-device-row]')).toHaveCount(1);
				await expect(page.locator(`[data-device-row="${agentUnknown.deviceId}"]`)).toContainText(
					'Never reported'
				);

				await page.locator('[data-reset-filters="true"]').click();
				await expect(page.locator('[data-device-row]')).toHaveCount(4);

				// 8. Drill into DF-56 managed_elsewhere and DF-39 Group Policy, expand diffs & full report.
				await page.locator('[data-df56-pill="managed_elsewhere"]').click();
				await expect(page.locator('[data-device-row]')).toHaveCount(1);
				const failRow = page.locator(`[data-device-row="${agentFail.deviceId}"]`);
				await expect(failRow).toContainText('COMP-FAIL-01');
				await expect(failRow).toContainText('Group Policy');

				await failRow.getByRole('button', { name: /Show 2 diffs/ }).click();
				const diffRow = page.locator(`[data-diff-row="${agentFail.deviceId}"]`);
				await expect(diffRow).toContainText('network_protection');
				await expect(diffRow).toContainText('block');
				await expect(diffRow).toContainText('audit');
				await expect(diffRow).toContainText('cloud_protection_off');

				await failRow.getByRole('button', { name: 'Full report' }).click();
				await expect(diffRow).toContainText('Full Defender observation');
				await expect(diffRow).toContainText('4.18.25010.11');

				// 9. Navigate to device detail Policy tab and confirm live Defender compliance renders.
				await failRow.getByRole('link', { name: 'COMP-FAIL-01' }).click();
				await expect(page.getByRole('heading', { level: 1, name: 'COMP-FAIL-01' })).toBeVisible();
				await page.getByRole('tab', { name: 'Policy' }).click();
				const deviceComp = page.getByTestId('device-defender-compliance');
				await expect(deviceComp).toBeVisible();
				await expect(deviceComp).toContainText('Failing');
				await expect(deviceComp).toContainText('Group Policy');
				await expect(deviceComp).toContainText('Network Protection');

				expect(pageErrors).toEqual([]);
				expect(consoleErrors).toEqual([]);
				expect(requests.filter((u) => !u.startsWith(activeStack.origin))).toEqual([]);
			} finally {
				for (const agent of agents) {
					await agent.disconnect();
				}
			}
		});
	}
);
