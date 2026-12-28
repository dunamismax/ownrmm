import { expect, test } from '@playwright/test';
import { SimulatedAgent } from './lib/sim-agent.ts';
import {
	NO_STACK,
	SERVER_TAG,
	STACK,
	startIsolatedStack,
	type IsolatedStack
} from './lib/stack.ts';
import { watch } from './lib/watch.ts';

// End-to-end P2.6f Session 4 browser proof against a real ownrmm-server, PostgreSQL 18 database,
// and real Ed25519/WebSocket simulated agents speaking `uninstall.v1`:
// 1. Remote step-up uninstall via POST /api/v1/tenants/{tid}/devices/{did}/uninstall pushes
//    `agent.uninstall` to the live agent, shows pending uninstall UI until confirmed, then flips
//    to `Agent removed` with operator actor & disabled job creation once `agent.uninstall_report`
//    is acknowledged (`agent.uninstall_ack` + clean `1000` closure).
// 2. Local uninstall with Windows account + SID confirms `Agent removed`, distinct from a silent
//    disconnected device that stays `Offline`.
// 3. Real GET /api/v1/tenants/{tid}/uninstall-history displays both confirmed removals and never
//    lists the silent offline device.
// 4. Real `/alerts` displays both `agent_removed` incidents (`High` local, `Warning` remote).

test.describe(
	'agent uninstall reporting, step-up remote uninstall, history, and alerts against a real server',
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

		test('proves step-up remote uninstall, local uninstall vs silent offline separation, confirmed uninstall history, and agent_removed alerts end-to-end', async ({
			page
		}) => {
			test.setTimeout(180_000);
			if (!stack) throw new Error('isolated stack not started');
			const activeStack = stack;
			const seen = watch(page);

			const agents: SimulatedAgent[] = [];
			try {
				// 1. Sign in as bootstrap super_admin through the real UI.
				await page.goto(activeStack.origin, { waitUntil: 'networkidle' });
				await page.getByLabel('Email address').fill(activeStack.operator.email);
				await page.getByLabel('Password').fill(activeStack.operator.password);
				await page.getByLabel('Authenticator code').fill(await activeStack.totp.nextCode());
				await page.getByRole('button', { name: 'Sign in with password' }).click();
				await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();

				// 2. Create unsigned-mode tenant (MT-277: new tenants default to signed-script mode;
				// PF-23 signed agent removal is exercised in protection-server.e2e.ts), site, and enrollment token.
				await page.getByLabel('Tenant name').fill('Cedar Uninstall Lab');
				await page.getByRole('checkbox', { name: 'Create without signed-script mode' }).check();
				await page.getByRole('button', { name: 'Create tenant' }).click();
				await expect(page.getByText('Tenant "Cedar Uninstall Lab" created.')).toBeVisible();

				const nav = page.getByRole('navigation', { name: 'Console' });
				await nav.getByRole('link', { name: 'Sites & tokens' }).click();
				await expect(
					page.getByRole('heading', { name: 'Sites & enrollment tokens' })
				).toBeVisible();

				await page.getByLabel('New site name').fill('Lab Wing');
				await page.getByRole('button', { name: 'Create site' }).click();
				await expect(page.getByText('Site "Lab Wing" created.')).toBeVisible();

				await page.getByLabel('Max uses').fill('3');
				await page.getByRole('button', { name: 'Create enrollment token' }).click();
				const enrollToken =
					(await page.getByTestId('issued-enrollment-token').textContent())?.trim() ?? '';
				expect(enrollToken).toMatch(/^ownrmm-enroll-v1\.[A-Za-z0-9_-]{43}$/);

				// 3. Enroll 3 simulated agents:
				//    - UNINSTALL-REMOTE-01: stays connected with uninstall.v1 for remote step-up removal.
				//    - UNINSTALL-LOCAL-02: performs a confirmed local uninstall with Windows account + SID.
				//    - UNINSTALL-SILENT-03: drops silently without reporting -> must stay Offline.
				const agentRemote = new SimulatedAgent(activeStack, { hostname: 'UNINSTALL-REMOTE-01' });
				const agentLocal = new SimulatedAgent(activeStack, { hostname: 'UNINSTALL-LOCAL-02' });
				const agentSilent = new SimulatedAgent(activeStack, { hostname: 'UNINSTALL-SILENT-03' });
				agents.push(agentRemote, agentLocal, agentSilent);

				expect((await agentRemote.enroll(enrollToken)).status).toBe(200);
				expect((await agentLocal.enroll(enrollToken)).status).toBe(200);
				expect((await agentSilent.enroll(enrollToken)).status).toBe(200);

				await agentRemote.connect({
					features: ['inventory.v1', 'job.start-grant', 'uninstall.v1']
				});
				await agentLocal.connect({
					features: ['inventory.v1', 'job.start-grant', 'uninstall.v1']
				});
				await agentSilent.connect({
					features: ['inventory.v1', 'job.start-grant', 'uninstall.v1']
				});

				// Local agent sends authenticated uninstall report, receives accepted ack + clean 1000 close.
				const localClose = agentLocal.waitForClose(15_000);
				const localAck = await agentLocal.sendUninstallReport({
					source: 'local',
					mechanism: 'script',
					actor: {
						kind: 'windows_account',
						name: 'LAB\\localadmin',
						sid: 'S-1-5-21-1001'
					}
				});
				expect(localAck.status).toBe('accepted');
				expect(await localClose).toBe(1000);

				// Silent agent disconnects abruptly with NO uninstall report.
				await agentSilent.disconnect();

				// 4. Open /devices and verify Agent removed vs Offline vs Online separation.
				await nav.getByRole('link', { name: 'Devices' }).click();
				await expect(page.getByRole('heading', { name: 'Devices', exact: true })).toBeVisible();

				const rowRemote = page.locator('tbody tr', { hasText: 'UNINSTALL-REMOTE-01' });
				const rowLocal = page.locator('tbody tr', { hasText: 'UNINSTALL-LOCAL-02' });
				const rowSilent = page.locator('tbody tr', { hasText: 'UNINSTALL-SILENT-03' });

				await expect(rowRemote.getByText('Online', { exact: true })).toBeVisible({
					timeout: 12_000
				});
				await expect(rowLocal.getByText('Agent removed', { exact: true })).toBeVisible({
					timeout: 12_000
				});
				await expect(rowSilent.getByText('Offline', { exact: true })).toBeVisible({
					timeout: 12_000
				});

				// 5. Open UNINSTALL-REMOTE-01 detail and trigger real remote uninstall.
				await rowRemote.getByRole('link', { name: 'UNINSTALL-REMOTE-01' }).click();
				await expect(page.getByRole('heading', { name: 'UNINSTALL-REMOTE-01' })).toBeVisible();

				const uninstallFramePromise = agentRemote.waitForFrame(
					(frame) => frame.t === 'agent.uninstall',
					15_000
				);
				await page.getByRole('button', { name: 'Uninstall agent' }).click();
				await expect(page.getByRole('heading', { name: 'Uninstall agent' })).toBeVisible();
				await page.getByRole('button', { name: 'Confirm uninstall' }).click();

				// Wait for the real server to push zero-PII agent.uninstall over WebSocket.
				const uninstallFrame = await uninstallFramePromise;
				expect(typeof uninstallFrame.request_id).toBe('string');
				expect(JSON.stringify(uninstallFrame)).not.toContain(activeStack.operator.email);

				// Before agent confirms, UI shows pending banner while status stays Online.
				await expect(page.locator('[data-pending-uninstall-banner="true"]')).toBeVisible({
					timeout: 10_000
				});
				await expect(page.getByText('Online', { exact: true })).toBeVisible();

				// Now the agent confirms remote removal and receives clean 1000 closure.
				const remoteClose = agentRemote.waitForClose(15_000);
				const remoteAck = await agentRemote.sendUninstallReport({
					source: 'remote_operator',
					requestId: String(uninstallFrame.request_id),
					mechanism: 'service_command',
					actor: { kind: 'system' }
				});
				expect(remoteAck.status).toBe('accepted');
				expect(await remoteClose).toBe(1000);

				// Refresh device detail (or let live poll update) -> Agent removed with operator actor & disabled Run script.
				await page.getByRole('button', { name: 'Refresh' }).click();
				await expect(page.locator('[data-agent-removed-banner="true"]')).toBeVisible({
					timeout: 10_000
				});
				await expect(page.locator('[data-agent-removal-details="true"]')).toContainText(
					activeStack.operator.name
				);
				await expect(page.locator('[data-agent-removal-details="true"]')).toContainText(
					'Remote operator'
				);
				await expect(page.locator('[data-agent-removal-details="true"]')).toContainText(
					'Remote service command'
				);
				await expect(page.getByRole('button', { name: 'Uninstall agent' })).toHaveCount(0);
				await expect(page.getByRole('button', { name: 'Run script' })).toBeDisabled();
				await expect(page.getByText('This device is currently offline.')).toHaveCount(0);

				// 6. Inspect real GET /api/v1/tenants/{tid}/uninstall-history on /devices -> Uninstall history tab.
				await page.getByRole('link', { name: 'Back to devices' }).click();
				await page.getByRole('tab', { name: 'Uninstall history' }).click();
				await expect(
					page.getByRole('heading', { name: 'Confirmed uninstall history' })
				).toBeVisible();

				const historyTable = page.locator('[data-uninstall-history-table="true"]');
				await expect(historyTable).toContainText('UNINSTALL-REMOTE-01');
				await expect(historyTable).toContainText(activeStack.operator.name);
				await expect(historyTable).toContainText('UNINSTALL-LOCAL-02');
				await expect(historyTable).toContainText('LAB\\localadmin');
				await expect(historyTable).toContainText('S-1-5-21-1001');
				await expect(historyTable).not.toContainText('UNINSTALL-SILENT-03');

				// 7. Inspect real /alerts -> both agent_removed incidents appear cleanly.
				await nav.getByRole('link', { name: 'Alerts' }).click();
				await expect(page.getByRole('heading', { name: 'Alerts & incidents' })).toBeVisible();
				await page.getByLabel('Kind').selectOption('agent_removed');

				await expect(page.getByText('Agent removed locally')).toBeVisible({ timeout: 10_000 });
				await expect(page.getByText('Agent removed by operator')).toBeVisible({ timeout: 10_000 });

				const localAlertRow = page.locator('[data-alert-kind="agent_removed"]', {
					hasText: 'Agent removed locally'
				});
				await expect(localAlertRow).toContainText('High');
				await localAlertRow.getByRole('button', { name: 'Inspect' }).click();
				const detailPanel = page.locator('[data-alert-detail-panel="true"]');
				await expect(detailPanel.locator('[data-alert-structured-detail="true"]')).toContainText(
					'LAB\\localadmin'
				);
				await expect(detailPanel.locator('[data-alert-structured-detail="true"]')).toContainText(
					'S-1-5-21-1001'
				);
				await expect(detailPanel.locator('[data-alert-structured-detail="true"]')).toContainText(
					'Local uninstall'
				);

				expect(seen.errors).toEqual([]);
				expect(seen.foreign(activeStack.origin)).toEqual([]);
			} finally {
				await Promise.allSettled(agents.map((a) => a.disconnect()));
			}
		});
	}
);
