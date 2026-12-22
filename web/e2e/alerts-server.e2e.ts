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

// Full end-to-end P2.6c + P2.6e console verification against a real ownrmm-server, PostgreSQL 18
// database, and real Ed25519/WebSocket simulated agents. Proves:
// 1. Live `duplicate_identity` incident triggered over the agent WebSocket channel (`PR-51`,
//    `PR-160`, `AL-18`) surfaces in `/alerts` across both Fleet and Selected tenant views with
//    exact status summary counts.
// 2. Incident detail panel renders the chronological append-only timeline (`#1 Opened`), structured
//    detail (`trigger: live_pong`), per-alert delivery history (`GET .../deliveries`, `AL-33`), and
//    accepts operator acknowledgement with a note (`AL-9`), appending `#2 Acknowledged` and writing
//    `alert.acknowledge` to the tenant audit chain.
// 3. Notification routes settings UI exercises real `POST`, `GET`, `PATCH`, `POST .../test`, and
//    `DELETE` against `ownrmm-server` (`AL-31` to `AL-34`, `MT-138`) and verifies `alert_route.*`
//    entries in the tenant audit chain.
// 4. Revoking the device resolves the acknowledged incident (`resolved_reason = device_revoked`),
//    appending `#3 Resolved` while preserving prior acknowledgement metadata and note.

test.describe(
	'Alerts & incidents console workflow against a real server',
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

		test('displays live duplicate_identity alert in /alerts, acknowledges with note + audit entry, and resolves on device revocation', async ({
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

				// 2. Create tenant, site, and enrollment token.
				await page.getByLabel('Tenant name').fill('Harbour Alerts Lab');
				await page.getByRole('button', { name: 'Create tenant' }).click();
				await expect(page.getByText('Tenant "Harbour Alerts Lab" created.')).toBeVisible();

				const nav = page.getByRole('navigation', { name: 'Console' });
				await nav.getByRole('link', { name: 'Sites & tokens' }).click();
				await page.getByLabel('New site name').fill('West Wing');
				await page.getByRole('button', { name: 'Create site' }).click();
				await expect(page.getByText('Site "West Wing" created.')).toBeVisible();

				await page.getByLabel('Max uses').fill('2');
				await page.getByRole('button', { name: 'Create enrollment token' }).click();
				const enrollToken =
					(await page.getByTestId('issued-enrollment-token').textContent())?.trim() ?? '';
				expect(enrollToken).toMatch(/^ownrmm-enroll-v1\./);

				// 3. Enroll a simulated agent and connect a duplicate connection with the same Ed25519 key
				//    while the first connection is live (answers Ping with Pong -> `duplicate_identity` alert).
				const primary = new SimulatedAgent(activeStack, { hostname: 'ALERT-DUP-01' });
				agents.push(primary);
				const enrolled = await primary.enroll(enrollToken);
				expect(enrolled.status).toBe(200);
				expect(primary.deviceId).toBeTruthy();

				await primary.connect();
				const duplicate = primary.cloneIdentity('ALERT-DUP-01');
				agents.push(duplicate);
				await duplicate.connect();
				const replacedCode = await primary.waitForClose(15_000);
				expect(replacedCode).toBe(4409);

				// 4. Open `/alerts` via Console navigation and confirm the open `duplicate_identity` incident.
				await nav.getByRole('link', { name: 'Alerts' }).click();
				await expect(
					page.getByRole('heading', { level: 1, name: 'Alerts & incidents' })
				).toBeVisible();

				await expect(async () => {
					await page.getByRole('button', { name: 'Refresh' }).click();
					await expect(page.locator('[data-alert-status-count="open"]')).toHaveText('1');
				}).toPass({ timeout: 15_000 });

				const alertRow = page.locator('[data-alert-kind="duplicate_identity"]').first();
				await expect(alertRow).toBeVisible();
				await expect(alertRow).toContainText('ALERT-DUP-01');
				await expect(alertRow).toContainText('High');

				// Also verify Selected tenant scope returns the same incident.
				await page.getByRole('tab', { name: /Selected tenant/ }).click();
				await expect(page.locator('[data-alert-kind="duplicate_identity"]').first()).toBeVisible();

				// 5. Inspect incident detail -> chronological timeline (`#1 Opened`) and `live_pong` detail.
				await page
					.locator('[data-alert-kind="duplicate_identity"] [data-inspect-alert]')
					.first()
					.click();
				const detailPanel = page.locator('[data-alert-detail-panel="true"]');
				await expect(detailPanel).toBeVisible();
				await expect(detailPanel).toContainText('live_pong');
				await expect(detailPanel.locator('[data-timeline-seq="1"]')).toContainText('Opened');
				await expect(detailPanel.locator('[data-alert-deliveries-panel="true"]')).toBeVisible();

				// 6. Acknowledge incident with an operator note.
				await page.getByLabel('Acknowledgement note (optional)').fill('Verified cloned lab VM key');
				await page.getByRole('button', { name: 'Acknowledge incident' }).click();

				await expect(page.locator('[data-ack-notice="ok"]')).toContainText('Incident acknowledged');
				await expect(page.locator('[data-alert-status-count="open"]')).toHaveText('0');
				await expect(page.locator('[data-alert-status-count="acknowledged"]')).toHaveText('1');
				await expect(detailPanel.locator('[data-acknowledged-note="true"]')).toContainText(
					'Verified cloned lab VM key'
				);
				await expect(detailPanel.locator('[data-timeline-seq="2"]')).toContainText('Acknowledged');

				// 7. Manage tenant alert notification routes (POST, PATCH, POST /test, DELETE) against real server.
				await page.getByRole('tab', { name: 'Notification routes' }).click();
				await expect(page.locator('[data-alert-routes-panel="true"]')).toBeVisible();

				await page.locator('[data-new-alert-route="true"]').click();
				await page.getByLabel('Route name').fill('Lab Ticketing Hook');
				await page.getByLabel('Minimum severity').selectOption('high');
				await page
					.getByLabel('Destination HTTPS URL')
					.fill('https://hooks.example.invalid/ownrmm-alerts');
				await page.getByLabel('Signing secret (optional)').fill('synthetic-server-e2e-hmac-secret');
				await page.locator('[data-submit-alert-route="true"]').click();
				await expect(page.locator('[data-routes-status-notice="ok"]')).toContainText(
					'Notification route "Lab Ticketing Hook" created.'
				);

				const routeRow = page.locator('[data-alert-route-row]').first();
				await expect(routeRow).toContainText('Lab Ticketing Hook');
				await expect(routeRow.locator('[data-channel-supported="true"]')).toHaveText(
					'Adapter active'
				);
				await expect(routeRow.locator('[data-route-has-secret="true"]')).toHaveText(
					'Secret stored'
				);

				// Test-send exercises the real two-phase outbound transport (`AL-34`) and writes `alert_route.test`.
				await routeRow.locator('[data-test-route]').click();
				await expect(routeRow.locator('[data-route-test-result]')).toBeVisible({ timeout: 15_000 });

				// Edit via PATCH: rename, disable, and clear stored secret.
				await routeRow.locator('[data-edit-route]').click();
				await page.getByLabel('Route name').fill('Lab Ticketing Hook (Disabled)');
				await page.getByLabel('Enabled (deliver matching alert transitions)').uncheck();
				await page.getByLabel('Clear stored secret').check();
				await page.locator('[data-submit-alert-route="true"]').click();
				await expect(page.locator('[data-routes-status-notice="ok"]')).toContainText(
					'Notification route "Lab Ticketing Hook (Disabled)" updated.'
				);
				await expect(routeRow).toHaveAttribute('data-route-enabled', 'false');
				await expect(routeRow.locator('[data-route-has-secret="false"]')).toHaveText('No secret');

				// Delete the unreferenced route (`DELETE` -> 204).
				await routeRow.locator('[data-delete-route]').click();
				await expect(page.getByRole('dialog')).toBeVisible();
				// A route that a delivery refers to cannot be deleted (`AL-30`). The incident of step 3 went out
				// before this route existed (`AL-29.2`), so it has none. The notice is found whatever its tone: a
				// refusal then shows its own words in the failure.
				await page.locator('[data-confirm-delete-route="true"]').click();
				const routeNotice = page.locator('[data-routes-status-notice]');
				await expect(routeNotice).toHaveText(
					'Notification route "Lab Ticketing Hook (Disabled)" deleted.'
				);
				await expect(routeNotice).toHaveAttribute('data-routes-status-notice', 'ok');
				await expect(page.locator('[data-alert-route-row]')).toHaveCount(0);

				// 8. Confirm `alert.acknowledge` and `alert_route.*` landed in the tenant audit chain.
				await nav.getByRole('link', { name: 'Audit' }).click();
				await page.getByRole('button', { name: 'Tenant chain' }).click();
				await expect(page.getByText('alert.acknowledge')).toBeVisible();
				await expect(page.getByText('alert_route.create')).toBeVisible();
				await expect(page.getByText('alert_route.test')).toBeVisible();
				await expect(page.getByText('alert_route.update')).toBeVisible();
				await expect(page.getByText('alert_route.delete')).toBeVisible();

				// 9. Revoke the device -> closes the duplicate agent connection with 4403 and resolves the
				//    acknowledged incident cleanly while preserving acknowledgement history.
				const dupClosePromise = duplicate.waitForClose(15_000);
				await nav.getByRole('link', { name: 'Devices' }).click();
				await page.getByRole('link', { name: 'ALERT-DUP-01' }).click();
				await page.getByRole('button', { name: 'Revoke device' }).click();
				await page.getByRole('dialog').getByRole('button', { name: 'Confirm revoke' }).click();
				await expect(page.getByText('Revoked', { exact: true }).first()).toBeVisible();
				expect(await dupClosePromise).toBe(4403);

				await nav.getByRole('link', { name: 'Alerts' }).click();
				await expect(page.locator('[data-alert-status-count="acknowledged"]')).toHaveText('0');
				await expect(page.locator('[data-alert-status-count="resolved"]')).toHaveText('1');

				await page
					.locator('[data-alert-kind="duplicate_identity"] [data-inspect-alert]')
					.first()
					.click();
				await expect(detailPanel.locator('[data-ack-state="resolved"]')).toContainText(
					'Device revoked'
				);
				await expect(detailPanel.locator('[data-acknowledged-note="true"]')).toContainText(
					'Verified cloned lab VM key'
				);
				await expect(detailPanel.locator('[data-timeline-seq="3"]')).toContainText('Resolved');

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
