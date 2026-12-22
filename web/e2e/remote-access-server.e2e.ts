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

// End-to-end P2.6 Session 4 browser proof against a real ownrmm-server, PostgreSQL 18 database,
// and real Ed25519/WebSocket simulated agents speaking `inventory.v1` + `remote-access.v1`:
// 1. Agent `RA-ANYDESK-01` sends `remote_access.report` with `anydesk.exe` running -> device detail
//    renders `Remote-access observation`, `/alerts` opens a High `unapproved_remote_access` incident
//    with `Running processes` evidence, and allowlisting `AnyDesk` via `PUT /remote-access-policy`
//    recovers the incident automatically via the server's background re-evaluation worker.
// 2. Agent `RA-RUSTDESK-02` sends `remote_access.report` with `rustdesk.exe` pointed at a custom
//    relay while no tenant relay is configured -> opens High `unapproved_remote_access` incident and
//    shows untrusted verdict on device detail -> configuring the matching tenant RustDesk relay
//    (without explicitly allowlisting `rustdesk`) recovers the incident automatically and flips
//    device detail to `Trusted tenant relay`.

const RULE_ID_RE = /\b(?:PR|MT|AL|TM|OA|DF|IN)-\d+/;
const TENANT_RELAY_HOST = 'rustdesk.lab.example';
const TENANT_RELAY_PORT = 21116;
const TENANT_RELAY_KEY = 'SyntheticPubKey1234567890abcdef==';

test.describe(
	'remote-access allowlist, RustDesk relay trust, device summary, and unapproved_remote_access alerts against a real server',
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

		test('proves remote-access policy updates, allowlist recovery, RustDesk tenant-relay trust, and device/alert rendering end-to-end', async ({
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

				// 2. Create tenant, site, and enrollment token for 2 lab agents.
				await page.getByLabel('Tenant name').fill('Cedar Remote Access Lab');
				await page.getByRole('button', { name: 'Create tenant' }).click();
				await expect(page.getByText('Tenant "Cedar Remote Access Lab" created.')).toBeVisible();

				const nav = page.getByRole('navigation', { name: 'Console' });
				await nav.getByRole('link', { name: 'Sites & tokens' }).click();
				await expect(
					page.getByRole('heading', { name: 'Sites & enrollment tokens' })
				).toBeVisible();

				await page.getByLabel('New site name').fill('Monitoring Wing');
				await page.getByRole('button', { name: 'Create site' }).click();
				await expect(page.getByText('Site "Monitoring Wing" created.')).toBeVisible();

				await page.getByLabel('Max uses').fill('2');
				await page.getByRole('button', { name: 'Create enrollment token' }).click();
				const enrollToken =
					(await page.getByTestId('issued-enrollment-token').textContent())?.trim() ?? '';
				expect(enrollToken).toMatch(/^ownrmm-enroll-v1\.[A-Za-z0-9_-]{43}$/);

				// 3. Enroll and connect two simulated agents speaking `remote-access.v1`.
				const agentAnyDesk = new SimulatedAgent(activeStack, { hostname: 'RA-ANYDESK-01' });
				const agentRustDesk = new SimulatedAgent(activeStack, { hostname: 'RA-RUSTDESK-02' });
				agents.push(agentAnyDesk, agentRustDesk);

				expect((await agentAnyDesk.enroll(enrollToken)).status).toBe(200);
				expect((await agentRustDesk.enroll(enrollToken)).status).toBe(200);

				await agentAnyDesk.connect({
					features: ['inventory.v1', 'job.start-grant', 'remote-access.v1']
				});
				await agentRustDesk.connect({
					features: ['inventory.v1', 'job.start-grant', 'remote-access.v1']
				});

				// 4. Both agents report running remote-access processes via real `remote_access.report`.
				const anydeskAck = await agentAnyDesk.sendRemoteAccessReport({
					sequence: 1,
					processes: {
						status: 'ok',
						executables: ['anydesk.exe', 'explorer.exe']
					},
					rustdesk: {
						status: 'not_installed'
					}
				});
				expect(anydeskAck.status).toBe('accepted');

				const rustdeskAck = await agentRustDesk.sendRemoteAccessReport({
					sequence: 1,
					processes: {
						status: 'ok',
						executables: ['explorer.exe', 'rustdesk.exe']
					},
					rustdesk: {
						status: 'configured',
						server_host: TENANT_RELAY_HOST,
						server_port: TENANT_RELAY_PORT,
						public_key: TENANT_RELAY_KEY,
						config_source: 'local_service'
					}
				});
				expect(rustdeskAck.status).toBe('accepted');

				// 5. Inspect RA-RUSTDESK-02 on /devices -> verify DeviceRemoteAccessSummary shows
				//    observed relay host/port/key and "No tenant relay configured" verdict.
				await nav.getByRole('link', { name: 'Devices' }).click();
				await expect(page.getByRole('heading', { name: 'Devices', exact: true })).toBeVisible();
				await page.getByRole('link', { name: 'RA-RUSTDESK-02' }).click();
				await expect(page.getByRole('heading', { name: 'RA-RUSTDESK-02' })).toBeVisible();

				const raSection = page.locator('[data-device-remote-access="true"]');
				await expect(raSection).toBeVisible();
				await expect(raSection.locator('[data-remote-access-freshness="fresh"]')).toBeVisible();
				await expect(
					raSection.locator('[data-rustdesk-verdict="no_tenant_relay_configured"]')
				).toBeVisible();
				await expect(raSection).toContainText(`${TENANT_RELAY_HOST}:${TENANT_RELAY_PORT}`);
				await expect(raSection).toContainText(TENANT_RELAY_KEY);
				await expect(raSection).toContainText('2 executable basenames');

				// 6. Open /alerts, filter to Unapproved remote access, and inspect both open High alerts.
				await nav.getByRole('link', { name: 'Alerts' }).click();
				await expect(page.getByRole('heading', { name: 'Alerts & incidents' })).toBeVisible();
				await page.getByLabel('Kind').selectOption('unapproved_remote_access');

				const anydeskRow = page.locator('[data-alert-kind="unapproved_remote_access"]', {
					hasText: 'RA-ANYDESK-01'
				});
				const rustdeskRow = page.locator('[data-alert-kind="unapproved_remote_access"]', {
					hasText: 'RA-RUSTDESK-02'
				});
				await expect(anydeskRow).toContainText('High', { timeout: 10_000 });
				await expect(anydeskRow).toContainText('Open');
				await expect(rustdeskRow).toContainText('High', { timeout: 10_000 });
				await expect(rustdeskRow).toContainText('Open');

				await anydeskRow.getByRole('button', { name: 'Inspect' }).click();
				const raDetail = page.locator('[data-unapproved-remote-access-detail="true"]');
				await expect(raDetail).toBeVisible();
				await expect(raDetail).toContainText('AnyDesk');
				await expect(raDetail).toContainText('Running processes');
				await expect(raDetail).toContainText('running_processes: anydesk.exe');

				// 7. Jump to Remote-access policy tab: allowlist AnyDesk and configure matching RustDesk
				//    relay (WITHOUT allowlisting `rustdesk`!) -> save via real PUT /remote-access-policy.
				await raDetail.getByRole('button', { name: 'Manage tenant allowlist' }).click();
				await expect(
					page.getByRole('heading', { name: 'Remote-access policy — Cedar Remote Access Lab' })
				).toBeVisible();

				await page.locator('[data-catalog-product="anydesk"] input[type="checkbox"]').check();
				await page.getByLabel('Configure tenant RustDesk relay identity').check();
				await page.getByLabel('Relay host').fill(TENANT_RELAY_HOST);
				await page.getByLabel('Port', { exact: true }).fill(String(TENANT_RELAY_PORT));
				await page.getByLabel('Server public key').fill(TENANT_RELAY_KEY);
				await page.getByRole('button', { name: 'Save remote-access policy' }).click();

				await expect(page.locator('[data-remote-access-status-notice="ok"]')).toContainText(
					'Remote-access policy saved.'
				);

				// 8. Switch back to Selected tenant incidents and wait for background re-evaluation to
				//    resolve BOTH incidents (`AnyDesk` via allowlist, `RustDesk` via trusted tenant relay).
				await page.getByRole('tab', { name: /Selected tenant/ }).click();
				await expect
					.poll(
						async () => {
							const refreshBtn = page.getByRole('button', { name: 'Refresh', exact: true });
							if (await refreshBtn.isEnabled()) {
								await refreshBtn.click();
							}
							await expect(page.locator('[data-alerts-page="true"]')).toHaveAttribute(
								'data-loading',
								'false'
							);
							const anyRow = page.locator('[data-alert-kind="unapproved_remote_access"]', {
								hasText: 'RA-ANYDESK-01'
							});
							const rdRow = page.locator('[data-alert-kind="unapproved_remote_access"]', {
								hasText: 'RA-RUSTDESK-02'
							});
							if ((await anyRow.count()) === 0 || (await rdRow.count()) === 0) return false;
							const anyText = await anyRow.innerText();
							const rdText = await rdRow.innerText();
							return anyText.includes('Resolved') && rdText.includes('Resolved');
						},
						{ timeout: 15_000, intervals: [500, 1_000] }
					)
					.toBe(true);

				// 9. Revisit RA-RUSTDESK-02 device detail -> verdict now shows `Trusted tenant relay`.
				await nav.getByRole('link', { name: 'Devices' }).click();
				await page.getByRole('link', { name: 'RA-RUSTDESK-02' }).click();
				await expect(
					page.locator('[data-device-remote-access="true"] [data-rustdesk-verdict="trusted_match"]')
				).toContainText('Trusted tenant relay');

				const mainText = await page.locator('main').innerText();
				expect(mainText).not.toMatch(RULE_ID_RE);
				expect(seen.errors).toEqual([]);
				expect(seen.foreign(activeStack.origin)).toEqual([]);
			} finally {
				await Promise.allSettled(agents.map((a) => a.disconnect()));
			}
		});
	}
);
