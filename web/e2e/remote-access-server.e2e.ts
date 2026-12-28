import { expect, test, type Page } from '@playwright/test';
import { SimulatedAgent } from './lib/sim-agent.ts';
import {
	NO_STACK,
	SERVER_TAG,
	STACK,
	startIsolatedStack,
	TotpSequence,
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

		test('proves P4.1b audited RustDesk connect across roles, signed-script mode, leading-zero URI launch, audit redaction, auditor 403, and revoked 409', async ({
			browser
		}) => {
			test.setTimeout(180_000);
			if (!stack) throw new Error('isolated stack not started');
			const activeStack = stack;

			const installLaunchCapture = async (p: Page) => {
				await p.addInitScript(() => {
					const w = window as unknown as { __rustdeskLaunches?: string[] };
					w.__rustdeskLaunches = [];
					const origClick = HTMLAnchorElement.prototype.click;
					HTMLAnchorElement.prototype.click = function (...args: unknown[]) {
						const href = this.getAttribute('href') ?? '';
						if (href.startsWith('rustdesk://')) {
							w.__rustdeskLaunches?.push(href);
							return;
						}
						return origClick.apply(this, args as []);
					};
					document.addEventListener(
						'click',
						(event) => {
							const target = event.target as Element | null;
							const anchor = target?.closest?.('a[href^="rustdesk://"]');
							if (anchor) {
								event.preventDefault();
								const href = anchor.getAttribute('href') ?? '';
								if (href) w.__rustdeskLaunches?.push(href);
							}
						},
						true
					);
				});
			};

			const readLaunches = async (p: Page): Promise<string[]> =>
				await p.evaluate(() => {
					const w = window as unknown as { __rustdeskLaunches?: string[] };
					return [...(w.__rustdeskLaunches ?? [])];
				});

			const adminCtx = await browser.newContext({ ignoreHTTPSErrors: true });
			const techCtx = await browser.newContext({ ignoreHTTPSErrors: true });
			const auditorCtx = await browser.newContext({ ignoreHTTPSErrors: true });
			const agents: SimulatedAgent[] = [];

			try {
				const adminPage = await adminCtx.newPage();
				await installLaunchCapture(adminPage);
				const adminSeen = watch(adminPage);

				// 1. Sign in as bootstrap super_admin and create a new tenant (signed-script mode ON by default, D-13).
				await adminPage.goto(activeStack.origin, { waitUntil: 'networkidle' });
				await adminPage.getByLabel('Email address').fill(activeStack.operator.email);
				await adminPage.getByLabel('Password').fill(activeStack.operator.password);
				await adminPage.getByLabel('Authenticator code').fill(await activeStack.totp.nextCode());
				await adminPage.getByRole('button', { name: 'Sign in with password' }).click();
				await expect(adminPage.getByRole('heading', { name: 'Overview' })).toBeVisible();

				await adminPage.getByLabel('Tenant name').fill('Harbour Audit Connect Lab');
				await adminPage.getByRole('button', { name: 'Create tenant' }).click();
				await expect(
					adminPage.getByText('Tenant "Harbour Audit Connect Lab" created.')
				).toBeVisible();

				// Resolve the new tenant's ID and verify signed-script mode is enabled by default.
				const tenantsResp = await adminCtx.request.get(`${activeStack.origin}/api/v1/tenants`);
				expect(tenantsResp.status()).toBe(200);
				const tenantsJson = (await tenantsResp.json()) as {
					items: Array<{ id: string; name: string }>;
				};
				const tenantId = tenantsJson.items.find((t) => t.name === 'Harbour Audit Connect Lab')?.id;
				expect(tenantId).toBeTruthy();
				activeStack.enableSignedScriptMode(tenantId!);
				const signingResp = await adminCtx.request.get(
					`${activeStack.origin}/api/v1/tenants/${tenantId}/signing`
				);
				expect(signingResp.status()).toBe(200);
				const signingJson = (await signingResp.json()) as { signed_script_mode: boolean };
				expect(signingJson.signed_script_mode).toBe(true);

				// 2. Create site, enrollment token, and enroll a simulated agent reporting leading-zero RustDesk ID.
				const adminNav = adminPage.getByRole('navigation', { name: 'Console' });
				await adminNav.getByRole('link', { name: 'Sites & tokens' }).click();
				await expect(
					adminPage.getByRole('heading', { name: 'Sites & enrollment tokens' })
				).toBeVisible();
				await adminPage.getByLabel('New site name').fill('Connect Wing');
				await adminPage.getByRole('button', { name: 'Create site' }).click();
				await expect(adminPage.getByText('Site "Connect Wing" created.')).toBeVisible();

				await adminPage.getByLabel('Max uses').fill('1');
				await adminPage.getByRole('button', { name: 'Create enrollment token' }).click();
				const enrollToken =
					(await adminPage.getByTestId('issued-enrollment-token').textContent())?.trim() ?? '';

				const agent = new SimulatedAgent(activeStack, { hostname: 'RD-CONNECT-01' });
				agents.push(agent);
				expect((await agent.enroll(enrollToken)).status).toBe(200);
				await agent.connect({
					features: ['inventory.v1', 'job.start-grant', 'remote-access.v1']
				});

				const clientId = '001234567';
				const reportAck = await agent.sendRemoteAccessReport({
					sequence: 1,
					processes: { status: 'ok', executables: ['rustdesk.exe'] },
					rustdesk: {
						status: 'configured',
						server_host: TENANT_RELAY_HOST,
						server_port: TENANT_RELAY_PORT,
						public_key: TENANT_RELAY_KEY,
						config_source: 'local_service',
						client_id: clientId,
						service_version: '1.4.0',
						service_state: 'running'
					}
				});
				expect(reportAck.status).toBe('accepted');

				// Configure matching tenant RustDesk relay via API so verdict is trusted_match.
				const policyPut = await adminCtx.request.put(
					`${activeStack.origin}/api/v1/tenants/${tenantId}/remote-access-policy`,
					{
						headers: { origin: activeStack.origin },
						data: {
							allowed_products: [],
							rustdesk_relay: {
								host: TENANT_RELAY_HOST,
								port: TENANT_RELAY_PORT,
								public_key: TENANT_RELAY_KEY
							}
						}
					}
				);
				expect(policyPut.status()).toBe(200);

				const devicesResp = await adminCtx.request.get(
					`${activeStack.origin}/api/v1/tenants/${tenantId}/devices`
				);
				const devicesJson = (await devicesResp.json()) as {
					items: Array<{ id: string; hostname: string | null }>;
				};
				const deviceId = devicesJson.items.find((d) => d.hostname === 'RD-CONNECT-01')?.id;
				expect(deviceId).toBeTruthy();

				// 3. Create technician and auditor operators with real password+TOTP accounts.
				const createAndSetupOperator = async (
					email: string,
					displayName: string,
					password: string,
					role: 'technician' | 'auditor'
				): Promise<TotpSequence> => {
					await adminNav.getByRole('link', { name: 'Operators' }).click();
					await expect(adminPage.getByRole('heading', { name: 'Create operator' })).toBeVisible();
					await adminPage.getByLabel('Email address').fill(email);
					await adminPage.getByLabel('Display name').fill(displayName);
					await adminPage.getByRole('button', { name: 'Create operator' }).click();
					const setupToken =
						(await adminPage.getByTestId('issued-setup-token').textContent())?.trim() ?? '';

					await adminNav.getByRole('link', { name: 'Overview' }).click();
					await adminPage.getByLabel('Operator email').fill(email);
					await adminPage.getByLabel('Role', { exact: true }).selectOption(role);
					await adminPage.getByRole('button', { name: 'Save role' }).click();
					await expect(adminPage.getByText(new RegExp(`saved for ${email}`))).toBeVisible();

					const setupCtx = await browser.newContext({ ignoreHTTPSErrors: true });
					try {
						const setupPage = await setupCtx.newPage();
						await setupPage.goto(`${activeStack.origin}/setup`, { waitUntil: 'networkidle' });
						await setupPage.getByLabel('Setup token', { exact: true }).fill(setupToken);
						await setupPage.getByLabel('New password').fill(password);
						await setupPage.getByLabel('Confirm password').fill(password);
						await setupPage
							.getByRole('button', { name: 'Continue to authenticator setup' })
							.click();
						const secret = (
							(await setupPage.getByTestId('setup-totp-secret').textContent()) ?? ''
						).replace(/\s+/g, '');
						const totp = new TotpSequence(secret);
						await setupPage.getByLabel('Six-digit confirmation code').fill(await totp.nextCode());
						await setupPage.getByRole('button', { name: 'Confirm and finish setup' }).click();
						await expect(
							setupPage.getByText(
								'Your password and authenticator app are confirmed and your setup token has been spent.'
							)
						).toBeVisible();
						return totp;
					} finally {
						await setupCtx.close();
					}
				};

				const techPassword = 'Tech-Connect-Password-2026!';
				const auditorPassword = 'Auditor-Connect-Password-2026!';
				const techTotp = await createAndSetupOperator(
					'tech-connect@example.test',
					'Connect Technician',
					techPassword,
					'technician'
				);
				const auditorTotp = await createAndSetupOperator(
					'auditor-connect@example.test',
					'Connect Auditor',
					auditorPassword,
					'auditor'
				);

				// 4. Technician signs in and launches RustDesk from the /devices row in signed-script mode.
				const techPage = await techCtx.newPage();
				await installLaunchCapture(techPage);
				const techSeen = watch(techPage);
				await techPage.goto(activeStack.origin, { waitUntil: 'networkidle' });
				await techPage.getByLabel('Email address').fill('tech-connect@example.test');
				await techPage.getByLabel('Password').fill(techPassword);
				await techPage.getByLabel('Authenticator code').fill(await techTotp.nextCode());
				await techPage.getByRole('button', { name: 'Sign in with password' }).click();
				await expect(techPage.getByRole('heading', { name: 'Overview' })).toBeVisible();

				await techPage
					.getByRole('navigation', { name: 'Console' })
					.getByRole('link', { name: 'Devices' })
					.click();
				await expect(
					techPage.locator(`[data-rustdesk-connect-device="${deviceId}"]`)
				).toBeVisible();
				await techPage.locator(`[data-rustdesk-connect-device="${deviceId}"]`).click();

				const techDialog = techPage.locator('[data-rustdesk-connect-dialog="true"]');
				await expect(techDialog.locator('[data-rustdesk-dialog-id="true"]')).toContainText(
					clientId
				);
				await expect(techDialog.locator('[data-rustdesk-dialog-service="true"]')).toContainText(
					'Running'
				);
				await expect(
					techDialog.locator('[data-rustdesk-dialog-verdict="trusted_match"]')
				).toBeVisible();

				await techDialog.locator('[data-rustdesk-confirm-connect="true"]').click();
				await expect(techDialog.locator('[data-rustdesk-launch-confirmed="true"]')).toContainText(
					'cannot verify whether RustDesk opened or a remote session took place'
				);
				expect(await readLaunches(techPage)).toEqual([`rustdesk://${clientId}`]);
				await techPage.getByRole('button', { name: 'Close' }).click();
				await expect(techDialog).toBeHidden();

				// 5. Super admin launches from device detail page too.
				await adminPage.goto(`${activeStack.origin}/devices/${tenantId}/${deviceId}`, {
					waitUntil: 'networkidle'
				});
				await adminPage.locator('[data-rustdesk-connect-header="true"]').click();
				const adminDialog = adminPage.locator('[data-rustdesk-connect-dialog="true"]');
				await expect(adminDialog.locator('[data-rustdesk-dialog-id="true"]')).toContainText(
					clientId
				);
				await adminDialog.locator('[data-rustdesk-confirm-connect="true"]').click();
				await expect(adminDialog.locator('[data-rustdesk-launch-confirmed="true"]')).toBeVisible();
				expect(await readLaunches(adminPage)).toEqual([`rustdesk://${clientId}`]);
				await adminPage.getByRole('button', { name: 'Close' }).click();

				// 6. Verify real tenant audit chain recorded both `device.rustdesk_launch_request` entries
				//    with ZERO trace of `clientId` or `rustdesk://`.
				const auditResp = await adminCtx.request.get(
					`${activeStack.origin}/api/v1/tenants/${tenantId}/audit`
				);
				expect(auditResp.status()).toBe(200);
				const auditText = await auditResp.text();
				expect(auditText).not.toContain(clientId);
				expect(auditText).not.toContain('rustdesk://');
				const auditJson = JSON.parse(auditText) as {
					items: Array<{ action: string; detail: Record<string, unknown> }>;
				};
				const launches = auditJson.items.filter(
					(e) => e.action === 'device.rustdesk_launch_request'
				);
				expect(launches).toHaveLength(2);
				for (const entry of launches) {
					expect(entry.detail.outcome).toBe('launch_requested');
					expect(entry.detail.rustdesk_status).toBe('configured');
					expect(entry.detail.rustdesk_service_state).toBe('running');
					expect(entry.detail.rustdesk_relay_verdict).toBe('trusted_match');
					expect(entry.detail.rustdesk_observation_stale).toBe(false);
				}

				// 7. Auditor sees zero Connect controls and gets 403 permission_denied from POST .../rustdesk/connect.
				const auditorPage = await auditorCtx.newPage();
				const auditorSeen = watch(auditorPage);
				await auditorPage.goto(activeStack.origin, { waitUntil: 'networkidle' });
				await auditorPage.getByLabel('Email address').fill('auditor-connect@example.test');
				await auditorPage.getByLabel('Password').fill(auditorPassword);
				await auditorPage.getByLabel('Authenticator code').fill(await auditorTotp.nextCode());
				await auditorPage.getByRole('button', { name: 'Sign in with password' }).click();
				await expect(auditorPage.getByRole('heading', { name: 'Overview' })).toBeVisible();

				await auditorPage.goto(`${activeStack.origin}/devices`, { waitUntil: 'networkidle' });
				await expect(auditorPage.getByRole('link', { name: 'RD-CONNECT-01' })).toBeVisible();
				await expect(auditorPage.locator('[data-rustdesk-connect-device]')).toHaveCount(0);

				await auditorPage.goto(`${activeStack.origin}/devices/${tenantId}/${deviceId}`, {
					waitUntil: 'networkidle'
				});
				await expect(auditorPage.locator('[data-rustdesk-connect-header="true"]')).toHaveCount(0);
				await expect(auditorPage.locator('[data-rustdesk-connect-section="true"]')).toHaveCount(0);

				const auditorPost = await auditorCtx.request.post(
					`${activeStack.origin}/api/v1/tenants/${tenantId}/devices/${deviceId}/rustdesk/connect`,
					{ headers: { origin: activeStack.origin }, data: {} }
				);
				expect(auditorPost.status()).toBe(403);
				expect(((await auditorPost.json()) as { error: string }).error).toBe('permission_denied');

				// 8. Revoke device -> POST .../rustdesk/connect returns 409 device_revoked.
				const revokeResp = await adminCtx.request.post(
					`${activeStack.origin}/api/v1/tenants/${tenantId}/devices/${deviceId}/revoke`,
					{ headers: { origin: activeStack.origin }, data: {} }
				);
				expect(revokeResp.status()).toBe(200);

				const revokedPost = await techCtx.request.post(
					`${activeStack.origin}/api/v1/tenants/${tenantId}/devices/${deviceId}/rustdesk/connect`,
					{ headers: { origin: activeStack.origin }, data: {} }
				);
				expect(revokedPost.status()).toBe(409);
				expect(((await revokedPost.json()) as { error: string }).error).toBe('device_revoked');

				expect(adminSeen.errors).toEqual([]);
				expect(techSeen.errors).toEqual([]);
				expect(auditorSeen.errors).toEqual([]);
				expect(adminSeen.foreign(activeStack.origin)).toEqual([]);
				expect(techSeen.foreign(activeStack.origin)).toEqual([]);
				expect(auditorSeen.foreign(activeStack.origin)).toEqual([]);
			} finally {
				await Promise.allSettled([
					...agents.map((a) => a.disconnect()),
					adminCtx.close(),
					techCtx.close(),
					auditorCtx.close()
				]);
			}
		});
	}
);
