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
import { settleBeforeNavigating } from './lib/watch.ts';

// Full end-to-end P4.2 verification against a real ownrmm-server, PostgreSQL 18 database, and
// real Ed25519/WebSocket simulated agents sending `backup.report` (`backup.v2`) frames:
// 1. Failed backup job (`program_data`, `authentication`): verified on device overview, device
//    Backups tab, `/compliance?tab=backups`, and `/alerts` (`backup_status`, `Recovery: Untested`).
// 2. Succeeded-but-overdue job (`user_local`, `"A user (Local)"`, zero usernames, `last_completed_ms`
//    40h ago > 36h threshold): verified as `Overdue` on device page, `/compliance?tab=backups`, and
//    `/alerts` with `Recovery: Untested`.
// 3. Device with no backup report (enrollment backdated 1 day): visible as `No report` without
//    false-positive alert under default `detected` mode; switching tenant settings to `required`
//    mode immediately opens a `"No backup report received"` `backup_status` alert via sweeper wakeup.
// 4. `auditor` assigned only to Tenant A: can read Tenant A `/compliance?tab=backups`, device
//    Backups tab, and `/alerts`, cannot edit backup settings (`403` + read-only UI), and sees zero
//    Tenant B devices or alerts (`404` isolation).

const HOUR_MS = 3_600_000;
const SRC_MACHINE = '0123456789abcdef';
const SRC_USER = 'fedcba9876543210';

async function signIn(
	page: Page,
	origin: string,
	email: string,
	password: string,
	totpCode: string
) {
	await page.goto(origin, { waitUntil: 'networkidle' });
	await page.getByLabel('Email address').fill(email);
	await page.getByLabel('Password').fill(password);
	await page.getByLabel('Authenticator code').fill(totpCode);
	await page.getByRole('button', { name: 'Sign in with password' }).click();
	await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
}

async function createTenantSiteAndToken(
	page: Page,
	tenantName: string,
	siteName: string,
	maxUses: number
): Promise<{ tenantId: string; token: string }> {
	const nav = page.getByRole('navigation', { name: 'Console' });
	await nav.getByRole('link', { name: 'Overview' }).click();
	await page.getByLabel('Tenant name').fill(tenantName);
	await page.getByRole('button', { name: 'Create tenant' }).click();
	await expect(page.getByText(`Tenant "${tenantName}" created.`)).toBeVisible();

	const tenantId = await page.getByLabel('Active tenant').inputValue();
	await nav.getByRole('link', { name: 'Sites & tokens' }).click();
	await page.getByLabel('New site name').fill(siteName);
	await page.getByRole('button', { name: 'Create site' }).click();
	await expect(page.getByText(`Site "${siteName}" created.`)).toBeVisible();

	await page.getByLabel('Max uses').fill(String(maxUses));
	await page.getByRole('button', { name: 'Create enrollment token' }).click();
	const token = (await page.getByTestId('issued-enrollment-token').textContent())?.trim() ?? '';
	expect(token).toMatch(/^ownrmm-enroll-v1\./);
	return { tenantId, token };
}

test.describe(
	'P4.2 backup monitors (failed, overdue, no-report detected/required, and auditor isolation) against a real server',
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

		test('proves failed job, succeeded-but-overdue job, no-report detected vs required mode, Recovery: Untested, and auditor isolation', async ({
			page,
			browser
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
			let auditorContext: Awaited<ReturnType<typeof browser.newContext>> | undefined;
			try {
				// 1. Sign in as bootstrap super_admin and create two tenants.
				await signIn(
					page,
					activeStack.origin,
					activeStack.operator.email,
					activeStack.operator.password,
					await activeStack.totp.nextCode()
				);

				const tenantA = await createTenantSiteAndToken(page, 'Harbour Backups', 'Main Clinic', 5);
				const tenantB = await createTenantSiteAndToken(page, 'Cedar Backups', 'Cedar HQ', 2);

				// 2. Enroll 3 devices in Tenant A + 1 device in Tenant B.
				const aFailed = new SimulatedAgent(activeStack, { hostname: 'HARBOUR-BK-FAILED' });
				const aOverdue = new SimulatedAgent(activeStack, { hostname: 'HARBOUR-BK-OVERDUE' });
				const aNoReport = new SimulatedAgent(activeStack, { hostname: 'HARBOUR-BK-NOREPORT' });
				const bForeign = new SimulatedAgent(activeStack, { hostname: 'CEDAR-BK-FOREIGN' });
				agents.push(aFailed, aOverdue, aNoReport, bForeign);

				for (const agent of [aFailed, aOverdue, aNoReport]) {
					const enrolled = await agent.enroll(tenantA.token);
					expect(enrolled.status).toBe(200);
					expect(enrolled.deviceId).toBeTruthy();
					await agent.connect({ features: ['inventory.v1', 'backup.v2'] });
				}
				const bEnrolled = await bForeign.enroll(tenantB.token);
				expect(bEnrolled.status).toBe(200);
				await bForeign.connect({ features: ['inventory.v1', 'backup.v2'] });

				// Backdate HARBOUR-BK-NOREPORT enrollment by 1 day (> default 3h grace period).
				activeStack.backdateDeviceEnrollment(aNoReport.deviceId!, 1);

				const nowMs = Date.now();

				// Send real `backup.report` (backup.v2): Failed job (Machine ProgramData, Authentication).
				const failedAck = await aFailed.sendBackupReport({
					sequence: 1,
					collected_at_ms: nowMs,
					device_now_ms: nowMs,
					state: 'found',
					program_present: true,
					installations: [
						{
							source_id: SRC_MACHINE,
							place: 'program_data',
							database_version: 12,
							jobs: [
								{
									job_id: 1,
									last_run: {
										outcome: 'failed',
										started_ms: nowMs - 120_000,
										ended_ms: nowMs - 60_000,
										duration_ms: 60_000
									},
									last_completed_ms: nowMs - 2 * HOUR_MS,
									last_error: {
										at_ms: nowMs - 60_000,
										category: 'authentication'
									}
								}
							]
						}
					]
				});
				expect(failedAck.status).toBe('accepted');

				// Send real `backup.report` (backup.v2): Succeeded-but-overdue job (A user Local, 40h old > 36h).
				const overdueCompletedMs = nowMs - 40 * HOUR_MS;
				const overdueAck = await aOverdue.sendBackupReport({
					sequence: 1,
					collected_at_ms: nowMs,
					device_now_ms: nowMs,
					state: 'found',
					program_present: true,
					installations: [
						{
							source_id: SRC_USER,
							place: 'user_local',
							database_version: 12,
							jobs: [
								{
									job_id: 2,
									last_run: {
										outcome: 'success',
										started_ms: overdueCompletedMs - 60_000,
										ended_ms: overdueCompletedMs,
										duration_ms: 60_000
									},
									last_completed_ms: overdueCompletedMs
								}
							]
						}
					]
				});
				expect(overdueAck.status).toBe('accepted');

				// Send real `backup.report` on Tenant B device so Tenant B has a distinct failed device + alert.
				const foreignAck = await bForeign.sendBackupReport({
					sequence: 1,
					collected_at_ms: nowMs,
					device_now_ms: nowMs,
					state: 'found',
					program_present: true,
					installations: [
						{
							source_id: SRC_MACHINE,
							place: 'program_data',
							database_version: 12,
							jobs: [
								{
									job_id: 5,
									last_run: {
										outcome: 'failed',
										started_ms: nowMs - 90_000,
										ended_ms: nowMs - 30_000,
										duration_ms: 60_000
									},
									last_error: { at_ms: nowMs - 30_000, category: 'network' }
								}
							]
						}
					]
				});
				expect(foreignAck.status).toBe('accepted');

				// 3. Verify `/compliance?tab=backups` scoped to Tenant A (detected mode).
				await page.goto(
					`${activeStack.origin}/compliance?tab=backups&tenant_id=${tenantA.tenantId}`,
					{
						waitUntil: 'networkidle'
					}
				);
				await expect(page.locator('[data-backups-dashboard="true"]')).toBeVisible();
				await expect(page.locator('[data-backups-recovery-badge="untested"]')).toHaveText(
					'Recovery: Untested'
				);
				await expect(page.locator('[data-backup-status-count="failed"]')).toHaveText('1');
				await expect(page.locator('[data-backup-status-count="overdue"]')).toHaveText('1');
				await expect(page.locator('[data-backup-status-count="no_report"]')).toHaveText('1');
				await expect(page.locator('[data-backup-device-row]')).toHaveCount(3);

				const failedRow = page.locator(`[data-backup-device-row="${aFailed.deviceId}"]`);
				await expect(failedRow).toContainText('HARBOUR-BK-FAILED');
				await expect(failedRow).toContainText('Failed');
				await expect(failedRow).toContainText('Machine (ProgramData)');
				await expect(failedRow).toContainText('Authentication');
				await expect(failedRow).toContainText('Recovery: Untested');

				const overdueRow = page.locator(`[data-backup-device-row="${aOverdue.deviceId}"]`);
				await expect(overdueRow).toContainText('HARBOUR-BK-OVERDUE');
				await expect(overdueRow).toContainText('Overdue');
				await expect(overdueRow).toContainText('A user (Local)');
				await expect(overdueRow).toContainText('Recovery: Untested');

				const noReportRow = page.locator(`[data-backup-device-row="${aNoReport.deviceId}"]`);
				await expect(noReportRow).toContainText('HARBOUR-BK-NOREPORT');
				await expect(noReportRow).toContainText('No report');
				await expect(noReportRow).toContainText('Recovery: Untested');
				// Under default `detected` mode, no-report device has NO active alert.
				await expect(noReportRow.getByText(/Alert \(/)).toHaveCount(0);

				// 4. Verify device overview + Backups tab for failed and overdue devices.
				await page.goto(`${activeStack.origin}/devices/${tenantA.tenantId}/${aFailed.deviceId}`, {
					waitUntil: 'networkidle'
				});
				const summaryCard = page.locator('[data-device-backup-summary="true"]');
				await expect(summaryCard).toContainText('Failed');
				await expect(summaryCard).toContainText('Recovery: Untested');
				await expect(summaryCard).toContainText('Machine (ProgramData)');

				await page.locator('[data-open-device-backups-tab="true"]').click();
				const bkPanel = page.locator('[data-device-backups-panel="true"]');
				await expect(bkPanel).toContainText('Machine (ProgramData)');
				await expect(bkPanel).toContainText(SRC_MACHINE);
				await expect(bkPanel).toContainText('Job #1');
				await expect(bkPanel).toContainText('Authentication');
				await expect(bkPanel).toContainText('Recovery: Untested');
				await expect(bkPanel.locator('[data-device-backup-active-alert]')).toContainText(
					'Backup job failed'
				);

				await page.goto(
					`${activeStack.origin}/devices/${tenantA.tenantId}/${aOverdue.deviceId}?tab=backups`,
					{ waitUntil: 'networkidle' }
				);
				await expect(page.locator('[data-device-backups-panel="true"]')).toContainText(
					'A user (Local)'
				);
				await expect(page.locator('[data-device-backups-panel="true"]')).toContainText(SRC_USER);
				await expect(page.locator('[data-device-backups-panel="true"]')).toContainText('Job #2');
				await expect(page.locator('[data-device-backups-panel="true"]')).toContainText('Overdue');
				await expect(page.locator('[data-device-backups-panel="true"]')).toContainText('Success');
				await expect(page.locator('[data-device-backups-panel="true"]')).toContainText(
					'Recovery: Untested'
				);

				// 5. Verify `/alerts` has exactly 2 `backup_status` alerts in Tenant A (failed + overdue, NOT no_report).
				await page.goto(
					`${activeStack.origin}/alerts?scope=tenant&tenant_id=${tenantA.tenantId}&kind=backup_status`,
					{ waitUntil: 'networkidle' }
				);
				await expect(page.getByText('Backup job failed')).toBeVisible();
				await expect(page.getByText('Backup is overdue')).toBeVisible();
				await expect(page.getByText('No backup report received')).toHaveCount(0);

				// Inspect failed alert detail and confirm Recovery: Untested & Authentication.
				await page.getByRole('button', { name: 'Inspect' }).first().click();
				await expect(page.locator('[data-backup-status-alert-detail="true"]')).toBeVisible();
				await expect(page.locator('[data-backup-alert-recovery="untested"]')).toHaveText(
					'Recovery: Untested'
				);

				// 6. Switch Tenant A backup monitor mode to `required` -> sweeper wakes and opens no_report alert!
				await page.goto(
					`${activeStack.origin}/compliance?tab=backups&tenant_id=${tenantA.tenantId}`,
					{
						waitUntil: 'networkidle'
					}
				);
				await page.locator('[data-edit-backup-settings="true"]').click();
				await page.getByLabel('Monitor mode').selectOption('required');
				await page.getByRole('button', { name: 'Save backup settings' }).click();
				await expect(page.locator('[data-backup-settings-notice="true"]')).toContainText(
					'Required mode'
				);

				// Wait for sweeper to commit the `No backup report received` alert for HARBOUR-BK-NOREPORT.
				await expect
					.poll(
						async () => {
							const res = await page.request.get(
								`${activeStack.origin}/api/v1/tenants/${tenantA.tenantId}/alerts?kind=backup_status`
							);
							if (!res.ok()) return 0;
							const data = (await res.json()) as {
								alerts: Array<{ device_id: string | null; title: string }>;
							};
							return data.alerts.filter(
								(a) => a.device_id === aNoReport.deviceId && a.title === 'No backup report received'
							).length;
						},
						{ timeout: 15_000, intervals: [200, 500, 1000] }
					)
					.toBe(1);

				await page.goto(
					`${activeStack.origin}/devices/${tenantA.tenantId}/${aNoReport.deviceId}?tab=backups`,
					{ waitUntil: 'networkidle' }
				);
				await expect(page.locator('[data-device-backup-active-alert]')).toContainText(
					'No backup report received'
				);

				// 7. Create an `auditor` assigned ONLY to Tenant A and prove read-only + tenant isolation.
				const auditorEmail = 'backup-auditor@example.test';
				const auditorPassword = 'Backup-Auditor-Strong-Password-2026!';
				const nav = page.getByRole('navigation', { name: 'Console' });
				await nav.getByRole('link', { name: 'Operators' }).click();
				await expect(page.getByRole('heading', { name: 'Create operator' })).toBeVisible();
				await page.getByLabel('Email address').fill(auditorEmail);
				await page.getByLabel('Display name').fill('Backup Auditor');
				await page.getByRole('button', { name: 'Create operator' }).click();
				const setupToken =
					(await page.getByTestId('issued-setup-token').textContent())?.trim() ?? '';
				expect(setupToken).toMatch(/^[A-Za-z0-9_-]{43}$/);

				await page.getByLabel('Active tenant').selectOption(tenantA.tenantId);
				await nav.getByRole('link', { name: 'Overview' }).click();
				await page.getByLabel('Operator email').fill(auditorEmail);
				await page.getByLabel('Role', { exact: true }).selectOption('auditor');
				await page.getByRole('button', { name: 'Save role' }).click();
				await expect(page.getByText(new RegExp(`saved for ${auditorEmail}`))).toBeVisible();

				auditorContext = await browser.newContext({ ignoreHTTPSErrors: true });
				const auditorPage = await auditorContext.newPage();
				settleBeforeNavigating(auditorPage);
				await auditorPage.goto(`${activeStack.origin}/setup`, { waitUntil: 'networkidle' });
				await auditorPage.getByLabel('Setup token', { exact: true }).fill(setupToken);
				await auditorPage.getByLabel('New password').fill(auditorPassword);
				await auditorPage.getByLabel('Confirm password').fill(auditorPassword);
				await auditorPage.getByRole('button', { name: 'Continue to authenticator setup' }).click();
				const secret = (
					(await auditorPage.getByTestId('setup-totp-secret').textContent()) ?? ''
				).replace(/\s+/g, '');
				expect(secret.length).toBeGreaterThanOrEqual(16);
				const auditorTotp = new TotpSequence(secret);
				await auditorPage
					.getByLabel('Six-digit confirmation code')
					.fill(await auditorTotp.nextCode());
				await auditorPage.getByRole('button', { name: 'Confirm and finish setup' }).click();
				await expect(
					auditorPage.getByText(
						'Your password and authenticator app are confirmed and your setup token has been spent.'
					)
				).toBeVisible();

				await signIn(
					auditorPage,
					activeStack.origin,
					auditorEmail,
					auditorPassword,
					await auditorTotp.nextCode()
				);

				// Auditor views Tenant A backup dashboard read-only and sees zero Tenant B devices.
				await auditorPage.goto(`${activeStack.origin}/compliance?tab=backups`, {
					waitUntil: 'networkidle'
				});
				await expect(auditorPage.locator('[data-backup-device-row]')).toHaveCount(3);
				await expect(auditorPage.getByText('HARBOUR-BK-FAILED')).toBeVisible();
				await expect(auditorPage.getByText('HARBOUR-BK-OVERDUE')).toBeVisible();
				await expect(auditorPage.getByText('HARBOUR-BK-NOREPORT')).toBeVisible();
				await expect(auditorPage.getByText('CEDAR-BK-FOREIGN')).toHaveCount(0);
				await expect(auditorPage.locator('[data-backup-settings-readonly="true"]')).toBeVisible();
				await expect(auditorPage.locator('[data-edit-backup-settings="true"]')).toHaveCount(0);

				// Auditor views Tenant A device Backups tab and Tenant A alerts read-only.
				await auditorPage.goto(
					`${activeStack.origin}/devices/${tenantA.tenantId}/${aFailed.deviceId}?tab=backups`,
					{ waitUntil: 'networkidle' }
				);
				await expect(auditorPage.locator('[data-device-backups-panel="true"]')).toContainText(
					'Recovery: Untested'
				);
				await expect(auditorPage.locator('[data-device-backups-panel="true"]')).toContainText(
					'Authentication'
				);

				await auditorPage.goto(
					`${activeStack.origin}/alerts?scope=tenant&tenant_id=${tenantA.tenantId}&kind=backup_status`,
					{ waitUntil: 'networkidle' }
				);
				await expect(auditorPage.getByText('Backup job failed')).toBeVisible();
				await expect(auditorPage.getByText('No backup report received')).toBeVisible();
				await expect(auditorPage.getByText('CEDAR-BK-FOREIGN')).toHaveCount(0);

				// Outside the page (via Playwright request so no browser console error):
				// Auditor PUT settings -> 403; foreign Tenant B backup read -> 404.
				const putDenied = await auditorContext.request.put(
					`${activeStack.origin}/api/v1/tenants/${tenantA.tenantId}/backups/settings`,
					{
						data: {
							mode: 'off',
							overdue_after_hours: 36,
							report_stale_after_hours: 3,
							transient_after_hours: 6,
							no_report_grace_hours: 3
						}
					}
				);
				expect(putDenied.status()).toBe(403);

				const foreignDenied = await auditorContext.request.get(
					`${activeStack.origin}/api/v1/tenants/${tenantB.tenantId}/backups/summary`
				);
				expect(foreignDenied.status()).toBe(404);

				// Zero console/page errors and zero third-party network requests.
				expect(pageErrors).toEqual([]);
				expect(consoleErrors).toEqual([]);
				const originPrefix = `${activeStack.origin}/`;
				const external = requests.filter(
					(u) => u !== activeStack.origin && !u.startsWith(originPrefix) && !u.startsWith('data:')
				);
				expect(external).toEqual([]);
			} finally {
				if (auditorContext) await auditorContext.close();
				for (const agent of agents) {
					await agent.disconnect();
				}
			}
		});
	}
);
