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

// Full end-to-end P1.8c flows against a real ownrmm-server, PostgreSQL 18 database, and real
// Ed25519/WebSocket simulated lab agents (`POST /v1/agent/enroll`, `GET /v1/agent/channel`,
// `inventory.v1`). Covers every acceptance criterion of P1.8c across all five browser engines.

test.describe(
	'enroll, browse devices, software search, live disconnect, and archive against a real server',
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

		test('creates/revokes/uses enrollment tokens, searches two-tenant software by name and version, shows offline services, live disconnects, protects pending tenant switches, and archives a tenant', async ({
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

				// 2. Create two tenants (Harbour Clinic and Cedar Dental).
				await page.getByLabel('Tenant name').fill('Harbour Clinic');
				await page.getByRole('button', { name: 'Create tenant' }).click();
				await expect(page.getByText('Tenant "Harbour Clinic" created.')).toBeVisible();

				await page.getByLabel('Tenant name').fill('Cedar Dental');
				await page.getByRole('button', { name: 'Create tenant' }).click();
				await expect(page.getByText('Tenant "Cedar Dental" created.')).toBeVisible();

				// Capture both tenant IDs from the tenant switcher.
				const tenantOptions = await page.getByLabel('Active tenant').evaluate((element) =>
					Array.from((element as HTMLSelectElement).options).map((opt) => ({
						id: opt.value,
						label: opt.textContent?.trim() ?? ''
					}))
				);
				const harbourId = tenantOptions.find((o) => o.label.includes('Harbour Clinic'))?.id ?? '';
				const cedarId = tenantOptions.find((o) => o.label.includes('Cedar Dental'))?.id ?? '';
				expect(harbourId).not.toBe('');
				expect(cedarId).not.toBe('');

				const nav = page.getByRole('navigation', { name: 'Console' });

				// 3. In Cedar Dental: create site, issue token, enroll Agent B1 with Contoso PDF Reader 1.0.0.
				await nav.getByRole('link', { name: 'Sites & tokens' }).click();
				await expect(
					page.getByRole('heading', { name: 'Sites & enrollment tokens' })
				).toBeVisible();

				await page.getByLabel('New site name').fill('Cedar Main');
				await page.getByRole('button', { name: 'Create site' }).click();
				await expect(page.getByText('Site "Cedar Main" created.')).toBeVisible();

				await page.getByLabel('Max uses').fill('2');
				await page.getByRole('button', { name: 'Create enrollment token' }).click();
				const cedarToken =
					(await page.getByTestId('issued-enrollment-token').textContent())?.trim() ?? '';
				expect(cedarToken).toMatch(/^ownrmm-enroll-v1\.[A-Za-z0-9_-]{43}$/);

				const agentB1 = new SimulatedAgent(activeStack, { hostname: 'CEDAR-FRONT-01' });
				agents.push(agentB1);
				const enrollB1 = await agentB1.enroll(cedarToken);
				expect(enrollB1.status).toBe(200);
				await agentB1.connect();
				await agentB1.sendInventory('software', 1, {
					packages: {
						status: 'ok',
						value: [
							{
								arch: 'x86_64',
								name: 'Contoso PDF Reader',
								publisher: 'Contoso Synthetic',
								scope: 'machine',
								source: 'msi',
								version: '1.0.0'
							}
						]
					},
					unloaded_profiles: { failed_count: 0, scanned_count: 0, status: 'ok' }
				});

				// 4. Switch to Harbour Clinic: create two sites, create & revoke one token, then create a
				//    multi-use token for 3 lab devices (v1.0.0 + services, v2.0.0, and awaiting first inventory).
				await page.getByLabel('Active tenant').selectOption(harbourId);
				// Previous tenant's one-time secret box must clear immediately on tenant switch.
				await expect(page.getByTestId('issued-enrollment-token')).toHaveCount(0);

				await page.getByLabel('New site name').fill('Harbour North');
				await page.getByRole('button', { name: 'Create site' }).click();
				await expect(page.getByText('Site "Harbour North" created.')).toBeVisible();

				await page.getByLabel('New site name').fill('Harbour South');
				await page.getByRole('button', { name: 'Create site' }).click();
				await expect(page.getByText('Site "Harbour South" created.')).toBeVisible();

				// Create a token and revoke it in the UI -> server must refuse enrollment with 403.
				await page.getByLabel('Site', { exact: true }).selectOption({ label: 'Harbour North' });
				await page.getByLabel('Max uses').fill('1');
				await page.getByRole('button', { name: 'Create enrollment token' }).click();
				const revokedToken =
					(await page.getByTestId('issued-enrollment-token').textContent())?.trim() ?? '';
				expect(revokedToken).toMatch(/^ownrmm-enroll-v1\.[A-Za-z0-9_-]{43}$/);

				await page.getByRole('button', { name: 'Revoke' }).first().click();
				await expect(page.getByText(/Enrollment token .* revoked\./)).toBeVisible();

				const refusedAgent = new SimulatedAgent(activeStack, { hostname: 'REVOKED-TRY-01' });
				const refusedResult = await refusedAgent.enroll(revokedToken);
				expect(refusedResult.status).toBe(403);

				// Issue an active token for Harbour North (max uses = 3) and enroll 3 lab devices.
				await page.getByLabel('Site', { exact: true }).selectOption({ label: 'Harbour North' });
				await page.getByLabel('Max uses').fill('3');
				await page.getByRole('button', { name: 'Create enrollment token' }).click();
				const harbourToken =
					(await page.getByTestId('issued-enrollment-token').textContent())?.trim() ?? '';
				expect(harbourToken).toMatch(/^ownrmm-enroll-v1\.[A-Za-z0-9_-]{43}$/);

				// Device A1: Contoso PDF Reader 1.0.0 + Spooler & WinDefend services.
				const agentA1 = new SimulatedAgent(activeStack, { hostname: 'HARBOUR-DESK-01' });
				agents.push(agentA1);
				expect((await agentA1.enroll(harbourToken)).status).toBe(200);
				await agentA1.connect();
				await agentA1.sendInventory('software', 1, {
					packages: {
						status: 'ok',
						value: [
							{
								arch: 'x86_64',
								name: 'Contoso PDF Reader',
								publisher: 'Contoso Synthetic',
								scope: 'machine',
								source: 'msi',
								version: '1.0.0'
							}
						]
					},
					unloaded_profiles: { failed_count: 0, scanned_count: 0, status: 'ok' }
				});
				await agentA1.sendInventory('services', 1, {
					services: {
						status: 'ok',
						value: [
							{
								account: 'LocalSystem',
								display_name: 'Print Spooler',
								executable_path: 'C:\\Windows\\System32\\spoolsv.exe',
								name: 'Spooler',
								start_type: 'manual',
								state: 'stopped'
							},
							{
								account: 'LocalSystem',
								display_name: 'Microsoft Defender Antivirus Service',
								executable_path: 'C:\\ProgramData\\Microsoft\\Windows Defender\\MsMpEng.exe',
								name: 'WinDefend',
								start_type: 'auto',
								state: 'running'
							}
						]
					}
				});

				// Device A2: Contoso PDF Reader 2.0.0 (second version in same tenant).
				const agentA2 = new SimulatedAgent(activeStack, { hostname: 'HARBOUR-DESK-02' });
				agents.push(agentA2);
				expect((await agentA2.enroll(harbourToken)).status).toBe(200);
				await agentA2.connect();
				await agentA2.sendInventory('software', 1, {
					packages: {
						status: 'ok',
						value: [
							{
								arch: 'x86_64',
								name: 'Contoso PDF Reader',
								publisher: 'Contoso Synthetic',
								scope: 'machine',
								source: 'msi',
								version: '2.0.0'
							}
						]
					},
					unloaded_profiles: { failed_count: 0, scanned_count: 0, status: 'ok' }
				});

				// Device A3: Enrolled, still awaiting its first inventory (no inventory frames sent).
				const agentA3 = new SimulatedAgent(activeStack, { hostname: 'HARBOUR-NEW-03' });
				agents.push(agentA3);
				expect((await agentA3.enroll(harbourToken)).status).toBe(200);

				// Refresh token table and verify uses updated to 3 / 3 (Exhausted).
				await page.getByRole('button', { name: 'Refresh tokens' }).click();
				await expect(page.locator('tbody', { hasText: '3 / 3' }).first()).toBeVisible();

				// 5. Search Harbour Clinic's software by name, then by name + version.
				await nav.getByRole('link', { name: 'Software' }).click();
				await expect(page.getByRole('heading', { name: 'Software inventory' })).toBeVisible();

				await page.getByLabel('Software name').fill('Contoso PDF Reader');
				await page.getByRole('button', { name: 'Search software' }).click();
				await expect(page.getByText('2 matching installation(s)')).toBeVisible();
				await expect(page.locator('tbody')).toContainText('HARBOUR-DESK-01');
				await expect(page.locator('tbody')).toContainText('HARBOUR-DESK-02');
				await expect(page.locator('tbody')).toContainText('Harbour North');
				// Tenant B's identical product name must NEVER appear in Tenant A's search.
				await expect(page.locator('tbody')).not.toContainText('CEDAR-FRONT-01');
				// Device A3 awaiting its first inventory has no software rows.
				await expect(page.locator('tbody')).not.toContainText('HARBOUR-NEW-03');

				// Narrow by installed version 2.0.0 -> only HARBOUR-DESK-02 matches.
				await page.getByLabel('Installed version').fill('2.0.0');
				await page.getByRole('button', { name: 'Search software' }).click();
				await expect(page.getByText('1 matching installation(s)')).toBeVisible();
				await expect(page.locator('tbody')).toContainText('HARBOUR-DESK-02');
				await expect(page.locator('tbody')).not.toContainText('HARBOUR-DESK-01');

				// 6. Browse /devices: check live Online status, disconnect A1, verify live flip to Offline!
				await nav.getByRole('link', { name: 'Devices' }).click();
				await expect(page.getByRole('heading', { name: 'Devices', exact: true })).toBeVisible();

				const rowA1 = page.locator('tbody tr', { hasText: 'HARBOUR-DESK-01' });
				await expect(rowA1.getByText('Online', { exact: true })).toBeVisible({ timeout: 10_000 });

				// Disconnect agent A1 while console stays open -> PresenceTracker flushes disconnect (1s)
				// and live poll updates the table without any page reload.
				await agentA1.disconnect();
				await expect(rowA1.getByText('Offline', { exact: true })).toBeVisible({ timeout: 12_000 });

				// 7. Open offline device A1 -> verify services last observed while offline.
				await rowA1.getByRole('link', { name: 'HARBOUR-DESK-01' }).click();
				await expect(page.getByRole('heading', { name: 'HARBOUR-DESK-01' })).toBeVisible();
				await expect(page.getByText('This device is currently offline.')).toBeVisible();
				await expect(page.getByText('Print Spooler')).toBeVisible();
				await expect(page.getByText('Microsoft Defender Antivirus Service')).toBeVisible();

				// 8. Check device A3 (still awaiting its first inventory).
				await page.getByRole('link', { name: 'Back to devices' }).click();
				const rowA3 = page.locator('tbody tr', { hasText: 'HARBOUR-NEW-03' });
				await rowA3.getByRole('link', { name: 'HARBOUR-NEW-03' }).click();
				await expect(
					page.getByText('Awaiting first inventory — this device is enrolled')
				).toBeVisible();

				// 9. Switch tenants while a real /devices response is delayed -> ZERO rows from Harbour
				//    appear in Cedar's view.
				await page.getByRole('link', { name: 'Back to devices' }).click();
				await expect(page.getByText('HARBOUR-DESK-02')).toBeVisible();

				let releaseHarbour!: () => void;
				let harbourInterceptedResolve!: () => void;
				const harbourIntercepted = new Promise<void>((resolve) => {
					harbourInterceptedResolve = resolve;
				});
				let interceptNextHarbour = true;
				await page.route(`**/api/v1/tenants/${harbourId}/devices**`, async (route) => {
					if (!interceptNextHarbour) {
						await route.continue();
						return;
					}
					interceptNextHarbour = false;
					harbourInterceptedResolve();
					await new Promise<void>((done) => {
						releaseHarbour = done;
					});
					try {
						await route.continue();
					} catch {
						// Aborted on tenant switch.
					}
				});

				await page.getByRole('button', { name: 'Refresh' }).click();
				await harbourIntercepted;
				await page.getByLabel('Active tenant').selectOption(cedarId);
				releaseHarbour();

				await expect(page.getByText('CEDAR-FRONT-01')).toBeVisible();
				await expect(page.getByText('HARBOUR-DESK-01')).toHaveCount(0);
				await expect(page.getByText('HARBOUR-DESK-02')).toHaveCount(0);
				await page.unrouteAll({ behavior: 'ignoreErrors' });

				// 10. Archive Cedar Dental from Overview -> live agent B1 receives WebSocket close 4403!
				const b1ClosePromise = agentB1.waitForClose(15_000);
				await nav.getByRole('link', { name: 'Overview', exact: true }).click();
				await expect(page.getByRole('heading', { name: 'Tenant: Cedar Dental' })).toBeVisible();

				await page.getByRole('button', { name: 'Archive tenant' }).click();
				await page.getByRole('button', { name: 'Confirm archive' }).click();
				await expect(
					page.getByText(
						'Tenant "Cedar Dental" archived (revoked 1 token(s), 1 device(s), 0 job(s)).'
					)
				).toBeVisible();
				await expect(page.getByText('This tenant is archived and read-only.')).toBeVisible();

				// Real server closed Agent B1's WebSocket with 4403 immediately on archive!
				expect(await b1ClosePromise).toBe(4403);

				expect(seen.errors).toEqual([]);
				expect(seen.foreign(activeStack.origin)).toEqual([]);
			} finally {
				await Promise.allSettled(agents.map((a) => a.disconnect()));
			}
		});
	}
);
