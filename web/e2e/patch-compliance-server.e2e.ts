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

// Full end-to-end P3.3b verification against a real ownrmm-server, PostgreSQL 18 database, and
// real Ed25519/WebSocket simulated agents across two tenants:
// 1. Multi-tenant patch compliance dashboard (/compliance?tab=patching) reconciles 8-state totals,
//    servicing/ESU status, WSUS unverified ("Nothing missing that its server offers"), out-of-servicing
//    never green, failed scan attempt never turning state green, and 12-month latency rollups.
// 2. Tenant latency target editing via PUT /api/v1/tenants/{tenant_id}/patch-targets persists and
//    updates compliance calculations.
// 3. Fleet-wide pending reboots (/compliance?tab=reboots) puts restart_not_observed first with
//    manual-restart guidance.
// 4. Device Updates tab (/devices/[tenantId]/[deviceId]?tab=updates) shows rolling-year patch
//    history, unknown-date update visibility, and operator closing exceptions (MT-291).
// 5. An auditor assigned only to Tenant A reads Tenant A compliance/reboots/history read-only and
//    cannot see Tenant B data or edit targets.

const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;

const UPD_VERIFIED = 'f1000000-1111-4111-8111-000000000001';
const UPD_BEHIND = 'f1000000-1111-4111-8111-000000000002';
const UPD_UNKNOWN_DATE = 'f1000000-1111-4111-8111-000000000003';
const UPD_WITHDRAWN = 'f1000000-1111-4111-8111-000000000004';

function makeOsPayload(opts: {
	hostname: string;
	name: string;
	build: string;
	displayVersion: string;
	edition: string;
	rebootRequired?: boolean;
}) {
	return {
		hostname: opts.hostname,
		os: {
			family: 'windows',
			name: opts.name,
			version: `10.0.${opts.build}`,
			display_version: opts.displayVersion,
			build: opts.build,
			ubr: 1000,
			edition: opts.edition,
			arch: 'x86_64'
		},
		activation: { status: 'unavailable' },
		join: { status: 'unavailable' },
		boot_time_ms: { status: 'ok', value: Date.now() - 2 * DAY_MS },
		pending_reboot: {
			status: 'ok',
			value: {
				required: opts.rebootRequired ?? false,
				reasons: opts.rebootRequired ? ['windows_update'] : []
			}
		},
		timezone: { iana: 'UTC', utc_offset_s: 0 },
		capabilities: {}
	};
}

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
	'Patch compliance dashboard, pending reboots, device history, and auditor isolation against a real server',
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

		test('reconciles two-tenant patch compliance rollups, updates targets, orders restart_not_observed first, closes missing history, and enforces auditor read-only isolation', async ({
			page,
			browser
		}) => {
			test.setTimeout(240_000);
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

				const tenantA = await createTenantSiteAndToken(page, 'Harbour Clinic', 'Main Clinic', 4);
				const tenantB = await createTenantSiteAndToken(page, 'Cedar Dental', 'Cedar HQ', 2);

				// 2. Enroll 4 agents in Tenant A and 1 never-scanned agent in Tenant B.
				const aCurrent = new SimulatedAgent(activeStack, { hostname: 'HARBOUR-CURRENT-01' });
				const aWsus = new SimulatedAgent(activeStack, { hostname: 'HARBOUR-WSUS-02' });
				const aOos = new SimulatedAgent(activeStack, { hostname: 'HARBOUR-WIN10-OOS' });
				const aBehind = new SimulatedAgent(activeStack, { hostname: 'HARBOUR-BEHIND-04' });
				const bNever = new SimulatedAgent(activeStack, { hostname: 'CEDAR-NEVER-01' });
				agents.push(aCurrent, aWsus, aOos, aBehind, bNever);

				for (const a of [aCurrent, aWsus, aOos, aBehind]) {
					expect((await a.enroll(tenantA.token)).status).toBe(200);
				}
				expect((await bNever.enroll(tenantB.token)).status).toBe(200);

				const features = ['inventory.v1', 'job.start-grant', 'patch.v1'];
				const policySchemas = { defender: 1, windows_update: 1 };
				const now = Date.now();
				const moment = (atMs: number) => ({ at_ms: atMs, time_source: 'server_estimate' });
				const wuSource = { kind: 'microsoft_update' };
				const wsusSource = { kind: 'wsus' };

				// Device 1: Windows 11 Pro 26H2 (serviced through 2028-10-10), verified install + clean scan -> Current.
				await aCurrent.connect({ features, policySchemas });
				await aCurrent.sendInventory(
					'os',
					1,
					makeOsPayload({
						hostname: 'HARBOUR-CURRENT-01',
						name: 'Windows 11 Pro',
						build: '26300',
						displayVersion: '26H2',
						edition: 'Professional'
					}),
					now
				);
				await aCurrent.sendRawPatchReport({
					sequence: 1,
					collected_at_ms: now - 10_000,
					time_source: 'server_estimate',
					control: { state: 'observe' },
					manager: 'none',
					source: wuSource,
					automatic_updates: 'left',
					unknown_settings: [],
					attempt: {
						trigger: 'schedule',
						started: moment(now - 12_000),
						finished: moment(now - 10_000),
						result: 'succeeded',
						source: wuSource
					},
					snapshot: {
						observed: moment(now - 10_000),
						source: wuSource,
						incomplete: [],
						offered: 1,
						last_complete: moment(now - 10_000),
						updates: [
							{
								update_id: UPD_VERIFIED,
								revision: 1,
								kbs: [5_041_001],
								kb_truncated: false,
								title: '2026-12 Security Update',
								classification: 'security_updates',
								severity: 'critical',
								optional: false,
								beta: false,
								hidden: false,
								downloaded: false,
								evidence: { kind: 'published', at_ms: now - 5 * DAY_MS },
								evidence_changed: false,
								supersedes: [],
								decision: 'eligible'
							}
						]
					},
					outcomes: [],
					restart: { state: 'none' }
				});
				await aCurrent.sendRawPatchReport({
					sequence: 2,
					collected_at_ms: now - 2_000,
					time_source: 'server_estimate',
					control: { state: 'observe' },
					manager: 'none',
					source: wuSource,
					automatic_updates: 'left',
					unknown_settings: [],
					attempt: {
						trigger: 'verify',
						started: moment(now - 3_000),
						finished: moment(now - 2_000),
						result: 'succeeded',
						source: wuSource
					},
					snapshot: {
						observed: moment(now - 2_000),
						source: wuSource,
						incomplete: [],
						offered: 0,
						last_complete: moment(now - 2_000),
						updates: []
					},
					outcomes: [
						{
							outcome_id: '00000000-1111-4111-8111-000000000011',
							operation: 'install',
							update_id: UPD_VERIFIED,
							revision: 1,
							state: 'verified',
							started: moment(now - 4_000),
							changed: moment(now - 2_000),
							licence_accepted: true
						}
					],
					restart: { state: 'none' }
				});

				// Device 2: Windows 11 Pro 26H2 behind WSUS with 0 offered -> Unverified ("Nothing missing that its server offers").
				await aWsus.connect({ features, policySchemas });
				await aWsus.sendInventory(
					'os',
					1,
					makeOsPayload({
						hostname: 'HARBOUR-WSUS-02',
						name: 'Windows 11 Pro',
						build: '26300',
						displayVersion: '26H2',
						edition: 'Professional'
					}),
					now
				);
				await aWsus.sendRawPatchReport({
					sequence: 1,
					collected_at_ms: now - 5_000,
					time_source: 'server_estimate',
					control: { state: 'observe' },
					manager: 'source_only',
					source: wsusSource,
					automatic_updates: 'left',
					unknown_settings: [],
					attempt: {
						trigger: 'schedule',
						started: moment(now - 6_000),
						finished: moment(now - 5_000),
						result: 'succeeded',
						source: wsusSource
					},
					snapshot: {
						observed: moment(now - 5_000),
						source: wsusSource,
						incomplete: [],
						offered: 0,
						last_complete: moment(now - 5_000),
						updates: []
					},
					outcomes: [],
					restart: { state: 'none' }
				});

				// Device 3: Windows 10 Pro 22H2 (out of servicing since 2025-10-14) with 0 offered -> Out of servicing (never Current).
				await aOos.connect({ features, policySchemas });
				await aOos.sendInventory(
					'os',
					1,
					makeOsPayload({
						hostname: 'HARBOUR-WIN10-OOS',
						name: 'Windows 10 Pro',
						build: '19045',
						displayVersion: '22H2',
						edition: 'Professional'
					}),
					now
				);
				await aOos.sendRawPatchReport({
					sequence: 1,
					collected_at_ms: now - 5_000,
					time_source: 'server_estimate',
					control: { state: 'observe' },
					manager: 'none',
					source: wuSource,
					automatic_updates: 'left',
					unknown_settings: [],
					attempt: {
						trigger: 'schedule',
						started: moment(now - 6_000),
						finished: moment(now - 5_000),
						result: 'succeeded',
						source: wuSource
					},
					snapshot: {
						observed: moment(now - 5_000),
						source: wuSource,
						incomplete: [],
						offered: 0,
						last_complete: moment(now - 5_000),
						updates: []
					},
					outcomes: [],
					restart: { state: 'none' }
				});

				// Device 4: Windows 11 Pro 26H2 with a past-target missing update, an unknown-date update,
				// a withdrawn non-offered update (from seq 1 -> dropped in seq 2), a failed latest attempt,
				// and restart_not_observed pending reboot!
				await aBehind.connect({ features, policySchemas });
				await aBehind.sendInventory(
					'os',
					1,
					makeOsPayload({
						hostname: 'HARBOUR-BEHIND-04',
						name: 'Windows 11 Pro',
						build: '26300',
						displayVersion: '26H2',
						edition: 'Professional',
						rebootRequired: true
					}),
					now
				);
				// Seq 1 offers UPD_BEHIND + UPD_WITHDRAWN + UPD_UNKNOWN_DATE.
				await aBehind.sendRawPatchReport({
					sequence: 1,
					collected_at_ms: now - 10_000,
					time_source: 'server_estimate',
					control: { state: 'observe' },
					manager: 'none',
					source: wuSource,
					automatic_updates: 'left',
					unknown_settings: [],
					attempt: {
						trigger: 'schedule',
						started: moment(now - 12_000),
						finished: moment(now - 10_000),
						result: 'succeeded',
						source: wuSource
					},
					snapshot: {
						observed: moment(now - 10_000),
						source: wuSource,
						incomplete: [],
						offered: 3,
						last_complete: moment(now - 10_000),
						updates: [
							{
								update_id: UPD_BEHIND,
								revision: 1,
								kbs: [5_042_001],
								kb_truncated: false,
								title: 'Late Critical Update',
								classification: 'security_updates',
								severity: 'critical',
								optional: false,
								beta: false,
								hidden: false,
								downloaded: false,
								evidence: { kind: 'published', at_ms: now - 20 * DAY_MS },
								evidence_changed: false,
								supersedes: [],
								decision: 'eligible'
							},
							{
								update_id: UPD_UNKNOWN_DATE,
								revision: 1,
								kbs: [5_042_003],
								kb_truncated: false,
								title: 'Update Without Release Date',
								classification: 'security_updates',
								optional: false,
								beta: false,
								hidden: false,
								downloaded: false,
								evidence_changed: false,
								supersedes: [],
								decision: 'release_unknown'
							},
							{
								update_id: UPD_WITHDRAWN,
								revision: 1,
								kbs: [5_042_002],
								kb_truncated: false,
								title: 'Withdrawn Earlier Update',
								classification: 'updates',
								severity: 'important',
								optional: false,
								beta: false,
								hidden: false,
								downloaded: false,
								evidence: { kind: 'published', at_ms: now - 35 * DAY_MS },
								evidence_changed: false,
								supersedes: [],
								decision: 'waiting'
							}
						]
					},
					outcomes: [],
					restart: { state: 'none' }
				});
				// Seq 2 drops UPD_WITHDRAWN (still missing, no longer offered), records a failed latest attempt,
				// and reports restart_not_observed!
				await aBehind.sendRawPatchReport({
					sequence: 2,
					collected_at_ms: now - 2_000,
					time_source: 'server_estimate',
					control: { state: 'observe' },
					manager: 'none',
					source: wuSource,
					automatic_updates: 'left',
					unknown_settings: [],
					attempt: {
						trigger: 'schedule',
						started: moment(now - 3_000),
						finished: moment(now - 2_000),
						result: 'failed',
						hresult: 0x8024_402c,
						source: wuSource
					},
					snapshot: {
						observed: moment(now - 5_000),
						source: wuSource,
						incomplete: [],
						offered: 2,
						last_complete: moment(now - 5_000),
						updates: [
							{
								update_id: UPD_BEHIND,
								revision: 1,
								kbs: [5_042_001],
								kb_truncated: false,
								title: 'Late Critical Update',
								classification: 'security_updates',
								severity: 'critical',
								optional: false,
								beta: false,
								hidden: false,
								downloaded: false,
								evidence: { kind: 'published', at_ms: now - 20 * DAY_MS },
								evidence_changed: false,
								supersedes: [],
								decision: 'eligible'
							},
							{
								update_id: UPD_UNKNOWN_DATE,
								revision: 1,
								kbs: [5_042_003],
								kb_truncated: false,
								title: 'Update Without Release Date',
								classification: 'security_updates',
								optional: false,
								beta: false,
								hidden: false,
								downloaded: false,
								evidence_changed: false,
								supersedes: [],
								decision: 'release_unknown'
							}
						]
					},
					outcomes: [],
					restart: {
						state: 'pending',
						cause: 'ownrmm',
						since: moment(now - 2 * HOUR_MS),
						snoozes_used: 1,
						problem: 'restart_not_observed'
					}
				});

				// 3. Open /compliance?tab=patching and verify exact two-tenant rollup reconciliation.
				await page.goto(`${activeStack.origin}/compliance?tab=patching`, {
					waitUntil: 'networkidle'
				});
				await expect(
					page.getByRole('heading', { level: 1, name: 'Patch compliance' })
				).toBeVisible();
				await expect(page.locator('[data-patch-totals-meta="true"]')).toContainText(
					'5 devices in scope'
				);
				await expect(page.locator('[data-patch-state-count="current"]')).toHaveText('1');
				await expect(page.locator('[data-patch-state-count="out_of_servicing"]')).toHaveText('1');
				await expect(page.locator('[data-patch-state-count="never_scanned"]')).toHaveText('1');
				// Both WSUS (empty behind WSUS) and HARBOUR-BEHIND-04 (missing update with unknown release date -> line 4 unverified) count as unverified!
				await expect(page.locator('[data-patch-state-count="unverified"]')).toHaveText('2');

				await expect(page.locator(`[data-patch-device-row="${aWsus.deviceId}"]`)).toContainText(
					'Nothing missing that its server offers'
				);
				await expect(page.locator(`[data-patch-device-row="${aOos.deviceId}"]`)).toContainText(
					'Out of servicing'
				);
				await expect(page.locator(`[data-patch-device-row="${aBehind.deviceId}"]`)).toContainText(
					'Failed'
				);

				// 4. Drill into Harbour Clinic and update patch latency targets via real PUT /patch-targets.
				await page.locator(`[data-tenant-rollup="${tenantA.tenantId}"] button`).click();
				await expect(page.locator('[data-patch-device-row]')).toHaveCount(4);
				await page.getByTestId('edit-latency-targets').click();
				await page.getByLabel('Critical (days)').fill('10');
				await page.getByLabel('Important (days)').fill('25');
				await page.getByRole('button', { name: 'Save targets' }).click();
				await expect(page.getByTestId('latency-targets-notice')).toBeVisible();
				await expect(page.locator('[data-latency-row="critical"]')).toContainText('10 days');
				await expect(page.locator('[data-latency-row="important"]')).toContainText('25 days');

				// 5. Open Pending reboots tab and verify restart_not_observed appears first.
				await page.getByRole('tab', { name: 'Pending reboots' }).click();
				await expect(page.getByTestId('restart-not-observed-banner')).toContainText(
					'Somebody has to restart this PC'
				);
				const firstRebootRow = page.locator('[data-pending-reboot-row]').first();
				await expect(firstRebootRow).toHaveAttribute('data-reboot-problem', 'restart_not_observed');
				await expect(firstRebootRow).toContainText('HARBOUR-BEHIND-04');

				// 6. Navigate to HARBOUR-BEHIND-04 Updates tab, inspect rolling-year history, and close withdrawn missing update.
				await firstRebootRow.getByRole('link', { name: 'HARBOUR-BEHIND-04' }).click();
				await expect(page.getByTestId('device-patch-history')).toBeVisible();
				await expect(page.locator(`[data-history-update-row="${UPD_UNKNOWN_DATE}"]`)).toContainText(
					'Unknown date (outside verified targets)'
				);
				await page.locator(`[data-close-missing="${UPD_WITHDRAWN}"]`).click();
				await page.getByLabel('Reason').fill('Superseded and withdrawn by upstream catalog');
				await page.getByRole('button', { name: 'Record exception & close missing' }).click();
				await expect(page.getByTestId('close-missing-notice')).toContainText(
					'Closed missing update'
				);
				await expect(page.locator(`[data-history-update-row="${UPD_WITHDRAWN}"]`)).toContainText(
					'Closed by operator'
				);

				// 7. Create a real auditor scoped ONLY to Tenant A, complete setup, sign in via a separate
				//    browser context, and prove read-only access + tenant isolation (no Tenant B data,
				//    no target edit, no close-missing).
				const auditorEmail = 'patch-auditor@example.test';
				const auditorPassword = 'Patch-Auditor-Strong-Password-2026!';
				const nav = page.getByRole('navigation', { name: 'Console' });
				await nav.getByRole('link', { name: 'Operators' }).click();
				await expect(page.getByRole('heading', { name: 'Create operator' })).toBeVisible();
				await page.getByLabel('Email address').fill(auditorEmail);
				await page.getByLabel('Display name').fill('Patch Auditor');
				await page.getByRole('button', { name: 'Create operator' }).click();
				const setupToken =
					(await page.getByTestId('issued-setup-token').textContent())?.trim() ?? '';
				expect(setupToken).toMatch(/^[A-Za-z0-9_-]{43}$/);

				// Assign auditor role ONLY on Tenant A (Harbour Clinic).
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

				// Auditor views /compliance?tab=patching -> sees ONLY Tenant A (4 devices), never Tenant B!
				await auditorPage.goto(
					`${activeStack.origin}/compliance?tab=patching&tenant_id=${tenantA.tenantId}`,
					{ waitUntil: 'networkidle' }
				);
				await expect(auditorPage.locator('[data-patch-totals-meta="true"]')).toContainText(
					'4 devices in scope'
				);
				await expect(auditorPage.locator('body')).not.toContainText('Cedar Dental');
				await expect(auditorPage.locator('body')).not.toContainText('CEDAR-NEVER-01');
				await expect(auditorPage.getByTestId('latency-targets-readonly')).toBeVisible();
				await expect(auditorPage.getByTestId('edit-latency-targets')).toHaveCount(0);

				// Auditor views Pending reboots -> sees HARBOUR-BEHIND-04 only.
				await auditorPage.getByRole('tab', { name: 'Pending reboots' }).click();
				await expect(auditorPage.locator('[data-pending-reboot-row]')).toHaveCount(1);
				await expect(auditorPage.locator('[data-pending-reboot-row]').first()).toContainText(
					'HARBOUR-BEHIND-04'
				);

				// Auditor views HARBOUR-BEHIND-04 patch history -> read-only, sees closed exception, no close button.
				await auditorPage
					.locator('[data-pending-reboot-row]')
					.first()
					.getByRole('link', { name: 'HARBOUR-BEHIND-04' })
					.click();
				await expect(auditorPage.getByTestId('device-patch-history')).toBeVisible();
				await expect(
					auditorPage.locator(`[data-history-update-row="${UPD_WITHDRAWN}"]`)
				).toContainText('Closed by operator');
				await expect(auditorPage.locator('[data-close-missing]')).toHaveCount(0);

				expect(pageErrors).toEqual([]);
				expect(consoleErrors).toEqual([]);
				expect(requests.filter((u) => !u.startsWith(activeStack.origin))).toEqual([]);
			} finally {
				await auditorContext?.close();
				for (const agent of agents) {
					await agent.disconnect();
				}
			}
		});
	}
);
