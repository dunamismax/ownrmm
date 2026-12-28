import { expect, test } from '@playwright/test';
import type { DeviceEffectivePolicy, PolicyPreviewResponse } from '../src/lib/api/types.ts';
import {
	flattenCompiledDefenderSettings,
	parseCompiledDefenderDocument
} from '../src/lib/console/policy.ts';
import { SimulatedAgent } from './lib/sim-agent.ts';
import {
	NO_STACK,
	SERVER_TAG,
	STACK,
	startIsolatedStack,
	type IsolatedStack
} from './lib/stack.ts';
import { settleBeforeNavigating } from './lib/watch.ts';

// Full end-to-end P2.5b verification against a real ownrmm-server, PostgreSQL 18 database, and a
// real Ed25519/WebSocket simulated lab agent. Proves:
// 1. Policy editing across every cascade level (global, tenant, site, ring, tag, device).
// 2. Preview matches the committed effective policy & provenance for EVERY setting (SHA-256,
//    value, provenance level/target/version, active locks, and refused overrides).
// 3. Empty-scope preview evaluates baseline weakening (DF-64 / MT-63 / MT-96).
// 4. Concurrent edit conflict (409) disables save and requires a fresh preview before committing.

test.describe(
	'policy authoring, cascade provenance, empty-scope preview, and conflict recovery against a real server',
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

		test('edits policy at every cascade level, proves preview matches committed provenance for every setting, evaluates empty scope, and requires a fresh preview on 409 conflict', async ({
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

				// 2. Create unsigned-mode tenant (MT-277: new tenants default to signed-script mode;
				// signed policy weakening is exercised in protection-server.e2e.ts), site, enrollment token,
				// and enroll a simulated Windows device.
				await page.getByLabel('Tenant name').fill('Policy Cascade Lab');
				await page.getByRole('checkbox', { name: 'Create without signed-script mode' }).check();
				await page.getByRole('button', { name: 'Create tenant' }).click();
				await expect(page.getByText('Tenant "Policy Cascade Lab" created.')).toBeVisible();

				const tenantId = await page.getByLabel('Active tenant').inputValue();
				expect(tenantId).not.toBe('');

				const nav = page.getByRole('navigation', { name: 'Console' });
				await nav.getByRole('link', { name: 'Sites & tokens' }).click();
				await page.getByLabel('New site name').fill('Main Office');
				await page.getByRole('button', { name: 'Create site' }).click();
				await expect(page.getByText('Site "Main Office" created.')).toBeVisible();

				await page.getByLabel('Max uses').fill('1');
				await page.getByRole('button', { name: 'Create enrollment token' }).click();
				const enrollToken =
					(await page.getByTestId('issued-enrollment-token').textContent())?.trim() ?? '';
				expect(enrollToken).toMatch(/^ownrmm-enroll-v1\./);

				const agent = new SimulatedAgent(activeStack, { hostname: 'POLICY-WIN11-01' });
				agents.push(agent);
				const enrolled = await agent.enroll(enrollToken);
				expect(enrolled.status).toBe(200);
				const deviceId = agent.deviceId;
				expect(deviceId).toBeTruthy();

				// 3. Global default policy (super_admin): set network_protection = block (locked).
				await nav.getByRole('link', { name: 'Policies' }).click();
				await expect(
					page.getByRole('heading', { level: 1, name: 'Defender policies' })
				).toBeVisible();

				await page.getByRole('tab', { name: 'Global default' }).click();
				await expect(
					page.getByRole('heading', { name: 'Global default Defender policy' })
				).toBeVisible();
				await page.locator('#global-policy-network_protection').selectOption('block');
				await page.locator('#global-policy-network_protection-lock').check();
				await page.getByRole('button', { name: 'Preview global changes' }).click();
				await expect(page.getByTestId('global-policy-preview-no-weaken-notice')).toBeVisible();
				await page.getByRole('button', { name: 'Confirm & save global policy' }).click();
				await expect(page.getByText(/Saved global Defender policy \(v1/)).toBeVisible();

				// 4. Create tags: LabTag (priority 10) and EmptyTag (priority 20).
				await page.getByRole('tab', { name: 'Tags' }).click();
				await page.getByLabel('Tag name').fill('LabTag');
				await page.getByRole('spinbutton', { name: 'Cascade priority' }).fill('10');
				await page.getByRole('button', { name: 'Create tag' }).click();
				await expect(page.getByText('Tag "LabTag" (priority 10) created.')).toBeVisible();

				await page.getByLabel('Tag name').fill('EmptyTag');
				await page.getByRole('spinbutton', { name: 'Cascade priority' }).fill('20');
				await page.getByRole('button', { name: 'Create tag' }).click();
				await expect(page.getByText('Tag "EmptyTag" (priority 20) created.')).toBeVisible();

				// 5. Place device in ring=canary with tag=LabTag via the Device detail Policy tab.
				await page.goto(`${activeStack.origin}/devices/${tenantId}/${deviceId}?tab=policy`, {
					waitUntil: 'networkidle'
				});
				await expect(
					page.getByRole('heading', { name: 'Defender policy & placement' })
				).toBeVisible();
				await page.locator('#device-placement-ring').selectOption('canary');
				await page.getByLabel('LabTag (priority 10)').check();
				await page.getByRole('button', { name: 'Preview placement change' }).click();
				await expect(page.getByTestId('device-placement-preview-panel')).toBeVisible();
				await page.getByRole('button', { name: 'Confirm placement' }).click();
				await expect(page.getByText(/Device placement saved\./)).toBeVisible();

				// 6. Return to /policies and create policies for Tenant, Site, Ring, Tag, Device, and EmptyTag.
				await nav.getByRole('link', { name: 'Policies' }).click();

				const createPolicy = async (name: string, configure: () => Promise<void>) => {
					await page.getByRole('button', { name: 'New policy' }).click();
					await page.locator('#new-policy-name').fill(name);
					await configure();
					await page.getByRole('button', { name: 'Create policy' }).click();
					await expect(page.getByText(`Policy "${name}" (v1) created.`)).toBeVisible();
				};

				await createPolicy('Tenant Baseline', async () => {
					await page.locator('#create-policy-pua_protection').selectOption('block');
					await page.locator('#create-policy-drift_interval_minutes').fill('20');
				});
				await createPolicy('Site Override', async () => {
					// Will be refused by the Global lock on network_protection!
					await page.locator('#create-policy-network_protection').selectOption('audit');
					await page.locator('#create-policy-signature_max_age_hours').fill('24');
				});
				await createPolicy('Canary Ring Policy', async () => {
					await page.locator('#create-policy-cloud_block_level').selectOption('high_plus');
				});
				await createPolicy('LabTag Policy', async () => {
					await page.locator('#create-policy-sample_submission').selectOption('all');
				});
				await createPolicy('Device Override', async () => {
					await page.locator('#create-policy-remove_unlisted_exclusions').selectOption('on');
				});
				await createPolicy('Observe Draft', async () => {
					await page.locator('#create-policy-enforcement_mode').selectOption('observe');
				});

				// 7. Assign policies at Tenant, Site, Ring, Tag, and EmptyTag levels.
				await page.getByRole('tab', { name: 'Assignments' }).click();

				const assignLevelPolicy = async (
					level: 'tenant' | 'site' | 'ring' | 'tag' | 'device',
					policyLabel: string,
					selectTarget?: () => Promise<void>
				) => {
					await page.locator('#assign-level').selectOption(level);
					if (selectTarget) await selectTarget();
					await page.locator('#assign-policy-select').selectOption({ label: policyLabel });
					await page.getByRole('button', { name: 'Preview assignment' }).click();
					await expect(page.getByTestId('tenant-policy-preview-panel')).toBeVisible();
				};

				// Tenant level
				await assignLevelPolicy('tenant', 'Tenant Baseline (v1)');
				await page.getByRole('button', { name: 'Confirm assignment' }).click();
				await expect(page.getByText(/Assigned policy to Tenant:/)).toBeVisible();

				// Site level (Main Office)
				await assignLevelPolicy('site', 'Site Override (v1)', async () => {
					await page.locator('#assign-site-target').selectOption({ label: 'Main Office' });
				});
				await page.getByRole('button', { name: 'Confirm assignment' }).click();
				await expect(page.getByText(/Assigned policy to Site: Main Office/)).toBeVisible();

				// Ring level (Canary)
				await assignLevelPolicy('ring', 'Canary Ring Policy (v1)', async () => {
					await page.locator('#assign-ring-target').selectOption('canary');
				});
				await page.getByRole('button', { name: 'Confirm assignment' }).click();
				await expect(page.getByText(/Assigned policy to Ring: Canary/)).toBeVisible();

				// Tag level (LabTag)
				await assignLevelPolicy('tag', 'LabTag Policy (v1)', async () => {
					await page.locator('#assign-tag-target').selectOption({ label: 'LabTag (priority 10)' });
				});
				await page.getByRole('button', { name: 'Confirm assignment' }).click();
				await expect(page.getByText(/Assigned policy to Tag: LabTag/)).toBeVisible();

				// 8. Empty-scope preview test (MT-63, DF-64, MT-96):
				//    Assign Observe Draft (`enforcement_mode = observe`) to EmptyTag (0 devices!).
				await assignLevelPolicy('tag', 'Observe Draft (v1)', async () => {
					await page
						.locator('#assign-tag-target')
						.selectOption({ label: 'EmptyTag (priority 20)' });
				});
				await expect(page.getByTestId('tenant-policy-preview-empty-scope')).toBeVisible();
				await expect(page.getByTestId('tenant-policy-preview-affected-count')).toHaveText('0');
				await expect(page.getByTestId('tenant-policy-preview-step-up-notice')).toBeVisible();
				await expect(
					page.getByText(/Enforcement or AV ownership choice changed/i).first()
				).toBeVisible();
				await page.getByRole('button', { name: 'Confirm assignment' }).click();
				await expect(page.getByText(/Assigned policy to Tag: EmptyTag/)).toBeVisible();

				// 9. Device level assignment + EXACT preview-vs-committed verification for EVERY setting!
				const previewResponsePromise = page.waitForResponse(
					(resp) =>
						resp.url().endsWith(`/api/v1/tenants/${tenantId}/policies/preview`) &&
						resp.request().method() === 'POST' &&
						resp.status() === 200
				);
				await assignLevelPolicy('device', 'Device Override (v1)', async () => {
					await page.locator('#assign-device-target').selectOption({ label: 'POLICY-WIN11-01' });
				});
				const previewPayload = (await (
					await previewResponsePromise
				).json()) as PolicyPreviewResponse;
				expect(previewPayload.sample_devices).toHaveLength(1);
				const previewDevice = previewPayload.sample_devices[0];
				expect(previewDevice).toBeDefined();
				if (!previewDevice) throw new Error('missing sample device in preview');

				// Preview UI displays the predicted SHA-256.
				await expect(page.getByTestId('tenant-policy-preview-after-sha256')).toHaveText(
					previewDevice.after_sha256
				);

				// Commit the device-level assignment.
				await page.getByRole('button', { name: 'Confirm assignment' }).click();
				await expect(page.getByText(/Assigned policy to Device: POLICY-WIN11-01/)).toBeVisible();

				// Navigate to Device detail Policy tab and capture the real committed effective policy.
				const effectiveResponsePromise = page.waitForResponse(
					(resp) =>
						resp.url().endsWith(`/api/v1/tenants/${tenantId}/devices/${deviceId}/policy`) &&
						resp.request().method() === 'GET' &&
						resp.status() === 200
				);
				await page.goto(`${activeStack.origin}/devices/${tenantId}/${deviceId}?tab=policy`, {
					waitUntil: 'networkidle'
				});
				const committedPayload = (await (
					await effectiveResponsePromise
				).json()) as DeviceEffectivePolicy;

				// Proof criterion 2: preview matches committed SHA-256 AND every setting + provenance!
				expect(committedPayload.effective_sha256).toBe(previewDevice.after_sha256);
				expect(committedPayload.effective_document).toEqual(previewDevice.after_document);

				const parsedPreview = parseCompiledDefenderDocument(previewDevice.after_document);
				const parsedCommitted = parseCompiledDefenderDocument(committedPayload.effective_document);
				expect(parsedPreview).not.toBeNull();
				expect(parsedCommitted).not.toBeNull();
				if (parsedPreview && parsedCommitted) {
					const previewRows = flattenCompiledDefenderSettings(parsedPreview);
					const committedRows = flattenCompiledDefenderSettings(parsedCommitted);
					expect(committedRows).toEqual(previewRows);
					expect(committedRows.length).toBeGreaterThanOrEqual(41);
				}

				// Verify rendered provenance across all 7 cascade levels in the Device Policy UI!
				await expect(page.getByTestId('device-effective-sha256')).toHaveText(
					previewDevice.after_sha256
				);
				await expect(page.locator('tr[data-setting="realtime_protection"]')).toContainText(
					'Built-in floor (v1)'
				);
				const netRow = page.locator('tr[data-setting="network_protection"]');
				await expect(netRow).toContainText('Block');
				await expect(netRow).toContainText('Global default (v1)');
				await expect(netRow).toContainText('Locked');
				await expect(netRow).toContainText('Refused by lock');
				await expect(netRow).toContainText('Main Office');

				await expect(page.locator('tr[data-setting="pua_protection"]')).toContainText(
					'Tenant Baseline v1'
				);
				await expect(page.locator('tr[data-setting="signature_max_age_hours"]')).toContainText(
					'Site: Main Office'
				);
				await expect(page.locator('tr[data-setting="cloud_block_level"]')).toContainText(
					'Ring: Canary'
				);
				await expect(page.locator('tr[data-setting="sample_submission"]')).toContainText(
					'Tag: LabTag (priority 10)'
				);
				await expect(page.locator('tr[data-setting="remove_unlisted_exclusions"]')).toContainText(
					'Device: POLICY-WIN11-01'
				);

				// 10. Concurrent-edit conflict (409) requiring a fresh preview before saving!
				await nav.getByRole('link', { name: 'Policies' }).click();
				const tenantBaselineRow = page.locator('tbody tr', { hasText: 'Tenant Baseline' });
				await tenantBaselineRow.getByRole('button', { name: /Inspect & edit|Selected/ }).click();
				await expect(page.getByRole('heading', { name: /Tenant Baseline/ })).toBeVisible();

				// Capture policy ID from the heading area (`Policy ID <uuid>`).
				const policyIdText = (
					await page
						.locator('section', { hasText: 'Policy ID' })
						.locator('code')
						.first()
						.textContent()
				)?.trim();
				expect(policyIdText).toMatch(/^[0-9a-f-]{36}$/);

				// Edit drift_interval_minutes from 20 -> 15 and generate Preview #1.
				await page.locator('#edit-policy-drift_interval_minutes').fill('15');
				await page.getByRole('button', { name: 'Preview changes' }).click();
				await expect(page.getByTestId('tenant-policy-preview-panel')).toBeVisible();

				// Perform a real concurrent update on the server while Preview #1 is open.
				const concurrentRes = await page.request.put(
					`${activeStack.origin}/api/v1/tenants/${tenantId}/policies/${policyIdText}`,
					{
						headers: { origin: activeStack.origin },
						data: {
							base_version: 1,
							base_tenant_revision: null,
							base_global_version: null,
							name: 'Tenant Baseline',
							document: {
								pua_protection: { value: 'block' },
								drift_interval_minutes: { value: 18 }
							}
						}
					}
				);
				expect(concurrentRes.status()).toBe(200);

				// Clicking Confirm on the stale preview MUST hit 409 conflict and disable Confirm!
				const confirmSaveBtn = page.getByRole('button', { name: 'Confirm & save policy' });
				await confirmSaveBtn.click();
				await expect(page.getByTestId('tenant-policy-preview-conflict')).toBeVisible();
				await expect(confirmSaveBtn).toBeDisabled();

				// Refresh preview -> pulls latest v2 & tenant_revision -> Confirm succeeds (v3)!
				await page.getByRole('button', { name: 'Refresh preview' }).click();
				await expect(page.getByTestId('tenant-policy-preview-conflict')).toBeHidden();
				await expect(confirmSaveBtn).toBeEnabled();
				await confirmSaveBtn.click();
				await expect(page.getByText(/Saved "Tenant Baseline" \(v3\)/)).toBeVisible();

				expect(pageErrors).toEqual([]);
				// Allow ONLY the single deliberate 409 conflict status log from the stale preview test.
				const unexpectedConsoleErrors = consoleErrors.filter((msg) => !/\b409\b/.test(msg));
				expect(unexpectedConsoleErrors).toEqual([]);
				expect(
					requests.filter((u) => new URL(u).origin !== new URL(activeStack.origin).origin)
				).toEqual([]);
			} finally {
				await Promise.allSettled(agents.map((a) => a.disconnect()));
			}
		});
	}
);
