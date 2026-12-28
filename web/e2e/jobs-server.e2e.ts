import { createHash } from 'node:crypto';
import { expect, test } from '@playwright/test';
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

// Full end-to-end P1.8d proofs against a real ownrmm-server, PostgreSQL 18 database, real TLS
// console-origin WebSocket proxy (`ownrmm.operator.v1`), and real Ed25519/WebSocket simulated lab
// agents (`job.start-grant`). Exercises every acceptance criterion of P1.8d across all five
// browser engines.

test.describe(
	'script library, live job output streaming, cancellation, lost/refused states, Q-29 and MT-88 against a real server',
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

		test('runs approved library script with live output streaming, reopen persistence, offline queue + cancel, refused + lost (PR-139), Q-29 secret redaction, and MT-88 auditor restriction', async ({
			browser
		}) => {
			test.setTimeout(240_000);
			if (!stack) throw new Error('isolated stack not started');
			const activeStack = stack;
			const agents: SimulatedAgent[] = [];

			const adminCtx = await browser.newContext({ ignoreHTTPSErrors: true });
			const techCtx = await browser.newContext({ ignoreHTTPSErrors: true });
			const auditorCtx = await browser.newContext({ ignoreHTTPSErrors: true });

			try {
				const adminPage = await adminCtx.newPage();
				const adminSeen = watch(adminPage);

				// 1. Sign in as bootstrap super_admin.
				await adminPage.goto(activeStack.origin, { waitUntil: 'networkidle' });
				await adminPage.getByLabel('Email address').fill(activeStack.operator.email);
				await adminPage.getByLabel('Password').fill(activeStack.operator.password);
				await adminPage.getByLabel('Authenticator code').fill(await activeStack.totp.nextCode());
				await adminPage.getByRole('button', { name: 'Sign in with password' }).click();
				await expect(adminPage.getByRole('heading', { name: 'Overview' })).toBeVisible();

				// 2. Create tenant, site, and enrollment token.
				await adminPage.getByLabel('Tenant name').fill('Harbour Jobs Lab');
				await adminPage.getByRole('button', { name: 'Create tenant' }).click();
				await expect(adminPage.getByText('Tenant "Harbour Jobs Lab" created.')).toBeVisible();

				const tenantId = await adminPage.getByLabel('Active tenant').inputValue();
				expect(tenantId).not.toBe('');

				// MT-277: new tenants default to signed-script mode; opt out explicitly to exercise unsigned job flows.
				const optOutResp = await adminPage.request.fetch(
					`${activeStack.origin}/api/v1/tenants/${tenantId}/signed-mode`,
					{
						method: 'PUT',
						headers: { origin: activeStack.origin },
						data: { required: false }
					}
				);
				expect(optOutResp.ok(), `disable signed-mode: ${optOutResp.status()}`).toBe(true);

				const nav = adminPage.getByRole('navigation', { name: 'Console' });
				await nav.getByRole('link', { name: 'Sites & tokens' }).click();
				await adminPage.getByLabel('New site name').fill('Harbour Main');
				await adminPage.getByRole('button', { name: 'Create site' }).click();
				await expect(adminPage.getByText('Site "Harbour Main" created.')).toBeVisible();

				await adminPage.getByLabel('Max uses').fill('2');
				await adminPage.getByRole('button', { name: 'Create enrollment token' }).click();
				const enrollToken =
					(await adminPage.getByTestId('issued-enrollment-token').textContent())?.trim() ?? '';
				expect(enrollToken).toMatch(/^ownrmm-enroll-v1\./);

				// 3. Enroll two simulated lab devices: one online (hostile HTML in hostname!) and one offline.
				const onlineAgent = new SimulatedAgent(activeStack, {
					hostname: 'LAB-ON-<img src=x onerror=window.__xss=1>'
				});
				const offlineAgent = new SimulatedAgent(activeStack, { hostname: 'LAB-OFF-02' });
				agents.push(onlineAgent, offlineAgent);

				expect((await onlineAgent.enroll(enrollToken)).status).toBe(200);
				expect((await offlineAgent.enroll(enrollToken)).status).toBe(200);
				await onlineAgent.connect();

				// 4. Create technician and auditor operators, complete their setups, and assign roles.
				const createAndSetupOperator = async (
					email: string,
					displayName: string,
					password: string,
					role: 'technician' | 'auditor'
				): Promise<TotpSequence> => {
					await nav.getByRole('link', { name: 'Operators' }).click();
					await expect(adminPage.getByRole('heading', { name: 'Create operator' })).toBeVisible();
					await adminPage.getByLabel('Email address').fill(email);
					await adminPage.getByLabel('Display name').fill(displayName);
					await adminPage.getByRole('button', { name: 'Create operator' }).click();
					const setupToken =
						(await adminPage.getByTestId('issued-setup-token').textContent())?.trim() ?? '';
					expect(setupToken).toMatch(/^[A-Za-z0-9_-]{43}$/);

					// Assign tenant role.
					await nav.getByRole('link', { name: 'Overview' }).click();
					await adminPage.getByLabel('Operator email').fill(email);
					await adminPage.getByLabel('Role', { exact: true }).selectOption(role);
					await adminPage.getByRole('button', { name: 'Save role' }).click();
					await expect(adminPage.getByText(new RegExp(`saved for ${email}`))).toBeVisible();

					// Complete password + TOTP setup via /setup in a throwaway page.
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
						expect(secret.length).toBeGreaterThanOrEqual(16);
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

				const techPassword = 'Tech-Strong-Password-2026!';
				const auditorPassword = 'Auditor-Strong-Password-2026!';
				const techTotp = await createAndSetupOperator(
					'tech-jobs@example.test',
					'Lab Technician',
					techPassword,
					'technician'
				);
				const auditorTotp = await createAndSetupOperator(
					'auditor-jobs@example.test',
					'Lab Auditor',
					auditorPassword,
					'auditor'
				);

				// 5. Create a tenant diagnostic script with 1 public + 1 secret parameter and approve v1.
				await nav.getByRole('link', { name: 'Scripts' }).click();
				await expect(adminPage.getByRole('heading', { name: 'Script library' })).toBeVisible();
				await adminPage.getByRole('button', { name: 'New script' }).click();
				await expect(adminPage.getByText(/Security warning \(Q-29\)/)).toBeVisible();

				await adminPage.getByLabel('Script name').fill('WinDefend Diagnostic');
				await adminPage.getByLabel('Description').fill('Read-only service health check');
				await adminPage.getByLabel('Default timeout (seconds)').fill('60');
				await adminPage.getByLabel('Default output cap (bytes)').fill('65536');
				await adminPage.getByLabel('Script body').fill('Get-Service $env:TARGET_SVC');

				// Add public parameter TARGET_SVC.
				await adminPage.getByRole('button', { name: 'Add parameter' }).click();
				await adminPage.getByLabel('Environment variable name').first().fill('TARGET_SVC');
				await adminPage.getByLabel('Max UTF-8 bytes (optional)').first().fill('64');

				// Add secret parameter DIAG_TOKEN.
				await adminPage.getByRole('button', { name: 'Add parameter' }).click();
				await adminPage.getByLabel('Environment variable name').nth(1).fill('DIAG_TOKEN');
				await adminPage
					.getByLabel('Secret (sealed until delivery, audited by name only)')
					.nth(1)
					.check();

				await adminPage.getByRole('button', { name: 'Save script' }).click();
				await expect(adminPage.getByText(/created with version 1/)).toBeVisible();
				await expect(
					adminPage.getByRole('heading', { name: /Version v1 source.*timeout 60s · cap 64\.0 KiB/ })
				).toBeVisible();

				await adminPage.getByRole('button', { name: 'Approve for technicians' }).click();
				await expect(
					adminPage.getByText('Version v1 is now approved for technicians.')
				).toBeVisible();

				// 6. Sign in as technician, verify Q-29 warning, start diagnostic on online agent!
				const techPage = await techCtx.newPage();
				const techSeen = watch(techPage);
				await techPage.goto(activeStack.origin, { waitUntil: 'networkidle' });
				await techPage.getByLabel('Email address').fill('tech-jobs@example.test');
				await techPage.getByLabel('Password').fill(techPassword);
				await techPage.getByLabel('Authenticator code').fill(await techTotp.nextCode());
				await techPage.getByRole('button', { name: 'Sign in with password' }).click();
				await expect(techPage.getByRole('heading', { name: 'Overview' })).toBeVisible();

				const techNav = techPage.getByRole('navigation', { name: 'Console' });
				await techNav.getByRole('link', { name: 'Scripts' }).click();
				await techPage.getByRole('button', { name: 'Inspect & run' }).first().click();

				await expect(techPage.getByTestId('q29-run-warning')).toContainText(
					'Before entering parameters (Q-29)'
				);
				const secretValue = 'NEVER_LEAK_THIS_TOKEN_987654321';
				await techPage.locator('#run-param-TARGET_SVC').fill('WinDefend');
				await techPage.locator('#run-param-DIAG_TOKEN').fill(secretValue);
				await techPage.getByRole('checkbox', { name: /LAB-ON-/ }).check();

				// Start listening for the real job.offer before clicking Run script.
				const offerPromise = onlineAgent.waitForFrame((f) => f.t === 'job.offer');
				await techPage.getByRole('button', { name: 'Run script' }).click();
				await expect(techPage).toHaveURL(new RegExp(`/jobs/${tenantId}/[0-9a-f-]+$`));
				const liveJobUrl = techPage.url();
				const liveJobId = liveJobUrl.split('/').pop() ?? '';

				const offerFrame = await offerPromise;
				expect(offerFrame.job_id).toBe(liveJobId);

				// Wait until the browser's live `ownrmm.operator.v1` stream reaches Live stream!
				await expect(techPage.getByTestId('stream-status')).toHaveText('Live stream');

				// Agent acks -> requests start grant -> starts -> streams live stdout + stderr!
				onlineAgent.sendJobAckAccepted(liveJobId);
				const startReply = await onlineAgent.requestJobStart(liveJobId);
				expect(startReply.granted).toBe(true);
				const startedMs = Date.now();
				onlineAgent.sendJobStatusRunning(liveJobId, startedMs);

				const piece1 = Buffer.from(
					'<img src=x onerror=window.__xss=2>WinDefend: Running\n',
					'utf8'
				);
				const piece2 = Buffer.from('<script>window.__xss=3</script>diagnostic note\n', 'utf8');
				await onlineAgent.sendJobOutput(liveJobId, 'stdout', 0, piece1);
				await expect(techPage.getByTestId('job-output-log')).toContainText(
					'<img src=x onerror=window.__xss=2>WinDefend: Running'
				);

				await onlineAgent.sendJobOutput(liveJobId, 'stderr', piece1.length, piece2);
				await expect(techPage.getByTestId('job-output-log')).toContainText(
					'[stderr] <script>window.__xss=3</script>diagnostic note'
				);

				const combined = Buffer.concat([piece1, piece2]);
				const outputSha = createHash('sha256').update(combined).digest('hex');
				await onlineAgent.sendJobResult(liveJobId, {
					state: 'finished',
					exitCode: 0,
					startedMs,
					finishedMs: Date.now(),
					outputBytes: combined.length,
					outputKeptBytes: combined.length,
					outputSha256: outputSha
				});

				await expect(techPage.getByTestId('job-state-badge')).toHaveText('Finished');
				await expect(techPage.getByTestId('job-output-sha256')).toContainText(outputSha);
				await expect(techPage.getByTestId('job-secret-names')).toContainText('DIAG_TOKEN');
				await expect(techPage.locator('body')).not.toContainText(secretValue);

				// Zero XSS in live page.
				expect(
					await techPage.evaluate(() => ({
						xss: (window as unknown as { __xss?: unknown }).__xss,
						imgs: document.querySelectorAll('img[src="x"]').length
					}))
				).toEqual({ xss: undefined, imgs: 0 });

				// 7. Close the technician's page and reopen in a brand-new tab -> persisted state & output!
				await techPage.waitForLoadState('networkidle');
				await techPage.close();
				const reopenedTechPage = await techCtx.newPage();
				const reopenedSeen = watch(reopenedTechPage);
				await reopenedTechPage.goto(liveJobUrl, { waitUntil: 'networkidle' });
				await expect(reopenedTechPage.getByTestId('job-state-badge')).toHaveText('Finished');
				await expect(reopenedTechPage.getByTestId('job-output-log')).toContainText(
					'WinDefend: Running'
				);
				await expect(reopenedTechPage.getByTestId('job-output-sha256')).toContainText(outputSha);

				// 8. Queue a run on the OFFLINE device, observe Queued, then cancel it cleanly!
				await reopenedTechPage.waitForLoadState('networkidle');
				await reopenedTechPage.goto(`${activeStack.origin}/scripts`, { waitUntil: 'networkidle' });
				await reopenedTechPage.getByRole('button', { name: 'Inspect & run' }).first().click();
				await reopenedTechPage.locator('#run-param-TARGET_SVC').fill('Spooler');
				await reopenedTechPage.locator('#run-param-DIAG_TOKEN').fill('CANCEL_SECRET_123');
				await reopenedTechPage.getByRole('checkbox', { name: /LAB-OFF-02/ }).check();
				await reopenedTechPage.getByRole('button', { name: 'Run script' }).click();
				await expect(reopenedTechPage.getByTestId('job-state-badge')).toHaveText('Queued');
				await reopenedTechPage.getByRole('button', { name: 'Cancel job' }).click();
				await expect(reopenedTechPage.getByText('Job cancelled before starting.')).toBeVisible();
				await expect(reopenedTechPage.getByTestId('job-state-badge')).toHaveText('Cancelled');
				await reopenedTechPage.waitForLoadState('networkidle');

				// 9. Refused job + Lost job (PR-137 / PR-139 journal change).
				await reopenedTechPage.goto(`${activeStack.origin}/scripts`, { waitUntil: 'networkidle' });
				await reopenedTechPage.getByRole('button', { name: 'Inspect & run' }).first().click();
				await reopenedTechPage.locator('#run-param-TARGET_SVC').fill('WinDefend');
				await reopenedTechPage.locator('#run-param-DIAG_TOKEN').fill('REFUSED_SECRET');
				await reopenedTechPage.getByRole('checkbox', { name: /LAB-ON-/ }).check();

				const refusedOfferPromise = onlineAgent.waitForFrame((f) => f.t === 'job.offer');
				await reopenedTechPage.getByRole('button', { name: 'Run script' }).click();
				const refusedOffer = await refusedOfferPromise;
				onlineAgent.sendJobAckRefused(String(refusedOffer.job_id), 'unsupported');
				await expect(reopenedTechPage.getByTestId('job-state-badge')).toHaveText('Refused');
				await expect(reopenedTechPage.getByTestId('job-state-description')).toContainText(
					'unsupported'
				);
				await reopenedTechPage.waitForLoadState('networkidle');

				// Now trigger a lost job via PR-137 journal_id change after acceptance.
				await reopenedTechPage.goto(`${activeStack.origin}/scripts`, { waitUntil: 'networkidle' });
				await reopenedTechPage.getByRole('button', { name: 'Inspect & run' }).first().click();
				await reopenedTechPage.locator('#run-param-TARGET_SVC').fill('WinDefend');
				await reopenedTechPage.locator('#run-param-DIAG_TOKEN').fill('LOST_SECRET');
				await reopenedTechPage.getByRole('checkbox', { name: /LAB-ON-/ }).check();

				const lostOfferPromise = onlineAgent.waitForFrame((f) => f.t === 'job.offer');
				await reopenedTechPage.getByRole('button', { name: 'Run script' }).click();
				const lostOffer = await lostOfferPromise;
				await expect(reopenedTechPage.getByTestId('job-state-badge')).toBeVisible();
				onlineAgent.sendJobAckAccepted(String(lostOffer.job_id));
				await onlineAgent.disconnect();
				const lostRefreshPromise = reopenedTechPage.waitForResponse(
					(res) =>
						res.url().endsWith(`/jobs/${String(lostOffer.job_id)}`) &&
						res.request().method() === 'GET' &&
						res.status() === 200
				);
				// Reconnect with a fresh journal_id -> server ends unresulted offered jobs as `lost` (PR-137, PR-139).
				await onlineAgent.connect();
				await expect(reopenedTechPage.getByTestId('job-state-badge')).toHaveText('Lost');
				await expect(reopenedTechPage.getByTestId('job-state-description')).toContainText('PR-139');
				await lostRefreshPromise;
				await reopenedTechPage.waitForLoadState('networkidle');

				// 10. Sign in as auditor -> verify MT-88 output denial + audit hash & secret names only!
				const auditorPage = await auditorCtx.newPage();
				const auditorSeen = watch(auditorPage);
				await auditorPage.goto(activeStack.origin, { waitUntil: 'networkidle' });
				await auditorPage.getByLabel('Email address').fill('auditor-jobs@example.test');
				await auditorPage.getByLabel('Password').fill(auditorPassword);
				await auditorPage.getByLabel('Authenticator code').fill(await auditorTotp.nextCode());
				await auditorPage.getByRole('button', { name: 'Sign in with password' }).click();
				await expect(auditorPage.getByRole('heading', { name: 'Overview' })).toBeVisible();

				const auditorNav = auditorPage.getByRole('navigation', { name: 'Console' });
				await expect(auditorNav.getByRole('link', { name: 'Scripts' })).toHaveCount(0);

				await auditorPage.goto(liveJobUrl, { waitUntil: 'networkidle' });
				await expect(auditorPage.getByTestId('job-state-badge')).toHaveText('Finished');
				await expect(auditorPage.getByTestId('job-output-sha256')).toContainText(outputSha);
				await expect(auditorPage.getByTestId('output-restricted-notice')).toContainText('MT-88');

				// Prove server enforces MT-88 directly on GET .../output for the auditor session too.
				const directOutputStatus = await auditorCtx.request.get(
					`${activeStack.origin}/api/v1/tenants/${tenantId}/jobs/${liveJobId}/output`
				);
				expect(directOutputStatus.status()).toBe(403);

				// Open /audit as auditor -> see job.result with output_sha256 and secret_env name only!
				await auditorNav.getByRole('link', { name: 'Audit' }).click();
				await expect(
					auditorPage.getByRole('heading', { name: 'Tenant audit entries' })
				).toBeVisible();
				await expect(auditorPage.locator('tbody')).toContainText('job.result');
				await expect(auditorPage.locator('tbody')).toContainText(outputSha);
				await expect(auditorPage.locator('tbody')).toContainText('DIAG_TOKEN');
				await expect(auditorPage.locator('tbody')).not.toContainText(secretValue);

				expect(adminSeen.errors).toEqual([]);
				expect(techSeen.errors).toEqual([]);
				expect(reopenedSeen.errors).toEqual([]);
				expect(auditorSeen.errors).toEqual([]);
			} finally {
				await Promise.all(agents.map((a) => a.disconnect()));
				await adminCtx.close();
				await techCtx.close();
				await auditorCtx.close();
			}
		});
	}
);
