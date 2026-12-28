import { randomUUID } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';
import type {
	AlertSummary,
	CreatedEnrollmentToken,
	CreatedJobs,
	CreatedOperator,
	SiteInfo,
	TenantInfo
} from '../src/lib/api/types.ts';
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

// P1.13 against a real server: every console address that names a tenant opens in that tenant while
// the console has another one selected, and shows an operator without a role there nothing of it.

test.describe('addresses that name a tenant, against a real server', { tag: SERVER_TAG }, () => {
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

	const signIn = async (page: Page, email: string, password: string, code: string) => {
		await page.goto(stack!.origin, { waitUntil: 'networkidle' });
		await page.getByLabel('Email address').fill(email);
		await page.getByLabel('Password').fill(password);
		await page.getByLabel('Authenticator code').fill(code);
		await page.getByRole('button', { name: 'Sign in with password' }).click();
		await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
	};

	/** Asks the server from inside the page, with its session and its origin. */
	const ask = async <T>(page: Page, path: string, body?: unknown): Promise<T> => {
		const answer = await page.evaluate(
			async ([url, sent]) => {
				const response = await fetch(url!, {
					method: sent === null ? 'GET' : 'POST',
					headers: sent === null ? {} : { 'content-type': 'application/json' },
					body: sent
				});
				return { status: response.status, text: await response.text() };
			},
			[`/api/v1${path}`, body === undefined ? null : JSON.stringify(body)] as const
		);
		expect(answer.status, `${path}: ${answer.text}`).toBeLessThan(300);
		return JSON.parse(answer.text) as T;
	};

	test('a device, a job, an alert and the compliance matrix open in their own tenant, and an outsider sees nothing', async ({
		browser
	}) => {
		test.setTimeout(180_000);
		if (!stack) throw new Error('isolated stack not started');
		const { origin, operator, totp } = stack;
		const agents: SimulatedAgent[] = [];
		const adminContext = await browser.newContext({ ignoreHTTPSErrors: true });
		const outsiderContext = await browser.newContext({ ignoreHTTPSErrors: true });

		try {
			const page = await adminContext.newPage();
			const seen = watch(page);
			await signIn(page, operator.email, operator.password, await totp.nextCode());

			// 1. Two tenants. The console selects the first by name when it loads: Aspen, never Willow.
			const aspen = await ask<TenantInfo>(page, '/tenants', { name: 'Aspen Dental' });
			const willow = await ask<TenantInfo>(page, '/tenants', {
				name: 'Willow Clinic',
				signed_script_mode: false
			});
			const site = await ask<SiteInfo>(page, `/tenants/${willow.id}/sites`, {
				name: 'Willow Main'
			});
			const { token } = await ask<CreatedEnrollmentToken>(
				page,
				`/tenants/${willow.id}/enrollment-tokens`,
				{ site_id: site.id, lifetime_s: null, max_uses: 1 }
			);

			// 2. A device in Willow, with a job and with the alert a copied device key raises.
			const primary = new SimulatedAgent(stack, { hostname: 'WILLOW-DESK-01' });
			agents.push(primary);
			expect((await primary.enroll(token)).status).toBe(200);
			const deviceId = primary.deviceId!;
			const { jobs } = await ask<CreatedJobs>(page, `/tenants/${willow.id}/jobs/ad-hoc`, {
				request_id: randomUUID(),
				device_ids: [deviceId],
				interpreter: 'powershell',
				body: 'Get-Date',
				args: [],
				env: {},
				secret_env: [],
				stdin: null,
				timeout_s: 60,
				output_cap_bytes: 65_536,
				expires_in_s: null
			});
			const jobId = jobs[0]!.id;
			await primary.connect();
			const copy = primary.cloneIdentity('WILLOW-DESK-01');
			agents.push(copy);
			await copy.connect();
			expect(await primary.waitForClose(15_000)).toBe(4409);
			let alertId = '';
			await expect(async () => {
				const page1 = await ask<{ alerts: AlertSummary[] }>(page, `/tenants/${willow.id}/alerts`);
				alertId = page1.alerts.find((alert) => alert.kind === 'duplicate_identity')?.id ?? '';
				expect(alertId).not.toBe('');
			}).toPass({ timeout: 15_000 });

			// 3. Every address that names Willow, opened and reloaded with Aspen selected.
			const picker = page.getByLabel('Active tenant');
			const selectAspen = async () => {
				await page.goto(`${origin}/`);
				await expect(picker).toHaveValue(aspen.id);
				await page.waitForLoadState('networkidle');
			};
			const devicePath = `/devices/${willow.id}/${deviceId}`;
			const jobPath = `/jobs/${willow.id}/${jobId}`;
			const detail = page.locator('[data-alert-detail-panel="true"]');
			const addresses: Array<{ path: string; selects: boolean; shows: () => Promise<void> }> = [
				{
					path: devicePath,
					selects: true,
					shows: () =>
						expect(page.getByRole('heading', { level: 1, name: 'WILLOW-DESK-01' })).toBeVisible()
				},
				{
					path: `${devicePath}?tab=policy`,
					selects: true,
					shows: () =>
						expect(page.getByRole('tab', { name: 'Policy' })).toHaveAttribute(
							'aria-selected',
							'true'
						)
				},
				{
					path: jobPath,
					selects: true,
					shows: () => expect(page.getByRole('heading', { level: 1, name: /^Job / })).toBeVisible()
				},
				{
					path: `/alerts?scope=tenant&tenant_id=${willow.id}&alert_id=${alertId}`,
					selects: true,
					shows: async () => {
						await expect(page.locator(`[data-alert-row="${alertId}"]`)).toBeVisible();
						await expect(detail).toContainText('live_pong');
					}
				},
				{
					path: `/alerts?tenant_id=${willow.id}&alert_id=${alertId}`,
					selects: false,
					shows: async () => {
						await expect(page.locator(`[data-alert-row="${alertId}"]`)).toBeVisible();
						await expect(detail).toContainText('live_pong');
					}
				},
				{
					path: `/compliance?tenant_id=${willow.id}`,
					selects: false,
					shows: () => expect(page.locator('table').getByText('WILLOW-DESK-01')).toBeVisible()
				}
			];
			for (const { path, selects, shows } of addresses) {
				await selectAspen();
				for (const step of ['open', 'reload']) {
					await test.step(`${step} ${path.split('?')[0]!.split('/')[1]}`, async () => {
						if (step === 'open') await page.goto(origin + path);
						else await page.reload();
						await shows();
						// The list of tenants has arrived by now, and it moved nothing.
						await page.waitForLoadState('networkidle');
						await shows();
						expect(page.url()).toBe(origin + path);
						// The two views across tenants filter by the address and leave the selection alone.
						await expect(picker).toHaveValue(selects ? willow.id : aspen.id);
					});
				}
			}
			expect(seen.errors).toEqual([]);
			expect(seen.foreign(origin)).toEqual([]);

			// 4. A technician of Aspen alone.
			const outsider = await ask<CreatedOperator>(page, '/operators', {
				email: 'aspen-tech@example.test',
				display_name: 'Aspen Technician',
				is_super_admin: false,
				setup_lifetime_s: null
			});
			await page.goto(`${origin}/`);
			await expect(picker).toHaveValue(aspen.id);
			await page.getByLabel('Operator email').fill('aspen-tech@example.test');
			await page.getByLabel('Role', { exact: true }).selectOption('technician');
			await page.getByRole('button', { name: 'Save role' }).click();
			await expect(page.getByText(/saved for aspen-tech@example\.test/)).toBeVisible();

			const outside = await outsiderContext.newPage();
			const password = `${randomUUID()}-Aa1!`;
			await outside.goto(`${origin}/setup`, { waitUntil: 'networkidle' });
			await outside.getByLabel('Setup token', { exact: true }).fill(outsider.setup_token);
			await outside.getByLabel('New password').fill(password);
			await outside.getByLabel('Confirm password').fill(password);
			await outside.getByRole('button', { name: 'Continue to authenticator setup' }).click();
			const secret = (await outside.getByTestId('setup-totp-secret').textContent()) ?? '';
			const codes = new TotpSequence(secret.replace(/\s+/g, ''));
			await outside.getByLabel('Six-digit confirmation code').fill(await codes.nextCode());
			await outside.getByRole('button', { name: 'Confirm and finish setup' }).click();
			await expect(outside.getByText(/your setup token has been spent/)).toBeVisible();
			await signIn(outside, 'aspen-tech@example.test', password, await codes.nextCode());

			for (const [path, message] of [
				[devicePath, 'Device not found in this tenant.'],
				[jobPath, 'There is nothing here.']
			] as const) {
				await outside.goto(origin + path);
				await expect(outside.getByRole('alert')).toHaveText(message);
				await outside.waitForLoadState('networkidle');
				expect(outside.url()).toBe(origin + path);
				await expect(outside.getByLabel('Active tenant')).toHaveValue(aspen.id);
				await expect(outside.getByLabel('Active tenant').locator('option')).toHaveCount(1);
				await expect(outside.locator('body')).not.toContainText(/willow/i);
			}
		} finally {
			await Promise.allSettled(agents.map((agent) => agent.disconnect()));
			await adminContext.close();
			await outsiderContext.close();
		}
	});
});
