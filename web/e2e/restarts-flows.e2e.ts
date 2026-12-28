import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import type { DeviceInfo, DeviceInventory, Role, SessionInfo } from '../src/lib/api/types.ts';
import { seedSignedMode } from './lib/signed-mode.ts';
import { seedUpdates, type UpdatesMock } from './lib/updates-mock.ts';
import { watch, WCAG_TAGS } from './lib/watch.ts';

// P3.2d3: restarting one PC because an operator asks for it, and the page of such a job, against answers from
// fixtures, in all five browser projects.

const TENANT = '11111111-1111-4111-8111-111111111111';
const SITE = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1';
const DEVICE = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd1';
const NOW_MS = Date.UTC(2026, 11, 20, 12, 0, 0);
const PC = `/devices/${TENANT}/${DEVICE}?tab=updates`;

const DEVICE_INFO: DeviceInfo = {
	id: DEVICE,
	site_id: SITE,
	hostname: 'HARBOUR-DESK-01',
	os_family: 'windows',
	os_version: '10.0.26300',
	arch: 'x86_64',
	agent_version: '0.1.0',
	ring: 'standard',
	connected: true,
	enrolled_ms: NOW_MS,
	last_seen_ms: NOW_MS,
	revoked_ms: null,
	enrollment_token_id: null,
	capabilities: {},
	reported_policy_sha256: null,
	last_protocol_version: 1
};

const INVENTORY: DeviceInventory = {
	device_id: DEVICE,
	site_id: SITE,
	connected: true,
	last_seen_ms: NOW_MS,
	hardware: null,
	os: null,
	network: null,
	software: null,
	services: null,
	accounts: null,
	readiness: null
};

/** An inventory that says no more than what the PC runs. */
function running(name: string): DeviceInventory {
	const about = {
		generation: 1,
		section_sha256: '0'.repeat(64),
		collected_at_ms: NOW_MS,
		time_source: 'estimated' as const,
		received_at_ms: NOW_MS
	};
	const os = {
		family: 'windows' as const,
		name,
		version: '10.0',
		build: '17763',
		edition: 'Standard'
	};
	return {
		...INVENTORY,
		os: {
			...about,
			data: {
				hostname: 'HARBOUR-DESK-01',
				os: { ...os, arch: 'x86_64' },
				activation: { state: 'unknown' },
				join: { state: 'unknown' },
				boot_time_ms: { state: 'unknown' },
				pending_reboot: { state: 'unknown' },
				timezone: { iana: 'UTC', utc_offset_minutes: 0 },
				capabilities: {}
			}
		}
	} as unknown as DeviceInventory;
}

async function mount(
	page: Page,
	role: Role,
	name: string | null = 'Windows 11 Pro'
): Promise<UpdatesMock> {
	const answer = (path: string, body: unknown) =>
		page.route(path, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(body)
			})
		);
	const session: SessionInfo = {
		operator: {
			id: '00000000-0000-4000-8000-000000000001',
			email: `${role}@example.test`,
			display_name: `Synthetic ${role}`,
			is_super_admin: role === 'super_admin'
		},
		tenants: [{ tenant_id: TENANT, name: 'Harbour Clinic', role }],
		expires_ms: Date.now() + 12 * 60 * 60 * 1000,
		step_up_until_ms: null
	};
	const tenant = { id: TENANT, name: 'Harbour Clinic', archived: false, sites: 1, devices: 1 };
	const list = (items: unknown[]) => ({ items, next_cursor: null });
	await page.addInitScript(() => localStorage.setItem('ownrmm.session', '1'));
	await seedSignedMode(page);
	await answer('**/api/v1/session', session);
	await answer('**/api/v1/account/factors', { password: true, totp: true, passkeys: [] });
	await answer('**/api/v1/tenants', list([tenant]));
	await answer(`**/api/v1/tenants/${TENANT}`, tenant);
	await answer(
		`**/api/v1/tenants/${TENANT}/sites`,
		list([{ id: SITE, name: 'Harbour North', created_ms: NOW_MS }])
	);
	await answer(`**/api/v1/tenants/${TENANT}/devices`, list([DEVICE_INFO]));
	await answer(`**/api/v1/tenants/${TENANT}/devices?*`, list([DEVICE_INFO]));
	await answer(`**/api/v1/tenants/${TENANT}/devices/${DEVICE}`, DEVICE_INFO);
	await answer(
		`**/api/v1/tenants/${TENANT}/devices/${DEVICE}/inventory`,
		name === null ? INVENTORY : running(name)
	);
	const mock = await seedUpdates(page, TENANT);
	mock.canRestart = true;
	return mock;
}

async function expectAccessible(page: Page, label: string) {
	const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
	expect(results.violations, label).toEqual([]);
	const state = await page.evaluate(() => ({
		inline: document.querySelectorAll('script:not([src]), style, [style]').length,
		overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth
	}));
	expect(state.inline, `${label}: inline`).toBe(0);
	expect(state.overflow, `${label}: overflow`).toBeLessThanOrEqual(0);
}

const openRestart = (page: Page) => page.getByRole('button', { name: 'Restart this PC…' });
const ask = (page: Page) => page.getByRole('button', { name: 'Ask for the restart' });
const panelOf = (page: Page) => page.getByTestId('restart-panel');

test.describe('P3.2d3 restarting a PC on request', () => {
	test('a technician asks by keyboard, repeats the same request after a lost answer, and follows it', async ({
		page,
		baseURL
	}) => {
		const mock = await mount(page, 'technician');
		const seen = watch(page);
		await page.goto(PC, { waitUntil: 'networkidle' });
		await expect(page.getByTestId('restart-section')).toContainText('4 of 4 requests');
		await openRestart(page).press('Enter');
		const panel = panelOf(page);
		await expect(panel.getByRole('heading', { name: 'Restart HARBOUR-DESK-01' })).toBeFocused();
		await expect(panel).toContainText(
			'standard 30-minute notice if no Windows Update policy applies'
		);
		await expect(panel).toContainText('Choosing this asks for fresh verification.');
		await expect(panel).toContainText('You cannot shorten that');
		await expect(panel).toContainText('restarts soon after somebody has turned it on');
		await expect(panel).toContainText('With nobody signed in it restarts at once');
		await expect(panel).toContainText('remote PowerShell get no notice');
		await expect(panel.getByTestId('restart-server')).toHaveCount(0);
		await expect(panel.getByRole('radio', { name: 'Wait for them' })).toBeChecked();
		// Nothing here offers to skip or to shorten the notice.
		await expect(panel.getByRole('radio')).toHaveCount(2);
		await expect(panel.locator('input:not([type=radio]), select, textarea')).toHaveCount(0);
		expect(mock.restarts).toEqual([]);

		mock.restartAnswer = 'lost';
		await ask(page).press('Enter');
		await expect(panel.getByRole('alert')).toBeFocused();
		await ask(page).press('Enter');
		await expect(page.getByText('The PC is asked to restart.')).toBeFocused();
		await expect(panel).toHaveCount(0);
		expect(mock.restarts.map((one) => one.away_sessions)).toEqual(['wait', 'wait']);
		expect(new Set(mock.restarts.map((one) => one.request_id)).size).toBe(1);

		await page.getByRole('link', { name: 'Open the job of the restart' }).click();
		const described = page.getByTestId('job-state-description');
		await expect(described).toContainText('telling the people who are signed in');
		await expect(page.getByText('Restarts the PC, with notice')).toBeVisible();
		for (const absent of ['Script version', 'Timeout', 'Exit code', 'Script output', 'Updates']) {
			await expect(page.getByText(absent, { exact: true })).toHaveCount(
				absent === 'Updates' ? 1 : 0
			);
		}

		mock.requestedRestart = {
			state: 'noticing',
			until_ms: NOW_MS,
			snoozes_used: 1,
			problem: null,
			signed_in: 2,
			away: 1
		};
		await expect(page.getByTestId('restart-now')).toContainText(
			/on the screen until .*2 people are signed in, 1 of them away. More time was asked for once/,
			{ timeout: 15_000 }
		);

		// The page looks again by itself, and `finished` alone never says that it restarted.
		if (!mock.job?.restart) throw new Error('no job');
		mock.job = {
			...mock.job,
			state: 'finished',
			finished_ms: NOW_MS,
			restart: {
				...mock.job.restart,
				result: 'not_restarted',
				reason: 'out_of_time',
				blocked: 'restart_refused',
				error: 1190
			}
		};
		const badge = page.getByTestId('job-state-badge');
		await expect(badge).toHaveText('Not restarted', { timeout: 15_000 });
		await expect(described).toContainText(/time was over.*Windows refused to restart/);
		await page.getByRole('link', { name: 'Back to jobs' }).click();
		await expect(page.getByRole('cell', { name: 'Restart of the PC' })).toBeVisible();
		await expect(page.getByRole('cell', { name: 'Not restarted' })).toBeVisible();
		expect(seen.errors.filter((error) => !/fail|load|connection/i.test(error))).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('says first who gets no notice where the PC is a server, or nobody knows', async ({
		page
	}) => {
		for (const [name, words] of [
			['Windows Server 2019 Standard', 'This is a server.'],
			[null, 'Nobody knows yet whether this is a server.']
		] as const) {
			await page.unrouteAll({ behavior: 'wait' });
			await mount(page, 'tenant_admin', name);
			await page.goto(PC, { waitUntil: 'networkidle' });
			await openRestart(page).click();
			const warning = panelOf(page).getByTestId('restart-server');
			await expect(warning).toContainText(words);
			await expect(warning).toContainText('get no notice');
			await expect(warning).toContainText('it restarts at once');
			expect(await panelOf(page).locator('h3 + div').getAttribute('data-testid')).toBe(
				'restart-server'
			);
		}
	});

	test('sends another choice as another request, and says when somebody was faster', async ({
		page
	}) => {
		const mock = await mount(page, 'tenant_admin');
		await page.goto(PC, { waitUntil: 'networkidle' });
		await openRestart(page).click();
		mock.restartAnswer = { status: 409, error: 'restart_open' };
		await ask(page).click();
		await expect(panelOf(page).getByRole('alert')).toContainText(
			'asked this PC to restart already'
		);
		await panelOf(page).getByRole('radio', { name: 'Restart after the same time' }).check();
		await ask(page).click();
		await expect(page.getByText('The PC is asked to restart.')).toBeFocused();
		expect(mock.restarts.map((one) => one.away_sessions)).toEqual(['wait', 'after_notice']);
		expect(new Set(mock.restarts.map((one) => one.request_id)).size).toBe(2);
	});

	test('Q-239: after_notice prompts for fresh step-up and replays, while wait needs none', async ({
		page
	}) => {
		const mock = await mount(page, 'technician');
		let stepUpDone = false;
		await page.route('**/api/v1/session/step-up', (route) => {
			stepUpDone = true;
			return route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					operator: {
						id: '00000000-0000-4000-8000-000000000001',
						email: 'technician@example.test',
						display_name: 'Synthetic technician',
						is_super_admin: false
					},
					tenants: [{ tenant_id: TENANT, name: 'Harbour Clinic', role: 'technician' }],
					expires_ms: Date.now() + 12 * 60 * 60 * 1000,
					step_up_until_ms: Date.now() + 5 * 60 * 1000
				})
			});
		});
		await page.route(`**/api/v1/tenants/${TENANT}/devices/${DEVICE}/restart`, (route) => {
			const body = route.request().postDataJSON() as { away_sessions?: string; request_id: string };
			if (body.away_sessions === 'after_notice' && !stepUpDone) {
				return route.fulfill({
					status: 403,
					contentType: 'application/json',
					body: JSON.stringify({
						error: 'step_up_required',
						message: 'Fresh verification required.'
					})
				});
			}
			return route.fallback();
		});

		await page.goto(PC, { waitUntil: 'networkidle' });
		await openRestart(page).click();
		await panelOf(page).getByRole('radio', { name: 'Restart after the same time' }).check();
		await ask(page).click();

		const dialog = page.getByRole('dialog', { name: 'Confirm your identity' });
		await expect(dialog).toBeVisible();
		await expect(dialog).toContainText('restart this PC while signed-in users are away');
		await dialog.getByLabel('Six-digit authenticator code').fill('123456');
		await dialog.getByRole('button', { name: 'Verify code' }).click();

		await expect(page.getByText('The PC is asked to restart.')).toBeFocused();
		expect(stepUpDone).toBe(true);
		expect(mock.restarts.map((one) => one.away_sessions)).toEqual(['after_notice']);
	});

	test('answers who restarted the PC, also to an auditor', async ({ page }) => {
		const mock = await mount(page, 'auditor');
		await page.goto(PC, { waitUntil: 'networkidle' });
		await expect(page.getByTestId('last-restart')).toHaveText('None that its agent knows of');
		mock.lastRestart = {
			kind: 'policy',
			asked_ms: NOW_MS,
			result: 'restarted',
			started_again: true
		};
		await page.getByRole('button', { name: 'Refresh updates' }).click();
		await expect(page.getByTestId('last-restart')).toContainText(
			/by its policy\. The PC has started again since then\. OwnRMM did not ask Windows for that/
		);
	});

	test('says before anybody asks why the PC would refuse', async ({ page }) => {
		const mock = await mount(page, 'super_admin');
		for (const [refusal, left, words] of [
			['too_many', 0, /takes no more.*0 of 4 requests/s],
			['observe', 4, /only observes/],
			['notice_too_long', 4, /more notice than any request can wait for/],
			['no_policy', 4, /No policy for Windows updates/]
		] as const) {
			[mock.restartRefusal, mock.restartsLeft] = [refusal, left];
			await page.goto(PC, { waitUntil: 'networkidle' });
			await expect(openRestart(page)).toBeDisabled();
			await expect(page.getByTestId('restart-section')).toContainText(words);
		}
	});

	test('a technician takes it back, and an auditor and a PC that cannot have no button', async ({
		page
	}) => {
		await mount(page, 'technician');
		await page.goto(PC, { waitUntil: 'networkidle' });
		await openRestart(page).click();
		await ask(page).click();
		await page.getByRole('link', { name: 'Open the job of the restart' }).click();
		await page.getByRole('button', { name: 'Cancel job' }).click();
		await expect(page.getByTestId('job-state-description')).toContainText(
			'Cancellation has been requested'
		);
		await expect(page.getByTestId('job-state-description')).toContainText(
			'reaches the PC before Windows accepts it'
		);

		await page.unrouteAll({ behavior: 'wait' });
		await mount(page, 'auditor');
		await page.goto(PC, { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { name: 'Windows updates' })).toBeVisible();
		await expect(page.getByTestId('restart-section')).toHaveCount(0);

		// Every agent that ships until P3.2d5.
		await page.unrouteAll({ behavior: 'wait' });
		const mock = await mount(page, 'super_admin');
		mock.canRestart = false;
		await page.goto(PC, { waitUntil: 'networkidle' });
		await expect(page.getByTestId('updates-not-yet')).toBeVisible();
		await expect(page.getByTestId('restart-section')).toHaveCount(0);
	});

	test('every state passes WCAG 2.2 AA in both themes', async ({ page, baseURL }) => {
		const mock = await mount(page, 'super_admin', 'Windows Server 2019 Standard');
		const seen = watch(page);
		for (const colorScheme of ['light', 'dark'] as const) {
			mock.job = null;
			await page.emulateMedia({ colorScheme });
			mock.restartRefusal = 'managed_elsewhere';
			await page.goto(PC, { waitUntil: 'networkidle' });
			await expectAccessible(page, `refused, ${colorScheme}`);
			mock.restartRefusal = null;
			await page.goto(PC, { waitUntil: 'networkidle' });
			await openRestart(page).click();
			await expect(page.getByTestId('restart-server')).toBeVisible();
			mock.restartAnswer = { status: 409, error: 'restart_refused' };
			await ask(page).click();
			await expect(panelOf(page).getByRole('alert')).toBeVisible();
			await expectAccessible(page, `the dialog, ${colorScheme}`);
			await ask(page).click();
			await expect(page.getByText('The PC is asked to restart.')).toBeVisible();
			await expectAccessible(page, `asked, ${colorScheme}`);
			await page.getByRole('link', { name: 'Open the job of the restart' }).click();
			await expect(page.getByTestId('job-state-description')).toBeVisible();
			await expectAccessible(page, `the job, ${colorScheme}`);
		}
		expect(seen.errors.filter((error) => !error.includes('409'))).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
});
