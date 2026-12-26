import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import type { DeviceInfo, DeviceInventory, Role, SessionInfo } from '../src/lib/api/types.ts';
import { seedSignedMode } from './lib/signed-mode.ts';
import {
	HOSTILE_TITLE,
	INSTALL_JOB_ID,
	OLD_UPDATE_ID,
	seedUpdates,
	UPDATE_ID,
	type UpdatesMock
} from './lib/updates-mock.ts';
import { watch, WCAG_TAGS } from './lib/watch.ts';

// P3.2b5: installing updates on one PC by name, and the page of such a job, against answers from
// fixtures, in all five browser projects. updates-server.e2e.ts does it against a real server.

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

async function mount(page: Page, role: Role): Promise<UpdatesMock> {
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
	await answer('**/api/v1/tenants', list([tenant]));
	await answer(`**/api/v1/tenants/${TENANT}`, tenant);
	await answer(
		`**/api/v1/tenants/${TENANT}/sites`,
		list([{ id: SITE, name: 'Harbour North', created_ms: NOW_MS }])
	);
	await answer(`**/api/v1/tenants/${TENANT}/devices`, list([DEVICE_INFO]));
	await answer(`**/api/v1/tenants/${TENANT}/devices?*`, list([DEVICE_INFO]));
	await answer(`**/api/v1/tenants/${TENANT}/devices/${DEVICE}`, DEVICE_INFO);
	await answer(`**/api/v1/tenants/${TENANT}/devices/${DEVICE}/inventory`, INVENTORY);
	const mock = await seedUpdates(page, TENANT);
	mock.canInstall = true;
	mock.refusals = { cumulative: null, older: null };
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

const chooser = (page: Page, title: string) =>
	page.getByRole('checkbox', { name: `Choose ${title}` });
const openInstall = (page: Page) => page.getByRole('button', { name: 'Install chosen now…' });
const install = (page: Page) => page.getByRole('button', { name: 'Install now', exact: true });

test.describe('P3.2b5 installing updates by name', () => {
	test('asks for two updates by keyboard, repeats the same request after a lost answer, and follows the job', async ({
		page,
		baseURL
	}) => {
		const mock = await mount(page, 'technician');
		const seen = watch(page);
		await page.goto(PC, { waitUntil: 'networkidle' });
		await expect(page.getByTestId('updates-on-request')).toContainText('none by itself');
		await expect(page.getByTestId('updates-not-yet')).toHaveCount(0);
		await expect(openInstall(page)).toBeDisabled();
		for (const title of [HOSTILE_TITLE, 'Update for the removal tool']) {
			await chooser(page, title).focus();
			await page.keyboard.press('Space');
			await expect(chooser(page, title)).toBeChecked();
		}
		await openInstall(page).press('Enter');
		const panel = page.getByTestId('install-panel');
		await expect(panel.getByRole('heading', { name: 'Install these 2 updates now' })).toBeFocused();
		await expect(panel).toContainText(HOSTILE_TITLE);
		await expect(panel).toContainText('outside its maintenance window');
		await expect(panel).toContainText('This does not restart the PC');
		expect(await page.locator('main img').count()).toBe(0);
		expect(mock.installs).toEqual([]);

		mock.installAnswer = 'lost';
		await install(page).press('Enter');
		await expect(panel.getByRole('alert')).toBeFocused();
		await install(page).press('Enter');
		await expect(page.getByText('The PC is asked to install.')).toBeFocused();
		await expect(panel).toHaveCount(0);
		const names = [
			{ update_id: UPDATE_ID, revision: 201 },
			{ update_id: OLD_UPDATE_ID, revision: 3 }
		];
		expect(mock.installs.map((one) => one.updates)).toEqual([names, names]);
		expect(new Set(mock.installs.map((one) => one.request_id)).size).toBe(1);
		await expect(openInstall(page)).toBeDisabled();

		await page.getByRole('link', { name: 'Open the job' }).click();
		await expect(page.getByTestId('job-state-description')).toHaveText('The PC is working on it.');
		await expect(page.getByText('Installs Windows updates by name')).toBeVisible();
		for (const absent of ['Script version', 'Timeout', 'Exit code', 'Script output']) {
			await expect(page.getByText(absent, { exact: true })).toHaveCount(0);
		}
		const table = page.getByTestId('job-updates');
		await expect(table.getByRole('row', { name: /<b>approve me<\/b>/ })).toContainText('Waiting');

		// The page looks again by itself. `Finished` alone never says that something is installed.
		if (!mock.job?.updates) throw new Error('no job');
		const [first, second] = mock.job.updates;
		if (!first || !second) throw new Error('two updates');
		mock.job = {
			...mock.job,
			state: 'finished',
			finished_ms: NOW_MS,
			updates: [
				{
					...first,
					outcome_id: '99999999-9999-4999-8999-999999999999',
					outcome: {
						operation: 'install',
						state: 'failed',
						hresult: 0x8024_0022,
						changed_ms: NOW_MS
					}
				},
				{ ...second, reason: 'out_of_time', blocked: 'script_running' }
			]
		};
		await expect(page.getByTestId('job-state-badge')).toHaveText('Finished', { timeout: 15_000 });
		// Green would read as if both were installed.
		await expect(page.getByTestId('job-state-badge')).not.toHaveClass(/badge-ok/);
		await expect(page.getByTestId('job-state-description')).toContainText('stands below');
		await expect(table.getByRole('row', { name: /<b>approve me<\/b>/ })).toContainText(
			/Failed.*0x80240022/s
		);
		await expect(table.getByRole('row', { name: /removal tool/ })).toContainText(
			/Not tried.*Last in the way: a script was running/s
		);

		await page.getByRole('link', { name: 'Back to jobs' }).click();
		await expect(page.getByRole('cell', { name: 'Windows updates (2)' })).toBeVisible();
		// The lost answer is the one above.
		expect(seen.errors.filter((error) => !/fail|load|connection/i.test(error))).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('says why an update cannot be asked for, and what changed when the server refuses', async ({
		page
	}) => {
		const mock = await mount(page, 'tenant_admin');
		mock.refusals = { cumulative: null, older: 'excluded' };
		await page.goto(PC, { waitUntil: 'networkidle' });
		await expect(chooser(page, 'Update for the removal tool')).toHaveCount(0);
		await expect(page.getByText(/^OwnRMM never installs betas, feature updates/)).toBeVisible();
		await chooser(page, HOSTILE_TITLE).check();
		await openInstall(page).click();

		// Somebody holds it meanwhile.
		mock.refusals.cumulative = 'held';
		mock.installAnswer = { status: 409, error: 'install_refused' };
		await install(page).click();
		await expect(page.getByTestId('install-panel').getByRole('alert')).toContainText(
			'nothing was asked of the PC'
		);
		await expect(page.getByRole('cell', { name: /^It is on hold/ })).toBeVisible();
		await page.getByRole('button', { name: 'Close' }).click();
		await expect(page.getByTestId('install-panel')).toHaveCount(0);
		await expect(openInstall(page)).toBeDisabled();
		expect(mock.job).toBeNull();
	});

	test('a technician takes a request back, and an auditor and a PC that cannot have no button', async ({
		page
	}) => {
		await mount(page, 'technician');
		await page.goto(PC, { waitUntil: 'networkidle' });
		await chooser(page, HOSTILE_TITLE).check();
		await openInstall(page).click();
		await install(page).click();
		await page.getByRole('link', { name: 'Open the job' }).click();
		await page.getByRole('button', { name: 'Cancel job' }).click();
		await expect(page.getByTestId('job-state-description')).toContainText(
			'An install that has begun goes on'
		);
		await expect(page).toHaveURL(new RegExp(INSTALL_JOB_ID));

		await page.unrouteAll({ behavior: 'wait' });
		await mount(page, 'auditor');
		await page.goto(PC, { waitUntil: 'networkidle' });
		await expect(page.getByRole('rowheader', { name: /removal tool/ })).toBeVisible();
		await expect(openInstall(page)).toHaveCount(0);
		await expect(page.getByRole('checkbox', { name: /^Choose/ })).toHaveCount(0);

		// Every agent that ships until P3.2d.
		await page.unrouteAll({ behavior: 'wait' });
		const mock = await mount(page, 'super_admin');
		mock.canInstall = false;
		await page.goto(PC, { waitUntil: 'networkidle' });
		await expect(page.getByTestId('updates-not-yet')).toContainText(
			'does not install Windows updates yet'
		);
		await expect(openInstall(page)).toHaveCount(0);
		await expect(page.getByRole('columnheader', { name: 'Install' })).toHaveCount(0);
	});

	test('every state passes WCAG 2.2 AA in both themes', async ({ page, baseURL }) => {
		const mock = await mount(page, 'super_admin');
		const seen = watch(page);
		for (const colorScheme of ['light', 'dark'] as const) {
			mock.job = null;
			mock.refusals = { cumulative: null, older: 'needs_attention' };
			await page.emulateMedia({ colorScheme });
			await page.goto(PC, { waitUntil: 'networkidle' });
			await chooser(page, HOSTILE_TITLE).check();
			await expectAccessible(page, `the list, ${colorScheme}`);
			await openInstall(page).click();
			mock.installAnswer = { status: 409, error: 'install_unsupported' };
			await install(page).click();
			await expect(page.getByTestId('install-panel').getByRole('alert')).toBeVisible();
			await expectAccessible(page, `a refused request, ${colorScheme}`);
			await install(page).click();
			await expect(page.getByRole('link', { name: 'Open the job' })).toBeVisible();
			await expectAccessible(page, `asked, ${colorScheme}`);
			await page.getByRole('link', { name: 'Open the job' }).click();
			await expect(page.getByTestId('job-updates')).toBeVisible();
			await expectAccessible(page, `the job, ${colorScheme}`);
		}
		expect(seen.errors.filter((error) => !error.includes('409'))).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
});

test.describe("P3.2d4 who holds Windows' own updating (WU-169)", () => {
	test('says on the page of a PC who keeps it up to date', async ({ page, baseURL }) => {
		const mock = await mount(page, 'tenant_admin');
		const seen = watch(page);
		for (const [state, reason, words] of [
			['held', null, 'Held by OwnRMM'],
			['ending', 'update_missing', 'Held by OwnRMM until'],
			['overdue', null, 'Windows may restart this PC by itself'],
			['gone', 'limit', 'A new policy or a new connection does not bring it back']
		] as const) {
			mock.hold = { state, reason, at_ms: state === 'held' ? null : NOW_MS };
			await page.goto(PC, { waitUntil: 'networkidle' });
			const hold = page.getByTestId('windows-hold');
			await expect(hold).toHaveAttribute('data-state', state);
			await expect(hold).toContainText(words);
		}
		expect((await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze()).violations).toEqual([]);
		// An agent that says nothing of it.
		mock.hold = null;
		await page.reload({ waitUntil: 'networkidle' });
		await expect(page.getByText('Last report')).toBeVisible();
		await expect(page.getByTestId('windows-hold')).toHaveCount(0);
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
});
