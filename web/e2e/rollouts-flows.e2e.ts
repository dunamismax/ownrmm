import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import type {
	DeviceAgentUpdateResponse,
	DeviceInfo,
	DeviceInventory,
	Role,
	SessionInfo
} from '../src/lib/api/types.ts';
import {
	deviceId,
	HARBOUR,
	HOSTILE_NAME,
	info,
	NOTHING_KNOWN,
	NOW_MS,
	OPERATOR,
	QUAY,
	rolloutId,
	seedRollouts,
	target
} from './lib/rollouts-mock.ts';
import { seedSignedMode } from './lib/signed-mode.ts';
import { watch, WCAG_TAGS } from './lib/watch.ts';

// P4.5d3: the rollouts of the agent's own releases, against answers from fixtures, in all five browser
// projects: by keyboard, in both themes, at phone width, under the console's strict Content-Security-Policy.
// rollouts-server.e2e.ts does it against a real server.

const STEP_UP = { status: 403, error: 'step_up_required' };

function session(role: Role): SessionInfo {
	return {
		operator: {
			id: OPERATOR,
			email: `${role}@example.test`,
			display_name: `Synthetic ${role}`,
			is_super_admin: role === 'super_admin'
		},
		tenants: role === 'super_admin' ? [] : [{ tenant_id: HARBOUR, name: 'Harbour Clinic', role }],
		expires_ms: Date.now() + 12 * 60 * 60 * 1000,
		step_up_until_ms: null
	};
}

async function mount(page: Page, role: Role = 'super_admin') {
	const answer = (path: string, body: unknown) =>
		page.route(path, (route) =>
			route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) })
		);
	await page.addInitScript(() => localStorage.setItem('ownrmm.session', '1'));
	await seedSignedMode(page);
	await answer('**/api/v1/session', session(role));
	await answer('**/api/v1/session/step-up', session(role));
	await answer('**/api/v1/account/factors', { password: true, totp: true, passkeys: [] });
	await answer('**/api/v1/tenants', {
		items: [
			{ id: HARBOUR, name: 'Harbour Clinic', archived: false, sites: 1, devices: 3 },
			{ id: QUAY, name: 'Quay Dental', archived: false, sites: 1, devices: 1 }
		],
		next_cursor: null
	});
}

/** The dialog of a fresh proof, for what was asked. */
async function prove(page: Page, action: string) {
	const dialog = page.getByRole('dialog', { name: 'Confirm your identity' });
	await expect(dialog).toContainText(action);
	await dialog.getByLabel('Six-digit authenticator code').fill('123456');
	await dialog.getByRole('button', { name: 'Verify code' }).click();
	await expect(dialog).toBeHidden();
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

const view = (page: Page) => page.getByTestId('rollout-view');
const lines = (page: Page) => page.getByTestId('rollout-situation');

/** One in the middle of its first ring: a canary went back, one has passed, and one failed. */
const troubled = (reason = 'timeout_connect') => ({
	rollouts: [info(1)],
	targets: [
		target(1, {
			ring: 'canary',
			state: 'rolled_back',
			reason,
			offers: 1,
			hostname: HOSTILE_NAME
		}),
		target(2, {
			ring: 'canary',
			state: 'installed',
			agent_version: '1.4.0',
			has_passed: true,
			is_blocking: false,
			offers: 1
		}),
		target(3, {
			ring: 'canary',
			state: 'failed',
			reason: 'not_allowed',
			offers: 2,
			hostname: null
		}),
		target(4),
		target(5, { ring: 'critical', tenant_id: QUAY, tenant_name: 'Quay Dental' })
	]
});

test.describe('P4.5d3 rolling out the agent', () => {
	test('says plainly that this server can roll nothing out, and offers no way to try', async ({
		page
	}) => {
		await mount(page);
		const mock = await seedRollouts(page, { releases: { can_serve: false, releases: [] } });
		const seen = watch(page);
		await page.goto('/rollouts', { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { level: 1, name: 'Agent rollouts' })).toBeVisible();
		await expect(page.getByTestId('rollouts-cannot-serve')).toContainText(
			'nothing can be rolled out'
		);
		await expect(page.getByTestId('start-rollout-panel')).toHaveCount(0);
		await expect(page.getByText('There has been none.')).toBeVisible();
		await expect(
			page
				.getByRole('navigation', { name: 'Console' })
				.getByRole('link', { name: 'Agent rollouts' })
		).toHaveAttribute('aria-current', 'page');

		// It can, and has nothing.
		mock.releases = { can_serve: true, releases: [] };
		await page.reload({ waitUntil: 'networkidle' });
		await expect(page.getByTestId('rollouts-no-release')).toContainText('ownrmm-cli release add');
		await expect(page.getByTestId('start-rollout-panel')).toHaveCount(0);
		expect(mock.sent).toEqual([]);
		expect(seen.errors).toEqual([]);
	});

	test('starts a rollout by keyboard, after a look at whom it reaches and a fresh proof', async ({
		page
	}) => {
		await mount(page);
		const mock = await seedRollouts(page);
		await page.goto('/rollouts', { waitUntil: 'networkidle' });
		// The highest version is proposed. Nothing can be started before the look.
		await expect(page.getByLabel('Version', { exact: true })).toHaveValue('1.4.0');
		await expect(page.getByRole('button', { name: /^Roll out/ })).toHaveCount(0);

		await page.getByRole('button', { name: 'See which PCs it reaches' }).focus();
		await page.keyboard.press('Enter');
		await expect(page.getByRole('heading', { name: /^What version 1\.4\.0/ })).toBeFocused();
		await expect(page.getByRole('row', { name: /^Standard 42 41 1 0$/ })).toBeVisible();
		await expect(page.getByTestId('start-rollout-passed-over')).toContainText(
			'4 PCs run an agent that cannot update itself. Install the package there by hand.'
		);
		await expect(page.getByLabel('Waiting time in hours')).toHaveValue('24');

		const start = page.getByRole('button', { name: 'Roll out 1.4.0 to 46 PCs' });
		await page.getByLabel('Waiting time in hours').fill('200');
		await start.click();
		await expect(page.getByLabel('Waiting time in hours')).toBeFocused();
		await expect(page.getByText('Enter a whole number from 0 to 168.')).toBeVisible();
		await page.getByLabel('Waiting time in hours').fill('48');
		await start.click();
		await expect(page.getByLabel('Reason')).toBeFocused();
		await expect(page.getByLabel('Reason')).toHaveAttribute('aria-invalid', 'true');
		await page.getByLabel('Reason').fill('Monthly release');

		// Whoever turns the proof down has started nothing, and everything is still filled in.
		mock.refusals = [STEP_UP];
		await start.focus();
		await page.keyboard.press('Enter');
		await page.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click();
		await expect(start).toBeFocused();
		await expect(page.getByLabel('Reason')).toHaveValue('Monthly release');
		expect(mock.rollouts).toEqual([]);

		mock.refusals = [STEP_UP];
		await page.keyboard.press('Enter');
		await prove(page, 'start the rollout');
		await expect(page.getByTestId('rollouts-notice')).toBeFocused();
		await expect(page.getByTestId('rollouts-notice')).toContainText('1.4.0 has started');
		expect(mock.sent.at(-1)).toEqual({
			path: 'start',
			body: { version: '1.4.0', waiting_hours: 48, reason: 'Monthly release' }
		});
		await expect(page.getByTestId('start-rollout-panel')).toHaveCount(0);
		await expect(lines(page)).toContainText('2 PCs hold the ring Standard up');
		await expect(view(page)).toContainText('48 hours after it was installed');
	});

	test('another version needs a look of its own, and one without a canary cannot start', async ({
		page
	}) => {
		await mount(page);
		const mock = await seedRollouts(page);
		await page.goto('/rollouts', { waitUntil: 'networkidle' });
		await page.getByRole('button', { name: 'See which PCs it reaches' }).click();
		await expect(page.getByRole('button', { name: /^Roll out 1\.4\.0/ })).toBeVisible();
		await page.getByLabel('Version', { exact: true }).selectOption('1.3.0');
		await expect(page.getByTestId('start-rollout-preview')).toHaveCount(0);

		mock.preview = {
			rings: [
				{ ring: 'canary', waiting: 0, installed: 0, rolled_back: 1 },
				{ ring: 'standard', waiting: 4, installed: 0, rolled_back: 0 },
				{ ring: 'critical', waiting: 0, installed: 0, rolled_back: 0 }
			],
			passed_over: [],
			has_canary: false,
			begins: null
		};
		await page.getByRole('button', { name: 'See which PCs it reaches' }).click();
		await expect(page.getByTestId('start-rollout-blocked')).toContainText(
			'no PC of the ring Canary can prove this version'
		);
		await expect(page.getByTestId('start-rollout-warning')).toContainText('1 PC went back');
		await expect(page.getByRole('button', { name: /^Roll out/ })).toHaveCount(0);
		expect(mock.sent.map((one) => one.body)).toEqual([{ version: '1.4.0' }, { version: '1.3.0' }]);
	});

	test('says before the button on how many PCs a saved update policy begins to count (UP-44)', async ({
		page
	}) => {
		await mount(page);
		const mock = await seedRollouts(page);
		await page.goto('/rollouts', { waitUntil: 'networkidle' });
		const look = page.getByRole('button', { name: /^(See which PCs it reaches|Look again)$/ });
		await look.click();
		await expect(page.getByRole('button', { name: /^Roll out 1\.4\.0/ })).toBeVisible();
		await expect(page.getByTestId('start-rollout-begins')).toHaveCount(0);

		mock.preview = { ...mock.preview, begins: { install: 12, restart: 7, not_known: 3 } };
		await look.click();
		const begins = page.getByTestId('start-rollout-begins');
		await expect(begins).toContainText('If version 1.4.0 can install updates');
		await expect(begins.getByRole('listitem')).toHaveText([
			/^At most 12 PCs would begin to install/,
			/^At most 7 PCs would begin to restart by policy/,
			/^For 3 PCs nobody can say it now/
		]);
		const places = await Promise.all(
			[begins, page.getByRole('button', { name: /^Roll out 1\.4\.0/ })].map((one) =>
				one.boundingBox()
			)
		);
		expect(places[0]?.y).toBeLessThan(places[1]?.y ?? 0);
		await expectAccessible(page, 'what begins');
	});

	test('shows the rollout that somebody else has started meanwhile', async ({ page }) => {
		await mount(page);
		const mock = await seedRollouts(page, {
			rollouts: [info(9, { version: '1.2.0', state: 'finished' })]
		});
		await page.goto('/rollouts', { waitUntil: 'networkidle' });
		await page.getByRole('button', { name: /^Show the rollout of 1\.2\.0/ }).click();
		await expect(view(page)).toContainText('Version 1.2.0');
		await page.getByRole('button', { name: 'See which PCs it reaches' }).click();
		await page.getByLabel('Reason').fill('Mine');
		mock.refusals = [
			{ status: 409, error: 'rollout_open', message: 'Another rollout is open. End it first.' }
		];
		mock.meanwhile = () => Object.assign(mock, troubled());
		await page.getByRole('button', { name: /^Roll out/ }).click();
		await expect(page.getByRole('alert')).toContainText('Another rollout is open.');
		await expect(view(page)).toContainText('Version 1.4.0');
		await expect(page.getByRole('alert')).toBeFocused();
		await expect(view(page)).toContainText('Version 1.4.0');
		await expect(page.getByTestId('start-rollout-panel')).toHaveCount(0);
	});

	test('says what holds the next ring up, and sets a PC aside after a conflict and a proof', async ({
		page
	}) => {
		await mount(page);
		const mock = await seedRollouts(page, troubled('timeout_ack'));
		await page.goto('/rollouts', { waitUntil: 'networkidle' });
		await expect(lines(page)).toContainText('Stopped. No PC in any ring is offered anything.');
		await expect(lines(page)).toContainText('2 PCs hold the ring Standard up');

		// Only those that hold something up, with the reason in words. A name is text, and never markup.
		const table = page.getByRole('region', { name: 'PCs', exact: true });
		await expect(table.getByRole('row')).toHaveCount(1 + 4);
		const gone = table.getByRole('row').filter({ hasText: HOSTILE_NAME });
		await expect(gone).toContainText('Went back by itself');
		await expect(gone).toContainText('the new program got no answer from the server in time');
		expect(await page.locator('main img, main table b').count()).toBe(0);
		await expect(table).toContainText('did not allow the new program to start');
		await expect(gone.getByRole('link')).toHaveAttribute(
			'href',
			`/devices/${HARBOUR}/${deviceId(1)}`
		);

		await gone.getByRole('checkbox').focus();
		await page.keyboard.press('Space');
		await page.getByRole('button', { name: 'Set aside (1)…' }).focus();
		await page.keyboard.press('Enter');
		await expect(page.getByRole('heading', { name: 'Set 1 PC aside?' })).toBeFocused();
		const form = page.getByRole('form', { name: 'Set aside' });
		await expect(form).toContainText('never offered this version again');
		await expect(form).toContainText('Any stop on the version still applies.');
		await form.getByRole('button', { name: 'Set 1 PC aside' }).click();
		await expect(form.getByLabel('Reason')).toBeFocused();
		expect(mock.sent).toEqual([]);
		await form.getByLabel('Reason').fill('Its network card is broken');

		// It has another state by now, so nothing is done and the new one is shown.
		mock.refusals = [{ status: 409, error: 'conflict' }];
		mock.meanwhile = () => {
			mock.targets = mock.targets.map((pc) =>
				pc.device_id === deviceId(1) ? { ...pc, reason: 'exited' } : pc
			);
		};
		await form.getByRole('button', { name: 'Set 1 PC aside' }).click();
		await expect(page.getByTestId('rollout-problem')).toBeFocused();
		await expect(page.getByTestId('rollout-problem')).toContainText('nothing was done');
		await expect(gone).toContainText('the new program ended by itself');
		await expect(gone.getByRole('checkbox')).not.toBeChecked();

		await gone.getByRole('checkbox').check();
		await page.getByRole('button', { name: 'Set aside (1)…' }).click();
		// What was typed is still there.
		await expect(form.getByLabel('Reason')).toHaveValue('Its network card is broken');
		mock.refusals = [STEP_UP];
		await form.getByRole('button', { name: 'Set 1 PC aside' }).click();
		await prove(page, 'set these PCs aside');
		await expect(page.getByTestId('rollout-notice')).toHaveText('1 PC set aside.');
		await expect(page.getByTestId('rollout-notice')).toBeFocused();
		expect(mock.sent.at(-1)).toEqual({
			path: 'set-aside',
			body: {
				pcs: [
					{
						tenant_id: HARBOUR,
						device_id: deviceId(1),
						state: 'rolled_back',
						state_reason: 'exited'
					}
				],
				reason: 'Its network card is broken'
			}
		});
		await expect(lines(page)).not.toContainText('Stopped');
		await expect(lines(page)).toContainText('1 PC holds the ring Standard up');
		await expect(gone).toHaveCount(0);
		await page.getByLabel('Show', { exact: true }).selectOption('all');
		await expect(gone).toContainText('Its network card is broken');
		await expect(gone.getByRole('checkbox')).toHaveCount(0);
	});

	test('UP-36: a stop without an individual blocker holds a proven ring until the server clears it', async ({
		page
	}) => {
		await mount(page);
		const mock = await seedRollouts(page, {
			rollouts: [info(1)],
			versionStopped: true,
			targets: [
				target(1, { ring: 'canary', state: 'installed', has_passed: true, is_blocking: false })
			]
		});
		await page.goto('/rollouts', { waitUntil: 'networkidle' });
		await expect(lines(page)).toContainText('Stopped. No PC in any ring is offered anything.');
		await expect(lines(page)).toContainText('Earlier versions must wait');
		await expect(lines(page)).not.toContainText('opens it by itself');
		mock.versionStopped = false;
		await view(page).getByRole('button', { name: 'Refresh' }).click();
		await expect(lines(page)).toContainText('The server opens it by itself');
		await expect(lines(page)).not.toContainText('Stopped');
	});

	test('UP-39, UP-40: exhausted and gone PCs set aside do not prove that work remains', async ({
		page
	}) => {
		await mount(page);
		const aside = { is_blocking: false, aside_ms: 1, state: 'failed' as const };
		await seedRollouts(page, {
			rollouts: [info(1)],
			versionStopped: true,
			opened: ['canary', 'standard', 'critical'],
			targets: [
				target(1, { ring: 'canary', state: 'installed', has_passed: true, is_blocking: false }),
				target(2, { ...aside, offers: 3 }),
				target(3, { ...aside, offers: 1, is_gone: true })
			]
		});
		await page.goto('/rollouts', { waitUntil: 'networkidle' });
		await expect(lines(page)).toContainText('Stopped.');
		await expect(lines(page)).toContainText('Every ring is open.');
		await expect(lines(page)).not.toContainText('pending for 2 PCs');
		await expect(lines(page)).toContainText('If an update is still pending');
	});

	test('pauses without a proof, goes on with one, and ends only after a question', async ({
		page
	}) => {
		await mount(page);
		const mock = await seedRollouts(page, troubled());
		await page.goto('/rollouts', { waitUntil: 'networkidle' });
		await expect(page.getByRole('row').filter({ hasText: HOSTILE_NAME })).toContainText(
			'the new program did not reach the server in time'
		);
		await view(page).getByRole('button', { name: 'Pause' }).click();
		await expect(page.getByTestId('rollout-notice')).toContainText('Paused.');
		await expect(lines(page)).toContainText('Paused. Nothing is offered and no ring opens.');
		await expect(view(page).getByText('Paused since')).toBeVisible();

		mock.refusals = [STEP_UP];
		await view(page).getByRole('button', { name: 'Go on' }).click();
		await prove(page, 'go on with the rollout');
		await expect(page.getByTestId('rollout-notice')).toHaveText(
			'The pause ended. Any stop still applies.'
		);
		await expect(view(page).getByText('Running since')).toBeVisible();
		await expect(lines(page)).toContainText('Stopped.');

		await view(page).getByRole('button', { name: 'End…' }).click();
		await expect(page.getByRole('heading', { name: 'End the rollout of 1.4.0?' })).toBeFocused();
		await page.getByRole('button', { name: 'Keep it' }).click();
		await expect(view(page).getByRole('button', { name: 'End…' })).toBeFocused();
		expect(mock.sent.map((one) => one.path)).toEqual(['pause', 'resume', 'resume']);
		await view(page).getByRole('button', { name: 'End…' }).click();
		await page.getByRole('button', { name: 'End the rollout' }).click();
		await expect(page.getByTestId('rollout-notice')).toContainText('Ended.');
		// It stays on the page, with nothing left to press, and another one can be started.
		await expect(lines(page)).toContainText('Ended by a person.');
		for (const name of ['Pause', 'Go on', 'End…', /^Set aside/]) {
			await expect(view(page).getByRole('button', { name })).toHaveCount(0);
		}
		await expect(view(page).getByRole('checkbox')).toHaveCount(0);
		await expect(page.getByTestId('start-rollout-panel')).toBeVisible();
		await expect(page.getByRole('row', { name: /^1\.4\.0 Ended/ })).toBeVisible();
	});

	test('opens earlier rollouts, and reads long lists page by page', async ({ page }) => {
		await mount(page);
		const targets = [1, 2, 3].map((n) => target(n, { ring: 'canary' }));
		await seedRollouts(page, {
			targets,
			pageSize: 2,
			rollouts: [
				info(3, { version: '1.5.0' }),
				info(2, { state: 'finished', changed_ms: NOW_MS }),
				info(1, { version: '1.3.0', state: 'ended', reason: '<b>Too early</b>' })
			]
		});
		await page.goto('/rollouts', { waitUntil: 'networkidle' });
		await expect(view(page)).toContainText('Version 1.5.0');
		const table = page.getByRole('region', { name: 'PCs', exact: true });
		await expect(table.getByRole('row')).toHaveCount(1 + 2);
		await page.getByRole('button', { name: 'Load more PCs' }).click();
		await expect(table.getByRole('row')).toHaveCount(1 + 3);
		await expect(page.getByRole('heading', { name: 'PCs', exact: true })).toBeFocused();

		await page.getByRole('button', { name: 'Load more rollouts' }).click();
		await expect(page.getByRole('cell', { name: '<b>Too early</b>' })).toBeVisible();
		await page.getByRole('button', { name: /^Show the rollout of 1\.3\.0/ }).click();
		await expect(page.getByRole('group', { name: 'One rollout' })).toBeFocused();
		await expect(view(page)).toContainText('Version 1.3.0');
		await expect(view(page).getByRole('button', { name: 'Pause' })).toHaveCount(0);
		await page.getByRole('button', { name: 'Show the open one' }).click();
		await expect(view(page)).toContainText('Version 1.5.0');
	});

	test('leaves nothing to press on a rollout that has finished meanwhile', async ({ page }) => {
		await mount(page);
		const mock = await seedRollouts(page, troubled());
		await page.goto('/rollouts', { waitUntil: 'networkidle' });
		await view(page).getByRole('button', { name: 'End…' }).click();
		mock.refusals = [{ status: 409, error: 'conflict' }];
		mock.meanwhile = () => {
			mock.rollouts = [info(1, { state: 'finished', changed_ms: NOW_MS })];
		};
		await page.getByRole('button', { name: 'End the rollout' }).click();
		await expect(page.getByTestId('rollout-problem')).toBeFocused();
		await expect(lines(page)).toContainText('Finished. Nothing more is offered.');
		await expect(page.getByTestId('rollout-end')).toHaveCount(0);
		await expect(view(page).getByRole('button')).toHaveCount(1);
		await expect(page.getByRole('row', { name: /^1\.4\.0 Finished/ })).toBeVisible();
	});

	test('what was done stays done when the page cannot be read afterwards', async ({ page }) => {
		await mount(page);
		const mock = await seedRollouts(page, troubled());
		await page.goto('/rollouts', { waitUntil: 'networkidle' });
		mock.broken = 503;
		await view(page).getByRole('button', { name: 'Pause' }).click();
		await expect(page.getByTestId('rollout-notice')).toContainText('Paused.');
		await expect(page.getByTestId('rollout-notice')).toBeFocused();
		await expect(page.getByTestId('rollout-problem')).toContainText('did not answer');
		await expect(lines(page)).toContainText('Paused. Nothing is offered');
		await expect(view(page).getByRole('button', { name: 'Go on' })).toBeVisible();

		// The old rows never stand under a new choice.
		await page.getByLabel('Show', { exact: true }).selectOption('refused');
		await expect(page.getByText('Nothing could be read.')).toBeVisible();
		await expect(page.getByRole('region', { name: 'PCs', exact: true })).toHaveCount(0);

		// A refresh keeps the focus, and reads again whether the server can hand out releases.
		mock.broken = null;
		mock.releases = { can_serve: false, releases: [] };
		const refresh = view(page).getByRole('button', { name: 'Refresh' });
		await refresh.focus();
		await page.keyboard.press('Enter');
		await expect(lines(page)).toContainText('This server cannot hand out releases');
		await expect(refresh).toBeFocused();
	});

	test('an older list never undoes what was just done', async ({ page }) => {
		await mount(page);
		await seedRollouts(page, troubled());
		await page.goto('/rollouts', { waitUntil: 'networkidle' });
		// The list of a refresh is read before the end and arrives after it.
		let release = () => {};
		const held = new Promise<void>((done) => (release = done));
		let isFirst = true;
		await page.route('**/api/v1/agent-rollouts', async (route) => {
			if (!isFirst) return route.fallback();
			isFirst = false;
			const body = JSON.stringify({ items: [info(1)], next_cursor: null });
			await held;
			await route.fulfill({ status: 200, contentType: 'application/json', body });
		});
		const asked = page.waitForRequest('**/api/v1/agent-rollouts');
		await view(page).getByRole('button', { name: 'Refresh' }).click();
		await asked;
		await view(page).getByRole('button', { name: 'End…' }).click();
		await page.getByRole('button', { name: 'End the rollout' }).click();
		await expect(page.getByTestId('start-rollout-panel')).toBeVisible();
		release();
		await page.waitForLoadState('networkidle');
		await expect(page.getByRole('row', { name: /^1\.4\.0 Ended/ })).toBeVisible();
		await expect(page.getByTestId('start-rollout-panel')).toBeVisible();
	});

	test('tries again after a page that could not be read, and ends with the session', async ({
		page
	}) => {
		await mount(page);
		const mock = await seedRollouts(page, { ...troubled(), broken: 503 });
		await page.goto('/rollouts', { waitUntil: 'networkidle' });
		await expect(page.getByRole('alert')).toContainText('did not answer');
		await expect(page.getByText('There has been none.')).toHaveCount(0);
		mock.broken = null;
		await page.getByRole('button', { name: 'Try again' }).click();
		await expect(view(page)).toContainText('Version 1.4.0');
		await expect(page.getByRole('heading', { level: 1 })).toBeFocused();

		mock.refusals = [{ status: 401, error: 'unauthenticated' }];
		await view(page).getByRole('button', { name: 'Pause' }).click();
		await expect(page.getByText('Your session has ended. Sign in again.')).toBeVisible();
		await expect(view(page)).toHaveCount(0);
	});

	test('a tenant’s administrator sees no rollouts, and asks the server for none', async ({
		page
	}) => {
		await mount(page, 'tenant_admin');
		await seedRollouts(page, troubled());
		const seen = watch(page);
		await page.goto('/rollouts', { waitUntil: 'networkidle' });
		await expect(page.getByText('Only a super admin rolls out the agent')).toBeVisible();
		await expect(page.getByRole('link', { name: 'Agent rollouts' })).toHaveCount(0);
		await expect(view(page)).toHaveCount(0);
		expect(seen.requests.filter((url) => url.includes('/agent-r'))).toEqual([]);
		expect(seen.errors).toEqual([]);
	});

	const device: DeviceInfo = {
		id: deviceId(1),
		site_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1',
		hostname: 'HARBOUR-01',
		os_family: 'windows',
		os_version: '10.0.26300',
		arch: 'x86_64',
		agent_version: '1.3.0',
		ring: 'canary',
		connected: true,
		enrolled_ms: NOW_MS,
		last_seen_ms: NOW_MS,
		revoked_ms: null,
		enrollment_token_id: null,
		capabilities: {},
		reported_policy_sha256: null,
		last_protocol_version: 1
	};

	const revoked: { at: number | null } = { at: null };

	async function mountDevice(page: Page, role: Role) {
		await mount(page, role);
		const known = { answer: NOTHING_KNOWN as DeviceAgentUpdateResponse };
		const root = `**/api/v1/tenants/${HARBOUR}`;
		const inventory: DeviceInventory = {
			device_id: device.id,
			site_id: device.site_id,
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
		const answers: Array<[string, () => unknown]> = [
			[root, () => ({ id: HARBOUR, name: 'Harbour Clinic', archived: false, role })],
			[`${root}/sites`, () => ({ items: [], next_cursor: null })],
			[`${root}/devices/${device.id}`, () => ({ ...device, revoked_ms: revoked.at })],
			[`${root}/devices/${device.id}/inventory`, () => inventory],
			[`${root}/devices/${device.id}/agent-update`, () => known.answer]
		];
		for (const [path, body] of answers) {
			await page.route(path, (route) =>
				route.fulfill({
					status: 200,
					contentType: 'application/json',
					body: JSON.stringify(body())
				})
			);
		}
		return known;
	}

	const BARRED: DeviceAgentUpdateResponse = {
		agent_version: '1.3.0',
		needs_package: false,
		outcome: {
			state: 'rolled_back',
			version: '1.4.0',
			reason: 'timeout_connect',
			reported_ms: NOW_MS
		},
		barred_version: '1.4.0',
		rollout: {
			version: '1.4.0',
			rollout_state: 'running',
			ring: 'canary',
			state: 'rolled_back',
			reason: 'timeout_connect',
			offers: 1
		}
	};

	test('a PC’s page names a barred version, its reason and its cure, and a package that is due', async ({
		page
	}) => {
		const known = await mountDevice(page, 'technician');
		const panel = page.getByTestId('device-agent-update');
		await page.goto(`/devices/${HARBOUR}/${device.id}`, { waitUntil: 'networkidle' });
		await expect(panel).toContainText('has not said yet whether its agent can update itself');
		await expect(panel).toContainText('None reported');

		known.answer = BARRED;
		await page.reload({ waitUntil: 'networkidle' });
		const barred = page.getByTestId('device-agent-barred');
		await expect(barred).toContainText('never offered version 1.4.0 or a lower one again');
		await expect(barred).toContainText('the new program did not reach the server in time');
		await expect(barred).toContainText('The cure is a release with a higher number.');
		await expect(panel).toContainText('Ring Canary, 1 of 3 offers');
		await expect(panel.getByRole('button')).toHaveCount(0);
		await expect(panel.getByRole('link')).toHaveCount(0);

		// One that is gone is promised nothing.
		revoked.at = NOW_MS;
		known.answer = { ...NOTHING_KNOWN, needs_package: false };
		await page.reload({ waitUntil: 'networkidle' });
		await expect(panel).toContainText('no rollout reaches it');
		await expect(panel).not.toContainText('can update itself');
		revoked.at = null;

		// What the PC says is text.
		known.answer = {
			...BARRED,
			needs_package: true,
			barred_version: null,
			rollout: null,
			outcome: { state: 'failed', version: '1.4.0', reason: '<b>odd</b>', reported_ms: NOW_MS }
		};
		await page.reload({ waitUntil: 'networkidle' });
		await expect(page.getByTestId('device-agent-by-hand')).toContainText(
			'Install the package of a new version there by hand.'
		);
		await expect(panel).toContainText('the PC says “<b>odd</b>”');
		await expect(barred).toHaveCount(0);
	});

	for (const scheme of ['light', 'dark'] as const) {
		test(`every state passes WCAG 2.2 AA at every width, ${scheme}`, async ({ page }) => {
			test.setTimeout(120_000);
			await page.emulateMedia({ colorScheme: scheme });
			const known = await mountDevice(page, 'super_admin');
			known.answer = { ...BARRED, needs_package: true };
			const mock = await seedRollouts(page, { releases: { can_serve: false, releases: [] } });
			const seen = watch(page);
			for (const width of [1280, 320]) {
				const label = (what: string) => `${what} (${scheme}, ${width})`;
				await page.setViewportSize({ width, height: 800 });
				Object.assign(mock, {
					rollouts: [],
					targets: [],
					releases: { can_serve: false, releases: [] }
				});
				await page.goto('/rollouts', { waitUntil: 'networkidle' });
				await expect(page.getByTestId('rollouts-cannot-serve')).toBeVisible();
				await expectAccessible(page, label('nothing to roll out'));

				mock.releases = {
					can_serve: true,
					releases: [
						{
							version: '1.4.0',
							targets: ['aarch64-pc-windows-msvc', 'x86_64-pc-windows-msvc'],
							min_version: '1.2.0'
						}
					]
				};
				await page.reload({ waitUntil: 'networkidle' });
				await page.getByRole('button', { name: 'See which PCs it reaches' }).click();
				await page.getByLabel('Waiting time in hours').fill('');
				await page.getByRole('button', { name: /^Roll out/ }).click();
				await expect(page.getByText('Enter a whole number from 0 to 168.')).toBeVisible();
				await expectAccessible(page, label('starting one'));

				Object.assign(mock, troubled());
				await page.reload({ waitUntil: 'networkidle' });
				await expect(lines(page)).toContainText('Stopped');
				await view(page).getByRole('checkbox').first().check();
				await page.getByRole('button', { name: 'Set aside (1)…' }).click();
				await expect(page.getByRole('heading', { name: 'Set 1 PC aside?' })).toBeVisible();
				await expectAccessible(page, label('setting aside'));
				await view(page).getByRole('button', { name: 'End…' }).click();
				await expectAccessible(page, label('ending'));

				await page.goto(`/devices/${HARBOUR}/${device.id}`, { waitUntil: 'networkidle' });
				await expect(page.getByTestId('device-agent-barred')).toBeVisible();
				await expectAccessible(page, label('a PC'));
			}
			expect(seen.errors).toEqual([]);
		});
	}

	test('reads one rollout in two requests', async ({ page }) => {
		await mount(page);
		await seedRollouts(page, { rollouts: [info(1)], targets: [target(1, { ring: 'canary' })] });
		const seen = watch(page);
		await page.goto('/rollouts', { waitUntil: 'networkidle' });
		await expect(view(page)).toBeVisible();
		expect(seen.requests.filter((url) => url.includes(rolloutId(1)))).toHaveLength(2);
	});
});
