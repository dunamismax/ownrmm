import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import type {
	PolicyPreviewResponse,
	Role,
	SessionInfo,
	UpdateDecisionInfo
} from '../src/lib/api/types.ts';
import { seedSignedMode } from './lib/signed-mode.ts';
import { HOSTILE_TITLE, seedUpdates, UPDATE_ID } from './lib/updates-mock.ts';
import { watch, WCAG_TAGS } from './lib/watch.ts';

// P3.2b4: rings, the policy for Windows updates and decisions about single updates, against answers
// from fixtures, in all five browser projects: by keyboard, in both themes, under the console's strict
// Content-Security-Policy. updates-server.e2e.ts does it against a real server.

const TENANT = '11111111-1111-4111-8111-111111111111';
const OTHER_TENANT = '22222222-2222-4222-8222-222222222222';
const SITE = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1';
const TAG = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1';
const POLICY = 'cccccccc-cccc-4ccc-8ccc-ccccccccccc1';
const DECISION = 'd0d0d0d0-0000-4000-8000-0000000000aa';
const DEVICE = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd1';
const NOW_MS = Date.UTC(2026, 11, 20, 12, 0, 0);

function session(role: Role): SessionInfo {
	return {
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
}

async function mount(page: Page, role: Role, archived = false) {
	const answer = (path: string, body: unknown) =>
		page.route(path, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(body)
			})
		);
	const list = (items: unknown[]) => ({ items, next_cursor: null });
	await page.addInitScript(() => localStorage.setItem('ownrmm.session', '1'));
	await seedSignedMode(page);
	await answer('**/api/v1/session', session(role));
	await answer(
		'**/api/v1/tenants',
		list([
			{ id: TENANT, name: 'Harbour Clinic', archived, sites: 1, devices: 1 },
			{ id: OTHER_TENANT, name: 'Quay Dental', archived: false, sites: 0, devices: 0 }
		])
	);
	await answer(
		`**/api/v1/tenants/${TENANT}/sites`,
		list([{ id: SITE, name: 'Harbour North', created_ms: NOW_MS }])
	);
	await answer(
		`**/api/v1/tenants/${TENANT}/tags**`,
		list([{ id: TAG, name: 'Workstations', priority: 10, created_ms: NOW_MS }])
	);
	await answer(
		`**/api/v1/tenants/${TENANT}/devices**`,
		list([
			{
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
				revoked_ms: null
			}
		])
	);
	return seedUpdates(page, TENANT);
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

test.describe('P3.2b4 deciding about Windows updates', () => {
	test('approves an update by keyboard, with the proposed limit, what it does not reach, a conflict and a fresh preview', async ({
		page,
		baseURL
	}) => {
		const mock = await mount(page, 'tenant_admin');
		const seen = watch(page);
		await page.goto('/updates', { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { level: 1, name: 'Windows updates' })).toBeVisible();
		await expect(page.getByTestId('updates-not-yet')).toContainText(
			'No agent in this tenant installs Windows updates yet'
		);

		// What a PC reports is text, and never markup.
		await expect(page.getByRole('rowheader', { name: '<b>approve me</b>' })).toBeVisible();
		expect(await page.locator('main img, main table b').count()).toBe(0);
		await expect(page.getByText('12 PCs')).toBeVisible();

		await page.getByRole('button', { name: `Decide about ${HOSTILE_TITLE}` }).focus();
		await page.keyboard.press('Enter');
		await expect(page.getByRole('heading', { name: 'Decide about this update' })).toBeFocused();
		await expect(page.getByLabel('Exactly this update')).toBeChecked();
		await expect(page.getByLabel('Approve', { exact: true })).toBeChecked();

		await page.getByRole('button', { name: 'Preview', exact: true }).focus();
		await page.keyboard.press('Enter');
		await expect(page.getByRole('heading', { name: 'What it would do' })).toBeFocused();
		expect(mock.previews).toEqual([
			{
				kind: 'decide',
				key: `update:${UPDATE_ID}`,
				target: { level: 'tenant' },
				decision: 'approve',
				through_revision: null,
				released_through_ms: null,
				locked: false
			}
		]);
		const gaps = page.getByTestId('update-decision-not-reached');
		await expect(gaps).toContainText('2 PCs would keep their present policy');
		await expect(gaps).toContainText('2 PCs are not in the counts below');
		await expect(gaps).toContainText('14 PCs are running an agent that takes no update policy yet');

		// The server proposes what most PCs report. Another limit needs another look.
		const proposed = page.getByLabel(/up to revision 201 — reported by 11 PCs/);
		const other = page.getByLabel(/up to revision 900 — reported by 1 PC/);
		await expect(proposed).toBeChecked();
		await expect(other).toHaveAccessibleDescription(/Only one PC reports this/);
		await proposed.focus();
		await page.keyboard.press('ArrowDown');
		await expect(other).toBeChecked();
		await expect(page.getByTestId('update-decision-stale')).toBeVisible();
		await expect(page.getByRole('button', { name: 'Approve it' })).toBeDisabled();
		await other.press('ArrowUp');
		await page.getByRole('button', { name: 'Look at a fresh preview' }).press('Enter');
		await expect(page.getByTestId('update-decision-stale')).toBeHidden();
		expect(mock.previews.at(-1)).toMatchObject({ through_revision: 201 });

		// A reason is needed, and Enter in its field confirms.
		await page.getByRole('button', { name: 'Approve it' }).press('Enter');
		await expect(page.getByLabel('Reason')).toBeFocused();
		await expect(page.getByLabel('Reason')).toHaveAccessibleDescription(/Say why/);
		expect(mock.commits).toEqual([]);
		await page.keyboard.type('Tested on the canary ring');

		mock.refuseNext = { status: 409, error: 'conflict' };
		await page.keyboard.press('Enter');
		await expect(page.getByTestId('update-decision-problem')).toContainText(
			'Something changed since this preview'
		);
		await expect(page.getByRole('button', { name: 'Approve it' })).toBeDisabled();
		await page.getByRole('button', { name: 'Look at a fresh preview' }).press('Enter');
		await expect(page.getByTestId('update-decision-stale')).toBeHidden();
		await expect(page.getByTestId('update-decision-problem')).toBeHidden();
		await page.getByLabel('Reason').press('Enter');
		await expect(page.getByTestId('updates-notice')).toBeFocused();
		await expect(page.getByTestId('updates-notice')).toContainText('Approved');
		await expect(page.getByTestId('updates-notice')).toContainText(
			'2 PCs could not be given a new policy yet'
		);
		expect(mock.commits.at(-1)).toEqual({
			key: `update:${UPDATE_ID}`,
			target: { level: 'tenant' },
			decision: 'approve',
			through_revision: 201,
			released_through_ms: null,
			locked: false,
			reason: 'Tested on the canary ring',
			base_tenant_revision: 8,
			base_global_version: 2
		});
		await expect(page.getByRole('cell', { name: 'Approved Tenant' })).toBeVisible();

		// The 409 is the refusal above.
		expect(seen.errors.filter((error) => !error.includes('409'))).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('holds by number for a site, shows it in the history once it is withdrawn, and pages past an empty page', async ({
		page
	}) => {
		const mock = await mount(page, 'technician');
		await page.goto('/updates', { waitUntil: 'networkidle' });

		// An empty page is not the last one.
		const more = page.getByRole('button', { name: 'Load more updates' });
		await more.click();
		await expect(more).toHaveAttribute('aria-busy', 'false');
		await expect(page.getByText('Update for the removal tool')).toBeHidden();
		await more.click();
		await expect(page.getByText('Update for the removal tool')).toBeVisible();
		await expect(more).toBeHidden();

		await page.getByRole('tab', { name: 'Offered updates' }).press('ArrowRight');
		await expect(page.getByRole('tab', { name: 'Decisions' })).toBeFocused();
		await expect(page.getByText('no decision of its own in force')).toBeVisible();
		await page.getByRole('button', { name: 'Decide by number…' }).click();
		// A technician is not offered a lock (Q-189).
		await expect(page.getByLabel('Lock it')).toHaveCount(0);

		await page.getByRole('radio', { name: 'Hold' }).check();
		await page.getByRole('button', { name: 'Preview', exact: true }).click();
		await expect(page.getByText('Enter a number such as KB5031234')).toBeVisible();
		await page.getByLabel('KB number or update identifier').fill('kb5031234');
		await page.getByLabel('For', { exact: true }).selectOption('site');
		await page.getByRole('button', { name: 'Preview', exact: true }).click();
		await expect(page.getByText('Choose what it is for.')).toBeVisible();
		expect(mock.previews).toEqual([]);
		await page.getByLabel('Which').selectOption(SITE);
		await page.getByRole('button', { name: 'Preview', exact: true }).click();
		await page.getByLabel('Reason').fill('Breaks the scanner');
		await page.getByRole('button', { name: 'Hold it' }).click();
		await expect(page.getByTestId('updates-notice')).toContainText('On hold: KB5031234');
		await expect(page.getByRole('row', { name: /KB5031234 On hold/ })).toContainText(
			'Breaks the scanner'
		);

		await page.getByRole('button', { name: /^Withdraw the decision about KB5031234/ }).click();
		await page.getByRole('button', { name: 'Preview the withdrawal' }).click();
		await page.getByLabel('Reason').fill('The scanner has a new driver');
		await page.getByRole('button', { name: 'Withdraw it' }).click();
		await expect(page.getByText('no decision of its own in force')).toBeVisible();
		await page.getByRole('button', { name: 'Show decisions that ended' }).click();
		await expect(page.getByText('Withdrawn: The scanner has a new driver')).toBeVisible();

		await page.getByRole('tab', { name: 'Exceptions' }).click();
		await page.getByLabel('KB number or update identifier').fill('5031234');
		await page.getByLabel('Reason').fill('The PC is being replaced');
		await page.getByRole('button', { name: 'Record it' }).click();
		await expect(page.getByRole('row', { name: /KB5031234.*being replaced/ })).toBeVisible();
	});

	test('cannot approve what nobody reports, and each refusal has its own words', async ({
		page
	}) => {
		const mock = await mount(page, 'tenant_admin');
		mock.limits = [];
		await page.goto('/updates?tab=decisions', { waitUntil: 'networkidle' });
		await page.getByRole('button', { name: 'Decide by number…' }).click();
		await page.getByLabel('KB number or update identifier').fill('KB5031234');
		await page.getByRole('button', { name: 'Preview', exact: true }).click();
		await expect(page.getByTestId('update-decision-blocked')).toContainText('cannot be approved');
		await expect(page.getByRole('button', { name: 'Approve it' })).toHaveCount(0);

		await page.getByRole('radio', { name: 'Decline' }).check();
		await expect(page.getByTestId('update-decision-preview')).toHaveCount(0);
		await page.getByLabel('Lock it').check();
		await page.getByRole('button', { name: 'Preview', exact: true }).click();
		await page.getByLabel('Reason').fill('Not wanted');
		mock.refuseNext = { status: 409, error: 'update_policy_full' };
		await page.getByRole('button', { name: 'Decline it' }).click();
		await expect(page.getByTestId('update-decision-problem')).toContainText(
			'more decisions than its policy has room for'
		);
	});

	test('an auditor reads and decides nothing, and a super administrator decides for all tenants', async ({
		page
	}) => {
		await mount(page, 'auditor');
		await page.goto('/updates', { waitUntil: 'networkidle' });
		await expect(page.getByText('12 PCs')).toBeVisible();
		await expect(page.getByRole('button', { name: /Decide/ })).toHaveCount(0);
		await expect(page.getByRole('tab', { name: 'All tenants' })).toHaveCount(0);

		await page.unrouteAll({ behavior: 'wait' });
		const mock = await mount(page, 'super_admin');
		await page.goto('/updates?tab=global', { waitUntil: 'networkidle' });
		await page.getByRole('button', { name: 'Decide for all tenants…' }).click();
		await page.getByLabel('KB number or update identifier').fill('KB5031234');
		await page.getByRole('radio', { name: 'Hold' }).check();
		await page.getByRole('button', { name: 'Preview', exact: true }).click();
		await expect(page.getByTestId('update-decision-preview')).toContainText('in 3 tenants');
		await expect(page.getByTestId('update-decision-preview')).toContainText(
			'more tenants or PCs than were read'
		);
		await page.getByLabel('Reason').fill('Known to break printing');
		await page.getByRole('button', { name: 'Hold it' }).click();
		await expect(page.getByRole('row', { name: /KB5031234 On hold/ })).toContainText('All tenants');
		expect(mock.commits.at(-1)).toEqual({
			key: 'kb:5031234',
			decision: 'hold',
			through_revision: null,
			released_through_ms: null,
			locked: false,
			reason: 'Known to break printing',
			base_global_version: 2
		});
	});

	test('edits the rings and windows of a Windows Update policy by keyboard, and names patching as a reason for a fresh proof', async ({
		page
	}) => {
		await mount(page, 'super_admin');
		const document = { enforcement_mode: { value: 'observe' } };
		const families: string[] = [];
		await page.route(`**/api/v1/tenants/${TENANT}/policy-assignments**`, (route) =>
			route.fulfill({ json: { items: [], next_cursor: null } })
		);
		const summary = {
			id: POLICY,
			family: 'windows_update',
			name: 'Clinic patching',
			version: 1,
			updated_by: '00000000-0000-4000-8000-000000000001',
			updated_ms: NOW_MS
		};
		let previewed: unknown = null;
		await page.route(`**/api/v1/tenants/${TENANT}/policies**`, (route) => {
			const url = new URL(route.request().url());
			if (url.pathname.endsWith('/preview')) {
				previewed = route.request().postDataJSON();
				return route.fulfill({
					json: {
						tenant_revision: 1,
						global_policy_version: 0,
						builtin_policy_version: 1,
						policy_version: 1,
						weakens_defender: false,
						changes_patching: true,
						requires_step_up: true,
						warnings: ['no_window', 'never_restarts'],
						affected_device_count: 14,
						changed_device_count: 0,
						weakened_device_count: 0,
						patching_device_count: 14,
						kept_device_count: 2,
						ended_decision_count: 2,
						empty_target_evaluated: false,
						empty_target_weakened: false,
						findings: [],
						findings_truncated: false,
						sample_devices: [
							{
								device_id: DEVICE,
								before_sha256: '1'.repeat(64),
								after_sha256: '1'.repeat(64),
								hash_changed: false,
								weakens: false,
								changes_patching: true,
								after_document: { families: {} }
							}
						],
						sample_devices_truncated: false,
						target_previews: [
							{
								target: { level: 'tenant' },
								empty_scope: false,
								before_sha256: '1'.repeat(64),
								after_sha256: '2'.repeat(64),
								hash_changed: true,
								weakens: false,
								changes_patching: true,
								after_document: compiled
							}
						],
						target_previews_truncated: false,
						protection: {
							signed_script_mode: false,
							exceptions_list_valid: false,
							needs_signature: false,
							covered_by_tenant_exceptions: false,
							weakened_device_count: 0,
							protected_weakened_device_count: 0,
							affected_devices: [],
							affected_devices_truncated: false,
							required_exceptions: [],
							required_exceptions_truncated: false,
							unsignable_settings: []
						}
					} satisfies PolicyPreviewResponse
				});
			}
			if (url.pathname.endsWith(POLICY)) {
				return route.fulfill({
					json: { ...summary, document, tenant_revision: 1, warnings: ['no_window'] }
				});
			}
			const family = url.searchParams.get('family') ?? '';
			families.push(family);
			return route.fulfill({
				json: { items: family === 'windows_update' ? [summary] : [], next_cursor: null }
			});
		});
		const source = { level: 'tenant', target: TENANT, policy_id: POLICY, policy_version: 1 };
		const compiled = {
			sources: [{ family: 'windows_update', ...source }],
			families: {
				windows_update: {
					schema_version: '1.0',
					settings: {
						ring: { value: 'standard' },
						enforcement_mode: { value: 'enforce', source },
						update_decisions: {}
					}
				}
			}
		};

		await page.goto('/policies', { waitUntil: 'networkidle' });
		await page.getByLabel('Policy family').selectOption('windows_update');
		await expect(
			page.getByRole('heading', { level: 1, name: 'Windows Update policies' })
		).toBeVisible();
		await expect(page.getByTestId('updates-not-yet')).toBeVisible();
		await expect(page.getByTestId('selected-policy-warnings')).toContainText(
			'no maintenance window'
		);
		expect(families).toEqual(['defender', 'windows_update']);

		await page.getByLabel('What the policy does').selectOption('enforce');
		await page.getByLabel('Critical: wait (days)').fill('22');
		await page.getByLabel('Critical: approval').selectOption('manual');
		await page.getByLabel('Set the windows in this policy').press('Space');
		await page.getByRole('button', { name: 'Preview changes' }).press('Enter');
		await expect(page.getByText('Enter a whole number from 0 to 21.')).toBeVisible();
		await expect(page.getByText('Choose at least one day.')).toBeVisible();
		await page.getByLabel('Critical: wait (days)').fill('21');
		await page.getByRole('checkbox', { name: 'Saturday' }).press('Space');
		await page.getByRole('button', { name: 'Add a window' }).press('Enter');
		await page.getByRole('button', { name: 'Remove window 2' }).press('Enter');
		await expect(page.getByRole('button', { name: 'Add a window' })).toBeFocused();
		await page.getByRole('button', { name: 'Preview changes' }).press('Enter');

		const id = 'tenant-policy-preview';
		await expect(page.getByTestId(`${id}-changes-patching`)).toContainText(
			'turns patching by policy on or off'
		);
		await expect(page.getByTestId(`${id}-step-up-notice`)).not.toContainText('weakens Defender');
		await expect(page.getByTestId(`${id}-warnings`)).toContainText('never restarts a PC');
		await expect(page.getByTestId(`${id}-patching-count`)).toHaveText('14');
		await expect(page.getByTestId(`${id}-kept-count`)).toContainText('2');
		await expect(page.getByTestId(`${id}-ended-decisions`)).toContainText('2 decisions');
		await expect(page.getByTestId(`${id}-no-update-policy`)).toBeVisible();
		await page.getByRole('button', { name: /Target baseline/ }).click();
		await expect(page.getByTestId(`${id}-effective-updates-table`)).toContainText(
			'Patch by these rules'
		);
		expect(previewed).toEqual({
			kind: 'update_policy',
			policy_id: POLICY,
			document: {
				enforcement_mode: { value: 'enforce' },
				ring_wait_days: { critical: { value: 21 } },
				ring_approval: { critical: { value: 'manual' } },
				maintenance_windows: {
					value: [{ days: ['saturday'], start_minute: 1_320, length_minutes: 240 }]
				}
			}
		});
		for (const colorScheme of ['light', 'dark'] as const) {
			await page.emulateMedia({ colorScheme });
			await expectAccessible(page, `policies, ${colorScheme}`);
		}
	});

	const inForce = (decision: Partial<UpdateDecisionInfo>): UpdateDecisionInfo => ({
		id: DECISION,
		key: `update:${UPDATE_ID}`,
		target: { level: 'tenant' },
		decision: 'approve',
		through_revision: 200,
		released_through_ms: null,
		locked: false,
		reason: 'The November one',
		version: 1,
		decided_by: '00000000-0000-4000-8000-000000000001',
		decided_ms: NOW_MS,
		...decision
	});

	test('says that an approval does not cover a newer revision, and approves a number up to a date', async ({
		page
	}) => {
		const mock = await mount(page, 'tenant_admin');
		mock.decisions = [inForce({ locked: true })];
		await page.goto('/updates', { waitUntil: 'networkidle' });
		const cell = page.getByRole('cell', { name: /Approved Tenant: Harbour Clinic/ });
		await expect(cell).toContainText('(locked)');
		await expect(cell).toContainText('Not for this one: only up to revision 200');

		await page.getByRole('button', { name: /^Decide about/ }).click();
		await page.getByLabel('Every update with the number KB5031234').check();
		await page.getByRole('button', { name: 'Preview', exact: true }).click();
		await expect(page.getByLabel('released up to 2026-12-08 — reported by 9 PCs')).toBeChecked();
		await expect(page.getByLabel(/reported by 3 PCs/)).toHaveAccessibleDescription(
			/2 of 3 PCs have this date from a WSUS server/
		);
		await page.getByLabel('Reason').fill('Tested');
		await page.getByRole('button', { name: 'Approve it' }).click();
		await expect(page.getByTestId('updates-notice')).toContainText('Approved: KB5031234');
		await expect(cell).toContainText('released up to 2026-12-08, by the date that each PC reports');
		expect(mock.commits.at(-1)).toMatchObject({
			key: 'kb:5031234',
			through_revision: null,
			released_through_ms: Date.UTC(2026, 11, 8)
		});
	});

	test('says where a lock leaves a decision without effect, and what a withdrawal changes', async ({
		page
	}) => {
		const mock = await mount(page, 'tenant_admin');
		mock.voided = [{ level: 'site', device_count: 3 }];
		await page.goto('/updates?tab=decisions', { waitUntil: 'networkidle' });
		await page.getByRole('button', { name: 'Decide by number…' }).click();
		await page.getByLabel('KB number or update identifier').fill('KB5031234');
		await page.getByRole('radio', { name: 'Hold' }).check();
		await page.getByRole('button', { name: 'Preview', exact: true }).click();
		await expect(page.getByText(/On 3 PCs it would do nothing: a locked decision/)).toBeVisible();
		mock.voided = [];
		mock.override = { refused_by: 'global', outer_effect: 'narrows' };
		await page.getByRole('button', { name: 'Preview again' }).click();
		await expect(page.getByTestId('update-decision-refused')).toContainText('does nothing');
		await expect(page.getByText('It allows less than the wider levels do.')).toBeVisible();
		await expectAccessible(page, 'a decision that a lock voids');

		mock.override = { outer_effect: 'widens' };
		mock.decisions = [inForce({ decision: 'hold', through_revision: null })];
		await page.goto('/updates?tab=decisions', { waitUntil: 'networkidle' });
		await page.getByRole('button', { name: /^Withdraw the decision/ }).click();
		await page.getByRole('button', { name: 'Preview the withdrawal' }).click();
		await expect(
			page.getByText('After this the wider levels decide, and they allow more than now.')
		).toBeVisible();
	});

	test('a decision that is still being saved belongs to its own panel, tab and tenant', async ({
		page
	}) => {
		const mock = await mount(page, 'super_admin');
		let open = () => {};
		const hold = () => {
			mock.gate = new Promise((done) => (open = done));
		};
		const decideForAll = async () => {
			await page.getByRole('button', { name: 'Decide for all tenants…' }).click();
			await page.getByLabel('KB number or update identifier').fill('KB5031234');
			await page.getByRole('radio', { name: 'Hold' }).check();
			await page.getByRole('button', { name: 'Preview', exact: true }).click();
			await page.getByLabel('Reason').fill('Known to break printing');
			await page.getByRole('button', { name: 'Hold it' }).click();
		};
		await page.goto('/updates?tab=global', { waitUntil: 'networkidle' });
		await expect(page.getByText('No decision is in force for all tenants')).toBeVisible();
		hold();
		await decideForAll();
		// Another tab, and a panel there, before the server has answered.
		await page.getByRole('tab', { name: 'Offered updates' }).click();
		await page.getByRole('button', { name: /^Decide about/ }).click();
		open();
		await expect(page.getByTestId('updates-notice')).toContainText('On hold for all tenants');
		await expect(page.getByRole('heading', { name: 'Decide about this update' })).toBeVisible();

		// In one tenant: a second panel stays open, and says so if it is confirmed too early.
		const decide = async (reason: string) => {
			await page.getByRole('radio', { name: 'Hold' }).check();
			await page.getByRole('button', { name: 'Preview', exact: true }).click();
			await page.getByLabel('Reason').fill(reason);
			await page.getByRole('button', { name: 'Hold it' }).click();
		};
		hold();
		await decide('The first');
		await page.getByRole('button', { name: 'Load more updates' }).click();
		await page.getByRole('button', { name: 'Load more updates' }).click();
		await page.getByRole('button', { name: 'Decide about Update for the removal tool' }).click();
		await decide('The second');
		await expect(page.getByTestId('update-decision-problem')).toContainText(
			'Another decision is still being saved'
		);
		open();
		await expect(page.getByTestId('updates-notice')).toContainText('On hold: Update f0f0f0f0');
		await expect(page.getByLabel('Reason')).toHaveValue('The second');
		await page.getByRole('button', { name: 'Hold it' }).click();
		await expect(page.getByTestId('update-decision-panel')).toHaveCount(0);
		expect(mock.decisions.map((one) => one.reason)).toEqual(['The second', 'The first']);

		await page.getByRole('tab', { name: 'All tenants' }).click();
		await expect(page.getByRole('row', { name: /KB5031234 On hold/ })).toBeVisible();

		await page.getByRole('button', { name: /^Withdraw the decision/ }).click();
		await page.getByRole('button', { name: 'Preview the withdrawal' }).click();
		await page.getByLabel('Reason').fill('Fixed');
		await page.getByRole('button', { name: 'Withdraw it' }).click();
		await expect(page.getByText('No decision is in force for all tenants')).toBeVisible();
	});

	test('nothing of one tenant is shown under another, and a list that cannot be read is not an empty one', async ({
		page
	}) => {
		const mock = await mount(page, 'super_admin');
		mock.exceptions = [
			{
				id: DECISION,
				key: 'kb:5031234',
				level: 'tenant',
				target_id: null,
				reason: 'Harbour alone',
				recorded_by: DECISION,
				recorded_ms: NOW_MS,
				closes_missing: false
			}
		];
		await page.route(`**/api/v1/tenants/${OTHER_TENANT}/**`, (route) =>
			route.fulfill({ status: 503, json: { error: 'busy', message: 'The server is busy.' } })
		);
		await page.goto('/updates?tab=exceptions', { waitUntil: 'networkidle' });
		await expect(page.getByText('Harbour alone')).toBeVisible();
		await page.getByLabel('Reason').fill('Half a sentence');
		await page.getByLabel('Active tenant').selectOption(OTHER_TENANT);
		await expect(page.getByText('The exceptions could not be read.')).toBeVisible();
		await expect(page.getByText('Harbour alone')).toHaveCount(0);
		await expect(page.getByLabel('Reason')).toHaveValue('');
		await page.getByRole('tab', { name: 'Decisions' }).click();
		await expect(page.getByText('The decisions could not be read.')).toBeVisible();
		await expect(page.getByText(/no decision of its own/)).toHaveCount(0);
	});

	test('a technician cannot end a locked decision, and nobody decides in an archived tenant', async ({
		page
	}) => {
		let mock = await mount(page, 'technician');
		mock.decisions = [inForce({ locked: true })];
		await page.goto('/updates?tab=decisions', { waitUntil: 'networkidle' });
		await expect(page.getByText('An administrator can end it')).toBeVisible();
		await expect(page.getByRole('button', { name: /^Withdraw/ })).toHaveCount(0);

		await page.unrouteAll({ behavior: 'wait' });
		mock = await mount(page, 'super_admin', true);
		mock.decisions = [inForce({})];
		await page.goto('/updates?tab=decisions', { waitUntil: 'networkidle' });
		await expect(page.getByText('This tenant is archived')).toBeVisible();
		await expect(page.getByText('The November one')).toBeVisible();
		await expect(page.getByRole('button', { name: /^Withdraw|^Decide by/ })).toHaveCount(0);
	});

	test('every state of the page passes WCAG 2.2 AA in both themes', async ({ page, baseURL }) => {
		const mock = await mount(page, 'super_admin');
		const seen = watch(page);
		for (const colorScheme of ['light', 'dark'] as const) {
			mock.decisions = [];
			await page.emulateMedia({ colorScheme });
			await page.goto('/updates', { waitUntil: 'networkidle' });
			await expect(page.getByText('12 PCs')).toBeVisible();
			await expectAccessible(page, `updates, ${colorScheme}`);
			await page.getByRole('button', { name: /^Decide about/ }).click();
			await page.getByRole('button', { name: 'Preview', exact: true }).click();
			await expect(page.getByTestId('update-decision-not-reached')).toBeVisible();
			await page.getByRole('button', { name: 'Approve it' }).click();
			await expect(page.getByText('Say why.')).toBeVisible();
			await expectAccessible(page, `an open decision, ${colorScheme}`);
			await page.getByLabel('Reason').fill(`Tested in ${colorScheme}`);
			await page.getByRole('button', { name: 'Approve it' }).click();
			await expect(page.getByTestId('updates-notice')).toBeVisible();
			for (const name of ['Decisions', 'Exceptions', 'All tenants']) {
				await page.getByRole('tab', { name }).click();
				await expect(page.getByRole('heading', { level: 2 }).first()).toBeVisible();
				await expectAccessible(page, `${name}, ${colorScheme}`);
			}
		}
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
});

test.describe("P3.2d4 who holds Windows' own updating (WU-169)", () => {
	const DAY_MS = 86_400_000;

	test('names the PCs that go back to Windows before everything else, and says so where an update is held', async ({
		page,
		baseURL
	}) => {
		const mock = await mount(page, 'tenant_admin');
		mock.holds = {
			total: 3,
			devices: [
				{
					device_id: DEVICE,
					hostname: '<b>HARBOUR</b>-DESK-01',
					hold: { state: 'gone', at_ms: NOW_MS - DAY_MS, reason: 'limit' }
				},
				{
					device_id: OTHER_TENANT,
					hostname: null,
					hold: { state: 'ending', at_ms: NOW_MS + 9 * DAY_MS, reason: 'update_missing' }
				}
			]
		};
		const seen = watch(page);
		await page.goto('/updates', { waitUntil: 'networkidle' });
		const holds = page.getByTestId('windows-holds');
		await expect(
			holds.getByRole('heading', { name: 'Windows may restart 1 PC by itself' })
		).toBeVisible();
		await expect(holds.getByRole('listitem')).toHaveCount(2);
		await expect(holds.getByRole('listitem').first()).toContainText('<b>HARBOUR</b>-DESK-01');
		await expect(holds.getByRole('listitem').first()).toContainText('nothing on it for 45 days');
		await expect(holds.getByRole('listitem').last()).toContainText('Goes back to Windows on');
		await expect(holds).toContainText('And 1 PC more');
		expect((await new AxeBuilder({ page }).withTags([...WCAG_TAGS]).analyze()).violations).toEqual(
			[]
		);

		await page.getByRole('button', { name: `Decide about ${HOSTILE_TITLE}` }).click();
		for (const [choice, isWarned] of [
			['Approve', false],
			['Hold', true],
			['Decline', true]
		] as const) {
			await page.getByLabel(choice, { exact: true }).check();
			await page.getByRole('button', { name: 'Preview', exact: true }).click();
			await expect(page.getByRole('heading', { name: 'What it would do' })).toBeVisible();
			const warning = page.getByTestId('update-decision-takes-over');
			await expect(warning).toHaveCount(isWarned ? 1 : 0);
			if (isWarned) await expect(warning).toContainText('after 45 days');
		}
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('says it when that cannot be read, and still shows the updates', async ({ page }) => {
		const mock = await mount(page, 'tenant_admin');
		mock.holds = 503;
		await page.goto('/updates', { waitUntil: 'networkidle' });
		await expect(page.getByTestId('windows-holds-problem')).toContainText(
			'Could not read which PCs'
		);
		await expect(page.getByRole('rowheader', { name: '<b>approve me</b>' })).toBeVisible();
	});
});
