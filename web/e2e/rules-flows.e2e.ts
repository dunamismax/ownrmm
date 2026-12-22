import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page, type Route } from '@playwright/test';
import type {
	RuleInfo,
	RuleInput,
	RuleRunInfo,
	SaveRuleRequest,
	ScriptInfo,
	ScriptVersionInfo,
	SessionInfo,
	TenantInfo
} from '../src/lib/api/types.ts';
import { watch, WCAG_TAGS } from './lib/watch.ts';

// The rules page (P2.7, MT-146 to MT-156) against made-up answers: the form and its errors, what is
// sent, the next run in the rule's own time zone, a stop in plain words, a refusal beside its field,
// a rule that changed meanwhile, what each role sees, hostile names, the keyboard, and WCAG 2.2 AA in
// both themes and on a phone. e2e/rules-server.e2e.ts sets the triggers off against a real server.

const TENANT = '11111111-1111-4111-8111-111111111111';
const SITE = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1';
const DEVICE = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd1';
const SCRIPT = '55555555-5555-4555-8555-555555555551';
const VERSION_OLD = '66666666-6666-4666-8666-666666666661';
const VERSION_GOOD = '66666666-6666-4666-8666-666666666662';
const VERSION_SECRET = '66666666-6666-4666-8666-666666666663';
const RULE_STOPPED = '99999999-9999-4999-8999-999999999991';
const RULE_NEW = '99999999-9999-4999-8999-999999999992';
const OPERATOR = '00000000-0000-4000-8000-000000000001';
const BASE = `**/api/v1/tenants/${TENANT}`;
const HOSTILE = '<img src=x onerror=window.__xss=1>';

type Role = 'tenant_admin' | 'technician' | 'auditor';

const json = (route: Route, body: unknown, status = 200) =>
	route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
const listOf = (items: unknown[]) => ({ items, next_cursor: null });

const SCRIPT_INFO: ScriptInfo = {
	id: SCRIPT,
	library: 'tenant',
	name: `Restart print service ${HOSTILE}`,
	description: 'Restarts a service',
	created_by: OPERATOR,
	created_ms: Date.UTC(2026, 11, 15),
	archived_ms: null
};

function version(id: string, number: number, over: Partial<ScriptVersionInfo>): ScriptVersionInfo {
	return {
		id,
		script_id: SCRIPT,
		library: 'tenant',
		version: number,
		interpreter: 'powershell',
		body: 'Restart-Service $env:SVC',
		body_sha256: '1'.repeat(64),
		parameters: [
			{
				name: 'SVC',
				type: 'string',
				description: 'Service to restart',
				required: true,
				secret: false,
				max_len: 64
			}
		],
		os_families: ['windows'],
		timeout_s: 60,
		output_cap_bytes: 65_536,
		approved_for_technicians: true,
		approved_by: OPERATOR,
		approved_ms: Date.UTC(2026, 11, 15),
		created_by: OPERATOR,
		created_ms: Date.UTC(2026, 11, 15),
		...over
	};
}

const VERSIONS: ScriptVersionInfo[] = [
	version(VERSION_SECRET, 3, {
		parameters: [
			{ name: 'TOKEN', type: 'string', description: 'Token', required: false, secret: true }
		]
	}),
	version(VERSION_GOOD, 2, {}),
	version(VERSION_OLD, 1, {
		approved_for_technicians: false,
		approved_by: null,
		approved_ms: null
	})
];

const STOPPED: RuleInfo = {
	id: RULE_STOPPED,
	name: `Free the spooler ${HOSTILE}`,
	library: 'tenant',
	script_id: SCRIPT,
	script_name: SCRIPT_INFO.name,
	script_version_id: VERSION_GOOD,
	script_version: 2,
	parameter_names: ['SVC'],
	parameters: { SVC: 'Spooler' },
	trigger: { kind: 'alert', alert_kind: 'disk_space' },
	target: { level: 'site', site_id: SITE },
	target_name: `Main ${HOSTILE}`,
	cooldown_s: 900,
	cutoff_runs: 5,
	late_limit_s: 3_600,
	job_life_s: 86_400,
	enabled: false,
	stop: { reason: 'loop_cutoff', stopped_ms: Date.UTC(2026, 11, 20, 9, 0) },
	next_due_ms: null,
	revision: 3,
	created_by: OPERATOR,
	created_ms: Date.UTC(2026, 11, 16),
	author_operator_id: OPERATOR,
	updated_ms: Date.UTC(2026, 11, 20, 9, 0)
};

const RUNS: RuleRunInfo[] = [
	{
		id: '12121212-1212-4212-8212-121212121211',
		rule_revision: 3,
		trigger: {
			kind: 'alert',
			device_id: DEVICE,
			alert_id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee1'
		},
		state: 'stopped',
		created_ms: Date.UTC(2026, 11, 20, 9, 0),
		closed_ms: Date.UTC(2026, 11, 20, 9, 0, 1),
		devices_considered: 0,
		jobs_made: 0,
		skipped_cooldown: 0,
		skipped_ineligible: 0
	},
	{
		id: '12121212-1212-4212-8212-121212121212',
		rule_revision: 3,
		trigger: {
			kind: 'alert',
			device_id: DEVICE,
			alert_id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee1'
		},
		state: 'dispatched',
		created_ms: Date.UTC(2026, 11, 20, 8, 0),
		closed_ms: Date.UTC(2026, 11, 20, 8, 0, 1),
		devices_considered: 1,
		jobs_made: 0,
		skipped_cooldown: 1,
		skipped_ineligible: 0
	}
];

/** What the server would make of a rule that was saved. 07:30 UTC is 02:30 in New York in winter. */
function saved(id: string, input: RuleInput, revision: number): RuleInfo {
	return {
		...STOPPED,
		...input,
		id,
		parameters: input.parameters as Record<string, string>,
		parameter_names: Object.keys(input.parameters),
		target_name: input.target.level === 'site' ? `Main ${HOSTILE}` : null,
		stop: null,
		next_due_ms:
			input.enabled && input.trigger.kind === 'schedule' ? Date.UTC(2027, 0, 5, 7, 30) : null,
		revision
	};
}

async function mount(page: Page, role: Role, rules: RuleInfo[]) {
	const session: SessionInfo = {
		operator: {
			id: OPERATOR,
			email: `${role}@example.test`,
			display_name: `Synthetic ${role}`,
			is_super_admin: false
		},
		tenants: [{ tenant_id: TENANT, name: 'Harbour Clinic', role }],
		expires_ms: Date.now() + 12 * 60 * 60 * 1000,
		step_up_until_ms: Date.now() + 5 * 60 * 1000
	};
	const tenant: TenantInfo = { id: TENANT, name: 'Harbour Clinic', archived: false, role };
	const sent: { method: string; path: string; body: unknown }[] = [];
	await page.addInitScript(() => localStorage.setItem('ownrmm.session', '1'));
	await page.route('**/api/v1/session', (route) => json(route, session));
	await page.route('**/api/v1/tenants', (route) =>
		json(route, listOf([{ ...tenant, role: undefined, sites: 1, devices: 1 }]))
	);
	await page.route(BASE, (route) => json(route, tenant));
	await page.route(`${BASE}/sites**`, (route) =>
		json(
			route,
			listOf([
				{ id: SITE, name: `Main ${HOSTILE}`, devices: 1, created_ms: Date.UTC(2026, 11, 14) }
			])
		)
	);
	await page.route(`${BASE}/tags**`, (route) => json(route, listOf([])));
	await page.route(`${BASE}/devices**`, (route) => json(route, listOf([])));
	await page.route(`${BASE}/scripts`, (route) => json(route, listOf([SCRIPT_INFO])));
	await page.route(`${BASE}/scripts/${SCRIPT}/versions`, (route) => json(route, listOf(VERSIONS)));
	await page.route(`${BASE}/rules**`, (route) => json(route, listOf(rules)));
	await page.route(`${BASE}/rules/**`, async (route) => {
		const method = route.request().method();
		const path = new URL(route.request().url()).pathname.split('/rules/')[1] ?? '';
		const [id = '', action] = path.split('/');
		const at = rules.findIndex((rule) => rule.id === id);
		const rule = rules[at];
		if (method !== 'GET') sent.push({ method, path, body: route.request().postDataJSON() });
		if (!rule) return json(route, { error: 'not_found', message: 'Not found.' }, 404);
		if (action === 'runs') {
			return json(route, listOf(id === RULE_STOPPED ? RUNS : []));
		}
		if (action === 'enable' || action === 'disable') {
			const enabled = action === 'enable';
			rules[at] = {
				...rule,
				enabled,
				stop: enabled ? null : rule.stop,
				next_due_ms: null,
				revision: rule.revision + 1
			};
			return json(route, rules[at]);
		}
		if (method === 'DELETE') {
			rules.splice(at, 1);
			return route.fulfill({ status: 204 });
		}
		if (method === 'PUT') {
			const { rule: input } = route.request().postDataJSON() as SaveRuleRequest;
			rules[at] = saved(id, input, rule.revision + 1);
			return json(route, rules[at]);
		}
		return json(route, rule);
	});
	return sent;
}

async function expectAccessible(page: Page, label: string) {
	const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
	expect(results.violations, `${label}: ${JSON.stringify(results.violations, null, 2)}`).toEqual(
		[]
	);
	const state = await page.evaluate(() => ({
		overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
		styles: document.querySelectorAll('[style], style').length,
		injected: document.querySelectorAll('img[src="x"]').length,
		xss: (window as unknown as { __xss?: unknown }).__xss ?? null
	}));
	expect(state.overflow, `${label}: horizontal overflow`).toBeLessThanOrEqual(0);
	expect(state, label).toMatchObject({ styles: 0, injected: 0, xss: null });
}

test.describe('P2.7 rules page', () => {
	test('makes a schedule: marks what is wrong, sends what was chosen, shows the next run in its own time zone', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		const rules: RuleInfo[] = [];
		const sent = await mount(page, 'tenant_admin', rules);
		const created: RuleInput[] = [];
		await page.route(`${BASE}/rules`, async (route) => {
			if (route.request().method() !== 'POST') return route.fallback();
			const input = route.request().postDataJSON() as RuleInput;
			created.push(input);
			rules.push(saved(RULE_NEW, input, 1));
			await json(route, rules[0], 201);
		});

		await page.goto('/rules', { waitUntil: 'networkidle' });
		await expect(page.getByText('This tenant has no rules yet.')).toBeVisible();
		await page.getByRole('button', { name: 'New rule' }).click();
		await expect(page.getByRole('heading', { name: 'New rule' })).toBeFocused();

		// Nothing chosen: every field that is wrong is marked, and the first has the focus.
		await page.getByRole('button', { name: 'Create rule' }).click();
		await expect(page.getByTestId('rule-editor-error')).toContainText('Check the marked fields');
		const name = page.getByLabel('Name', { exact: true });
		await expect(name).toBeFocused();
		await expect(name).toHaveAttribute('aria-invalid', 'true');
		await expect(name).toHaveAttribute('aria-describedby', 'rule-name-error');
		await expect(page.locator('#rule-script-error')).toHaveText('Choose a script.');
		expect(created).toEqual([]);

		await name.fill('Restart the spooler');
		for (const day of ['Saturday', 'Sunday']) await page.getByLabel(day, { exact: true }).uncheck();
		await page.getByLabel('Time of day').fill('02:30');
		await page.getByLabel('Time zone').selectOption('America/New_York');
		await page.locator('#rule-target-level').selectOption('site');
		await page.locator('#rule-target').selectOption(SITE);
		await page.locator('#rule-script').selectOption(SCRIPT);
		// The newest version a rule can run is chosen; the others say why not.
		const versions = page.locator('#rule-version');
		await expect(versions).toHaveValue(VERSION_GOOD);
		await expect(versions.locator(`option[value="${VERSION_SECRET}"]`)).toBeDisabled();
		await expect(versions.locator(`option[value="${VERSION_SECRET}"]`)).toContainText(
			'takes a secret'
		);
		await expect(versions.locator(`option[value="${VERSION_OLD}"]`)).toContainText('not approved');
		await page.getByLabel('Cooldown: amount').fill('13');
		await page.getByRole('button', { name: 'Create rule' }).click();
		await expect(page.locator('#rule-parameters-error')).toBeVisible();
		await expect(page.locator('#rule-cooldown-error')).toHaveText('Enter from 0 to 12 hours.');
		for (const scheme of ['light', 'dark'] as const) {
			await page.emulateMedia({ colorScheme: scheme });
			await expectAccessible(page, `editor with errors (${scheme})`);
		}
		await page.getByLabel('SVC').fill('Spooler');
		await page.getByLabel('Cooldown: amount').fill('30');
		await page.getByLabel('Cooldown: unit').selectOption('minutes');
		await page.getByRole('button', { name: 'Create rule' }).click();

		await expect(page.getByText('Created “Restart the spooler”.')).toBeVisible();
		expect(created).toEqual([
			{
				name: 'Restart the spooler',
				library: 'tenant',
				script_version_id: VERSION_GOOD,
				parameters: { SVC: 'Spooler' },
				trigger: {
					kind: 'schedule',
					weekdays: ['monday', 'tuesday', 'wednesday', 'thursday', 'friday'],
					local_minute: 150,
					time_zone: 'America/New_York'
				},
				target: { level: 'site', site_id: SITE },
				cooldown_s: 1_800,
				cutoff_runs: 5,
				late_limit_s: 3_600,
				job_life_s: 86_400,
				enabled: true
			}
		]);
		await expect(page.getByRole('heading', { name: 'Restart the spooler' })).toBeFocused();
		await expect(page.getByTestId('rule-next-run')).toHaveText(
			/Jan 5, 2027.*02:30.*\(America\/New_York\)|5 Jan 2027.*02:30.*\(America\/New_York\)/
		);
		await expect(page.locator(`[data-rule-row="${RULE_NEW}"]`)).toContainText(
			'Monday to Friday at 02:30 (America/New_York)'
		);
		await expectAccessible(page, 'the new rule');

		// Turn it off, edit it into an onboarding rule, delete it.
		await page.getByRole('button', { name: 'Disable rule' }).click();
		await expect(page.getByTestId('rule-status')).toHaveText('Disabled');
		await expect(page.getByTestId('rule-next-run')).toHaveText('None while it is off');
		await page.getByRole('button', { name: 'Edit rule' }).click();
		await page.getByLabel('When a device enrolls').check();
		await expect(page.locator('#rule-target-level option')).toHaveCount(2);
		await expect(page.getByLabel('Time of day')).toHaveCount(0);
		await expect(versions).toHaveValue(VERSION_GOOD);
		await page.getByLabel('Enabled').check();
		await page.getByRole('button', { name: 'Save rule' }).click();
		await expect(page.getByText('Saved “Restart the spooler”.')).toBeVisible();
		await expect(page.getByTestId('rule-next-run')).toHaveText('When it is set off');
		await page.getByRole('button', { name: 'Delete rule' }).click();
		await expect(page.getByRole('dialog')).toBeVisible();
		await page.getByRole('button', { name: 'Confirm delete' }).click();
		await expect(page.getByText('This tenant has no rules yet.')).toBeVisible();
		await expect(page.getByTestId('rule-detail')).toHaveCount(0);
		expect(sent.map((call) => `${call.method} ${call.path}`)).toEqual([
			`POST ${RULE_NEW}/disable`,
			`PUT ${RULE_NEW}`,
			`DELETE ${RULE_NEW}`
		]);
		expect(sent[1]?.body).toMatchObject({
			revision: 2,
			rule: { trigger: { kind: 'enrollment' }, parameters: { SVC: 'Spooler' }, enabled: true }
		});

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('says why a rule was stopped and what to do, by keyboard alone, and enables it again', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		const sent = await mount(page, 'tenant_admin', [structuredClone(STOPPED)]);
		await page.goto(`/rules?rule=${RULE_STOPPED}`, { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { level: 2, name: STOPPED.name })).toBeFocused();
		await expect(page.getByTestId('rule-status')).toHaveText('Stopped by the server');
		const stop = page.getByTestId('rule-stop');
		await expect(stop).toContainText('It ran too often for one device within 24 hours');
		await expect(stop).toContainText('What to do: Look at its latest jobs');
		await expect(stop).not.toContainText('loop_cutoff');
		await expect(page.getByTestId('rule-runs')).toContainText('0 jobs made, 1 in the cooldown');
		await expect(page.getByTestId('rule-runs')).toContainText('Stopped the rule');
		for (const scheme of ['light', 'dark'] as const) {
			await page.emulateMedia({ colorScheme: scheme });
			await expectAccessible(page, `a stopped rule (${scheme})`);
		}

		// Escape closes the dialog and changes nothing.
		await page.getByRole('button', { name: 'Delete rule' }).focus();
		await page.keyboard.press('Enter');
		await expect(page.getByRole('dialog')).toBeVisible();
		await page.keyboard.press('Escape');
		await expect(page.getByRole('dialog')).toHaveCount(0);
		await page.getByRole('button', { name: 'Enable rule' }).focus();
		await page.keyboard.press('Enter');
		await expect(page.getByTestId('rule-status')).toHaveText('Enabled');
		await expect(page.getByTestId('rule-stop')).toHaveCount(0);
		await expect(page.getByText('It runs with your authority.')).toBeVisible();
		expect(sent).toEqual([
			{ method: 'POST', path: `${RULE_STOPPED}/enable`, body: { revision: 3 } }
		]);
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('puts a refusal beside its field, and reloads a rule that changed meanwhile', async ({
		page
	}) => {
		const rules = [structuredClone(STOPPED)];
		await mount(page, 'tenant_admin', rules);
		const answers = [
			{ status: 409, error: 'rule_name_taken', message: 'Another rule has this name.' },
			{ status: 409, error: 'rule_changed', message: 'The rule has changed since you read it.' }
		];
		await page.route(`${BASE}/rules/${RULE_STOPPED}`, (route) => {
			const answer = route.request().method() === 'PUT' ? answers.shift() : undefined;
			return answer
				? json(route, { error: answer.error, message: answer.message }, answer.status)
				: route.fallback();
		});
		await page.goto(`/rules?rule=${RULE_STOPPED}`, { waitUntil: 'networkidle' });
		await page.getByRole('button', { name: 'Edit rule' }).click();
		await expect(page.getByRole('note')).toContainText('Saving it clears that');
		await expect(page.locator('#rule-version')).toHaveValue(VERSION_GOOD);
		await page.getByRole('button', { name: 'Save rule' }).click();
		await expect(page.locator('#rule-name-error')).toHaveText('Another rule has this name.');
		await expect(page.getByLabel('Name', { exact: true })).toBeFocused();

		rules[0] = { ...rules[0]!, name: 'Renamed by a colleague', revision: 9 };
		await page.getByRole('button', { name: 'Save rule' }).click();
		await expect(page.getByTestId('rule-editor-error')).toContainText('has changed since');
		await page.getByRole('button', { name: 'Reload rule' }).click();
		await expect(page.getByLabel('Name', { exact: true })).toHaveValue('Renamed by a colleague');
		const put = page.waitForRequest((request) => request.method() === 'PUT');
		await page.getByRole('button', { name: 'Save rule' }).click();
		expect((await put).postDataJSON()).toMatchObject({ revision: 9 });
		await expect(page.getByText('Saved “Renamed by a colleague”.')).toBeVisible();
	});

	for (const role of ['technician', 'auditor'] as const) {
		test(`shows the rules to the role ${role}, and no way to change them`, async ({
			page,
			baseURL
		}) => {
			const seen = watch(page);
			const sent = await mount(page, role, [
				{ ...structuredClone(STOPPED), parameters: role === 'auditor' ? null : { SVC: 'Spooler' } }
			]);
			await page.goto('/rules', { waitUntil: 'networkidle' });
			await page.getByRole('button', { name: /^Open rule/ }).click();
			await expect(page.getByTestId('rule-stop')).toBeVisible();
			await expect(page.getByTestId('rule-parameters')).toContainText(
				role === 'auditor' ? 'your role sees the names only' : 'Spooler'
			);
			for (const label of ['New rule', 'Edit rule', 'Enable rule', 'Delete rule']) {
				await expect(page.getByRole('button', { name: label })).toHaveCount(0);
			}
			await expectAccessible(page, role);
			expect(sent).toEqual([]);
			expect(seen.errors).toEqual([]);
			expect(seen.foreign(baseURL)).toEqual([]);
		});
	}
});
