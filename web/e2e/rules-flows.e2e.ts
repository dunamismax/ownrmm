import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page, type Route } from '@playwright/test';
import type {
	RuleInfo,
	RuleInput,
	RuleRunInfo,
	RuleSignatureInfo,
	SaveRuleRequest,
	ScriptInfo,
	ScriptVersionInfo,
	SessionInfo,
	SigningRequestState,
	TenantInfo,
	TenantSigningInfo
} from '../src/lib/api/types.ts';
import { seedSignedMode } from './lib/signed-mode.ts';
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
const REQUEST = '77777777-7777-4777-8777-777777777771';
const DAY = 24 * 60 * 60 * 1000;
const HOSTILE = '<img src=x onerror=window.__xss=1>';

type Sent = { method: string; path: string; body: unknown };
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
	signature: null,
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
		skipped_ineligible: 0,
		skipped_unsigned: 0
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
		skipped_ineligible: 0,
		skipped_unsigned: 0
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
	const tenant: TenantInfo = {
		id: TENANT,
		name: 'Harbour Clinic',
		archived: false,
		role,
		signed_script_mode: false
	};
	const sent: Sent[] = [];
	await seedSignedMode(page);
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

const signatureOf = (days: number): RuleSignatureInfo => ({
	signed_ms: Date.now(),
	ends_ms: Date.now() + days * DAY,
	key_id: '0123456789abcdef',
	signer: `Ada ${HOSTILE}`,
	every_device: false,
	left_out: 0
});

/** The tenant runs signed scripts only, and the signing tool of the tests does what `state` says. */
async function signedTenant(page: Page, rules: RuleInfo[], sent: Sent[]) {
	const fake: { state: SigningRequestState | 'gone' } = { state: 'waiting' };
	const signing: TenantSigningInfo = {
		signed_script_mode: true,
		key_list: {
			serial: 5,
			signed_ms: Date.now() - DAY,
			expires_ms: Date.now() + 200 * DAY,
			keys: [{ key_id: '0123456789abcdef', name: `Ada ${HOSTILE}` }],
			envelope: '{}'
		}
	};
	const waits = { id: REQUEST, ends_ms: Date.now() + 30 * 60_000, devices: 2 };
	await page.route(`${BASE}/signing`, (route) => json(route, signing));
	await page.route(`${BASE}/signing-requests/**`, (route) => {
		if (route.request().method() === 'POST') return route.fulfill({ status: 204 });
		return fake.state === 'gone'
			? json(route, { error: 'not_found', message: 'Not found.' }, 404)
			: json(route, { ...waits, state: fake.state });
	});
	await page.route(`${BASE}/rules/${RULE_STOPPED}/signing-requests`, async (route) => {
		sent.push({
			method: 'POST',
			path: `${RULE_STOPPED}/signing-requests`,
			body: route.request().postDataJSON()
		});
		return json(route, { ...waits, code: 'K7QF-2MXD' }, 201);
	});
	await page.route(`${BASE}/rules/${RULE_STOPPED}/sign`, (route) => {
		sent.push({
			method: 'POST',
			path: `${RULE_STOPPED}/sign`,
			body: route.request().postDataJSON()
		});
		rules[0] = { ...rules[0]!, enabled: true, stop: null, signature: signatureOf(90), revision: 4 };
		return json(route, rules[0]);
	});
	return fake;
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

	test('MT-169: signs a rule with a code, switches it on, and says when the signature ends', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		const rules: RuleInfo[] = [{ ...structuredClone(STOPPED), stop: null }];
		const sent = await mount(page, 'tenant_admin', rules);
		const fake = await signedTenant(page, rules, sent);
		await page.goto(`/rules?rule=${RULE_STOPPED}`, { waitUntil: 'networkidle' });

		// Without a signature it cannot be enabled, and the list says so too.
		await expect(page.getByTestId('rule-must-sign')).toContainText(
			'Signing the rule switches it on'
		);
		await expect(page.locator(`[data-rule-row="${RULE_STOPPED}"]`)).toContainText('Not signed');
		await expect(page.getByTestId('rule-signature')).toHaveText('Not signed');
		await expect(page.getByRole('button', { name: 'Enable rule' })).toHaveCount(0);
		await page.getByRole('button', { name: 'Sign rule' }).click();
		const form = page.getByTestId('prepare-rule');
		await expect(form).toContainText('the devices that the rule has now');
		await expect(form.getByLabel(/Days until/)).toHaveValue('180');
		await form.getByLabel(/Days until/).fill('366');
		await form.getByRole('button', { name: 'Get a code' }).click();
		await expect(page.locator('#sign-rule-days-error')).toHaveText('Enter from 7 to 365 days.');
		await expect(form.getByLabel(/Days until/)).toBeFocused();
		for (const scheme of ['light', 'dark'] as const) {
			await page.emulateMedia({ colorScheme: scheme });
			await expectAccessible(page, `asking for a signature (${scheme})`);
		}
		await form.getByLabel(/Days until/).fill('90');
		await form.getByRole('button', { name: 'Get a code' }).click();

		const panel = page.getByTestId('sign-rule');
		await expect(panel.getByTestId('signing-code')).toHaveText('K7QF-2MXD');
		await expect(panel).toContainText('Trust what it shows, not this page.');
		await expect(panel).toContainText('for 2 devices');
		await expect(panel.getByTestId('signing-state')).toContainText('Waiting for the signing tool');
		await expectAccessible(page, 'the code for a rule');
		fake.state = 'signed';
		await expect(page.getByTestId('rule-status')).toHaveText('Enabled');
		await expect(page.getByText(/^Signed “.*switched it on/)).toBeVisible();
		await expect(panel).toHaveCount(0);
		await expect(page.getByTestId('rule-signature')).toContainText(`Ada ${HOSTILE}`);
		await expect(page.getByTestId('rule-signature')).toContainText('the devices it had then');
		await expect(page.getByTestId('rule-signature-warning')).toHaveCount(0);
		expect(sent).toEqual([
			{ method: 'POST', path: `${RULE_STOPPED}/signing-requests`, body: { revision: 3, days: 90 } },
			{ method: 'POST', path: `${RULE_STOPPED}/sign`, body: { request_id: REQUEST } }
		]);

		// Near its end, and with devices that came later, it says so. The list too.
		rules[0] = {
			...rules[0]!,
			signature: {
				...rules[0]!.signature!,
				signed_ms: Date.now() - 85 * DAY,
				ends_ms: Date.now() + 5 * DAY,
				left_out: 2
			}
		};
		await page.reload({ waitUntil: 'networkidle' });
		await expect(page.getByTestId('rule-signature-warning')).toContainText(
			'unless it is signed again'
		);
		await expect(page.getByTestId('rule-left-out')).toContainText('2 devices are not covered');
		await expect(page.locator(`[data-rule-row="${RULE_STOPPED}"]`)).toContainText(
			'Signature ends soon'
		);
		await expect(page.getByRole('button', { name: 'Sign it again' })).toBeVisible();
		await expectAccessible(page, 'a signature that ends soon');

		// And at the end it is stopped, with what to do.
		rules[0] = {
			...rules[0]!,
			enabled: false,
			signature: { ...rules[0]!.signature!, ends_ms: Date.now() - DAY },
			stop: { reason: 'signature_ended', stopped_ms: Date.now() - DAY }
		};
		await page.reload({ waitUntil: 'networkidle' });
		await expect(page.getByTestId('rule-stop')).toContainText('Its signature has ended.');
		await expect(page.getByTestId('rule-stop')).toContainText('sign it again');
		await expect(page.getByRole('button', { name: 'Enable rule' })).toHaveCount(0);
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('MT-169: a request that ended or was cancelled changes no rule, and an alert’s rule needs time', async ({
		page
	}) => {
		const rules = [{ ...structuredClone(STOPPED), stop: null, job_life_s: 300 }];
		const sent = await mount(page, 'tenant_admin', rules);
		const fake = await signedTenant(page, rules, sent);
		await page.goto(`/rules?rule=${RULE_STOPPED}`, { waitUntil: 'networkidle' });
		await page.getByRole('button', { name: 'Sign rule' }).click();
		await expect(page.getByTestId('prepare-rule')).toContainText('wait 10 minutes or more');
		await expect(page.getByRole('button', { name: 'Get a code' })).toBeDisabled();
		await page.getByRole('button', { name: 'Do not sign now' }).click();
		await expect(page.getByTestId('prepare-rule')).toHaveCount(0);

		rules[0] = { ...rules[0]!, job_life_s: 600, target: { level: 'tenant' }, target_name: null };
		await page.reload({ waitUntil: 'networkidle' });
		await page.getByRole('button', { name: 'Sign rule' }).click();
		await expect(page.getByTestId('prepare-rule')).toContainText('every device of the tenant');
		fake.state = 'gone';
		await page.getByRole('button', { name: 'Get a code' }).click();
		await expect(page.getByTestId('sign-rule')).toContainText('The rule was not changed.');
		await page.getByTestId('sign-rule').getByRole('button', { name: 'Close' }).click();

		fake.state = 'waiting';
		await page.getByRole('button', { name: 'Sign rule' }).click();
		await page.getByRole('button', { name: 'Get a code' }).click();
		await page.getByRole('button', { name: 'Cancel this request' }).click();
		await expect(page.getByTestId('sign-rule')).toHaveCount(0);
		await expect(page.getByTestId('rule-status')).toHaveText('Disabled');
		expect(sent.filter((one) => one.path.endsWith('/sign'))).toEqual([]);
	});

	test('MT-170: a rule of a tenant that signs is saved switched off, and a change drops the signature', async ({
		page
	}) => {
		const rules: RuleInfo[] = [{ ...structuredClone(STOPPED), stop: null, enabled: true }];
		rules[0]!.signature = signatureOf(180);
		const sent = await mount(page, 'tenant_admin', rules);
		await signedTenant(page, rules, sent);
		const message = 'Save the rule switched off, and then sign it.';
		await page.route(`${BASE}/rules/${RULE_STOPPED}`, (route) => {
			const request = route.request();
			if (request.method() !== 'PUT') return route.fallback();
			const { rule } = request.postDataJSON() as SaveRuleRequest;
			if (rule.enabled) return json(route, { error: 'rule_needs_signature', message }, 409);
			rules[0] = { ...saved(RULE_STOPPED, rule, 4), signature: null };
			return json(route, rules[0]);
		});
		await page.goto(`/rules?rule=${RULE_STOPPED}`, { waitUntil: 'networkidle' });
		await page.getByRole('button', { name: 'Edit rule' }).click();
		await expect(page.getByTestId('rule-editor-signed')).toContainText('has to be signed again');
		await page.getByLabel('SVC').fill('Themes');
		await page.getByRole('button', { name: 'Save rule' }).click();
		await expect(page.getByTestId('rule-editor-error')).toContainText(message);
		await page.getByRole('button', { name: 'Save it switched off' }).click();
		await expect(page.getByText(/It is switched off until somebody signs it/)).toBeVisible();
		await expect(page.getByTestId('rule-signature')).toHaveText('Not signed');

		await page.getByRole('button', { name: 'New rule' }).click();
		await expect(page.getByRole('checkbox', { name: 'Enabled' })).toBeDisabled();
		await expect(page.getByRole('checkbox', { name: 'Enabled' })).not.toBeChecked();
		await expect(page.getByText('The rule is saved switched off.')).toBeVisible();
	});

	/** Holds the answer about signed scripts back until the test lets it go, and makes new rules as the server does. */
	async function lateAnswer(page: Page, rules: RuleInfo[], answer: TenantSigningInfo | null) {
		const made: RuleInput[] = [];
		let release = () => {};
		const held = new Promise<void>((done) => (release = done));
		await page.route(`${BASE}/signing`, async (route) => {
			await held;
			return answer === null
				? json(route, { error: 'unavailable', message: 'The server is busy.' }, 503)
				: json(route, answer);
		});
		await page.route(`${BASE}/rules`, (route) => {
			if (route.request().method() !== 'POST') return route.fallback();
			const input = route.request().postDataJSON() as RuleInput;
			made.push(input);
			if (input.enabled && answer?.signed_script_mode !== false) {
				const message = 'Save the rule switched off, and then sign it.';
				return json(route, { error: 'rule_needs_signature', message }, 409);
			}
			rules.push(saved(RULE_NEW, input, 1));
			return json(route, rules.at(-1), 201);
		});
		return { made, release: () => release() };
	}

	async function fillNewRule(page: Page) {
		await page.goto('/rules', { waitUntil: 'domcontentloaded' });
		await page.getByRole('button', { name: 'New rule' }).click();
		await page.getByLabel('Name', { exact: true }).fill('Nightly tidy');
		await page.locator('#rule-script').selectOption(SCRIPT);
		await page.getByLabel('SVC').fill('Spooler');
	}

	const enabledBox = (page: Page) => page.getByRole('checkbox', { name: 'Enabled' });

	test('MT-170: a form that was opened first follows the answer that the tenant signs', async ({
		page
	}) => {
		const rules: RuleInfo[] = [];
		await mount(page, 'tenant_admin', rules);
		const late = await lateAnswer(page, rules, { signed_script_mode: true, key_list: null });
		await fillNewRule(page);
		late.release();
		await expect(page.getByText('The rule is saved switched off.')).toBeVisible();
		await expect(enabledBox(page)).toBeDisabled();
		await expect(enabledBox(page)).not.toBeChecked();
		await expect(page.getByLabel('Name', { exact: true })).toHaveValue('Nightly tidy');
		await page.getByRole('button', { name: 'Create rule' }).click();
		await expect(page.getByText(/It is switched off until somebody signs it/)).toBeVisible();
		expect(late.made.map((rule) => rule.enabled)).toEqual([false]);
	});

	test('MT-170: for a tenant that does not sign, the late answer leaves the box as it was chosen', async ({
		page
	}) => {
		for (const wanted of [true, false]) {
			await page.unrouteAll({ behavior: 'ignoreErrors' });
			const rules: RuleInfo[] = [];
			await mount(page, 'tenant_admin', rules);
			const late = await lateAnswer(page, rules, { signed_script_mode: false, key_list: null });
			await fillNewRule(page);
			const hint = page.getByTestId('rule-editor-enabled-hint');
			await expect(hint).toContainText('If this tenant runs signed scripts only');
			await enabledBox(page).setChecked(wanted);
			late.release();
			await expect(hint).not.toContainText('If this tenant runs signed scripts only');
			await expect(enabledBox(page)).toBeEnabled();
			await expect(enabledBox(page)).toBeChecked({ checked: wanted });
			await page.getByRole('button', { name: 'Create rule' }).click();
			await expect(page.getByText('Created “Nightly tidy”.')).toBeVisible();
			expect(late.made.map((rule) => rule.enabled)).toEqual([wanted]);
		}
	});

	test('MT-170: without an answer the server decides, and the form offers the way out', async ({
		page
	}) => {
		const rules: RuleInfo[] = [];
		await mount(page, 'tenant_admin', rules);
		const late = await lateAnswer(page, rules, null);
		await fillNewRule(page);
		late.release();
		await expect(page.getByText('The server is busy.')).toBeVisible();
		await expect(enabledBox(page)).toBeChecked();
		await expect(enabledBox(page)).toBeEnabled();
		await page.getByRole('button', { name: 'Create rule' }).click();
		await expect(page.getByTestId('rule-editor-error')).toContainText('Save the rule switched off');
		await page.getByRole('button', { name: 'Save it switched off' }).click();
		await expect(page.getByText('Created “Nightly tidy”.')).toBeVisible();
		expect(late.made.map((rule) => rule.enabled)).toEqual([true, false]);
	});

	test('MT-170: a rule that exists keeps its box, and another tenant’s late answer changes nothing', async ({
		page
	}) => {
		const other = '22222222-2222-4222-8222-222222222222';
		const rules: RuleInfo[] = [{ ...structuredClone(STOPPED), stop: null, enabled: true }];
		await mount(page, 'tenant_admin', rules);
		const late = await lateAnswer(page, rules, { signed_script_mode: true, key_list: null });
		await page.goto(`/rules?rule=${RULE_STOPPED}`, { waitUntil: 'domcontentloaded' });
		await page.getByRole('button', { name: 'Edit rule' }).click();
		await expect(enabledBox(page)).toBeChecked();
		late.release();
		await expect(page.locator(`[data-rule-row="${RULE_STOPPED}"]`)).toContainText('Not signed');
		await expect(enabledBox(page)).toBeChecked();
		await expect(enabledBox(page)).toBeEnabled();

		// The first tenant signs and answers late. The form that is open by then belongs to the second.
		await page.unrouteAll({ behavior: 'ignoreErrors' });
		await mount(page, 'tenant_admin', []);
		await page.route('**/api/v1/session', (route) =>
			json(route, {
				operator: {
					id: OPERATOR,
					email: 'ada@example.test',
					display_name: 'Synthetic Ada',
					is_super_admin: false
				},
				tenants: [
					{ tenant_id: TENANT, name: 'Harbour Clinic', role: 'tenant_admin' },
					{ tenant_id: other, name: 'Quay Dental', role: 'tenant_admin' }
				],
				expires_ms: Date.now() + DAY,
				step_up_until_ms: null
			} satisfies SessionInfo)
		);
		await page.route(`**/api/v1/tenants/${other}/**`, (route) =>
			route.request().url().endsWith('/signing')
				? json(route, { signed_script_mode: false, key_list: null } satisfies TenantSigningInfo)
				: json(route, listOf([]))
		);
		const first = await lateAnswer(page, [], { signed_script_mode: true, key_list: null });
		await page.goto('/rules', { waitUntil: 'domcontentloaded' });
		await page.getByRole('button', { name: 'New rule' }).click();
		await page.getByLabel('Active tenant').selectOption(other);
		await expect(enabledBox(page)).toHaveCount(0);
		await page.getByRole('button', { name: 'New rule' }).click();
		first.release();
		await page.waitForLoadState('networkidle');
		await expect(enabledBox(page)).toBeChecked();
		await expect(enabledBox(page)).toBeEnabled();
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
			for (const label of ['New rule', 'Edit rule', 'Enable rule', 'Sign rule', 'Delete rule']) {
				await expect(page.getByRole('button', { name: label })).toHaveCount(0);
			}
			await expectAccessible(page, role);
			expect(sent).toEqual([]);
			expect(seen.errors).toEqual([]);
			expect(seen.foreign(baseURL)).toEqual([]);
		});
	}
});
