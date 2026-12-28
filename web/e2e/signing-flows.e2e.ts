import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page, type Route } from '@playwright/test';
import type {
	AccountFactors,
	DeviceInfo,
	DeviceInventory,
	DeviceSignedModeInfo,
	DeviceSummary,
	JobInfo,
	RunLibraryScriptRequest,
	ScriptInfo,
	ScriptVersionInfo,
	SessionInfo,
	SignatureWithdrawalInfo,
	SignatureWithdrawalsPage,
	SigningKeyListInfo,
	SigningRequestState,
	StoredTrustChanges,
	TenantInfo,
	TenantSignedModeInfo,
	TenantSigningInfo,
	TenantSummary,
	TrustChangeInfo,
	TrustChangesPage,
	WithdrawnSignatures
} from '../src/lib/api/types.ts';
import { NOTHING_KNOWN } from './lib/rollouts-mock.ts';
import {
	NEVER_SAID,
	NO_CHANGES,
	NO_PCS,
	NO_PROTECTION_EXCEPTIONS,
	NO_TERMINALS,
	NOTHING_TAKEN_BACK
} from './lib/signed-mode.ts';
import { watch, WCAG_TAGS } from './lib/watch.ts';

// Signing on the scripts page (P4.6s, MT-163, MT-164) against made-up answers: who may sign, a list that
// ends or has ended, a file under another root key, what is sent, each state of a request, hostile names,
// and WCAG 2.2 AA in both themes. e2e/signing-server.e2e.ts signs with the real tool.

const TENANT = '11111111-1111-4111-8111-111111111111';
const DEVICE = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd1';
const SCRIPT = '55555555-5555-4555-8555-555555555551';
const VERSION = '66666666-6666-4666-8666-666666666661';
const REQUEST = '77777777-7777-4777-8777-777777777771';
const OPERATOR = '00000000-0000-4000-8000-000000000001';
const BASE = `**/api/v1/tenants/${TENANT}`;
const HOSTILE = '<img src=x onerror=window.__xss=1>';
const DAY = 24 * 60 * 60 * 1000;

const json = (route: Route, body: unknown, status = 200) =>
	route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
const listOf = (items: unknown[]) => ({ items, next_cursor: null });
const refused = (route: Route, status: number, error: string, message = 'Refused.') =>
	json(route, { error, message }, status);

const SCRIPT_INFO: ScriptInfo = {
	id: SCRIPT,
	library: 'tenant',
	name: 'Restart a service',
	description: '',
	created_by: OPERATOR,
	created_ms: Date.UTC(2026, 11, 15),
	archived_ms: null
};
const VERSION_INFO: ScriptVersionInfo = {
	id: VERSION,
	script_id: SCRIPT,
	library: 'tenant',
	version: 1,
	interpreter: 'powershell',
	body: 'Restart-Service $env:SERVICE',
	body_sha256: '1'.repeat(64),
	parameters: [
		{ name: 'SERVICE', type: 'string', description: '', required: true, secret: false },
		{ name: 'TOKEN', type: 'string', description: '', required: true, secret: true }
	],
	os_families: ['windows'],
	timeout_s: 60,
	output_cap_bytes: 65_536,
	approved_for_technicians: true,
	approved_by: OPERATOR,
	approved_ms: Date.UTC(2026, 11, 15),
	created_by: OPERATOR,
	created_ms: Date.UTC(2026, 11, 15)
};

const keyList = (expiresMs: number, serial = 5): SigningKeyListInfo => ({
	serial,
	signed_ms: Date.now() - DAY,
	expires_ms: expiresMs,
	keys: [{ key_id: '0123456789abcdef', name: `Ada ${HOSTILE}` }],
	envelope: '{"purpose":"ownrmm.v1.operator-keys"}'
});

type Fake = {
	/** The server does not say how this tenant runs scripts. */
	unreadable: boolean;
	/** The server does not let the tenant require signatures. */
	refuses: boolean;
	/** The jobs of the request are being made. */
	running: boolean;
	signing: TenantSigningInfo;
	/** What the PCs say, or `null` when the server cannot say it. */
	counts: TenantSignedModeInfo | null;
	state: SigningRequestState | 'gone';
	sent: { path: string; method: string; body: unknown }[];
};

async function mount(
	page: Page,
	signing: TenantSigningInfo,
	role: 'tenant_admin' | 'technician' = 'tenant_admin'
): Promise<Fake> {
	const fake: Fake = {
		signing,
		counts: { ...NO_PCS, unknown: 1 },
		state: 'waiting',
		sent: [],
		unreadable: false,
		refuses: false,
		running: false
	};
	const session: SessionInfo = {
		operator: {
			id: OPERATOR,
			email: 'ada@example.test',
			display_name: 'Synthetic Ada',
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
	const device = {
		id: DEVICE,
		hostname: 'RECEPTION-1',
		connected: true,
		revoked_ms: null
	} as Partial<DeviceSummary>;
	await page.addInitScript(() => localStorage.setItem('ownrmm.session', '1'));
	await page.route('**/api/v1/session', (route) => json(route, session));
	await page.route(BASE, (route) => json(route, tenant));
	await page.route(`${BASE}/devices**`, (route) => json(route, listOf([device])));
	await page.route(`${BASE}/scripts`, (route) => json(route, listOf([SCRIPT_INFO])));
	await page.route(`${BASE}/scripts/${SCRIPT}/versions`, (route) =>
		json(route, listOf([VERSION_INFO]))
	);
	await page.route(`${BASE}/signed-mode`, (route) => {
		if (route.request().method() === 'PUT') {
			const body = route.request().postDataJSON() as { required: boolean };
			fake.sent.push({ path: 'signed-mode', method: 'PUT', body });
			if (fake.refuses) return refused(route, 409, 'signing_no_key_list', 'No list is good now.');
			fake.signing = { ...fake.signing, signed_script_mode: body.required };
			return json(route, fake.signing);
		}
		return fake.counts === null ? refused(route, 503, 'unavailable') : json(route, fake.counts);
	});
	await page.route(`${BASE}/signing`, (route) => {
		if (route.request().method() === 'GET') {
			return fake.unreadable ? refused(route, 503, 'unavailable') : json(route, fake.signing);
		}
		const body = route.request().postDataJSON() as { file: string; replace_root: boolean };
		fake.sent.push({ path: 'signing', method: 'PUT', body });
		if (body.file === 'other root' && !body.replace_root) {
			return refused(route, 409, 'signing_root_differs');
		}
		if (body.file === 'not a list') {
			return refused(route, 400, 'signing_list_file', 'This file is not a list of signing keys.');
		}
		fake.signing = { ...fake.signing, key_list: keyList(Date.now() + 180 * DAY, 6) };
		return json(route, fake.signing);
	});
	await page.route(`${BASE}/terminal-policy`, (route) => json(route, NO_TERMINALS));
	await page.route(`${BASE}/trust-changes`, (route) => json(route, NO_CHANGES));
	await page.route(`${BASE}/signature-withdrawals`, (route) => json(route, NOTHING_TAKEN_BACK));
	await page.route(`${BASE}/protection-exceptions`, (route) =>
		json(route, {
			...NO_PROTECTION_EXCEPTIONS,
			signed_script_mode: fake.signing.signed_script_mode
		})
	);
	const prepared = (route: Route, path: string) => {
		fake.sent.push({ path, method: 'POST', body: route.request().postDataJSON() });
		return json(
			route,
			{ id: REQUEST, code: 'K7QF-2MXD', ends_ms: Date.now() + 30 * 60_000, devices: 1 },
			201
		);
	};
	await page.route(`${BASE}/signing-requests**`, (route) => prepared(route, 'prepare'));
	await page.route(`${BASE}/signing-requests/**`, (route) => {
		const action = new URL(route.request().url()).pathname.split(`${REQUEST}`)[1] ?? '';
		if (action !== '') fake.sent.push({ path: action, method: 'POST', body: null });
		if (action === '/cancel') {
			return fake.running ? refused(route, 409, 'conflict') : route.fulfill({ status: 204 });
		}
		if (fake.state === 'gone') return refused(route, 404, 'not_found');
		if (action === '/run') return json(route, { request_id: REQUEST, jobs: [] }, 201);
		return json(route, {
			id: REQUEST,
			state: fake.state,
			ends_ms: Date.now() + 30 * 60_000,
			devices: 1
		});
	});
	// The last route that fits wins.
	await page.route(`${BASE}/signing-requests/ad-hoc`, (route) =>
		prepared(route, 'prepare one-off')
	);
	await page.route(`${BASE}/jobs**`, (route) => {
		if (route.request().method() === 'GET') return json(route, listOf([]));
		fake.sent.push({ path: 'unsigned', method: 'POST', body: route.request().postDataJSON() });
		return fake.signing.signed_script_mode
			? refused(route, 409, 'signature_required', 'This tenant requires a signature.')
			: json(route, { request_id: REQUEST, jobs: [] }, 201);
	});
	return fake;
}

async function openRunForm(page: Page) {
	await page.goto('/scripts', { waitUntil: 'networkidle' });
	await page.getByRole('button', { name: 'Inspect & run' }).first().click();
	await page.locator('#run-param-SERVICE').fill('Spooler');
	await page.getByRole('checkbox', { name: /RECEPTION-1/ }).check();
}

async function expectAccessible(page: Page, label: string) {
	const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
	expect(results.violations, `${label}: ${JSON.stringify(results.violations, null, 2)}`).toEqual(
		[]
	);
	const state = await page.evaluate(() => ({
		overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
		styles: document.querySelectorAll('[style], style').length,
		injected: document.querySelectorAll('img[src="x"]').length
	}));
	expect(state.overflow, `${label}: horizontal overflow`).toBeLessThanOrEqual(0);
	expect(state, label).toMatchObject({ styles: 0, injected: 0 });
}

const signing = (key_list: SigningKeyListInfo | null, mode = false): TenantSigningInfo => ({
	signed_script_mode: mode,
	key_list
});

test('MT-164: prepares a run without the secret, shows the code to type, and starts it once it is signed', async ({
	page
}) => {
	const seen = watch(page);
	const fake = await mount(page, signing(keyList(Date.now() + 180 * DAY)), 'technician');
	await openRunForm(page);
	// SI-48: the page does not ask for the secret, unless the run is not to be signed.
	await expect(page.locator('#run-param-TOKEN')).toHaveCount(0);
	await expect(page.getByTestId('secrets-in-the-tool')).toBeVisible();
	await page.getByRole('checkbox', { name: 'Run without a signature' }).check();
	await page.locator('#run-param-TOKEN').fill('typed here by habit');
	await expect(page.getByRole('button', { name: 'Run script' })).toBeVisible();
	await page.getByRole('checkbox', { name: 'Run without a signature' }).uncheck();
	await page.getByRole('button', { name: 'Sign and run' }).click();
	const panel = page.getByTestId('sign-run');
	await expect(page.getByTestId('signing-code')).toHaveText('K7QF-2MXD');
	const body = fake.sent[0]?.body as RunLibraryScriptRequest;
	expect(body.parameters).toEqual({ SERVICE: 'Spooler' });
	expect(body.expires_in_s).toBe(259_200);
	// SI-45: nothing here is offered for copying, and the page says to type.
	await expect(panel.getByRole('button', { name: /copy/i })).toHaveCount(0);
	await expect(panel).toContainText('Never paste anything from this page into a command line');
	await expect(page.getByTestId('signing-state')).toHaveText('Waiting for the signing tool.');
	for (const scheme of ['light', 'dark'] as const) {
		await page.emulateMedia({ colorScheme: scheme });
		await expectAccessible(page, `a code, ${scheme}`);
	}
	fake.state = 'opened';
	await expect(page.getByTestId('signing-state')).toContainText('The signing tool has it');
	fake.state = 'signed';
	await expect(panel).toHaveCount(0);
	expect(fake.sent.map((one) => one.path)).toEqual(['prepare', '/run']);
	expect(seen.errors).toEqual([]);
});

test('MT-164: a request that ended says that nothing was started, and one can be cancelled', async ({
	page
}) => {
	const fake = await mount(page, signing(keyList(Date.now() + 180 * DAY)));
	await openRunForm(page);
	await page.getByRole('button', { name: 'Sign and run' }).click();
	await page.getByRole('button', { name: 'Cancel this request' }).click();
	await expect(page.getByTestId('sign-run')).toHaveCount(0);
	expect(fake.sent.at(-1)?.path).toBe('/cancel');
	await page.getByRole('button', { name: 'Sign and run' }).click();
	fake.state = 'gone';
	await expect(page.getByTestId('sign-run')).toContainText('Nothing was started');
	await page.getByRole('button', { name: 'Close' }).click();
	await expect(page.getByRole('button', { name: 'Sign and run' })).toBeVisible();
});

test('MT-164: a cancel that is refused says so, and the page then starts nothing by itself', async ({
	page
}) => {
	const fake = await mount(page, signing(keyList(Date.now() + 180 * DAY)));
	await openRunForm(page);
	await page.getByRole('button', { name: 'Sign and run' }).click();
	fake.running = true;
	await page.getByRole('button', { name: 'Cancel this request' }).click();
	const panel = page.getByTestId('sign-run');
	await expect(panel.getByRole('alert')).toContainText('It was too late to cancel');
	// It looks again by itself. Signatures that are there now start nothing: somebody asked to cancel.
	fake.state = 'signed';
	await expect(panel.getByTestId('signing-state')).toContainText('it is not started from here');
	await expect(panel.getByRole('alert')).toHaveCount(0);
	await expect(panel.getByRole('button', { name: 'Start the script' })).toBeVisible();
	expect(fake.sent.map((one) => one.path)).toEqual(['prepare', '/cancel']);
	// The jobs that another run made are looked up.
	fake.state = 'ran';
	await expect(panel).toHaveCount(0);
	expect(fake.sent.map((one) => one.path)).toEqual(['prepare', '/cancel', '/run']);
});

test('MT-163: nothing can be run until the page knows how this tenant runs scripts', async ({
	page
}) => {
	const fake = await mount(page, signing(keyList(Date.now() + 180 * DAY), true));
	fake.unreadable = true;
	await page.goto('/scripts', { waitUntil: 'networkidle' });
	await page.getByRole('button', { name: 'Inspect & run' }).first().click();
	const alert = page.getByRole('alert').filter({ hasText: 'nothing can be run from here' });
	await expect(alert).toBeVisible();
	await expect(page.locator('#run-param-TOKEN')).not.toBeVisible();
	await expect(page.getByRole('button', { name: 'Run script' })).not.toBeVisible();
	await expectAccessible(page, 'an unknown mode');
	fake.unreadable = false;
	await alert.getByRole('button', { name: 'Try again' }).click();
	await expect(page.getByRole('button', { name: 'Sign and run' })).toBeVisible();
	await expect(page.locator('#run-param-TOKEN')).toHaveCount(0);
	await expect(alert).toHaveCount(0);
});

async function openOneOff(page: Page) {
	await page.goto('/jobs', { waitUntil: 'networkidle' });
	await page.getByRole('button', { name: 'Run ad-hoc script' }).click();
	await page.getByRole('checkbox', { name: /RECEPTION-1/ }).check();
	await page.getByLabel('Script body').fill('whoami');
}

test('MT-168: signs a one-off script without saving it, and never asks for its secret', async ({
	page
}) => {
	const seen = watch(page);
	const fake = await mount(page, signing(keyList(Date.now() + 180 * DAY)));
	await openOneOff(page);
	await expect(page.getByLabel('Queue expiry (seconds)')).toHaveValue('259200');
	for (const [name, value] of [
		['WHO', 'Ada'],
		['TOKEN', '']
	] as const) {
		await page.getByRole('button', { name: 'Add variable' }).click();
		await page.getByLabel('Variable name').last().fill(name);
		if (value !== '') await page.getByLabel('Value', { exact: true }).last().fill(value);
	}
	await page.getByRole('checkbox', { name: 'Secret' }).last().check();
	await expect(page.getByTestId('secret-in-the-tool')).toContainText('signing tool asks');
	await expect(page.getByLabel(/^Value/)).toHaveCount(1);
	for (const scheme of ['light', 'dark'] as const) {
		await page.emulateMedia({ colorScheme: scheme });
		await expectAccessible(page, `a one-off script, ${scheme}`);
	}
	await page.getByRole('button', { name: 'Sign and run' }).click();
	await expect(page.getByTestId('signing-code')).toHaveText('K7QF-2MXD');
	await expect(page.getByRole('heading', { level: 3, name: /Sign this run/ })).toBeVisible();
	await expect(page.getByLabel('Script body')).toBeHidden();
	await expectAccessible(page, 'the code of a one-off script');
	expect(fake.sent).toEqual([
		{
			path: 'prepare one-off',
			method: 'POST',
			body: {
				device_ids: [DEVICE],
				interpreter: 'powershell',
				body: 'whoami',
				args: [],
				env: { WHO: 'Ada' },
				secret_env: ['TOKEN'],
				stdin: null,
				timeout_s: 300,
				output_cap_bytes: 262_144,
				expires_in_s: 259_200
			}
		}
	]);
	fake.state = 'signed';
	await expect.poll(() => fake.sent.at(-1)?.path, { timeout: 10_000 }).toBe('/run');
	await expect(page.getByTestId('sign-run')).toHaveCount(0);
	expect(seen.errors).toEqual([]);
});

test('MT-166, MT-168: a one-off script goes unsigned only where the tenant lets it', async ({
	page
}) => {
	const fake = await mount(page, signing(keyList(Date.now() + 180 * DAY)));
	await openOneOff(page);
	const expiry = page.getByLabel('Queue expiry (seconds)');
	await expect(expiry).toHaveValue('259200');
	await page.getByRole('checkbox', { name: 'Run without a signature' }).check();
	await expect(expiry).toHaveValue('86400');
	await expiry.fill('7200');
	await page.getByRole('checkbox', { name: 'Run without a signature' }).uncheck();
	await expect(expiry).toHaveValue('7200');
	await page.getByRole('checkbox', { name: 'Run without a signature' }).check();
	// Somebody requires signatures while this form is open.
	fake.signing = { ...fake.signing, signed_script_mode: true };
	await page.getByRole('button', { name: 'Queue ad-hoc script' }).click();
	await expect(page.getByRole('alert')).toContainText('requires a signature');
	await expect(page.getByRole('checkbox', { name: 'Run without a signature' })).toHaveCount(0);
	await expect(page.getByRole('button', { name: 'Sign and run' })).toBeVisible();
	await expect(page.getByLabel('Script body')).toHaveValue('whoami');

	// No list, and nothing to sign with.
	fake.signing = signing(null, true);
	await openOneOff(page);
	await expect(page.getByText('has no list of signing keys that is good now')).toBeVisible();
	await expect(page.getByRole('button', { name: /Sign and run|Queue ad-hoc/ })).toHaveCount(0);

	// The server cannot say, so nothing is offered until it can.
	fake.unreadable = true;
	await page.goto('/jobs', { waitUntil: 'networkidle' });
	await page.getByRole('button', { name: 'Run ad-hoc script' }).click();
	await expect(page.getByRole('alert')).toContainText('nothing can be run from here');
	fake.unreadable = false;
	fake.signing = signing(null);
	await page.getByRole('button', { name: 'Try again' }).click();
	await expect(page.getByRole('button', { name: 'Queue ad-hoc script' })).toBeVisible();
	expect(fake.sent.map((one) => one.path)).toEqual(['unsigned']);
});

test('MT-163: says who may sign and when the list ends, and offers a signature only while it is good', async ({
	page
}) => {
	const fake = await mount(page, signing(null));
	await openRunForm(page);
	const keys = page.getByTestId('signing-keys');
	await expect(keys).toContainText('This tenant has no list yet');
	await expect(page.getByRole('button', { name: 'Run script' })).toBeVisible();
	await expect(page.getByRole('button', { name: 'Sign and run' })).toHaveCount(0);
	for (const [ends, words, signable] of [
		[Date.now() - 1, 'This list has ended', false],
		[Date.now() + 20 * DAY, 'This list ends soon', true]
	] as const) {
		fake.signing = signing(keyList(ends));
		await openRunForm(page);
		await expect(keys).toContainText(words);
		await expect(keys).toContainText(`Ada ${HOSTILE}`);
		await expect(page.getByRole('button', { name: 'Sign and run' })).toHaveCount(signable ? 1 : 0);
	}
	await expectAccessible(page, 'the keys');
	// In signed-script mode there is no way around the signature.
	fake.signing = signing(keyList(Date.now() + 180 * DAY), true);
	await openRunForm(page);
	await expect(page.getByRole('checkbox', { name: 'Run without a signature' })).toHaveCount(0);
	await expect(page.getByRole('button', { name: 'Sign and run' })).toBeVisible();
});

test('MT-163: a list under another root key is stored only after somebody has said so', async ({
	page
}) => {
	const fake = await mount(page, signing(keyList(Date.now() + 180 * DAY)));
	await openRunForm(page);
	const keys = page.getByTestId('signing-keys');
	const upload = (text: string) =>
		keys.getByLabel(/Upload a new list/).setInputFiles({
			name: 'key-list.json',
			mimeType: 'application/json',
			buffer: Buffer.from(text)
		});
	await upload('not a list');
	await expect(keys.getByRole('alert')).toContainText('not a list of signing keys');
	await upload('other root');
	await expect(keys.getByRole('alert')).toContainText('another root key');
	await keys.getByRole('button', { name: 'Keep the old one' }).click();
	await expect(keys.getByRole('alert')).toHaveCount(0);
	await upload('other root');
	await keys.getByRole('button', { name: 'Replace the root key' }).click();
	await expect(keys.getByRole('status')).toContainText('Stored the list');
	expect(fake.sent.map((one) => (one.body as { replace_root: boolean }).replace_root)).toEqual([
		false,
		false,
		false,
		true
	]);
});

test('MT-163: a technician sees who may sign and cannot change it', async ({ page }) => {
	await mount(page, signing(keyList(Date.now() + 180 * DAY)), 'technician');
	await page.goto('/scripts', { waitUntil: 'networkidle' });
	const keys = page.getByTestId('signing-keys');
	await expect(keys).toContainText('Ada');
	await expect(keys.getByLabel(/Upload a new list/)).toHaveCount(0);
	await expect(page.getByTestId('require-signatures').getByRole('button')).toHaveCount(0);
});

test('MT-166: requires signatures, and allows unsigned scripts again, only after saying what that does', async ({
	page
}) => {
	const seen = watch(page);
	const fake = await mount(page, signing(null));
	await page.goto('/scripts', { waitUntil: 'networkidle' });
	const panel = page.getByTestId('require-signatures');
	const dialog = page.getByRole('dialog');
	const turnOn = panel.getByRole('button', { name: 'Require a signature on every script' });
	// Without a list nobody could sign anything.
	await expect(turnOn).toBeDisabled();
	await expect(panel).toContainText('changes nothing on a PC');

	fake.signing = signing(keyList(Date.now() + 180 * DAY));
	await page.reload({ waitUntil: 'networkidle' });
	await turnOn.click();
	await expect(dialog).toContainText('Every waiting (queued) unsigned script job is cancelled');
	await expect(dialog).toContainText('Every rule that is not signed stops');
	await expect(dialog).toContainText('Nothing changes on a PC');
	for (const scheme of ['light', 'dark'] as const) {
		await page.emulateMedia({ colorScheme: scheme });
		await expectAccessible(page, `requiring signatures, ${scheme}`);
	}
	await dialog.getByRole('button', { name: 'Cancel' }).click();
	expect(fake.sent).toEqual([]);

	fake.refuses = true;
	await turnOn.click();
	await dialog.getByRole('button', { name: 'Require signatures' }).click();
	await expect(panel.getByRole('alert')).toContainText('No list is good now.');
	await expect(panel).toContainText('Every script, signed or not.');

	fake.refuses = false;
	await turnOn.click();
	await dialog.getByRole('button', { name: 'Require signatures' }).click();
	await expect(panel.getByRole('status')).toContainText('now sends only signed scripts');
	await expect(panel).toContainText('A rule runs once somebody has signed it');

	await panel.getByRole('button', { name: 'Allow scripts without a signature' }).click();
	await expect(dialog).toContainText('unsigned scripts can be queued and sent again');
	await expect(dialog).toContainText('Any unexpired unsigned script job still waiting');
	await expect(dialog).toContainText('Nothing changes on a PC');
	await dialog.getByRole('button', { name: 'Allow them' }).click();
	await expect(panel.getByRole('status')).toContainText('without a signature again');
	expect(fake.sent.map((one) => one.body)).toEqual([
		{ required: true },
		{ required: true },
		{ required: false }
	]);
	expect(seen.errors.filter((error) => !error.includes('409'))).toEqual([]);
});

test('MT-165, SI-38: counts what the PCs say, and calls none of them protected', async ({
	page
}) => {
	const seen = watch(page);
	const fake = await mount(page, signing(keyList(Date.now() + 180 * DAY)));
	fake.counts = { ...NO_PCS, not_in_mode: 7, needs_repair: 1, not_enforcing: 3, older_list: 2 };
	await page.goto('/scripts', { waitUntil: 'networkidle' });
	const counts = page.getByTestId('signed-mode-counts');
	// Those that need somebody come first, and a state that no PC is in is left out.
	await expect(counts.getByRole('listitem')).toHaveText([
		'1 Needs somebody at the PC',
		'3 Agent too old to check signatures',
		'7 Not in signed-script mode',
		'2 of them with an older list of signing keys'
	]);
	for (const scheme of ['light', 'dark'] as const) {
		await page.emulateMedia({ colorScheme: scheme });
		await expectAccessible(page, `the counts, ${scheme}`);
	}
	// A new list may change what they hold.
	fake.counts = { ...NO_PCS };
	await page.getByLabel('Upload a new list (key-list.json)').setInputFiles({
		name: 'key-list.json',
		mimeType: 'application/json',
		buffer: Buffer.from('a list')
	});
	await expect(counts).toContainText('This tenant has no PCs.');
	expect(seen.errors).toEqual([]);

	fake.counts = null;
	await page.reload({ waitUntil: 'networkidle' });
	await expect(counts).toContainText('Could not read what the PCs say.');
});

function trustChange(edit: Partial<TrustChangeInfo>): TrustChangeInfo {
	return {
		device_id: DEVICE,
		hostname: 'RECEPTION-1',
		site_name: 'Front desk',
		kind: 'leave',
		state: 'waiting',
		signed_ms: Date.now() - DAY,
		stored_ms: Date.now() - DAY,
		sent_ms: null,
		expires_ms: Date.now() + 6 * DAY,
		done_ms: null,
		reason: null,
		detail: null,
		...edit
	};
}

test('MT-174, MT-175: trust changes are carried, listed by the PC that said so, and taken off', async ({
	page
}) => {
	const seen = watch(page);
	const fake = await mount(page, signing(keyList(Date.now() + 180 * DAY)));
	const second = '99999999-9999-4999-8999-999999999999';
	let shown: TrustChangesPage = NO_CHANGES;
	let answer: StoredTrustChanges = {
		kind: 'leave',
		expires_ms: Date.now() + 7 * DAY,
		stored: 2,
		left_out: [{ device_id: DEVICE, hostname: 'SERVER-9', reason: 'wrong_hostname' }],
		removals: [{ device_id: second, hostname: 'RECEPTION-2' }]
	};
	const asked: string[] = [];
	await page.route(`${BASE}/trust-changes**`, (route) => {
		const url = new URL(route.request().url());
		if (route.request().method() === 'GET') {
			asked.push(url.search);
			return json(route, shown);
		}
		const body = route.request().postDataJSON() as { file: string };
		fake.sent.push({ path: 'trust-changes', method: 'POST', body });
		return body.file === 'too early'
			? refused(route, 409, 'trust_changes_root_first', "Upload the new root key's list first.")
			: json(route, answer);
	});
	await page.route(`${BASE}/trust-changes/pcs`, (route) =>
		json(route, { file: '{"format":1}', pcs: 2 })
	);
	await page.route(`${BASE}/trust-changes/*/cancel`, (route) => {
		fake.sent.push({ path: 'cancel', method: 'POST', body: null });
		shown = NO_CHANGES;
		return route.fulfill({ status: 204 });
	});
	await page.goto('/scripts', { waitUntil: 'networkidle' });
	const panel = page.getByTestId('trust-changes');
	await expect(panel.getByTestId('trust-change-counts')).toHaveCount(0);
	const arriving = page.waitForEvent('download');
	await panel.getByRole('button', { name: 'Download the file of PCs' }).click();
	const download = await arriving;
	expect(download.suggestedFilename()).toBe('pcs.json');
	await expect(panel.getByRole('status')).toHaveText('The file has 2 PCs.');

	const upload = (text: string) =>
		panel.getByLabel('Upload signed changes').setInputFiles({
			name: 'trust-changes-1.json',
			mimeType: 'application/json',
			buffer: Buffer.from(text)
		});
	await upload('too early');
	await expect(panel.getByRole('alert')).toHaveText("Upload the new root key's list first.");
	const [waits, refuses] = [
		trustChange({ sent_ms: Date.now(), reason: 'expired', detail: 'wall' }),
		trustChange({
			device_id: second,
			hostname: '<b>RECEPTION-2</b>',
			state: 'refused',
			reason: 'wrong_hostname'
		})
	];
	shown = { ...NO_CHANGES, waiting: 1, refused: 1, items: [waits], next_cursor: DEVICE };
	await upload('signed');
	const stored = panel.getByTestId('stored-trust-changes');
	await expect(stored).toContainText('Leaves signed-script mode: stored for 2 PCs.');
	await expect(stored).toContainText('it runs whatever this server sends');
	await expect(stored).toContainText('The agent will be removed');
	await expect(stored.getByRole('listitem')).toHaveText([
		'RECEPTION-2',
		'SERVER-9: The PC has another name now. Make a new file of PCs and sign again.'
	]);
	await expect(panel.getByTestId('trust-change-counts').getByRole('listitem')).toHaveText([
		'1 refused',
		'1 waiting'
	]);
	const first = panel.locator(`[data-trust-change="${DEVICE}"]`);
	await expect(first).toContainText("By the PC's own clock it has ended. Check that clock.");
	shown = { ...shown, items: [refuses], next_cursor: null };
	await panel.getByRole('button', { name: 'Show more changes' }).click();
	await expect(first).toBeVisible();
	await expect(panel.locator(`[data-trust-change="${second}"]`)).toContainText(
		'<b>RECEPTION-2</b>'
	);
	expect(asked.at(-1)).toBe(`?after=${DEVICE}`);
	for (const scheme of ['light', 'dark'] as const) {
		await page.emulateMedia({ colorScheme: scheme });
		await expectAccessible(page, `trust changes, ${scheme}`);
	}
	await panel.getByLabel('Show').selectOption('refused');
	await expect(first).toHaveCount(0);
	expect(asked.at(-1)).toBe('?state=refused');

	await panel.getByRole('button', { name: /Take off the change for/ }).click();
	const dialog = page.getByRole('dialog');
	await expect(dialog).toContainText(
		'Whoever has the file or a backup of this server still has it'
	);
	await dialog.getByRole('button', { name: 'Take it off' }).click();
	await expect(panel.getByRole('status').first()).toContainText('Taken off this server');
	await expect(panel.getByTestId('trust-change-counts')).toHaveCount(0);
	expect(fake.sent.map((sent) => sent.path)).toEqual(['trust-changes', 'trust-changes', 'cancel']);

	// A new root key says nothing about leaving.
	answer = { ...answer, kind: 'replace_root', stored: 1, left_out: [], removals: [] };
	await upload('signed');
	await expect(stored).toContainText('Trusts another root key: stored for 1 PC.');
	await expect(stored).not.toContainText('runs whatever this server sends');
	expect(seen.errors.filter((error) => !error.includes('409'))).toEqual([]);

	// Who may not store may still look.
	await mount(page, signing(keyList(Date.now() + 180 * DAY)), 'technician');
	await page.reload({ waitUntil: 'networkidle' });
	await expect(panel.getByRole('button', { name: 'Download the file of PCs' })).toBeVisible();
	await expect(panel.getByLabel('Upload signed changes')).toHaveCount(0);
});

test('MT-177, SI-105: what was taken back is stored, and only the PCs say who has it', async ({
	page
}) => {
	const seen = watch(page);
	await mount(page, signing(keyList(Date.now() + 180 * DAY)));
	const second = '99999999-9999-4999-8999-999999999999';
	const taken = (edit: Partial<SignatureWithdrawalInfo>): SignatureWithdrawalInfo => ({
		id: REQUEST,
		device_id: null,
		job_id: null,
		rule_id: SCRIPT,
		name: '<b>Nightly</b>',
		withdrawn_signed_ms: Date.now() - DAY,
		ends_ms: Date.now() + 90 * DAY,
		signed_ms: Date.now() - DAY,
		signer: 'Ada',
		key_id: '0123456789abcdef',
		stored_ms: Date.now(),
		accepted: 1,
		pending: 1,
		outside: 2,
		unknown: 0,
		other_tenant: 0,
		pending_pcs: [{ device_id: DEVICE, hostname: 'RECEPTION-1', reason: 'no_room' }],
		...edit
	});
	let shown: SignatureWithdrawalsPage = NOTHING_TAKEN_BACK;
	const asked: string[] = [];
	const sent: string[] = [];
	await page.route(`${BASE}/signature-withdrawals**`, (route) => {
		if (route.request().method() === 'GET') {
			asked.push(new URL(route.request().url()).search);
			return json(route, shown);
		}
		const { file } = route.request().postDataJSON() as { file: string };
		sent.push(file);
		if (file === 'not one') {
			return refused(route, 400, 'withdrawals_file', 'This file takes back no signature.');
		}
		return json(route, {
			stored: 2,
			over: 1,
			no_such_pc: 0,
			cancelled_jobs: 1,
			rules: [
				{ rule_id: SCRIPT, name: '<b>Nightly</b>', outcome: 'stopped' },
				{ rule_id: second, name: null, outcome: 'unknown' }
			]
		} satisfies WithdrawnSignatures);
	});
	await page.route(`${BASE}/signature-withdrawals/statements`, (route) =>
		json(route, { file: '{"format":1}', statements: 3, left_out: 4 })
	);
	await page.goto('/scripts', { waitUntil: 'networkidle' });
	const panel = page.getByTestId('taken-back');
	await expect(panel).toContainText('A PC refuses the script only once it has the withdrawal.');
	await expect(panel.locator('[data-withdrawal]')).toHaveCount(0);
	const arriving = page.waitForEvent('download');
	await panel.getByRole('button', { name: 'Download what is signed' }).click();
	expect((await arriving).suggestedFilename()).toBe('signed-statements.json');
	await expect(panel.getByRole('status')).toHaveText(
		'The file has 3 signatures. 4 more did not fit.'
	);

	const upload = (text: string) =>
		panel.getByLabel(/upload what was taken back/).setInputFiles({
			name: 'taken-back-1.json',
			mimeType: 'application/json',
			buffer: Buffer.from(text)
		});
	await upload('not one');
	await expect(panel.getByRole('alert')).toHaveText('This file takes back no signature.');
	const left = taken({
		id: second,
		rule_id: null,
		device_id: DEVICE,
		job_id: SCRIPT,
		name: 'LAB-2',
		signer: null,
		outside: 0
	});
	shown = { items: [taken({}), left], next_cursor: second };
	await upload('signed');
	const stored = panel.getByTestId('stored-withdrawals');
	await expect(stored).toContainText('Stored. Each PC gets it as soon as it is connected.');
	await expect(stored).toContainText('1 job was cancelled here.');
	await expect(stored).toContainText('1 of what the file takes back had ended already.');
	await expect(stored.getByRole('listitem')).toHaveText([
		'<b>Nightly</b> is stopped. It needs a new signature to run again.',
		'This server does not know the rule. Its PCs are told all the same.'
	]);
	const rule = panel.locator(`[data-withdrawal="${REQUEST}"]`);
	await expect(rule).toContainText('The rule <b>Nightly</b>');
	await expect(rule).toContainText('1 of 2 PCs have it');
	await expect(rule).toContainText('2 PCs are not in signed-script mode and check no signature.');
	await expect(rule).toContainText('RECEPTION-1: remembers too many rules already');
	const run = panel.locator(`[data-withdrawal="${second}"]`);
	await expect(run).toContainText('A script on LAB-2');
	await expect(run).toContainText('Take it back once more with another key.');
	for (const scheme of ['light', 'dark'] as const) {
		await page.emulateMedia({ colorScheme: scheme });
		await expectAccessible(page, `taken back, ${scheme}`);
	}
	const unknownId = '88888888-8888-4888-8888-888888888888';
	const emptyId = '77777777-7777-4777-8777-777777777777';
	shown = {
		items: [
			taken({ id: DEVICE, pending: 0, pending_pcs: [], outside: 0 }),
			taken({
				id: unknownId,
				name: 'Offline rule',
				accepted: 0,
				pending: 0,
				outside: 0,
				unknown: 2,
				other_tenant: 1,
				signer: null,
				pending_pcs: []
			}),
			taken({
				id: emptyId,
				name: 'Empty tenant rule',
				accepted: 0,
				pending: 0,
				outside: 0,
				unknown: 0,
				other_tenant: 0,
				pending_pcs: []
			})
		],
		next_cursor: null
	};
	await panel.getByRole('button', { name: 'Show older ones' }).click();
	await expect(panel.locator('[data-withdrawal]')).toHaveCount(5);
	await expect(panel.locator(`[data-withdrawal="${DEVICE}"]`)).toContainText('1 PC has it');
	const unknownRow = panel.locator(`[data-withdrawal="${unknownId}"]`);
	await expect(unknownRow.locator('.badge-critical')).toHaveText('2 PCs have not said');
	await expect(unknownRow).toContainText(
		'2 PCs have not said whether they are in signed-script mode.'
	);
	await expect(unknownRow).toContainText(
		'The key that signed this has left the list, so any of them that are in the mode would not be sent it. Take it back once more with another key.'
	);
	await expect(unknownRow).toContainText(
		"1 PC trusts another tenant's anchor, so this withdrawal is not sent there."
	);
	await expect(panel.locator(`[data-withdrawal="${emptyId}"]`)).toContainText('No active PCs');
	expect(asked.at(-1)).toBe(`?after=${second}`);
	expect(sent).toEqual(['not one', 'signed']);
	expect(seen.errors.filter((error) => !error.includes('400'))).toEqual([]);

	// A technician may take back too. Whoever only reads does not see it.
	await mount(page, signing(keyList(Date.now() + 180 * DAY)), 'technician');
	await page.reload({ waitUntil: 'networkidle' });
	await expect(panel.getByLabel(/upload what was taken back/)).toBeVisible();
});

test('MT-165, SI-38: a device page says what the PC said last, and shows no key', async ({
	page
}) => {
	const seen = watch(page);
	await mount(page, signing(null));
	const device = {
		id: DEVICE,
		site_id: '22222222-2222-4222-8222-222222222222',
		hostname: 'RECEPTION-1',
		os_family: 'windows',
		os_version: null,
		arch: null,
		agent_version: null,
		connected: true,
		last_seen_ms: Date.now(),
		enrolled_ms: Date.now() - DAY,
		revoked_ms: null,
		enrollment_token_id: null,
		capabilities: {},
		reported_policy_sha256: null,
		last_protocol_version: 1
	} as unknown as DeviceInfo;
	const inventory: DeviceInventory = {
		device_id: DEVICE,
		site_id: device.site_id,
		connected: true,
		last_seen_ms: null,
		hardware: null,
		os: null,
		network: null,
		software: null,
		services: null,
		accounts: null,
		readiness: null
	};
	let info: DeviceSignedModeInfo | null = NEVER_SAID;
	await page.route(`${BASE}/sites`, (route) => json(route, listOf([])));
	await page.route(`${BASE}/devices/${DEVICE}`, (route) => json(route, device));
	await page.route(`${BASE}/devices/${DEVICE}/inventory`, (route) => json(route, inventory));
	await page.route(`${BASE}/devices/${DEVICE}/agent-update`, (route) => json(route, NOTHING_KNOWN));
	await page.route(`${BASE}/devices/${DEVICE}/signed-mode`, (route) =>
		info === null ? refused(route, 503, 'unavailable') : json(route, info)
	);
	const panel = page.getByTestId('device-signed-mode');
	const anchored = {
		enforces_protection: false,
		reported_ms: Date.now() - 60_000,
		list_serial: 5,
		list_expires_ms: Date.now() + 90 * DAY,
		newest_list: true,
		mark_ms: 0,
		change: null
	};
	const cases: [DeviceSignedModeInfo, string, string][] = [
		[NEVER_SAID, 'Has not said', 'older version'],
		[{ ...NEVER_SAID, state: 'not_in_mode', reported_ms: 1 }, 'Not in', 'signed or not'],
		[{ ...anchored, state: 'needs_repair' }, 'Needs somebody', 'starts a new record on the PC'],
		[{ ...anchored, state: 'other_anchor', newest_list: null }, 'another root key', 'no script'],
		[{ ...anchored, state: 'not_enforcing' }, 'too old', 'refuses every script'],
		[{ ...anchored, state: 'no_key_list', newest_list: false }, 'No list', 'an older list'],
		[{ ...anchored, state: 'contained' }, 'Runs only signed scripts', 'The PC says']
	];
	for (const [answer, label, detail] of cases) {
		info = answer;
		await page.goto(`/devices/${TENANT}/${DEVICE}`, { waitUntil: 'networkidle' });
		await expect(panel.locator('.badge').first()).toContainText(label);
		await expect(panel).toContainText(detail);
	}
	info = {
		...anchored,
		state: 'other_anchor',
		change: trustChange({ state: 'waiting', kind: 'replace_root' })
	};
	await page.goto(`/devices/${TENANT}/${DEVICE}`, { waitUntil: 'networkidle' });
	await expect(panel.getByTestId('device-trust-change')).toHaveText(
		'Signed by the root holder: Trusts another root key. Waiting. The PC gets it as soon as it is connected.'
	);
	for (const scheme of ['light', 'dark'] as const) {
		await page.emulateMedia({ colorScheme: scheme });
		await expectAccessible(page, `a device, ${scheme}`);
	}
	expect(seen.errors).toEqual([]);
	info = null;
	await page.reload({ waitUntil: 'networkidle' });
	await expect(panel).toContainText('Could not read what this PC says');
});

test('MT-210, SI-110: a code for what is taken back is shown, watched and cancelled', async ({
	page
}) => {
	const seen = watch(page);
	await mount(page, signing(keyList(Date.now() + 180 * DAY)));
	const calls: string[] = [];
	let state: SigningRequestState = 'waiting';
	await page.route(`${BASE}/signature-withdrawals/code`, (route) => {
		calls.push('code');
		return json(
			route,
			{ id: REQUEST, code: 'K7QF-2MXD', ends_ms: Date.now() + 1_800_000, devices: 0 },
			201
		);
	});
	await page.route(`${BASE}/signing-requests/${REQUEST}**`, (route) => {
		if (route.request().url().endsWith('/cancel')) {
			calls.push('cancel');
			return route.fulfill({ status: 204 });
		}
		return json(route, { id: REQUEST, state, ends_ms: Date.now() + 1_800_000, devices: 0 });
	});
	await page.goto('/scripts', { waitUntil: 'networkidle' });
	const panel = page.getByTestId('taken-back');
	const ask = panel.getByRole('button', { name: 'Get a code for the signing tool' });
	await ask.click();
	await expect(panel.getByTestId('signing-code')).toHaveText('K7QF-2MXD');
	await expect(panel).toContainText('ownrmm-cli signing take-back');
	await expect(panel).toContainText('once, and only while you stay signed in.');
	await expect(panel.getByTestId('signing-state')).toHaveText('Waiting for the signing tool.');
	// The upload stays beside it.
	await expect(panel.getByLabel(/upload what was taken back/)).toBeVisible();
	for (const scheme of ['light', 'dark'] as const) {
		await page.emulateMedia({ colorScheme: scheme });
		await expectAccessible(page, `a code to take back, ${scheme}`);
	}
	await panel.getByRole('button', { name: 'Cancel this request' }).click();
	await expect(ask).toBeVisible();

	// The tool hands it in, and the page says so and starts nothing.
	await ask.click();
	await expect(panel.getByTestId('signing-code')).toBeVisible();
	state = 'ran';
	await expect(panel.getByRole('status')).toContainText(
		'If nothing new is listed, nothing was stored.'
	);
	await expect(panel.getByTestId('signing-code')).toHaveCount(0);
	expect(calls).toEqual(['code', 'cancel', 'code']);
	expect(seen.errors).toEqual([]);
});

test('MT-277: creates signed-mode tenant by default, warns and requires step-up on opt-out, and shows overview walkthrough', async ({
	page
}) => {
	const seen = watch(page);
	const SIGNED_TENANT = '22222222-2222-4222-8222-222222222222';
	const UNSIGNED_TENANT = '33333333-3333-4333-8333-333333333333';
	let steppedUp = false;
	const createdPayloads: unknown[] = [];
	const tenants: TenantSummary[] = [];
	const tenantInfos: Record<string, TenantInfo> = {};

	const session = (): SessionInfo => ({
		operator: {
			id: OPERATOR,
			email: 'ada@example.test',
			display_name: 'Synthetic Ada',
			is_super_admin: true
		},
		tenants: [],
		expires_ms: Date.now() + 12 * 60 * 60 * 1000,
		step_up_until_ms: steppedUp ? Date.now() + 5 * 60 * 1000 : null
	});
	const factors: AccountFactors = { password: true, totp: true, passkeys: [] };

	await page.addInitScript(() => localStorage.setItem('ownrmm.session', '1'));
	await page.route('**/api/v1/**', (route) => refused(route, 404, 'unmocked'));
	await page.route('**/api/v1/session', (route) => json(route, session()));
	await page.route('**/api/v1/account/factors', (route) => json(route, factors));
	await page.route('**/api/v1/session/step-up', (route) => {
		steppedUp = true;
		return json(route, session());
	});
	await page.route('**/api/v1/tenants', (route) => {
		if (route.request().method() === 'GET') {
			return json(route, listOf(tenants));
		}
		const body = route.request().postDataJSON() as { name: string; signed_script_mode?: boolean };
		createdPayloads.push(body);
		if (body.signed_script_mode === false && !steppedUp) {
			return refused(route, 403, 'step_up_required', 'Fresh verification required.');
		}
		const signedMode = body.signed_script_mode ?? true;
		const id = signedMode ? SIGNED_TENANT : UNSIGNED_TENANT;
		const info: TenantInfo = {
			id,
			name: body.name,
			archived: false,
			role: 'super_admin',
			signed_script_mode: signedMode
		};
		tenantInfos[id] = info;
		tenants.push({
			id,
			name: body.name,
			archived: false,
			sites: 0,
			devices: 0,
			signed_script_mode: signedMode
		});
		return json(route, info, 201);
	});
	await page.route('**/api/v1/tenants/*', (route) => {
		const id = new URL(route.request().url()).pathname.split('/').at(-1) ?? '';
		const info = tenantInfos[id];
		return info ? json(route, info) : refused(route, 404, 'not_found');
	});
	await page.route('**/api/v1/tenants/*/signing', (route) => {
		const id = new URL(route.request().url()).pathname.split('/').at(-2) ?? '';
		const info = tenantInfos[id];
		return json(route, {
			signed_script_mode: info?.signed_script_mode ?? true,
			key_list: null
		} satisfies TenantSigningInfo);
	});

	await page.goto('/', { waitUntil: 'networkidle' });
	await expect(page.getByText('New tenants start in signed-script mode.')).toBeVisible();
	const optOut = page.getByRole('checkbox', { name: 'Create without signed-script mode' });
	await expect(optOut).not.toBeChecked();
	await expect(page.getByTestId('create-tenant-unsigned-warning')).toHaveCount(0);

	// 1. Default creation omits signed_script_mode, needs no step-up, and shows the overview walkthrough.
	await page.getByLabel('Tenant name').fill('Signed Clinic');
	await page.getByRole('button', { name: 'Create tenant' }).click();
	await expect(page.getByText('Tenant "Signed Clinic" created.')).toBeVisible();
	await expect(page.getByTestId('tenant-signed-mode-badge')).toHaveText('Signed scripts');

	const walkthrough = page.getByTestId('signing-walkthrough');
	await expect(walkthrough).toBeVisible();
	await expect(walkthrough.getByTestId('walkthrough-tenant-id')).toHaveText(SIGNED_TENANT);
	await expect(walkthrough.getByTestId('walkthrough-trust-warning')).toContainText(
		'Never trust a trust line shown by a server'
	);
	await expect(walkthrough.getByTestId('walkthrough-step-1')).toContainText(
		'ownrmm-cli signing new-root'
	);
	await expect(walkthrough.getByTestId('walkthrough-step-2')).toContainText(
		'ownrmm-cli signing new-key'
	);
	await expect(walkthrough.getByTestId('walkthrough-step-3')).toContainText('contained');
	await expect(walkthrough.getByTestId('walkthrough-step-4')).toContainText('ownrmm-cli sign');
	await expect(walkthrough.getByRole('link', { name: 'Sites & tokens' })).toHaveAttribute(
		'href',
		'/sites'
	);
	await expect(walkthrough.getByRole('link', { name: 'Devices' })).toHaveAttribute(
		'href',
		'/devices'
	);
	for (const scheme of ['light', 'dark'] as const) {
		await page.emulateMedia({ colorScheme: scheme });
		await expectAccessible(page, `overview walkthrough, ${scheme}`);
	}

	// 2. Opt-out reveals plain warning, requires step-up, submits signed_script_mode: false, and resets checkbox.
	await optOut.check();
	const warning = page.getByTestId('create-tenant-unsigned-warning');
	await expect(warning).toBeVisible();
	await expect(warning).toContainText('arbitrary unsigned scripts');
	await expect(warning).toContainText('interactive terminals as SYSTEM');
	await expect(warning).toContainText('Fresh step-up verification is required');
	for (const scheme of ['light', 'dark'] as const) {
		await page.emulateMedia({ colorScheme: scheme });
		await expectAccessible(page, `tenant opt-out warning, ${scheme}`);
	}

	await page.getByLabel('Tenant name').fill('Unsigned Lab');
	await page.getByRole('button', { name: 'Create tenant' }).click();
	const stepUpDialog = page.getByRole('dialog');
	await expect(stepUpDialog).toBeVisible();
	await expect(stepUpDialog).toContainText('create a tenant without signed-script mode');
	await stepUpDialog.getByLabel('Six-digit authenticator code').fill('123456');
	await stepUpDialog.getByRole('button', { name: 'Verify code' }).click();
	await expect(stepUpDialog).toBeHidden();

	await expect(page.getByText('Tenant "Unsigned Lab" created.')).toBeVisible();
	await expect(optOut).not.toBeChecked();
	await expect(page.getByTestId('tenant-signed-mode-badge')).toHaveText('Unsigned scripts allowed');
	await expect(page.getByTestId('signing-walkthrough')).toHaveCount(0);

	// All tenants table displays signed-script status for each tenant.
	const table = page.getByRole('table');
	await expect(table.locator('tbody tr', { hasText: 'Signed Clinic' })).toContainText(
		'Signed scripts'
	);
	await expect(table.locator('tbody tr', { hasText: 'Unsigned Lab' })).toContainText(
		'Unsigned scripts allowed'
	);
	expect(createdPayloads).toEqual([
		{ name: 'Signed Clinic' },
		{ name: 'Unsigned Lab', signed_script_mode: false },
		{ name: 'Unsigned Lab', signed_script_mode: false }
	]);
	expect(seen.errors.filter((error) => !error.includes('403'))).toEqual([]);
});

test('MT-277: SigningWalkthrough progresses in SigningKeysPanel and passes WCAG 2.2 AA in light and dark themes', async ({
	page
}) => {
	const seen = watch(page);
	const fake = await mount(page, signing(null, true));
	await page.goto('/scripts', { waitUntil: 'networkidle' });

	const keys = page.getByTestId('signing-keys');
	const walkthrough = keys.getByTestId('signing-walkthrough');
	await expect(walkthrough).toBeVisible();
	await expect(walkthrough).toContainText('This tenant has no list yet');
	await expect(walkthrough.getByTestId('walkthrough-tenant-id')).toHaveText(TENANT);
	await expect(walkthrough.getByTestId('walkthrough-trust-warning')).toContainText(
		'Never trust a trust line shown by a server'
	);
	await expect(walkthrough.getByTestId('walkthrough-step-1')).toContainText('Next');
	await expect(walkthrough.getByTestId('walkthrough-step-2')).toContainText('Pending');
	for (const scheme of ['light', 'dark'] as const) {
		await page.emulateMedia({ colorScheme: scheme });
		await expectAccessible(page, `signing keys walkthrough without list, ${scheme}`);
	}

	// Uploading the first key list marks steps 1 & 2 done while step 3 awaits a contained PC.
	await keys.getByLabel(/Upload a new list/).setInputFiles({
		name: 'key-list.json',
		mimeType: 'application/json',
		buffer: Buffer.from('a list')
	});
	await expect(walkthrough.getByTestId('walkthrough-step-1')).toContainText('Done');
	await expect(walkthrough.getByTestId('walkthrough-step-2')).toContainText('Done');
	await expect(walkthrough.getByTestId('walkthrough-step-3')).toContainText('Next');
	for (const scheme of ['light', 'dark'] as const) {
		await page.emulateMedia({ colorScheme: scheme });
		await expectAccessible(page, `signing keys walkthrough awaiting contained PC, ${scheme}`);
	}

	// Once at least one PC reports contained and a key list is stored, the walkthrough hides.
	fake.counts = { ...NO_PCS, contained: 1 };
	await page.reload({ waitUntil: 'networkidle' });
	await expect(keys.getByTestId('signing-walkthrough')).toHaveCount(0);
	expect(seen.errors).toEqual([]);
});

test('MT-279: job detail and list display durable signer provenance as plain text for every role', async ({
	page
}) => {
	const seen = watch(page);
	const JOB_SIGNED = '88888888-8888-4888-8888-888888888881';
	const JOB_REMOVED = '88888888-8888-4888-8888-888888888882';
	const JOB_UNSIGNED = '88888888-8888-4888-8888-888888888883';
	const JOB_RESTART = '88888888-8888-4888-8888-888888888884';
	const NOW = Date.UTC(2026, 11, 28, 12, 0, 0);

	const baseJob = (id: string, overrides: Partial<JobInfo>): JobInfo => ({
		id,
		device_id: DEVICE,
		author_operator_id: OPERATOR,
		rule_id: null,
		tenant_script_version_id: VERSION,
		global_script_version_id: null,
		request_id: null,
		state: 'finished',
		kind: 'script',
		updates: null,
		restart: null,
		interpreter: 'powershell',
		body_sha256: '1'.repeat(64),
		timeout_s: 60,
		output_cap_bytes: 65_536,
		created_ms: NOW,
		expires_ms: NOW + DAY,
		started_ms: NOW + 1_000,
		finished_ms: NOW + 2_000,
		cancelled_ms: null,
		exit_code: 0,
		output_kept_bytes: 0,
		output_sha256: '2'.repeat(64),
		output_mismatch: false,
		signed_key_id: null,
		signed_signer: null,
		secret_env: [],
		sent_ms: NOW + 500,
		acknowledged_ms: NOW + 600,
		granted_ms: NOW + 800,
		cancelled_by: null,
		cancel_resolved_ms: null,
		result_received_ms: NOW + 2_000,
		restore_lost_ms: null,
		refusal_reason: null,
		check_reason: null,
		check_detail: null,
		output_bytes: 0,
		agent_output_sha256: '2'.repeat(64),
		...overrides
	});

	const jobs: Record<string, JobInfo> = {
		[JOB_SIGNED]: baseJob(JOB_SIGNED, {
			signed_key_id: '0123456789abcdef',
			signed_signer: `Ada ${HOSTILE}`
		}),
		[JOB_REMOVED]: baseJob(JOB_REMOVED, {
			signed_key_id: 'fedcba9876543210',
			signed_signer: null
		}),
		[JOB_UNSIGNED]: baseJob(JOB_UNSIGNED, {
			signed_key_id: null,
			signed_signer: null
		}),
		[JOB_RESTART]: baseJob(JOB_RESTART, {
			kind: 'restart',
			tenant_script_version_id: null,
			interpreter: null,
			body_sha256: null,
			restart: {
				away_sessions: 'wait',
				result: 'restarted',
				reason: null,
				blocked: null,
				error: null
			}
		})
	};

	const auditorSession: SessionInfo = {
		operator: {
			id: OPERATOR,
			email: 'auditor@example.test',
			display_name: 'Synthetic Auditor',
			is_super_admin: false
		},
		tenants: [{ tenant_id: TENANT, name: 'Harbour Clinic', role: 'auditor' }],
		expires_ms: Date.now() + 12 * 60 * 60 * 1000,
		step_up_until_ms: null
	};
	const device: DeviceInfo = {
		id: DEVICE,
		site_id: '22222222-2222-4222-8222-222222222222',
		hostname: 'RECEPTION-1',
		os_family: 'windows',
		os_version: '10.0.26100',
		arch: 'x86_64',
		agent_version: '0.1.0',
		ring: 'standard',
		connected: true,
		enrolled_ms: NOW - DAY,
		last_seen_ms: NOW,
		revoked_ms: null,
		enrollment_token_id: null,
		capabilities: {},
		reported_policy_sha256: null,
		last_protocol_version: 1
	};

	await page.addInitScript(() => localStorage.setItem('ownrmm.session', '1'));
	await page.route('**/api/v1/**', (route) => refused(route, 404, 'unmocked'));
	await page.route('**/api/v1/session', (route) => json(route, auditorSession));
	await page.route(BASE, (route) =>
		json(route, {
			id: TENANT,
			name: 'Harbour Clinic',
			archived: false,
			role: 'auditor',
			signed_script_mode: true
		} satisfies TenantInfo)
	);
	await page.route(`${BASE}/signing`, (route) =>
		json(route, signing(keyList(Date.now() + 180 * DAY), true))
	);
	await page.route(`${BASE}/devices`, (route) => json(route, listOf([device])));
	await page.route(`${BASE}/devices?*`, (route) => json(route, listOf([device])));
	await page.route(`${BASE}/devices/${DEVICE}`, (route) => json(route, device));
	await page.route(`${BASE}/jobs`, (route) => json(route, listOf(Object.values(jobs))));
	await page.route(`${BASE}/jobs/*`, (route) => {
		const id = new URL(route.request().url()).pathname.split('/').at(-1) ?? '';
		const found = jobs[id];
		return found ? json(route, found) : refused(route, 404, 'not_found');
	});

	// 1. Auditor sees signer provenance on the jobs list (MT-88, MT-279) with zero XSS.
	await page.goto('/jobs', { waitUntil: 'networkidle' });
	const rows = page.locator('tbody tr');
	await expect(rows.nth(0)).toContainText(`Ada ${HOSTILE} (0123456789abcdef)`);
	await expect(rows.nth(1)).toContainText('fedcba9876543210');
	await expect(rows.nth(2)).toContainText('Not signed');
	await expect(rows.nth(3)).toContainText('—');

	// 2. Signed job detail shows signer name + key ID as plain text even when output is restricted.
	await page.goto(`/jobs/${TENANT}/${JOB_SIGNED}`, { waitUntil: 'networkidle' });
	await expect(page.getByTestId('output-restricted-notice')).toBeVisible();
	await expect(page.getByTestId('job-signature')).toContainText(
		`Ada ${HOSTILE} (0123456789abcdef)`
	);
	for (const scheme of ['light', 'dark'] as const) {
		await page.emulateMedia({ colorScheme: scheme });
		await expectAccessible(page, `signed job provenance, ${scheme}`);
	}

	// 3. Removed key shows key ID with "(not on current list)".
	await page.goto(`/jobs/${TENANT}/${JOB_REMOVED}`, { waitUntil: 'networkidle' });
	await expect(page.getByTestId('job-signature')).toContainText(
		'Signed with key fedcba9876543210 (not on current list)'
	);

	// 4. Unsigned script job shows "Not signed".
	await page.goto(`/jobs/${TENANT}/${JOB_UNSIGNED}`, { waitUntil: 'networkidle' });
	await expect(page.getByTestId('job-signature')).toContainText('Not signed');

	// 5. Non-script job hides the script signature row.
	await page.goto(`/jobs/${TENANT}/${JOB_RESTART}`, { waitUntil: 'networkidle' });
	await expect(page.getByTestId('job-signature')).toHaveCount(0);
	expect(seen.errors).toEqual([]);
});
