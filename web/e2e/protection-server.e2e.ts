import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, test } from '@playwright/test';
import { SigningTool } from './lib/signing-tool.ts';
import { SimulatedAgent } from './lib/sim-agent.ts';
import {
	NO_STACK,
	SERVER_TAG,
	STACK,
	startIsolatedStack,
	type IsolatedStack
} from './lib/stack.ts';
import { watch } from './lib/watch.ts';

// End-to-end protection floor against a real ownrmm-server, PostgreSQL 18, and real `ownrmm-cli`
// in a terminal over TLS (P4.7 Part 2; PF-13, PF-17, PF-23, MT-286 to MT-288, SI-118, SI-120).

const PASSPHRASE = 'four random words here';
const ROOT_PASSPHRASE = 'another four random words';
const PIN_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

function devicePinCode(tenantId: string, publicKeyRaw: Buffer): string {
	const digest = createHash('sha256')
		.update('ownrmm.v1.device-pin\0', 'utf8')
		.update(tenantId, 'utf8')
		.update(Buffer.from([0]))
		.update(publicKeyRaw)
		.digest();
	let out = '';
	for (let half = 0; half < 2; half += 1) {
		let bits = 0n;
		for (let i = 0; i < 5; i += 1) {
			bits = (bits << 8n) | BigInt(digest[half * 5 + i] ?? 0);
		}
		for (let pos = 0; pos < 8; pos += 1) {
			const charIndex = half * 8 + pos;
			if (charIndex > 0 && charIndex % 4 === 0) out += '-';
			const shift = BigInt(35 - 5 * pos);
			const idx = Number((bits >> shift) & 0x1fn);
			out += PIN_ALPHABET[idx] ?? '0';
		}
	}
	return out;
}

test.describe('protection floor against a real server', { tag: SERVER_TAG }, () => {
	test.skip(!STACK, NO_STACK);

	let stack: IsolatedStack | undefined;
	let folder = '';

	test.beforeAll(async () => {
		if (!STACK) return;
		stack = await startIsolatedStack();
		folder = mkdtempSync(join(tmpdir(), 'ownrmm-protection-e2e-'));
	});

	test.afterAll(async () => {
		await stack?.stop();
		stack = undefined;
		if (folder !== '') rmSync(folder, { recursive: true, force: true });
	});

	test('strengthening needs no signature, weakening signs via ownrmm-cli signing exceptions, PF-17 shortens list, and PF-23 signs agent removal', async ({
		browser
	}) => {
		test.setTimeout(240_000);
		if (!stack) throw new Error('isolated stack not started');
		const tool = new SigningTool(join(folder, 'home'));
		const context = await browser.newContext({ ignoreHTTPSErrors: true });
		const agentKeys = generateKeyPairSync('ed25519');
		const agentSpki = agentKeys.publicKey.export({ type: 'spki', format: 'der' });
		const agentPublicKeyRaw = Buffer.from(agentSpki.subarray(agentSpki.length - 32));
		const agent = new SimulatedAgent(stack, {
			hostname: 'FLOOR-PC-1',
			identity: {
				privateKey: agentKeys.privateKey,
				publicKeyRaw: agentPublicKeyRaw,
				deviceId: null
			}
		});

		try {
			const page = await context.newPage();
			const seen = watch(page);
			await page.goto(stack.origin, { waitUntil: 'networkidle' });
			await page.getByLabel('Email address').fill(stack.operator.email);
			await page.getByLabel('Password').fill(stack.operator.password);
			await page.getByLabel('Authenticator code').fill(await stack.totp.nextCode());
			await page.getByRole('button', { name: 'Sign in with password' }).click();
			await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();

			// 1. Create signed-script-mode tenant, site, and enroll & connect a PC.
			await page.getByLabel('Tenant name').fill('Floor Clinic');
			await page.getByRole('button', { name: 'Create tenant' }).click();
			await expect(page.getByText('Tenant "Floor Clinic" created.')).toBeVisible();
			const tenantId = await page.getByLabel('Active tenant').inputValue();
			const pinCode = devicePinCode(tenantId, agentPublicKeyRaw);

			const nav = page.getByRole('navigation', { name: 'Console' });
			await nav.getByRole('link', { name: 'Sites & tokens' }).click();
			await page.getByLabel('New site name').fill('Main');
			await page.getByRole('button', { name: 'Create site' }).click();
			await expect(page.getByText('Site "Main" created.')).toBeVisible();
			await page.getByRole('button', { name: 'Create enrollment token' }).click();
			const token = await page.getByTestId('issued-enrollment-token').textContent();
			expect((await agent.enroll(token?.trim() ?? '')).status).toBe(200);
			await agent.connect();
			const deviceId = agent.deviceId;
			if (!deviceId) throw new Error('expected enrolled deviceId');

			// 2. Create operator key, root key + key list, upload it, and register tenant in tool.
			const made = await tool.run(
				['signing', 'new-key'],
				[
					['Passphrase: ', PASSPHRASE],
					['once more: ', PASSPHRASE]
				]
			);
			expect(made.code, made.shown).toBe(0);
			const opPub = /ownrmm-operator-v1\.\S+/.exec(made.shown)?.[0] ?? '';
			const rootDir = join(folder, 'root');
			const listed = await tool.run(
				['signing', 'new-root', rootDir],
				[
					['Signing keys): ', tenantId],
					['Passphrase: ', ROOT_PASSPHRASE],
					['once more: ', ROOT_PASSPHRASE],
					['no more): ', opPub],
					['Whose key is it? ', 'Ada'],
					['no more): ', ''],
					['at most 400): ', ''],
					['Enter alone: stop): ', ROOT_PASSPHRASE]
				]
			);
			expect(listed.code, listed.shown).toBe(0);
			const trustLine = readFileSync(join(rootDir, 'trust-line.txt'), 'utf8').trim();

			await nav.getByRole('link', { name: 'Scripts' }).click();
			const keysPanel = page.getByTestId('signing-keys');
			await keysPanel.getByLabel(/Upload a new list/).setInputFiles(join(rootDir, 'key-list.json'));
			await expect(keysPanel.getByText('Stored the list of signing keys.')).toBeVisible();

			const caPath = join(folder, 'ca.pem');
			writeFileSync(caPath, stack.certificate);
			const added = await tool.run(
				['signing', 'add-tenant', '--ca', caPath],
				[
					['ownrmm-trust-v1...): ', trustLine],
					['What you want to call this tenant: ', 'Floor Clinic Local'],
					['https://rmm.example.org: ', stack.origin]
				]
			);
			expect(added.code, added.shown).toBe(0);

			// 3. Create and assign a tenant Defender policy that strengthens protection (no signature needed).
			await nav.getByRole('link', { name: 'Policies' }).click();
			await page.getByRole('button', { name: 'New policy' }).click();
			await page.getByLabel('Policy name').fill('Floor Baseline');
			await page.locator('#create-policy-pua_protection').selectOption('block');
			await page.getByRole('button', { name: 'Create policy' }).click();
			await expect(page.getByText(/Policy "Floor Baseline" \(v1\) created/)).toBeVisible();

			await page.getByRole('tab', { name: 'Assignments' }).click();
			await page.getByRole('button', { name: 'Preview assignment' }).click();
			await expect(page.getByTestId('tenant-policy-preview-protection-none')).toBeVisible();
			await page.getByRole('button', { name: 'Confirm assignment' }).click();
			await expect(page.getByText(/Assigned policy to/)).toBeVisible();

			// 4. Edit policy to weaken realtime_protection -> off: preview demands signature!
			await page.getByRole('tab', { name: 'Policies' }).click();
			await page.locator('#edit-policy-realtime_protection').selectOption('off');
			await page.getByRole('button', { name: 'Preview changes' }).click();
			await expect(page.getByTestId('tenant-policy-preview-protection-required')).toBeVisible();
			await expect(page.getByTestId('tenant-policy-preview-protection-devices')).toContainText(
				'FLOOR-PC-1'
			);
			const confirmPolicyBtn = page.getByRole('button', { name: 'Confirm & save policy' });
			await expect(confirmPolicyBtn).toBeDisabled();

			// Prepare and sign with real `ownrmm-cli signing exceptions`!
			await page.getByTestId('tenant-policy-preview-sign-exceptions-btn').click();
			const exCode = (await page.getByTestId('signing-code').textContent()) ?? '';
			expect(exCode).toMatch(/^[0-9A-Z]{4}-[0-9A-Z]{4}$/);
			const signedEx = await tool.run(
				['signing', 'exceptions'],
				[
					['console shows: ', exCode],
					['-- Enter: go on.', ''],
					['Enter for 365): ', ''],
					['sign nothing): ', PASSPHRASE]
				]
			);
			expect(signedEx.code, signedEx.shown).toBe(0);
			expect(signedEx.shown).toContain('Floor Clinic Local');
			expect(signedEx.shown).toContain('defender.realtime_protection');

			// Preview auto-refreshes to covered and enables saving.
			await expect(page.getByTestId('tenant-policy-preview-protection-covered')).toBeVisible({
				timeout: 15_000
			});
			await expect(confirmPolicyBtn).toBeEnabled();
			await confirmPolicyBtn.click();
			await expect(page.getByText(/Saved "Floor Baseline" \(v2\)/)).toBeVisible();

			// 5. Inspect Protection floor tab: stored exception is listed and needed.
			await page.getByRole('tab', { name: 'Protection floor' }).click();
			const floorPanel = page.getByTestId('protection-floor-panel');
			await expect(floorPanel.getByTestId('protection-exceptions-table')).toContainText(
				'defender.realtime_protection'
			);
			await expect(floorPanel.getByTestId('protection-exceptions-table')).toContainText('Needed');

			// 6. Strengthen policy back to realtime_protection = on (no signature needed), then shorten list (PF-17)!
			await page.getByRole('tab', { name: 'Policies' }).click();
			await page.locator('#edit-policy-realtime_protection').selectOption('on');
			await page.getByRole('button', { name: 'Preview changes' }).click();
			await expect(page.getByTestId('tenant-policy-preview-protection-none')).toBeVisible();
			await confirmPolicyBtn.click();
			await expect(page.getByText(/Saved "Floor Baseline" \(v3\)/)).toBeVisible();

			await page.getByRole('tab', { name: 'Protection floor' }).click();
			await expect(floorPanel.getByTestId('protection-warning-unneeded_items')).toBeVisible();
			await floorPanel.getByTestId('protection-shorten-btn').click();
			const shortCode = (await page.getByTestId('signing-code').textContent()) ?? '';
			const signedShort = await tool.run(
				['signing', 'exceptions'],
				[
					['console shows: ', shortCode],
					['-- Enter: go on.', ''],
					['Enter for 365): ', ''],
					['sign nothing): ', PASSPHRASE]
				]
			);
			expect(signedShort.code, signedShort.shown).toBe(0);
			await expect(floorPanel.getByTestId('protection-action-notice')).toContainText(
				'Shorter protection exceptions list stored (0 exceptions',
				{ timeout: 15_000 }
			);

			// 7. Signed agent removal on the device page (PF-23, MT-288, SI-120).
			await page.goto(`${stack.origin}/devices/${tenantId}/${deviceId}`, {
				waitUntil: 'networkidle'
			});
			await page.getByRole('button', { name: 'Uninstall agent' }).click();
			await expect(page.getByTestId('signed-uninstall-notice')).toBeVisible();
			await page.getByTestId('prepare-signed-uninstall-btn').click();
			const rmCode = (await page.getByTestId('signing-code').textContent()) ?? '';
			expect(rmCode).toMatch(/^[0-9A-Z]{4}-[0-9A-Z]{4}$/);
			const signedRm = await tool.run(
				['signing', 'remove-agent'],
				[
					['console shows: ', rmCode],
					['-- Enter: go on.', ''],
					['ownrmm-agent trust show (Enter alone: stop): ', pinCode],
					['recognize this PC (Enter alone: none): ', ''],
					['sign nothing): ', PASSPHRASE]
				]
			);
			expect(signedRm.code, signedRm.shown).toBe(0);
			expect(signedRm.shown).toContain('FLOOR-PC-1');
			await expect(page.locator('[data-pending-uninstall-banner="true"]')).toBeVisible({
				timeout: 15_000
			});

			expect(
				seen.errors.filter((error) => !error.includes('409') && !error.includes('403'))
			).toEqual([]);
		} finally {
			await agent.disconnect();
			await context.close();
		}
	});
});
