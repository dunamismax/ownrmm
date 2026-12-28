import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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

// A script from the console through the real signing tool to a PC and back (P4.6s; SI-43 to SI-52, MT-163,
// MT-164): the console, ownrmm-server, PostgreSQL and `ownrmm-cli` in a terminal, over TLS.

const PASSPHRASE = 'four random words here';
const ROOT_PASSPHRASE = 'another four random words';
const NEW_ROOT_PASSPHRASE = 'four words for a new one';
const PIN_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/**
 * Deterministic 80-bit Crockford Base32 verification code (`SI-111`, `Q-244`), matching
 * `ownrmm-agent trust show` on the PC:
 * `SHA-256("ownrmm.v1.device-pin\0" || tenant_id || "\0" || device_key)`.
 */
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

test.describe('signing a script against a real server', { tag: SERVER_TAG }, () => {
	test.skip(!STACK, NO_STACK);

	let stack: IsolatedStack | undefined;
	let folder = '';

	test.beforeAll(async () => {
		if (!STACK) return;
		stack = await startIsolatedStack();
		folder = mkdtempSync(join(tmpdir(), 'ownrmm-signing-e2e-'));
	});

	test.afterAll(async () => {
		await stack?.stop();
		stack = undefined;
		if (folder !== '') rmSync(folder, { recursive: true, force: true });
	});

	test('from the first key to the result: keys, list, code, signature, job', async ({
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
			hostname: 'RECEPTION-1',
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

			// Expire sign-in step-up so creating a default signed-mode tenant proves no step-up is needed,
			// while opting out requires a genuine server step-up check (MT-277).
			stack.expireStepUp();

			// 1. Default tenant creation starts in signed-script mode and shows the first-operator walkthrough.
			await expect(page.getByText('New tenants start in signed-script mode.')).toBeVisible();
			await page.getByLabel('Tenant name').fill('Harbour Clinic');
			await page.getByRole('button', { name: 'Create tenant' }).click();
			await expect(page.getByText('Tenant "Harbour Clinic" created.')).toBeVisible();
			await expect(page.getByTestId('tenant-signed-mode-badge')).toHaveText('Signed scripts');
			const tenantId = await page.getByLabel('Active tenant').inputValue();
			const overviewWalkthrough = page.getByTestId('signing-walkthrough');
			await expect(overviewWalkthrough).toBeVisible();
			await expect(overviewWalkthrough.getByTestId('walkthrough-tenant-id')).toHaveText(tenantId);
			await expect(overviewWalkthrough.getByTestId('walkthrough-trust-warning')).toContainText(
				'Never trust a trust line shown by a server'
			);

			// 2. Opting out shows the warning, triggers fresh step-up, and creates an unsigned-mode tenant.
			const optOutCheckbox = page.getByRole('checkbox', {
				name: 'Create without signed-script mode'
			});
			await optOutCheckbox.check();
			await expect(page.getByTestId('create-tenant-unsigned-warning')).toContainText(
				'arbitrary unsigned scripts'
			);
			await page.getByLabel('Tenant name').fill('Unsigned Lab');
			await page.getByRole('button', { name: 'Create tenant' }).click();
			const stepUpDialog = page.getByRole('dialog');
			await expect(stepUpDialog).toBeVisible();
			await expect(stepUpDialog).toContainText('create a tenant without signed-script mode');
			await stepUpDialog
				.getByLabel('Six-digit authenticator code')
				.fill(await stack.totp.nextCode());
			await stepUpDialog.getByRole('button', { name: 'Verify code' }).click();
			await expect(stepUpDialog).toBeHidden();
			await expect(page.getByText('Tenant "Unsigned Lab" created.')).toBeVisible();
			await expect(optOutCheckbox).not.toBeChecked();
			await expect(page.getByTestId('tenant-signed-mode-badge')).toHaveText(
				'Unsigned scripts allowed'
			);
			await expect(page.getByTestId('signing-walkthrough')).toHaveCount(0);

			// Switch back to Harbour Clinic for the full signed-script workflow.
			await page.getByLabel('Active tenant').selectOption(tenantId);
			await expect(page.getByRole('heading', { name: 'Tenant: Harbour Clinic' })).toBeVisible();
			const pinCode = devicePinCode(tenantId, agentPublicKeyRaw);
			const nav = page.getByRole('navigation', { name: 'Console' });
			await nav.getByRole('link', { name: 'Sites & tokens' }).click();
			await page.getByLabel('New site name').fill('Front desk');
			await page.getByRole('button', { name: 'Create site' }).click();
			await expect(page.getByText('Site "Front desk" created.')).toBeVisible();
			await page.getByRole('button', { name: 'Create enrollment token' }).click();
			const token = await page.getByTestId('issued-enrollment-token').textContent();
			expect((await agent.enroll(token?.trim() ?? '')).status).toBe(200);
			await agent.connect();

			// A script with a public and a secret parameter.
			await nav.getByRole('link', { name: 'Scripts' }).click();
			await page.getByRole('button', { name: 'New script' }).click();
			await page.getByLabel('Script name').fill('Restart a service');
			await page.getByLabel('Script body').fill('Restart-Service $env:SERVICE\n# \u202edone');
			await page.getByRole('button', { name: 'Add parameter' }).click();
			await page.getByLabel('Environment variable name').first().fill('SERVICE');
			await page.getByRole('button', { name: 'Add parameter' }).click();
			await page.getByLabel('Environment variable name').nth(1).fill('TOKEN');
			await page.getByLabel('Secret (sealed until delivery, audited by name only)').nth(1).check();
			await page.getByRole('button', { name: 'Save script' }).click();
			await expect(page.getByText(/created with version 1/)).toBeVisible();

			// Without a list nothing can be signed, and the first-operator walkthrough guides setup.
			const keys = page.getByTestId('signing-keys');
			await expect(keys).toContainText('This tenant has no list yet');
			await expect(keys.getByTestId('signing-walkthrough')).toBeVisible();
			await expect(keys).toContainText(tenantId);
			await expect(page.getByRole('button', { name: 'Sign and run' })).toHaveCount(0);

			// The operator's key, the root key and the first list, on the operator's own PC.
			const made = await tool.run(
				['signing', 'new-key'],
				[
					['Passphrase: ', PASSPHRASE],
					['once more: ', PASSPHRASE]
				]
			);
			expect(made.code, made.shown).toBe(0);
			expect(made.shown).not.toContain(PASSPHRASE);
			const line = /ownrmm-operator-v1\.\S+/.exec(made.shown)?.[0] ?? '';
			const root = join(folder, 'stick');
			const listed = await tool.run(
				['signing', 'new-root', root],
				[
					['Signing keys): ', tenantId],
					['Passphrase: ', ROOT_PASSPHRASE],
					['once more: ', ROOT_PASSPHRASE],
					['no more): ', line],
					['Whose key is it? ', 'Ada'],
					['no more): ', ''],
					['at most 400): ', ''],
					['Enter alone: stop): ', ROOT_PASSPHRASE]
				]
			);
			expect(listed.code, listed.shown).toBe(0);
			const trust = readFileSync(join(root, 'trust-line.txt'), 'utf8').trim();

			await keys.getByLabel(/Upload a new list/).setInputFiles(join(root, 'key-list.json'));
			await expect(keys.getByText('Stored the list of signing keys.')).toBeVisible();
			await expect(keys).toContainText('Ada');
			const adaKeyId =
				(
					await keys.locator('.signer-list li', { hasText: 'Ada' }).locator('code').textContent()
				)?.trim() ?? '';
			expect(adaKeyId).toMatch(/^[0-9a-f]{16}$/);

			const ca = join(folder, 'maker.pem');
			writeFileSync(ca, stack.certificate);
			const entered = await tool.run(
				['signing', 'add-tenant', '--ca', ca],
				[
					['ownrmm-trust-v1...): ', trust],
					['What you want to call this tenant: ', 'The harbour one'],
					['https://rmm.example.org: ', stack.origin]
				]
			);
			expect(entered.code, entered.shown).toBe(0);

			// The daily part.
			await page.locator('#run-param-SERVICE').fill('Spooler');
			await page.getByRole('checkbox', { name: /RECEPTION-1/ }).check();
			await page.getByRole('button', { name: 'Sign and run' }).click();
			const code = (await page.getByTestId('signing-code').textContent()) ?? '';
			expect(code).toMatch(/^[0-9A-Z]{4}-[0-9A-Z]{4}$/);
			// SI-111 item 4: the console never computes or displays a PC's verification code.
			await expect(page.locator('body')).not.toContainText(pinCode);
			const offered = agent.waitForFrame((frame) => frame.t === 'job.offer', 90_000);
			const signed = await tool.run(
				['sign'],
				[
					['console shows: ', code.toLowerCase()],
					['-- Enter: go on.', ''],
					['ownrmm-agent trust show (Enter alone: stop): ', pinCode],
					['recognize this PC (Enter alone: none): ', ''],
					['\nTOKEN: ', 'typed-in-the-tool'],
					['TOKEN once more: ', 'typed-in-the-tool'],
					['sign nothing): ', PASSPHRASE]
				]
			);
			expect(signed.code, signed.shown).toBe(0);
			// SI-111 item 4: the tool must never reveal the expected pin_code before the operator types it.
			expect(signed.shown.split('ownrmm-agent trust show (Enter alone: stop): ')[0]).not.toContain(
				pinCode
			);
			for (const part of [
				'The harbour one',
				'SERVICE = Spooler',
				'RECEPTION-1',
				'Front desk',
				'NOT VERIFIED YET',
				'     1 | Restart-Service $env:SERVICE',
				'     2 | # <U+202E>done',
				'!! The script has 1 character that cannot be seen',
				'Signed for 1 PC.'
			]) {
				expect(signed.shown).toContain(part);
			}
			expect(signed.shown).not.toContain('typed-in-the-tool');

			// The console starts it by itself, with what was signed and the secret that the tool sent.
			await expect(page).toHaveURL(new RegExp(`/jobs/${tenantId}/[0-9a-f-]+$`), {
				timeout: 15_000
			});
			const offer = (await offered) as {
				job_id: string;
				script: { body: string; env: Record<string, string>; secret_env: string[] };
			};
			expect(page.url()).toContain(offer.job_id);
			expect(offer.script.env).toEqual({ SERVICE: 'Spooler', TOKEN: 'typed-in-the-tool' });
			agent.sendJobAckAccepted(offer.job_id);
			expect((await agent.requestJobStart(offer.job_id)).granted).toBe(true);
			const startedMs = Date.now();
			agent.sendJobStatusRunning(offer.job_id, startedMs);
			const output = Buffer.from('Spooler restarted\n');
			await agent.sendJobOutput(offer.job_id, 'stdout', 0, output);
			await agent.sendJobResult(offer.job_id, {
				state: 'finished',
				exitCode: 0,
				startedMs,
				finishedMs: Date.now(),
				outputBytes: output.length,
				outputKeptBytes: output.length,
				outputSha256: createHash('sha256').update(output).digest('hex')
			});
			await expect(page.getByTestId('job-output-log')).toContainText('Spooler restarted');
			await expect(page.getByTestId('job-state-badge')).toContainText('Finished');
			await expect(page.locator('body')).not.toContainText('typed-in-the-tool');
			// MT-279: reload the completed job and confirm durable signer provenance survives jobs_erase_statement.
			await page.reload({ waitUntil: 'networkidle' });
			await expect(page.getByTestId('job-state-badge')).toContainText('Finished');
			await expect(page.getByTestId('job-signature')).toContainText(`Ada (${adaKeyId})`);

			// The code is spent, and without a terminal the tool does nothing at all.
			const again = await tool.run(['sign'], [['console shows: ', code]]);
			expect(again.code).toBe(1);
			expect(again.shown).toContain('The server does not know this code');

			// A one-off script (MT-168): signed the same way, and saved nowhere.
			await nav.getByRole('link', { name: 'Jobs' }).click();
			await page.getByRole('button', { name: 'Run ad-hoc script' }).click();
			await page.getByRole('checkbox', { name: /RECEPTION-1/ }).check();
			await page.getByLabel('Script body').fill('Write-Output one-off');
			await page.getByRole('button', { name: 'Add variable' }).click();
			await page.getByLabel('Variable name').fill('TOKEN');
			await page.getByRole('checkbox', { name: 'Secret' }).check();
			await page.getByRole('button', { name: 'Sign and run' }).click();
			const second = (await page.getByTestId('signing-code').textContent()) ?? '';
			const next = agent.waitForFrame(
				(frame) => frame.t === 'job.offer' && frame.job_id !== offer.job_id,
				90_000
			);
			const once = await tool.run(
				['sign'],
				[
					['console shows: ', second],
					['-- Enter: go on.', ''],
					['\nTOKEN: ', 'typed-in-the-tool'],
					['TOKEN once more: ', 'typed-in-the-tool'],
					['sign nothing): ', PASSPHRASE]
				]
			);
			expect(once.code, once.shown).toBe(0);
			expect(once.shown).toContain(`verified, pin ${pinCode}`);
			expect(once.shown).toContain('     1 | Write-Output one-off');
			const sent = (await next) as { job_id: string; script: { body: string; env: object } };
			expect(sent.script).toMatchObject({
				body: 'Write-Output one-off',
				env: { TOKEN: 'typed-in-the-tool' }
			});
			await expect(page).toHaveURL(new RegExp(`/jobs/${tenantId}/${sent.job_id}$`));
			await nav.getByRole('link', { name: 'Scripts' }).click();
			await expect(page.getByRole('button', { name: 'Inspect & run' })).toHaveCount(1);

			// A rule in a tenant that runs signed scripts only (MT-169, MT-170): saved switched off, signed once,
			// and then run by the server without anybody.
			await page.getByRole('button', { name: 'New script' }).click();
			await page.getByLabel('Script name').fill('Tidy up');
			await page.getByLabel('Script body').fill('Write-Output tidy');
			await page.getByRole('button', { name: 'Save script' }).click();
			await expect(page.getByText(/created with version 1/)).toBeVisible();
			await page.getByRole('button', { name: 'Approve for technicians' }).click();
			await expect(page.getByRole('button', { name: 'Withdraw approval' })).toBeVisible();
			// MT-277: new tenants start in signed-script mode by default; verify toggling off and back on works.
			await expect(
				page.getByRole('button', { name: 'Allow scripts without a signature' })
			).toBeVisible();
			await page.getByRole('button', { name: 'Allow scripts without a signature' }).click();
			await page.getByRole('dialog').getByRole('button', { name: 'Allow them' }).click();
			await expect(
				page.getByText('This server sends scripts without a signature again.')
			).toBeVisible();
			await page.getByRole('button', { name: 'Require a signature on every script' }).click();
			await page.getByRole('dialog').getByRole('button', { name: 'Require signatures' }).click();
			await expect(page.getByText('This server now sends only signed scripts.')).toBeVisible();

			await nav.getByRole('link', { name: 'Rules' }).click();
			await page.getByRole('button', { name: 'New rule' }).click();
			await page.getByLabel('Name', { exact: true }).fill('Nightly tidy');
			// Five minutes ago: a PC still takes a time of the last ten minutes, and so does the tool show it.
			const due = new Date(Date.now() - 5 * 60_000).toISOString();
			await page.getByLabel('Time of day').fill(due.slice(11, 16));
			await page.getByLabel('Time zone').selectOption('UTC');
			await page.locator('#rule-script').selectOption({ label: 'Tidy up' });
			await expect(page.locator('#rule-version')).not.toHaveValue('');
			await page.getByRole('button', { name: 'Create rule' }).click();
			await expect(page.getByText(/It is switched off until somebody signs it/)).toBeVisible();
			await page.getByRole('button', { name: 'Sign rule' }).click();
			await page.getByRole('button', { name: 'Get a code for the signing tool' }).click();
			const third = (await page.getByTestId('signing-code').textContent()) ?? '';
			const ruled = await tool.run(
				['sign'],
				[
					['console shows: ', third],
					['-- Enter: go on.', ''],
					['sign nothing): ', PASSPHRASE]
				]
			);
			expect(ruled.code, ruled.shown).toBe(0);
			for (const part of [
				'A RULE FOR EVERY PC OF The harbour one',
				'IT WILL RUN AGAIN AND AGAIN WITHOUT ANYBODY SIGNING.',
				'A NEW RULE',
				`every day at ${due.slice(11, 16)}`,
				`${due.slice(0, 10)} ${due.slice(11, 16)} UTC`,
				'     1 | Write-Output tidy'
			]) {
				expect(ruled.shown).toContain(part);
			}
			await expect(page.getByTestId('rule-status')).toHaveText('Enabled');
			await expect(page.getByTestId('rule-signature')).toContainText('Ada');
			const ruleId =
				(await page.getByTestId('rule-detail').getAttribute('data-rule-id')) ?? 'no rule';
			stack.makeScheduleDue(ruleId);
			await expect(async () => {
				await page.getByRole('button', { name: 'Refresh runs' }).click();
				await expect(page.locator('[data-rule-run] td:last-child')).toHaveText(['1 job made'], {
					timeout: 1_000
				});
			}).toPass({ timeout: 45_000, intervals: [500] });

			// Taking back (P4.6s2; SI-101, SI-103, MT-177, MT-178): the one-off script, which the PC has not answered yet,
			// from the statements that the console offers, and then the rule from the tool's own record.
			await nav.getByRole('link', { name: 'Scripts' }).click();
			const takenBack = page.getByTestId('taken-back');
			const own = join(folder, 'home', 'ownrmm', 'signing');
			const upload = async (known: string[]) => {
				const wrote = readdirSync(own).filter((name) => name.startsWith('taken-back-'));
				const name = wrote.find((one) => !known.includes(one)) ?? 'nothing was written';
				await takenBack.getByLabel(/upload what was taken back/).setInputFiles(join(own, name));
			};
			const statements = join(folder, 'signed-statements.json');
			const offers = page.waitForEvent('download');
			await takenBack.getByRole('button', { name: 'Download what is signed' }).click();
			await (await offers).saveAs(statements);
			const runBack = await tool.run(
				['signing', 'take-back', statements],
				[
					['Type yes or no: ', 'yes'],
					['Enter alone: stop): ', '2'],
					['-- Enter: go on.', ''],
					['take this back (Enter alone: stop): ', PASSPHRASE],
					// Without a code: the file is uploaded by hand.
					['upload the file yourself): ', '']
				]
			);
			expect(runBack.code, runBack.shown).toBe(0);
			expect(runBack.shown).toContain('NOTHING IS KNOWN TO BE STOPPED');
			expect(runBack.shown).toContain('server calls it a one-off script');
			expect(runBack.shown).toContain('a script for 1 PC: RECEPTION-1');
			await upload([]);
			const done = takenBack.getByTestId('stored-withdrawals');
			await expect(done).toContainText('1 job was cancelled here.');

			const rootOf = (trustLine: string) => trustLine.split('.')[2] ?? '';
			await agent.connect({ features: ['job.start-grant', 'signed-mode.v1'] });
			// It is sent the list before it has said anything, and answers: one thing is on its way at a time.
			const firstList = await agent.waitForFrame((frame) => frame.t === 'trust.keys', 30_000);
			agent.sendTrustAck(firstList.seq);
			agent.sendTrustReport(tenantId, rootOf(trust), 0, {
				list_serial: Number(trust.split('.')[3]),
				list_expires_ms: Date.now() + 86_400_000
			});
			const first = await agent.waitForFrame((frame) => frame.t === 'trust.withdraw', 30_000);
			agent.sendTrustAck(first.seq);
			// With a code (P4.6s3; SI-110, MT-210, MT-211). Nobody uploads anything.
			const reaches = agent.waitForFrame(
				(frame) => frame.t === 'trust.withdraw' && frame.seq !== first.seq,
				60_000
			);
			await takenBack.getByRole('button', { name: 'Get a code for the signing tool' }).click();
			const backCode = (await takenBack.getByTestId('signing-code').textContent())?.trim() ?? '';
			const takeRuleBack = (codes: string[]) =>
				tool.run(
					['signing', 'take-back'],
					[
						['Type yes or no: ', 'yes'],
						['Enter alone: stop): ', '1'],
						['-- Enter: go on.', ''],
						['take this back (Enter alone: stop): ', PASSPHRASE],
						...codes.map((code) => ['upload the file yourself): ', code] as const)
					]
				);
			const ruleBack = await takeRuleBack([backCode]);
			expect(ruleBack.code, ruleBack.shown).toBe(0);
			for (const part of [
				'Nightly tidy',
				'TAKE BACK A RULE, ON EVERY PC OF THE TENANT',
				'It counts on a PC only once that PC has it.',
				'Nothing is stopped yet.',
				'The server says that it has it',
				'It says that the rule is stopped.',
				"That is the server's word"
			]) {
				expect(ruleBack.shown).toContain(part);
			}
			await expect(takenBack.getByRole('status')).toContainText(
				'The signing tool has handed in a file'
			);
			await expect(takenBack.getByTestId('signing-code')).toHaveCount(0);
			const withdraw = (await reaches) as { seq: number; withdrawal: { purpose: string } };
			expect(withdraw.withdrawal.purpose).toBe('ownrmm.v1.withdrawal');
			const row = takenBack.locator('[data-withdrawal]').filter({ hasText: 'Nightly tidy' });
			await expect(row).toContainText('0 of 1 PC have it');
			agent.sendTrustAck(withdraw.seq);
			await expect(async () => {
				await takenBack.getByRole('button', { name: 'Refresh what was taken back' }).click();
				await expect(row).toContainText('1 PC has it', { timeout: 1_000 });
			}).toPass({ timeout: 20_000, intervals: [500] });

			// The code is used. The tool says that nothing is known to be stopped, and its file does the rest by hand.
			const known = readdirSync(own).filter((name) => name.startsWith('taken-back-'));
			const refused = await takeRuleBack([backCode, backCode, backCode]);
			expect(refused.code, refused.shown).toBe(1);
			expect(refused.shown).toContain('The server does not know this code.');
			expect(refused.shown).toContain('NOTHING IS KNOWN TO BE STOPPED');
			const byHand = agent.waitForFrame(
				(frame) =>
					frame.t === 'trust.withdraw' && frame.seq !== first.seq && frame.seq !== withdraw.seq,
				30_000
			);
			await upload(known);
			await expect(done).toContainText('Stored. Each PC gets it as soon as it is connected.');
			agent.sendTrustAck((await byHand).seq);

			// Another root key from far away (P4.6b2; SI-97, MT-174, MT-175): the PCs' file from the console, the
			// signature from the tool, and the change on its way to the PC.
			const newRoot = join(folder, 'new stick');
			const relisted = await tool.run(
				['signing', 'new-root', newRoot],
				[
					['Signing keys): ', tenantId],
					['Passphrase: ', NEW_ROOT_PASSPHRASE],
					['once more: ', NEW_ROOT_PASSPHRASE],
					['no more): ', line],
					['Whose key is it? ', 'Ada'],
					['no more): ', ''],
					['at most 400): ', ''],
					['Enter alone: stop): ', NEW_ROOT_PASSPHRASE]
				]
			);
			expect(relisted.code, relisted.shown).toBe(0);
			const newTrust = readFileSync(join(newRoot, 'trust-line.txt'), 'utf8').trim();
			await keys.getByLabel(/Upload a new list/).setInputFiles(join(newRoot, 'key-list.json'));
			await keys.getByRole('button', { name: 'Replace the root key' }).click();
			await expect(keys.getByText('Stored the list of signing keys.')).toBeVisible();
			const changes = page.getByTestId('trust-changes');
			const arriving = page.waitForEvent('download');
			await changes.getByRole('button', { name: 'Download the file of PCs' }).click();
			const pcs = join(folder, 'pcs.json');
			await (await arriving).saveAs(pcs);
			// SI-115, SI-116: populate the offline root folder's pin store from the operator's verified-pcs.json.
			const imported = await tool.run(
				['signing', 'trust-pc', 'import', join(own, 'verified-pcs.json'), '--root', root],
				[['Type yes or no: ', 'yes']]
			);
			expect(imported.code, imported.shown).toBe(0);
			expect(imported.shown).toContain('Imported 1 new');
			const replaced = await tool.run(
				['signing', 'replace-root', root, newRoot],
				[
					['Type yes or no: ', 'yes'],
					['Enter alone: stop): ', NEW_ROOT_PASSPHRASE],
					['That file (Enter alone: stop): ', pcs],
					['no more): ', 'reception-1'],
					['no more): ', ''],
					['at most 30): ', ''],
					['-- Enter: go on.', ''],
					['Enter alone: stop): ', ROOT_PASSPHRASE]
				]
			);
			expect(replaced.code, replaced.shown).toBe(0);
			for (const part of [
				'A NEW ROOT KEY FOR 1 PC',
				'RECEPTION-1',
				'Front desk',
				`verified, pin ${pinCode}`,
				'Ada'
			]) {
				expect(replaced.shown).toContain(part);
			}
			const written = readdirSync(root).find((name) => name.startsWith('trust-changes-')) ?? '';
			const carried = agent.waitForFrame((frame) => frame.t === 'trust.change', 30_000);
			await changes.getByLabel(/Upload signed changes/).setInputFiles(join(root, written));
			await expect(changes.getByTestId('stored-trust-changes')).toContainText('stored for 1 PC');
			const change = (await carried) as { seq: number; change: { purpose: string } };
			expect(change.change.purpose).toBe('ownrmm.v1.trust-change');
			const listArrives = agent.waitForFrame((frame) => frame.t === 'trust.keys', 30_000);
			agent.sendTrustAck(change.seq);
			agent.sendTrustReport(tenantId, rootOf(newTrust), Number(/\d+/.exec(written)?.[0]), null);
			await listArrives;
			await expect(async () => {
				await changes.getByRole('button', { name: 'Refresh changes' }).click();
				await expect(changes.locator('[data-trust-change]')).toContainText('Carried out', {
					timeout: 1_000
				});
			}).toPass({ timeout: 20_000, intervals: [500] });
			expect(
				seen.errors.filter((error) => !error.includes('409') && !error.includes('403'))
			).toEqual([]);
		} finally {
			await agent.disconnect();
			await context.close();
		}
	});
});
