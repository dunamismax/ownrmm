import { expect, test, type Page } from '@playwright/test';
import type { AuditEvent, Page as PageOf, TenantInfo } from '../src/lib/api/types.ts';
import { SimulatedAgent, type ShellDesk } from './lib/sim-agent.ts';
import {
	NO_STACK,
	SERVER_TAG,
	STACK,
	startIsolatedStack,
	type IsolatedStack
} from './lib/stack.ts';
import { watch } from './lib/watch.ts';

// P4.3: a terminal from the page through a real ownrmm-server with PostgreSQL 18 to a simulated agent and back. The server is
// built to open terminals, which one that ships does not do before the door is opened (docs/spec/terminal.md, RT-45). The
// agent's shell is played here; the real one is proved on Windows (P4.3b).

test.describe('the interactive terminal against a real server', { tag: SERVER_TAG }, () => {
	test.skip(!STACK, NO_STACK);

	let stack: IsolatedStack | undefined;
	test.beforeAll(async () => {
		if (STACK) stack = await startIsolatedStack();
	});
	test.afterAll(async () => {
		await stack?.stop();
		stack = undefined;
	});

	const output = (page: Page) => page.getByTestId('terminal-output');

	test('opens with a fresh proof, types, exits, and ends with a sign-out and with a killed server', async ({
		page
	}) => {
		test.setTimeout(240_000);
		const active = stack!;
		const seen = watch(page);
		await page.goto(active.origin, { waitUntil: 'networkidle' });
		const signIn = async () => {
			await page.getByLabel('Email address').fill(active.operator.email);
			await page.getByLabel('Password').fill(active.operator.password);
			await page.getByLabel('Authenticator code').fill(await active.totp.nextCode());
			await page.getByRole('button', { name: 'Sign in with password' }).click();
			await expect(page.getByLabel('Email address')).toHaveCount(0);
		};
		await signIn();

		// A tenant, a site and a token, by the API with the page's own session.
		const call = async <T>(method: string, path: string, data?: object): Promise<T> => {
			const reply = await page.request.fetch(`${active.origin}/api/v1${path}`, {
				method,
				headers: { origin: active.origin },
				data
			});
			expect(reply.ok(), `${method} ${path}: ${reply.status()} ${await reply.text()}`).toBe(true);
			return (reply.status() === 204 ? undefined : await reply.json()) as T;
		};
		const tenant = await call<TenantInfo>('POST', '/tenants', {
			name: 'Harbour Clinic',
			signed_script_mode: false
		});
		const site = await call<{ id: string }>('POST', `/tenants/${tenant.id}/sites`, {
			name: 'Front desk'
		});
		const issued = await call<{ token: string }>(
			'POST',
			`/tenants/${tenant.id}/enrollment-tokens`,
			{ site_id: site.id, max_uses: 1, lifetime_s: 3_600 }
		);
		const agent = new SimulatedAgent(active, { hostname: 'FRONT-DESK-01' });
		expect((await agent.enroll(issued.token)).status).toBe(200);
		const desk: ShellDesk = { opened: [], typed: '', closes: 0, leavesTree: false };
		let shells: Promise<void> | undefined;
		const connect = async () => {
			await agent.connect({ features: ['inventory.v1', 'terminal.v1'] });
			shells = agent.runShells(desk);
		};
		await connect();

		const address = `${active.origin}/devices/${tenant.id}/${agent.deviceId}/terminal`;
		const open = async (name: string) => {
			const before = desk.opened.length;
			await page.getByRole('button', { name }).click();
			await expect.poll(() => desk.opened.length, { timeout: 20_000 }).toBe(before + 1);
			await expect(page.getByTestId('terminal')).toHaveAttribute('data-phase', 'open');
			await expect(output(page)).toContainText('C:\\>');
		};
		const outcome = page.getByTestId('terminal-outcome');

		try {
			// The way there is on the PC's own page.
			await page.goto(address.replace(/\/terminal$/, ''), { waitUntil: 'networkidle' });
			await page.getByRole('link', { name: 'Open terminal' }).click();
			await expect(page.getByRole('heading', { level: 1 })).toHaveText('Terminal on FRONT-DESK-01');
			await page.getByRole('radio', { name: 'Command Prompt' }).check();
			await open('Open terminal');
			expect(desk.opened[0]!.shell).toBe('cmd');

			await page.keyboard.type('whoami');
			await page.keyboard.press('Enter');
			await expect(output(page)).toContainText('you typed whoami');
			desk.leavesTree = true;
			await page.keyboard.type('exit 3');
			await page.keyboard.press('Enter');
			await expect(outcome).toContainText('The shell ended with code 3.');
			await expect(output(page)).toContainText('bye');
			expect(desk.typed).toBe('whoami\rexit 3\r');
			desk.leavesTree = false;

			// The operator closes the next one.
			await open('Open a new terminal');
			await page.getByRole('button', { name: 'Close terminal' }).click();
			await expect(outcome).toContainText('You closed the terminal.');
			await expect.poll(() => desk.closes).toBe(1);

			// The server's process is killed. The next one ends the record, and the page opens nothing by itself.
			await open('Open a new terminal');
			await active.crash();
			await shells;
			await expect(outcome).toContainText('The connection to the server was lost.');
			await connect();
			await open('Open a new terminal');

			// Another page of the same session signs out. The shell hears of it at once.
			const closes = desk.closes;
			await call('DELETE', '/session');
			await expect.poll(() => desk.closes).toBe(closes + 1);
			await expect(page.getByLabel('Email address')).toBeVisible();
			await signIn();

			const actions = async () => {
				const audit = await call<PageOf<AuditEvent>>('GET', `/tenants/${tenant.id}/audit`);
				return audit.items
					.filter((entry) => entry.action.startsWith('terminal.'))
					.map((entry) => [entry.action, (entry.detail as { reason?: string }).reason]);
			};
			const opened = ['terminal.open', undefined];
			await expect
				.poll(
					async () => (await actions()).filter(([action]) => action === 'terminal.close').length
				)
				.toBe(4);
			expect((await actions()).toSorted((a, b) => String(a).localeCompare(String(b)))).toEqual(
				[
					opened,
					opened,
					opened,
					opened,
					['terminal.close', 'exited'],
					['terminal.close', 'operator_closed'],
					['terminal.close', 'server_restart'],
					['terminal.close', 'signed_out'],
					['terminal.tree_left', undefined]
				].toSorted((a, b) => String(a).localeCompare(String(b)))
			);

			// The PC's page says that something of the first one may still run.
			await page.goto(address.replace(/\/terminal$/, ''), { waitUntil: 'networkidle' });
			await expect(page.getByTestId('terminal-tree-left')).toContainText('may still run');

			// Whether technicians may is set on the Scripts page, beside what the tenant's server sends (MT-162).
			await page.getByRole('link', { name: 'Scripts', exact: true }).click();
			const panel = page.getByTestId('technician-terminals');
			await expect(panel).toContainText('Only administrators can open a terminal');
			await panel.getByRole('button', { name: 'Let technicians open terminals' }).click();
			await page.getByRole('button', { name: 'Let them' }).click();
			await expect(panel).toContainText('Administrators and technicians can open a terminal');
			await panel.getByRole('button', { name: 'Do not let technicians open terminals' }).click();
			await expect(panel).toContainText('Those that they had open have ended.');

			// The device is revoked in the middle of a flood, while the page still confirms what it was given. It hears why all
			// the same (RT-48).
			await page.goto(address, { waitUntil: 'networkidle' });
			await open('Open terminal');
			await page.keyboard.type('flood');
			await page.keyboard.press('Enter');
			await call('POST', `/tenants/${tenant.id}/devices/${agent.deviceId}/revoke`, {});
			await expect(outcome).toContainText('You may not use a terminal on this PC any more.');
			await expect(page.getByTestId('terminal-barrier')).toContainText('This device was revoked.');

			// The refusals and the lost connection are the only things the browser complained about.
			expect(seen.errors.filter((text) => /Content.Security|TypeError/i.test(text))).toEqual([]);
		} finally {
			await agent.disconnect();
			await shells?.catch(() => {});
		}
	});
});
