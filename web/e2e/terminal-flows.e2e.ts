import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page, type WebSocketRoute } from '@playwright/test';
import type {
	DeviceInfo,
	Role,
	SessionInfo,
	TenantTerminalPolicy,
	TerminalFromBrowser,
	TerminalToBrowser
} from '../src/lib/api/types.ts';
import { seedSignedMode } from './lib/signed-mode.ts';
import { watch, WCAG_TAGS } from './lib/watch.ts';

// P4.3: the interactive terminal in the page, against a server that the test plays, in all five browser projects and under the
// console's strict Content-Security-Policy (docs/spec/terminal.md, RT-11, RT-28, RT-43, RT-44, RT-50, RT-59 to RT-63).
// terminal-server.e2e.ts does it against a real one.

const TENANT = '11111111-1111-4111-8111-111111111111';
const OTHER = '22222222-2222-4222-8222-222222222222';
const DEVICE = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd1';
const HOST = 'FRONT-DESK-01';
const ADDRESS = `/devices/${TENANT}/${DEVICE}/terminal`;
const NOW_MS = Date.UTC(2026, 11, 20, 12, 0, 0);
const ESC = '\u001b';

/** The server's end of one terminal. */
class Desk {
	readonly heard: TerminalFromBrowser[] = [];
	typed = '';
	closedByPage = false;
	/** It confirms nothing that is typed. */
	isDeaf = false;
	#printed = 0;
	#socket: WebSocketRoute;

	constructor(socket: WebSocketRoute) {
		this.#socket = socket;
		socket.onMessage((message) => {
			const frame = JSON.parse(String(message)) as TerminalFromBrowser;
			this.heard.push(frame);
			if (frame.type === 'input' || frame.type === 'answer') {
				const bytes = Buffer.from(frame.data_b64, 'base64url');
				if (frame.type === 'input') this.typed += bytes.toString('utf8');
				if (!this.isDeaf) this.says({ type: 'ack', received: frame.offset + bytes.length });
			}
		});
		socket.onClose(() => (this.closedByPage = true));
	}

	says(frame: TerminalToBrowser): void {
		this.#socket.send(JSON.stringify(frame));
	}

	runs(): void {
		this.says({
			type: 'opened',
			terminal_id: '33333333-3333-4333-8333-333333333333',
			shell: 'powershell',
			opened_ms: NOW_MS,
			idle_s: 900,
			life_s: 14_400
		});
	}

	prints(text: string): void {
		const bytes = Buffer.from(text, 'utf8');
		for (let from = 0; from < bytes.length; from += 16_384) {
			const piece = bytes.subarray(from, from + 16_384);
			this.says({ type: 'output', offset: this.#printed, data_b64: piece.toString('base64url') });
			this.#printed += piece.length;
		}
	}

	get printed(): number {
		return this.#printed;
	}

	ends(code: number, last?: TerminalToBrowser): void {
		if (last) this.says(last);
		void this.#socket.close({ code });
	}

	of<T extends TerminalFromBrowser['type']>(type: T) {
		return this.heard.filter(
			(frame): frame is Extract<TerminalFromBrowser, { type: T }> => frame.type === type
		);
	}
}

function session(role: Role, other = false): SessionInfo {
	return {
		operator: {
			id: '00000000-0000-4000-8000-000000000001',
			email: `${role}@example.test`,
			display_name: `Synthetic ${role}`,
			is_super_admin: role === 'super_admin'
		},
		tenants: [
			{ tenant_id: TENANT, name: 'Harbour Clinic', role },
			...(other ? [{ tenant_id: OTHER, name: 'Other Clinic', role }] : [])
		],
		expires_ms: Date.now() + 12 * 60 * 60 * 1000,
		step_up_until_ms: Date.now() + 5 * 60 * 1000
	};
}

type Scene = {
	role?: Role;
	policy?: Partial<TenantTerminalPolicy>;
	device?: Partial<DeviceInfo>;
	/** The operator has a second tenant. */
	other?: boolean;
};

const DEVICE_INFO = {
	id: DEVICE,
	site_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1',
	hostname: HOST,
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
	capabilities: { conpty: { available: true } },
	reported_policy_sha256: null,
	last_protocol_version: 1
};

async function mount(
	page: Page,
	{ role = 'tenant_admin', policy, device, other = false }: Scene = {}
) {
	const desks: Desk[] = [];
	const activity = { count: 0 };
	const answer = (path: string | RegExp, body: () => unknown) =>
		page.route(path, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(body())
			})
		);
	await page.addInitScript(() => localStorage.setItem('ownrmm.session', '1'));
	// Nothing goes on to a real server, which knows nobody here and would sign the operator out (`pnpm e2e:server`).
	await page.route('**/api/v1/**', (route) => route.fulfill({ status: 502 }));
	await seedSignedMode(page);
	await answer('**/api/v1/account/factors', () => ({ password: true, totp: true, passkeys: [] }));
	const signs = { in: true };
	await page.route('**/api/v1/session', (route) =>
		signs.in
			? route.fulfill({ json: session(role, other) })
			: route.fulfill({ status: 401, json: { error: { code: 'unauthenticated', message: 'no' } } })
	);
	await page.route('**/api/v1/session/activity', (route) => {
		activity.count += 1;
		return route.fulfill({ status: 204 });
	});
	await answer('**/api/v1/tenants', () => ({
		items: [{ id: TENANT, name: 'Harbour Clinic', archived: false, sites: 1, devices: 1 }],
		next_cursor: null
	}));
	await answer(`**/api/v1/tenants/${TENANT}`, () => ({
		id: TENANT,
		name: 'Harbour Clinic',
		archived: false,
		created_ms: NOW_MS
	}));
	await answer(`**/api/v1/tenants/${TENANT}/terminal-policy`, () => ({
		technician_terminals: false,
		signed_script_mode: false,
		offered: true,
		...policy
	}));
	await answer(`**/api/v1/tenants/${TENANT}/devices/${DEVICE}`, () => ({
		...DEVICE_INFO,
		...device
	}));
	// The question whether it may (MT-159, item 1).
	await page.route(
		`**/api/v1${ADDRESS.replace('/devices/', '/tenants/').replace(`${TENANT}/`, `${TENANT}/devices/`)}`,
		(route) => route.fulfill({ status: 204 })
	);
	await page.routeWebSocket(/\/terminal$/, (socket) => void desks.push(new Desk(socket)));
	return { desks, activity, signs };
}

const field = (page: Page) =>
	page.getByRole('textbox', { name: `Type into the terminal on ${HOST}` });
const output = (page: Page) => page.getByTestId('terminal-output');
/** What was read out last. */
const spoken = (page: Page) => page.getByTestId('terminal-spoken').locator('div').last();
const outcome = (page: Page) => page.getByTestId('terminal-outcome');
/** Pastes into whatever has the focus, as the browser does it. */
const pasteInto = (page: Page, text: string) =>
	page.evaluate((value) => {
		const data = new DataTransfer();
		data.setData('text/plain', value);
		// Firefox gives an event of a script no clipboard of its own.
		const event = new Event('paste', { bubbles: true, cancelable: true });
		Object.defineProperty(event, 'clipboardData', { value: data });
		document.activeElement!.dispatchEvent(event);
	}, text);

/** Opens a terminal, and waits until its shell runs. */
async function open(page: Page, desks: Desk[]): Promise<Desk> {
	const before = desks.length;
	await page.getByRole('button', { name: /^Open (terminal|a new terminal)$/ }).click();
	await expect.poll(() => desks.length).toBe(before + 1);
	const desk = desks.at(-1)!;
	await expect.poll(() => desk.of('open').length).toBe(1);
	desk.runs();
	await expect(page.getByTestId('terminal')).toHaveAttribute('data-phase', 'open');
	return desk;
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

test.describe('P4.3 the interactive terminal', () => {
	test('opens by keyboard, runs a command, is left by its one combination, and closes', async ({
		page,
		baseURL
	}) => {
		const { desks } = await mount(page);
		const seen = watch(page);
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { level: 1 })).toHaveText(`Terminal on ${HOST}`);
		await expect(page.getByText('nothing of what is typed or printed')).toBeVisible();
		expect(desks, 'nothing opens by itself').toHaveLength(0);
		await expectAccessible(page, 'before');

		await page.getByRole('radio', { name: 'Command Prompt' }).focus();
		await page.keyboard.press('Space');
		await page.getByRole('button', { name: 'Open terminal' }).focus();
		await page.keyboard.press('Enter');
		await expect.poll(() => desks[0]?.of('open').length).toBe(1);
		const desk = desks[0]!;
		expect(desk.of('open')[0]!.shell).toBe('cmd');
		await expect(field(page)).toBeFocused();
		await expect(page.getByTestId('terminal-phase')).toContainText('starting');
		// Keys go nowhere before the shell runs.
		await page.keyboard.type('early');
		desk.runs();
		await expect(spoken(page)).toHaveText(`The shell on ${HOST} is open.`);

		desk.prints('Microsoft Windows\r\n\r\nC:\\Windows\\System32>');
		await expect(output(page)).toContainText('C:\\Windows\\System32>');
		await expect(spoken(page)).toHaveText(/^Output: Microsoft Windows\s+C:\\Windows\\System32>$/);
		await page.keyboard.type('ver');
		await page.keyboard.press('Tab');
		await page.keyboard.press('Escape');
		await page.keyboard.press('ArrowUp');
		await page.keyboard.press('Control+c');
		await page.keyboard.press('Enter');
		await expect.poll(() => desk.typed).toBe(`ver\t${ESC}${ESC}[A\u0003\r`);
		await expect(field(page)).toBeFocused();

		desk.prints(`\r\n${ESC}[31mfailed${ESC}[0m and ${ESC}[44mlisted${ESC}[0m\r\nC:\\>`);
		await expect(output(page).locator('.text-red')).toHaveText('failed');
		await expect(output(page).locator('.ground-blue')).toHaveText('listed');
		await expect(spoken(page)).toHaveText(/^Output: failed and listed\s+C:\\>$/);
		await expect.poll(() => desk.of('ack').at(-1)?.received).toBe(desk.printed);
		await expectAccessible(page, 'open');

		await page.keyboard.press('Control+Shift+Enter');
		await expect(page.getByRole('button', { name: 'Close terminal' })).toBeFocused();
		await page.keyboard.press('Enter');
		await expect.poll(() => desk.of('close').length).toBe(1);
		expect(desk.typed, 'the combination is not sent').toBe(`ver\t${ESC}${ESC}[A\u0003\r`);
		desk.ends(1000, {
			type: 'ended',
			reason: 'operator_closed',
			exit_code: null,
			output_dropped: false
		});
		await expect(outcome(page)).toContainText('You closed the terminal.');
		await expect(outcome(page)).toBeFocused();
		await expect(output(page), 'it stays readable').toContainText('failed and listed');
		await expectAccessible(page, 'after');
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('RT-44: output draws characters and does nothing else', async ({ page, baseURL }) => {
		const { desks } = await mount(page);
		const seen = watch(page);
		const popups: string[] = [];
		page.on('popup', (popup) => popups.push(popup.url()));
		page.on('download', () => popups.push('download'));
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		const title = await page.title();
		const desk = await open(page, desks);
		const requests: string[] = [];
		page.on('request', (request) => requests.push(request.url()));

		desk.prints(
			[
				`${ESC}]0;stolen title\u0007`,
				`${ESC}]8;;https://attacker.example/${ESC}\\a link${ESC}]8;;${ESC}\\ `,
				'https://attacker.example/ ',
				'<img src=x onerror=alert(1)><b>markup</b> ',
				`${ESC}]52;c;Y2FsYw==\u0007${ESC}]52;c;?\u0007`,
				`${ESC}]1337;File=name=eA==;inline=0:AAAA\u0007`,
				`${ESC}]9;notify\u0007${ESC}]777;notify;a;b\u0007`,
				`${ESC}[8;200;500t${ESC}[3;0;0t${ESC}[21t`,
				`${ESC}[?1000h${ESC}[?1003h${ESC}[?1006h${ESC}[?1004h`,
				`${ESC}]10;?\u0007${ESC}P$qm${ESC}\\${ESC}[?2026$p`,
				`${ESC}[6n${ESC}[c`,
				'end of it'
			].join('')
		);
		await expect(output(page)).toContainText('end of it');
		// A phone's screen is narrow, and a line that wraps loses the blank at its end.
		const shown = (await output(page).innerText()).replace(/\s/g, '');
		expect(shown).toContain('<imgsrc=xonerror=alert(1)><b>markup</b>');
		expect(await output(page).locator('a, img, b, script, iframe, [style], [href]').count()).toBe(
			0
		);
		expect(await page.title()).toBe(title);

		// The pointer and the focus are reported to nobody, though the program asked for them.
		await output(page).click({ position: { x: 20, y: 20 } });
		await page.mouse.move(60, 200);
		await page.getByRole('button', { name: 'Close terminal' }).focus();
		await field(page).focus();
		await page.keyboard.type('x');
		await expect.poll(() => desk.typed).toBe('x');
		expect(
			desk.of('answer').map((frame) => Buffer.from(frame.data_b64, 'base64url').toString())
		).toEqual([expect.stringMatching(/^.\[\d+;\d+R$/), `${ESC}[?1;2c`]);
		expect(requests).toEqual([]);
		expect(popups).toEqual([]);
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('takes a flood, follows it, confirms it, and reads none of it out', async ({ page }) => {
		const { desks } = await mount(page);
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		const desk = await open(page, desks);
		await expect(spoken(page)).toContainText('is open');
		for (let count = 0; count < 4; count += 1) {
			desk.prints(
				Array.from({ length: 900 }, (_, line) => `row ${count * 900 + line}\r\n`).join('')
			);
		}
		desk.prints('done');
		await expect(output(page).locator('.line').last()).toBeInViewport();
		await expect(output(page)).toContainText('done');
		await expect.poll(() => desk.of('ack').at(-1)?.received).toBe(desk.printed);
		const lines = await output(page).locator('.line').count();
		expect(lines).toBeLessThanOrEqual(2_000 + 200);
		await expect(spoken(page)).toHaveText('3,600 lines were printed.');

		// Whoever reads further up is left there.
		await output(page).evaluate((element) => (element.scrollTop = 0));
		desk.prints('\r\nmore');
		await expect(output(page)).toContainText('more');
		expect(await output(page).evaluate((element) => element.scrollTop)).toBeLessThan(100);
	});

	test('RT-61: takes text from other aids, asks before a paste of many lines, and refuses a huge one', async ({
		page
	}) => {
		const { desks } = await mount(page);
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		const desk = await open(page, desks);
		await page.keyboard.insertText('Müller 漢');
		await expect.poll(() => desk.typed).toBe('Müller 漢');

		const paste = (text: string) => pasteInto(page, text);
		desk.typed = '';
		await paste(`dir${ESC}[201~`);
		await expect.poll(() => desk.typed).toBe('dir[201~');

		desk.typed = '';
		await paste('whoami\r\nshutdown /r\n');
		const dialog = page.getByRole('dialog', { name: 'Paste 3 lines?' });
		await expect(dialog).toContainText('2 line breaks');
		await dialog.getByRole('button', { name: 'Cancel' }).click();
		await expect(field(page)).toBeFocused();
		expect(desk.typed).toBe('');
		await page.waitForTimeout(100);
		await page.keyboard.type('c');
		await expect.poll(() => desk.typed, 'the field takes keys after a dialog').toBe('c');
		desk.typed = '';
		await paste('whoami\r\nver\n');
		await page.getByRole('button', { name: 'Paste', exact: true }).click();
		await expect.poll(() => desk.typed).toBe('whoami\rver\r');

		desk.typed = '';
		await paste('x'.repeat(70_000));
		await expect(page.getByText('too much at once')).toBeVisible();
		await expect(field(page)).toBeFocused();
		await page.keyboard.type('y');
		await expect.poll(() => desk.typed).toBe('y');
	});

	test('RT-27: warns before each limit, and Keep open is an act without a key', async ({
		page
	}) => {
		const { desks } = await mount(page);
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		const desk = await open(page, desks);
		const idle = page.getByRole('alert').filter({ hasText: 'Nothing has been typed' });
		const life = page.getByRole('alert').filter({ hasText: 'its longest time' });
		const soon = () => Date.now() + 120_000;
		desk.says({ type: 'ending_soon', reason: 'idle', at_ms: soon() });
		await expect(idle).toContainText(/ends at \d+[:.]\d+/);
		await page.getByRole('button', { name: 'Keep open' }).click();
		await expect.poll(() => desk.of('keep').length).toBe(1);
		await expect(idle).toHaveCount(0);
		await expect(field(page)).toBeFocused();
		expect(desk.typed).toBe('');

		// A key moves the one limit and not the other, which nothing moves.
		desk.says({ type: 'ending_soon', reason: 'life_over', at_ms: soon() });
		await expect(life).toBeVisible();
		await expect(page.getByRole('button', { name: 'Keep open' })).toHaveCount(0);
		desk.says({ type: 'ending_soon', reason: 'idle', at_ms: soon() });
		await expect(idle).toBeVisible();
		await page.keyboard.type('x');
		await expect(idle).toHaveCount(0);
		await expect(life).toBeVisible();
	});

	test('RT-24: sends a new size when the page changes', async ({ page }) => {
		const { desks } = await mount(page);
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		const desk = await open(page, desks);
		const first = desk.of('open')[0]!;
		expect(first.cols).toBeGreaterThanOrEqual(20);
		// A full screen fits into its view.
		desk.prints(Array(first.rows).fill('x'.repeat(first.cols)).join(''));
		await expect(output(page).locator('.line').last()).toHaveText('x'.repeat(first.cols));
		const [across, down] = await output(page).evaluate((element) => [
			element.scrollWidth - element.clientWidth,
			element.scrollHeight - element.clientHeight
		]);
		expect([across! <= 1, down! <= 1], `${across} ${down}`).toEqual([true, true]);
		const size = page.viewportSize()!;
		await page.setViewportSize({ width: size.width, height: size.height + 220 });
		await expect
			.poll(() => desk.of('resize').at(-1)?.rows ?? first.rows)
			.toBeGreaterThan(first.rows);
		// Narrower as well, though its lines are as wide as it was.
		await page.setViewportSize({ width: Math.min(size.width - 80, 900), height: size.height });
		await expect
			.poll(() => desk.of('resize').at(-1)?.cols ?? first.cols)
			.toBeLessThan(first.cols - 6);
		const overflow = await page.evaluate(
			() => document.documentElement.scrollWidth - document.documentElement.clientWidth
		);
		expect(overflow).toBeLessThanOrEqual(0);
	});

	test('RT-63: says what ended it, and opens nothing by itself', async ({ page }) => {
		const { desks } = await mount(page);
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		const cases: Array<[number, TerminalToBrowser | undefined, string]> = [
			[
				1000,
				{ type: 'ended', reason: 'exited', exit_code: 3, output_dropped: false },
				'The shell ended with code 3.'
			],
			[4403, undefined, 'You may not use a terminal on this PC any more.'],
			[1001, undefined, 'The connection to the server was lost.']
		];
		for (const [code, last, words] of cases) {
			const desk = await open(page, desks);
			desk.prints('before the end');
			await expect(output(page)).toContainText('before the end');
			desk.ends(code, last);
			await expect(outcome(page)).toContainText(words);
			await expect(outcome(page)).toBeFocused();
			await expect(field(page)).toHaveAttribute('tabindex', '-1');
		}
		// A refusal is the first frame, and no shell has run.
		await page.getByRole('button', { name: 'Open a new terminal' }).click();
		await expect.poll(() => desks[cases.length]?.of('open').length).toBe(1);
		desks[cases.length]!.ends(1000, { type: 'refused', reason: 'machine_busy' });
		await expect(outcome(page)).toContainText('installing updates or a new agent');
		await page.waitForTimeout(1_500);
		expect(desks).toHaveLength(cases.length + 1);
	});

	test('RT-63: says when no shell was ever asked for, and what was never sent', async ({
		page
	}) => {
		const { desks } = await mount(page);
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		const desk = await open(page, desks);
		// The window is 16 KiB, and nothing is confirmed.
		desk.isDeaf = true;
		await pasteInto(page, 'x'.repeat(20_000));
		await expect.poll(() => desk.typed.length).toBe(16_384);
		desk.ends(1001);
		await expect(outcome(page)).toContainText('the end of it never reached the shell');

		await page.evaluate(() => {
			// A connection that never comes about, as behind a proxy that lets none through.
			window.WebSocket = class extends EventTarget {
				static readonly OPEN = 1;
				readyState = 0;
				constructor() {
					super();
					setTimeout(() => {
						this.readyState = 3;
						this.dispatchEvent(Object.assign(new Event('close'), { code: 1006 }));
					}, 50);
				}
				close() {}
			} as unknown as typeof WebSocket;
		});
		await page.getByRole('button', { name: 'Open a new terminal' }).click();
		await expect(outcome(page)).toContainText('Nothing was started.');
	});

	test('RT-50: after the end the keys are the page’s, wherever the focus is', async ({ page }) => {
		const { desks } = await mount(page);
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		let desk = await open(page, desks);
		const gone = { type: 'ended', reason: 'exited', exit_code: 0, output_dropped: false } as const;
		desk.ends(1000, gone);
		await expect(outcome(page)).toBeFocused();
		// From one end of the page to the other: nothing holds the focus.
		const seen = new Set<string>();
		for (let turn = 0; turn < 12; turn += 1) {
			await page.keyboard.press('Tab');
			seen.add(
				await page.evaluate(() => {
					const active = document.activeElement!;
					return active === document.body
						? 'body'
						: (active.getAttribute('aria-label') ?? active.tagName);
				})
			);
		}
		expect([...seen]).not.toContain(`Type into the terminal on ${HOST}`);

		// Where no other can be opened, and where the server is slow, the focus is on the message all the same.
		await page.route(`**/api/v1/tenants/${TENANT}/terminal-policy`, async (route) => {
			await new Promise((later) => setTimeout(later, 1_000));
			await route.fulfill({
				json: { technician_terminals: false, signed_script_mode: true, offered: true }
			});
		});
		desk = await open(page, desks);
		desk.ends(4403);
		await expect(outcome(page)).toBeFocused();
		await expect(page.getByTestId('terminal-barrier')).toContainText('signed scripts only');
		await expect(outcome(page)).toBeFocused();
	});

	test('RT-50: at the end the focus goes from the field to the reason, and nowhere between', async ({
		page
	}) => {
		const { desks } = await mount(page);
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		const desk = await open(page, desks);
		await expect(field(page)).toBeFocused();
		await page.evaluate(() => {
			const seen: string[] = [];
			(window as unknown as { seen: string[] }).seen = seen;
			const note = () => {
				const active = document.activeElement;
				const name = active?.getAttribute('data-testid') ?? active?.tagName ?? 'nothing';
				if (seen.at(-1) !== name) seen.push(name);
				requestAnimationFrame(note);
			};
			document.addEventListener(
				'focusout',
				(event) => event.relatedTarget === null && seen.push('lost'),
				true
			);
			note();
		});
		desk.ends(1001);
		await expect(outcome(page)).toBeFocused();
		await page.waitForTimeout(200);
		const seen = await page.evaluate(() => (window as unknown as { seen: string[] }).seen);
		expect(seen).toEqual(['TEXTAREA', 'terminal-outcome']);
	});

	test('RT-50: does not take the focus from somebody who has moved on', async ({ page }) => {
		const { desks } = await mount(page);
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		const desk = await open(page, desks);
		const back = page.getByRole('link', { name: /Back to/ });
		await back.focus();
		desk.ends(1001);
		await expect(outcome(page)).toContainText('was lost');
		await expect(outcome(page)).toHaveAttribute('aria-live', 'assertive');
		await page.waitForTimeout(300);
		await expect(back).toBeFocused();
	});

	test('RT-59: opens nothing on a PC for which nobody pressed the button', async ({ page }) => {
		const { desks } = await mount(page);
		const other = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd2';
		const before = `**/api/v1/tenants/${TENANT}/devices/`;
		await page.route(`${before}${other}`, (route) =>
			route.fulfill({
				json: { ...DEVICE_INFO, id: other, hostname: 'SERVER-02' }
			})
		);
		let answer: (() => void) | undefined;
		await page.route(`${before}${DEVICE}/terminal`, async (route) => {
			await new Promise<void>((later) => (answer = later));
			await route.fulfill({ status: 204 }).catch(() => {});
		});
		await page.goto(ADDRESS.replace(DEVICE, other), { waitUntil: 'networkidle' });
		// Within the page, so that the component stays.
		await page.evaluate((address) => {
			const link = document.createElement('a');
			link.href = address;
			document.body.append(link);
			link.click();
			link.remove();
		}, ADDRESS);
		await expect(page.getByRole('heading', { level: 1 })).toHaveText(`Terminal on ${HOST}`);
		await page.getByRole('button', { name: 'Open terminal' }).click();
		await expect.poll(() => answer !== undefined).toBe(true);
		await page.goBack();
		await expect(page.getByRole('heading', { level: 1 })).toHaveText('Terminal on SERVER-02');
		answer!();
		await page.waitForTimeout(700);
		expect(desks).toHaveLength(0);
		await expect(page.getByRole('button', { name: 'Open terminal' })).toBeEnabled();
	});

	test('RT-62: reads out the same words again, and what a key without a character wrote', async ({
		page
	}) => {
		const { desks } = await mount(page);
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		const desk = await open(page, desks);
		const said = page.getByTestId('terminal-spoken').locator('div');
		for (let turn = 1; turn <= 3; turn += 1) {
			desk.prints('PC1\r\n');
			await expect(said.filter({ hasText: 'Output: PC1' })).toHaveCount(turn);
		}
		await page.keyboard.press('ArrowUp');
		desk.prints('Remove-Item C:\\Data');
		await expect(spoken(page)).toHaveText('Output: Remove-Item C:\\Data');
		await page.keyboard.type('x');
		desk.prints('x');
		await page.waitForTimeout(600);
		await expect(spoken(page)).toHaveText('Output: Remove-Item C:\\Data');
	});

	test('RT-61: a selection is copied, and any other key goes on typing', async ({ page }) => {
		const { desks } = await mount(page);
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		const desk = await open(page, desks);
		desk.prints('chosen words');
		await expect(output(page)).toContainText('chosen words');
		const select = async () => {
			await output(page).evaluate((element) => {
				(element as HTMLElement).focus();
				document.getSelection()!.selectAllChildren(element.querySelector('.line')!);
			});
		};
		await select();
		const isMac = await page.evaluate(() => /Mac|iPhone|iPad/.test(navigator.platform));
		await page.keyboard.press(isMac ? 'Meta+c' : 'Control+c');
		await page.waitForTimeout(200);
		expect(desk.typed).toBe('');
		const chosen = () => page.evaluate(() => String(document.getSelection()));
		expect(await chosen()).toContain('chosen words');
		// Nor does another key that writes nothing take the selection away before it can be copied.
		for (const key of isMac ? ['ContextMenu'] : ['ContextMenu', 'Control+Insert']) {
			await output(page).evaluate((element, name) => {
				const [last, held] = name.split('+').reverse();
				const init = { key: last!, ctrlKey: held === 'Control', bubbles: true, cancelable: true };
				element.dispatchEvent(new KeyboardEvent('keydown', init));
			}, key);
			expect(await chosen(), key).toContain('chosen words');
		}
		await select();
		await page.keyboard.type('dir');
		await expect.poll(() => desk.typed).toBe('dir');
		await expect(field(page)).toBeFocused();
		await output(page).focus();
		await pasteInto(page, 'one line');
		await expect.poll(() => desk.typed).toBe('dirone line');
		// Reading keys stay with the output, and Tab goes on from it.
		await output(page).focus();
		await page.keyboard.press('ArrowUp');
		await page.keyboard.press('Tab');
		await expect(field(page)).toBeFocused();
		expect(desk.typed).toBe('dirone line');
	});

	test('RT-60: a few bytes do not stop the page', async ({ page }) => {
		const { desks } = await mount(page);
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		const desk = await open(page, desks);
		const most = 2_147_483_647;
		desk.prints(
			'SLMTbIZ'
				.split('')
				.map((final) => `${ESC}[${most}${final}`)
				.join('')
		);
		// A page of single signs, each an element of its own, and colours that change with each character.
		for (let turn = 0; turn < 40; turn += 1) {
			desk.prints(`─${ESC}[${20}b`.repeat(300));
			desk.prints(Array.from({ length: 1_500 }, (_, at) => `${ESC}[3${1 + (at % 2)}mx`).join(''));
		}
		desk.prints(`${ESC}[0m\r\nstill here`);
		const began = Date.now();
		await page.keyboard.type('k');
		await expect.poll(() => desk.typed, { timeout: 5_000 }).toBe('k');
		expect(Date.now() - began).toBeLessThan(5_000);
		await expect(output(page)).toContainText('still here', { timeout: 30_000 });
		const counted = await output(page).evaluate((element) => ({
			all: element.querySelectorAll('span').length,
			lines: element.querySelectorAll('.line').length
		}));
		expect(counted.all).toBeLessThan(counted.lines * 45 + 200 * 60);
	});

	test('RT-59: a sign-out ends it, and signing in again opens nothing', async ({ page }) => {
		const { desks, signs } = await mount(page);
		const broken: string[] = [];
		page.on('pageerror', (error) => broken.push(String(error)));
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		const desk = await open(page, desks);
		desk.prints('something private');
		await expect(output(page)).toContainText('something private');
		signs.in = false;
		// The emulator is still at this when the page has gone to the sign-in.
		desk.prints(`${ESC}[30Lx`.repeat(20_000));
		desk.ends(4401);
		await expect(page.getByLabel('Email address')).toBeVisible();
		await expect(page.getByText('something private')).toHaveCount(0);
		await page.waitForTimeout(500);
		expect(broken).toEqual([]);
		signs.in = true;
		await page.getByLabel('Email address').fill('ada@example.test');
		await page.getByLabel('Password').fill('a long password');
		await page.getByLabel('Authenticator code').fill('123456');
		await page.getByRole('button', { name: 'Sign in with password' }).click();
		await expect(page.getByRole('button', { name: 'Open terminal' })).toBeVisible();
		await page.waitForTimeout(500);
		expect(desks).toHaveLength(1);
		await expect(page.getByTestId('terminal')).toHaveCount(0);
	});

	test('RT-59: asks before it is left while a shell runs, and ends it then', async ({ page }) => {
		const { desks } = await mount(page);
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		let desk = await open(page, desks);
		await page.getByRole('link', { name: /Back to/ }).click();
		const dialog = page.getByRole('dialog', { name: 'Close the terminal and leave?' });
		await dialog.getByRole('button', { name: 'Stay' }).click();
		await expect(page).toHaveURL(new RegExp(`${ADDRESS}$`));
		expect(desk.closedByPage).toBe(false);
		// The question goes with what it asks about.
		await page.getByRole('link', { name: /Back to/ }).click();
		await expect(dialog).toBeVisible();
		desk.ends(1001);
		await expect(dialog).toBeHidden();
		await expect(outcome(page)).toBeFocused();
		desk = await open(page, desks);
		await page.getByRole('link', { name: /Back to/ }).click();
		await dialog.getByRole('button', { name: 'Close and leave' }).click();
		await expect(page).toHaveURL(new RegExp(`/devices/${TENANT}/${DEVICE}$`));
		await expect.poll(() => desk.closedByPage).toBe(true);
	});

	test('RT-59: says why none opens', async ({ page }) => {
		const scenes: Array<[Scene, string]> = [
			[{ role: 'technician' }, 'An administrator can allow it'],
			[{ role: 'auditor' }, 'Your role in this tenant does not open terminals'],
			[{ policy: { signed_script_mode: true } }, 'This tenant runs signed scripts only'],
			[{ policy: { offered: false } }, 'This server opens no terminals'],
			[{ device: { revoked_ms: NOW_MS } }, 'This device was revoked'],
			[{ device: { agent_removed_ms: NOW_MS } }, 'The agent was removed'],
			[
				{ device: { capabilities: { conpty: { available: false } } } },
				'This Windows cannot run a terminal'
			]
		];
		for (const [scene, words] of scenes) {
			await page.unrouteAll();
			const { desks } = await mount(page, scene);
			await page.goto(ADDRESS, { waitUntil: 'networkidle' });
			await expect(page.getByTestId('terminal-barrier')).toContainText(words);
			await expect(page.getByRole('button', { name: 'Open terminal' })).toHaveCount(0);
			expect(desks).toHaveLength(0);
		}
		await page.unrouteAll();
		await mount(page, { role: 'technician', policy: { technician_terminals: true } });
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		await expect(page.getByRole('button', { name: 'Open terminal' })).toBeEnabled();
	});

	test('RT-11: a key renews the session once a minute, and output never does', async ({ page }) => {
		await page.clock.install({ time: new Date() });
		const { desks, activity } = await mount(page);
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		const desk = await open(page, desks);
		const before = activity.count;
		await page.clock.fastForward(120_000);
		desk.prints('output');
		await page.clock.runFor(1_000);
		await expect(output(page)).toContainText('output');
		expect(activity.count).toBe(before);
		await page.keyboard.type('abc');
		await expect.poll(() => activity.count).toBe(before + 1);
		// Text without a key is an act as well.
		await page.clock.fastForward(120_000);
		await page.keyboard.insertText('dictated');
		await expect.poll(() => activity.count).toBe(before + 2);
	});

	test('RT-45, MT-159: asks for the proof again before it connects', async ({ page }) => {
		const { desks } = await mount(page);
		let refused = 0;
		await page.route(`**/api/v1/tenants/${TENANT}/devices/${DEVICE}/terminal`, (route) => {
			if (refused > 0) return route.fulfill({ status: 204 });
			refused += 1;
			return route.fulfill({
				status: 403,
				json: { error: 'step_up_required', message: 'Fresh verification required.' }
			});
		});
		await page.route('**/api/v1/session/step-up', (route) =>
			route.fulfill({ json: session('tenant_admin') })
		);
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		await page.getByRole('button', { name: 'Open terminal' }).click();
		const dialog = page.getByRole('dialog', { name: 'Confirm your identity' });
		await expect(dialog).toBeVisible();
		expect(desks, 'nothing connects before the proof').toHaveLength(0);
		await dialog.getByLabel('Six-digit authenticator code').fill('123456');
		await dialog.getByRole('button', { name: 'Verify code' }).click();
		await expect.poll(() => desks[0]?.of('open').length).toBe(1);
		desks[0]!.runs();
		await expect(field(page)).toBeFocused();
		await page.keyboard.type('z');
		await expect.poll(() => desks[0]!.typed).toBe('z');
	});

	test('RT-59: a cancelled proof leaves the focus on the button', async ({ page }) => {
		const { desks } = await mount(page);
		await page.route(`**/api/v1/tenants/${TENANT}/devices/${DEVICE}/terminal`, (route) =>
			route.fulfill({
				status: 403,
				json: { error: 'step_up_required', message: 'Fresh verification required.' }
			})
		);
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		const button = page.getByRole('button', { name: 'Open terminal' });
		await button.focus();
		await page.keyboard.press('Enter');
		const dialog = page.getByRole('dialog', { name: 'Confirm your identity' });
		await expect(dialog).toBeVisible();
		await page.keyboard.press('Escape');
		await expect(dialog).toBeHidden();
		await expect(button).toBeFocused();
		expect(desks).toHaveLength(0);
	});

	test('RT-59: whoever stays keeps the tenant of the PC, also when the terminal ends meanwhile', async ({
		page
	}) => {
		const { desks } = await mount(page, { other: true });
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		const tenants = page.getByLabel('Active tenant');
		await expect(tenants).toHaveValue(TENANT);
		const dialog = page.getByRole('dialog', { name: 'Close the terminal and leave?' });
		const desk = await open(page, desks);
		await tenants.selectOption(OTHER);
		await dialog.getByRole('button', { name: 'Stay' }).click();
		await expect(tenants).toHaveValue(TENANT);
		expect(desk.closedByPage).toBe(false);
		await tenants.selectOption(OTHER);
		await expect(dialog).toBeVisible();
		desk.ends(1001);
		await expect(dialog).toBeHidden();
		await expect(tenants).toHaveValue(TENANT);
		await expect(page).toHaveURL(new RegExp(`${ADDRESS}$`));
		await open(page, desks);
	});

	test('RT-61: shows what an input method composes, and sends it once', async ({
		page,
		browserName
	}) => {
		test.skip(browserName !== 'chromium', 'only its protocol can compose');
		const { desks } = await mount(page);
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		const desk = await open(page, desks);
		const ime = await page.context().newCDPSession(page);
		await ime.send('Input.imeSetComposition', { text: 'にほ', selectionStart: 2, selectionEnd: 2 });
		await expect(field(page)).toHaveValue('にほ');
		await expect(field(page)).toHaveCSS('opacity', '1');
		await ime.send('Input.insertText', { text: '日本' });
		await expect.poll(() => desk.typed).toBe('日本');
		await expect(field(page)).toHaveValue('');
		await expect(field(page)).toHaveCSS('opacity', '0');
	});

	test('RT-60: reversed text is seen in the system’s own colours', async ({
		page,
		browserName
	}) => {
		test.skip(browserName !== 'chromium', 'only it emulates them');
		const { desks } = await mount(page);
		await page.emulateMedia({ forcedColors: 'active' });
		await page.goto(ADDRESS, { waitUntil: 'networkidle' });
		const desk = await open(page, desks);
		desk.prints(`plain ${ESC}[7mchosen${ESC}[0m ${ESC}[41mred${ESC}[0m`);
		const ground = (selector: string) =>
			output(page)
				.locator(selector)
				.evaluate((element) => getComputedStyle(element).backgroundColor);
		await expect(output(page).locator('.ground-reverse')).toHaveText('chosen');
		expect(await ground('.ground-reverse')).not.toBe(
			await output(page).evaluate((element) => getComputedStyle(element).backgroundColor)
		);
		await expect(output(page).locator('.ground-red')).toHaveCSS('outline-style', 'solid');
	});

	test('MT-162: an administrator lets technicians open terminals, and takes it back', async ({
		page
	}) => {
		await mount(page);
		const sent: unknown[] = [];
		await page.route(`**/api/v1/tenants/${TENANT}/terminal-policy`, (route) => {
			const body = route.request().postDataJSON() as { technician_terminals: boolean } | null;
			if (body) sent.push(body);
			return route.fulfill({
				json: {
					technician_terminals: body?.technician_terminals ?? false,
					signed_script_mode: false,
					offered: true
				}
			});
		});
		await page.route(`**/api/v1/tenants/${TENANT}/scripts**`, (route) =>
			route.fulfill({ json: { items: [], next_cursor: null } })
		);
		await page.route('**/api/v1/scripts**', (route) =>
			route.fulfill({ json: { items: [], next_cursor: null } })
		);
		await page.goto('/scripts', { waitUntil: 'networkidle' });
		const panel = page.getByTestId('technician-terminals');
		await expect(panel).toContainText('Only administrators can open a terminal');
		await panel.getByRole('button', { name: 'Let technicians open terminals' }).click();
		const dialog = page.getByRole('dialog', { name: 'Let technicians open terminals?' });
		await dialog.getByRole('button', { name: 'Cancel' }).click();
		expect(sent).toEqual([]);
		await panel.getByRole('button', { name: 'Let technicians open terminals' }).click();
		await dialog.getByRole('button', { name: 'Let them' }).click();
		await expect(panel).toContainText('Administrators and technicians can open a terminal');
		await panel.getByRole('button', { name: 'Do not let technicians open terminals' }).click();
		await expect(panel).toContainText('Those that they had open have ended.');
		expect(sent).toEqual([{ technician_terminals: true }, { technician_terminals: false }]);
	});
});
