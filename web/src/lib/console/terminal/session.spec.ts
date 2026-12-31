import { readFileSync } from 'node:fs';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
	clampSize,
	decodeBytes,
	encodeBytes,
	INPUT_PIECE_BYTES,
	INPUT_WINDOW_BYTES,
	isTerminalAnswer,
	parseTerminalFrame,
	PASTE_BYTES,
	SILENT_MS,
	STARTING_MS,
	terminalOutcomeAction,
	TerminalSession,
	terminalUrl,
	type LastInput,
	type TerminalOutcome,
	type TerminalPhase
} from './session.ts';

type Sent = { type: string; [member: string]: unknown };

class FakeSocket extends EventTarget {
	readyState: number = WebSocket.CONNECTING;
	readonly sent: Sent[] = [];
	closedWith: number | null = null;
	send(text: string): void {
		this.sent.push(JSON.parse(text) as Sent);
	}
	close(code: number): void {
		this.readyState = WebSocket.CLOSING;
		this.closedWith = code;
	}
	opens(): void {
		this.readyState = WebSocket.OPEN;
		this.dispatchEvent(new Event('open'));
	}
	says(frame: object | string): void {
		const data = typeof frame === 'string' ? frame : JSON.stringify(frame);
		this.dispatchEvent(new MessageEvent('message', { data }));
	}
	ends(code: number): void {
		this.readyState = WebSocket.CLOSED;
		this.dispatchEvent(Object.assign(new Event('close'), { code }));
	}
	of(type: string): Sent[] {
		return this.sent.filter((frame) => frame.type === type);
	}
}

const OPENED = {
	type: 'opened',
	terminal_id: 'id',
	shell: 'cmd',
	opened_ms: 1,
	idle_s: 900,
	life_s: 14_400
};
const encoder = new TextEncoder();
const bytes = (length: number) => new Uint8Array(length).fill(97);

function start() {
	const socket = new FakeSocket();
	const phases: TerminalPhase[] = [];
	const outcomes: TerminalOutcome[] = [];
	const lastInputs: LastInput[] = [];
	const silent: boolean[] = [];
	const output: Array<{ data: Uint8Array; processed: () => void }> = [];
	const soon: Array<[string, number]> = [];
	const session = new TerminalSession(
		'wss://localhost/x',
		'cmd',
		{ cols: 100, rows: 30 },
		{
			onPhase: (phase) => phases.push(phase),
			onOutput: (data, processed) => output.push({ data, processed }),
			onEndingSoon: (reason, at) => soon.push([reason, at]),
			onSilent: (isSilent) => silent.push(isSilent),
			onOver: (outcome, lastInput) => {
				outcomes.push(outcome);
				lastInputs.push(lastInput);
			},
			webSocketFactory: () => socket as unknown as WebSocket,
			now: () => Date.now()
		}
	);
	return { socket, phases, outcomes, lastInputs, silent, output, soon, session };
}

function open() {
	const made = start();
	made.socket.opens();
	made.socket.says(OPENED);
	return made;
}

beforeEach(() => void vi.useFakeTimers({ now: 1_000_000 }));
afterEach(() => void vi.useRealTimers());

describe('RT-43 the frames', () => {
	it('opens once, with the shell and the size, and types nothing before the shell runs', () => {
		const { socket, phases, session } = start();
		expect(session.type(bytes(1))).toBe(false);
		socket.opens();
		expect(socket.sent).toEqual([{ type: 'open', shell: 'cmd', cols: 100, rows: 30 }]);
		expect(session.type(bytes(1))).toBe(false);
		session.answer('\u001b[0n');
		session.keepOpen();
		expect(socket.sent).toHaveLength(1);
		socket.says(OPENED);
		expect(phases).toEqual(['starting', 'open']);
		session.keepOpen();
		expect(socket.sent.at(-1)).toEqual({ type: 'keep' });
	});

	it('reads the frames of the rules and no other', () => {
		expect(parseTerminalFrame(JSON.stringify(OPENED))).toEqual(OPENED);
		for (const broken of [
			'x',
			'null',
			'[]',
			'{"type":"attach"}',
			'{"type":"refused"}',
			'{"type":"output","offset":-1,"data_b64":""}',
			'{"type":"output","offset":0}',
			'{"type":"ack","received":1.5}',
			'{"type":"ended","reason":"exited","exit_code":"0","output_dropped":false}',
			'{"type":"ending_soon","reason":"idle"}'
		]) {
			expect(parseTerminalFrame(broken), broken).toBeNull();
		}
	});

	it('gives up on a server that leaves a gap, confirms what was not sent, or cannot be read', () => {
		for (const frame of [
			{ type: 'output', offset: 3, data_b64: 'YQ' },
			{ type: 'output', offset: 0, data_b64: 'a+b/' },
			{ type: 'ack', received: 1 },
			'nonsense'
		]) {
			const { socket, outcomes } = open();
			socket.says(frame);
			expect(outcomes).toEqual([{ kind: 'closed', code: 4400, asked: true }]);
			expect(socket.closedWith).toBe(1000);
		}
	});

	it('has one address, on its own origin', () => {
		expect(terminalUrl('https://rmm.example', 'a/b', 'c')).toBe(
			'wss://rmm.example/api/v1/tenants/a%2Fb/devices/c/terminal'
		);
	});

	it('writes bytes as base64url without padding, and reads nothing else', () => {
		const all = Uint8Array.from({ length: 256 }, (_, index) => index);
		expect(decodeBytes(encodeBytes(all))).toEqual(all);
		expect(encodeBytes(encoder.encode('dir\r'))).toBe('ZGlyDQ');
		for (const broken of ['a+b/', 'YQ==', 'Y', 'a b']) expect(decodeBytes(broken)).toBeNull();
	});
});

describe('RT-21, RT-22 what is typed', () => {
	it('joins what comes quickly, and counts every byte', () => {
		const { socket, session } = open();
		session.type(encoder.encode('d'));
		session.type(encoder.encode('i'));
		session.type(encoder.encode('r\r'));
		expect(socket.of('input')).toEqual([{ type: 'input', offset: 0, data_b64: 'ZA' }]);
		vi.advanceTimersByTime(50);
		expect(socket.of('input')[1]).toEqual({ type: 'input', offset: 1, data_b64: 'aXIN' });
		expect(session.unconfirmed).toBe(4);
		socket.says({ type: 'ack', received: 4 });
		expect(session.unconfirmed).toBe(0);
	});

	it('sends a long paste in pieces, inside the window, and refuses a longer one whole', () => {
		const { socket, session } = open();
		expect(session.type(bytes(PASTE_BYTES + 1))).toBe(false);
		expect(session.type(bytes(PASTE_BYTES))).toBe(true);
		vi.advanceTimersByTime(5_000);
		expect(socket.of('input').map((frame) => frame.offset)).toEqual([0, 4_096, 8_192, 12_288]);
		// Another one waits until there is room again.
		expect(session.type(bytes(INPUT_WINDOW_BYTES + 1))).toBe(false);
		let received = 0;
		for (let turn = 0; turn < 40 && session.unconfirmed > 0; turn += 1) {
			received += INPUT_PIECE_BYTES;
			socket.says({ type: 'ack', received });
			vi.advanceTimersByTime(50);
		}
		expect(socket.of('input')).toHaveLength(PASTE_BYTES / INPUT_PIECE_BYTES);
		expect(session.unconfirmed).toBe(0);
	});

	it('has at most sixteen pieces on the way and twenty a second', () => {
		const { socket, session } = open();
		for (let at = 0; at < 1_000; at += 5) {
			session.type(bytes(1));
			vi.advanceTimersByTime(5);
		}
		expect(socket.of('input')).toHaveLength(16);
		let received = 0;
		for (let at = 0; at < 1_000; at += 5) {
			const last = socket.of('input').at(-1)!;
			received = (last.offset as number) + decodeBytes(last.data_b64 as string)!.length;
			socket.says({ type: 'ack', received });
			session.type(bytes(1));
			vi.advanceTimersByTime(5);
		}
		expect(socket.of('input').length).toBeLessThanOrEqual(16 + 21);
		expect(received).toBeGreaterThan(300);
	});
});

describe('RT-28 the answers of the terminal itself', () => {
	it('knows the same forms as the server', () => {
		const long = '1;'.repeat(7) + '1';
		for (const good of ['[1;1R', '[200;500R', '[?1;2c', '[>0;276;0c', '[0n', `[?${long}c`]) {
			expect(isTerminalAnswer(`\u001b${good}`), good).toBe(true);
		}
		for (const bad of [
			'[1R',
			'[1;2;3R',
			'[?1;2R',
			'[1c',
			'[3n',
			'[100000;1R',
			'[;1R',
			`[?${long};1c`,
			'[1;1Rx',
			'[1;1R\n',
			']0;x',
			'[I',
			'[200~'
		]) {
			expect(isTerminalAnswer(`\u001b${bad}`), bad).toBe(false);
		}
		expect(isTerminalAnswer('calc\r')).toBe(false);
	});

	it('sends ten in a second and drops the rest before they have an offset', () => {
		const { socket, session } = open();
		for (let count = 0; count < 25; count += 1) session.answer('\u001b[0n');
		session.answer('format c:\r');
		expect(socket.of('answer')).toHaveLength(10);
		session.type(encoder.encode('x'));
		expect(socket.of('input')[0]!.offset).toBe(40);
		vi.advanceTimersByTime(1_000);
		session.answer('\u001b[1;1R');
		expect(socket.of('answer')).toHaveLength(11);
	});
});

describe('RT-23 what is printed', () => {
	it('is confirmed when the screen has it, not when it arrives', () => {
		const { socket, output } = open();
		socket.says({ type: 'output', offset: 0, data_b64: encodeBytes(bytes(10)) });
		socket.says({ type: 'output', offset: 10, data_b64: encodeBytes(bytes(5)) });
		expect(socket.of('ack')).toEqual([]);
		output[0]!.processed();
		expect(socket.of('ack')).toEqual([]);
		output[1]!.processed();
		expect(socket.of('ack')).toEqual([{ type: 'ack', received: 15 }]);
	});

	it('is confirmed at least every 16 KiB', () => {
		const { socket, output } = open();
		for (let count = 0; count < 4; count += 1) {
			socket.says({
				type: 'output',
				offset: count * 16_384,
				data_b64: encodeBytes(bytes(16_384))
			});
		}
		output[0]!.processed();
		expect(socket.of('ack')).toEqual([{ type: 'ack', received: 16_384 }]);
		output[1]!.processed();
		expect(socket.of('ack')).toHaveLength(2);
	});

	it('RT-21: is confirmed ten times a second at most when little comes, and then to the end', () => {
		const { socket, output } = open();
		for (let at = 0; at < 100; at += 1) {
			socket.says({ type: 'output', offset: at, data_b64: encodeBytes(bytes(1)) });
			output[at]!.processed();
			vi.advanceTimersByTime(10);
		}
		expect(socket.of('ack').length).toBeLessThanOrEqual(11);
		vi.advanceTimersByTime(100);
		expect(socket.of('ack').at(-1)).toEqual({ type: 'ack', received: 100 });
	});

	it('RT-21: everything together stays inside fifty frames a second', () => {
		const { socket, session, output } = open();
		const before = socket.sent.length;
		for (let at = 0; at < 1_000; at += 1) {
			session.type(bytes(1));
			session.answer('\u001b[0n');
			session.resize({ cols: 60 + (at % 30), rows: 30 });
			socket.says({ type: 'output', offset: at, data_b64: encodeBytes(bytes(1)) });
			output[at]!.processed();
			const last = [...socket.of('input'), ...socket.of('answer')]
				.map((frame) => (frame.offset as number) + decodeBytes(frame.data_b64 as string)!.length)
				.reduce((a, b) => Math.max(a, b), 0);
			socket.says({ type: 'ack', received: last });
			vi.advanceTimersByTime(10);
		}
		expect(socket.sent.length - before).toBeLessThanOrEqual(10 * 45);
	});
});

describe('RT-24 the size', () => {
	it('is kept inside the limits', () => {
		expect(clampSize({ cols: 3, rows: 900 })).toEqual({ cols: 20, rows: 200 });
		expect(clampSize({ cols: NaN, rows: 24.9 })).toEqual({ cols: 20, rows: 24 });
	});

	it('is sent twice a second at most, and only the latest', () => {
		const { socket, session } = open();
		for (let cols = 60; cols < 90; cols += 1) session.resize({ cols, rows: 30 });
		expect(socket.of('resize')).toEqual([]);
		vi.advanceTimersByTime(500);
		expect(socket.of('resize')).toEqual([{ type: 'resize', cols: 89, rows: 30 }]);
		session.resize({ cols: 89, rows: 30 });
		vi.advanceTimersByTime(5_000);
		expect(socket.of('resize')).toHaveLength(1);
	});

	it('is sent while the shell starts', () => {
		const { socket, session } = start();
		session.resize({ cols: 50, rows: 20 });
		socket.opens();
		vi.advanceTimersByTime(500);
		expect(socket.sent.map((frame) => frame.type)).toEqual(['open', 'resize']);
	});
});

describe('RT-48 the end', () => {
	it('has the reason of the last frame, once', () => {
		const { socket, session, output, phases, outcomes } = open();
		socket.says({ type: 'ended', reason: 'exited', exit_code: 3, output_dropped: true });
		// Nothing counts after it, also when the connection stays.
		expect([session.type(bytes(1)), socket.closedWith]).toEqual([false, 1000]);
		socket.says({ type: 'output', offset: 0, data_b64: 'YQ' });
		socket.says({ type: 'refused', reason: 'busy' });
		expect(output).toEqual([]);
		socket.ends(1006);
		const outcome = { kind: 'ended', reason: 'exited', exitCode: 3, outputDropped: true };
		expect(outcomes).toEqual([outcome]);
		expect(phases.at(-1)).toBe('over');
	});

	it('has the code where there is no frame, and never connects again', () => {
		for (const code of [1001, 1006, 4401, 4403, 4413]) {
			const { socket, session, outcomes } = open();
			socket.ends(code);
			vi.advanceTimersByTime(60_000);
			expect(outcomes).toEqual([{ kind: 'closed', code, asked: true }]);
			expect(session.type(bytes(1))).toBe(false);
		}
	});

	it('says that it was refused', () => {
		const { socket, outcomes } = start();
		socket.opens();
		socket.says({ type: 'refused', reason: 'busy' });
		socket.ends(1000);
		expect(outcomes).toEqual([{ kind: 'refused', reason: 'busy' }]);
	});

	it('closes when the operator says so, and does not wait for ever', () => {
		const { socket, session, phases, outcomes } = open();
		session.type(bytes(5_000));
		session.close();
		session.close();
		expect(socket.of('close')).toHaveLength(1);
		vi.advanceTimersByTime(1_000);
		// What waited is not typed any more.
		expect(socket.of('input')).toHaveLength(1);
		expect(phases.at(-1)).toBe('closing');
		vi.advanceTimersByTime(4_000);
		expect(outcomes).toEqual([{ kind: 'closed', code: 1006, asked: true }]);
		expect(socket.closedWith).toBe(1000);
	});

	it('is closed while it connects', () => {
		const { socket, session, outcomes } = start();
		session.close();
		socket.ends(1006);
		expect(outcomes[0]).toMatchObject({ kind: 'ended', reason: 'operator_closed' });
	});

	it('goes away with its page without a word', () => {
		const { socket, session, outcomes, phases } = open();
		const before = phases.length;
		session.abandon();
		socket.ends(1006);
		expect([outcomes, phases.length, socket.closedWith]).toEqual([[], before, 1000]);
	});

	it('tells two minutes before', () => {
		const { socket, soon } = open();
		socket.says({ type: 'ending_soon', reason: 'idle', at_ms: 5 });
		expect(soon).toEqual([['idle', 5]]);
	});

	it('RT-63: knows whether a shell had been asked for', () => {
		const { socket, outcomes } = start();
		socket.ends(1006);
		expect(outcomes).toEqual([{ kind: 'closed', code: 1006, asked: false }]);
	});

	it('RT-63: says what became of the last input', () => {
		const typed = (length: number, confirmed: number) => {
			const { socket, session, lastInputs } = open();
			session.type(bytes(length));
			if (confirmed > 0) socket.says({ type: 'ack', received: confirmed });
			socket.ends(1006);
			return lastInputs[0];
		};
		expect(typed(3, 3)).toBe('confirmed');
		expect(typed(3, 0)).toBe('unknown');
		expect(typed(INPUT_PIECE_BYTES + 1, 0)).toBe('not_sent');
	});

	it('RT-63: says when nothing is heard of what was typed, and when it is again', () => {
		const { socket, session, silent } = open();
		vi.advanceTimersByTime(SILENT_MS * 2);
		expect(silent).toEqual([]);
		session.type(bytes(1));
		vi.advanceTimersByTime(SILENT_MS - 1);
		session.type(bytes(1));
		expect(silent).toEqual([]);
		vi.advanceTimersByTime(1);
		expect(silent).toEqual([true]);
		socket.says({ type: 'ack', received: 1 });
		expect(silent).toEqual([true, false]);
		vi.advanceTimersByTime(SILENT_MS);
		expect(silent).toEqual([true, false, true]);
		socket.says({ type: 'ack', received: 2 });
		vi.advanceTimersByTime(SILENT_MS * 2);
		expect(silent).toEqual([true, false, true, false]);
	});

	it('RT-63: does not wait for ever for a shell, and for a running one it does', () => {
		const connecting = start();
		const starting = start();
		starting.socket.opens();
		vi.advanceTimersByTime(STARTING_MS);
		expect(starting.outcomes).toEqual([{ kind: 'closed', code: 1006, asked: true }]);
		expect(connecting.outcomes).toEqual([{ kind: 'closed', code: 1006, asked: false }]);
		const running = open();
		vi.advanceTimersByTime(STARTING_MS * 2);
		expect(running.outcomes).toEqual([]);
	});

	it('RT-48 / RT-63 / TM-35: 4401 signs out directly without waiting on a follow-up session check', () => {
		expect(terminalOutcomeAction({ kind: 'closed', code: 4401, asked: true })).toBe('sign_out');
		expect(terminalOutcomeAction({ kind: 'closed', code: 4401, asked: false })).toBe('sign_out');
		expect(terminalOutcomeAction({ kind: 'closed', code: 4403, asked: true })).toBe(
			'refresh_session'
		);
		expect(terminalOutcomeAction({ kind: 'closed', code: 1006, asked: true })).toBe(
			'reload_device'
		);
		expect(
			terminalOutcomeAction({
				kind: 'ended',
				reason: 'exited',
				exitCode: 0,
				outputDropped: false
			})
		).toBe('reload_device');
		expect(terminalOutcomeAction({ kind: 'refused', reason: 'busy' })).toBe('reload_device');

		const pageSource = readFileSync(
			new URL(
				'../../../routes/devices/[tenantId]/[deviceId]/terminal/+page.svelte',
				import.meta.url
			),
			'utf8'
		);
		expect(pageSource).toContain('consoleStore.handleUnauthorized()');
		expect(pageSource).not.toContain('consoleStore.api.getSession()');
	});
});
