import type { TerminalFromBrowser, TerminalShellName, TerminalToBrowser } from '#lib/api/types.ts';
import { OPERATOR_STREAM_PROTOCOL } from '../job-stream.ts';

/**
 * One interactive terminal over the browser's WebSocket (`docs/spec/terminal.md`, RT-21, RT-22, RT-23, RT-28, RT-43, RT-48).
 *
 * It counts the bytes of both directions, keeps inside every window and rate, and says once how the terminal ended. It draws
 * nothing, keeps nothing that was typed or printed once it is sent or given on, and never opens a second connection: a
 * terminal that is over stays over.
 */

/** RT-22, RT-21 and RT-43: what may be on the way to the shell, one piece, and how many pieces wait for a confirmation. */
export const INPUT_WINDOW_BYTES = 16_384;
export const INPUT_PIECE_BYTES = 4_096;
export const INPUT_PIECES = 16;
/** RT-22: the most that one paste may hold, and so the most that waits here. */
export const PASTE_BYTES = 65_536;
/** RT-43: bytes of output are confirmed at least this often, and when all of them are processed. */
export const CONFIRM_BYTES = 16_384;
/** RT-21, item 4: twenty pieces, two sizes, ten answers and ten confirmations a second stay inside the server's fifty. */
const INPUT_EVERY_MS = 50;
const SIZE_EVERY_MS = 500;
const ANSWERS_PER_SECOND = 10;
const CONFIRM_EVERY_MS = 100;
/** RT-63, items 3 and 4: how long nothing may be heard of what was typed, and of a shell that should start. */
export const SILENT_MS = 10_000;
export const STARTING_MS = 60_000;
/** How long the server may take to say goodbye after `close`. */
const GOODBYE_MS = 5_000;

export type TerminalSizeInCells = { cols: number; rows: number };

/** RT-24. */
export function clampSize({ cols, rows }: TerminalSizeInCells): TerminalSizeInCells {
	const within = (value: number, low: number, high: number) =>
		Math.min(high, Math.max(low, Number.isFinite(value) ? Math.floor(value) : low));
	return { cols: within(cols, 20, 500), rows: within(rows, 5, 200) };
}

export type TerminalPhase = 'connecting' | 'starting' | 'open' | 'closing' | 'over';

/** How it ended, before anybody finds words for it. */
export type TerminalOutcome =
	| { kind: 'refused'; reason: string }
	| { kind: 'ended'; reason: string; exitCode: number | null; outputDropped: boolean }
	/** The connection closed with a code and no last frame. `asked`: the server had been asked for a shell. */
	| { kind: 'closed'; code: number; asked: boolean };

/** What became of the last of what the operator entered (RT-63, item 2). */
export type LastInput = 'confirmed' | 'unknown' | 'not_sent';

export type TerminalSessionHooks = {
	onPhase: (phase: TerminalPhase) => void;
	/** Bytes that the shell printed. `processed` is called when the screen has taken them in. */
	onOutput: (data: Uint8Array, processed: () => void) => void;
	onEndingSoon: (reason: string, atMs: number) => void;
	/** Whether what was typed has waited for its confirmation too long. */
	onSilent: (isSilent: boolean) => void;
	/** Once, and the last thing that is called. */
	onOver: (outcome: TerminalOutcome, lastInput: LastInput) => void;
	webSocketFactory?: (url: string, protocols: string[]) => WebSocket;
	now?: () => number;
};

export function terminalUrl(origin: string, tenantId: string, deviceId: string): string {
	const url = new URL(
		`/api/v1/tenants/${encodeURIComponent(tenantId)}/devices/${encodeURIComponent(deviceId)}/terminal`,
		origin
	);
	url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
	return url.toString();
}

export function encodeBytes(bytes: Uint8Array): string {
	let binary = '';
	for (const byte of bytes) binary += String.fromCharCode(byte);
	return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

export function decodeBytes(text: string): Uint8Array<ArrayBuffer> | null {
	if (!/^[A-Za-z0-9_-]*$/.test(text)) return null;
	try {
		const binary = atob(text.replaceAll('-', '+').replaceAll('_', '/'));
		return Uint8Array.from(binary, (character) => character.charCodeAt(0));
	} catch {
		return null;
	}
}

/**
 * RT-28: whether `data` is one of the answers that a terminal may give by itself: a cursor position, its attributes, its
 * status. The server and the agent hold it to the same forms (`is_terminal_answer` in `ownrmm-proto`).
 */
export function isTerminalAnswer(data: string): boolean {
	return (
		// eslint-disable-next-line no-control-regex -- an answer begins with ESC
		/^\u001b\[(?:\d{1,5};\d{1,5}R|[?>]\d{1,5}(?:;\d{1,5}){0,7}c|0n)$/.test(data)
	);
}

const isCount = (value: unknown): value is number =>
	typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;

/** Reads a frame of the server, or `null` for one that is not of RT-43. */
export function parseTerminalFrame(raw: string): TerminalToBrowser | null {
	let frame: unknown;
	try {
		frame = JSON.parse(raw);
	} catch {
		return null;
	}
	if (typeof frame !== 'object' || frame === null) return null;
	const value = frame as Record<string, unknown>;
	const hasReason = typeof value.reason === 'string';
	const isValid =
		(value.type === 'refused' && hasReason) ||
		(value.type === 'opened' &&
			typeof value.terminal_id === 'string' &&
			isCount(value.opened_ms) &&
			isCount(value.idle_s) &&
			isCount(value.life_s)) ||
		(value.type === 'output' && isCount(value.offset) && typeof value.data_b64 === 'string') ||
		(value.type === 'ack' && isCount(value.received)) ||
		(value.type === 'ending_soon' && hasReason && isCount(value.at_ms)) ||
		(value.type === 'ended' &&
			hasReason &&
			(value.exit_code === null || Number.isSafeInteger(value.exit_code)) &&
			typeof value.output_dropped === 'boolean');
	return isValid ? (value as TerminalToBrowser) : null;
}

type Timer = ReturnType<typeof setTimeout>;

export class TerminalSession {
	readonly #hooks: TerminalSessionHooks;
	readonly #now: () => number;
	#ws: WebSocket | null = null;
	#phase: TerminalPhase = 'connecting';
	#asked = false;

	// What was typed and is not sent yet, oldest first.
	#waiting: Uint8Array[] = [];
	#waitingBytes = 0;
	#sent = 0;
	#confirmed = 0;
	/** Where each piece ends that is not confirmed. */
	#pieces: number[] = [];
	#lastInputMs = -Infinity;
	#inputTimer: Timer | null = null;
	#answers: number[] = [];

	#received = 0;
	#processed = 0;
	#acknowledged = 0;
	#lastConfirmMs = -Infinity;
	#confirmTimer: Timer | null = null;
	#silentTimer: Timer | null = null;
	#isSilent = false;
	#startingTimer: Timer | null = null;

	#size: TerminalSizeInCells;
	#sentSize: TerminalSizeInCells;
	#lastSizeMs = -Infinity;
	#sizeTimer: Timer | null = null;
	#goodbyeTimer: Timer | null = null;

	constructor(
		url: string,
		shell: TerminalShellName,
		size: TerminalSizeInCells,
		hooks: TerminalSessionHooks
	) {
		this.#hooks = hooks;
		this.#now = hooks.now ?? (() => performance.now());
		this.#size = this.#sentSize = clampSize(size);
		const make =
			hooks.webSocketFactory ??
			((address: string, protocols: string[]) => new WebSocket(address, protocols));
		let ws: WebSocket;
		try {
			ws = make(url, [OPERATOR_STREAM_PROTOCOL]);
		} catch {
			queueMicrotask(() => this.#lost(1006));
			return;
		}
		this.#ws = ws;
		this.#startingTimer = setTimeout(() => this.#lost(1006), STARTING_MS);
		ws.addEventListener('open', () => {
			this.#asked = true;
			this.#send({ type: 'open', shell, ...this.#sentSize });
			this.#lastSizeMs = this.#now();
			this.#enter('starting');
		});
		ws.addEventListener('message', (event) => {
			const frame = typeof event.data === 'string' ? parseTerminalFrame(event.data) : null;
			if (frame) this.#read(frame);
			else this.#giveUp();
		});
		ws.addEventListener('close', (event) => this.#lost(event.code));
	}

	get phase(): TerminalPhase {
		return this.#phase;
	}

	/** Bytes that wait here or are on their way to the shell. */
	get unconfirmed(): number {
		return this.#waitingBytes + this.#sent - this.#confirmed;
	}

	/** What the operator entered. `false`, and nothing is taken, when no shell runs or too much waits already (RT-22). */
	type(data: Uint8Array): boolean {
		if (this.#phase !== 'open' || data.length === 0) return false;
		if (this.#waitingBytes + data.length > PASTE_BYTES) return false;
		this.#waiting.push(data);
		this.#waitingBytes += data.length;
		this.#flush();
		return true;
	}

	/** What the emulator replied by itself (RT-28, RT-44). Anything else is dropped, and so is an eleventh in a second. */
	answer(data: string): void {
		if (this.#phase !== 'open' || !isTerminalAnswer(data)) return;
		const now = this.#now();
		this.#answers = this.#answers.filter((at) => now - at < 1_000);
		const bytes = new TextEncoder().encode(data);
		if (this.#answers.length >= ANSWERS_PER_SECOND || bytes.length > this.#room()) return;
		this.#answers.push(now);
		this.#sendPiece('answer', bytes);
	}

	/** *Keep open*: an act of the operator without a byte. */
	keepOpen(): void {
		if (this.#phase === 'open') this.#send({ type: 'keep' });
	}

	resize(size: TerminalSizeInCells): void {
		this.#size = clampSize(size);
		this.#sendSize();
	}

	/** The operator closes the terminal. It is over when the server has said so, or five seconds later. */
	close(): void {
		if (this.#phase === 'over' || this.#phase === 'closing') return;
		if (!this.#asked) {
			// No shell was asked for, so nobody else has to hear of it.
			const reason = 'operator_closed';
			return this.#over({ kind: 'ended', reason, exitCode: null, outputDropped: false });
		}
		this.#enter('closing');
		this.#send({ type: 'close' });
		this.#goodbyeTimer = setTimeout(() => this.#lost(1006), GOODBYE_MS);
	}

	/** The page goes away: the connection closes at once, which ends the terminal, and nothing is called any more. */
	abandon(): void {
		if (this.#phase === 'over') return;
		this.#phase = 'over';
		this.#stop();
	}

	#read(frame: TerminalToBrowser): void {
		if (this.#phase === 'over') return;
		switch (frame.type) {
			case 'opened':
				if (this.#startingTimer !== null) clearTimeout(this.#startingTimer);
				if (this.#phase === 'starting') this.#enter('open');
				return;
			case 'output': {
				const data = decodeBytes(frame.data_b64);
				if (data === null || frame.offset !== this.#received) return this.#giveUp();
				this.#received += data.length;
				this.#hooks.onOutput(data, () => {
					this.#processed += data.length;
					this.#confirmOutput();
				});
				return;
			}
			case 'ack':
				if (frame.received < this.#confirmed || frame.received > this.#sent) return this.#giveUp();
				this.#confirmed = frame.received;
				this.#pieces = this.#pieces.filter((end) => end > frame.received);
				this.#listen();
				this.#flush();
				return;
			case 'ending_soon':
				this.#hooks.onEndingSoon(frame.reason, frame.at_ms);
				return;
			// Either is the last frame, and nothing counts after it.
			case 'refused':
				return this.#over({ kind: 'refused', reason: frame.reason });
			case 'ended':
				return this.#over({
					kind: 'ended',
					reason: frame.reason,
					exitCode: frame.exit_code,
					outputDropped: frame.output_dropped
				});
		}
	}

	#room(): number {
		return INPUT_WINDOW_BYTES - (this.#sent - this.#confirmed);
	}

	#flush(): void {
		if (this.#inputTimer !== null || this.#phase !== 'open') return;
		if (this.#waitingBytes === 0 || this.#pieces.length >= INPUT_PIECES || this.#room() === 0) {
			return;
		}
		const wait = this.#lastInputMs + INPUT_EVERY_MS - this.#now();
		if (wait > 0) {
			// What is typed meanwhile goes with it.
			this.#inputTimer = setTimeout(() => {
				this.#inputTimer = null;
				this.#flush();
			}, wait);
			return;
		}
		this.#lastInputMs = this.#now();
		this.#sendPiece('input', this.#take(Math.min(this.#room(), INPUT_PIECE_BYTES)));
		this.#flush();
	}

	#take(most: number): Uint8Array {
		const piece = new Uint8Array(Math.min(most, this.#waitingBytes));
		let filled = 0;
		while (filled < piece.length) {
			const next = this.#waiting[0]!;
			const part = next.subarray(0, piece.length - filled);
			piece.set(part, filled);
			filled += part.length;
			if (part.length === next.length) this.#waiting.shift();
			else this.#waiting[0] = next.subarray(part.length);
		}
		this.#waitingBytes -= piece.length;
		return piece;
	}

	#sendPiece(type: 'input' | 'answer', bytes: Uint8Array): void {
		this.#send({ type, offset: this.#sent, data_b64: encodeBytes(bytes) });
		this.#sent += bytes.length;
		this.#pieces.push(this.#sent);
		if (this.#silentTimer === null && !this.#isSilent) this.#listen();
	}

	/** Begins to wait anew for a confirmation, if one is due. */
	#listen(): void {
		if (this.#silentTimer !== null) clearTimeout(this.#silentTimer);
		this.#silentTimer = null;
		this.#say(false);
		if (this.#sent === this.#confirmed) return;
		this.#silentTimer = setTimeout(() => {
			this.#silentTimer = null;
			this.#say(true);
		}, SILENT_MS);
	}

	#say(isSilent: boolean): void {
		if (this.#isSilent === isSilent) return;
		this.#isSilent = isSilent;
		this.#hooks.onSilent(isSilent);
	}

	#confirmOutput(): void {
		if (this.#phase !== 'open' && this.#phase !== 'closing') return;
		const unconfirmed = this.#processed - this.#acknowledged;
		if (unconfirmed === 0) return;
		if (unconfirmed < CONFIRM_BYTES) {
			if (this.#processed !== this.#received || this.#confirmTimer !== null) return;
			const wait = this.#lastConfirmMs + CONFIRM_EVERY_MS - this.#now();
			if (wait > 0) {
				this.#confirmTimer = setTimeout(() => {
					this.#confirmTimer = null;
					this.#confirmOutput();
				}, wait);
				return;
			}
		}
		this.#lastConfirmMs = this.#now();
		this.#acknowledged = this.#processed;
		this.#send({ type: 'ack', received: this.#processed });
	}

	#sendSize(): void {
		if (this.#phase !== 'starting' && this.#phase !== 'open') return;
		const { cols, rows } = this.#size;
		if (cols === this.#sentSize.cols && rows === this.#sentSize.rows) return;
		if (this.#sizeTimer !== null) return;
		const wait = this.#lastSizeMs + SIZE_EVERY_MS - this.#now();
		if (wait > 0) {
			this.#sizeTimer = setTimeout(() => {
				this.#sizeTimer = null;
				this.#sendSize();
			}, wait);
			return;
		}
		this.#lastSizeMs = this.#now();
		this.#sentSize = this.#size;
		this.#send({ type: 'resize', cols, rows });
	}

	#send(frame: TerminalFromBrowser): void {
		if (this.#ws?.readyState === WebSocket.OPEN) this.#ws.send(JSON.stringify(frame));
	}

	/** The server broke RT-43. Nothing it says after that is believed. */
	#giveUp(): void {
		this.#lost(4400);
	}

	#enter(phase: TerminalPhase): void {
		this.#phase = phase;
		this.#hooks.onPhase(phase);
		if (phase === 'starting') this.#sendSize();
	}

	#lost(code: number): void {
		this.#over({ kind: 'closed', code, asked: this.#asked });
	}

	#over(outcome: TerminalOutcome): void {
		if (this.#phase === 'over') return;
		const lastInput: LastInput =
			this.#waitingBytes > 0 ? 'not_sent' : this.#sent > this.#confirmed ? 'unknown' : 'confirmed';
		this.#phase = 'over';
		this.#stop();
		this.#hooks.onPhase('over');
		this.#hooks.onOver(outcome, lastInput);
	}

	#stop(): void {
		for (const timer of [
			this.#inputTimer,
			this.#sizeTimer,
			this.#goodbyeTimer,
			this.#confirmTimer,
			this.#silentTimer,
			this.#startingTimer
		]) {
			if (timer !== null) clearTimeout(timer);
		}
		this.#waiting = [];
		this.#waitingBytes = 0;
		const ws = this.#ws;
		this.#ws = null;
		if (ws && ws.readyState <= WebSocket.OPEN) ws.close(1000);
	}
}

export type TerminalOutcomeAction = 'sign_out' | 'refresh_session' | 'reload_device';

/**
 * Decides the console-session follow-up for a terminal end (RT-48, RT-63, TM-35).
 * Close code `4401` is reserved strictly for ended or changed sessions and signs out
 * immediately without waiting on an HTTP round-trip.
 */
export function terminalOutcomeAction(outcome: TerminalOutcome): TerminalOutcomeAction {
	if (outcome.kind === 'closed' && outcome.code === 4401) return 'sign_out';
	if (outcome.kind === 'closed' && outcome.code === 4403) return 'refresh_session';
	return 'reload_device';
}
