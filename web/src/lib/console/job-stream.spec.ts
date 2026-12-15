import { describe, expect, it, vi } from 'vitest';
import type { JobOutputPiece, JobOutputStreamFrame } from '#lib/api/types.ts';
import {
	buildJobOutputStreamUrl,
	JobOutputBuffer,
	JobOutputStreamClient,
	OPERATOR_STREAM_PROTOCOL,
	parseJobOutputStreamFrame
} from './job-stream.ts';

function toBase64Url(text: string): string {
	return Buffer.from(text, 'utf8').toString('base64url');
}

function makePiece(
	offset: number,
	text: string,
	stream: 'stdout' | 'stderr' = 'stdout',
	id = `piece-${offset}`
): JobOutputPiece {
	return {
		id,
		offset_bytes: offset,
		stream,
		data_b64: toBase64Url(text),
		received_ms: 1_700_000_000_000 + offset
	};
}

class FakeWebSocket {
	static readonly CONNECTING = 0;
	static readonly OPEN = 1;
	static readonly CLOSING = 2;
	static readonly CLOSED = 3;

	readonly url: string;
	readonly protocols: string[];
	readyState = FakeWebSocket.CONNECTING;
	sent: unknown[] = [];
	closeCalls: Array<number | undefined> = [];
	#listeners = new Map<string, Array<(event: unknown) => void>>();

	constructor(url: string, protocols: string[]) {
		this.url = url;
		this.protocols = protocols;
	}

	addEventListener(type: string, handler: (event: unknown) => void) {
		const list = this.#listeners.get(type) ?? [];
		list.push(handler);
		this.#listeners.set(type, list);
	}

	send(data: unknown) {
		this.sent.push(data);
	}

	close(code?: number) {
		this.closeCalls.push(code);
		this.readyState = FakeWebSocket.CLOSED;
	}

	emitOpen() {
		this.readyState = FakeWebSocket.OPEN;
		for (const fn of this.#listeners.get('open') ?? []) fn({});
	}

	emitFrame(frame: JobOutputStreamFrame) {
		for (const fn of this.#listeners.get('message') ?? []) {
			fn({ data: JSON.stringify(frame) });
		}
	}

	emitClose(code: number) {
		this.readyState = FakeWebSocket.CLOSED;
		for (const fn of this.#listeners.get('close') ?? []) fn({ code });
	}
}

describe('JobOutputBuffer and stream helpers (MT-112, PR-85..PR-90)', () => {
	it('builds same-origin ws/wss URLs with sanitized from_offset', () => {
		expect(buildJobOutputStreamUrl('https://localhost:4197', 't-1', 'j-1', 0)).toBe(
			'wss://localhost:4197/api/v1/tenants/t-1/jobs/j-1/output/stream?from_offset=0'
		);
		expect(buildJobOutputStreamUrl('http://localhost:4197', 't-1', 'j-1', 512.8)).toBe(
			'ws://localhost:4197/api/v1/tenants/t-1/jobs/j-1/output/stream?from_offset=512'
		);
		expect(buildJobOutputStreamUrl('https://localhost:4197', 't-1', 'j-1', -42)).toBe(
			'wss://localhost:4197/api/v1/tenants/t-1/jobs/j-1/output/stream?from_offset=0'
		);
	});

	it('parses valid JobOutputStreamFrame messages and ignores malformed text', () => {
		expect(parseJobOutputStreamFrame('not json')).toBeNull();
		expect(parseJobOutputStreamFrame('{"type":"unknown"}')).toBeNull();
		expect(
			parseJobOutputStreamFrame('{"type":"caught_up","next_offset":12,"state":"running"}')
		).toEqual({ type: 'caught_up', next_offset: 12, state: 'running' });
	});

	it('orders, deduplicates, tracks lag catch-up, and records final end summary', () => {
		const buf = new JobOutputBuffer();
		buf.applyFrame({ type: 'piece', ...makePiece(0, 'line-1\n') });
		// Duplicate offset (e.g. from reconnect replay) is ignored without double counting.
		buf.applyFrame({ type: 'piece', ...makePiece(0, 'line-1\n') });
		buf.applyFrame({ type: 'caught_up', next_offset: 7, state: 'running' });
		expect(buf.snapshot().phase).toBe('live');
		expect(buf.snapshot().nextOffset).toBe(7);

		// Lag event transitions to catching_up, then catch-up pieces and end frame arrive.
		buf.applyFrame({ type: 'lagged', next_offset: 7 });
		expect(buf.snapshot().phase).toBe('catching_up');
		expect(buf.snapshot().lagEvents).toBe(1);
		expect(buf.snapshot().notice).toContain('byte 7');

		buf.applyFrame({ type: 'piece', ...makePiece(7, 'warn\n', 'stderr') });
		buf.applyFrame({
			type: 'end',
			job_id: 'j-1',
			state: 'finished',
			exit_code: 0,
			output_bytes: 12,
			output_kept_bytes: 12,
			output_sha256: 'a'.repeat(64),
			output_mismatch: false
		});

		const snap = buf.snapshot();
		expect(snap.phase).toBe('ended');
		expect(snap.pieces).toHaveLength(2);
		expect(snap.pieces[0]?.text).toBe('line-1\n');
		expect(snap.pieces[1]?.stream).toBe('stderr');
		expect(snap.pieces[1]?.text).toBe('warn\n');
		expect(snap.totalDecodedBytes).toBe(12);
		expect(snap.endSummary?.output_sha256).toBe('a'.repeat(64));
	});

	it('never sends client frames, handles MT-112 close codes, and reconnects from nextOffset on 1001', () => {
		vi.useFakeTimers();
		try {
			const sockets: FakeWebSocket[] = [];
			const onUpdate = vi.fn();
			const onUnauthorized = vi.fn();
			const onJobEnded = vi.fn();

			const client = new JobOutputStreamClient({
				locationOrigin: 'https://localhost:4197',
				tenantId: 't-1',
				jobId: 'j-1',
				onUpdate,
				onUnauthorized,
				onJobEnded,
				baseReconnectDelayMs: 500,
				webSocketFactory: (url, protocols) => {
					const ws = new FakeWebSocket(url, protocols);
					sockets.push(ws);
					return ws as unknown as WebSocket;
				}
			});

			client.start();
			expect(sockets).toHaveLength(1);
			expect(sockets[0]?.protocols).toEqual([OPERATOR_STREAM_PROTOCOL]);
			expect(sockets[0]?.url).toContain('from_offset=0');

			sockets[0]?.emitOpen();
			sockets[0]?.emitFrame({ type: 'piece', ...makePiece(0, 'hello') });
			sockets[0]?.emitFrame({ type: 'caught_up', next_offset: 5, state: 'running' });
			// MT-112: read-only stream must never send client data frames.
			expect(sockets[0]?.sent).toEqual([]);

			// Transient restart close (1001) triggers reconnect starting from byte 5.
			sockets[0]?.emitClose(1001);
			expect(client.buffer.snapshot().phase).toBe('reconnecting');

			vi.advanceTimersByTime(500);
			expect(sockets).toHaveLength(2);
			expect(sockets[1]?.url).toContain('from_offset=5');

			// End frame closes cleanly and fires onJobEnded.
			sockets[1]?.emitOpen();
			sockets[1]?.emitFrame({ type: 'piece', ...makePiece(5, ' world') });
			sockets[1]?.emitFrame({
				type: 'end',
				job_id: 'j-1',
				state: 'finished',
				exit_code: 0,
				output_bytes: 11,
				output_kept_bytes: 11,
				output_sha256: 'b'.repeat(64),
				output_mismatch: false
			});
			sockets[1]?.emitClose(1000);

			expect(onJobEnded).toHaveBeenCalledTimes(1);
			expect(onUnauthorized).not.toHaveBeenCalled();
			expect(
				client.buffer
					.snapshot()
					.pieces.map((p) => p.text)
					.join('')
			).toBe('hello world');

			// Verify 4401 triggers onUnauthorized and does not reconnect.
			const authSockets: FakeWebSocket[] = [];
			const unauthClient = new JobOutputStreamClient({
				locationOrigin: 'https://localhost:4197',
				tenantId: 't-1',
				jobId: 'j-2',
				onUpdate: vi.fn(),
				onUnauthorized,
				webSocketFactory: (url, protocols) => {
					const ws = new FakeWebSocket(url, protocols);
					authSockets.push(ws);
					return ws as unknown as WebSocket;
				}
			});
			unauthClient.start();
			authSockets[0]?.emitClose(4401);
			expect(onUnauthorized).toHaveBeenCalledTimes(1);
			vi.advanceTimersByTime(10_000);
			expect(authSockets).toHaveLength(1);

			// Verify 4403 transitions to forbidden and does not reconnect.
			const forbidSockets: FakeWebSocket[] = [];
			const forbidClient = new JobOutputStreamClient({
				locationOrigin: 'https://localhost:4197',
				tenantId: 't-1',
				jobId: 'j-3',
				onUpdate: vi.fn(),
				onUnauthorized: vi.fn(),
				webSocketFactory: (url, protocols) => {
					const ws = new FakeWebSocket(url, protocols);
					forbidSockets.push(ws);
					return ws as unknown as WebSocket;
				}
			});
			forbidClient.start();
			forbidSockets[0]?.emitClose(4403);
			expect(forbidClient.buffer.snapshot().phase).toBe('forbidden');
			vi.advanceTimersByTime(10_000);
			expect(forbidSockets).toHaveLength(1);
		} finally {
			vi.useRealTimers();
		}
	});
});
