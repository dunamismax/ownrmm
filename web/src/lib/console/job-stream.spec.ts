import { describe, expect, it, vi } from 'vitest';
import type { JobInfo, JobOutputPiece, JobOutputStreamFrame } from '#lib/api/types.ts';
import {
	buildJobOutputStreamUrl,
	JobOutputBuffer,
	JobOutputStreamClient,
	OPERATOR_STREAM_PROTOCOL,
	parseJobOutputStreamFrame,
	resolveEffectiveJobView,
	type OutputBufferSnapshot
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

function makeJobInfo(overrides: Partial<JobInfo> = {}): JobInfo {
	return {
		id: 'j-1',
		device_id: 'd-1',
		author_operator_id: 'op-1',
		rule_id: null,
		tenant_script_version_id: null,
		global_script_version_id: null,
		request_id: null,
		state: 'running',
		kind: 'script',
		updates: null,
		restart: null,
		interpreter: 'powershell',
		body_sha256: '1'.repeat(64),
		timeout_s: 60,
		output_cap_bytes: 262_144,
		created_ms: 1_700_000_000_000,
		expires_ms: 1_700_003_600_000,
		started_ms: 1_700_000_001_000,
		finished_ms: null,
		cancelled_ms: null,
		exit_code: null,
		output_kept_bytes: 0,
		output_sha256: null,
		output_mismatch: false,
		signed_key_id: null,
		signed_signer: null,
		secret_env: [],
		sent_ms: 1_700_000_000_500,
		acknowledged_ms: 1_700_000_000_700,
		granted_ms: 1_700_000_000_900,
		cancelled_by: null,
		cancel_resolved_ms: null,
		result_received_ms: null,
		restore_lost_ms: null,
		refusal_reason: null,
		check_reason: null,
		check_detail: null,
		output_bytes: null,
		agent_output_sha256: null,
		...overrides
	};
}

function makeSnap(overrides: Partial<OutputBufferSnapshot> = {}): OutputBufferSnapshot {
	return {
		pieces: [],
		nextOffset: 0,
		totalDecodedBytes: 0,
		phase: 'live',
		jobState: null,
		lagEvents: 0,
		lastLaggedOffset: null,
		endSummary: null,
		notice: null,
		...overrides
	};
}

describe('resolveEffectiveJobView and buffer metadata revisions (F204, PR-83, PR-129, PR-155)', () => {
	it('advances stateRevision on caught_up/end and endRevision only on end', () => {
		const buf = new JobOutputBuffer();
		expect(buf.stateRevision).toBe(0);
		expect(buf.endRevision).toBe(0);

		buf.applyFrame({ type: 'piece', ...makePiece(0, 'hi') });
		expect(buf.stateRevision).toBe(0);
		expect(buf.endRevision).toBe(0);

		buf.applyFrame({ type: 'caught_up', next_offset: 2, state: 'queued' });
		expect(buf.stateRevision).toBe(1);
		expect(buf.endRevision).toBe(0);

		buf.applyFrame({ type: 'lagged', next_offset: 2 });
		expect(buf.stateRevision).toBe(1);
		expect(buf.endRevision).toBe(0);

		buf.applyFrame({
			type: 'end',
			job_id: 'j-1',
			state: 'lost',
			exit_code: null,
			output_bytes: null,
			output_kept_bytes: 0,
			output_sha256: null,
			output_mismatch: false
		});
		expect(buf.stateRevision).toBe(2);
		expect(buf.endRevision).toBe(1);
	});

	it('lets a refreshed final JobInfo supersede a retained lost endSummary atomically (PR-83, PR-129)', () => {
		const lostSnap = makeSnap({
			phase: 'ended',
			jobState: 'lost',
			endSummary: {
				job_id: 'j-1',
				state: 'lost',
				exit_code: null,
				output_bytes: null,
				output_kept_bytes: 0,
				output_sha256: null,
				output_mismatch: false
			}
		});
		const refreshedFinished = makeJobInfo({
			state: 'finished',
			exit_code: 2,
			output_bytes: 128,
			output_kept_bytes: 64,
			output_sha256: 'c'.repeat(64),
			output_mismatch: true,
			result_received_ms: 1_700_000_050_000
		});

		expect(
			resolveEffectiveJobView(refreshedFinished, lostSnap, {
				jobStartedAtStreamSeq: 1,
				streamStateSeq: 1,
				streamEndSeq: 1
			})
		).toEqual({
			state: 'finished',
			exitCode: 2,
			outputBytes: 128,
			keptBytes: 64,
			outputSha: 'c'.repeat(64),
			outputMismatch: true
		});
	});

	it('lets a PR-83 late result supersede an expired endSummary even when GET started just before the stale end frame', () => {
		const expiredSnap = makeSnap({
			phase: 'ended',
			jobState: 'expired',
			endSummary: {
				job_id: 'j-1',
				state: 'expired',
				exit_code: null,
				output_bytes: null,
				output_kept_bytes: 0,
				output_sha256: null,
				output_mismatch: false
			}
		});
		const lateResult = makeJobInfo({
			state: 'finished',
			exit_code: 0,
			output_bytes: 40,
			output_kept_bytes: 40,
			output_sha256: 'a'.repeat(64),
			output_mismatch: false,
			result_received_ms: 1_700_000_050_000
		});

		expect(
			resolveEffectiveJobView(lateResult, expiredSnap, {
				jobStartedAtStreamSeq: 0,
				streamStateSeq: 1,
				streamEndSeq: 1
			})
		).toEqual({
			state: 'finished',
			exitCode: 0,
			outputBytes: 40,
			keptBytes: 40,
			outputSha: 'a'.repeat(64),
			outputMismatch: false
		});
	});

	it('lets a refreshed running JobInfo supersede a retained queued caught_up state', () => {
		const queuedSnap = makeSnap({ jobState: 'queued', totalDecodedBytes: 16 });
		const runningJob = makeJobInfo({ state: 'running', output_kept_bytes: 8 });

		expect(
			resolveEffectiveJobView(runningJob, queuedSnap, {
				jobStartedAtStreamSeq: 1,
				streamStateSeq: 1,
				streamEndSeq: 0
			})
		).toEqual({
			state: 'running',
			exitCode: null,
			outputBytes: null,
			keptBytes: 16,
			outputSha: null,
			outputMismatch: false
		});
	});

	it('prevents delayed older GET responses from regressing newer stream end or caught_up states', () => {
		const finishedSnap = makeSnap({
			phase: 'ended',
			jobState: 'finished',
			endSummary: {
				job_id: 'j-1',
				state: 'finished',
				exit_code: 0,
				output_bytes: 32,
				output_kept_bytes: 32,
				output_sha256: 'd'.repeat(64),
				output_mismatch: true
			}
		});

		// Delayed pre-end `running` GET cannot regress `finished` endSummary.
		const delayedRunning = makeJobInfo({ state: 'running', output_kept_bytes: 10 });
		expect(
			resolveEffectiveJobView(delayedRunning, finishedSnap, {
				jobStartedAtStreamSeq: 0,
				streamStateSeq: 2,
				streamEndSeq: 2
			})
		).toEqual({
			state: 'finished',
			exitCode: 0,
			outputBytes: 32,
			keptBytes: 32,
			outputSha: 'd'.repeat(64),
			outputMismatch: true
		});

		// Even a non-final GET started at or after streamEndSeq cannot regress a final endSummary.
		expect(
			resolveEffectiveJobView(delayedRunning, finishedSnap, {
				jobStartedAtStreamSeq: 2,
				streamStateSeq: 2,
				streamEndSeq: 2
			})
		).toEqual({
			state: 'finished',
			exitCode: 0,
			outputBytes: 32,
			keptBytes: 32,
			outputSha: 'd'.repeat(64),
			outputMismatch: true
		});

		// Delayed older `lost` GET cannot regress a newer `finished` endSummary.
		const delayedLost = makeJobInfo({ state: 'lost' });
		expect(
			resolveEffectiveJobView(delayedLost, finishedSnap, {
				jobStartedAtStreamSeq: 0,
				streamStateSeq: 1,
				streamEndSeq: 1
			})
		).toEqual({
			state: 'finished',
			exitCode: 0,
			outputBytes: 32,
			keptBytes: 32,
			outputSha: 'd'.repeat(64),
			outputMismatch: true
		});

		// Delayed older `queued` GET cannot regress a newer `running` caught_up state.
		const runningSnap = makeSnap({ jobState: 'running', totalDecodedBytes: 12 });
		const delayedQueued = makeJobInfo({ state: 'queued', output_kept_bytes: 0 });
		expect(
			resolveEffectiveJobView(delayedQueued, runningSnap, {
				jobStartedAtStreamSeq: 0,
				streamStateSeq: 1,
				streamEndSeq: 0
			})
		).toEqual({
			state: 'running',
			exitCode: null,
			outputBytes: null,
			keptBytes: 12,
			outputSha: null,
			outputMismatch: false
		});
	});

	it('uses final JobInfo when no endSummary has arrived (e.g. pre-grant cancel while stream is live)', () => {
		const queuedSnap = makeSnap({ jobState: 'queued', totalDecodedBytes: 0 });
		const cancelledJob = makeJobInfo({
			state: 'cancelled',
			cancelled_ms: 1_700_000_005_000,
			cancel_resolved_ms: 1_700_000_005_000
		});

		expect(
			resolveEffectiveJobView(cancelledJob, queuedSnap, {
				jobStartedAtStreamSeq: 1,
				streamStateSeq: 1,
				streamEndSeq: 0
			})
		).toEqual({
			state: 'cancelled',
			exitCode: null,
			outputBytes: null,
			keptBytes: 0,
			outputSha: null,
			outputMismatch: false
		});
	});
});
