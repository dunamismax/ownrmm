import type {
	JobInfo,
	JobOutputPage,
	JobOutputPiece,
	JobOutputStreamFrame,
	JobState,
	JobStreamEnd,
	Stream
} from '#lib/api/types.ts';
import { decodeOutputChunk, isFinalJobState } from './format.ts';

/**
 * Live job output buffer and `ownrmm.operator.v1` WebSocket client (`MT-112`, `PR-85` to `PR-90`,
 * `PR-129`).
 *
 * Strictly read-only: never sends any client data frame on the WebSocket, decodes every chunk into
 * plain text (never markup), deduplicates chunks across reconnects and `lagged` catch-up, and
 * enforces MT-112 close-code semantics (`1000` normal end, `4401` unauthenticated, `4403`
 * permission/tenant/approval revoked, `1001` transient reconnect).
 */

export const OPERATOR_STREAM_PROTOCOL = 'ownrmm.operator.v1';

export type DecodedOutputPiece = {
	id: string;
	offset_bytes: number;
	byte_length: number;
	stream: Stream;
	text: string;
	received_ms: number;
};

export type StreamPhase =
	| 'idle'
	| 'connecting'
	| 'replaying'
	| 'live'
	| 'catching_up'
	| 'reconnecting'
	| 'ended'
	| 'forbidden'
	| 'disconnected';

export type OutputBufferSnapshot = {
	pieces: DecodedOutputPiece[];
	nextOffset: number;
	totalDecodedBytes: number;
	phase: StreamPhase;
	jobState: JobState | null;
	lagEvents: number;
	lastLaggedOffset: number | null;
	endSummary: JobStreamEnd | null;
	notice: string | null;
};

/**
 * Pure, deterministic accumulator for `JobOutputPiece` and `JobOutputStreamFrame` events.
 * Maintains ascending `offset_bytes` ordering without duplicating replayed chunks.
 */
export class JobOutputBuffer {
	#byOffset = new Map<number, DecodedOutputPiece>();
	#ordered: DecodedOutputPiece[] = [];
	#nextOffset = 0;
	#totalDecodedBytes = 0;
	#phase: StreamPhase = 'idle';
	#jobState: JobState | null = null;
	#lagEvents = 0;
	#lastLaggedOffset: number | null = null;
	#endSummary: JobStreamEnd | null = null;
	#notice: string | null = null;
	#stateRevision = 0;
	#endRevision = 0;

	get nextOffset(): number {
		return this.#nextOffset;
	}

	get ended(): boolean {
		return this.#phase === 'ended';
	}

	get stateRevision(): number {
		return this.#stateRevision;
	}

	get endRevision(): number {
		return this.#endRevision;
	}

	snapshot(): OutputBufferSnapshot {
		return {
			pieces: [...this.#ordered],
			nextOffset: this.#nextOffset,
			totalDecodedBytes: this.#totalDecodedBytes,
			phase: this.#phase,
			jobState: this.#jobState,
			lagEvents: this.#lagEvents,
			lastLaggedOffset: this.#lastLaggedOffset,
			endSummary: this.#endSummary,
			notice: this.#notice
		};
	}

	setPhase(phase: StreamPhase, notice: string | null = null): OutputBufferSnapshot {
		this.#phase = phase;
		this.#notice = notice;
		return this.snapshot();
	}

	applyPiece(piece: JobOutputPiece): OutputBufferSnapshot {
		if (this.#byOffset.has(piece.offset_bytes)) {
			return this.snapshot();
		}
		const decoded = decodeOutputChunk(piece.data_b64);
		const entry: DecodedOutputPiece = {
			id: piece.id,
			offset_bytes: piece.offset_bytes,
			byte_length: decoded.byteLength,
			stream: piece.stream,
			text: decoded.text,
			received_ms: piece.received_ms
		};
		this.#byOffset.set(entry.offset_bytes, entry);
		this.#totalDecodedBytes += entry.byte_length;
		const endOffset = entry.offset_bytes + entry.byte_length;
		if (endOffset > this.#nextOffset) {
			this.#nextOffset = endOffset;
		}
		if (
			this.#ordered.length === 0 ||
			(this.#ordered[this.#ordered.length - 1]?.offset_bytes ?? -1) < entry.offset_bytes
		) {
			this.#ordered.push(entry);
		} else {
			this.#ordered.push(entry);
			this.#ordered.sort((a, b) => a.offset_bytes - b.offset_bytes);
		}
		return this.snapshot();
	}

	applyPage(page: JobOutputPage): OutputBufferSnapshot {
		for (const piece of page.items) {
			this.applyPiece(piece);
		}
		if (page.next_offset !== null && page.next_offset > this.#nextOffset) {
			this.#nextOffset = page.next_offset;
		}
		return this.snapshot();
	}

	applyFrame(frame: JobOutputStreamFrame): OutputBufferSnapshot {
		switch (frame.type) {
			case 'piece':
				this.applyPiece(frame);
				if (this.#phase === 'connecting') {
					this.#phase = 'replaying';
				}
				return this.snapshot();
			case 'caught_up':
				if (frame.next_offset > this.#nextOffset) {
					this.#nextOffset = frame.next_offset;
				}
				this.#jobState = frame.state;
				this.#stateRevision += 1;
				this.#phase = 'live';
				this.#notice = null;
				return this.snapshot();
			case 'lagged':
				this.#lagEvents += 1;
				this.#lastLaggedOffset = frame.next_offset;
				this.#phase = 'catching_up';
				this.#notice = `Live output lagged behind the device; catching up from stored output at byte ${frame.next_offset}.`;
				return this.snapshot();
			case 'end':
				this.#jobState = frame.state;
				this.#endSummary = {
					job_id: frame.job_id,
					state: frame.state,
					exit_code: frame.exit_code,
					output_bytes: frame.output_bytes,
					output_kept_bytes: frame.output_kept_bytes,
					output_sha256: frame.output_sha256,
					output_mismatch: frame.output_mismatch
				};
				this.#stateRevision += 1;
				this.#endRevision += 1;
				this.#phase = 'ended';
				this.#notice = null;
				return this.snapshot();
		}
	}
}

export type EffectiveJobView = {
	state: JobState | null;
	exitCode: number | null;
	outputBytes: number | null;
	keptBytes: number;
	outputSha: string | null;
	outputMismatch: boolean;
};

export type JobViewFreshness = {
	/** Monotonic stream metadata sequence captured before the `JobInfo` request started. */
	jobStartedAtStreamSeq: number;
	/** Monotonic stream metadata sequence of the latest `caught_up` or `end` state frame. */
	streamStateSeq: number;
	/** Monotonic stream metadata sequence of the latest `end` summary frame. */
	streamEndSeq: number;
};

function isPr83LateResult(endSummary: JobStreamEnd, job: JobInfo): boolean {
	if (!isFinalJobState(job.state)) return false;
	const endWasServerFinal =
		(endSummary.state === 'lost' ||
			endSummary.state === 'expired' ||
			endSummary.state === 'cancelled') &&
		endSummary.exit_code === null &&
		endSummary.output_sha256 === null;
	if (!endWasServerFinal) return false;
	return (
		job.result_received_ms !== null ||
		(job.state !== endSummary.state &&
			(job.exit_code !== null || job.output_sha256 !== null || job.output_mismatch))
	);
}

/**
 * Atomically resolves the six job result/status fields (`state`, `exitCode`, `outputBytes`,
 * `keptBytes`, `outputSha`, `outputMismatch`) from the more authoritative snapshot between a
 * fetched `JobInfo` and a live stream `OutputBufferSnapshot` (`F204`, `PR-83`, `PR-129`, `PR-155`).
 *
 * Never mixes fields across snapshots, allows a newer refreshed final `JobInfo` (including late
 * `PR-83` corrections replacing `lost`/`expired`) to supersede a retained `endSummary`, allows a
 * newer refreshed non-final `JobInfo` (`queued` -> `running`) to supersede a retained `caught_up`
 * state, and prevents a delayed older GET from regressing newer stream events.
 */
export function resolveEffectiveJobView(
	job: JobInfo | null,
	streamSnap: OutputBufferSnapshot | null,
	freshness: JobViewFreshness
): EffectiveJobView {
	const fromJob = (j: JobInfo, includeLiveDecoded: boolean): EffectiveJobView => ({
		state: j.state,
		exitCode: j.exit_code,
		outputBytes: j.output_bytes,
		keptBytes: includeLiveDecoded
			? Math.max(j.output_kept_bytes, streamSnap?.totalDecodedBytes ?? 0)
			: j.output_kept_bytes,
		outputSha: j.output_sha256,
		outputMismatch: j.output_mismatch
	});

	const fromEndSummary = (end: JobStreamEnd): EffectiveJobView => ({
		state: end.state,
		exitCode: end.exit_code,
		outputBytes: end.output_bytes,
		keptBytes: end.output_kept_bytes,
		outputSha: end.output_sha256,
		outputMismatch: end.output_mismatch
	});

	if (streamSnap?.endSummary) {
		if (
			job &&
			isFinalJobState(job.state) &&
			(freshness.jobStartedAtStreamSeq >= freshness.streamEndSeq ||
				isPr83LateResult(streamSnap.endSummary, job))
		) {
			return fromJob(job, false);
		}
		return fromEndSummary(streamSnap.endSummary);
	}

	if (job && isFinalJobState(job.state)) {
		return fromJob(job, false);
	}

	if (!job) {
		return {
			state: streamSnap?.jobState ?? null,
			exitCode: null,
			outputBytes: null,
			keptBytes: streamSnap?.totalDecodedBytes ?? 0,
			outputSha: null,
			outputMismatch: false
		};
	}

	const state =
		streamSnap?.jobState !== null &&
		streamSnap?.jobState !== undefined &&
		freshness.jobStartedAtStreamSeq < freshness.streamStateSeq
			? streamSnap.jobState
			: job.state;

	return {
		...fromJob(job, true),
		state
	};
}

export function buildJobOutputStreamUrl(
	locationOrigin: string,
	tenantId: string,
	jobId: string,
	fromOffset = 0
): string {
	const parsed = new URL(locationOrigin);
	const scheme = parsed.protocol === 'https:' ? 'wss:' : 'ws:';
	const safeOffset = Math.max(0, Math.floor(fromOffset));
	return `${scheme}//${parsed.host}/api/v1/tenants/${encodeURIComponent(tenantId)}/jobs/${encodeURIComponent(jobId)}/output/stream?from_offset=${safeOffset}`;
}

export function parseJobOutputStreamFrame(raw: string): JobOutputStreamFrame | null {
	try {
		const parsed = JSON.parse(raw) as Partial<JobOutputStreamFrame>;
		if (!parsed || typeof parsed !== 'object' || typeof parsed.type !== 'string') return null;
		if (
			parsed.type === 'piece' ||
			parsed.type === 'caught_up' ||
			parsed.type === 'lagged' ||
			parsed.type === 'end'
		) {
			return parsed as JobOutputStreamFrame;
		}
		return null;
	} catch {
		return null;
	}
}

export type StreamClientHooks = {
	locationOrigin: string;
	tenantId: string;
	jobId: string;
	onUpdate: (snapshot: OutputBufferSnapshot) => void;
	onUnauthorized: () => void;
	onJobEnded?: (end: JobStreamEnd) => void;
	webSocketFactory?: (url: string, protocols: string[]) => WebSocket;
	maxReconnectAttempts?: number;
	baseReconnectDelayMs?: number;
};

/**
 * Manages a live `ownrmm.operator.v1` WebSocket connection with bounded reconnect and strict
 * cleanup on close/unmount/tenant-switch.
 */
export class JobOutputStreamClient {
	readonly buffer = new JobOutputBuffer();
	readonly #hooks: StreamClientHooks;
	readonly #maxReconnects: number;
	readonly #baseDelayMs: number;
	#ws: WebSocket | null = null;
	#closed = false;
	#reconnectAttempts = 0;
	#reconnectTimer: ReturnType<typeof setTimeout> | null = null;

	constructor(hooks: StreamClientHooks) {
		this.#hooks = hooks;
		this.#maxReconnects = hooks.maxReconnectAttempts ?? 5;
		this.#baseDelayMs = hooks.baseReconnectDelayMs ?? 1_000;
	}

	start(): void {
		if (this.#closed) return;
		this.#reconnectAttempts = 0;
		this.#connect();
	}

	reconnectNow(): void {
		if (this.#closed || this.buffer.ended) return;
		this.#clearTimer();
		this.#reconnectAttempts = 0;
		this.#closeSocket();
		this.#connect();
	}

	close(): void {
		this.#closed = true;
		this.#clearTimer();
		this.#closeSocket();
	}

	#connect(): void {
		if (this.#closed || this.buffer.ended) return;
		const url = buildJobOutputStreamUrl(
			this.#hooks.locationOrigin,
			this.#hooks.tenantId,
			this.#hooks.jobId,
			this.buffer.nextOffset
		);
		this.#hooks.onUpdate(
			this.buffer.setPhase(
				this.#reconnectAttempts > 0 ? 'reconnecting' : 'connecting',
				this.#reconnectAttempts > 0
					? `Reconnecting to live output stream from byte ${this.buffer.nextOffset}…`
					: null
			)
		);

		let ws: WebSocket;
		try {
			ws = this.#hooks.webSocketFactory
				? this.#hooks.webSocketFactory(url, [OPERATOR_STREAM_PROTOCOL])
				: new WebSocket(url, [OPERATOR_STREAM_PROTOCOL]);
		} catch {
			this.#hooks.onUpdate(
				this.buffer.setPhase('disconnected', 'Could not open live output WebSocket connection.')
			);
			return;
		}
		this.#ws = ws;

		ws.addEventListener('open', () => {
			if (this.#closed || this.#ws !== ws) return;
			this.#reconnectAttempts = 0;
			this.#hooks.onUpdate(this.buffer.setPhase('replaying'));
		});

		ws.addEventListener('message', (event) => {
			if (this.#closed || this.#ws !== ws) return;
			if (typeof event.data !== 'string') return;
			const frame = parseJobOutputStreamFrame(event.data);
			if (!frame) return;
			const snap = this.buffer.applyFrame(frame);
			this.#hooks.onUpdate(snap);
			if (frame.type === 'end') {
				this.#hooks.onJobEnded?.(snap.endSummary!);
			}
		});

		ws.addEventListener('close', (event) => {
			if (this.#ws === ws) {
				this.#ws = null;
			}
			if (this.#closed || this.buffer.ended) return;
			this.#handleCloseCode(event.code);
		});
	}

	#handleCloseCode(code: number): void {
		if (code === 1000) {
			this.#hooks.onUpdate(this.buffer.setPhase('ended'));
			return;
		}
		if (code === 4401) {
			this.#closed = true;
			this.#hooks.onUpdate(
				this.buffer.setPhase('disconnected', 'Your session ended while streaming output.')
			);
			this.#hooks.onUnauthorized();
			return;
		}
		if (code === 4403) {
			this.#closed = true;
			this.#hooks.onUpdate(
				this.buffer.setPhase(
					'forbidden',
					'Access to this job’s output was denied or withdrawn (MT-88, MT-112).'
				)
			);
			return;
		}
		if (code === 4400 || code === 4413 || code === 4429) {
			this.#closed = true;
			this.#hooks.onUpdate(
				this.buffer.setPhase('disconnected', `Live output stream closed by server (code ${code}).`)
			);
			return;
		}

		// Transient close (1001 server restart / 1006 network drop / upgrade error): bounded backoff.
		if (this.#reconnectAttempts < this.#maxReconnects) {
			this.#reconnectAttempts += 1;
			const delay = Math.min(this.#baseDelayMs * 2 ** (this.#reconnectAttempts - 1), 10_000);
			this.#hooks.onUpdate(
				this.buffer.setPhase(
					'reconnecting',
					`Connection interrupted (code ${code}). Retrying from byte ${this.buffer.nextOffset}…`
				)
			);
			this.#reconnectTimer = setTimeout(() => {
				this.#reconnectTimer = null;
				this.#connect();
			}, delay);
		} else {
			this.#hooks.onUpdate(
				this.buffer.setPhase(
					'disconnected',
					'Live output stream disconnected. Use Reconnect stream or Reload stored output to retry.'
				)
			);
		}
	}

	#clearTimer(): void {
		if (this.#reconnectTimer !== null) {
			clearTimeout(this.#reconnectTimer);
			this.#reconnectTimer = null;
		}
	}

	#closeSocket(): void {
		const ws = this.#ws;
		this.#ws = null;
		if (!ws) return;
		try {
			if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
				ws.close(1000);
			}
		} catch {
			// Ignore close races during teardown.
		}
	}
}
