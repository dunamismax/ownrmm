import {
	createHash,
	generateKeyPairSync,
	randomBytes,
	randomUUID,
	sign,
	type KeyObject
} from 'node:crypto';
import { request as httpRequest } from 'node:http';
import type { Socket } from 'node:net';
import { HOST } from '../../scripts/lib/console-origin.js';
import { CLIENT_ADDRESS, PROXY_MARK } from '../../scripts/lib/forward.js';
import type { InventorySection } from '../../src/lib/api/types.ts';
import type { IsolatedStack } from './stack.ts';

/**
 * Minimal simulated lab agent for `@server` Playwright tests (`P1.8c`).
 *
 * Speaks OwnRMM's exact `POST /v1/agent/enroll` and `GET /v1/agent/channel` (`ownrmm.agent.v1`)
 * wire protocols over loopback HTTP with the reverse proxy headers against a throwaway
 * `IsolatedStack`. Uses only Node.js built-ins and generates a fresh ephemeral Ed25519 key pair
 * per simulated machine.
 */

const INVENTORY_CHUNK_BYTES = 32 * 1024;
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

export function canonicalJson(value: unknown): string {
	if (value === null) return 'null';
	if (typeof value === 'boolean') return value ? 'true' : 'false';
	if (typeof value === 'number') return JSON.stringify(value);
	if (typeof value === 'string') return JSON.stringify(value);
	if (Array.isArray(value)) {
		return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
	}
	if (typeof value === 'object') {
		const entries = Object.entries(value as Record<string, unknown>)
			.filter(([, v]) => v !== undefined)
			.sort(([a], [b]) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8')));
		return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(',')}}`;
	}
	throw new Error(`Unsupported value in canonicalJson: ${typeof value}`);
}

export function sectionHash(section: InventorySection, canonicalBytes: Buffer): string {
	return createHash('sha256')
		.update('ownrmm.v1.inventory.')
		.update(section)
		.update(Buffer.from([0]))
		.update(canonicalBytes)
		.digest('hex');
}

function encodeClientFrame(opcode: number, payload: Buffer): Buffer {
	const mask = randomBytes(4);
	let header: Buffer;
	if (payload.length < 126) {
		header = Buffer.alloc(2);
		header[0] = 0x80 | opcode;
		header[1] = 0x80 | payload.length;
	} else if (payload.length < 65_536) {
		header = Buffer.alloc(4);
		header[0] = 0x80 | opcode;
		header[1] = 0x80 | 126;
		header.writeUInt16BE(payload.length, 2);
	} else {
		header = Buffer.alloc(10);
		header[0] = 0x80 | opcode;
		header[1] = 0x80 | 127;
		header.writeBigUInt64BE(BigInt(payload.length), 2);
	}
	const masked = Buffer.alloc(payload.length);
	for (let i = 0; i < payload.length; i += 1) {
		masked[i] = (payload[i] ?? 0) ^ (mask[i % 4] ?? 0);
	}
	return Buffer.concat([header, mask, masked]);
}

type WsEvent = { kind: 'text'; text: string } | { kind: 'close'; code: number | null };

/** What the simulated shells of a PC have seen. */
export type ShellDesk = {
	opened: Array<{ id: string; shell: string }>;
	typed: string;
	/** Terminals that the server or a lost connection ended. */
	closes: number;
	/** The agent did not see every process end (RT-39, item 4). */
	leavesTree: boolean;
};

export class SimulatedAgent {
	readonly #stack: IsolatedStack;
	readonly #privateKey: KeyObject;
	readonly #publicKeyRaw: Buffer;
	readonly hostname: string;
	readonly agentVersion: string;
	deviceId: string | null = null;

	#socket: Socket | null = null;
	#recvBuf: Buffer = Buffer.alloc(0);
	#queue: WsEvent[] = [];
	#waiters: Array<(event: WsEvent) => void> = [];
	#seq = 0;
	#closeCode: number | null = null;
	#closedResolvers: Array<(code: number | null) => void> = [];
	#closed = false;

	constructor(
		stack: IsolatedStack,
		options: {
			hostname: string;
			agentVersion?: string;
			identity?: { privateKey: KeyObject; publicKeyRaw: Buffer; deviceId: string | null };
		}
	) {
		this.#stack = stack;
		this.hostname = options.hostname;
		this.agentVersion = options.agentVersion ?? '0.1.0';
		if (options.identity) {
			this.#privateKey = options.identity.privateKey;
			this.#publicKeyRaw = Buffer.from(options.identity.publicKeyRaw);
			this.deviceId = options.identity.deviceId;
		} else {
			const pair = generateKeyPairSync('ed25519');
			this.#privateKey = pair.privateKey;
			const spki = pair.publicKey.export({ type: 'spki', format: 'der' });
			this.#publicKeyRaw = Buffer.from(spki.subarray(spki.length - 32));
		}
	}

	/**
	 * Creates a second simulated connection holding the exact same device identity and Ed25519 key
	 * pair (used to exercise PR-51 / PR-160 duplicate_identity detection in `@server` tests).
	 */
	cloneIdentity(hostname = this.hostname): SimulatedAgent {
		return new SimulatedAgent(this.#stack, {
			hostname,
			agentVersion: this.agentVersion,
			identity: {
				privateKey: this.#privateKey,
				publicKeyRaw: this.#publicKeyRaw,
				deviceId: this.deviceId
			}
		});
	}

	#seal(purpose: string, keyId: string, payloadBytes: Buffer) {
		const message = Buffer.concat([Buffer.from(purpose, 'utf8'), Buffer.from([0]), payloadBytes]);
		const signature = sign(null, message, this.#privateKey);
		return {
			purpose,
			key_id: keyId,
			payload: payloadBytes.toString('base64url'),
			signature: signature.toString('base64url')
		};
	}

	async enroll(token: string): Promise<{ status: number; deviceId: string | null; body: unknown }> {
		const tokenSha256 = createHash('sha256').update(token, 'utf8').digest('hex');
		const payloadBytes = Buffer.from(
			canonicalJson({
				public_key: this.#publicKeyRaw.toString('base64url'),
				token_sha256: tokenSha256,
				audience: this.#stack.agentOrigin,
				hostname: this.hostname,
				os_family: 'windows',
				arch: 'x86_64',
				agent_version: this.agentVersion,
				time_ms: Date.now()
			}),
			'utf8'
		);
		const bodyText = JSON.stringify({
			token,
			proof: this.#seal('ownrmm.v1.enroll', '', payloadBytes)
		});

		const result = await new Promise<{ status: number; raw: string }>((resolve, reject) => {
			const req = httpRequest(
				{
					host: HOST,
					port: this.#stack.agentPort,
					method: 'POST',
					path: '/v1/agent/enroll',
					agent: false,
					headers: {
						'content-type': 'application/json',
						'content-length': Buffer.byteLength(bodyText),
						[PROXY_MARK]: this.#stack.agentProxySecret,
						[CLIENT_ADDRESS]: HOST,
						connection: 'close'
					}
				},
				(res) => {
					let raw = '';
					res.setEncoding('utf8');
					res.on('data', (chunk) => (raw += chunk));
					res.on('end', () => resolve({ status: res.statusCode ?? 0, raw }));
				}
			);
			req.on('error', reject);
			req.end(bodyText);
		});

		let parsed: unknown;
		try {
			parsed = JSON.parse(result.raw);
		} catch {
			parsed = result.raw;
		}
		if (
			result.status === 200 &&
			parsed &&
			typeof parsed === 'object' &&
			'device_id' in parsed &&
			typeof (parsed as { device_id: unknown }).device_id === 'string'
		) {
			this.deviceId = (parsed as { device_id: string }).device_id;
		}
		return { status: result.status, deviceId: this.deviceId, body: parsed };
	}

	async connect(
		options: {
			sendHello?: boolean;
			journalId?: string;
			features?: string[];
			policySchemas?: Record<string, number>;
			policySha256?: string | null;
		} = {}
	): Promise<void> {
		if (!this.deviceId) throw new Error('SimulatedAgent must enroll before connecting');
		if (this.#socket && !this.#socket.destroyed) {
			this.#socket.destroy();
		}
		this.#socket = null;
		this.#seq = 0;
		this.#recvBuf = Buffer.alloc(0);
		this.#queue = [];
		this.#waiters = [];
		this.#closeCode = null;
		this.#closed = false;
		this.#closedResolvers = [];

		const wsKey = randomBytes(16).toString('base64');
		const expectedAccept = createHash('sha1').update(`${wsKey}${WS_GUID}`).digest('base64');

		const { socket, head } = await new Promise<{ socket: Socket; head: Buffer }>(
			(resolve, reject) => {
				const req = httpRequest({
					host: HOST,
					port: this.#stack.agentPort,
					method: 'GET',
					path: '/v1/agent/channel',
					agent: false,
					headers: {
						connection: 'Upgrade',
						upgrade: 'websocket',
						'sec-websocket-version': '13',
						'sec-websocket-key': wsKey,
						'sec-websocket-protocol': 'ownrmm.agent.v1',
						[PROXY_MARK]: this.#stack.agentProxySecret,
						[CLIENT_ADDRESS]: HOST
					}
				});
				req.on('upgrade', (res, upgradedSocket, upgradeHead) => {
					if (res.headers['sec-websocket-accept'] !== expectedAccept) {
						upgradedSocket.destroy();
						reject(new Error('Unexpected sec-websocket-accept'));
						return;
					}
					resolve({ socket: upgradedSocket, head: upgradeHead });
				});
				req.on('response', (res) => {
					reject(new Error(`WebSocket upgrade refused with HTTP ${res.statusCode}`));
				});
				req.on('error', reject);
				req.end();
			}
		);

		this.#socket = socket;
		socket.on('data', (chunk) => {
			if (this.#socket !== socket) return;
			this.#onData(typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
		});
		socket.on('close', () => {
			if (this.#socket !== socket) return;
			this.#socket = null;
			if (!this.#closed) {
				this.#closed = true;
				this.#pushEvent({ kind: 'close', code: this.#closeCode });
				for (const done of this.#closedResolvers) done(this.#closeCode);
				this.#closedResolvers = [];
			}
		});
		if (head.length > 0) this.#onData(head);

		// 1. Challenge
		const challengeFrame = await this.#nextJsonFrame();
		if (challengeFrame.t !== 'challenge' || typeof challengeFrame.nonce !== 'string') {
			throw new Error(`Expected challenge frame, got ${JSON.stringify(challengeFrame)}`);
		}

		// 2. Auth
		const handshakePayload = Buffer.from(
			canonicalJson({
				device_id: this.deviceId,
				nonce: challengeFrame.nonce,
				audience: this.#stack.agentOrigin,
				protocol: 1,
				agent_version: this.agentVersion,
				time_ms: Date.now()
			}),
			'utf8'
		);
		this.#sendText(
			JSON.stringify({
				t: 'auth',
				proof: this.#seal('ownrmm.v1.handshake', this.deviceId, handshakePayload)
			})
		);

		// 3. Welcome
		const welcomeFrame = await this.#nextJsonFrame();
		if (welcomeFrame.t !== 'welcome') {
			throw new Error(`Expected welcome frame, got ${JSON.stringify(welcomeFrame)}`);
		}

		// 4. Hello (announcing inventory.v1)
		if (options.sendHello !== false) {
			this.#seq += 1;
			this.#sendText(
				JSON.stringify({
					t: 'hello',
					seq: this.#seq,
					hostname: this.hostname,
					os: {
						family: 'windows',
						name: 'Windows 11 Pro',
						version: '10.0.26100',
						build: '26100',
						edition: 'Pro',
						arch: 'x86_64'
					},
					agent: {
						version: this.agentVersion,
						target: 'x86_64-pc-windows-msvc'
					},
					timezone: { iana: 'America/New_York', utc_offset_s: -18000 },
					boot_time_ms: Date.now() - 3_600_000,
					policy_sha256: options.policySha256 ?? null,
					policy_schemas: options.policySchemas ?? {},
					journal_id: options.journalId ?? randomUUID(),
					capabilities: {
						conpty: { available: true },
						defender_modern: { available: true }
					},
					features: options.features ?? ['inventory.v1', 'job.start-grant']
				})
			);
		}
	}

	async waitForFrame(
		predicate: (frame: Record<string, unknown>) => boolean,
		timeoutMs = 15_000
	): Promise<Record<string, unknown>> {
		const deadline = Date.now() + timeoutMs;
		for (;;) {
			const remaining = deadline - Date.now();
			if (remaining <= 0) {
				throw new Error('Timed out waiting for matching agent WebSocket frame');
			}
			const event = await this.#nextEvent(remaining);
			if (event.kind === 'close') {
				throw new Error(`Agent channel closed while waiting for frame (code ${event.code})`);
			}
			const parsed = JSON.parse(event.text) as Record<string, unknown>;
			if (parsed.t === 'error') {
				throw new Error(`Server returned protocol error: ${JSON.stringify(parsed)}`);
			}
			if (predicate(parsed)) return parsed;
		}
	}

	/**
	 * Is the shell of every terminal that the server opens (PR-196 to PR-199), until the connection ends. It repeats what is
	 * typed, answers a few words, and keeps to the windows. It takes every frame, so nothing else can wait for one meanwhile.
	 */
	async runShells(desk: ShellDesk): Promise<void> {
		type Shell = { printed: number; typed: number; line: string; confirmed: number; sent: number };
		const shells = new Map<string, Shell>();
		const say = (t: string, members: object) => {
			this.#seq += 1;
			this.#sendText(JSON.stringify({ t, seq: this.#seq, ...members }));
		};
		const print = (id: string, shell: Shell, text: string) => {
			const data = Buffer.from(text, 'utf8');
			say('terminal.output', {
				terminal_id: id,
				offset: shell.printed,
				data: data.toString('base64url'),
				input_received: shell.typed
			});
			shell.printed += data.length;
		};
		const end = (id: string, reason: string, exitCode?: number) => {
			shells.delete(id);
			say('terminal.closed', {
				terminal_id: id,
				reason,
				exit_code: exitCode,
				tree_ended: !desk.leavesTree,
				output_dropped: false
			});
		};
		for (;;) {
			const event = await this.#nextEvent(24 * 60 * 60 * 1000);
			if (event.kind === 'close') {
				desk.closes += shells.size;
				return;
			}
			const frame = JSON.parse(event.text) as Record<string, unknown>;
			const id = String(frame.terminal_id);
			if (frame.t === 'terminal.open') {
				desk.opened.push({ id, shell: String(frame.shell) });
				const shell = { printed: 0, typed: 0, line: '', confirmed: 0, sent: 0 };
				shells.set(id, shell);
				say('terminal.opened', { re: frame.seq, terminal_id: id });
				print(id, shell, `${this.hostname} ${String(frame.cols)}x${String(frame.rows)}\r\nC:\\>`);
			}
			const shell = shells.get(id);
			if (!shell) continue;
			if (frame.t === 'terminal.close') {
				desk.closes += 1;
				end(id, 'closed');
			} else if (frame.t === 'terminal.input') {
				const data = Buffer.from(String(frame.data), 'base64url');
				if (frame.offset !== shell.typed) throw new Error('a gap in what was typed');
				shell.typed += data.length;
				desk.typed += data.toString('utf8');
				let echo = '';
				for (const character of data.toString('utf8')) {
					if (character !== '\r') {
						shell.line += character;
						echo += character;
						continue;
					}
					const [word, code] = shell.line.split(' ');
					shell.line = '';
					if (word === 'exit') {
						print(id, shell, `${echo}\r\nbye\r\n`);
						end(id, 'exited', Number(code ?? 0));
						break;
					}
					if (word === 'flood') {
						// Inside the windows, and more than a page reads at once.
						for (let piece = 0; piece < 6; piece += 1) print(id, shell, 'x'.repeat(8_192));
						continue;
					}
					echo += `\r\nyou typed ${word ?? ''}\r\nC:\\>`;
				}
				if (shells.has(id)) print(id, shell, echo);
			}
		}
	}

	sendJobAckAccepted(jobId: string): void {
		this.#seq += 1;
		this.#sendText(
			JSON.stringify({
				t: 'job.ack',
				seq: this.#seq,
				job_id: jobId,
				accepted: true
			})
		);
	}

	/** Says how an update of the agent ended (PR-102). A real one has tried it; this one says what a test wants. */
	sendUpdateStatus(version: string, state: string, reason?: string): void {
		this.#seq += 1;
		this.#sendText(JSON.stringify({ t: 'update.status', seq: this.#seq, version, state, reason }));
	}

	/** Says which root key this PC trusts (PR-202). A real PC judges what it is sent; this one says what a test wants. */
	sendTrustReport(
		tenantId: string,
		root: string,
		changeSerial: number,
		list: { list_serial: number; list_expires_ms: number } | null
	): void {
		this.#seq += 1;
		this.#sendText(
			JSON.stringify({
				t: 'trust.report',
				seq: this.#seq,
				state: 'anchor',
				anchor: { tenant_id: tenantId, root, ...list, mark_ms: 0, enforces: ['script'] },
				change_serial: changeSerial
			})
		);
	}

	sendTrustAck(re: unknown): void {
		this.#seq += 1;
		this.#sendText(JSON.stringify({ t: 'trust.ack', seq: this.#seq, re, accepted: true }));
	}

	sendPolicyAck(sha256: string): void {
		this.#seq += 1;
		this.#sendText(
			JSON.stringify({
				t: 'policy.ack',
				seq: this.#seq,
				sha256,
				accepted: true
			})
		);
	}

	async sendUninstallReport(report: {
		reportId?: string;
		source: 'local' | 'remote_operator';
		requestId?: string | null;
		mechanism: 'cli' | 'script' | 'msi' | 'service_command' | 'unknown';
		actor: {
			kind: 'windows_account' | 'unix_user' | 'system' | 'unknown';
			name?: string;
			sid?: string;
		};
		collectedAtMs?: number;
		timeSource?: 'server_estimate' | 'device_wall_clock';
	}): Promise<Record<string, unknown>> {
		this.#seq += 1;
		const reqSeq = this.#seq;
		const actor: Record<string, string> = { kind: report.actor.kind };
		if (report.actor.name !== undefined) actor.name = report.actor.name;
		if (report.actor.sid !== undefined) actor.sid = report.actor.sid;

		const frame: Record<string, unknown> = {
			t: 'agent.uninstall_report',
			seq: reqSeq,
			report_id: report.reportId ?? randomUUID(),
			source: report.source,
			mechanism: report.mechanism,
			actor,
			collected_at_ms: report.collectedAtMs ?? Date.now(),
			time_source: report.timeSource ?? 'server_estimate'
		};
		if (report.requestId !== undefined && report.requestId !== null) {
			frame.request_id = report.requestId;
		}
		this.#sendText(JSON.stringify(frame));
		return await this.waitForFrame((f) => f.t === 'agent.uninstall_ack' && f.re === reqSeq);
	}

	async sendRemoteAccessReport(report: {
		reportId?: string;
		sequence: number;
		collectedAtMs?: number;
		timeSource?: 'server_estimate' | 'device_wall_clock';
		processes: {
			status: 'ok' | 'partial' | 'not_applicable' | 'access_denied' | 'unavailable';
			executables: string[];
		};
		rustdesk: {
			status:
				| 'not_installed'
				| 'configured'
				| 'unconfigured'
				| 'ambiguous'
				| 'unreadable'
				| 'parse_error'
				| 'unavailable';
			server_host?: string;
			server_port?: number;
			relay_host?: string;
			public_key?: string;
			config_source?:
				'local_service' | 'system_profile' | 'user_profile' | 'multiple_consistent' | 'unknown';
			client_id?: string;
			service_version?: string;
			service_state?:
				| 'not_registered'
				| 'running'
				| 'stopped'
				| 'start_pending'
				| 'stop_pending'
				| 'paused'
				| 'unknown';
			client_id_problem?: 'no_service' | 'not_trusted' | 'no_answer' | 'not_canonical';
		};
	}): Promise<Record<string, unknown>> {
		this.#seq += 1;
		const reqSeq = this.#seq;
		const sortedExecutables = [
			...new Set(report.processes.executables.map((e) => e.toLowerCase()))
		].sort();
		const rustdesk: Record<string, unknown> = { status: report.rustdesk.status };
		if (report.rustdesk.server_host !== undefined)
			rustdesk.server_host = report.rustdesk.server_host;
		if (report.rustdesk.server_port !== undefined)
			rustdesk.server_port = report.rustdesk.server_port;
		if (report.rustdesk.relay_host !== undefined) rustdesk.relay_host = report.rustdesk.relay_host;
		if (report.rustdesk.public_key !== undefined) rustdesk.public_key = report.rustdesk.public_key;
		if (report.rustdesk.config_source !== undefined) {
			rustdesk.config_source = report.rustdesk.config_source;
		}
		if (report.rustdesk.client_id !== undefined) rustdesk.client_id = report.rustdesk.client_id;
		if (report.rustdesk.service_version !== undefined) {
			rustdesk.service_version = report.rustdesk.service_version;
		}
		if (report.rustdesk.service_state !== undefined) {
			rustdesk.service_state = report.rustdesk.service_state;
		}
		if (report.rustdesk.client_id_problem !== undefined) {
			rustdesk.client_id_problem = report.rustdesk.client_id_problem;
		}

		const frame = {
			t: 'remote_access.report',
			seq: reqSeq,
			report_id: report.reportId ?? randomUUID(),
			sequence: report.sequence,
			collected_at_ms: report.collectedAtMs ?? Date.now(),
			time_source: report.timeSource ?? 'server_estimate',
			processes: {
				status: report.processes.status,
				executables: sortedExecutables
			},
			rustdesk
		};
		this.#sendText(JSON.stringify(frame));
		return await this.waitForFrame((f) => f.t === 'remote_access.report_ack' && f.re === reqSeq);
	}

	/** What a scan for Windows updates found (PR-192). `connect` has to announce the feature `patch.v1`. */
	async sendPatchReport(report: {
		sequence: number;
		observedMs: number;
		updates: Array<{
			updateId: string;
			revision: number;
			title: string;
			kb: number;
			releasedMs: number;
			decision: 'waiting' | 'eligible' | 'excluded' | 'held' | 'declined' | 'awaiting_approval';
		}>;
		policySha256?: string;
	}): Promise<Record<string, unknown>> {
		this.#seq += 1;
		const seq = this.#seq;
		const observed = { at_ms: report.observedMs, time_source: 'server_estimate' };
		const source = { kind: 'microsoft_update' };
		this.#sendText(
			JSON.stringify({
				t: 'patch.report',
				seq,
				report_id: randomUUID(),
				sequence: report.sequence,
				collected_at_ms: report.observedMs,
				time_source: 'server_estimate',
				...(report.policySha256 === undefined ? {} : { policy_sha256: report.policySha256 }),
				control: { state: 'observe' },
				manager: 'none',
				source,
				automatic_updates: 'left',
				unknown_settings: [],
				attempt: {
					trigger: 'schedule',
					started: observed,
					finished: observed,
					result: 'succeeded',
					source
				},
				snapshot: {
					observed,
					source,
					incomplete: [],
					offered: report.updates.length,
					last_complete: observed,
					updates: report.updates.map((update) => ({
						update_id: update.updateId,
						revision: update.revision,
						kbs: [update.kb],
						kb_truncated: false,
						title: update.title,
						classification: 'security_updates',
						severity: 'critical',
						optional: false,
						beta: false,
						hidden: false,
						downloaded: false,
						evidence: { kind: 'published', at_ms: update.releasedMs },
						evidence_changed: false,
						supersedes: [],
						decision: update.decision
					}))
				},
				outcomes: [],
				restart: { state: 'none' }
			})
		);
		return await this.waitForFrame((f) => f.t === 'patch.report_ack' && f.re === seq);
	}

	/** Sends a caller-specified `patch.report` body (`PR-192`) and waits for `patch.report_ack`. */
	async sendRawPatchReport(body: Record<string, unknown>): Promise<Record<string, unknown>> {
		this.#seq += 1;
		const seq = this.#seq;
		this.#sendText(
			JSON.stringify({
				t: 'patch.report',
				seq,
				report_id: randomUUID(),
				...body
			})
		);
		return await this.waitForFrame((f) => f.t === 'patch.report_ack' && f.re === seq);
	}

	/**
	 * Sends a real `backup.report` (`backup.v2`, `PR-261`) frame and waits for `backup.report_ack`.
	 * Requires `'backup.v2'` in the `features` announced during `connect()`.
	 */
	async sendBackupReport(report: {
		report_id?: string;
		sequence: number;
		collected_at_ms: number;
		time_source?: 'server_estimate' | 'device_wall_clock';
		device_now_ms: number;
		state: 'found' | 'not_found' | 'unavailable';
		program_present?: boolean;
		incomplete?: boolean;
		installations: Array<{
			source_id: string;
			place: 'program_data' | 'system_profile' | 'user_local' | 'user_roaming';
			unreadable?: string;
			database_version?: number;
			jobs_omitted?: number;
			jobs: Array<{
				job_id: number;
				last_run: {
					outcome: 'success' | 'warning' | 'error' | 'failed' | 'interrupted' | 'never' | 'unknown';
					reason?: string;
					started_ms?: number;
					ended_ms?: number;
					duration_ms?: number;
				};
				last_completed_ms?: number;
				last_error?: {
					at_ms: number;
					category:
						| 'encryption'
						| 'storage_space'
						| 'authentication'
						| 'locked_or_busy'
						| 'remote_missing_or_corrupt'
						| 'local_database'
						| 'cancelled_or_timeout'
						| 'network'
						| 'source_or_permission'
						| 'configuration'
						| 'other';
				};
			}>;
		}>;
	}): Promise<Record<string, unknown>> {
		this.#seq += 1;
		const seq = this.#seq;
		this.#sendText(
			JSON.stringify({
				t: 'backup.report',
				seq,
				report_id: report.report_id ?? randomUUID(),
				sequence: report.sequence,
				collected_at_ms: report.collected_at_ms,
				time_source: report.time_source ?? 'server_estimate',
				device_now_ms: report.device_now_ms,
				state: report.state,
				...(report.program_present ? { program_present: true } : {}),
				...(report.incomplete ? { incomplete: true } : {}),
				installations: report.installations
			})
		);
		return await this.waitForFrame((f) => f.t === 'backup.report_ack' && f.re === seq);
	}

	async sendPolicyReport(report: {
		sequence: number;
		policy_sha256: string | null;
		collected_at_ms: number;
		time_source: 'server_estimate' | 'device_wall_clock';
		settings: Record<string, unknown>;
		defender?: Record<string, unknown>;
	}): Promise<Record<string, unknown>> {
		this.#seq += 1;
		const seq = this.#seq;
		const frame: Record<string, unknown> = {
			t: 'policy.report',
			seq,
			report_id: randomUUID(),
			sequence: report.sequence,
			family: 'defender',
			schema_version: '1.0',
			collected_at_ms: report.collected_at_ms,
			time_source: report.time_source,
			settings: report.settings,
			defender: report.defender ?? {
				running_mode: 'active',
				raw_running_mode: 'Normal',
				disable_antispyware_gpo: false,
				tamper_protected: true,
				tamper_protection_source: 'ATP',
				signature_age_hours: 1,
				signature_never_updated: false,
				signature_version: '1.421.100.0',
				product_version: '4.18.25010.11',
				engine_version: '1.1.25010.7',
				managed_defender_product_type: 6,
				security_center_available: true
			}
		};
		if (report.policy_sha256 !== null) {
			frame.policy_sha256 = report.policy_sha256;
		}
		this.#sendText(JSON.stringify(frame));
		return await this.waitForFrame((f) => f.t === 'policy.report_ack' && f.re === seq);
	}

	sendJobAckRefused(
		jobId: string,
		reason: 'unknown' | 'expired' | 'unsupported' | 'invalid' | 'busy' | 'journal_full'
	): void {
		this.#seq += 1;
		this.#sendText(
			JSON.stringify({
				t: 'job.ack',
				seq: this.#seq,
				job_id: jobId,
				accepted: false,
				reason
			})
		);
	}

	async requestJobStart(
		jobId: string,
		nonce: Buffer = randomBytes(32)
	): Promise<{ granted: boolean; frame: Record<string, unknown> }> {
		this.#seq += 1;
		const reqSeq = this.#seq;
		this.#sendText(
			JSON.stringify({
				t: 'job.start_request',
				seq: reqSeq,
				job_id: jobId,
				nonce: nonce.toString('base64url')
			})
		);
		const frame = await this.waitForFrame(
			(f) => (f.t === 'job.start_grant' || f.t === 'job.start_refusal') && f.re === reqSeq
		);
		return { granted: frame.t === 'job.start_grant', frame };
	}

	sendJobStatusRunning(jobId: string, startedMs: number = Date.now()): void {
		this.#seq += 1;
		this.#sendText(
			JSON.stringify({
				t: 'job.status',
				seq: this.#seq,
				job_id: jobId,
				state: 'running',
				started_ms: startedMs
			})
		);
	}

	async sendJobOutput(
		jobId: string,
		stream: 'stdout' | 'stderr',
		offset: number,
		data: Buffer
	): Promise<void> {
		this.#seq += 1;
		const reqSeq = this.#seq;
		this.#sendText(
			JSON.stringify({
				t: 'job.output',
				seq: reqSeq,
				job_id: jobId,
				stream,
				offset,
				data: data.toString('base64url')
			})
		);
		await this.waitForFrame((f) => f.t === 'job.output_ack' && f.job_id === jobId);
	}

	async sendJobResult(
		jobId: string,
		result: {
			state: 'finished' | 'timed_out' | 'cancelled' | 'failed_to_start' | 'interrupted' | 'expired';
			exitCode: number | null;
			startedMs: number | null;
			finishedMs: number;
			outputBytes: number;
			outputKeptBytes: number;
			outputSha256: string;
			/** What became of each update of a request to install (PR-232). */
			updates?: ReadonlyArray<Record<string, unknown>>;
		}
	): Promise<void> {
		this.#seq += 1;
		const reqSeq = this.#seq;
		this.#sendText(
			JSON.stringify({
				t: 'job.result',
				seq: reqSeq,
				job_id: jobId,
				state: result.state,
				exit_code: result.exitCode,
				started_ms: result.startedMs,
				finished_ms: result.finishedMs,
				output_bytes: result.outputBytes,
				output_kept_bytes: result.outputKeptBytes,
				output_sha256: result.outputSha256,
				...(result.updates ? { updates: result.updates } : {})
			})
		);
		await this.waitForFrame((f) => f.t === 'job.result_ack' && f.job_id === jobId);
	}

	async sendInventory(
		section: InventorySection,
		generation: number,
		payload: Record<string, unknown>,
		collectedAtMs: number = Date.now()
	): Promise<{ status: string }> {
		const canonical = Buffer.from(canonicalJson(payload), 'utf8');
		const digest = sectionHash(section, canonical);
		const chunkCount = Math.max(1, Math.ceil(canonical.length / INVENTORY_CHUNK_BYTES));
		let lastSeq = 0;

		for (let i = 0; i < chunkCount; i += 1) {
			const slice = canonical.subarray(
				i * INVENTORY_CHUNK_BYTES,
				Math.min(canonical.length, (i + 1) * INVENTORY_CHUNK_BYTES)
			);
			this.#seq += 1;
			lastSeq = this.#seq;
			this.#sendText(
				JSON.stringify({
					t: 'inventory.chunk',
					seq: this.#seq,
					section,
					generation,
					section_sha256: digest,
					total_bytes: canonical.length,
					chunk_count: chunkCount,
					chunk_index: i,
					collected_at_ms: collectedAtMs,
					time_source: 'server_estimate',
					data: slice.toString('base64url')
				})
			);
		}

		for (;;) {
			const frame = await this.#nextJsonFrame();
			if (frame.t === 'inventory.ack' && frame.re === lastSeq) {
				const status = String(frame.status ?? '');
				if (status !== 'accepted' && status !== 'unchanged') {
					throw new Error(`Inventory section ${section} rejected: ${JSON.stringify(frame)}`);
				}
				return { status };
			}
			if (frame.t === 'error') {
				throw new Error(`Server returned protocol error: ${JSON.stringify(frame)}`);
			}
		}
	}

	waitForClose(timeoutMs = 15_000): Promise<number | null> {
		if (this.#closed) return Promise.resolve(this.#closeCode);
		return new Promise<number | null>((resolve, reject) => {
			const timer = setTimeout(() => {
				reject(new Error('Timed out waiting for simulated agent WebSocket close'));
			}, timeoutMs);
			this.#closedResolvers.push((code) => {
				clearTimeout(timer);
				resolve(code);
			});
		});
	}

	async disconnect(): Promise<void> {
		const socket = this.#socket;
		if (!socket) return;
		const closedPromise = new Promise<void>((resolve) => {
			if (socket.destroyed) {
				resolve();
				return;
			}
			const timer = setTimeout(() => {
				socket.destroy();
				resolve();
			}, 3_000);
			socket.once('close', () => {
				clearTimeout(timer);
				resolve();
			});
		});
		if (!this.#closed) {
			const closePayload = Buffer.alloc(2);
			closePayload.writeUInt16BE(1000, 0);
			try {
				socket.write(encodeClientFrame(0x8, closePayload));
				socket.end();
			} catch {
				socket.destroy();
			}
		} else {
			socket.destroy();
		}
		await closedPromise;
		if (this.#socket === socket) this.#socket = null;
	}

	#sendText(text: string): void {
		if (!this.#socket || this.#closed) {
			throw new Error('SimulatedAgent WebSocket is not open');
		}
		this.#socket.write(encodeClientFrame(0x1, Buffer.from(text, 'utf8')));
	}

	#pushEvent(event: WsEvent): void {
		const waiter = this.#waiters.shift();
		if (waiter) waiter(event);
		else this.#queue.push(event);
	}

	#nextEvent(timeoutMs = 15_000): Promise<WsEvent> {
		const queued = this.#queue.shift();
		if (queued) return Promise.resolve(queued);
		return new Promise<WsEvent>((resolve, reject) => {
			const timer = setTimeout(() => {
				const idx = this.#waiters.indexOf(onEvent);
				if (idx >= 0) this.#waiters.splice(idx, 1);
				reject(new Error('Timed out waiting for server WebSocket frame'));
			}, timeoutMs);
			const onEvent = (event: WsEvent) => {
				clearTimeout(timer);
				resolve(event);
			};
			this.#waiters.push(onEvent);
		});
	}

	async #nextJsonFrame(): Promise<Record<string, unknown>> {
		const event = await this.#nextEvent();
		if (event.kind === 'close') {
			throw new Error(`Agent channel closed unexpectedly (code ${event.code})`);
		}
		return JSON.parse(event.text) as Record<string, unknown>;
	}

	#onData(chunk: Buffer): void {
		this.#recvBuf = Buffer.concat([this.#recvBuf, chunk]);
		while (this.#recvBuf.length >= 2) {
			const b0 = this.#recvBuf[0] ?? 0;
			const b1 = this.#recvBuf[1] ?? 0;
			const opcode = b0 & 0x0f;
			const masked = (b1 & 0x80) !== 0;
			let length = b1 & 0x7f;
			let offset = 2;
			if (length === 126) {
				if (this.#recvBuf.length < 4) return;
				length = this.#recvBuf.readUInt16BE(2);
				offset = 4;
			} else if (length === 127) {
				if (this.#recvBuf.length < 10) return;
				length = Number(this.#recvBuf.readBigUInt64BE(2));
				offset = 10;
			}
			const maskLen = masked ? 4 : 0;
			if (this.#recvBuf.length < offset + maskLen + length) return;
			const payload = Buffer.from(
				this.#recvBuf.subarray(offset + maskLen, offset + maskLen + length)
			);
			this.#recvBuf = this.#recvBuf.subarray(offset + maskLen + length);

			if (opcode === 0x1) {
				this.#pushEvent({ kind: 'text', text: payload.toString('utf8') });
			} else if (opcode === 0x8) {
				this.#closeCode = payload.length >= 2 ? payload.readUInt16BE(0) : null;
				this.#closed = true;
				this.#pushEvent({ kind: 'close', code: this.#closeCode });
				for (const done of this.#closedResolvers) done(this.#closeCode);
				this.#closedResolvers = [];
				this.#socket?.end();
			} else if (opcode === 0x9) {
				// Reply Pong to Ping.
				try {
					this.#socket?.write(encodeClientFrame(0x0a, payload));
				} catch {
					// Ignore if closing.
				}
			}
		}
	}
}
