import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { createServer } from 'node:net';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { HOST, startLoopbackOrigin } from '../../scripts/lib/console-origin.js';
import { createDevelopmentCertificate } from '../../scripts/lib/dev-certificate.js';
import { CLIENT_ADDRESS, PROXY_MARK } from '../../scripts/lib/forward.js';
import { codeAt, STEP_SECONDS, stepAt } from '../../scripts/lib/totp.js';
import { makeReleaseStore } from './releases.ts';

/**
 * Whether this run has a real ownrmm-server behind the console's origin
 * (`OWNRMM_E2E_STACK=1`, playwright.config.ts). Without it, the tests that need one are skipped
 * and say so.
 */
export const STACK = process.env.OWNRMM_E2E_STACK === '1';
export const NO_STACK =
	'needs a real ownrmm-server: run with OWNRMM_E2E_STACK=1 and OWNRMM_TEST_DATABASE_URL set';
/**
 * The tag every such test carries, beside its skip: `test.describe(title, { tag: SERVER_TAG }, ...)`.
 * A run that must have a server (OWNRMM_E2E_STACK_REQUIRED=1, as CI's job for these tests sets)
 * fails unless every tagged test ran and passed in every browser project, and a run without a
 * server fails if it skipped an untagged test for want of one (e2e/lib/server-reporter.ts).
 */
export { SERVER_TAG } from '../../scripts/lib/server-tests.js';

type StackState = {
	origin: string;
	operatorPort: number;
	agentPort: number;
	operator: { email: string; name: string; password: string; totpSecret: string };
};

function statePath(): string {
	const path = process.env.OWNRMM_STACK_STATE ?? '';
	if (path === '') throw new Error('OWNRMM_STACK_STATE is not set');
	return path;
}

/** What scripts/serve-stack.js wrote for this run. It holds the operator's secrets: never print it. */
export function stackState(): StackState {
	return JSON.parse(readFileSync(statePath(), 'utf8')) as StackState;
}

const sleep = (milliseconds: number) => new Promise((done) => setTimeout(done, milliseconds));

/**
 * Calls `use` with a TOTP code the server will accept.
 *
 * A code is accepted once, and so is no code for an earlier time step (docs/security.md, section
 * 13). Every browser project signs in as the one operator bootstrap made, so the sign-ins of a run
 * take turns, across worker processes, and each takes the next step: the server accepts its own
 * step and one either side, so three go at once and each one after waits for the clock, as a
 * person waits for their authenticator's next code.
 */
export async function withFreshCode<T>(use: (code: string) => Promise<T>): Promise<T> {
	const lock = `${statePath()}.lock`;
	const last = `${statePath()}.totp`;
	const patience = Date.now() + 150_000;
	for (;;) {
		try {
			mkdirSync(lock);
			break;
		} catch {
			if (Date.now() > patience) throw new Error('another sign-in held its turn too long');
			await sleep(100);
		}
	}
	try {
		const now = Date.now();
		// The step before this one is still accepted, unless this step is about to end.
		const earliest =
			(now / 1000) % STEP_SECONDS < STEP_SECONDS - 10 ? stepAt(now) - 1 : stepAt(now);
		const step = existsSync(last)
			? Math.max(Number(readFileSync(last, 'utf8')) + 1, earliest)
			: earliest;
		// Spent whether or not the server accepts it: the next sign-in never tries it again.
		writeFileSync(last, String(step), { mode: 0o600 });
		while (stepAt(Date.now()) + 1 < step) await sleep(250);
		return await use(codeAt(stackState().operator.totpSecret, step));
	} finally {
		rmSync(lock, { recursive: true, force: true });
	}
}

/**
 * Tracks spent TOTP steps in memory for a single operator secret so sequential codes within one
 * isolated test never repeat a step and use `step - 1`, `step`, `step + 1` immediately without
 * unnecessary clock waits.
 */
export class TotpSequence {
	#secret: string;
	#lastStep: number | null = null;

	constructor(secret: string) {
		this.#secret = secret;
	}

	async nextCode(): Promise<string> {
		const now = Date.now();
		const earliest = (now / 1000) % STEP_SECONDS < STEP_SECONDS - 6 ? stepAt(now) - 1 : stepAt(now);
		const step = this.#lastStep === null ? earliest : Math.max(this.#lastStep + 1, earliest);
		this.#lastStep = step;
		while (stepAt(Date.now()) + 1 < step) await sleep(250);
		return codeAt(this.#secret, step);
	}
}

export type IsolatedStack = {
	origin: string;
	operatorPort: number;
	agentPort: number;
	agentProxySecret: string;
	agentOrigin: string;
	operator: { email: string; name: string; password: string; totpSecret: string };
	totp: TotpSequence;
	/** The origin's own certificate as PEM, for a client that is told to trust it: the signing tool. */
	certificate: string;
	/**
	 * Moves a rule's next slot back by a day, as if the rule had been saved the day before, so that the
	 * worker finds the slot of the last 24 hours due. It changes the row from outside the server, as the
	 * database's administrator: the server has no such route, and its clock stays the real one.
	 */
	makeScheduleDue: (ruleId: string) => void;
	/** Enables signed-script mode on one tenant directly in the throwaway test database (`SI-33`). */
	enableSignedScriptMode: (tenantId: string) => void;
	/** Clears `step_up_at` on active sessions in the throwaway database so the next gated action requires fresh step-up. */
	expireStepUp: () => void;
	/** Moves a device's `enrolled_at` back by `daysAgo` in the throwaway test database for rolling-year latency tests. */
	backdateDeviceEnrollment: (deviceId: string, daysAgo: number) => void;
	/**
	 * Marks a device's target row for `version` as offered (`offers >= 1`) directly in the throwaway
	 * test database. A freshly started test server holds offers for 5 minutes (`UP-29`), while
	 * `SR-014` (`Q-310`) requires `offers > 0` before a `timeout_connect` triggers a version stop.
	 */
	markRolloutTargetOffered: (deviceId: string, version: string) => void;
	/** Kills the server's process without a word, as a crash does, and starts it again on the same database and ports. */
	crash: () => Promise<void>;
	stop: () => Promise<void>;
};

const WEB = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const ROOT = resolve(WEB, '..');
const TARGET = resolve(ROOT, process.env.CARGO_TARGET_DIR ?? 'target');

function cleanEnv(extra: Record<string, string> = {}): Record<string, string> {
	const env: Record<string, string> = {};
	for (const [key, value] of Object.entries(process.env)) {
		if (value !== undefined && key !== 'DATABASE_URL') env[key] = value;
	}
	return { ...env, ...extra };
}

function freePort(): Promise<number> {
	return new Promise((resolvePort, reject) => {
		const probe = createServer();
		probe.on('error', reject);
		probe.listen(0, HOST, () => {
			const address = probe.address();
			probe.close(() =>
				typeof address === 'object' && address
					? resolvePort(address.port)
					: reject(new Error('no port'))
			);
		});
	});
}

function psqlEnv(admin: URL): Record<string, string> {
	const env: Record<string, string> = {
		PGHOST: admin.hostname,
		PGDATABASE: admin.pathname.slice(1)
	};
	if (admin.port) env.PGPORT = admin.port;
	if (admin.username) env.PGUSER = decodeURIComponent(admin.username);
	if (admin.password) env.PGPASSWORD = decodeURIComponent(admin.password);
	return env;
}

async function waitHealthy(port: number, secret: string): Promise<boolean> {
	const deadline = Date.now() + 60_000;
	while (Date.now() < deadline) {
		const ok = await new Promise<boolean>((resolveOk) => {
			const probe = httpRequest(
				{
					host: HOST,
					port,
					path: '/healthz',
					agent: false,
					headers: { [PROXY_MARK]: secret, [CLIENT_ADDRESS]: HOST, connection: 'close' }
				},
				(response) => {
					let body = '';
					response.setEncoding('utf8');
					response.on('data', (chunk) => (body += chunk));
					response.on('end', () =>
						resolveOk(response.statusCode === 200 && /"status":"ok"/.test(body))
					);
				}
			);
			probe.on('error', () => resolveOk(false));
			probe.setTimeout(2_000, () => probe.destroy());
			probe.end();
		});
		if (ok) return true;
		await sleep(150);
	}
	return false;
}

/**
 * Starts a dedicated throwaway PostgreSQL database, real `ownrmm-server` (reusing the binaries
 * already built by `serve-stack.js`) and TLS console origin on `https://localhost:<port>`.
 *
 * Each browser project gets its own server instance and rate-limit buckets, keeping all production
 * rate limits and security invariants untouched while exercising full multi-operator workflows in
 * all five browser projects.
 */
export async function startIsolatedStack(
	options: {
		/** The versions of the agent in its release store. Without any it has no store. */ releases?: string[];
	} = {}
): Promise<IsolatedStack> {
	const adminText = process.env.OWNRMM_TEST_DATABASE_URL ?? '';
	if (adminText === '') {
		throw new Error('OWNRMM_TEST_DATABASE_URL is not set');
	}
	const admin = new URL(adminText);
	const serverProgram = join(TARGET, 'debug', 'ownrmm-server');
	const cliProgram = join(TARGET, 'debug', 'ownrmm-cli');
	if (!existsSync(serverProgram) || !existsSync(cliProgram)) {
		throw new Error('ownrmm-server and ownrmm-cli binaries must be built first');
	}

	const undo: Array<() => void | Promise<void>> = [];
	const makeStore = (versions: string[]) => {
		const store = makeReleaseStore(versions);
		undo.push(() => rmSync(store, { recursive: true, force: true }));
		return store;
	};
	const cleanup = async () => {
		for (const step of undo.reverse()) {
			try {
				await step();
			} catch {
				// Best-effort cleanup of throwaway resources.
			}
		}
	};

	try {
		const prepared = spawnSync(join(ROOT, 'scripts', 'sqlx-prepare.sh'), ['--keep'], {
			cwd: ROOT,
			env: cleanEnv(),
			stdio: ['ignore', 'pipe', 'pipe'],
			encoding: 'utf8'
		});
		if (prepared.status !== 0) {
			throw new Error(`sqlx-prepare.sh --keep failed: ${prepared.stderr}`);
		}
		const migrationUrl = /^export DATABASE_URL='([^']+)'$/m.exec(prepared.stdout)?.[1] ?? '';
		const database = /\/([a-z][a-z0-9_]*)\?/.exec(migrationUrl)?.[1] ?? '';
		if (migrationUrl === '' || database === '' || !database.includes('test')) {
			throw new Error('sqlx-prepare.sh --keep did not print a test database');
		}
		undo.push(() => {
			spawnSync(
				'psql',
				[
					'-q',
					'-v',
					'ON_ERROR_STOP=0',
					'-c',
					`DROP DATABASE IF EXISTS ${database} WITH (FORCE)`,
					...['web', 'migration', 'owner'].flatMap((role) => [
						'-c',
						`DROP ROLE IF EXISTS ${database}_${role}`
					])
				],
				{ env: cleanEnv(psqlEnv(admin)), stdio: ['ignore', 'ignore', 'ignore'] }
			);
		});

		const webUrl = migrationUrl.replace('_migration:', '_web:').replace(/\?.*$/, '');
		const operatorPort = await freePort();
		const agentPort = await freePort();
		const operatorSecret = randomBytes(24).toString('hex');
		const agentSecret = randomBytes(24).toString('hex');
		const agentOrigin = 'agent.localhost';
		const tls = createDevelopmentCertificate();
		// Bind an ephemeral loopback port FIRST so it is never released before startLoopbackOrigin
		// listens on it (eliminates any TOCTOU port collision across parallel workers).
		const started = await startLoopbackOrigin({
			build: join(WEB, 'build'),
			upstream: { host: HOST, port: operatorPort, secret: operatorSecret },
			tls,
			port: 0
		});
		undo.push(() => started.close());

		const origin = started.origin;
		const operator = { email: 'admin@example.test', name: 'Bootstrap Admin' };

		const settings = {
			OWNRMM_DATABASE_URL: webUrl,
			OWNRMM_MIGRATION_DATABASE_URL: migrationUrl,
			OWNRMM_AGENT_LISTEN: `${HOST}:${agentPort}`,
			OWNRMM_OPERATOR_LISTEN: `${HOST}:${operatorPort}`,
			OWNRMM_AGENT_PROXY_SECRET: agentSecret,
			OWNRMM_OPERATOR_PROXY_SECRET: operatorSecret,
			OWNRMM_OPERATOR_ORIGIN: origin,
			OWNRMM_AGENT_ORIGIN: agentOrigin,
			OWNRMM_SEALING_KEYS: `1:${randomBytes(32).toString('hex')}`,
			...(options.releases ? { OWNRMM_RELEASE_DIR: makeStore(options.releases) } : {})
		};

		const migrated = spawnSync(serverProgram, ['migrate'], {
			cwd: ROOT,
			env: cleanEnv(settings),
			stdio: ['ignore', 'pipe', 'pipe'],
			encoding: 'utf8'
		});
		if (migrated.status !== 0) {
			throw new Error(`ownrmm-server migrate failed: ${migrated.stderr}`);
		}

		const bootstrapped = spawnSync(cliProgram, ['bootstrap', operator.email, operator.name], {
			cwd: ROOT,
			env: cleanEnv(settings),
			stdio: ['ignore', 'pipe', 'pipe'],
			encoding: 'utf8'
		});
		if (bootstrapped.status !== 0) {
			throw new Error(`ownrmm-cli bootstrap failed: ${bootstrapped.stderr}`);
		}
		const password = /^Password \(shown once\):\s+(\S+)$/m.exec(bootstrapped.stdout)?.[1] ?? '';
		const totpSecret =
			/^TOTP secret \(shown once\):\s+(\S+)$/m.exec(bootstrapped.stdout)?.[1] ?? '';
		if (password === '' || totpSecret === '') {
			throw new Error('ownrmm-cli bootstrap did not print credentials');
		}

		const serve = () =>
			spawn(serverProgram, ['serve'], {
				cwd: ROOT,
				env: cleanEnv(settings),
				stdio: ['ignore', 'ignore', 'ignore']
			});
		let server = serve();
		undo.push(
			() =>
				new Promise<void>((stopped) => {
					if (server.exitCode !== null || server.signalCode !== null) {
						stopped();
						return;
					}
					const kill = setTimeout(() => server.kill('SIGKILL'), 10_000);
					server.once('exit', () => {
						clearTimeout(kill);
						stopped();
					});
					server.kill('SIGTERM');
				})
		);

		if (!(await waitHealthy(operatorPort, operatorSecret))) {
			throw new Error('isolated ownrmm-server did not become healthy in time');
		}

		return {
			origin: started.origin,
			operatorPort,
			agentPort,
			agentProxySecret: agentSecret,
			agentOrigin,
			operator: { ...operator, password, totpSecret },
			totp: new TotpSequence(totpSecret),
			certificate: tls.cert,
			makeScheduleDue: (ruleId) => {
				if (!/^[0-9a-f-]{36}$/.test(ruleId)) throw new Error('not the id of a rule');
				const moved = spawnSync(
					'psql',
					[
						'-qAt',
						'-v',
						'ON_ERROR_STOP=1',
						'-c',
						`UPDATE app.rules SET next_due_at = next_due_at - interval '1 day'
						 WHERE id = '${ruleId}' AND trigger = 'schedule' AND enabled RETURNING id`
					],
					{
						env: cleanEnv({ ...psqlEnv(admin), PGDATABASE: database }),
						stdio: ['ignore', 'pipe', 'pipe'],
						encoding: 'utf8'
					}
				);
				if (moved.status !== 0 || moved.stdout.trim() !== ruleId) {
					throw new Error(`could not make the schedule due: ${moved.stderr}`);
				}
			},
			enableSignedScriptMode: (tenantId) => {
				if (!/^[0-9a-f-]{36}$/.test(tenantId)) throw new Error('not the id of a tenant');
				const updated = spawnSync(
					'psql',
					[
						'-qAt',
						'-v',
						'ON_ERROR_STOP=1',
						'-c',
						`UPDATE app.tenant_settings SET signed_script_mode = true
						 WHERE tenant_id = '${tenantId}' RETURNING tenant_id`
					],
					{
						env: cleanEnv({ ...psqlEnv(admin), PGDATABASE: database }),
						stdio: ['ignore', 'pipe', 'pipe'],
						encoding: 'utf8'
					}
				);
				if (updated.status !== 0 || updated.stdout.trim() !== tenantId) {
					throw new Error(`could not enable signed-script mode: ${updated.stderr}`);
				}
			},
			expireStepUp: () => {
				const cleared = spawnSync(
					'psql',
					[
						'-qAt',
						'-v',
						'ON_ERROR_STOP=1',
						'-c',
						'UPDATE app.sessions SET step_up_at = NULL WHERE revoked_at IS NULL'
					],
					{
						env: cleanEnv({ ...psqlEnv(admin), PGDATABASE: database }),
						stdio: ['ignore', 'pipe', 'pipe'],
						encoding: 'utf8'
					}
				);
				if (cleared.status !== 0) {
					throw new Error(`could not expire step-up: ${cleared.stderr}`);
				}
			},
			backdateDeviceEnrollment: (deviceId, daysAgo) => {
				if (!/^[0-9a-f-]{36}$/.test(deviceId)) throw new Error('not the id of a device');
				if (!Number.isInteger(daysAgo) || daysAgo < 1 || daysAgo > 3650) {
					throw new Error('daysAgo must be an integer between 1 and 3650');
				}
				const moved = spawnSync(
					'psql',
					[
						'-qAt',
						'-v',
						'ON_ERROR_STOP=1',
						'-c',
						`UPDATE app.devices SET enrolled_at = now() - make_interval(days => ${daysAgo})
						 WHERE id = '${deviceId}' RETURNING id`
					],
					{
						env: cleanEnv({ ...psqlEnv(admin), PGDATABASE: database }),
						stdio: ['ignore', 'pipe', 'pipe'],
						encoding: 'utf8'
					}
				);
				if (moved.status !== 0 || moved.stdout.trim() !== deviceId) {
					throw new Error(`could not backdate device enrollment: ${moved.stderr}`);
				}
			},
			markRolloutTargetOffered: (deviceId, version) => {
				if (!/^[0-9a-f-]{36}$/.test(deviceId)) throw new Error('not the id of a device');
				const parsed = /^(\d+)\.(\d+)\.(\d+)$/.exec(version);
				if (!parsed) throw new Error(`not a semantic version: ${version}`);
				const parts = parsed.slice(1).map(Number);
				if (parts.some((n) => !Number.isInteger(n) || n < 0 || n > 65_535)) {
					throw new Error(`version component out of range: ${version}`);
				}
				const updated = spawnSync(
					'psql',
					[
						'-qAt',
						'-v',
						'ON_ERROR_STOP=1',
						'-c',
						`UPDATE app.agent_rollout_targets AS x
						 SET offers = GREATEST(x.offers, 1),
						     state = CASE WHEN x.state = 'waiting' THEN 'offered' ELSE x.state END,
						     offered_at = COALESCE(x.offered_at, now()),
						     asked_at = COALESCE(x.asked_at, now())
						 FROM app.agent_rollouts AS r
						 WHERE x.rollout_id = r.id
						   AND x.device_id = '${deviceId}'
						   AND x.was_target
						   AND r.version = ARRAY[${parts.join(', ')}]
						 RETURNING x.device_id`
					],
					{
						env: cleanEnv({ ...psqlEnv(admin), PGDATABASE: database }),
						stdio: ['ignore', 'pipe', 'pipe'],
						encoding: 'utf8'
					}
				);
				const rows = updated.stdout.trim().split('\n').filter(Boolean);
				if (updated.status !== 0 || rows.length === 0 || rows.some((row) => row !== deviceId)) {
					throw new Error(`could not mark rollout target offered: ${updated.stderr}`);
				}
			},
			crash: async () => {
				const killed = new Promise((gone) => server.once('exit', gone));
				server.kill('SIGKILL');
				await killed;
				server = serve();
				if (!(await waitHealthy(operatorPort, operatorSecret))) {
					throw new Error('ownrmm-server did not come back after it was killed');
				}
			},
			stop: cleanup
		};
	} catch (error) {
		await cleanup();
		throw error;
	}
}
