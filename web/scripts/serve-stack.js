#!/usr/bin/env node
/**
 * Starts everything the console needs on one machine, and takes it all down again:
 *
 *   1. builds `ownrmm-server` and `ownrmm-cli` from this checkout, so neither is an older build;
 *   2. makes a throwaway database beside the one OWNRMM_TEST_DATABASE_URL names, provisioned and
 *      migrated as the host's is (scripts/sqlx-prepare.sh --keep, then `ownrmm-server migrate`);
 *   3. creates the first operator with `ownrmm-cli bootstrap`;
 *   4. starts `ownrmm-server serve` on two free loopback ports;
 *   5. serves the built console in front of its operator listener (scripts/lib/console-origin.js).
 *
 * On SIGINT or SIGTERM it stops the server and drops the database and its roles.
 *
 * Every secret is made here, for this run: the two proxy marks, the sealing key and the
 * database's password live in this process and its children's environment and nowhere else. The
 * password and TOTP secret that bootstrap prints are shown once on standard output, as bootstrap
 * shows them, or, for the browser tests, written to the file OWNRMM_STACK_STATE names, readable by
 * this account alone, under artifacts/ (which Git ignores), and removed when the stack stops.
 *
 * Settings, all from the environment:
 *
 *   OWNRMM_TEST_DATABASE_URL   Required. A disposable database whose name contains `test`; the
 *                              role must be allowed to create databases and roles.
 *   PORT                       The console origin's port on 127.0.0.1. Default 4197.
 *   OWNRMM_CONSOLE_TLS=1       Serve the origin over TLS (scripts/serve-build.js says how).
 *   OWNRMM_STACK_STATE         A file to write the operator's credentials to, instead of printing them.
 *
 * It needs `cargo`, `psql`, sqlx-cli (scripts/ci-install-sqlx-cli.sh) and a built console
 * (`pnpm build`). A development and test tool, never a deployment.
 */

import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { closeSync, mkdirSync, openSync, rmSync, writeFileSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { createServer } from 'node:net';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { HOST, ORIGIN_HOST, startLoopbackOrigin, TLS_VARIABLE } from './lib/console-origin.js';
import { createDevelopmentCertificate } from './lib/dev-certificate.js';
import { CLIENT_ADDRESS, PROXY_MARK } from './lib/forward.js';

const WEB = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const ROOT = resolve(WEB, '..');
const TARGET = resolve(ROOT, process.env.CARGO_TARGET_DIR ?? 'target');
const PORT = Number(process.env.PORT ?? '4197');
const STATE = process.env.OWNRMM_STACK_STATE ?? '';
const OPERATOR = { email: 'operator@example.test', name: 'Development Operator' };
const HEALTH_TIMEOUT_MS = 60_000;
const STOP_TIMEOUT_MS = 10_000;

/** What must be undone, most recent first. */
/** @type {Array<() => void | Promise<void>>} */
const undo = [];
let stopping = false;

/** @param {string} message */
function say(message) {
	console.error(`serve-stack: ${message}`);
}

async function stop(code = 0) {
	if (stopping) return;
	stopping = true;
	for (const step of undo.reverse()) {
		try {
			await step();
		} catch (error) {
			say(`while stopping: ${error instanceof Error ? error.message : error}`);
		}
	}
	process.exit(code);
}

/** @param {string} message */
async function fail(message) {
	say(message);
	await stop(1);
	// stop() exits; this is for the type checker and for a second failure during a stop.
	process.exit(1);
}

for (const signal of /** @type {const} */ (['SIGINT', 'SIGTERM'])) {
	process.on(signal, () => void stop(0));
}

/**
 * The environment every child gets: this one's, without the variable sqlx's macros read when the
 * workspace compiles (AGENTS.md, section 9), and with what is passed in.
 *
 * @param {Record<string, string>} [extra]
 */
function environment(extra = {}) {
	const env = { ...process.env, ...extra };
	delete env.DATABASE_URL;
	return env;
}

/**
 * Runs a command to its end. Its standard error is this one's; its standard output is returned.
 *
 * @param {string} command
 * @param {string[]} args
 * @param {{ env?: Record<string, string>, what: string }} options
 */
async function run(command, args, { env = {}, what }) {
	const result = spawnSync(command, args, {
		cwd: ROOT,
		env: environment(env),
		stdio: ['ignore', 'pipe', 'inherit'],
		encoding: 'utf8'
	});
	if (result.error)
		await fail(`${what}: ${command} could not be started (${result.error.message})`);
	if (result.status !== 0) await fail(`${what}: ${command} exited with status ${result.status}`);
	return result.stdout;
}

/** A loopback port that is free now. */
function freePort() {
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

/**
 * Asks the operator listener for its health as the proxy would, until it says the database is up.
 *
 * @param {number} port
 * @param {string} secret
 */
async function healthy(port, secret) {
	const deadline = Date.now() + HEALTH_TIMEOUT_MS;
	while (Date.now() < deadline && !stopping) {
		const ok = await new Promise((resolveOk) => {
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
		await new Promise((wait) => setTimeout(wait, 200));
	}
	return false;
}

/**
 * psql's connection settings for the administrator's URL, as environment variables: a password
 * in it then never appears on a command line.
 *
 * @param {URL} admin
 */
function psqlEnvironment(admin) {
	/** @type {Record<string, string>} */
	const env = { PGHOST: admin.hostname, PGDATABASE: admin.pathname.slice(1) };
	if (admin.port) env.PGPORT = admin.port;
	if (admin.username) env.PGUSER = decodeURIComponent(admin.username);
	if (admin.password) env.PGPASSWORD = decodeURIComponent(admin.password);
	return env;
}

// 1. Settings.
const adminText = process.env.OWNRMM_TEST_DATABASE_URL ?? '';
if (adminText === '') {
	await fail(
		'OWNRMM_TEST_DATABASE_URL is not set: name a disposable database, such as postgres://localhost/ownrmm_test'
	);
}
/** @type {URL} */
let admin;
try {
	admin = new URL(adminText);
} catch {
	await fail('OWNRMM_TEST_DATABASE_URL is not a URL');
	process.exit(1);
}
const tls = process.env[TLS_VARIABLE] === '1' ? createDevelopmentCertificate() : null;
const origin = `${tls ? 'https' : 'http'}://${ORIGIN_HOST}:${PORT}`;

// Before any work: a port that is taken is found now, not after a database has been made.
await new Promise((free) => {
	const probe = createServer();
	probe.once('error', () => void fail(`${HOST}:${PORT} is already in use`));
	probe.listen(PORT, HOST, () => probe.close(() => free(undefined)));
});

if (STATE !== '') {
	mkdirSync(dirname(STATE), { recursive: true });
	rmSync(STATE, { force: true });
}

// 2. The programs, from this checkout.
say('building ownrmm-server and ownrmm-cli');
// They trust the development release key, which is public and signs the releases of the browser tests (PR-98).
// And the server opens terminals, which one that ships does not do yet (RT-45).
const features =
	'ownrmm-server/dev-release-key,ownrmm-server/dev-terminals,ownrmm-cli/dev-release-key';
await run(
	'cargo',
	['build', '--locked', '-p', 'ownrmm-server', '-p', 'ownrmm-cli', '--features', features],
	{ what: 'the build' }
);
const serverProgram = join(TARGET, 'debug', 'ownrmm-server');
const cliProgram = join(TARGET, 'debug', 'ownrmm-cli');

// 3. The database.
say('making a throwaway database');
const prepared = await run(join(ROOT, 'scripts', 'sqlx-prepare.sh'), ['--keep'], {
	what: 'the database'
});
const migrationUrl = /^export DATABASE_URL='([^']+)'$/m.exec(prepared)?.[1] ?? '';
const database = /\/([a-z][a-z0-9_]*)\?/.exec(migrationUrl)?.[1] ?? '';
if (migrationUrl === '' || database === '' || !database.includes('test')) {
	await fail('scripts/sqlx-prepare.sh --keep did not print the database it made');
}
undo.push(() => {
	say(`dropping ${database}`);
	const dropped = spawnSync(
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
		{ env: environment(psqlEnvironment(admin)), stdio: ['ignore', 'ignore', 'inherit'] }
	);
	if (dropped.status !== 0)
		say(`${database} and its three roles were not dropped: drop them by hand`);
});
const webUrl = migrationUrl.replace('_migration:', '_web:').replace(/\?.*$/, '');

// 4. The server's settings. Each secret is made here and is never printed.
const operatorPort = await freePort();
const agentPort = await freePort();
const operatorSecret = randomBytes(24).toString('hex');
const settings = {
	OWNRMM_DATABASE_URL: webUrl,
	OWNRMM_MIGRATION_DATABASE_URL: migrationUrl,
	OWNRMM_AGENT_LISTEN: `${HOST}:${agentPort}`,
	OWNRMM_OPERATOR_LISTEN: `${HOST}:${operatorPort}`,
	OWNRMM_AGENT_PROXY_SECRET: randomBytes(24).toString('hex'),
	OWNRMM_OPERATOR_PROXY_SECRET: operatorSecret,
	OWNRMM_OPERATOR_ORIGIN: origin,
	OWNRMM_AGENT_ORIGIN: 'agent.localhost',
	OWNRMM_SEALING_KEYS: `1:${randomBytes(32).toString('hex')}`
};

await run(serverProgram, ['migrate'], { env: settings, what: 'the migrations' });
const credentials = await run(cliProgram, ['bootstrap', OPERATOR.email, OPERATOR.name], {
	env: settings,
	what: 'the first operator'
});
const password = /^Password \(shown once\):\s+(\S+)$/m.exec(credentials)?.[1] ?? '';
const totpSecret = /^TOTP secret \(shown once\):\s+(\S+)$/m.exec(credentials)?.[1] ?? '';
if (password === '' || totpSecret === '') {
	await fail('ownrmm-cli bootstrap did not print a password and a TOTP secret');
}

// 5. The server. Its log has no secret and nothing a request sent (docs/security.md, section 8).
const log = STATE === '' ? null : openSync(`${STATE}.server.log`, 'w', 0o600);
const server = spawn(serverProgram, ['serve'], {
	cwd: ROOT,
	env: environment(settings),
	stdio: ['ignore', 'ignore', log ?? 'inherit']
});
undo.push(
	() =>
		new Promise((stopped) => {
			if (log !== null) closeSync(log);
			if (server.exitCode !== null || server.signalCode !== null) return stopped();
			const kill = setTimeout(() => server.kill('SIGKILL'), STOP_TIMEOUT_MS);
			server.once('exit', () => {
				clearTimeout(kill);
				stopped();
			});
			server.kill('SIGTERM');
		})
);
server.once('exit', (code, signal) => {
	if (!stopping) void fail(`ownrmm-server stopped by itself (${signal ?? `status ${code}`})`);
});
if (!(await healthy(operatorPort, operatorSecret))) {
	await fail('ownrmm-server did not report a healthy database in time');
}

// 6. The console's origin, in front of the operator listener.
if (STATE !== '') {
	undo.push(() => {
		for (const file of [STATE, `${STATE}.totp`]) rmSync(file, { force: true });
		rmSync(`${STATE}.lock`, { force: true, recursive: true });
	});
	rmSync(`${STATE}.totp`, { force: true });
	rmSync(`${STATE}.lock`, { force: true, recursive: true });
	writeFileSync(
		STATE,
		`${JSON.stringify({ origin, operatorPort, agentPort, operator: { ...OPERATOR, password, totpSecret } })}\n`,
		{ mode: 0o600, flag: 'wx' }
	);
}

let started;
try {
	started = await startLoopbackOrigin({
		build: join(WEB, 'build'),
		upstream: { host: HOST, port: operatorPort, secret: operatorSecret },
		tls,
		port: PORT
	});
} catch (error) {
	await fail(error instanceof Error ? error.message : String(error));
	process.exit(1);
}
undo.push(() => started.close());
for (const serverInstance of started.servers) {
	serverInstance.on('error', (error) => void fail(`the console origin: ${error.message}`));
}

say(`the console and its server are at ${started.origin}`);
if (tls) say('the certificate was made for this run and is trusted by nothing');
if (STATE === '') {
	// As bootstrap shows them: once, on standard output, to whoever started this.
	process.stdout.write(`\n${credentials}\n`);
	say('stop with Ctrl-C: the server stops and the database is dropped');
}
