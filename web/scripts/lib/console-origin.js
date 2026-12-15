/**
 * The local console origin: one loopback address that serves the built console's files with its
 * security headers and, when it is given a server, forwards the operator API to it. The browser
 * tests and `pnpm preview` run it (scripts/serve-build.js), alone or in front of a real
 * ownrmm-server (scripts/serve-stack.js).
 *
 * It stands where Caddy stands in production and does what docs/security.md, section 9, asks of
 * the operator hostname: `/api/*` and `/healthz` go to the operator listener with the proxy's two
 * headers, and everything else is a file. It is a development and test tool, never a deployment.
 *
 * A page route with no file is answered from 200.html, as the adapter's fallback expects.
 */

import { existsSync, readFileSync, statSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { isIP } from 'node:net';
import { extname, join, resolve, sep } from 'node:path';
import { answer, answerSocket, forward, forwardUpgrade } from './forward.js';
import { SECURITY_HEADERS } from './security-headers.js';

export const HOST = '127.0.0.1';
export const ORIGIN_HOST = 'localhost';

export const UPSTREAM_VARIABLE = 'OWNRMM_OPERATOR_UPSTREAM';
export const SECRET_VARIABLE = 'OWNRMM_OPERATOR_PROXY_SECRET';
export const TLS_VARIABLE = 'OWNRMM_CONSOLE_TLS';

/** @type {Record<string, string>} */
const MIME = {
	'.html': 'text/html; charset=utf-8',
	'.js': 'text/javascript; charset=utf-8',
	'.css': 'text/css; charset=utf-8',
	'.json': 'application/json; charset=utf-8',
	'.svg': 'image/svg+xml',
	'.txt': 'text/plain; charset=utf-8',
	'.png': 'image/png',
	'.ico': 'image/x-icon',
	'.woff2': 'font/woff2'
};

/** @param {string} path */
function isFile(path) {
	return existsSync(path) && statSync(path).isFile();
}

/**
 * Whether a request belongs to the server: `/healthz` and everything under `/api/`, exactly as
 * they are written. Anything else, a path that only resembles one included, is a file's.
 *
 * @param {string} requestUrl The request target, as it arrived.
 */
export function isForwarded(requestUrl) {
	const path = requestUrl.split('?', 1)[0] ?? '';
	return path === '/healthz' || path.startsWith('/api/');
}

/**
 * Whether a WebSocket upgrade target belongs to the operator API (`/api/*`).
 *
 * @param {string} requestUrl The request target, as it arrived.
 */
export function isApiPath(requestUrl) {
	const path = requestUrl.split('?', 1)[0] ?? '';
	return path.startsWith('/api/');
}

/**
 * @param {string} build
 * @param {string} requestUrl
 * @returns {string | null} The file to send, or null for a request that is refused.
 */
function resolveFile(build, requestUrl) {
	let pathname;
	try {
		pathname = decodeURIComponent(new URL(requestUrl, `http://${HOST}`).pathname);
	} catch {
		return null;
	}
	const candidate = resolve(build, `.${pathname}`);
	if (candidate !== build && !candidate.startsWith(build + sep)) return null;
	for (const path of [candidate, `${candidate}.html`, join(candidate, 'index.html')]) {
		if (isFile(path)) return path;
	}
	// A missing asset is a 404; only a page route falls back to the app shell.
	if (extname(candidate) !== '') return null;
	const fallback = join(build, '200.html');
	return isFile(fallback) ? fallback : null;
}

/**
 * @param {string} build
 * @param {import('node:http').IncomingMessage} request
 * @param {import('node:http').ServerResponse} response
 */
function serveFile(build, request, response) {
	const method = request.method ?? 'GET';
	if (method !== 'GET' && method !== 'HEAD') {
		response.writeHead(405, { ...SECURITY_HEADERS, allow: 'GET, HEAD' });
		response.end();
		return;
	}
	const file = resolveFile(build, request.url ?? '/');
	if (file === null) {
		response.writeHead(404, { ...SECURITY_HEADERS, 'content-type': 'text/plain; charset=utf-8' });
		response.end(method === 'HEAD' ? undefined : 'Not found\n');
		return;
	}
	const body = readFileSync(file);
	const immutable = file.includes(`${sep}_app${sep}immutable${sep}`);
	response.writeHead(200, {
		...SECURITY_HEADERS,
		'content-type': MIME[extname(file)] ?? 'application/octet-stream',
		'content-length': body.byteLength,
		'cache-control': immutable ? 'public, max-age=31536000, immutable' : 'no-cache'
	});
	response.end(method === 'HEAD' ? undefined : body);
}

/**
 * @typedef {{ host: string, port: number, secret: string }} Upstream
 * @typedef {{ cert: string, key: string }} Tls
 */

/**
 * @param {{ build: string, upstream?: Upstream | null, tls?: Tls | null }} options
 * @returns {import('node:http').Server} Not yet listening. Listen on {@link HOST} only.
 */
export function createConsoleOrigin({ build, upstream = null, tls = null }) {
	const root = resolve(build);
	if (!isFile(join(root, 'index.html'))) {
		throw new Error('No build/index.html: run `pnpm build` first.');
	}

	/**
	 * @param {import('node:http').IncomingMessage} request
	 * @param {import('node:http').ServerResponse} response
	 */
	const handle = (request, response) => {
		const url = request.url ?? '';
		// Only the origin form, `/path?query`. A proxy is never asked for another host here.
		if (!url.startsWith('/')) {
			answer(response, 400, 'bad_request', 'The request target must be a path.');
			return;
		}
		if (!isForwarded(url)) {
			serveFile(root, request, response);
			return;
		}
		if (request.headers.upgrade !== undefined) {
			// Turning an upgrade without `Connection: Upgrade` into a plain request would change
			// what was asked; real WebSocket upgrades arrive on the server's `upgrade` event below.
			answer(response, 400, 'bad_request', 'An upgrade request must include Connection: Upgrade.');
			return;
		}
		if (upstream === null) {
			answer(response, 502, 'unavailable', 'No OwnRMM server is configured behind this origin.');
			return;
		}
		forward(request, response, upstream);
	};

	const server = tls === null ? createHttpServer(handle) : createHttpsServer(tls, handle);
	/** @type {Set<import('node:stream').Duplex>} */
	const upgradedSockets = new Set();
	const closeAllConnections = server.closeAllConnections.bind(server);
	server.closeAllConnections = () => {
		for (const socket of upgradedSockets) {
			socket.destroy();
		}
		upgradedSockets.clear();
		closeAllConnections();
	};
	server.on('upgrade', (request, socket, head) => {
		upgradedSockets.add(socket);
		socket.once('close', () => upgradedSockets.delete(socket));
		const url = request.url ?? '';
		if (!url.startsWith('/')) {
			answerSocket(socket, 400, 'bad_request', 'The request target must be a path.');
			return;
		}
		if (!isApiPath(url)) {
			answerSocket(socket, 404, 'not_found', 'This path does not accept WebSocket upgrades.');
			return;
		}
		if (upstream === null) {
			answerSocket(
				socket,
				502,
				'unavailable',
				'No OwnRMM server is configured behind this origin.'
			);
			return;
		}
		forwardUpgrade(request, socket, head, upstream);
	});
	return server;
}

/**
 * Reads where the operator listener is and its mark from the environment. The two go together:
 * neither is set, and the origin serves files alone; or both are.
 *
 * @param {Record<string, string | undefined>} env
 * @returns {Upstream | null}
 * @throws {Error} Naming the variable that is wrong, and never its value.
 */
export function readUpstream(env) {
	const address = env[UPSTREAM_VARIABLE] ?? '';
	const secret = env[SECRET_VARIABLE] ?? '';
	if (address === '') return null;
	if (secret === '') throw new Error(`${SECRET_VARIABLE} must be set when ${UPSTREAM_VARIABLE} is`);

	const separator = address.lastIndexOf(':');
	const host = address.slice(0, separator).replace(/^\[(.*)\]$/, '$1');
	const port = Number(address.slice(separator + 1));
	const loopback = (isIP(host) === 4 && host.startsWith('127.')) || host === '::1';
	if (separator < 1 || !loopback || !Number.isInteger(port) || port < 1 || port > 65535) {
		// The mark is a secret between this origin and a server on this machine. It goes nowhere else.
		throw new Error(
			`${UPSTREAM_VARIABLE} must be a loopback address and a port, such as 127.0.0.1:4432`
		);
	}
	return { host, port, secret };
}

/**
 * Listens on IPv4 loopback (`127.0.0.1`) and, where IPv6 loopback is available, also on `::1` on
 * the same port so `localhost` resolves without a connection refusal regardless of address order.
 *
 * @param {{ build: string, upstream?: Upstream | null, tls?: Tls | null, port?: number }} options
 * @returns {Promise<{ port: number, origin: string, servers: import('node:http').Server[], close: () => Promise<void> }>}
 */
export async function startLoopbackOrigin({ build, upstream = null, tls = null, port = 0 }) {
	const listenOnce = (
		/** @type {import('node:http').Server} */ server,
		/** @type {import('node:net').ListenOptions} */ opts
	) =>
		new Promise((resolvePort, reject) => {
			const onError = (/** @type {Error} */ error) => {
				server.off('listening', onListening);
				reject(error);
			};
			const onListening = () => {
				server.off('error', onError);
				const address = server.address();
				resolvePort(typeof address === 'object' && address ? address.port : (opts.port ?? 0));
			};
			server.once('error', onError);
			server.once('listening', onListening);
			server.listen(opts);
		});

	const closeServer = (/** @type {import('node:http').Server} */ server) =>
		new Promise((done) => {
			server.close(() => done(undefined));
			server.closeAllConnections();
		});

	const attempts = port === 0 ? 5 : 1;
	for (let attempt = 0; attempt < attempts; attempt += 1) {
		const ipv4 = createConsoleOrigin({ build, upstream, tls });
		const boundPort = await listenOnce(ipv4, { host: HOST, port });

		const ipv6 = createConsoleOrigin({ build, upstream, tls });
		try {
			await listenOnce(ipv6, { host: '::1', port: boundPort, ipv6Only: true });
			const servers = [ipv4, ipv6];
			return {
				port: boundPort,
				origin: `${tls ? 'https' : 'http'}://${ORIGIN_HOST}:${boundPort}`,
				servers,
				async close() {
					await Promise.all(servers.map(closeServer));
				}
			};
		} catch (error) {
			const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : '';
			// Retry another ephemeral port if ::1 was taken by another process; if IPv6 loopback is
			// unavailable on this host, continue on IPv4 alone.
			if (port === 0 && code === 'EADDRINUSE' && attempt + 1 < attempts) {
				await closeServer(ipv4);
				continue;
			}
			const servers = [ipv4];
			return {
				port: boundPort,
				origin: `${tls ? 'https' : 'http'}://${ORIGIN_HOST}:${boundPort}`,
				servers,
				async close() {
					await Promise.all(servers.map(closeServer));
				}
			};
		}
	}
	throw new Error('Could not bind a free loopback port');
}
