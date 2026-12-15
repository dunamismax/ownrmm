/**
 * Forwards one request from the local console origin to the operator listener of ownrmm-server,
 * as the reverse proxy in front of a deployed server must (docs/security.md, section 9):
 *
 *   - it adds the proxy's mark and the address of the peer it accepted, and removes anything the
 *     client sent under either name first, so a browser can supply neither;
 *   - it passes `Origin`, `Cookie` and every other end-to-end header through as it arrived, and
 *     the response's `Set-Cookie` back as the server wrote it: the session cookie is never
 *     rewritten, so it is never weakened;
 *   - it speaks HTTP/1.1 and opens a connection for each request, so it never holds an idle one
 *     the server is about to close.
 *
 * A development and test tool. The headers are built by pure functions, which are unit-tested;
 * scripts/lib/console-origin.js decides which requests come here.
 */

import { request as httpRequest } from 'node:http';
import { isIP } from 'node:net';
import { SECURITY_HEADERS } from './security-headers.js';

export const PROXY_MARK = 'x-ownrmm-proxy';
export const CLIENT_ADDRESS = 'x-ownrmm-client-address';

/** Headers that belong to one connection and are never passed on (RFC 9110, section 7.6.1). */
const HOP_BY_HOP = new Set([
	'connection',
	'keep-alive',
	'proxy-authenticate',
	'proxy-authorization',
	'proxy-connection',
	'te',
	'trailer',
	'transfer-encoding',
	'upgrade'
]);

const UPSTREAM_TIMEOUT_MS = 30_000;

/**
 * The names a `Connection` header lists, which are hop-by-hop for this message too.
 *
 * @param {readonly string[]} rawHeaders Names and values in turn, as Node reports them.
 */
function namedByConnection(rawHeaders) {
	const named = new Set();
	for (let index = 0; index + 1 < rawHeaders.length; index += 2) {
		if (rawHeaders[index]?.toLowerCase() !== 'connection') continue;
		for (const token of (rawHeaders[index + 1] ?? '').split(',')) {
			const name = token.trim().toLowerCase();
			if (name !== '') named.add(name);
		}
	}
	return named;
}

/**
 * The headers of the request the server is sent.
 *
 * @param {readonly string[]} rawHeaders The client's, names and values in turn, in order, with
 *   every repeat: two `Origin` headers reach the server as two, for the server to refuse.
 * @param {{ secret: string, clientAddress: string }} proxy
 * @returns {string[]} Names and values in turn.
 */
export function upstreamRequestHeaders(rawHeaders, { secret, clientAddress }) {
	const named = namedByConnection(rawHeaders);
	const headers = [];
	let chunked = false;
	for (let index = 0; index + 1 < rawHeaders.length; index += 2) {
		const name = rawHeaders[index] ?? '';
		const lower = name.toLowerCase();
		if (lower === 'transfer-encoding') chunked = true;
		if (HOP_BY_HOP.has(lower) || named.has(lower)) continue;
		// Whatever the client sent under the proxy's two names is dropped, in any letter case.
		if (lower === PROXY_MARK || lower === CLIENT_ADDRESS) continue;
		headers.push(name, rawHeaders[index + 1] ?? '');
	}
	headers.push(PROXY_MARK, secret, CLIENT_ADDRESS, clientAddress, 'connection', 'close');
	// A body that arrived in chunks has no declared length, and leaves the same way.
	if (chunked) headers.push('transfer-encoding', 'chunked');
	return headers;
}

/**
 * The headers of an upgraded (WebSocket) request the server is sent: preserves `Upgrade`,
 * `Sec-WebSocket-*`, `Origin` (and any repeats), `Cookie` and all end-to-end headers, replaces the
 * proxy's two headers, and marks `Connection: Upgrade`.
 *
 * @param {readonly string[]} rawHeaders
 * @param {{ secret: string, clientAddress: string }} proxy
 * @returns {string[]} Names and values in turn.
 */
export function upstreamUpgradeHeaders(rawHeaders, { secret, clientAddress }) {
	const named = namedByConnection(rawHeaders);
	named.delete('upgrade');
	const headers = [];
	for (let index = 0; index + 1 < rawHeaders.length; index += 2) {
		const name = rawHeaders[index] ?? '';
		const lower = name.toLowerCase();
		if (lower !== 'upgrade' && (HOP_BY_HOP.has(lower) || named.has(lower))) continue;
		if (lower === PROXY_MARK || lower === CLIENT_ADDRESS) continue;
		headers.push(name, rawHeaders[index + 1] ?? '');
	}
	headers.push(PROXY_MARK, secret, CLIENT_ADDRESS, clientAddress, 'connection', 'Upgrade');
	return headers;
}

/**
 * The headers of the answer the browser is sent: the server's, without those of its connection.
 *
 * @param {readonly string[]} rawHeaders
 * @returns {string[]}
 */
export function downstreamResponseHeaders(rawHeaders) {
	const named = namedByConnection(rawHeaders);
	const headers = [];
	for (let index = 0; index + 1 < rawHeaders.length; index += 2) {
		const name = rawHeaders[index] ?? '';
		const lower = name.toLowerCase();
		if (HOP_BY_HOP.has(lower) || named.has(lower)) continue;
		headers.push(name, rawHeaders[index + 1] ?? '');
	}
	return headers;
}

/**
 * The peer's address as the server takes it: one IPv4 or IPv6 address with no port, brackets or
 * zone (PR-114). Null when the socket has none, which is a connection already gone.
 *
 * @param {string | undefined} remoteAddress
 */
export function clientAddressOf(remoteAddress) {
	const address = (remoteAddress ?? '').split('%')[0] ?? '';
	return isIP(address) === 0 ? null : address;
}

/**
 * An answer this origin builds itself, in the operator API's shape and with the console's headers.
 *
 * @param {import('node:http').ServerResponse} response
 * @param {number} status
 * @param {string} error
 * @param {string} message
 */
export function answer(response, status, error, message) {
	const body = Buffer.from(`${JSON.stringify({ error, message })}\n`, 'utf8');
	response.writeHead(status, {
		...SECURITY_HEADERS,
		'cache-control': 'no-store',
		'content-type': 'application/json; charset=utf-8',
		'content-length': body.byteLength
	});
	response.end(response.req.method === 'HEAD' ? undefined : body);
}

/**
 * @param {import('node:http').IncomingMessage} request
 * @param {import('node:http').ServerResponse} response
 * @param {{ host: string, port: number, secret: string }} upstream
 */
export function forward(request, response, upstream) {
	const clientAddress = clientAddressOf(request.socket.remoteAddress);
	if (clientAddress === null) {
		request.socket.destroy();
		return;
	}

	let answered = false;
	const outgoing = httpRequest({
		host: upstream.host,
		port: upstream.port,
		method: request.method,
		path: request.url,
		headers: upstreamRequestHeaders(request.rawHeaders, {
			secret: upstream.secret,
			clientAddress
		}),
		agent: false
	});
	outgoing.setTimeout(UPSTREAM_TIMEOUT_MS, () => outgoing.destroy(new Error('timeout')));

	outgoing.on('response', (incoming) => {
		answered = true;
		response.writeHead(
			incoming.statusCode ?? 502,
			incoming.statusMessage ?? '',
			downstreamResponseHeaders(incoming.rawHeaders)
		);
		incoming.pipe(response);
		incoming.on('error', () => response.destroy());
	});
	outgoing.on('error', () => {
		// After the server has answered, a failed write is the rest of a body it did not want.
		if (answered) return;
		answered = true;
		request.unpipe(outgoing);
		request.resume();
		if (!response.headersSent && !response.destroyed) {
			answer(response, 502, 'unavailable', 'No OwnRMM server answers behind this origin.');
		}
	});
	// A client that goes away takes its request to the server with it.
	response.on('close', () => {
		if (!response.writableFinished) outgoing.destroy();
	});
	request.pipe(outgoing);
}

/** @type {Record<number, string>} */
const STATUS_TEXT = {
	400: 'Bad Request',
	404: 'Not Found',
	502: 'Bad Gateway'
};

/**
 * Writes a plain HTTP/1.1 JSON error response directly to a raw socket during a refused upgrade.
 *
 * @param {import('node:stream').Duplex} socket
 * @param {number} status
 * @param {string} error
 * @param {string} message
 */
export function answerSocket(socket, status, error, message) {
	if (socket.destroyed) return;
	const body = Buffer.from(`${JSON.stringify({ error, message })}\n`, 'utf8');
	const lines = [
		`HTTP/1.1 ${status} ${STATUS_TEXT[status] ?? 'Error'}`,
		...Object.entries(SECURITY_HEADERS).map(([name, value]) => `${name}: ${value}`),
		'cache-control: no-store',
		'content-type: application/json; charset=utf-8',
		`content-length: ${body.byteLength}`,
		'connection: close'
	];
	socket.write(`${lines.join('\r\n')}\r\n\r\n`);
	socket.end(body);
}

/**
 * Formats a raw header list (`[name, value, ...]`) into HTTP/1.1 header lines.
 *
 * @param {readonly string[]} rawHeaders
 */
function formatHeaderLines(rawHeaders) {
	const lines = [];
	for (let index = 0; index + 1 < rawHeaders.length; index += 2) {
		lines.push(`${rawHeaders[index] ?? ''}: ${rawHeaders[index + 1] ?? ''}`);
	}
	return lines;
}

/**
 * Forwards a WebSocket upgrade request to the operator listener of ownrmm-server, replacing the
 * proxy's two headers while preserving `Origin`, `Cookie`, `Upgrade` and `Sec-WebSocket-*`.
 *
 * @param {import('node:http').IncomingMessage} request
 * @param {import('node:stream').Duplex} socket
 * @param {Buffer} head
 * @param {{ host: string, port: number, secret: string }} upstream
 */
export function forwardUpgrade(request, socket, head, upstream) {
	const clientAddress = clientAddressOf(request.socket.remoteAddress);
	if (clientAddress === null) {
		socket.destroy();
		return;
	}

	let settled = false;
	const outgoing = httpRequest({
		host: upstream.host,
		port: upstream.port,
		method: request.method,
		path: request.url,
		headers: upstreamUpgradeHeaders(request.rawHeaders, {
			secret: upstream.secret,
			clientAddress
		}),
		agent: false
	});
	outgoing.setTimeout(UPSTREAM_TIMEOUT_MS, () => outgoing.destroy(new Error('timeout')));

	outgoing.on('upgrade', (upstreamRes, upstreamSocket, upstreamHead) => {
		settled = true;
		outgoing.setTimeout(0);
		upstreamSocket.setTimeout(0);
		if (socket.destroyed) {
			upstreamSocket.destroy();
			return;
		}
		const status = upstreamRes.statusCode ?? 101;
		const reason = upstreamRes.statusMessage || 'Switching Protocols';
		const responseHead = [
			`HTTP/1.1 ${status} ${reason}`,
			...formatHeaderLines(upstreamRes.rawHeaders)
		].join('\r\n');
		socket.write(`${responseHead}\r\n\r\n`);
		if (upstreamHead.length > 0) socket.write(upstreamHead);
		if (head.length > 0) upstreamSocket.write(head);

		socket.pipe(upstreamSocket);
		upstreamSocket.pipe(socket);

		const tearDown = () => {
			if (!socket.destroyed) socket.destroy();
			if (!upstreamSocket.destroyed) upstreamSocket.destroy();
		};
		socket.on('error', tearDown);
		upstreamSocket.on('error', tearDown);
		socket.on('close', () => {
			if (!upstreamSocket.destroyed) upstreamSocket.destroy();
		});
		upstreamSocket.on('close', () => {
			if (!socket.destroyed) socket.end();
		});
	});

	outgoing.on('response', (upstreamRes) => {
		settled = true;
		outgoing.setTimeout(0);
		if (socket.destroyed) {
			upstreamRes.resume();
			return;
		}
		const status = upstreamRes.statusCode ?? 502;
		const reason = upstreamRes.statusMessage ?? '';
		const filtered = downstreamResponseHeaders(upstreamRes.rawHeaders);
		const lines = [
			`HTTP/1.1 ${status} ${reason}`,
			...formatHeaderLines(filtered),
			'connection: close'
		];
		socket.write(`${lines.join('\r\n')}\r\n\r\n`);
		upstreamRes.pipe(socket);
		upstreamRes.on('error', () => {
			if (!socket.destroyed) socket.destroy();
		});
	});

	outgoing.on('error', () => {
		if (settled) return;
		settled = true;
		answerSocket(socket, 502, 'unavailable', 'No OwnRMM server answers behind this origin.');
	});

	socket.on('error', () => {
		if (!settled) outgoing.destroy();
	});
	socket.on('close', () => {
		if (!settled) outgoing.destroy();
	});

	outgoing.end();
}
