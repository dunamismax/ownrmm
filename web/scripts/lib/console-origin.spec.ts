import { createHash } from 'node:crypto';
import { createServer, request as httpRequest, type IncomingMessage, type Server } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { connect, type AddressInfo } from 'node:net';
import { connect as tlsConnect } from 'node:tls';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
	createConsoleOrigin,
	HOST,
	isApiPath,
	isForwarded,
	readUpstream,
	SECRET_VARIABLE,
	UPSTREAM_VARIABLE
} from './console-origin.js';
import { createDevelopmentCertificate } from './dev-certificate.js';
import {
	CLIENT_ADDRESS,
	clientAddressOf,
	downstreamResponseHeaders,
	PROXY_MARK,
	upstreamRequestHeaders,
	upstreamUpgradeHeaders
} from './forward.js';
import { SECURITY_HEADERS } from './security-headers.js';

// A stand-in for the build: this directory's own fixtures are enough to serve a file from.
const BUILD = fileURLToPath(new URL('./fixtures/build', import.meta.url));
// A mark for these tests alone, made up here; no server has ever been started with it.
const SECRET = 'test-mark-'.repeat(4);

type Seen = { method: string; url: string; rawHeaders: string[]; body: string };

/** What the server behind the origin received, and a fixed answer to it. */
function fakeUpstream() {
	const seen: Seen[] = [];
	const server = createServer((request, response) => {
		const chunks: Buffer[] = [];
		request.on('data', (chunk: Buffer) => chunks.push(chunk));
		request.on('end', () => {
			seen.push({
				method: request.method ?? '',
				url: request.url ?? '',
				rawHeaders: request.rawHeaders,
				body: Buffer.concat(chunks).toString('utf8')
			});
			response.writeHead(request.url === '/api/v1/teapot' ? 418 : 200, [
				'Content-Type',
				'application/json',
				'Set-Cookie',
				'__Host-ownrmm_session=one; Path=/; Max-Age=43200; Secure; HttpOnly; SameSite=Lax',
				'Set-Cookie',
				'__Host-other=two; Path=/; Secure',
				'Cache-Control',
				'no-store',
				'Connection',
				'close, x-internal',
				'X-Internal',
				'for this connection only',
				'Keep-Alive',
				'timeout=5'
			]);
			response.end('{"status":"ok"}');
		});
	});
	return { seen, server };
}

function listen(server: Server): Promise<number> {
	return new Promise((resolve) => {
		server.listen(0, HOST, () => resolve((server.address() as AddressInfo).port));
	});
}

function close(server: Server): Promise<void> {
	return new Promise((resolve) => {
		server.close(() => resolve());
		server.closeAllConnections();
	});
}

type Reply = {
	status: number;
	rawHeaders: string[];
	headers: IncomingMessage['headers'];
	body: string;
};

/** One request written out by hand, so that every byte of its head is the test's own. */
function raw(port: number, head: string[], body = ''): Promise<Reply> {
	return new Promise((resolve, reject) => {
		const socket = connect(port, HOST);
		const chunks: Buffer[] = [];
		socket.on('data', (chunk: Buffer) => chunks.push(chunk));
		socket.on('error', reject);
		socket.on('close', () => {
			const text = Buffer.concat(chunks).toString('utf8');
			const [headText = '', ...rest] = text.split('\r\n\r\n');
			const [statusLine = '', ...lines] = headText.split('\r\n');
			const rawHeaders = lines.flatMap((line) => {
				const colon = line.indexOf(':');
				return [line.slice(0, colon), line.slice(colon + 1).trim()];
			});
			const headers: Record<string, string> = {};
			for (let index = 0; index < rawHeaders.length; index += 2) {
				headers[(rawHeaders[index] ?? '').toLowerCase()] = rawHeaders[index + 1] ?? '';
			}
			const payload = rest.join('\r\n\r\n');
			resolve({
				status: Number(statusLine.split(' ')[1]),
				rawHeaders,
				headers,
				body: headers['transfer-encoding'] === 'chunked' ? unchunk(payload) : payload
			});
		});
		// Written and left open: the answer ends the connection (`Connection: close`). A client
		// that closes its side first is one that went away, and takes its request with it.
		socket.write(`${[...head, 'Connection: close'].join('\r\n')}\r\n\r\n${body}`);
	});
}

/** The body of a chunked answer (RFC 9112, section 7.1), for answers small enough to be text. */
function unchunk(payload: string): string {
	let rest = payload;
	let body = '';
	for (;;) {
		const end = rest.indexOf('\r\n');
		const size = parseInt(rest.slice(0, end), 16);
		if (end < 0 || !(size > 0)) return body;
		body += rest.slice(end + 2, end + 2 + size);
		rest = rest.slice(end + 2 + size + 2);
	}
}

function values(rawHeaders: string[], name: string): string[] {
	const found = [];
	for (let index = 0; index < rawHeaders.length; index += 2) {
		if (rawHeaders[index]?.toLowerCase() === name) found.push(rawHeaders[index + 1] ?? '');
	}
	return found;
}

describe('which requests go to the server', () => {
	it('is /healthz and everything under /api/, as written, and nothing that resembles them', () => {
		for (const forwarded of [
			'/healthz',
			'/healthz?now',
			'/api/',
			'/api/v1/session',
			'/api/v1/audit?after=3'
		]) {
			expect(isForwarded(forwarded), forwarded).toBe(true);
		}
		for (const file of [
			'/',
			'/api',
			'/apiary',
			'/healthz/',
			'/healthzz',
			'/API/v1/session',
			'/style',
			'//api/v1',
			'/x/api/v1',
			'/%61pi/v1/session',
			'/v1/agent/enroll'
		]) {
			expect(isForwarded(file), file).toBe(false);
		}
	});
});

describe('the headers the server is sent', () => {
	const proxy = { secret: SECRET, clientAddress: '127.0.0.1' };

	it('carry the proxy’s mark and the peer’s address once each, whatever the client sent', () => {
		const sent = upstreamRequestHeaders(
			[
				'Host',
				'127.0.0.1:4197',
				'x-ownrmm-proxy',
				'a-mark-the-browser-made-up-0123456789',
				'X-OwnRMM-Proxy',
				'another',
				'X-OWNRMM-CLIENT-ADDRESS',
				'203.0.113.9',
				'x-ownrmm-client-address',
				'not an address',
				'Cookie',
				'__Host-ownrmm_session=abc'
			],
			proxy
		);
		expect(values(sent, PROXY_MARK)).toEqual([SECRET]);
		expect(values(sent, CLIENT_ADDRESS)).toEqual(['127.0.0.1']);
		expect(values(sent, 'cookie')).toEqual(['__Host-ownrmm_session=abc']);
		expect(values(sent, 'host')).toEqual(['127.0.0.1:4197']);
	});

	it('pass Origin and every repeat through as they arrived, for the server to judge', () => {
		const sent = upstreamRequestHeaders(
			['Origin', 'https://127.0.0.1:4197', 'Origin', 'https://elsewhere.example', 'Accept', '*/*'],
			proxy
		);
		expect(values(sent, 'origin')).toEqual(['https://127.0.0.1:4197', 'https://elsewhere.example']);
		expect(sent.slice(0, 6)).toEqual([
			'Origin',
			'https://127.0.0.1:4197',
			'Origin',
			'https://elsewhere.example',
			'Accept',
			'*/*'
		]);
	});

	it('leave out the headers of the client’s own connection, and those it names', () => {
		const sent = upstreamRequestHeaders(
			[
				'Connection',
				'keep-alive, X-Drop-Me',
				'Keep-Alive',
				'timeout=5',
				'X-Drop-Me',
				'yes',
				'Upgrade',
				'websocket',
				'TE',
				'trailers',
				'Proxy-Authorization',
				'Basic eDp5',
				'Content-Length',
				'2'
			],
			proxy
		);
		expect(sent).toEqual([
			'Content-Length',
			'2',
			PROXY_MARK,
			SECRET,
			CLIENT_ADDRESS,
			'127.0.0.1',
			'connection',
			'close'
		]);
	});

	it('cannot be made to drop the mark by naming it in Connection', () => {
		const sent = upstreamRequestHeaders(
			['Connection', 'x-ownrmm-proxy, x-ownrmm-client-address'],
			proxy
		);
		expect(values(sent, PROXY_MARK)).toEqual([SECRET]);
		expect(values(sent, CLIENT_ADDRESS)).toEqual(['127.0.0.1']);
	});

	it('send a body that arrived in chunks on in chunks', () => {
		const sent = upstreamRequestHeaders(['Transfer-Encoding', 'chunked'], proxy);
		expect(values(sent, 'transfer-encoding')).toEqual(['chunked']);
	});

	it('preserves Upgrade, Origin, Cookie and Sec-WebSocket-* on upgrade requests while replacing proxy headers', () => {
		const sent = upstreamUpgradeHeaders(
			[
				'Host',
				'localhost:4197',
				'Connection',
				'keep-alive, Upgrade, X-Drop-Me',
				'Upgrade',
				'websocket',
				'X-Drop-Me',
				'gone',
				'Origin',
				'https://localhost:4197',
				'Cookie',
				'__Host-ownrmm_session=live-token',
				'Sec-WebSocket-Key',
				'dGhlIHNhbXBsZSBub25jZQ==',
				'Sec-WebSocket-Version',
				'13',
				'Sec-WebSocket-Protocol',
				'ownrmm.operator.v1',
				'X-OwnRMM-Proxy',
				'forged-mark',
				'X-OwnRMM-Client-Address',
				'198.51.100.7'
			],
			proxy
		);
		expect(values(sent, PROXY_MARK)).toEqual([SECRET]);
		expect(values(sent, CLIENT_ADDRESS)).toEqual(['127.0.0.1']);
		expect(values(sent, 'connection')).toEqual(['Upgrade']);
		expect(values(sent, 'upgrade')).toEqual(['websocket']);
		expect(values(sent, 'origin')).toEqual(['https://localhost:4197']);
		expect(values(sent, 'cookie')).toEqual(['__Host-ownrmm_session=live-token']);
		expect(values(sent, 'sec-websocket-protocol')).toEqual(['ownrmm.operator.v1']);
		expect(values(sent, 'x-drop-me')).toEqual([]);
		expect(isApiPath('/api/v1/tenants/t/jobs/j/output/stream?from_offset=0')).toBe(true);
		expect(isApiPath('/healthz')).toBe(false);
		expect(isApiPath('/')).toBe(false);
	});

	it('take the peer’s address as one address, with no zone, or not at all', () => {
		expect(clientAddressOf('127.0.0.1')).toBe('127.0.0.1');
		expect(clientAddressOf('::1')).toBe('::1');
		expect(clientAddressOf('::ffff:127.0.0.1')).toBe('::ffff:127.0.0.1');
		expect(clientAddressOf('fe80::1%lo0')).toBe('fe80::1');
		expect(clientAddressOf(undefined)).toBeNull();
		expect(clientAddressOf('localhost')).toBeNull();
	});
});

describe('the headers the browser is sent', () => {
	it('are the server’s, with each Set-Cookie exactly as it was written', () => {
		const cookie =
			'__Host-ownrmm_session=one; Path=/; Max-Age=43200; Secure; HttpOnly; SameSite=Lax';
		const sent = downstreamResponseHeaders([
			'Set-Cookie',
			cookie,
			'Set-Cookie',
			'__Host-other=two; Path=/; Secure',
			'Connection',
			'close',
			'Transfer-Encoding',
			'chunked',
			'Date',
			'Sun, 13 Dec 2026 09:00:00 GMT'
		]);
		expect(sent).toEqual([
			'Set-Cookie',
			cookie,
			'Set-Cookie',
			'__Host-other=two; Path=/; Secure',
			'Date',
			'Sun, 13 Dec 2026 09:00:00 GMT'
		]);
	});
});

describe('where the server is', () => {
	it('is nowhere unless it is named, and then needs its mark', () => {
		expect(readUpstream({})).toBeNull();
		expect(readUpstream({ [SECRET_VARIABLE]: SECRET })).toBeNull();
		expect(
			readUpstream({ [UPSTREAM_VARIABLE]: '127.0.0.1:4432', [SECRET_VARIABLE]: SECRET })
		).toEqual({ host: '127.0.0.1', port: 4432, secret: SECRET });
		expect(readUpstream({ [UPSTREAM_VARIABLE]: '[::1]:4432', [SECRET_VARIABLE]: SECRET })).toEqual({
			host: '::1',
			port: 4432,
			secret: SECRET
		});
		expect(() => readUpstream({ [UPSTREAM_VARIABLE]: '127.0.0.1:4432' })).toThrow(SECRET_VARIABLE);
	});

	it('is only ever this machine: the mark is sent to no other host', () => {
		for (const refused of [
			'192.0.2.7:4432',
			'rmm.example.com:443',
			'localhost:4432',
			'0.0.0.0:4432',
			'127.0.0.1',
			'127.0.0.1:0',
			'127.0.0.1:70000',
			':4432',
			'http://127.0.0.1:4432'
		]) {
			const attempt = () =>
				readUpstream({ [UPSTREAM_VARIABLE]: refused, [SECRET_VARIABLE]: SECRET });
			expect(attempt, refused).toThrow(UPSTREAM_VARIABLE);
			// The error names the variable and never the mark.
			expect(attempt).not.toThrow(SECRET);
		}
	});
});

describe('the console origin, on real sockets', () => {
	const upstream = fakeUpstream();
	let origin: Server;
	let port = 0;

	beforeAll(async () => {
		const upstreamPort = await listen(upstream.server);
		origin = createConsoleOrigin({
			build: BUILD,
			upstream: { host: HOST, port: upstreamPort, secret: SECRET }
		});
		port = await listen(origin);
	});

	afterAll(async () => {
		await close(origin);
		await close(upstream.server);
	});

	it('forwards a request with the two headers replaced, and answers with the server’s own', async () => {
		upstream.seen.length = 0;
		const reply = await raw(
			port,
			[
				'POST /api/v1/session?x=1 HTTP/1.1',
				`Host: ${HOST}:${port}`,
				'Origin: https://127.0.0.1:4197',
				'X-Ownrmm-Proxy: a-mark-the-browser-made-up-0123456789',
				'X-Ownrmm-Client-Address: 203.0.113.9',
				'Cookie: __Host-ownrmm_session=abc',
				'Content-Type: application/json',
				'Content-Length: 13'
			],
			'{"email":"x"}'
		);
		expect(reply.status).toBe(200);
		expect(reply.body).toBe('{"status":"ok"}');
		expect(values(reply.rawHeaders, 'set-cookie')).toEqual([
			'__Host-ownrmm_session=one; Path=/; Max-Age=43200; Secure; HttpOnly; SameSite=Lax',
			'__Host-other=two; Path=/; Secure'
		]);
		expect(reply.headers['cache-control']).toBe('no-store');
		// What belonged to the server's connection stayed there.
		expect(values(reply.rawHeaders, 'x-internal')).toEqual([]);

		expect(upstream.seen).toHaveLength(1);
		const seen = upstream.seen[0] as Seen;
		expect([seen.method, seen.url, seen.body]).toEqual([
			'POST',
			'/api/v1/session?x=1',
			'{"email":"x"}'
		]);
		expect(values(seen.rawHeaders, PROXY_MARK)).toEqual([SECRET]);
		expect(values(seen.rawHeaders, CLIENT_ADDRESS)).toEqual(['127.0.0.1']);
		expect(values(seen.rawHeaders, 'origin')).toEqual(['https://127.0.0.1:4197']);
		expect(values(seen.rawHeaders, 'cookie')).toEqual(['__Host-ownrmm_session=abc']);
	});

	it('passes the server’s status through, and a body sent in chunks', async () => {
		upstream.seen.length = 0;
		const reply = await raw(
			port,
			['PUT /api/v1/teapot HTTP/1.1', `Host: ${HOST}:${port}`, 'Transfer-Encoding: chunked'],
			'5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n'
		);
		expect(reply.status).toBe(418);
		expect(upstream.seen[0]?.body).toBe('hello world');
	});

	it('forwards /healthz and serves everything else itself, with the console’s headers', async () => {
		upstream.seen.length = 0;
		expect((await raw(port, ['GET /healthz HTTP/1.1', `Host: ${HOST}`])).status).toBe(200);
		expect(upstream.seen.map((seen) => seen.url)).toEqual(['/healthz']);

		for (const path of ['/', '/api', '/healthz/', '/a-route-only-the-browser-knows']) {
			const reply = await raw(port, [`GET ${path} HTTP/1.1`, `Host: ${HOST}`]);
			expect(reply.status, path).toBe(200);
			expect(reply.body, path).toContain('a stand-in for the built console');
			for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
				expect(reply.headers[name], `${path}: ${name}`).toBe(value);
			}
		}
		// Nothing but the two forwarded requests reached the server.
		expect(upstream.seen).toHaveLength(1);
	});

	it('serves no file from outside the build, and changes nothing by any other method', async () => {
		for (const path of [
			'/../forward.js',
			'/..%2f..%2fforward.js',
			'/%2e%2e/%2e%2e/security-headers.js',
			'/missing.js'
		]) {
			const reply = await raw(port, [`GET ${path} HTTP/1.1`, `Host: ${HOST}`]);
			expect(reply.status, path).toBe(404);
			expect(reply.body, path).not.toContain('export');
		}
		const post = await raw(port, ['POST / HTTP/1.1', `Host: ${HOST}`, 'Content-Length: 0']);
		expect(post.status).toBe(405);
		expect(post.headers.allow).toBe('GET, HEAD');
	});

	it('refuses a malformed upgrade without Connection: Upgrade and a request for another host, and tells the server nothing', async () => {
		upstream.seen.length = 0;
		const upgrade = await raw(port, [
			'GET /api/v1/live HTTP/1.1',
			`Host: ${HOST}`,
			'Upgrade: websocket'
		]);
		expect(upgrade.status).toBe(400);
		expect(JSON.parse(upgrade.body)).toMatchObject({ error: 'bad_request' });
		expect(upgrade.headers['content-security-policy']).toBe(
			SECURITY_HEADERS['content-security-policy']
		);

		const absolute = await raw(port, [
			'GET http://rmm.example.com/api/v1/session HTTP/1.1',
			`Host: ${HOST}`
		]);
		expect(absolute.status).toBe(400);
		expect(JSON.parse(absolute.body)).toMatchObject({ error: 'bad_request' });
		expect(upstream.seen).toEqual([]);
	});

	it('forwards /api/* WebSocket upgrades with proxy headers replaced and Origin/Cookie/subprotocol preserved', async () => {
		const seenUpgrades: Array<{ url: string; rawHeaders: string[] }> = [];
		const wsUpstream = createServer((_req, res) => {
			res.writeHead(404);
			res.end();
		});
		wsUpstream.on('upgrade', (req, socket) => {
			seenUpgrades.push({ url: req.url ?? '', rawHeaders: req.rawHeaders });
			if ((req.url ?? '').includes('deny')) {
				const body = JSON.stringify({ error: 'permission_denied', message: 'Denied.' });
				socket.write(
					`HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`
				);
				socket.end();
				return;
			}
			const key = req.headers['sec-websocket-key'] ?? '';
			const accept = createHash('sha1')
				.update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
				.digest('base64');
			socket.write(
				[
					'HTTP/1.1 101 Switching Protocols',
					'Upgrade: websocket',
					'Connection: Upgrade',
					`Sec-WebSocket-Accept: ${accept}`,
					'Sec-WebSocket-Protocol: ownrmm.operator.v1',
					'',
					''
				].join('\r\n')
			);
			// Echo back whatever raw bytes the client writes after upgrade.
			socket.on('data', (chunk) => {
				socket.write(Buffer.concat([Buffer.from('echo:'), chunk]));
				socket.end();
			});
			socket.on('end', () => socket.end());
			socket.on('error', () => socket.destroy());
		});

		const wsUpstreamPort = await listen(wsUpstream);
		const tls = createDevelopmentCertificate();
		const wsOrigin = createConsoleOrigin({
			build: BUILD,
			upstream: { host: HOST, port: wsUpstreamPort, secret: SECRET },
			tls
		});
		const wsOriginPort = await listen(wsOrigin);
		try {
			// 1. Successful 101 upgrade over TLS + bidirectional payload relay.
			const echoed = await new Promise<{ statusLine: string; headers: string; body: string }>(
				(resolve, reject) => {
					const sock = tlsConnect({ host: HOST, port: wsOriginPort, ca: tls.cert });
					let buf = '';
					let sentPayload = false;
					sock.on('error', reject);
					sock.on('data', (chunk) => {
						buf += chunk.toString('utf8');
						const sep = buf.indexOf('\r\n\r\n');
						if (sep >= 0 && !sentPayload) {
							sentPayload = true;
							sock.write('ping-frame');
						}
					});
					sock.on('end', () => {
						const sep = buf.indexOf('\r\n\r\n');
						const head = buf.slice(0, sep);
						const body = buf.slice(sep + 4);
						resolve({
							statusLine: head.split('\r\n')[0] ?? '',
							headers: head,
							body
						});
					});
					sock.write(
						[
							'GET /api/v1/tenants/t1/jobs/j1/output/stream?from_offset=0 HTTP/1.1',
							`Host: localhost:${wsOriginPort}`,
							'Connection: Upgrade',
							'Upgrade: websocket',
							'Sec-WebSocket-Version: 13',
							'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==',
							'Sec-WebSocket-Protocol: ownrmm.operator.v1',
							`Origin: https://localhost:${wsOriginPort}`,
							'Cookie: __Host-ownrmm_session=secret-cookie',
							'X-OwnRMM-Proxy: forged',
							'X-OwnRMM-Client-Address: 203.0.113.55',
							'',
							''
						].join('\r\n')
					);
				}
			);
			expect(echoed.statusLine).toBe('HTTP/1.1 101 Switching Protocols');
			expect(echoed.headers).toContain('Sec-WebSocket-Protocol: ownrmm.operator.v1');
			expect(echoed.body).toBe('echo:ping-frame');

			expect(seenUpgrades).toHaveLength(1);
			const forwarded = seenUpgrades[0]!;
			expect(forwarded.url).toBe('/api/v1/tenants/t1/jobs/j1/output/stream?from_offset=0');
			expect(values(forwarded.rawHeaders, PROXY_MARK)).toEqual([SECRET]);
			expect(values(forwarded.rawHeaders, CLIENT_ADDRESS)).toEqual(['127.0.0.1']);
			expect(values(forwarded.rawHeaders, 'origin')).toEqual([`https://localhost:${wsOriginPort}`]);
			expect(values(forwarded.rawHeaders, 'cookie')).toEqual([
				'__Host-ownrmm_session=secret-cookie'
			]);
			expect(values(forwarded.rawHeaders, 'sec-websocket-protocol')).toEqual([
				'ownrmm.operator.v1'
			]);

			// 2. Non-101 upstream HTTP refusal (403) passes back cleanly to client.
			const refused = await new Promise<string>((resolve, reject) => {
				const sock = tlsConnect({ host: HOST, port: wsOriginPort, ca: tls.cert });
				let buf = '';
				sock.on('error', reject);
				sock.on('data', (chunk) => (buf += chunk.toString('utf8')));
				sock.on('end', () => resolve(buf));
				sock.write(
					[
						'GET /api/v1/tenants/t1/jobs/deny/output/stream HTTP/1.1',
						`Host: localhost:${wsOriginPort}`,
						'Connection: Upgrade',
						'Upgrade: websocket',
						'Sec-WebSocket-Version: 13',
						'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==',
						'',
						''
					].join('\r\n')
				);
			});
			expect(refused).toContain('HTTP/1.1 403 Forbidden');
			expect(refused).toContain('"permission_denied"');

			// 3. Upgrade on a non-/api/ path is refused 404 without hitting upstream.
			const nonApi = await new Promise<string>((resolve, reject) => {
				const sock = tlsConnect({ host: HOST, port: wsOriginPort, ca: tls.cert });
				let buf = '';
				sock.on('error', reject);
				sock.on('data', (chunk) => (buf += chunk.toString('utf8')));
				sock.on('end', () => resolve(buf));
				sock.write(
					[
						'GET /healthz HTTP/1.1',
						`Host: localhost:${wsOriginPort}`,
						'Connection: Upgrade',
						'Upgrade: websocket',
						'Sec-WebSocket-Version: 13',
						'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==',
						'',
						''
					].join('\r\n')
				);
			});
			expect(nonApi).toContain('HTTP/1.1 404 Not Found');
			expect(seenUpgrades).toHaveLength(2);

			// 4. Closing the origin while an upgraded tunnel is still open tears down promptly.
			const lingering = await new Promise<ReturnType<typeof tlsConnect>>((resolve, reject) => {
				const sock = tlsConnect({ host: HOST, port: wsOriginPort, ca: tls.cert });
				let head = '';
				sock.on('error', reject);
				sock.on('data', (chunk) => {
					head += chunk.toString('utf8');
					if (head.includes('\r\n\r\n')) resolve(sock);
				});
				sock.write(
					[
						'GET /api/v1/tenants/t1/jobs/lingering/output/stream HTTP/1.1',
						`Host: localhost:${wsOriginPort}`,
						'Connection: Upgrade',
						'Upgrade: websocket',
						'Sec-WebSocket-Version: 13',
						'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==',
						'Sec-WebSocket-Protocol: ownrmm.operator.v1',
						'',
						''
					].join('\r\n')
				);
			});
			lingering.on('error', () => {
				// Expected when server tears down the upgraded socket.
			});
			const closedPromise = new Promise<void>((resolve) =>
				lingering.once('close', () => resolve())
			);
			await close(wsOrigin);
			await closedPromise;
			lingering.destroy();
		} finally {
			if (wsOrigin.listening) await close(wsOrigin);
			await close(wsUpstream);
		}
	});
});

describe('the console origin with no server behind it', () => {
	it('answers 502 in the API’s shape for what it would forward, when none is configured or none answers', async () => {
		const alone = createConsoleOrigin({ build: BUILD });
		const closed = createServer();
		const deadPort = await listen(closed);
		await close(closed);
		const pointing = createConsoleOrigin({
			build: BUILD,
			upstream: { host: HOST, port: deadPort, secret: SECRET }
		});
		try {
			for (const origin of [alone, pointing]) {
				const port = await listen(origin);
				for (const head of [
					['GET /healthz HTTP/1.1', `Host: ${HOST}`],
					['POST /api/v1/session HTTP/1.1', `Host: ${HOST}`, 'Content-Length: 2']
				]) {
					const reply = await raw(port, head, head.length === 3 ? '{}' : '');
					expect(reply.status).toBe(502);
					expect(JSON.parse(reply.body)).toMatchObject({ error: 'unavailable' });
					expect(reply.body).not.toContain(SECRET);
					expect(reply.headers['cache-control']).toBe('no-store');
					expect(reply.headers['x-content-type-options']).toBe('nosniff');
				}
				expect((await raw(port, ['GET / HTTP/1.1', `Host: ${HOST}`])).status).toBe(200);
			}
		} finally {
			await close(alone);
			await close(pointing);
		}
	});

	it('refuses to start without a built console', () => {
		expect(() =>
			createConsoleOrigin({ build: fileURLToPath(new URL('./fixtures', import.meta.url)) })
		).toThrow(/pnpm build/);
	});
});

describe('the console origin over TLS', () => {
	it('serves the same origin to a client that trusts this run’s certificate, and to no other', async () => {
		const tls = createDevelopmentCertificate();
		const origin = createConsoleOrigin({ build: BUILD, tls });
		const port = await listen(origin);
		const get = (options: object) =>
			new Promise<number>((resolve, reject) => {
				const request = httpsRequest(
					{ host: HOST, port, path: '/', agent: false, ...options },
					(response) => {
						response.resume();
						response.on('end', () => resolve(response.statusCode ?? 0));
					}
				);
				request.on('error', reject);
				request.end();
			});
		try {
			// Trusted for this one request, by naming the certificate itself: the name is checked.
			expect(await get({ ca: tls.cert })).toBe(200);
			// Not trusted by the system, nor by a client holding another run's certificate.
			await expect(get({})).rejects.toThrow();
			await expect(get({ ca: createDevelopmentCertificate().cert })).rejects.toThrow();
			// And it does not speak plain HTTP on the same port.
			await expect(
				new Promise((resolve, reject) => {
					const request = httpRequest({ host: HOST, port, path: '/', agent: false }, resolve);
					request.on('error', reject);
					request.end();
				})
			).rejects.toThrow();
		} finally {
			await close(origin);
		}
	});
});
