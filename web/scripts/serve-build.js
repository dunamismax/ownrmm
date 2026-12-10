#!/usr/bin/env node
/**
 * Serves build/ on loopback with the console's security headers, for the browser tests and for
 * looking at a production build by hand (`pnpm preview`). It is a test tool, never a deployment:
 * in production the files are served by Caddy in front of ownrmm-server.
 *
 * A route with no file is answered from 200.html, as the adapter's fallback expects.
 */

import { existsSync, readFileSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { dirname, extname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SECURITY_HEADERS } from './lib/security-headers.js';

const BUILD = resolve(dirname(fileURLToPath(import.meta.url)), '../build');
const HOST = '127.0.0.1';
const PORT = Number(process.env.PORT ?? '4197');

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
 * @param {string} requestUrl
 * @returns {string | null} The file to send, or null for a request that is refused.
 */
function resolveFile(requestUrl) {
	let pathname;
	try {
		pathname = decodeURIComponent(new URL(requestUrl, `http://${HOST}`).pathname);
	} catch {
		return null;
	}
	const candidate = resolve(BUILD, `.${pathname}`);
	if (candidate !== BUILD && !candidate.startsWith(BUILD + sep)) return null;
	for (const path of [candidate, `${candidate}.html`, join(candidate, 'index.html')]) {
		if (isFile(path)) return path;
	}
	// A missing asset is a 404; only a page route falls back to the app shell.
	if (extname(candidate) !== '') return null;
	const fallback = join(BUILD, '200.html');
	return isFile(fallback) ? fallback : null;
}

if (!isFile(join(BUILD, 'index.html'))) {
	console.error('No build/index.html: run `pnpm build` first.');
	process.exit(1);
}

const server = createServer((request, response) => {
	const method = request.method ?? 'GET';
	if (method !== 'GET' && method !== 'HEAD') {
		response.writeHead(405, { ...SECURITY_HEADERS, allow: 'GET, HEAD' });
		response.end();
		return;
	}
	const file = resolveFile(request.url ?? '/');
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
});

for (const signal of /** @type {const} */ (['SIGINT', 'SIGTERM'])) {
	process.on(signal, () => {
		server.close(() => process.exit(0));
		server.closeAllConnections();
	});
}

server.listen(PORT, HOST, () => {
	console.log(`Serving build/ with the console's security headers at http://${HOST}:${PORT}`);
});
