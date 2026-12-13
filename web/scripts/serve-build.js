#!/usr/bin/env node
/**
 * Serves the built console on loopback: build/ with the console's security headers, for the
 * browser tests and for looking at a production build by hand (`pnpm preview`). It is a test
 * tool, never a deployment: in production the files are served by Caddy in front of ownrmm-server.
 *
 * Settings, all from the environment:
 *
 *   PORT                           The port on 127.0.0.1. Default 4197.
 *   OWNRMM_CONSOLE_TLS=1           Serve over TLS, with a certificate made for this run and trusted
 *                                  by nothing (scripts/lib/dev-certificate.js).
 *   OWNRMM_OPERATOR_UPSTREAM       The operator listener of a running ownrmm-server, such as
 *                                  127.0.0.1:4432. `/api/*` and `/healthz` are then forwarded to it
 *                                  as the reverse proxy would (scripts/lib/forward.js).
 *   OWNRMM_OPERATOR_PROXY_SECRET   That listener's mark: the value the server was started with.
 *
 * The server refuses a request that changes anything unless its `Origin` is the address printed
 * below, so start it with OWNRMM_OPERATOR_ORIGIN set to exactly that. scripts/serve-stack.js
 * starts a database, a server and this origin together.
 */

import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createConsoleOrigin, HOST, readUpstream, TLS_VARIABLE } from './lib/console-origin.js';
import { createDevelopmentCertificate } from './lib/dev-certificate.js';

const BUILD = resolve(dirname(fileURLToPath(import.meta.url)), '../build');
const PORT = Number(process.env.PORT ?? '4197');
const tls = process.env[TLS_VARIABLE] === '1' ? createDevelopmentCertificate() : null;

let server;
let upstream;
try {
	upstream = readUpstream(process.env);
	server = createConsoleOrigin({ build: BUILD, upstream, tls });
} catch (error) {
	console.error(error instanceof Error ? error.message : error);
	process.exit(1);
}

for (const signal of /** @type {const} */ (['SIGINT', 'SIGTERM'])) {
	process.on(signal, () => {
		server.close(() => process.exit(0));
		server.closeAllConnections();
	});
}

server.listen(PORT, HOST, () => {
	const origin = `${tls ? 'https' : 'http'}://${HOST}:${PORT}`;
	console.log(`Serving build/ with the console's security headers at ${origin}`);
	console.log(
		upstream
			? `Forwarding /api/* and /healthz to the operator listener at ${upstream.host}:${upstream.port}`
			: 'No server behind it: /api/* and /healthz answer 502.'
	);
	if (tls) console.log('The certificate was made for this run and is trusted by nothing.');
});
