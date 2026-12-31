import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { findCaddyHeaderDrift, parseCaddyHeaderSnippet } from './caddy-headers.js';
import { SECURITY_HEADERS } from './security-headers.js';

const CADDY_TEMPLATE = readFileSync(
	new URL('../../../deploy/ownrmm-server.caddy.template', import.meta.url),
	'utf8'
);

// TM-26, D-8, SR-035: Caddy's `(ownrmm-server-headers)` overwrites response headers via `defer`.
// Keep exact header-name and byte-for-byte header-value parity with `SECURITY_HEADERS`.
describe('TM-26 / SR-035: deploy/ownrmm-server.caddy.template header parity', () => {
	it('matches web/scripts/lib/security-headers.js exactly, with -Server and defer', () => {
		expect(findCaddyHeaderDrift(CADDY_TEMPLATE, SECURITY_HEADERS)).toEqual([]);

		const parsed = parseCaddyHeaderSnippet(CADDY_TEMPLATE);
		expect(parsed.errors).toEqual([]);
		expect(parsed.hasDefer).toBe(true);
		expect(parsed.removed.has('server')).toBe(true);
		expect(parsed.headers.size).toBe(Object.keys(SECURITY_HEADERS).length);
		for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
			expect(parsed.headers.get(name), name).toBe(value);
		}
	});

	it('detects a weakened Content-Security-Policy directive', () => {
		const mutated = CADDY_TEMPLATE.replace("; frame-ancestors 'none'", '');
		expect(mutated).not.toBe(CADDY_TEMPLATE);
		const drift = findCaddyHeaderDrift(mutated, SECURITY_HEADERS);
		expect(drift.some((msg) => msg.includes('content-security-policy'))).toBe(true);
	});

	it('detects a missing security header', () => {
		const mutated = CADDY_TEMPLATE.replace(/^\t\tReferrer-Policy.*\n/m, '');
		expect(mutated).not.toBe(CADDY_TEMPLATE);
		const drift = findCaddyHeaderDrift(mutated, SECURITY_HEADERS);
		expect(drift.some((msg) => msg.includes('referrer-policy'))).toBe(true);
	});

	it('detects an unexpected extra header in the snippet', () => {
		const mutated = CADDY_TEMPLATE.replace(
			'\t\t-Server',
			'\t\tX-Unexpected-Header "1"\n\t\t-Server'
		);
		const drift = findCaddyHeaderDrift(mutated, SECURITY_HEADERS);
		expect(drift.some((msg) => msg.includes('x-unexpected-header'))).toBe(true);
	});

	it('detects a duplicate header definition', () => {
		const mutated = CADDY_TEMPLATE.replace(
			'\t\tX-Content-Type-Options "nosniff"',
			'\t\tX-Content-Type-Options "nosniff"\n\t\tX-Content-Type-Options "nosniff"'
		);
		const drift = findCaddyHeaderDrift(mutated, SECURITY_HEADERS);
		expect(drift.some((msg) => msg.includes('duplicate'))).toBe(true);
	});

	it('detects missing -Server or missing defer', () => {
		const withoutRemoveServer = CADDY_TEMPLATE.replace(/^\t\t-Server\n/m, '');
		expect(
			findCaddyHeaderDrift(withoutRemoveServer, SECURITY_HEADERS).some((msg) =>
				msg.includes('-Server')
			)
		).toBe(true);

		const withoutDefer = CADDY_TEMPLATE.replace(/^\t\tdefer\n/m, '');
		expect(
			findCaddyHeaderDrift(withoutDefer, SECURITY_HEADERS).some((msg) => msg.includes('defer'))
		).toBe(true);
	});

	it('detects a missing snippet block', () => {
		const drift = findCaddyHeaderDrift('<operator-host> {\n}\n', SECURITY_HEADERS);
		expect(drift.length).toBeGreaterThan(0);
	});
});
