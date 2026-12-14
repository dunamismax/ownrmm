import { expect, test } from '@playwright/test';
import { SECURITY_HEADERS } from '../scripts/lib/security-headers.js';
import type { ApiError, Health, SessionInfo } from '../src/lib/api/types.ts';
import { NO_STACK, SERVER_TAG, STACK, stackState, withFreshCode } from './lib/stack.ts';
import { watch } from './lib/watch.ts';

// The console and the operator API from one origin (docs/security.md, section 9). The first tests
// need no server. The rest run against a real ownrmm-server and a throwaway database, and are
// skipped, by name, unless the run was started with OWNRMM_E2E_STACK=1. They carry SERVER_TAG, by
// which a run that must have a server knows them.

const SESSION_COOKIE = '__Host-ownrmm_session';
// A token is 32 random bytes as 43 characters of base64url (docs/security.md, section 12).
const TOKEN = /^[A-Za-z0-9_-]{43}$/;

test('a path that only resembles the API is a page of the console', async ({ request }) => {
	for (const path of ['/api', '/apiary', '/healthz/', '/v1/agent/enroll']) {
		const response = await request.get(path);
		expect(response.status(), path).toBe(200);
		expect(response.headers()['content-type'], path).toBe('text/html; charset=utf-8');
	}
});

test.describe('with no server behind the origin', () => {
	test.skip(STACK, 'this run has a server behind the origin');

	test('the API answers 502 in its own shape, with the console’s headers', async ({ request }) => {
		for (const response of [
			await request.get('/healthz'),
			await request.get('/api/v1/session'),
			await request.post('/api/v1/session', { data: { email: 'nobody@example.test' } })
		]) {
			expect(response.status()).toBe(502);
			expect(((await response.json()) as ApiError).error).toBe('unavailable');
			expect(response.headers()['cache-control']).toBe('no-store');
			expect(response.headers()['set-cookie']).toBeUndefined();
			for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
				expect(response.headers()[name], name).toBe(value);
			}
		}
	});
});

test.describe('in front of a real server', { tag: SERVER_TAG }, () => {
	test.skip(!STACK, NO_STACK);

	test('the server’s health arrives through the origin, and not around it', async ({
		page,
		request,
		baseURL
	}) => {
		const seen = watch(page);
		await page.goto('/', { waitUntil: 'networkidle' });

		const health = await page.evaluate(async () => {
			const response = await fetch('/healthz');
			return {
				status: response.status,
				cacheControl: response.headers.get('cache-control'),
				policy: response.headers.get('content-security-policy'),
				body: (await response.json()) as unknown
			};
		});
		expect(health.status).toBe(200);
		expect(health.body as Health).toMatchObject({ status: 'ok', database: 'ok' });
		// The answer is the server's own: it alone says `no-store`, with the console's policy.
		expect(health.cacheControl).toBe('no-store');
		expect(health.policy).toBe(SECURITY_HEADERS['content-security-policy']);

		// Around the origin there is nothing: the listener refuses whoever lacks the proxy's mark.
		const direct = await request.get(`http://127.0.0.1:${stackState().operatorPort}/healthz`);
		expect(direct.status()).toBe(403);
		expect(((await direct.json()) as ApiError).error).toBe('forbidden');

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('a mark and a client address that the browser sends are replaced', async ({
		page,
		request,
		baseURL
	}) => {
		// The fixture that must be rejected. Sent to the listener itself, each of these is refused:
		// a made-up mark with 403, and, were the mark right, an address that is not one with 400.
		const forged = {
			'x-ownrmm-proxy': 'a-mark-the-browser-made-up-0123456789',
			'x-ownrmm-client-address': 'not an address'
		};
		const direct = await request.get(`http://127.0.0.1:${stackState().operatorPort}/healthz`, {
			headers: forged
		});
		expect(direct.status()).toBe(403);

		// Sent through the origin, from the page, they change nothing. Had the origin passed them
		// on, or added its own beside them, the server would have counted two marks and refused.
		const seen = watch(page);
		await page.goto('/', { waitUntil: 'networkidle' });
		const through = await page.evaluate(async (headers) => {
			const response = await fetch('/healthz', { headers });
			return { status: response.status, body: (await response.json()) as unknown };
		}, forged);
		expect(through.status).toBe(200);
		expect(through.body as Health).toMatchObject({ status: 'ok', database: 'ok' });

		// The same in another letter case, and for a request that is not from a page at all.
		const shouted = await request.get('/healthz', {
			headers: {
				'X-OWNRMM-PROXY': forged['x-ownrmm-proxy'],
				'X-Ownrmm-Client-Address': '203.0.113.9'
			}
		});
		expect(shouted.status()).toBe(200);

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('a real sign-in sets the Secure, __Host- session cookie, and the browser sends it back', async ({
		page,
		context,
		request,
		baseURL
	}) => {
		// The sign-ins of the five projects take turns for a TOTP code (e2e/lib/stack.ts).
		test.setTimeout(240_000);
		const origin = new URL(baseURL ?? '').origin;
		const { operator } = stackState();
		const seen = watch(page);
		await page.goto('/', { waitUntil: 'networkidle' });

		// Before: nobody is signed in. (Asked outside the page: a 401 is a console error in it.)
		const before = await request.get('/api/v1/session');
		expect(before.status()).toBe(401);
		expect(((await before.json()) as ApiError).error).toBe('unauthenticated');
		expect(await context.cookies()).toEqual([]);

		// Sign in from the page, as the console will: one request to its own origin.
		const signInRequest = page.waitForRequest(
			(sent) => sent.method() === 'POST' && new URL(sent.url()).pathname === '/api/v1/session'
		);
		const signedIn = await withFreshCode((totp) =>
			page.evaluate(
				async (body) => {
					const response = await fetch('/api/v1/session', {
						method: 'POST',
						headers: { 'content-type': 'application/json' },
						body: JSON.stringify(body)
					});
					return { status: response.status, body: (await response.json()) as unknown };
				},
				{ email: operator.email, password: operator.password, totp }
			)
		);
		expect(signedIn.status).toBe(200);
		expect((signedIn.body as SessionInfo).operator).toMatchObject({
			email: operator.email,
			display_name: operator.name,
			is_super_admin: true
		});
		// The browser named the console's origin, the origin passed it on, and the server, which
		// compares it byte for byte with its own setting, accepted it.
		expect((await (await signInRequest).allHeaders()).origin).toBe(origin);

		// The cookie the browser kept is the server's, attribute for attribute: nothing between
		// them weakened it.
		const cookies = await context.cookies();
		expect(cookies).toHaveLength(1);
		const cookie = cookies[0];
		expect(cookie).toMatchObject({
			name: SESSION_COOKIE,
			domain: new URL(origin).hostname,
			path: '/',
			secure: true,
			httpOnly: true,
			sameSite: 'Lax'
		});
		const token = cookie?.value ?? '';
		expect(TOKEN.test(token), 'the cookie holds a session token').toBe(true);
		const lifetime = (cookie?.expires ?? 0) - Date.now() / 1000;
		expect(lifetime).toBeGreaterThan(43_200 - 120);
		expect(lifetime).toBeLessThanOrEqual(43_200 + 5);
		// No script can read it.
		expect(await page.evaluate(() => document.cookie)).toBe('');

		// The next request: the browser sends the cookie back by itself, and the server knows the
		// operator by it.
		const nextRequest = page.waitForRequest(
			(sent) => sent.method() === 'GET' && new URL(sent.url()).pathname === '/api/v1/session'
		);
		const session = await page.evaluate(async () => {
			const response = await fetch('/api/v1/session');
			return { status: response.status, body: (await response.json()) as unknown };
		});
		expect((await (await nextRequest).allHeaders()).cookie).toBe(`${SESSION_COOKIE}=${token}`);
		expect(session.status).toBe(200);
		expect((session.body as SessionInfo).operator.email).toBe(operator.email);
		expect((session.body as SessionInfo).expires_ms).toBeGreaterThan(Date.now());

		// It outlives the page: after a reload the operator is still signed in.
		await page.reload({ waitUntil: 'networkidle' });
		expect(await page.evaluate(async () => (await fetch('/api/v1/session')).status)).toBe(200);

		// Fixtures that must be rejected. A token nobody was given signs nobody in.
		const guessed = await request.get('/api/v1/session', {
			headers: { cookie: `${SESSION_COOKIE}=${'A'.repeat(43)}` }
		});
		expect(guessed.status()).toBe(401);
		// A request that changes something must name the console's origin, even with the real
		// cookie: the origin in front adds no `Origin` of its own and corrects none.
		const unsafe: Array<Record<string, string>> = [
			{ cookie: `${SESSION_COOKIE}=${token}` },
			{ cookie: `${SESSION_COOKIE}=${token}`, origin: 'https://elsewhere.example' },
			{ cookie: `${SESSION_COOKIE}=${token}`, origin: origin.replace('https:', 'http:') }
		];
		for (const headers of unsafe) {
			const refused = await request.delete('/api/v1/session', { headers });
			expect(refused.status(), JSON.stringify(Object.keys(headers))).toBe(403);
			expect(((await refused.json()) as ApiError).error).toBe('origin_refused');
		}
		// None of those signed the operator out.
		expect(await page.evaluate(async () => (await fetch('/api/v1/session')).status)).toBe(200);

		// Signing out, from the page, ends the session and takes the cookie away.
		expect(
			await page.evaluate(async () => (await fetch('/api/v1/session', { method: 'DELETE' })).status)
		).toBe(204);
		expect(await context.cookies()).toEqual([]);
		// The token it held is dead, not merely forgotten by this browser.
		const after = await request.get('/api/v1/session', {
			headers: { cookie: `${SESSION_COOKIE}=${token}` }
		});
		expect(after.status()).toBe(401);

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
});
