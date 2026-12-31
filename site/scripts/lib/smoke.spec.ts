import { describe, expect, it } from 'vitest';
import { SECURITY_HEADERS } from './security-headers.js';
import {
	IMMUTABLE,
	ORIGIN,
	REVALIDATE,
	cacheProblems,
	headerProblems,
	readPage,
	typeProblems
} from './smoke.js';

describe('headerProblems', () => {
	it('passes the promised headers, whatever else is sent', () => {
		expect(headerProblems({ ...SECURITY_HEADERS, etag: '"x"' })).toEqual([]);
	});

	it('finds a header that is missing, different or sent twice', () => {
		const missing: Record<string, string> = { ...SECURITY_HEADERS };
		delete missing['referrer-policy'];
		expect(headerProblems(missing)).toEqual(['no referrer-policy']);
		expect(headerProblems({ ...SECURITY_HEADERS, 'x-content-type-options': 'sniff' })).toHaveLength(
			1
		);
		// Node joins a repeated header with a comma, so two policies are not the one promised.
		const twice = `${SECURITY_HEADERS['content-security-policy']}, ${SECURITY_HEADERS['content-security-policy']}`;
		expect(headerProblems({ ...SECURITY_HEADERS, 'content-security-policy': twice })).toHaveLength(
			1
		);
		expect(headerProblems({})).toHaveLength(Object.keys(SECURITY_HEADERS).length);
	});
});

describe('typeProblems', () => {
	it('passes each kind of file the site serves', () => {
		for (const [path, type] of [
			['/', 'text/html; charset=utf-8'],
			['/_app/immutable/assets/a.css', 'text/css; charset=utf-8'],
			['/favicon.svg', 'image/svg+xml'],
			['/social-card.png', 'image/png'],
			['/favicon.ico', 'image/x-icon'],
			['/favicon.ico', 'image/vnd.microsoft.icon'],
			['/robots.txt', 'text/plain; charset=utf-8']
		]) {
			expect(typeProblems(path as string, type), `${path} ${type}`).toEqual([]);
		}
	});

	it('finds a wrong type, text with no charset, and a kind of file the site does not have', () => {
		expect(typeProblems('/', 'text/plain; charset=utf-8')).toHaveLength(1);
		expect(typeProblems('/', undefined)).toHaveLength(1);
		expect(typeProblems('/robots.txt', 'text/plain')).toHaveLength(1);
		expect(typeProblems('/favicon.svg', 'application/octet-stream')).toHaveLength(1);
		expect(typeProblems('/start.js', 'text/javascript; charset=utf-8')).toHaveLength(1);
	});
});

describe('cacheProblems', () => {
	it('keeps hashed files for a year and revalidates everything else', () => {
		expect(cacheProblems('/_app/immutable/assets/a.css', IMMUTABLE)).toEqual([]);
		expect(cacheProblems('/', REVALIDATE)).toEqual([]);
		expect(cacheProblems('/favicon.svg', REVALIDATE)).toEqual([]);
	});

	it('finds caching that is missing or wrong', () => {
		expect(cacheProblems('/', undefined)).toHaveLength(1);
		expect(cacheProblems('/', IMMUTABLE)).toHaveLength(1);
		expect(cacheProblems('/_app/immutable/assets/a.css', REVALIDATE)).toHaveLength(1);
	});
});

const page = (head: string, body = '<h1>OwnRMM</h1>') =>
	`<!doctype html><html><head><title>OwnRMM: test</title>${head}</head><body>${body}</body></html>`;
const head = [
	'<link rel="icon" href="/favicon.ico" sizes="32x32">',
	'<link rel="apple-touch-icon" href="/apple-touch-icon.png">',
	'<link href="/_app/immutable/assets/a.css" rel="stylesheet">',
	`<link rel="canonical" href="${ORIGIN}/">`,
	`<meta property="og:image" content="${ORIGIN}/social-card.png">`
].join('');

describe('readPage', () => {
	it('requires each guide to name its own canonical path', () => {
		const guide = page(head.replace(`${ORIGIN}/"`, `${ORIGIN}/docs/signing"`));
		expect(readPage(guide, '/docs/signing').problems).toEqual([]);
		expect(readPage(guide, '/docs/security').problems).toHaveLength(1);
	});

	it('lists every file the page loads, on the site itself', () => {
		const html = page(
			head,
			'<h1><picture><source srcset="/w-dark.svg" media="x"><img src="/w-light.svg" alt="OwnRMM"></picture></h1>'
		);
		expect(readPage(html)).toEqual({
			problems: [],
			files: [
				'/_app/immutable/assets/a.css',
				'/apple-touch-icon.png',
				'/favicon.ico',
				'/social-card.png',
				'/w-dark.svg',
				'/w-light.svg'
			]
		});
	});

	it('finds a script, another origin, and a missing heading, title or stylesheet', () => {
		expect(readPage(page(head, '<h1>OwnRMM</h1><script src="/a.js"></script>')).problems).toEqual([
			'a <script> element'
		]);
		expect(
			readPage(page(head, '<h1>OwnRMM</h1><img src="https://cdn.example/x.png" alt="">')).problems
		).toEqual(['<img> loads https://cdn.example/x.png, from another origin']);
		expect(readPage(page(head, '<p>OwnRMM</p>')).problems).toEqual([
			'no <h1>: the page was not prerendered'
		]);
		expect(readPage(page(head).replace('<title>OwnRMM', '<title>Other')).problems).toHaveLength(1);
		expect(
			readPage(page(head.replace(/<link href="[^"]*" rel="stylesheet">/, ''))).problems
		).toEqual(['no stylesheet']);
	});

	it('needs one canonical address and one social card, both on the site’s origin', () => {
		expect(readPage(page(head.replace(/<link rel="canonical"[^>]*>/, ''))).problems).toEqual([
			'0 canonical addresses, not 1'
		]);
		expect(
			readPage(page(head.replace(`${ORIGIN}/"`, 'https://www.ownrmm.com/"'))).problems
		).toEqual([`the canonical address is https://www.ownrmm.com/, not ${ORIGIN}/`]);
		expect(
			readPage(page(head.replace(`${ORIGIN}/social-card.png`, '/social-card.png'))).problems
		).toEqual([`og:image is /social-card.png, not on ${ORIGIN}`]);
		expect(readPage(page(head.replace(/<meta property="og:image"[^>]*>/, ''))).problems).toEqual([
			'0 og:image tags, not 1'
		]);
	});
});
