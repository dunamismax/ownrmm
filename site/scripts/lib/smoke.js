/**
 * What the public site promises a reader, as checks on one response (BUILD.md, P0.7).
 *
 * Pure functions, so scripts/lib/smoke.spec.ts can prove each one finds what it should.
 * scripts/smoke.js makes the requests and applies these: to scripts/serve-build.js in the
 * browser tests, and to the live site through Caddy on every deploy (deploy/site/).
 */

import { findScriptInHtml } from './no-script.js';
import { SECURITY_HEADERS } from './security-headers.js';

/** The site's one origin: its canonical address and its social card name it. */
export const ORIGIN = 'https://ownrmm.com';

/** The caching of a file whose name carries a hash of its content. */
export const IMMUTABLE = 'public, max-age=31536000, immutable';

/** The caching of everything else: a reader's browser asks again each time. */
export const REVALIDATE = 'no-cache';

/** @typedef {Readonly<Record<string, string | string[] | undefined>>} Headers */

/**
 * @param {Headers} headers a response's headers, with names in lower case
 * @returns {string[]} each promised security header that is missing, repeated or different
 */
export function headerProblems(headers) {
	const problems = [];
	for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
		const got = headers[name];
		if (got === undefined) {
			problems.push(`no ${name}`);
		} else if (got !== value) {
			problems.push(`${name} is ${JSON.stringify(got)}, not ${JSON.stringify(value)}`);
		}
	}
	return problems;
}

/** The types a file may be served as, by its extension. Servers name an .ico differently. */
/** @type {Readonly<Record<string, readonly string[]>>} */
const TYPES = {
	'.html': ['text/html'],
	'.css': ['text/css'],
	'.svg': ['image/svg+xml'],
	'.png': ['image/png'],
	'.ico': ['image/x-icon', 'image/vnd.microsoft.icon'],
	'.txt': ['text/plain']
};

/**
 * @param {string} path a URL path; one with no extension is a page
 * @param {string | undefined} contentType the response's Content-Type
 * @returns {string[]} what is wrong with the type it was served as
 */
export function typeProblems(path, contentType) {
	const extension = /\.[a-z0-9]+$/i.exec(path)?.[0].toLowerCase() ?? '.html';
	const allowed = TYPES[extension];
	if (allowed === undefined) return [`the site serves no ${extension} file`];
	const [essence = '', ...parameters] = (contentType ?? '').split(';').map((part) => part.trim());
	if (!allowed.includes(essence.toLowerCase())) {
		return [`served as ${contentType ?? 'nothing'}, not ${allowed.join(' or ')}`];
	}
	if (essence.startsWith('text/') && !parameters.some((p) => p.toLowerCase() === 'charset=utf-8')) {
		return [`served as ${contentType}, with no charset=utf-8`];
	}
	return [];
}

/**
 * @param {string} path a URL path
 * @param {string | string[] | undefined} cacheControl the response's Cache-Control
 * @returns {string[]} what is wrong with how long a browser may keep it
 */
export function cacheProblems(path, cacheControl) {
	const want = path.startsWith('/_app/immutable/') ? IMMUTABLE : REVALIDATE;
	if (cacheControl === want) return [];
	return [`cache-control is ${JSON.stringify(cacheControl ?? null)}, not "${want}"`];
}

/**
 * The attributes of every element of the given names, in document order.
 *
 * Built pages are SvelteKit's own output, which quotes every attribute with double quotes.
 *
 * @param {string} html
 * @param {readonly string[]} names element names, in lower case
 * @returns {{ name: string, attributes: Map<string, string> }[]}
 */
function elements(html, names) {
	const found = [];
	for (const tag of html.matchAll(/<([a-z]+)\b([^>]*)>/gi)) {
		const name = (tag[1] ?? '').toLowerCase();
		if (!names.includes(name)) continue;
		const attributes = new Map();
		for (const attribute of (tag[2] ?? '').matchAll(/([a-z:-]+)\s*=\s*"([^"]*)"/gi)) {
			attributes.set(
				(attribute[1] ?? '').toLowerCase(),
				(attribute[2] ?? '').replaceAll('&amp;', '&')
			);
		}
		found.push({ name, attributes });
	}
	return found;
}

/**
 * Checks the home page as built, and lists the files it refers to.
 *
 * @param {string} html the page
 * @param {string} [path] expected canonical path
 * @returns {{ problems: string[], files: string[] }} what is wrong with it, and the path of every
 *   stylesheet, icon and image it loads, which must all be on the site's own origin
 */
export function readPage(html, path = '/') {
	const problems = findScriptInHtml(html);
	if (!/<h1[\s>]/i.test(html)) problems.push('no <h1>: the page was not prerendered');
	if (!/<title>OwnRMM[:<]/.test(html)) problems.push('the title does not start with OwnRMM');

	/** @type {Set<string>} */
	const files = new Set();
	/** @param {string} what @param {string | undefined} url */
	const refer = (what, url) => {
		if (url === undefined || url === '') {
			problems.push(`${what} names no file`);
			return;
		}
		const target = new URL(url, `${ORIGIN}/`);
		if (target.origin !== ORIGIN) problems.push(`${what} loads ${url}, from another origin`);
		else files.add(target.pathname);
	};

	let canonical = 0;
	let socialCard = 0;
	for (const { name, attributes } of elements(html, ['link', 'img', 'source', 'meta'])) {
		const rel = attributes.get('rel')?.toLowerCase().split(/\s+/) ?? [];
		if (name === 'link' && rel.includes('canonical')) {
			canonical += 1;
			if (attributes.get('href') !== `${ORIGIN}${path}`) {
				problems.push(`the canonical address is ${attributes.get('href')}, not ${ORIGIN}${path}`);
			}
		} else if (
			name === 'link' &&
			rel.some((r) => ['stylesheet', 'icon', 'apple-touch-icon'].includes(r))
		) {
			refer(`<link rel="${rel.join(' ')}">`, attributes.get('href'));
		} else if (name === 'img') {
			refer('<img>', attributes.get('src'));
		} else if (name === 'source') {
			for (const candidate of (attributes.get('srcset') ?? '').split(',')) {
				refer('<source>', candidate.trim().split(/\s+/)[0]);
			}
		} else if (name === 'meta' && attributes.get('property') === 'og:image') {
			socialCard += 1;
			const content = attributes.get('content') ?? '';
			if (!content.startsWith(`${ORIGIN}/`))
				problems.push(`og:image is ${content}, not on ${ORIGIN}`);
			refer('og:image', content);
		}
	}
	if (canonical !== 1) problems.push(`${canonical} canonical addresses, not 1`);
	if (socialCard !== 1) problems.push(`${socialCard} og:image tags, not 1`);
	if (![...files].some((path) => path.endsWith('.css'))) problems.push('no stylesheet');
	return { problems, files: [...files].sort() };
}
