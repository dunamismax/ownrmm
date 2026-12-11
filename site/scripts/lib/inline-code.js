/**
 * Finds what a strict Content-Security-Policy (`script-src 'self'; style-src 'self'`) would
 * refuse, and anything a page would load from another origin. Pure functions over text, so they
 * are unit-tested (inline-code.spec.ts) and shared by scripts/check-csp.js.
 */

const TAG = /<([a-zA-Z][a-zA-Z0-9-]*)((?:"[^"]*"|'[^']*'|[^>"'])*)>/g;
const ATTRIBUTE = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

/** Attributes that make the browser fetch something, by tag. */
const LOADING_ATTRIBUTES = new Map([
	['script', ['src']],
	['link', ['href']],
	['img', ['src', 'srcset']],
	['source', ['src', 'srcset']],
	['video', ['src', 'poster']],
	['audio', ['src']],
	['track', ['src']],
	['iframe', ['src']],
	['embed', ['src']],
	['object', ['data']],
	['use', ['href', 'xlink:href']],
	['image', ['href', 'xlink:href']]
]);

/**
 * `<link>` relations that only name another address and never make the browser fetch it. A link
 * is exempt only when every one of its relations is here, so a relation this list does not know
 * (a stylesheet, an icon, a preload, a manifest) is still checked.
 */
const NAMING_RELATIONS = new Set([
	'canonical',
	'author',
	'license',
	'me',
	'bookmark',
	'next',
	'prev'
]);

/**
 * @param {Map<string, string>} attributes a `<link>`'s attributes
 * @returns {boolean} whether the link only names an address
 */
function onlyNames(attributes) {
	const relations = (attributes.get('rel') ?? '').toLowerCase().split(/\s+/).filter(Boolean);
	return relations.length > 0 && relations.every((relation) => NAMING_RELATIONS.has(relation));
}

/**
 * @param {string} attributeText
 * @returns {Map<string, string>}
 */
function parseAttributes(attributeText) {
	const attributes = new Map();
	for (const match of attributeText.matchAll(ATTRIBUTE)) {
		const name = match[1];
		if (name === undefined) continue;
		attributes.set(name.toLowerCase(), match[2] ?? match[3] ?? match[4] ?? '');
	}
	return attributes;
}

/**
 * True for a URL the page's own origin serves: a path, a fragment or a `data:`-free relative
 * reference. A scheme, or `//host`, names another origin.
 *
 * @param {string} url
 */
function isSameOrigin(url) {
	const trimmed = url.trim();
	if (trimmed === '') return true;
	if (trimmed.startsWith('//')) return false;
	return !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
}

/**
 * Every way a built HTML page breaks the policy, as one sentence each. Empty when it is clean.
 *
 * @param {string} html
 * @returns {string[]}
 */
export function findHtmlViolations(html) {
	const violations = [];
	const withoutComments = html.replace(/<!--[\s\S]*?-->/g, '');

	for (const match of withoutComments.matchAll(TAG)) {
		const tag = (match[1] ?? '').toLowerCase();
		const attributes = parseAttributes(match[2] ?? '');

		if (tag === 'script' && !attributes.has('src')) {
			violations.push('an inline <script> (no src attribute)');
		}
		if (tag === 'style') {
			violations.push('an inline <style> element');
		}
		if (
			tag === 'meta' &&
			attributes.get('http-equiv')?.toLowerCase() === 'content-security-policy'
		) {
			violations.push(
				'a <meta> Content-Security-Policy: the policy is a response header, set in one place'
			);
		}
		if (tag === 'base') {
			violations.push('a <base> element');
		}
		for (const [name, value] of attributes) {
			if (name === 'style') {
				violations.push(`a style attribute on <${tag}>`);
			}
			if (/^on[a-z]+$/.test(name)) {
				violations.push(`an inline event handler (${name}) on <${tag}>`);
			}
			if (/^\s*javascript:/i.test(value)) {
				violations.push(`a javascript: URL in ${name} on <${tag}>`);
			}
		}
		if (tag === 'link' && onlyNames(attributes)) continue;
		for (const name of LOADING_ATTRIBUTES.get(tag) ?? []) {
			const value = attributes.get(name);
			if (value === undefined) continue;
			const urls =
				name === 'srcset'
					? value.split(',').map((part) => part.trim().split(/\s+/)[0] ?? '')
					: [value];
			for (const url of urls) {
				if (!isSameOrigin(url)) {
					violations.push(`<${tag} ${name}="${url}"> loads from outside the site's own origin`);
				}
			}
		}
	}
	return violations;
}

/**
 * Every inline style in a Svelte component's markup: a `style` attribute or a `style:` directive.
 * A `<style>` block is fine, because Svelte compiles it into the linked stylesheet.
 *
 * @param {string} source
 * @returns {string[]}
 */
export function findSvelteViolations(source) {
	const markup = source
		.replace(/<!--[\s\S]*?-->/g, '')
		.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '')
		.replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '');
	const violations = [];
	if (/\sstyle\s*=\s*["'{]/i.test(markup)) {
		violations.push('a style attribute in the markup');
	}
	if (/\sstyle:[a-zA-Z0-9_-]+/.test(markup)) {
		violations.push('a style: directive in the markup');
	}
	if (/\{@html\s/.test(markup)) {
		violations.push(
			'an {@html} tag: text from an endpoint or the server is never rendered as markup'
		);
	}
	return violations;
}

/**
 * Every way a built stylesheet reaches another origin.
 *
 * @param {string} css
 * @returns {string[]}
 */
export function findCssViolations(css) {
	const violations = [];
	const withoutComments = css.replace(/\/\*[\s\S]*?\*\//g, '');
	for (const match of withoutComments.matchAll(
		/url\(\s*(?:"([^"]*)"|'([^']*)'|([^)"']*))\s*\)/gi
	)) {
		const url = (match[1] ?? match[2] ?? match[3] ?? '').trim();
		if (url.startsWith('data:')) {
			violations.push(`url(${url.slice(0, 32)}...) is a data: URL, which the policy refuses`);
		} else if (!isSameOrigin(url)) {
			violations.push(`url(${url}) loads from outside the site's own origin`);
		}
	}
	for (const match of withoutComments.matchAll(/@import\s+(?:url\(\s*)?["']?([^"');\s]+)/gi)) {
		const url = match[1] ?? '';
		if (!isSameOrigin(url)) {
			violations.push(`@import ${url} loads from outside the site's own origin`);
		}
	}
	return violations;
}
