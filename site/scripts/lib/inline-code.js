/**
 * Finds what a strict Content-Security-Policy (`script-src 'self'; style-src 'self'`) would
 * refuse, and anything a page would load from another origin. Pure functions over text, so they
 * are unit-tested (inline-code.spec.ts) and shared by scripts/check-csp.js.
 */

import { parse as parseSvelte } from 'svelte/compiler';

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

/** Attributes whose URLs must never use `data:`. */
const URL_ATTRIBUTES = new Set(['href', 'src', 'xlink:href', 'action', 'formaction']);

/** Named HTML entities relevant to URL schemes and HTTP header names. */
const NAMED_ENTITIES = new Map([
	['colon', ':'],
	['tab', '\t'],
	['newline', '\n'],
	['amp', '&'],
	['lt', '<'],
	['gt', '>'],
	['quot', '"'],
	['apos', "'"],
	['sol', '/'],
	['bsol', '\\'],
	['nbsp', '\u00a0']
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
 * Decodes numeric and common named HTML character references as browsers do inside attribute values.
 *
 * @param {string} value
 * @returns {string}
 */
function decodeHtmlEntities(value) {
	return value
		.replace(/&#[xX]([0-9a-fA-F]+);?/g, (raw, hex) => {
			const code = Number.parseInt(hex, 16);
			return code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : raw;
		})
		.replace(/&#([0-9]+);?/g, (raw, dec) => {
			const code = Number.parseInt(dec, 10);
			return code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : raw;
		})
		.replace(/&([a-zA-Z]+);/g, (raw, name) => NAMED_ENTITIES.get(name.toLowerCase()) ?? raw);
}

/**
 * Normalizes an HTML URL attribute value per the HTML5 / WHATWG URL parsing rules:
 * decode entities, strip ASCII tab/LF/CR anywhere, and trim leading/trailing C0 controls and space.
 *
 * @param {string} value
 * @returns {string}
 */
function normalizeUrl(value) {
	const cleaned = decodeHtmlEntities(value).replace(/[\t\n\r]/g, '');
	let start = 0;
	let end = cleaned.length;
	while (start < end && cleaned.charCodeAt(start) <= 0x20) start += 1;
	while (end > start && cleaned.charCodeAt(end - 1) <= 0x20) end -= 1;
	return cleaned.slice(start, end);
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
	const trimmed = normalizeUrl(url);
	if (trimmed === '') return true;
	if (trimmed.startsWith('//')) return false;
	return !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
}

/**
 * Strips HTML comments outside raw-text `<script>` and `<style>` blocks, and clears script/style
 * bodies so `'<!--'` or markup inside raw-text elements cannot mask or fabricate later HTML tags.
 *
 * @param {string} html
 * @returns {string}
 */
function stripHtmlCommentsOutsideRawText(html) {
	return html.replace(
		/(<script\b(?:"[^"]*"|'[^']*'|[^>"'])*>)[\s\S]*?<\/script>|(<style\b(?:"[^"]*"|'[^']*'|[^>"'])*>)[\s\S]*?<\/style>|<!--[\s\S]*?-->/gi,
		(_, scriptOpen, styleOpen) =>
			scriptOpen ? `${scriptOpen}</script>` : styleOpen ? `${styleOpen}</style>` : ''
	);
}

/**
 * Every way a built HTML page breaks the policy, as one sentence each. Empty when it is clean.
 *
 * @param {string} html
 * @returns {string[]}
 */
export function findHtmlViolations(html) {
	const violations = [];
	const withoutComments = stripHtmlCommentsOutsideRawText(html);

	for (const match of withoutComments.matchAll(TAG)) {
		const tag = (match[1] ?? '').toLowerCase();
		const attributes = parseAttributes(match[2] ?? '');
		const loadingAttrs =
			tag === 'link' && onlyNames(attributes)
				? new Set()
				: new Set(LOADING_ATTRIBUTES.get(tag) ?? []);

		if (tag === 'script' && !attributes.has('src')) {
			violations.push('an inline <script> (no src attribute)');
		}
		if (tag === 'style') {
			violations.push('an inline <style> element');
		}
		if (tag === 'meta') {
			const httpEquiv = decodeHtmlEntities(attributes.get('http-equiv') ?? '')
				.trim()
				.toLowerCase();
			if (httpEquiv === 'content-security-policy') {
				violations.push(
					'a <meta> Content-Security-Policy: the policy is a response header, set in one place'
				);
			} else if (httpEquiv === 'refresh') {
				violations.push('a <meta http-equiv="refresh"> element');
			}
		}
		if (tag === 'base') {
			violations.push('a <base> element');
		}
		for (const [name, value] of attributes) {
			if (name === 'style') {
				violations.push(`a style attribute on <${tag}>`);
			}
			if (name === 'srcdoc') {
				violations.push(`a srcdoc attribute on <${tag}>`);
			}
			if (/^on[a-z]+$/.test(name)) {
				violations.push(`an inline event handler (${name}) on <${tag}>`);
			}
			const normalized = normalizeUrl(value);
			if (/^javascript:/i.test(normalized)) {
				violations.push(`a javascript: URL in ${name} on <${tag}>`);
			} else if (
				URL_ATTRIBUTES.has(name) &&
				!loadingAttrs.has(name) &&
				/^data:/i.test(normalized)
			) {
				violations.push(`a data: URL in ${name} on <${tag}>`);
			}
		}
		if (tag === 'form' && attributes.has('action')) {
			const action = normalizeUrl(attributes.get('action') ?? '');
			if (!isSameOrigin(action)) {
				violations.push(`<form action="${action}"> submits outside the site's own origin`);
			}
		}
		if (attributes.has('formaction')) {
			const formaction = normalizeUrl(attributes.get('formaction') ?? '');
			if (!isSameOrigin(formaction)) {
				violations.push(
					`<${tag} formaction="${formaction}"> submits outside the site's own origin`
				);
			}
		}
		for (const name of loadingAttrs) {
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
 * Extracts the leading static text of a Svelte attribute value (decoded by Svelte's parser),
 * or `null` when the attribute starts with a dynamic expression or is boolean.
 *
 * @param {unknown} attrValue
 * @returns {string | null}
 */
function staticSvelteAttributePrefix(attrValue) {
	if (!Array.isArray(attrValue)) return null;
	let text = '';
	for (const chunk of attrValue) {
		if (
			chunk &&
			typeof chunk === 'object' &&
			'type' in chunk &&
			chunk.type === 'Text' &&
			'data' in chunk &&
			typeof chunk.data === 'string'
		) {
			text += chunk.data;
		} else {
			break;
		}
	}
	return text === '' ? null : text;
}

/**
 * Walks a Svelte AST node recursively.
 *
 * @param {unknown} node
 * @param {(node: Record<string, unknown>) => void} visit
 */
function walkSvelteAst(node, visit) {
	if (!node || typeof node !== 'object') return;
	const record = /** @type {Record<string, unknown>} */ (node);
	if (typeof record.type === 'string') visit(record);
	for (const value of Object.values(record)) {
		if (Array.isArray(value)) {
			for (const item of value) walkSvelteAst(item, visit);
		} else if (value && typeof value === 'object' && 'type' in value) {
			walkSvelteAst(value, visit);
		}
	}
}

/**
 * Every policy violation in a Svelte component's markup: a `style` attribute (including Svelte 5
 * `{style}` shorthand and unquoted `style=`), a `style:` directive, `{@html}`, `srcdoc`,
 * `<meta http-equiv="refresh">`, external form actions, or `javascript:`/`data:` URLs.
 * A `<style>` block is fine, because Svelte compiles it into the linked stylesheet.
 *
 * @param {string} source
 * @returns {string[]}
 */
export function findSvelteViolations(source) {
	/** @type {string[]} */
	const violations = [];
	/** @type {ReturnType<typeof parseSvelte>} */
	let ast;
	try {
		ast = parseSvelte(source, { modern: true });
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		return [`could not parse Svelte component: ${message}`];
	}

	walkSvelteAst(ast.fragment, (node) => {
		if (node.type === 'StyleDirective') {
			violations.push('a style: directive in the markup');
			return;
		}
		if (node.type === 'HtmlTag') {
			violations.push(
				'an {@html} tag: text from an endpoint or the server is never rendered as markup'
			);
			return;
		}
		if (!Array.isArray(node.attributes)) return;

		const tag = typeof node.name === 'string' ? node.name.toLowerCase() : '';
		for (const rawAttr of node.attributes) {
			if (!rawAttr || typeof rawAttr !== 'object' || !('type' in rawAttr)) continue;
			const attr = /** @type {Record<string, unknown>} */ (rawAttr);
			if (attr.type !== 'Attribute' || typeof attr.name !== 'string') continue;

			const name = attr.name.toLowerCase();
			if (name === 'style') {
				violations.push('a style attribute in the markup');
				continue;
			}
			if (name === 'srcdoc') {
				violations.push(`a srcdoc attribute on <${tag}>`);
				continue;
			}
			const prefix = staticSvelteAttributePrefix(attr.value);
			if (prefix === null) continue;

			if (tag === 'meta' && name === 'http-equiv') {
				const httpEquiv = decodeHtmlEntities(prefix).trim().toLowerCase();
				if (httpEquiv === 'content-security-policy') {
					violations.push(
						'a <meta> Content-Security-Policy: the policy is a response header, set in one place'
					);
				} else if (httpEquiv === 'refresh') {
					violations.push('a <meta http-equiv="refresh"> element');
				}
				continue;
			}

			const normalized = normalizeUrl(prefix);
			if (/^javascript:/i.test(normalized)) {
				violations.push(`a javascript: URL in ${name} on <${tag}>`);
				continue;
			}
			if (URL_ATTRIBUTES.has(name) && /^data:/i.test(normalized)) {
				violations.push(`a data: URL in ${name} on <${tag}>`);
				continue;
			}
			if (
				((tag === 'form' && name === 'action') || name === 'formaction') &&
				!isSameOrigin(normalized)
			) {
				violations.push(`<${tag} ${name}="${normalized}"> submits outside the site's own origin`);
			}
		}
	});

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
