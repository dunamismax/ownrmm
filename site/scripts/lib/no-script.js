/**
 * What "ships no JavaScript" means, as checks on the build (D-8).
 *
 * Pure functions, so scripts/lib/no-script.spec.ts can prove each one finds what it should.
 */

/** File extensions that hold, or point at, script. */
const SCRIPT_FILE = /\.(?:m?js|cjs|map|wasm)$/i;

/**
 * @param {string} path a file's path inside build/
 * @returns {boolean} whether the file is script, or exists only for script
 */
export function isScriptFile(path) {
	// SvelteKit serializes server load data for client navigation. It duplicates the guides.
	return SCRIPT_FILE.test(path) || /(?:^|[/\\])__data\.json$/.test(path);
}

/**
 * @param {string} html one built page
 * @returns {string[]} what in it is, loads or runs script
 */
export function findScriptInHtml(html) {
	const found = [];
	if (/<script[\s>]/i.test(html)) found.push('a <script> element');
	if (/<link\b[^>]*\brel\s*=\s*["']?[^"'>]*(?:modulepreload|preload|prefetch)/i.test(html)) {
		found.push('a <link> that preloads something');
	}
	if (/<[a-z][^>]*\son[a-z]+\s*=/i.test(html)) found.push('an inline event handler');
	if (/\b(?:href|src|action)\s*=\s*["']?\s*javascript:/i.test(html))
		found.push('a javascript: URL');
	if (/<(?:iframe|object|embed|form)[\s>]/i.test(html)) {
		found.push('an <iframe>, <object>, <embed> or <form>, which the policy refuses');
	}
	return found;
}
