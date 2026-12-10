/**
 * SvelteKit writes one inline <script> into every page to start the app, and a strict
 * Content-Security-Policy (`script-src 'self'`) refuses inline scripts. This moves that script
 * into a file named for its content, and leaves a <script src> in its place.
 *
 * It stays a classic script on purpose: the code uses `document.currentScript` and assigns a
 * global, and both work unchanged in a classic external script, so nothing in SvelteKit's code
 * is rewritten. Every path in it must be absolute (`paths.relative: false` in vite.config.ts),
 * because a relative import in an external script resolves against the script, not the page.
 */

import { createHash } from 'node:crypto';

const INLINE_SCRIPT = /<script((?:"[^"]*"|'[^']*'|[^>"'])*)>([\s\S]*?)<\/script>/gi;

/** The directory, under the build root, that boot scripts are written to. */
export const BOOT_DIRECTORY = '_app/immutable';

/**
 * @param {string} html One built page.
 * @returns {{ html: string, files: Array<{ path: string, content: string }> }} The page with
 *   every inline script replaced, and the files to write beside it (paths from the build root).
 */
export function externalizeBootScripts(html) {
	/** @type {Array<{ path: string, content: string }>} */
	const files = [];
	const rewritten = html.replace(INLINE_SCRIPT, (whole, attributeText, body) => {
		if (/(^|\s)src\s*=/i.test(attributeText)) return whole;
		if (attributeText.trim() !== '') {
			throw new Error(
				`an inline <script> has attributes (${attributeText.trim()}); only SvelteKit's own is expected`
			);
		}
		const content = `${body.trim()}\n`;
		if (!content.includes('__sveltekit_')) {
			throw new Error(
				"an inline <script> is not SvelteKit's boot script; nothing else may be inlined"
			);
		}
		if (/import\(\s*["']\.{1,2}\//.test(content)) {
			throw new Error(
				'the boot script imports a relative path; set paths.relative to false in vite.config.ts'
			);
		}
		const hash = createHash('sha256').update(content).digest('hex').slice(0, 16);
		const path = `${BOOT_DIRECTORY}/boot.${hash}.js`;
		if (!files.some((file) => file.path === path)) files.push({ path, content });
		return `<script src="/${path}"></script>`;
	});
	return { html: rewritten, files };
}
