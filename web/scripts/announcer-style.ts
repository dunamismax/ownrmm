import type { Plugin } from 'vite';

const ROOT_COMPONENT = '/@sveltejs/kit/src/runtime/components/root.svelte';
const INLINE_STYLE = /(\bid="svelte-announcer"[^>]*?)\s+style="[^"]*"/;

/**
 * SvelteKit writes its route announcer with a `style="..."` attribute, which the
 * Content-Security-Policy (`style-src 'self'`) refuses. This removes the attribute before the
 * component is compiled; the same rules live in src/app.css under `#svelte-announcer`. If
 * SvelteKit changes the markup, the build fails here rather than shipping an inline style.
 */
export function announcerStyle(): Plugin {
	return {
		name: 'ownrmm:announcer-style',
		enforce: 'pre',
		transform(code, id) {
			if (!id.split('?')[0]?.replaceAll('\\', '/').endsWith(ROOT_COMPONENT)) return null;
			if (!INLINE_STYLE.test(code)) {
				if (!code.includes('svelte-announcer') || /style=/.test(code)) {
					this.error(
						"SvelteKit's route announcer no longer matches scripts/announcer-style.ts; update it"
					);
				}
				return null;
			}
			return { code: code.replace(INLINE_STYLE, '$1'), map: null };
		}
	};
}
