import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import tailwindcss from '@tailwindcss/vite';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';
import { announcerStyle } from './scripts/announcer-style.ts';

// SvelteKit 3 keeps its options here, not in svelte.config.js.
export default defineConfig({
	plugins: [
		announcerStyle(),
		tailwindcss(),
		sveltekit({
			compilerOptions: {
				// Runes mode for every OwnRMM component; libraries decide for themselves.
				runes: ({ filename }) =>
					filename.split(/[/\\]/).includes('node_modules') ? undefined : true
			},
			// The console is static files (D-8): prerendered pages, and 200.html for every route
			// that is only known in the browser. Nothing runs on Node in production.
			adapter: adapter({
				pages: 'build',
				assets: 'build',
				fallback: '200.html',
				precompress: false,
				strict: true
			}),
			// Styles are always linked, never inlined (AGENTS.md section 8, Web). The one inline
			// script SvelteKit writes is moved to a file by scripts/externalize-boot.js, and
			// scripts/check-csp.js fails the build if any inline script or style is left.
			inlineStyleThreshold: 0,
			// The console is always served from the root of its own origin, so every asset path is
			// absolute. scripts/externalize-boot.js relies on that.
			paths: { relative: false }
		})
	],
	resolve: {
		alias: {
			// Version 6.0.0 names a module file that it does not ship. This is the one that it does.
			'@xterm/headless': fileURLToPath(
				new URL('./node_modules/@xterm/headless/lib-headless/xterm-headless.mjs', import.meta.url)
			)
		}
	},
	// Which packages the browser gets, with their licenses. scripts/third-party-notices.js makes one text of it.
	build: { license: { fileName: 'licenses.json' } },
	test: {
		include: ['src/**/*.spec.ts', 'scripts/**/*.spec.ts']
	}
});
