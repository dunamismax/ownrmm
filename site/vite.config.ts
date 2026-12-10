import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vitest/config';

// SvelteKit 3 keeps its options here, not in svelte.config.js.
export default defineConfig({
	plugins: [
		tailwindcss(),
		sveltekit({
			compilerOptions: {
				// Runes mode for every OwnRMM component; libraries decide for themselves.
				runes: ({ filename }) =>
					filename.split(/[/\\]/).includes('node_modules') ? undefined : true
			},
			// The public site is prerendered files and nothing else (D-8): every route is written
			// at build time, there is no fallback page, and src/routes/+layout.ts turns the
			// client off, so no page loads a script.
			adapter: adapter({
				pages: 'build',
				assets: 'build',
				precompress: false,
				strict: true
			}),
			// Styles are always linked, never inlined (AGENTS.md section 8, Web).
			inlineStyleThreshold: 0,
			// The site is always served from the root of its own origin.
			paths: { relative: false }
		})
	],
	test: {
		include: ['src/**/*.spec.ts', 'scripts/**/*.spec.ts']
	}
});
