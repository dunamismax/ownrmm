import { describe, expect, it } from 'vitest';
import { externalizeBootScripts } from './boot-script.js';
import { findHtmlViolations } from './inline-code.js';

const boot = (importPath = '/_app/immutable/entry/start.abc.js') => `
			<script>
				{
					__sveltekit_abc123 = { base: "", version: "1" };
					const element = document.currentScript.parentElement;
					import("${importPath}").then((kit) => kit.start(element));
				}
			</script>`;

const page = (body: string) =>
	`<!doctype html><html lang="en"><body><div>${body}</div></body></html>`;

describe('externalizeBootScripts', () => {
	it('moves the boot script to a file named for its content', () => {
		const { html, files } = externalizeBootScripts(page(boot()));
		expect(files).toHaveLength(1);
		const file = files[0];
		expect(file?.path).toMatch(/^_app\/immutable\/boot\.[0-9a-f]{16}\.js$/);
		expect(file?.content).toContain('__sveltekit_abc123');
		expect(file?.content).not.toContain('<script');
		expect(html).toContain(`<script src="/${file?.path}"></script>`);
		expect(findHtmlViolations(html)).toEqual([]);
	});

	it('gives the same content the same name and different content a different one', () => {
		const first = externalizeBootScripts(page(boot())).files[0]?.path;
		const again = externalizeBootScripts(page(boot())).files[0]?.path;
		const other = externalizeBootScripts(page(boot('/_app/immutable/entry/start.xyz.js'))).files[0]
			?.path;
		expect(again).toBe(first);
		expect(other).not.toBe(first);
	});

	it('leaves a page with no inline script alone', () => {
		const html = page('<script src="/_app/immutable/boot.0123456789abcdef.js"></script>');
		expect(externalizeBootScripts(html)).toEqual({ html, files: [] });
	});

	it('refuses an inline script that is not the boot script', () => {
		expect(() => externalizeBootScripts(page('<script>alert(1)</script>'))).toThrow(
			/not SvelteKit's boot script/
		);
	});

	it('refuses an inline script with attributes', () => {
		expect(() =>
			externalizeBootScripts(page('<script type="module">__sveltekit_x = 1</script>'))
		).toThrow(/has attributes/);
	});

	it('refuses a boot script that imports a relative path', () => {
		expect(() => externalizeBootScripts(page(boot('./_app/immutable/entry/start.abc.js')))).toThrow(
			/relative path/
		);
		expect(() =>
			externalizeBootScripts(page(boot('../_app/immutable/entry/start.abc.js')))
		).toThrow(/relative path/);
	});
});
