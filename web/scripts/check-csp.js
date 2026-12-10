#!/usr/bin/env node
/**
 * The build's Content-Security-Policy check (AGENTS.md section 8, Web). Fails the build when:
 *
 *   - a built page has an inline script, an inline style, a style attribute, an inline event
 *     handler, or loads anything from another origin;
 *   - a built stylesheet reaches another origin or uses a data: URL;
 *   - a Svelte component has a style attribute, a style: directive or an {@html} tag.
 *
 * The browser tests are the second line: they fail on any Content-Security-Policy message in the
 * console (e2e/placeholder.e2e.ts).
 */

import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { findCssViolations, findHtmlViolations, findSvelteViolations } from './lib/inline-code.js';
import { walk } from './lib/walk.js';

const WEB = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BUILD = join(WEB, 'build');
const SOURCE = join(WEB, 'src');

if (!existsSync(BUILD)) {
	console.error('No build/ directory: run `vite build` first.');
	process.exit(1);
}

/** @type {string[]} */
const problems = [];
/**
 * @param {string} file
 * @param {string[]} violations
 */
function report(file, violations) {
	for (const violation of violations) problems.push(`${relative(WEB, file)}: ${violation}`);
}

const pages = walk(BUILD, '.html');
if (pages.length === 0) problems.push('build/ holds no HTML page');
for (const file of pages) report(file, findHtmlViolations(readFileSync(file, 'utf8')));
for (const file of walk(BUILD, '.css')) report(file, findCssViolations(readFileSync(file, 'utf8')));
for (const file of walk(SOURCE, '.svelte'))
	report(file, findSvelteViolations(readFileSync(file, 'utf8')));

if (problems.length > 0) {
	console.error('The Content-Security-Policy check FAILED:');
	for (const problem of problems) console.error(`  - ${problem}`);
	process.exit(1);
}

console.log(
	`Content-Security-Policy check passed: ${pages.length} page(s), no inline script or style.`
);
