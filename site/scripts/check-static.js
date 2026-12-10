#!/usr/bin/env node
/**
 * Fails the build unless build/ is a site with no JavaScript (D-8): no script file, and no page
 * that holds, loads or could run one. It also requires every page to be a real prerendered page,
 * not an empty shell that would need a script to fill it.
 */

import { existsSync, readFileSync } from 'node:fs';
import { dirname, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { findScriptInHtml, isScriptFile } from './lib/no-script.js';
import { walk } from './lib/walk.js';

const BUILD = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'build');

if (!existsSync(BUILD)) {
	console.error('No build/ directory: run `vite build` first.');
	process.exit(1);
}

const problems = [];
let pages = 0;
for (const file of walk(BUILD, '')) {
	const path = relative(BUILD, file);
	if (isScriptFile(path)) problems.push(`${path}: a script file is in the build`);
	if (!path.endsWith('.html')) continue;
	pages += 1;
	const html = readFileSync(file, 'utf8');
	for (const found of findScriptInHtml(html)) problems.push(`${path}: ${found}`);
	if (!/<h1[\s>]/i.test(html)) problems.push(`${path}: no <h1>, so the page was not prerendered`);
}
if (pages === 0) problems.push('no page was built');

if (problems.length > 0) {
	console.error('The no-JavaScript check FAILED:');
	for (const problem of problems) console.error(`  - ${problem}`);
	process.exit(1);
}

console.log(
	`No-JavaScript check passed: ${pages} page(s), no script file and no script in any page.`
);
