#!/usr/bin/env node
/**
 * Moves the inline script SvelteKit writes into each built page to a file, so the console runs
 * under `script-src 'self'` (scripts/lib/boot-script.js says how). Runs after `vite build`.
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { externalizeBootScripts } from './lib/boot-script.js';
import { walk } from './lib/walk.js';

const BUILD = resolve(dirname(fileURLToPath(import.meta.url)), '../build');

let pages = 0;
const written = new Set();
for (const page of walk(BUILD, '.html')) {
	let result;
	try {
		result = externalizeBootScripts(readFileSync(page, 'utf8'));
	} catch (error) {
		console.error(`${relative(BUILD, page)}: ${error instanceof Error ? error.message : error}`);
		process.exit(1);
	}
	if (result.files.length === 0) continue;
	for (const file of result.files) {
		const target = join(BUILD, file.path);
		mkdirSync(dirname(target), { recursive: true });
		writeFileSync(target, file.content, 'utf8');
		written.add(file.path);
	}
	writeFileSync(page, result.html, 'utf8');
	pages += 1;
}

console.log(`Moved the boot script of ${pages} page(s) into ${written.size} file(s).`);
