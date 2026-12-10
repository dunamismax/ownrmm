#!/usr/bin/env node
/**
 * Removes every script from build/ (D-8: the public site ships no JavaScript).
 *
 * With the client turned off (src/routes/+layout.ts) no page refers to a script, but Vite still
 * builds the client bundle and the adapter still copies it. Nothing would ever request those
 * files; this removes them, and the directories they leave empty, so that what is deployed holds
 * no script at all. scripts/check-static.js then proves it.
 */

import { existsSync, readdirSync, rmSync, rmdirSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isScriptFile } from './lib/no-script.js';
import { walk } from './lib/walk.js';

const BUILD = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'build');

if (!existsSync(BUILD)) {
	console.error('No build/ directory: run `vite build` first.');
	process.exit(1);
}

let removed = 0;
for (const file of walk(BUILD, '')) {
	const path = relative(BUILD, file);
	// version.json is read only by the client router, which the site does not have.
	if (isScriptFile(path) || path === join('_app', 'version.json')) {
		rmSync(file);
		removed += 1;
	}
}

/**
 * Removes directories that are now empty, deepest first.
 *
 * @param {string} directory
 */
function prune(directory) {
	for (const entry of readdirSync(directory, { withFileTypes: true })) {
		if (entry.isDirectory()) prune(join(directory, entry.name));
	}
	if (directory !== BUILD && readdirSync(directory).length === 0) rmdirSync(directory);
}
prune(BUILD);

console.log(`Removed ${removed} script file(s) from build/.`);
