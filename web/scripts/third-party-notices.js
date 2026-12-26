#!/usr/bin/env node
// Writes build/third-party-notices.txt from what the bundle really holds. The build fails if a text is missing, or if the
// license ledger names other packages.
import { existsSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { noticesOf, tailwindIn } from './lib/notices.js';

const WEB = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BUILD = join(WEB, 'build');
const LIST = join(BUILD, 'licenses.json');
const TEXTS = join(WEB, 'scripts', 'lib', 'license-texts');

/** @type {import('./lib/notices.js').Package[]} */
const packages = JSON.parse(readFileSync(LIST, 'utf8'));
for (const one of packages) {
	// A package that forgot its license file.
	const own = join(TEXTS, `${one.name.replace('/', '+')}@${one.version}.txt`);
	if (!one.text?.trim() && existsSync(own)) one.text = readFileSync(own, 'utf8');
}

const stylesheets = readdirSync(BUILD, { recursive: true, encoding: 'utf8' })
	.filter((path) => path.endsWith('.css'))
	.map((path) => readFileSync(join(BUILD, path), 'utf8'));
const tailwind = tailwindIn(stylesheets);
if (tailwind) {
	const folder = join(WEB, 'node_modules', 'tailwindcss');
	const { version, license } = JSON.parse(readFileSync(join(folder, 'package.json'), 'utf8'));
	if (version !== tailwind)
		throw new Error(`the stylesheet is of tailwindcss ${tailwind}, and ${version} is installed`);
	packages.push({
		name: 'tailwindcss',
		version,
		identifier: license,
		text: readFileSync(join(folder, 'LICENSE'), 'utf8')
	});
}

const ledger = readFileSync(join(WEB, '..', 'licenses', 'web-packages.md'), 'utf8');
writeFileSync(join(BUILD, 'third-party-notices.txt'), noticesOf(packages, ledger));
rmSync(LIST);
console.log(`Notices of ${packages.length} packages written to build/third-party-notices.txt.`);
