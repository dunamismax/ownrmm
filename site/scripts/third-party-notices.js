#!/usr/bin/env node
// Writes build/third-party-notices.txt. The site ships no script, so the one thing of others in it is the base style sheet of
// Tailwind CSS, whose license asks that its text goes with every copy.
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { walk } from './lib/walk.js';

const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BUILD = join(SITE, 'build');
const folder = join(SITE, 'node_modules', 'tailwindcss');

const { version, license } = JSON.parse(readFileSync(join(folder, 'package.json'), 'utf8'));
const isInside = [...walk(BUILD, '.css')].some((file) =>
	readFileSync(file, 'utf8').includes(`/*! tailwindcss v${version} `)
);
if (!isInside) {
	console.error(
		`No stylesheet of the build says that it is of tailwindcss ${version}: look again at what the site contains.`
	);
	process.exit(1);
}
writeFileSync(
	join(BUILD, 'third-party-notices.txt'),
	`The stylesheet of this site contains the base styles of Tailwind CSS.\n\ntailwindcss ${version} (${license})\n\n${readFileSync(join(folder, 'LICENSE'), 'utf8').trim()}\n`
);
console.log('Notices written to build/third-party-notices.txt.');
