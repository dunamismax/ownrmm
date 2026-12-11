#!/usr/bin/env node
/**
 * Draws every OwnRMM brand asset and writes each one where it is used.
 *
 *   node docs/brand/draw.mjs
 *
 * The SVGs are written by this script alone: plain shapes, no font, no <style>, no script, so
 * they render the same everywhere and pass the site's Content-Security-Policy as images. The
 * PNG and ICO files are rendered from them with rsvg-convert and ImageMagick (`magick`). The
 * social card is the one asset with set text, in JetBrains Mono, which must be installed for
 * rsvg-convert to find (docs/brand/README.md).
 */

import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const BRAND = join(ROOT, 'docs', 'brand');
const SITE = join(ROOT, 'site', 'static');
const CONSOLE = join(ROOT, 'web', 'static');

const light = {
	ink: '#101a34',
	blue: '#2056ed',
	grid: '#adc3ed',
	surface: '#f6f9ff',
	trace: '#567ff9'
};
const dark = {
	ink: '#f1f5ff',
	blue: '#81a6ff',
	grid: '#415780',
	surface: '#0c1529',
	trace: '#659aff'
};
const svg = (w, h, body) =>
	`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}">${body}</svg>\n`;
const group = (transform, body) => `<g transform="${transform}">${body}</g>`;
const path = (d, fill, attrs = '') => `<path fill="${fill}" d="${d}" ${attrs}/>`;
const rect = (x, y, w, h, r, fill) =>
	`<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${r}" fill="${fill}"/>`;
const repeat = (count, draw) => Array.from({ length: count }, (_, i) => draw(i)).join('');

// Three separated facets share a hexagonal counter. Keep the cuts open at favicon sizes.
function mark(color) {
	return path(
		'M4 12 24 1 44 12 34 17.5 24 12 14 17.5Z M2 15 12 20.5V31.5L22 37V48L2 37Z M46 15V37L26 48V37L36 31.5V20.5Z',
		color
	);
}
function tile(inset, radius) {
	return svg(
		64,
		64,
		rect(0, 0, 64, 64, radius, light.blue) +
			group(`translate(${inset} ${inset}) scale(${(64 - inset * 2) / 48})`, mark('#fff'))
	);
}

// The letters are outlines, so the lockup never requires a font.
function wordmark(p) {
	const m = 'M0 40V8H10L18 27 26 8H36V40H28V21L20.5 39H15.5L8 21V40Z';
	return (
		mark(p.blue) +
		group(
			'translate(58 0)',
			[
				path(
					'M16 7.5C-5.5 7.5-5.5 40.5 16 40.5S37.5 7.5 16 7.5ZM16 14.5C26.5 14.5 26.5 33.5 16 33.5S5.5 14.5 16 14.5Z',
					p.ink,
					'fill-rule="evenodd"'
				),
				path('M33 16H41L44.5 31 48.5 16H55L59 31 62.5 16H70L63 40H55.5L51.5 26 47.5 40H40Z', p.ink),
				path(
					'M72 40V16H79.5V19Q82 15.5 87 15.5Q96 15.5 96 25V40H88V27Q88 22 84 22Q80 22 80 27V40Z',
					p.ink
				),
				path(
					'M100 40V8H114C128 8 130 24 121 28L128 40H119L113 30H108V40ZM108 15V23H114C120 23 120 15 114 15Z',
					p.ink,
					'fill-rule="evenodd"'
				),
				group('translate(130 0)', path(m, p.ink)),
				group('translate(170 0)', path(m, p.ink))
			].join('')
		)
	);
}

function gradient(id, colors) {
	return `<linearGradient id="${id}">${colors.map((c, i) => `<stop offset="${i / (colors.length - 1)}" stop-color="${c}"/>`).join('')}</linearGradient>`;
}
function materials(p) {
	return `<defs>
		${gradient('lid', p === light ? ['#e4ecff', '#ffffff', '#f5f8ff'] : ['#819acb', '#e7efff', '#bbcef7'])}
		${gradient('front', ['#b5c8ee', '#f3f7ff', '#dee8ff', '#c2d3fa'])}
		${gradient('side', ['#93afe8', '#698bcf', '#9db8ed'])}
		${gradient('core', ['#173bc7', '#498cff', '#2456ff', '#1437bb', '#4378ff'])}
		${gradient('display', ['#122658', '#1944ab'])}
		${gradient('edge', ['#5184ff', '#9ce9ff', '#4977ff', '#2159ff', '#50baff'])}
		<radialGradient id="pool"><stop stop-color="#275aff" stop-opacity=".33"/><stop offset="1" stop-color="#275aff" stop-opacity="0"/></radialGradient>
		<radialGradient id="fade"><stop offset=".46" stop-color="white"/><stop offset="1" stop-color="black"/></radialGradient>
		<mask id="bounds"><rect width="720" height="550" fill="url(#fade)"/></mask>
	</defs>`;
}

// Project two square axes onto the page, then round the corners of each enclosure.
const floor = 'matrix(1 .52 -1 .52 0 0)';
const face = 'matrix(1 .52 0 1 0 0)';
const flank = 'matrix(1 -.52 0 1 0 0)';
function chassis(width, height, radius, blue = false) {
	const y = width * 0.52;
	const top = blue ? 'url(#core)' : 'url(#lid)';
	const shell = blue ? 'url(#core)' : 'url(#front)';
	const wall = blue ? 'url(#core)' : 'url(#side)';
	const r = radius,
		a = width - r,
		b = y - r * 0.52;
	const edge = `M-${width} 0 Q-${width} ${r * 0.52} -${a} ${r * 0.52} L-${r} ${b} Q0 ${y + r * 0.52} ${r} ${b} L${a} ${r * 0.52} Q${width} ${r * 0.52} ${width} 0`;
	const panel = `${edge}v${height} Q${width} ${height + r * 0.52} ${a} ${height + r * 0.52} L${r} ${height + b} Q0 ${height + y + r * 0.52} -${r} ${height + b} L-${a} ${height + r * 0.52} Q-${width} ${height + r * 0.52} -${width} ${height}Z`;
	return (
		path(panel, shell) +
		path(
			`M0 ${y}L${a} ${r * 0.52} Q${width} ${r * 0.52} ${width} 0v${height} Q${width} ${height + r * 0.52} ${a} ${height + r * 0.52} L${r} ${height + b} Q${r / 2} ${height + y} 0 ${height + y}Z`,
			wall
		) +
		group(floor, rect(-width / 2, -width / 2, width, width, r, top)) +
		path(edge, 'none', `stroke="${blue ? '#86c6ff' : '#fff'}" stroke-width="1.8"`)
	);
}

function blade(y, lid) {
	return group(
		`translate(360 ${y})`,
		[
			group('translate(0 36)', chassis(145, 16, 11, true)),
			group(
				'translate(0 47)',
				path('M-142 2 0 75 142 2', 'none', 'stroke="url(#edge)" stroke-width="4"')
			),
			chassis(158, 38, 12),
			group(
				'translate(-158 0) ' + face,
				rect(16, 13, 64, 12, 5, '#99b3e9') +
					rect(17, 14, 62, 9, 4, '#1a3978') +
					rect(20, 16, 45, 5, 2, '#4584ff') +
					rect(20, 16, 32, 4, 2, '#8eeaff') +
					repeat(3, (i) => rect(107 + i * 12, 15, 6, 7, 3, i === 0 ? '#1f52ee' : '#7f9ddb'))
			),
			group(
				'translate(0 82.16) ' + flank,
				repeat(23, (i) => rect(21 + 5 * i, 10, 2.6, 17, 1.3, '#4669ad'))
			),
			lid
				? group(
						floor,
						group('translate(-34 -34) scale(1.4)', mark(light.blue)) +
							repeat(
								4,
								(i) =>
									`<circle cx="${i % 2 ? 65 : -65}" cy="${i < 2 ? 65 : -65}" r="1.8" fill="#a2bbec"/>`
							)
					)
				: ''
		].join('')
	);
}

function grid(p) {
	return `<g mask="url(#bounds)">
		<g stroke="${p.grid}" stroke-width=".85" opacity=".65">
			${repeat(29, (i) => path(`M0 ${i * 34 - 390}l720 374.4M720 ${i * 34 - 390}l-720 374.4`, 'none'))}
		</g>
		${repeat(7, (i) => repeat(9, (j) => path(`M${j * 98 + 1} ${i * 102 + 1}h8m-4 -4v8`, 'none', `stroke="${p.grid}" stroke-width="1.5"`)))}
	</g>`;
}
const pool = (x, y, w) =>
	`<ellipse cx="${x}" cy="${y}" rx="${w}" ry="${w * 0.55}" fill="url(#pool)"/>`;
function network(p) {
	const trace =
		'M124 167l-40 21v35l167 87M595 167l39 21v35l-167 87M142 407l218-114 218 114M253 354l107 56 107-56M360 410v44';
	return (
		grid(p) +
		pool(360, 318, 247) +
		path(trace, 'none', `stroke="${p.trace}" stroke-width="2.5" stroke-linejoin="round"`) +
		[
			[84, 223],
			[634, 223],
			[360, 454],
			[209, 372],
			[511, 372],
			[166, 266],
			[554, 265]
		]
			.map(
				([x, y]) =>
					`<circle cx="${x}" cy="${y}" r="5" fill="${p.surface}" stroke="${p.trace}" stroke-width="3"/>`
			)
			.join('')
	);
}
// A small managed machine on a stand, like the laptop and the monitor.
function node(x, y) {
	return (
		pool(x, y + 8, 75) +
		group(
			`translate(${x} ${y})`,
			chassis(53, 9, 6) +
				group(
					'translate(0 -34)',
					chassis(34, 35, 4, true) +
						group(floor, rect(-17, -17, 34, 34, 4, '#5f97ff')) +
						group('translate(-34 0) ' + face, rect(8, 20, 8, 4, 2, '#95efff'))
				)
		)
	);
}
function laptop() {
	return (
		pool(132, 436, 106) +
		group(
			'translate(132 414)',
			[
				group(
					'matrix(1 .52 -1 .52 0 0)',
					rect(-55, -37, 110, 74, 5, '#859ed4') +
						rect(-59, -41, 110, 74, 5, '#dce7ff') +
						rect(-50, -35, 92, 42, 3, '#88a4dd') +
						repeat(4, (i) => repeat(10, (j) => rect(j * 9 - 48, i * 10 - 33, 7, 7, 1, '#486cba'))) +
						rect(-21, 10, 36, 19, 2, '#afc5ef')
				),
				group(
					'translate(-18 -52) ' + face,
					rect(-4, -79, 111, 82, 6, '#9eb6e4') +
						rect(0, -80, 110, 82, 6, '#eef5ff') +
						rect(5, -75, 100, 71, 4, 'url(#display)') +
						path('M18 -58l9 7 -9 7M33 -44h13', 'none', 'stroke="white" stroke-width="3"') +
						rect(18, -32, 69, 3, 1, '#659eff') +
						rect(18, -23, 42, 3, 1, '#659eff')
				)
			].join('')
		)
	);
}
function monitor() {
	return (
		pool(586, 432, 100) +
		group(
			'translate(586 425)',
			[
				group(floor, rect(-25, -25, 50, 50, 4, '#8ca9de') + rect(-28, -28, 50, 50, 4, '#d9e6ff')),
				group(
					flank,
					rect(-10, -43, 20, 43, 2, 'url(#side)') +
						rect(-66, -119, 126, 91, 6, '#8ea9de') +
						rect(-61, -115, 126, 91, 6, '#f3f7ff') +
						rect(-56, -110, 116, 75, 4, 'url(#display)') +
						repeat(4, (i) => rect(-46, -54 - i * 13, 96, 1, 0, '#3761ba')) +
						path(
							'M-46 -72h18l9 -12 13 30 14 -40 12 28 7 -6h22',
							'none',
							'stroke="#90edff" stroke-width="3" stroke-linejoin="round"'
						) +
						rect(-4, -31, 12, 3, 1, '#6e94d8')
				)
			].join('')
		)
	);
}
function diagram(p) {
	return (
		materials(p) +
		network(p) +
		node(124, 159) +
		node(595, 159) +
		blade(271, false) +
		blade(214, false) +
		blade(157, true) +
		laptop() +
		monitor()
	);
}
function banner(p) {
	return svg(
		1280,
		360,
		rect(0, 0, 1280, 360, 24, p.surface) +
			group('translate(718 -34) scale(.8)', diagram(p)) +
			group('translate(84 122) scale(2.35)', wordmark(p))
	);
}
function social(p) {
	return svg(
		1200,
		630,
		rect(0, 0, 1200, 630, 0, p.surface) +
			group('translate(524 58) scale(.94)', diagram(p)) +
			group('translate(66 189) scale(1.7)', wordmark(p)) +
			`<g font-family="JetBrainsMono Nerd Font, JetBrains Mono, monospace" fill="${p.ink}">
			<text x="70" y="353" font-size="30">Self-hosted RMM</text>
			<text x="70" y="395" font-size="30">for Windows.</text>
			<text x="70" y="533" font-size="22" fill="${p.blue}">ownrmm.com</text>
		</g>`
	);
}
const svgs = {
	'favicon.svg': tile(8, 14),
	'icon-maskable.svg': tile(12, 0),
	'social-card.svg': social(dark)
};
for (const [scheme, p] of Object.entries({ light, dark })) {
	svgs[`mark-${scheme}.svg`] = svg(48, 48, mark(p.blue));
	svgs[`wordmark-${scheme}.svg`] = svg(264, 48, wordmark(p));
	svgs[`hero-${scheme}.svg`] = svg(720, 550, diagram(p));
	svgs[`banner-${scheme}.svg`] = banner(p);
}
for (const [name, body] of Object.entries(svgs)) writeFileSync(join(BRAND, name), body);

const rsvg = (src, width, out) =>
	execFileSync('rsvg-convert', ['-w', String(width), join(BRAND, src), '-o', out]);

const scratch = mkdtempSync(join(tmpdir(), 'ownrmm-brand-'));
try {
	rsvg('social-card.svg', 1200, join(BRAND, 'social-card.png'));
	rsvg('icon-maskable.svg', 512, join(BRAND, 'icon-512.png'));
	rsvg('icon-maskable.svg', 180, join(scratch, 'apple-touch-icon.png'));
	const sizes = [16, 32, 48].map((s) => {
		const out = join(scratch, `favicon-${s}.png`);
		rsvg('favicon.svg', s, out);
		return out;
	});
	execFileSync('magick', [...sizes, join(scratch, 'favicon.ico')]);

	for (const dir of [SITE, CONSOLE]) {
		writeFileSync(join(dir, 'favicon.svg'), svgs['favicon.svg']);
		execFileSync('cp', [join(scratch, 'favicon.ico'), join(scratch, 'apple-touch-icon.png'), dir]);
	}
	for (const name of [
		'wordmark-light.svg',
		'wordmark-dark.svg',
		'hero-light.svg',
		'hero-dark.svg'
	]) {
		writeFileSync(join(SITE, name), svgs[name]);
		if (name.startsWith('wordmark')) writeFileSync(join(CONSOLE, name), svgs[name]);
	}
	// The site's og:image: the same file, served from its own origin.
	execFileSync('cp', [join(BRAND, 'social-card.png'), SITE]);
} finally {
	rmSync(scratch, { recursive: true, force: true });
}

console.log('Drew the brand assets into docs/brand/, site/static/ and web/static/.');
