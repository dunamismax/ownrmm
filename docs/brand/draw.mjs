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

const LIGHT = {
	ink: '#1b2433',
	muted: '#5b6b82',
	line: '#c6cfdb',
	panel: '#ffffff',
	soft: '#eef2f7',
	mint: '#14935f',
	amber: '#b8730a',
	blue: '#2f6fd6',
	off: '#9aa6b8',
	grid: '#d3dae4'
};
const DARK = {
	ink: '#e8edf5',
	muted: '#8c9ab0',
	line: '#34415a',
	panel: '#18212f',
	soft: '#1e2938',
	mint: '#3ddc97',
	amber: '#f5b84a',
	blue: '#6ea8fe',
	off: '#5b6b82',
	grid: '#253043'
};
const TILE = '#18212f';
const ICE = '#e8edf5';
const MINT = '#3ddc97';
const NS = 'xmlns="http://www.w3.org/2000/svg"';

/** A number with at most two decimals and no trailing zeros. */
const n = (v) => String(Number(v.toFixed(2)));
const rad = (deg) => (deg * Math.PI) / 180;

// ------------------------------------------------------------------ the mark
// A ring with a gap at the upper right, and a dot in the gap: the server you own, and an agent
// that is online.
function mark(cx, cy, r, sw, dotR, ring, dot, gapHalf = 40, ang = -45) {
	const a0 = rad(ang + gapHalf);
	const a1 = rad(ang - gapHalf + 360);
	const [x0, y0] = [cx + r * Math.cos(a0), cy + r * Math.sin(a0)];
	const [x1, y1] = [cx + r * Math.cos(a1), cy + r * Math.sin(a1)];
	const [dx, dy] = [cx + r * Math.cos(rad(ang)), cy + r * Math.sin(rad(ang))];
	return (
		`<path d="M${n(x0)} ${n(y0)}A${n(r)} ${n(r)} 0 1 1 ${n(x1)} ${n(y1)}" fill="none" ` +
		`stroke="${ring}" stroke-width="${n(sw)}" stroke-linecap="round"/>` +
		`<circle cx="${n(dx)}" cy="${n(dy)}" r="${n(dotR)}" fill="${dot}"/>`
	);
}

function tileSvg(size = 64, rounded = true, scale = 1) {
	const s = size / 64;
	const rx = rounded ? ` rx="${n(14 * s)}"` : '';
	const inner = mark(32 * s, 32 * s, 14.5 * s * scale, 7 * s * scale, 5.4 * s * scale, ICE, MINT);
	return (
		`<svg ${NS} viewBox="0 0 ${size} ${size}">` +
		`<rect width="${size}" height="${size}"${rx} fill="${TILE}"/>${inner}</svg>\n`
	);
}

const bareSvg = (p) =>
	`<svg ${NS} viewBox="0 0 48 48">${mark(24, 24, 17, 8, 6.2, p.ink, p.mint)}</svg>\n`;

// ------------------------------------------------------------------ the wordmark
// Monoline letters on a 56-unit line: cap height 8 to 48, x-height from 20.
const STROKE = 7;
const LETTERS = [
	'M50 20 L58.5 48 L67 27 L75.5 48 L84 20', // w
	'M95 48 V20 M95 33 A11.5 11.5 0 0 1 118 33 V48', // n
	'M133 48 V8 H146 A11 11 0 0 1 146 30 H133 M146 30 L159 48', // R
	'M172 48 V8 L190 33 L208 8 V48', // M
	'M222 48 V8 L240 33 L258 8 V48' // M
];

function wordmark(p, tx = 0, ty = 0, s = 1) {
	const paths = LETTERS.map((d) => `<path d="${d}"/>`).join('');
	return (
		`<g transform="translate(${n(tx)} ${n(ty)}) scale(${n(s)})">` +
		mark(20, 28, 16.5, STROKE, 5.6, p.ink, p.mint, 38) +
		`<g fill="none" stroke="${p.ink}" stroke-width="${STROKE}" stroke-linejoin="round">${paths}</g></g>`
	);
}

const wordmarkSvg = (p) =>
	`<svg ${NS} viewBox="-4 0 266 56" role="img" aria-label="OwnRMM">` +
	`<title>OwnRMM</title>${wordmark(p)}</svg>\n`;

// ------------------------------------------------------------------ devices
const card = (cx, cy, w, h, p) =>
	`<rect x="${n(cx - w / 2)}" y="${n(cy - h / 2)}" width="${n(w)}" height="${n(h)}" rx="10" ` +
	`fill="${p.panel}" stroke="${p.line}" stroke-width="2"/>`;

const strokes = (p, inner) =>
	`<g fill="none" stroke="${p.ink}" stroke-width="3" stroke-linecap="round" ` +
	`stroke-linejoin="round">${inner}</g>`;

const GLYPHS = {
	laptop: (cx, cy, p) =>
		strokes(
			p,
			`<rect x="${n(cx - 17)}" y="${n(cy - 14)}" width="34" height="22" rx="3"/>` +
				`<path d="M${n(cx - 24)} ${n(cy + 13)}H${n(cx + 24)}"/>`
		),
	desktop: (cx, cy, p) =>
		strokes(
			p,
			`<rect x="${n(cx - 19)}" y="${n(cy - 16)}" width="38" height="25" rx="3"/>` +
				`<path d="M${n(cx)} ${n(cy + 9)}V${n(cy + 15)}M${n(cx - 9)} ${n(cy + 15)}H${n(cx + 9)}"/>`
		),
	server: (cx, cy, p) =>
		strokes(
			p,
			`<rect x="${n(cx - 20)}" y="${n(cy - 15)}" width="40" height="13" rx="3"/>` +
				`<rect x="${n(cx - 20)}" y="${n(cy + 2)}" width="40" height="13" rx="3"/>` +
				`<path d="M${n(cx + 2)} ${n(cy - 8.5)}H${n(cx + 13)}M${n(cx + 2)} ${n(cy + 8.5)}H${n(cx + 13)}"/>`
		) +
		`<circle cx="${n(cx - 12)}" cy="${n(cy - 8.5)}" r="2.2" fill="${p.mint}"/>` +
		`<circle cx="${n(cx - 12)}" cy="${n(cy + 8.5)}" r="2.2" fill="${p.mint}"/>`,
	tower: (cx, cy, p) =>
		strokes(
			p,
			`<rect x="${n(cx - 11)}" y="${n(cy - 17)}" width="22" height="34" rx="3"/>` +
				`<path d="M${n(cx - 5)} ${n(cy - 9)}H${n(cx + 5)}M${n(cx - 5)} ${n(cy - 3)}H${n(cx + 5)}"/>` +
				`<circle cx="${n(cx)}" cy="${n(cy + 9)}" r="2.5"/>`
		)
};

const statusDot = (x, y, colour, p) =>
	`<circle cx="${n(x)}" cy="${n(y)}" r="7.5" fill="${p.panel}"/>` +
	`<circle cx="${n(x)}" cy="${n(y)}" r="5" fill="${colour}"/>`;

/** The console: a browser window with a device list and a chart. */
function browser(cx, cy, p) {
	const [w, h] = [132, 84];
	const [x, y] = [cx - w / 2, cy - h / 2];
	let out =
		`<rect x="${n(x)}" y="${n(y)}" width="${w}" height="${h}" rx="10" fill="${p.panel}" stroke="${p.line}" stroke-width="2"/>` +
		`<path d="M${n(x)} ${n(y + 20)}H${n(x + w)}" stroke="${p.line}" stroke-width="2"/>`;
	for (let i = 0; i < 3; i += 1) {
		out += `<circle cx="${n(x + 13 + i * 10)}" cy="${n(y + 10)}" r="3" fill="${p.line}"/>`;
	}
	for (let i = 0; i < 3; i += 1) {
		const ry = y + 34 + i * 14;
		out +=
			`<circle cx="${n(x + 18)}" cy="${n(ry)}" r="3.5" fill="${i === 1 ? p.amber : p.mint}"/>` +
			`<path d="M${n(x + 28)} ${n(ry)}H${n(x + 54)}" stroke="${p.muted}" stroke-width="3" stroke-linecap="round"/>`;
	}
	[16, 26, 20, 34, 28, 40].forEach((bh, i) => {
		out += `<rect x="${n(x + 66 + i * 10)}" y="${n(y + h - 12 - bh)}" width="6" height="${bh}" rx="2" fill="${p.blue}"/>`;
	});
	return out;
}

/** PostgreSQL: a cylinder. */
function database(cx, cy, p) {
	const [rx, ry, h] = [30, 9, 40];
	const top = cy - h / 2;
	return (
		`<path d="M${n(cx - rx)} ${n(top)}V${n(top + h)}A${rx} ${ry} 0 0 0 ${n(cx + rx)} ${n(top + h)}V${n(top)}" ` +
		`fill="${p.panel}" stroke="${p.blue}" stroke-width="3" stroke-linejoin="round"/>` +
		`<path d="M${n(cx - rx)} ${n(top + h / 2)}A${rx} ${ry} 0 0 0 ${n(cx + rx)} ${n(top + h / 2)}" fill="none" stroke="${p.blue}" stroke-width="3"/>` +
		`<ellipse cx="${n(cx)}" cy="${n(top)}" rx="${rx}" ry="${ry}" fill="${p.soft}" stroke="${p.blue}" stroke-width="3"/>`
	);
}

// ------------------------------------------------------------------ the fleet
/** A line from a to b, trimmed at both ends, with a chevron at b and an optional pulse. */
function link(ax, ay, bx, by, aClear, bClear, p, { colour = p.line, dash, pulse = true } = {}) {
	const d = Math.hypot(bx - ax, by - ay);
	const [ux, uy] = [(bx - ax) / d, (by - ay) / d];
	const [sx, sy] = [ax + ux * aClear, ay + uy * aClear];
	const [ex, ey] = [bx - ux * bClear, by - uy * bClear];
	const dashed = dash ? ` stroke-dasharray="${dash}"` : '';
	const [px, py] = [-uy, ux];
	const [l, wv] = [9, 6];
	let out =
		`<path d="M${n(sx)} ${n(sy)}L${n(ex)} ${n(ey)}" stroke="${colour}" stroke-width="2.5" stroke-linecap="round"${dashed}/>` +
		`<path d="M${n(ex - ux * l + px * wv)} ${n(ey - uy * l + py * wv)}L${n(ex)} ${n(ey)}` +
		`L${n(ex - ux * l - px * wv)} ${n(ey - uy * l - py * wv)}" fill="none" stroke="${colour}" ` +
		`stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>`;
	if (pulse) {
		const t = 0.42;
		out += `<circle cx="${n(sx + (ex - sx) * t)}" cy="${n(sy + (ey - sy) * t)}" r="4" fill="${p.mint}"/>`;
	}
	return out;
}

const dotGrid = (w, h, p, id, cx, cy) =>
	`<defs><pattern id="${id}-dots" width="24" height="24" patternUnits="userSpaceOnUse">` +
	`<circle cx="12" cy="12" r="1.6" fill="${p.grid}"/></pattern>` +
	`<radialGradient id="${id}-fade" cx="${n(cx / w)}" cy="${n(cy / h)}" r="0.62">` +
	`<stop offset="0" stop-color="#fff" stop-opacity="1"/><stop offset="1" stop-color="#fff" stop-opacity="0"/></radialGradient>` +
	`<mask id="${id}-mask"><rect width="${w}" height="${h}" fill="url(#${id}-fade)"/></mask></defs>` +
	`<rect width="${w}" height="${h}" fill="url(#${id}-dots)" mask="url(#${id}-mask)"/>`;

/**
 * Devices on orbits around the server, each connecting inward: the agent only ever dials out.
 * Optionally the console above and PostgreSQL below.
 */
function fleet(p, cx, cy, devices, id, w, h, { console: withConsole = true, db = true, orbits }) {
	const nodeR = 62;
	let out = dotGrid(w, h, p, id, cx, cy);
	for (const [rx, ry] of orbits) {
		out +=
			`<ellipse cx="${n(cx)}" cy="${n(cy)}" rx="${rx}" ry="${ry}" fill="none" stroke="${p.line}" ` +
			`stroke-width="1.5" stroke-dasharray="2 8" stroke-linecap="round"/>`;
	}
	for (const d of devices) {
		const off = d.status === 'off';
		out += link(d.x, d.y, cx, cy, 30, nodeR + 8, p, { dash: off ? '3 7' : undefined, pulse: !off });
	}
	if (withConsole) out += link(cx, cy - 175, cx, cy, 46, nodeR + 8, p, { colour: p.blue, pulse: false });
	if (db) {
		out += `<path d="M${n(cx)} ${n(cy + nodeR + 6)}V${n(cy + 148)}" stroke="${p.blue}" stroke-width="2.5" stroke-linecap="round"/>`;
	}
	out +=
		`<circle cx="${n(cx)}" cy="${n(cy)}" r="${nodeR + 14}" fill="${p.mint}" fill-opacity="0.08"/>` +
		`<circle cx="${n(cx)}" cy="${n(cy)}" r="${nodeR}" fill="${TILE}" stroke="${p.line}" stroke-width="2"/>` +
		mark(cx, cy, 28, 11, 8.5, ICE, MINT);
	for (const d of devices) {
		const colour = { ok: p.mint, warn: p.amber, off: p.off }[d.status ?? 'ok'];
		out += card(d.x, d.y, 72, 56, p) + GLYPHS[d.kind](d.x, d.y, p) + statusDot(d.x + 32, d.y - 24, colour, p);
	}
	if (withConsole) out += browser(cx, cy - 175, p);
	if (db) out += database(cx, cy + 178, p);
	return out;
}

const around = (cx, cy, list) => list.map((d) => ({ ...d, x: cx + d.x, y: cy + d.y }));

// ------------------------------------------------------------------ the site's hero
const HERO = [
	{ kind: 'laptop', x: 150, y: 92 },
	{ kind: 'desktop', x: 96, y: 262 },
	{ kind: 'tower', x: 268, y: 372, status: 'warn' },
	{ kind: 'server', x: 810, y: 92 },
	{ kind: 'desktop', x: 864, y: 262, status: 'off' },
	{ kind: 'laptop', x: 692, y: 372 },
	{ kind: 'tower', x: 300, y: 196 },
	{ kind: 'laptop', x: 660, y: 196 }
];

const heroSvg = (p) =>
	`<svg ${NS} viewBox="0 0 960 440" aria-hidden="true">` +
	fleet(p, 480, 222, HERO, 'hero', 960, 440, { orbits: [[250, 130], [400, 190]] }) +
	`</svg>\n`;

// ------------------------------------------------------------------ the README banner
const BANNER = [
	{ kind: 'laptop', x: -260, y: -70 },
	{ kind: 'server', x: 250, y: -80 },
	{ kind: 'desktop', x: -250, y: 80, status: 'warn' },
	{ kind: 'tower', x: 260, y: 75 }
];

const bannerSvg = (p) =>
	`<svg ${NS} viewBox="0 0 1280 320" role="img" aria-label="OwnRMM"><title>OwnRMM</title>` +
	fleet(p, 960, 160, around(960, 160, BANNER), 'banner', 1280, 320, {
		console: false,
		db: false,
		orbits: [[170, 100], [300, 150]]
	}) +
	wordmark(p, 70, 92, 1.9) +
	`</svg>\n`;

// ------------------------------------------------------------------ the social card
const CARD = [
	{ kind: 'laptop', x: -230, y: -150 },
	{ kind: 'server', x: 160, y: -200 },
	{ kind: 'desktop', x: -280, y: 40 },
	{ kind: 'tower', x: -170, y: 200, status: 'warn' },
	{ kind: 'laptop', x: 210, y: 170 },
	{ kind: 'desktop', x: 40, y: 250, status: 'off' }
];

function socialSvg(p, bg) {
	const [w, h] = [1200, 630];
	const mono = 'JetBrainsMono Nerd Font, JetBrains Mono, monospace';
	return (
		`<svg ${NS} viewBox="0 0 ${w} ${h}">` +
		`<defs><radialGradient id="glow" cx="0.78" cy="0.48" r="0.6">` +
		`<stop offset="0" stop-color="${p.mint}" stop-opacity="0.10"/><stop offset="1" stop-color="${p.mint}" stop-opacity="0"/>` +
		`</radialGradient></defs>` +
		`<rect width="${w}" height="${h}" fill="${bg}"/><rect width="${w}" height="${h}" fill="url(#glow)"/>` +
		fleet(p, 930, 300, around(930, 300, CARD), 'card', w, h, {
			console: false,
			db: false,
			orbits: [[230, 170], [360, 270]]
		}) +
		`<text x="80" y="170" font-family="${mono}" font-size="21" font-weight="600" letter-spacing="3" fill="${p.mint}">SELF-HOSTED · MIT · RUST</text>` +
		wordmark(p, 80, 212, 1.62) +
		`<text font-family="${mono}" font-size="31" fill="${p.ink}">` +
		`<tspan x="80" y="380">Remote monitoring and</tspan><tspan x="80" y="422">management you host</tspan>` +
		`<tspan x="80" y="464">yourself.</tspan></text>` +
		`<text x="80" y="556" font-family="${mono}" font-size="21" fill="${p.muted}">github.com/dunamismax/ownrmm</text>` +
		`</svg>\n`
	);
}

// ------------------------------------------------------------------ write everything
const svgs = {
	'favicon.svg': tileSvg(),
	'icon-maskable.svg': tileSvg(512, false, 0.82),
	'mark-light.svg': bareSvg(LIGHT),
	'mark-dark.svg': bareSvg(DARK),
	'wordmark-light.svg': wordmarkSvg(LIGHT),
	'wordmark-dark.svg': wordmarkSvg(DARK),
	'hero-light.svg': heroSvg(LIGHT),
	'hero-dark.svg': heroSvg(DARK),
	'banner-light.svg': bannerSvg(LIGHT),
	'banner-dark.svg': bannerSvg(DARK),
	'social-card.svg': socialSvg(DARK, '#0e1520')
};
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
	for (const name of ['wordmark-light.svg', 'wordmark-dark.svg', 'hero-light.svg', 'hero-dark.svg']) {
		writeFileSync(join(SITE, name), svgs[name]);
	}
	// The site's og:image: the same file, served from its own origin.
	execFileSync('cp', [join(BRAND, 'social-card.png'), SITE]);
} finally {
	rmSync(scratch, { recursive: true, force: true });
}

console.log('Drew the brand assets into docs/brand/, site/static/ and web/static/.');
