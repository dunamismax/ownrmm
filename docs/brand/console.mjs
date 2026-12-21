#!/usr/bin/env node
// Takes the console screenshots the public site and the README show, from the built console with
// made-up data: no real tenant, machine or address is ever in one.
//
//   (cd web && pnpm install --frozen-lockfile && pnpm build) && node docs/brand/console.mjs
//
// It serves web/build with web/scripts/serve-build.js, answers the console's requests itself, and
// writes console-light.png and console-dark.png here and into site/static/. It needs web/'s
// Playwright with its Chromium, and ImageMagick's `magick`.

import { execFileSync, spawn } from 'node:child_process';
import { copyFileSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '../..');
const PORT = 4196;
const BASE = `http://localhost:${PORT}`;
const { chromium } = createRequire(resolve(ROOT, 'web/package.json'))('@playwright/test');

const NOW = Date.UTC(2026, 11, 21, 15, 0, 0);
const MINUTE = 60_000;
const TENANT = '11111111-1111-4111-8111-111111111111';
const SITES = [
	{ id: '11111111-1111-4111-8111-000000000001', name: 'Main Clinic' },
	{ id: '11111111-1111-4111-8111-000000000002', name: 'Harbour Dental' }
];
const pageOf = (items) => ({ items, next_cursor: null });

// Site, hostname, Windows build, ring, and minutes since it was last heard from (0: connected).
const DEVICES = [
	[0, 'FRONT-DESK-01', '10.0.26300', 'canary', 0],
	[0, 'FRONT-DESK-02', '10.0.26300', 'standard', 0],
	[0, 'EXAM-ROOM-01', '10.0.19045', 'standard', 0],
	[0, 'EXAM-ROOM-02', '10.0.19045', 'standard', 0],
	[0, 'XRAY-STATION', '10.0.19044', 'critical', 0],
	[1, 'RECEPTION-01', '10.0.26300', 'standard', 0],
	[1, 'OFFICE-LAPTOP', '10.0.26300', 'standard', 190],
	[1, 'FILE-SERVER', '10.0.17763', 'critical', 0]
].map(([site, hostname, os_version, ring, away], index) => ({
	id: `dddddddd-dddd-4ddd-8ddd-${String(index + 1).padStart(12, '0')}`,
	site_id: SITES[site].id,
	hostname,
	os_family: 'windows',
	os_version,
	arch: 'x86_64',
	agent_version: '0.0.0',
	ring,
	connected: away === 0,
	enrolled_ms: NOW - 9 * 24 * 60 * MINUTE,
	last_seen_ms: NOW - (away === 0 ? 20_000 : away * MINUTE),
	revoked_ms: null
}));

const ANSWERS = [
	[
		/\/api\/v1\/session$/,
		{
			operator: {
				id: '00000000-0000-4000-8000-000000000001',
				email: 'alex@example.test',
				display_name: 'Alex Example',
				is_super_admin: true
			},
			tenants: [{ tenant_id: TENANT, name: 'Harbour Clinic', role: 'super_admin' }],
			expires_ms: NOW + 12 * 60 * MINUTE,
			step_up_until_ms: null
		}
	],
	[
		/\/api\/v1\/tenants$/,
		pageOf([{ id: TENANT, name: 'Harbour Clinic', archived: false, sites: 2, devices: 8 }])
	],
	[/\/tenants\/[^/]+\/sites$/, pageOf(SITES.map((site) => ({ ...site, created_ms: NOW })))],
	[/\/tenants\/[^/]+\/devices$/, pageOf(DEVICES)]
];

const server = spawn(process.execPath, ['scripts/serve-build.js'], {
	cwd: resolve(ROOT, 'web'),
	env: { ...process.env, PORT: String(PORT), OWNRMM_CONSOLE_TLS: '' },
	stdio: 'ignore'
});
try {
	for (let tries = 0; ; tries += 1) {
		if (await fetch(BASE).then((answer) => answer.ok, () => false)) break;
		if (tries === 50) throw new Error(`nothing answered at ${BASE}: is web/ built?`);
		await sleep(100);
	}
	const browser = await chromium.launch();
	for (const colorScheme of ['light', 'dark']) {
		const page = await browser.newPage({
			colorScheme,
			viewport: { width: 1280, height: 950 },
			deviceScaleFactor: 1.5,
			locale: 'en-US',
			timezoneId: 'UTC'
		});
		await page.clock.setFixedTime(NOW);
		await page.route('**/api/**', (route) => {
			const { pathname } = new URL(route.request().url());
			const answer = ANSWERS.find(([path]) => path.test(pathname))?.[1];
			if (answer === undefined) console.error(`no made-up answer for ${pathname}`);
			return answer === undefined
				? route.fulfill({ status: 404, json: { error: 'not_found' } })
				: route.fulfill({ json: answer });
		});
		await page.goto(`${BASE}/devices`);
		await page.getByText('8 shown').waitFor();
		const name = `console-${colorScheme}.png`;
		const raw = resolve(HERE, `raw-${name}`);
		await page.screenshot({ path: raw });
		execFileSync('magick', [raw, '-strip', '-dither', 'None', '-colors', '128', `PNG8:${resolve(HERE, name)}`]);
		rmSync(raw);
		copyFileSync(resolve(HERE, name), resolve(ROOT, 'site/static', name));
	}
	await browser.close();
} finally {
	server.kill();
}
