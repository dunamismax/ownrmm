#!/usr/bin/env node
// Takes the console screenshots the public site and the README show, from the built console with
// made-up data: no real tenant, machine or address is ever in one.
//
//   (cd web && pnpm install --frozen-lockfile && pnpm build) && node docs/brand/console.mjs
//
// It serves web/build with web/scripts/serve-build.js, answers the console's requests itself, and
// writes console-*.png (the device list) and compliance-*.png (Defender compliance), light and
// dark, here and into site/static/. It needs web/'s Playwright with its Chromium, and
// ImageMagick's `magick`.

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
	[1, 'OFFICE-LAPTOP', '10.0.26300', 'standard', 45],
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

// What each machine reports for the same Defender policy: 18 settings, and how they differ.
const STATES = [
	'not_applicable',
	'not_enforced',
	'defender_off',
	'managed_elsewhere',
	'not_auditable',
	'error',
	'compliant',
	'repaired',
	'drift'
];
const statesOf = (some) =>
	Object.fromEntries(STATES.map((state) => [state, some[state] ?? 0]));
const differs = (setting, state, desired, actual, owner = null) => ({
	setting,
	state,
	reason: null,
	owner,
	desired,
	actual,
	unmet_dependencies: []
});
const FINDINGS = {
	'EXAM-ROOM-02': [
		'drifting',
		[differs('network_protection', 'repaired', 'block', 'audit')]
	],
	'RECEPTION-01': [
		'failing',
		[differs('cloud_block_level', 'managed_elsewhere', 'high', 'default', 'group_policy')]
	]
};
// Fewer machines than the device list, so that the picture is no taller than it is wide.
const LEFT_OUT = ['FRONT-DESK-02', 'EXAM-ROOM-01', 'XRAY-STATION'];
const COMPLIANCE = DEVICES.filter(({ hostname }) => !LEFT_OUT.includes(hostname)).map((device) => {
	const [status, differing] = FINDINGS[device.hostname] ?? ['compliant', []];
	const heard = Math.min(device.last_seen_ms, NOW - 6 * MINUTE);
	const counts = { compliant: 18 - differing.length };
	for (const field of differing) counts[field.state] = (counts[field.state] ?? 0) + 1;
	return {
		tenant_id: TENANT,
		tenant_name: 'Harbour Clinic',
		site_id: device.site_id,
		site_name: SITES.find((site) => site.id === device.site_id).name,
		device_id: device.id,
		hostname: device.hostname,
		ring: device.ring,
		connected: device.connected,
		last_seen_ms: device.last_seen_ms,
		revoked_ms: null,
		status,
		stale_reason: null,
		unknown_reason: null,
		drift_interval_minutes: 30,
		stale_after_ms: 66 * MINUTE,
		last_observation_received_ms: heard,
		last_observation_collected_ms: heard - 1_000,
		last_observation_time_source: 'server_estimate',
		policy_sha256_matches: true,
		defender_running_mode: 'active',
		tamper_protected: false,
		tamper_protection_source: null,
		signature_age_hours: 3,
		signature_never_updated: false,
		owners: differing.flatMap((field) => (field.owner === null ? [] : [field.owner])),
		df56_counts: statesOf(counts),
		differing_count: differing.length,
		differing_fields: differing
	};
});
const countOf = (devices) => {
	const with_ = (status) => devices.filter((device) => device.status === status).length;
	return {
		total_devices: devices.length,
		compliant: with_('compliant'),
		drifting: with_('drifting'),
		failing: with_('failing'),
		not_applicable: with_('not_applicable'),
		stale: with_('stale'),
		unknown: with_('unknown'),
		df56: Object.fromEntries(
			STATES.map((state) => [
				state,
				devices.filter((device) => device.df56_counts[state] > 0).length
			])
		)
	};
};
const TENANT_NAME = { tenant_id: TENANT, tenant_name: 'Harbour Clinic' };

const ANSWERS = [
	[
		/\/compliance\/defender$/,
		{
			evaluated_at_ms: NOW,
			totals: countOf(COMPLIANCE),
			tenants: [{ ...TENANT_NAME, counts: countOf(COMPLIANCE) }],
			sites: SITES.map((site) => ({
				...TENANT_NAME,
				site_id: site.id,
				site_name: site.name,
				counts: countOf(COMPLIANCE.filter((device) => device.site_id === site.id))
			})),
			sites_truncated: false,
			devices: COMPLIANCE,
			next_cursor: null
		}
	],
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

// The file's name, the page's address, a text that shows the page has its data, and what to
// photograph once it has.
const PICTURES = [
	['console', '/devices', '8 shown', (page) => page],
	[
		'compliance',
		'/compliance',
		'Showing 5 matching devices',
		async (page) => {
			await page
				.getByRole('row', { name: /RECEPTION-01/ })
				.getByRole('button', { name: 'Show 1 diff' })
				.click();
			await page.mouse.move(0, 0);
			return page.locator('.table-scroll').first();
		}
	]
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
	for (const [picture, path, ready, subject] of PICTURES) {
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
				const answer = ANSWERS.find(([known]) => known.test(pathname))?.[1];
				if (answer === undefined) console.error(`no made-up answer for ${pathname}`);
				return answer === undefined
					? route.fulfill({ status: 404, json: { error: 'not_found' } })
					: route.fulfill({ json: answer });
			});
			await page.goto(`${BASE}${path}`);
			await page.getByText(ready).first().waitFor();
			const name = `${picture}-${colorScheme}.png`;
			const raw = resolve(HERE, `raw-${name}`);
			const target = await subject(page);
			// Keep the last device visible even when the navigation takes another line.
			if (target === page) await page.screenshot({ path: raw, fullPage: true });
			else await target.screenshot({ path: raw });
			execFileSync('magick', [
				raw,
				'-strip',
				'-dither',
				'None',
				'-colors',
				'128',
				`PNG8:${resolve(HERE, name)}`
			]);
			rmSync(raw);
			copyFileSync(resolve(HERE, name), resolve(ROOT, 'site/static', name));
			await page.close();
		}
	}
	await browser.close();
} finally {
	server.kill();
}
