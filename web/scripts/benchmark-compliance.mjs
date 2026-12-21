#!/usr/bin/env node
/**
 * Reproducible 2,500-device live responsiveness benchmark for `P2.5` (Criterion 1 & 3).
 *
 * Provisions a throwaway PostgreSQL 18 database, seeds 2,500 devices across 5 tenants × 25 sites
 * (~94,300 `app.compliance` rows spanning all 6 `DF-65` compliance buckets, all 9 `DF-56` setting
 * states, all 6 `DF-39` authorities, and 100 heartbeat-resumed stale devices), launches the real
 * `ownrmm-server` and built static console (`web/build`), and drives real Chromium via Playwright
 * through 30 filter changes in light theme and 30 filter changes in dark theme.
 *
 * Records host specifications, PostgreSQL version, load average, dataset counts, and p50/p95/max
 * latencies from user filter change to visible painted DOM result. Fails non-zero if p95 > 1000 ms
 * in either theme.
 *
 * Usage:
 *   OWNRMM_TEST_DATABASE_URL=postgres://localhost/ownrmm_test node web/scripts/benchmark-compliance.mjs
 */

import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { createServer } from 'node:net';
import { cpus, loadavg, platform, release, totalmem } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from '@playwright/test';
import { HOST, startLoopbackOrigin } from './lib/console-origin.js';
import { createDevelopmentCertificate } from './lib/dev-certificate.js';
import { CLIENT_ADDRESS, PROXY_MARK } from './lib/forward.js';
import { codeAt, stepAt } from './lib/totp.js';

const WEB = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const ROOT = resolve(WEB, '..');
const TARGET = resolve(ROOT, process.env.CARGO_TARGET_DIR ?? 'target');

/** @param {Record<string, string>} extra */
function cleanEnv(extra = {}) {
	/** @type {Record<string, string>} */
	const env = {};
	for (const [key, value] of Object.entries(process.env)) {
		if (value !== undefined && key !== 'DATABASE_URL') env[key] = value;
	}
	return { ...env, ...extra };
}

/** @returns {Promise<number>} */
function freePort() {
	return new Promise((resolvePort, reject) => {
		const probe = createServer();
		probe.on('error', reject);
		probe.listen(0, HOST, () => {
			const address = probe.address();
			probe.close(() =>
				typeof address === 'object' && address
					? resolvePort(address.port)
					: reject(new Error('no port'))
			);
		});
	});
}

/** @param {URL} admin */
function psqlEnv(admin) {
	/** @type {Record<string, string>} */
	const env = {
		PGHOST: admin.hostname,
		PGDATABASE: admin.pathname.slice(1)
	};
	if (admin.port) env.PGPORT = admin.port;
	if (admin.username) env.PGUSER = decodeURIComponent(admin.username);
	if (admin.password) env.PGPASSWORD = decodeURIComponent(admin.password);
	return env;
}

/** @param {number} ms */
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

/**
 * @param {number} port
 * @param {string} secret
 */
async function waitHealthy(port, secret) {
	const deadline = Date.now() + 60_000;
	while (Date.now() < deadline) {
		const ok = await new Promise((resolveOk) => {
			const probe = httpRequest(
				{
					host: HOST,
					port,
					path: '/healthz',
					agent: false,
					headers: { [PROXY_MARK]: secret, [CLIENT_ADDRESS]: HOST, connection: 'close' }
				},
				(response) => {
					let body = '';
					response.setEncoding('utf8');
					response.on('data', (chunk) => (body += chunk));
					response.on('end', () =>
						resolveOk(response.statusCode === 200 && /"status":"ok"/.test(body))
					);
				}
			);
			probe.on('error', () => resolveOk(false));
			probe.setTimeout(2_000, () => probe.destroy());
			probe.end();
		});
		if (ok) return true;
		await sleep(150);
	}
	return false;
}

/**
 * Seeds 2,500 devices across 5 tenants × 5 sites = 25 sites (~94,300 app.compliance rows):
 * - 1,500 compliant (60%)
 * - 300 drifting (12% — mix of drift + repaired)
 * - 250 failing (10% — mix of defender_off, managed_elsewhere across all 6 DF-39 authorities,
 *                not_auditable, error, and blocking not_enforced)
 * - 100 not_applicable (4% — not_applicable + observation_only)
 * - 200 stale (8% — 100 receipt_expired with resumed heartbeats connected=true, 50 observation_expired,
 *              25 ambiguous_observation_time, 25 policy_superseded)
 * - 150 unknown (6% — 100 never_reported, 50 no_policy_applied)
 *
 * @param {string} migrationUrl
 * @param {string} database
 */
function seed2500Devices(migrationUrl, database) {
	const sql = `
SET ROLE ${database}_owner;
BEGIN;

-- 5 active tenants
INSERT INTO app.tenants (id, name, created_at)
SELECT
    ('10000000-0000-4000-8000-' || lpad(t::text, 12, '0'))::uuid,
    (ARRAY['Harbour Health', 'Northwood Legal', 'Cascade Logistics', 'Summit Manufacturing', 'Meridian Finance'])[t],
    now() - interval '30 days'
FROM generate_series(1, 5) AS t;

INSERT INTO app.tenant_settings (id, tenant_id, updated_at)
SELECT
    ('10000000-0000-4000-8000-' || lpad(t::text, 12, '0'))::uuid,
    ('10000000-0000-4000-8000-' || lpad(t::text, 12, '0'))::uuid,
    now()
FROM generate_series(1, 5) AS t;

-- 25 sites (5 per tenant)
INSERT INTO app.sites (id, tenant_id, name, created_at)
SELECT
    ('20000000-0000-4000-8000-' || lpad(((t - 1) * 5 + s)::text, 12, '0'))::uuid,
    ('10000000-0000-4000-8000-' || lpad(t::text, 12, '0'))::uuid,
    (ARRAY['Headquarters', 'East Clinic', 'West Branch', 'Warehouse', 'Data Center'])[s],
    now() - interval '29 days'
FROM generate_series(1, 5) AS t
CROSS JOIN generate_series(1, 5) AS s;

-- 2,500 devices (100 per site, 500 per tenant)
-- Bucket layout by global device number n in 1..2500:
--   1..=1500: compliant
--   1501..=1800: drifting (1501..1650 drift, 1651..1800 repaired)
--   1801..=2050: failing (50 each: defender_off, managed_elsewhere, not_auditable, error, blocking not_enforced)
--   2051..=2150: not_applicable
--   2151..=2350: stale (2151..2250 receipt_expired + connected=true heartbeat resumed; 2251..2300 observation_expired; 2301..2325 device_wall_clock; 2326..2350 policy_superseded)
--   2351..=2500: unknown (2351..2450 never_reported; 2451..2500 no_policy_applied)
INSERT INTO app.devices (
    id, tenant_id, site_id, enrolled_at,
    hostname, os_family, os_version, arch, agent_version, ring,
    connected, last_seen_at, presence_epoch
)
SELECT
    ('30000000-0000-4000-8000-' || lpad(n::text, 12, '0'))::uuid,
    ('10000000-0000-4000-8000-' || lpad((((n - 1) % 5) + 1)::text, 12, '0'))::uuid,
    ('20000000-0000-4000-8000-' || lpad(((((n - 1) % 5) * 5) + (((n - 1) / 5) % 5) + 1)::text, 12, '0'))::uuid,
    now() - interval '20 days',
    'WS-' || lpad((((n - 1) % 5) + 1)::text, 2, '0') || '-' || lpad(n::text, 4, '0'),
    'windows',
    '10.0.26100',
    'x86_64',
    '0.1.0',
    (ARRAY['canary', 'standard', 'critical'])[((n - 1) % 3) + 1],
    (n <= 2250),
    CASE WHEN n <= 2250 THEN now() - interval '12 seconds' ELSE now() - interval '5 hours' END,
    (SELECT presence_epoch FROM app.platform_state LIMIT 1)
FROM generate_series(1, 2500) AS n;

-- Compiled policies for all 2,500 devices (30-min default interval, 15-min on every 5th device)
INSERT INTO app.compiled_policies (
    id, tenant_id, device_id, version, sha256, document,
    unsupported_families, global_policy_version, builtin_policy_version,
    compiled_at, drift_interval_minutes
)
SELECT
    ('40000000-0000-4000-8000-' || lpad(n::text, 12, '0'))::uuid,
    d.tenant_id,
    d.id,
    1,
    CASE WHEN n BETWEEN 2326 AND 2350 THEN decode(repeat('bb', 32), 'hex') ELSE decode(repeat('aa', 32), 'hex') END,
    '{"families":{"defender":{"schema_version":1,"settings":{}}}}'::bytea,
    '{}'::text[],
    0,
    1,
    now() - interval '3 hours',
    CASE WHEN (n % 5) = 0 THEN 15 ELSE 30 END
FROM generate_series(1, 2500) AS n
JOIN app.devices AS d ON d.id = ('30000000-0000-4000-8000-' || lpad(n::text, 12, '0'))::uuid;

-- Latest Defender reports for devices 1..2350 and 2451..2500 (2,400 reports; 2351..2450 never reported)
INSERT INTO app.device_policy_reports (
    id, tenant_id, device_id, family, schema_version, report_id, sequence,
    policy_sha256, collected_at, time_source, received_at, summary,
    settings_total,
    cnt_not_applicable, cnt_not_enforced, cnt_defender_off, cnt_managed_elsewhere,
    cnt_not_auditable, cnt_error, cnt_compliant, cnt_repaired, cnt_drift,
    has_blocking_not_enforced, has_observation_only, owners, differing_count
)
SELECT
    ('50000000-0000-4000-8000-' || lpad(n::text, 12, '0'))::uuid,
    d.tenant_id,
    d.id,
    'defender',
    '1.0',
    ('60000000-0000-4000-8000-' || lpad(n::text, 12, '0'))::uuid,
    1,
    CASE WHEN n >= 2451 THEN NULL ELSE decode(repeat('aa', 32), 'hex') END,
    CASE
        WHEN n BETWEEN 2151 AND 2250 THEN now() - interval '3 hours'
        WHEN n BETWEEN 2251 AND 2300 THEN now() - interval '3 hours'
        ELSE now() - interval '2 minutes'
    END,
    CASE WHEN n BETWEEN 2301 AND 2325 THEN 'device_wall_clock' ELSE 'server_estimate' END,
    CASE
        WHEN n BETWEEN 2151 AND 2250 THEN now() - interval '3 hours'
        ELSE now() - interval '90 seconds'
    END,
    '{"running_mode":"active","raw_running_mode":"Normal","disable_antispyware_gpo":false,"tamper_protected":true,"tamper_protection_source":"ATP","signature_age_hours":1,"signature_never_updated":false,"signature_version":"1.421.100.0","product_version":"4.18.25010.11","engine_version":"1.1.25010.7","managed_defender_product_type":6,"controlled_configuration_state":null,"security_center_available":true,"registered_antivirus":[],"unmanaged_asr_rules":{},"unlisted_exclusions":{}}'::jsonb,
    CASE WHEN n >= 2451 THEN 0 ELSE 40 END,
    -- cnt_not_applicable
    CASE WHEN n BETWEEN 2051 AND 2150 THEN 39 ELSE 0 END,
    -- cnt_not_enforced
    CASE WHEN n BETWEEN 2001 AND 2050 THEN 1 WHEN n BETWEEN 2051 AND 2150 THEN 1 ELSE 0 END,
    -- cnt_defender_off
    CASE WHEN n BETWEEN 1801 AND 1850 THEN 1 ELSE 0 END,
    -- cnt_managed_elsewhere
    CASE WHEN n BETWEEN 1851 AND 1900 THEN 1 ELSE 0 END,
    -- cnt_not_auditable
    CASE WHEN n BETWEEN 1901 AND 1950 THEN 1 ELSE 0 END,
    -- cnt_error
    CASE WHEN n BETWEEN 1951 AND 2000 THEN 1 ELSE 0 END,
    -- cnt_compliant
    CASE
        WHEN n <= 1500 OR n BETWEEN 2151 AND 2350 THEN 40
        WHEN n BETWEEN 1501 AND 2050 THEN 39
        ELSE 0
    END,
    -- cnt_repaired
    CASE WHEN n BETWEEN 1651 AND 1800 THEN 1 ELSE 0 END,
    -- cnt_drift
    CASE WHEN n BETWEEN 1501 AND 1650 THEN 1 ELSE 0 END,
    -- has_blocking_not_enforced
    (n BETWEEN 2001 AND 2050),
    -- has_observation_only
    (n BETWEEN 2051 AND 2150),
    -- owners (non-empty iff managed_elsewhere, spanning all 6 DF-39 authorities)
    CASE WHEN n BETWEEN 1851 AND 1900 THEN
        ARRAY[(ARRAY['other_antivirus', 'controlled_configuration', 'group_policy', 'tamper_protection', 'mdm', 'unknown'])[((n - 1851) % 6) + 1]]
    ELSE '{}'::text[] END,
    -- differing_count
    CASE WHEN n BETWEEN 1501 AND 2050 OR n BETWEEN 2051 AND 2150 THEN 1 ELSE 0 END
FROM generate_series(1, 2500) AS n
JOIN app.devices AS d ON d.id = ('30000000-0000-4000-8000-' || lpad(n::text, 12, '0'))::uuid
WHERE n <= 2350 OR n >= 2451;

-- 40 app.compliance rows per reporting device (2,350 * 40 = 94,000 rows!)
INSERT INTO app.compliance (
    id, tenant_id, device_id, family, setting, state,
    reason, owner, desired, actual, unmet_dependencies,
    policy_sha256, report_sequence, collected_at, time_source, reported_at
)
SELECT
    gen_random_uuid(),
    r.tenant_id,
    r.device_id,
    'defender',
    CASE
        WHEN s = 1 THEN 'network_protection'
        ELSE 'defender_setting_' || lpad(s::text, 2, '0')
    END,
    CASE
        WHEN s > 1 AND n BETWEEN 2051 AND 2150 THEN 'not_applicable'
        WHEN s > 1 THEN 'compliant'
        WHEN n BETWEEN 1501 AND 1650 THEN 'drift'
        WHEN n BETWEEN 1651 AND 1800 THEN 'repaired'
        WHEN n BETWEEN 1801 AND 1850 THEN 'defender_off'
        WHEN n BETWEEN 1851 AND 1900 THEN 'managed_elsewhere'
        WHEN n BETWEEN 1901 AND 1950 THEN 'not_auditable'
        WHEN n BETWEEN 1951 AND 2000 THEN 'error'
        WHEN n BETWEEN 2001 AND 2050 THEN 'not_enforced'
        WHEN n BETWEEN 2051 AND 2150 THEN 'not_enforced'
        ELSE 'compliant'
    END,
    CASE
        WHEN s = 1 AND n BETWEEN 1501 AND 1650 THEN 'value_mismatch'
        WHEN s = 1 AND n BETWEEN 1651 AND 1800 THEN 'remediated_by_agent'
        WHEN s = 1 AND n BETWEEN 1801 AND 1850 THEN 'service_stopped'
        WHEN s = 1 AND n BETWEEN 1851 AND 1900 THEN 'external_authority'
        WHEN s = 1 AND n BETWEEN 1901 AND 1950 THEN 'wmi_denied'
        WHEN s = 1 AND n BETWEEN 1951 AND 2000 THEN 'com_timeout'
        WHEN s = 1 AND n BETWEEN 2001 AND 2050 THEN 'tamper_protection'
        WHEN s = 1 AND n BETWEEN 2051 AND 2150 THEN 'observation_only'
        ELSE NULL
    END,
    CASE
        WHEN s = 1 AND n BETWEEN 1851 AND 1900 THEN
            (ARRAY['other_antivirus', 'controlled_configuration', 'group_policy', 'tamper_protection', 'mdm', 'unknown'])[((n - 1851) % 6) + 1]
        ELSE NULL
    END,
    CASE WHEN s = 1 THEN '"block"'::jsonb ELSE 'true'::jsonb END,
    CASE WHEN s = 1 AND n BETWEEN 1501 AND 2050 THEN '"audit"'::jsonb ELSE 'true'::jsonb END,
    CASE WHEN s = 1 AND n BETWEEN 1501 AND 1650 THEN '["cloud_protection_off"]'::jsonb ELSE '[]'::jsonb END,
    r.policy_sha256,
    r.sequence,
    r.collected_at,
    r.time_source,
    r.received_at
FROM generate_series(1, 2350) AS n
JOIN app.device_policy_reports AS r
  ON r.device_id = ('30000000-0000-4000-8000-' || lpad(n::text, 12, '0'))::uuid
 AND r.family = 'defender'
CROSS JOIN generate_series(1, 40) AS s;

COMMIT;
ANALYZE app.tenants, app.sites, app.devices, app.compiled_policies, app.device_policy_reports, app.compliance;
`;

	const res = spawnSync('psql', [migrationUrl, '-v', 'ON_ERROR_STOP=1', '-q'], {
		input: sql,
		encoding: 'utf8',
		env: cleanEnv()
	});
	if (res.status !== 0) {
		throw new Error(`Seeding 2,500 devices failed:\n${res.stderr}\n${res.stdout}`);
	}
}

/** @param {number[]} samples */
function summarize(samples) {
	const sorted = [...samples].sort((a, b) => a - b);
	const n = sorted.length;
	const p50 = sorted[Math.ceil(0.5 * n) - 1] ?? 0;
	const p95 = sorted[Math.ceil(0.95 * n) - 1] ?? 0;
	const min = sorted[0] ?? 0;
	const max = sorted[n - 1] ?? 0;
	const mean = sorted.reduce((acc, v) => acc + v, 0) / n;
	return {
		count: n,
		min_ms: Number(min.toFixed(1)),
		p50_ms: Number(p50.toFixed(1)),
		p95_ms: Number(p95.toFixed(1)),
		max_ms: Number(max.toFixed(1)),
		mean_ms: Number(mean.toFixed(1))
	};
}

/**
 * Runs 30 distinct filter actions on `/compliance` in the requested theme and measures wall-clock
 * time from initiating each filter change to the filtered DOM result being painted on screen.
 *
 * @param {import('@playwright/test').Page} page
 * @param {'light' | 'dark'} theme
 */
async function measureTheme(page, theme) {
	await page.emulateMedia({ colorScheme: theme });
	await page.evaluate((t) => {
		document.documentElement.dataset.theme = t;
	}, theme);
	await page.evaluate(
		() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))
	);

	const actions = [
		// 1-6: Click each of the 6 compliance status cards
		{ name: 'status=compliant', run: () => page.locator('[data-status-card="compliant"]').click() },
		{ name: 'status=drifting', run: () => page.locator('[data-status-card="drifting"]').click() },
		{ name: 'status=failing', run: () => page.locator('[data-status-card="failing"]').click() },
		{
			name: 'status=not_applicable',
			run: () => page.locator('[data-status-card="not_applicable"]').click()
		},
		{ name: 'status=stale', run: () => page.locator('[data-status-card="stale"]').click() },
		{ name: 'status=unknown', run: () => page.locator('[data-status-card="unknown"]').click() },
		// 7: Reset
		{ name: 'reset-1', run: () => page.locator('[data-reset-filters="true"]').click() },
		// 8-16: Click all 9 DF-56 state pills
		{
			name: 'df56=defender_off',
			run: () => page.locator('[data-df56-pill="defender_off"]').click()
		},
		{
			name: 'df56=managed_elsewhere',
			run: () => page.locator('[data-df56-pill="managed_elsewhere"]').click()
		},
		{
			name: 'df56=not_auditable',
			run: () => page.locator('[data-df56-pill="not_auditable"]').click()
		},
		{ name: 'df56=error', run: () => page.locator('[data-df56-pill="error"]').click() },
		{
			name: 'df56=not_enforced',
			run: () => page.locator('[data-df56-pill="not_enforced"]').click()
		},
		{ name: 'df56=drift', run: () => page.locator('[data-df56-pill="drift"]').click() },
		{ name: 'df56=repaired', run: () => page.locator('[data-df56-pill="repaired"]').click() },
		{ name: 'df56=compliant', run: () => page.locator('[data-df56-pill="compliant"]').click() },
		{
			name: 'df56=not_applicable',
			run: () => page.locator('[data-df56-pill="not_applicable"]').click()
		},
		// 17: Reset
		{ name: 'reset-2', run: () => page.locator('[data-reset-filters="true"]').click() },
		// 18-23: All 6 DF-39 controlling authorities
		{
			name: 'owner=other_antivirus',
			run: () => page.locator('#compliance-owner-filter').selectOption('other_antivirus')
		},
		{
			name: 'owner=controlled_configuration',
			run: () => page.locator('#compliance-owner-filter').selectOption('controlled_configuration')
		},
		{
			name: 'owner=group_policy',
			run: () => page.locator('#compliance-owner-filter').selectOption('group_policy')
		},
		{
			name: 'owner=tamper_protection',
			run: () => page.locator('#compliance-owner-filter').selectOption('tamper_protection')
		},
		{
			name: 'owner=mdm',
			run: () => page.locator('#compliance-owner-filter').selectOption('mdm')
		},
		{
			name: 'owner=unknown',
			run: () => page.locator('#compliance-owner-filter').selectOption('unknown')
		},
		// 24: Reset
		{ name: 'reset-3', run: () => page.locator('[data-reset-filters="true"]').click() },
		// 25-27: Tenant + Site filters
		{
			name: 'tenant=1',
			run: () =>
				page
					.locator('#compliance-tenant-filter')
					.selectOption('10000000-0000-4000-8000-000000000001')
		},
		{
			name: 'site=2',
			run: () =>
				page.locator('#compliance-site-filter').selectOption('20000000-0000-4000-8000-000000000002')
		},
		{
			name: 'tenant=3',
			run: () =>
				page
					.locator('#compliance-tenant-filter')
					.selectOption('10000000-0000-4000-8000-000000000003')
		},
		// 28-29: Hostname search + combined status
		{
			name: 'search=WS-03-1',
			run: async () => {
				await page.locator('#compliance-hostname-search').fill('WS-03-1');
				await page.getByRole('button', { name: 'Search' }).click();
			}
		},
		{ name: 'combined=failing', run: () => page.locator('[data-status-card="failing"]').click() },
		// 30: Final reset back to full 2,500-device view
		{ name: 'reset-final', run: () => page.locator('[data-reset-filters="true"]').click() }
	];

	/** @type {number[]} */
	const samples = [];
	/** @type {Array<{ name: string; ms: number }>} */
	const breakdown = [];

	for (const action of actions) {
		const prevGen = Number(
			(await page
				.locator('[data-compliance-page="true"]')
				.getAttribute('data-filter-generation')) ?? '0'
		);
		const start = performance.now();
		await action.run();
		await page.waitForFunction(
			(expectedMin) => {
				const el = document.querySelector('[data-compliance-page="true"]');
				if (!el) return false;
				const gen = Number(el.getAttribute('data-filter-generation') ?? '0');
				return gen > expectedMin && el.getAttribute('data-loading') === 'false';
			},
			prevGen,
			{ timeout: 10_000 }
		);
		// Wait for browser paint so the visible DOM reflects the new filter result.
		await page.evaluate(
			() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))
		);
		const elapsed = performance.now() - start;
		samples.push(elapsed);
		breakdown.push({ name: action.name, ms: Number(elapsed.toFixed(1)) });
	}

	return { summary: summarize(samples), breakdown };
}

async function main() {
	const adminText = process.env.OWNRMM_TEST_DATABASE_URL ?? '';
	if (adminText === '') {
		throw new Error('OWNRMM_TEST_DATABASE_URL is not set');
	}
	const admin = new URL(adminText);
	const serverProgram = join(TARGET, 'debug', 'ownrmm-server');
	const cliProgram = join(TARGET, 'debug', 'ownrmm-cli');
	if (!existsSync(serverProgram) || !existsSync(cliProgram)) {
		console.error('Building ownrmm-server and ownrmm-cli...');
		const build = spawnSync(
			'cargo',
			['build', '--locked', '-p', 'ownrmm-server', '-p', 'ownrmm-cli'],
			{
				cwd: ROOT,
				stdio: 'inherit',
				env: cleanEnv()
			}
		);
		if (build.status !== 0) throw new Error('cargo build failed');
	}
	if (!existsSync(join(WEB, 'build', 'compliance.html'))) {
		throw new Error('web/build is missing; run `pnpm build` in web/ first');
	}

	/** @type {Array<() => void | Promise<void>>} */
	const undo = [];
	try {
		const pgVerRes = spawnSync('psql', [adminText, '-tAc', 'SELECT version()'], {
			encoding: 'utf8',
			env: cleanEnv()
		});
		const pgVersion = pgVerRes.stdout.trim();

		const prepared = spawnSync(join(ROOT, 'scripts', 'sqlx-prepare.sh'), ['--keep'], {
			cwd: ROOT,
			env: cleanEnv(),
			stdio: ['ignore', 'pipe', 'pipe'],
			encoding: 'utf8'
		});
		if (prepared.status !== 0) {
			throw new Error(`sqlx-prepare.sh --keep failed: ${prepared.stderr}`);
		}
		const migrationUrl = /^export DATABASE_URL='([^']+)'$/m.exec(prepared.stdout)?.[1] ?? '';
		const database = /\/([a-z][a-z0-9_]*)\?/.exec(migrationUrl)?.[1] ?? '';
		if (migrationUrl === '' || database === '' || !database.includes('test')) {
			throw new Error('sqlx-prepare.sh --keep did not print a test database');
		}
		undo.push(() => {
			spawnSync(
				'psql',
				[
					'-q',
					'-v',
					'ON_ERROR_STOP=0',
					'-c',
					`DROP DATABASE IF EXISTS ${database} WITH (FORCE)`,
					...['web', 'migration', 'owner'].flatMap((role) => [
						'-c',
						`DROP ROLE IF EXISTS ${database}_${role}`
					])
				],
				{ env: cleanEnv(psqlEnv(admin)), stdio: ['ignore', 'ignore', 'ignore'] }
			);
		});

		const webUrl = migrationUrl.replace('_migration:', '_web:').replace(/\?.*$/, '');
		const operatorPort = await freePort();
		const agentPort = await freePort();
		const operatorSecret = randomBytes(24).toString('hex');
		const agentSecret = randomBytes(24).toString('hex');
		const tls = createDevelopmentCertificate();

		const originServer = await startLoopbackOrigin({
			build: join(WEB, 'build'),
			upstream: { host: HOST, port: operatorPort, secret: operatorSecret },
			tls,
			port: 0
		});
		undo.push(() => originServer.close());

		const settings = {
			OWNRMM_DATABASE_URL: webUrl,
			OWNRMM_MIGRATION_DATABASE_URL: migrationUrl,
			OWNRMM_AGENT_LISTEN: `${HOST}:${agentPort}`,
			OWNRMM_OPERATOR_LISTEN: `${HOST}:${operatorPort}`,
			OWNRMM_AGENT_PROXY_SECRET: agentSecret,
			OWNRMM_OPERATOR_PROXY_SECRET: operatorSecret,
			OWNRMM_OPERATOR_ORIGIN: originServer.origin,
			OWNRMM_AGENT_ORIGIN: 'agent.localhost',
			OWNRMM_SEALING_KEYS: `1:${randomBytes(32).toString('hex')}`,
			OWNRMM_POOL_SIZE: '6'
		};

		const mig = spawnSync(serverProgram, ['migrate'], {
			cwd: ROOT,
			env: cleanEnv(settings),
			stdio: ['ignore', 'pipe', 'pipe'],
			encoding: 'utf8'
		});
		if (mig.status !== 0) throw new Error(`migrate failed: ${mig.stderr}`);

		const operatorEmail = 'bench@example.test';
		const boot = spawnSync(cliProgram, ['bootstrap', operatorEmail, 'Benchmark Admin'], {
			cwd: ROOT,
			env: cleanEnv(settings),
			stdio: ['ignore', 'pipe', 'pipe'],
			encoding: 'utf8'
		});
		if (boot.status !== 0) throw new Error(`bootstrap failed: ${boot.stderr}`);
		const password = /^Password \(shown once\):\s+(\S+)$/m.exec(boot.stdout)?.[1] ?? '';
		const totpSecret = /^TOTP secret \(shown once\):\s+(\S+)$/m.exec(boot.stdout)?.[1] ?? '';
		if (password === '' || totpSecret === '') {
			throw new Error('bootstrap did not print credentials');
		}

		const serverProc = spawn(serverProgram, ['serve'], {
			cwd: ROOT,
			env: cleanEnv(settings),
			stdio: ['ignore', 'pipe', 'pipe']
		});
		undo.push(
			() =>
				new Promise((done) => {
					if (serverProc.exitCode !== null) {
						done();
						return;
					}
					serverProc.once('exit', () => done());
					serverProc.kill('SIGTERM');
					setTimeout(() => {
						if (serverProc.exitCode === null) serverProc.kill('SIGKILL');
						done();
					}, 5_000);
				})
		);

		if (!(await waitHealthy(operatorPort, operatorSecret))) {
			throw new Error('ownrmm-server did not become healthy');
		}

		// Seed 2,500 devices AFTER server startup so presence_epoch matches the live server!
		const seedStart = performance.now();
		seed2500Devices(migrationUrl, database);
		const seedMs = Number((performance.now() - seedStart).toFixed(0));

		const browser = await chromium.launch({ headless: true });
		undo.push(() => browser.close());
		const context = await browser.newContext({
			ignoreHTTPSErrors: true,
			viewport: { width: 1280, height: 800 }
		});
		const page = await context.newPage();
		/** @type {string[]} */
		const errors = [];
		page.on('pageerror', (err) => errors.push(err.message));
		page.on('console', (msg) => {
			if (msg.type() === 'error') errors.push(msg.text());
		});

		// Sign in through real UI.
		await page.goto(originServer.origin, { waitUntil: 'networkidle' });
		await page.getByLabel('Email address').fill(operatorEmail);
		await page.getByLabel('Password').fill(password);
		const totpCode = codeAt(totpSecret, stepAt(Date.now()));
		await page.getByLabel('Authenticator code').fill(totpCode);
		await page.getByRole('button', { name: 'Sign in with password' }).click();
		await page.getByRole('heading', { name: 'Overview' }).waitFor({ state: 'visible' });

		// Open /compliance and confirm 2,500 devices loaded.
		const initialStart = performance.now();
		await page.goto(`${originServer.origin}/compliance`, { waitUntil: 'networkidle' });
		await page.waitForFunction(
			() => {
				const el = document.querySelector('[data-compliance-page="true"]');
				return el && Number(el.getAttribute('data-filter-generation') ?? '0') >= 1;
			},
			undefined,
			{ timeout: 15_000 }
		);
		const initialLoadMs = Number((performance.now() - initialStart).toFixed(1));

		const counts = {
			compliant: await page.locator('[data-status-count="compliant"]').textContent(),
			drifting: await page.locator('[data-status-count="drifting"]').textContent(),
			failing: await page.locator('[data-status-count="failing"]').textContent(),
			not_applicable: await page.locator('[data-status-count="not_applicable"]').textContent(),
			stale: await page.locator('[data-status-count="stale"]').textContent(),
			unknown: await page.locator('[data-status-count="unknown"]').textContent()
		};

		const loadBefore = loadavg().map((n) => Number(n.toFixed(2)));
		const light = await measureTheme(page, 'light');
		const dark = await measureTheme(page, 'dark');
		const loadAfter = loadavg().map((n) => Number(n.toFixed(2)));

		const report = {
			host: {
				os: `${platform()} ${release()}`,
				cpu_model: cpus()[0]?.model ?? 'unknown',
				cpu_cores: cpus().length,
				ram_gib: Number((totalmem() / 1024 ** 3).toFixed(1)),
				node: process.version,
				postgresql: pgVersion,
				load_avg_before: loadBefore,
				load_avg_after: loadAfter
			},
			dataset: {
				tenants: 5,
				sites: 25,
				devices: 2500,
				policy_reports: 2400,
				compliance_rows: 94000,
				seed_ms: seedMs,
				initial_load_ms: initialLoadMs,
				rendered_counts: counts
			},
			light: light.summary,
			dark: dark.summary,
			errors,
			light_breakdown: light.breakdown,
			dark_breakdown: dark.breakdown
		};

		console.log(JSON.stringify(report, null, 2));

		if (errors.length > 0) {
			throw new Error(`Browser errors during benchmark: ${errors.join('; ')}`);
		}
		if (light.summary.p95_ms > 1000 || dark.summary.p95_ms > 1000) {
			throw new Error(
				`p95 exceeded 1000 ms budget: light=${light.summary.p95_ms} ms, dark=${dark.summary.p95_ms} ms`
			);
		}
	} finally {
		for (const step of undo.reverse()) {
			try {
				await step();
			} catch {
				// Best-effort cleanup.
			}
		}
	}
}

main().catch((err) => {
	console.error(err);
	process.exitCode = 1;
});
