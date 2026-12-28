import { expect, test, type Page, type Route } from '@playwright/test';
import type {
	DeviceInfo,
	DeviceInventory,
	DeviceSummary,
	JobInfo,
	SessionInfo,
	TenantSummary
} from '../src/lib/api/types.ts';
import { NOTHING_KNOWN } from './lib/rollouts-mock.ts';
import {
	NEVER_SAID,
	NO_CHANGES,
	NO_PROTECTION_EXCEPTIONS,
	NOTHING_TAKEN_BACK,
	NO_PCS
} from './lib/signed-mode.ts';

// P1.13: an address that names a tenant opens in that tenant, whichever one the console had selected
// (MT-44). The console learns its tenants in ways a link must not depend on: a member's come with the
// session, a super administrator's with a list that arrives later and holds one page of them.

const ASPEN = '11111111-1111-4111-8111-111111111111';
const WILLOW = '22222222-2222-4222-8222-222222222222';
const ASPEN_DEVICE = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd1';
const WILLOW_DEVICE = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee1';
const WILLOW_JOB = '77777777-7777-4777-8777-777777777771';
const WHEN_MS = Date.UTC(2026, 11, 14, 15, 30, 0);

const NAMES: Record<string, string> = { [ASPEN]: 'Aspen Dental', [WILLOW]: 'Willow Clinic' };
const HOSTS: Record<string, { id: string; hostname: string }> = {
	[ASPEN]: { id: ASPEN_DEVICE, hostname: 'ASPEN-DESK-01' },
	[WILLOW]: { id: WILLOW_DEVICE, hostname: 'WILLOW-DESK-01' }
};

type Fixture = {
	superAdmin: boolean;
	/** The tenants the session itself names. */
	member: string[];
	/** The tenants whose resources the server answers for. */
	visible: string[];
	/** The first page of a super administrator's tenants. */
	listed?: string[];
	/** Holds the tenant list back until this resolves. */
	listAfter?: Promise<void>;
};

function device(tenantId: string): DeviceSummary {
	return {
		id: HOSTS[tenantId]!.id,
		site_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1',
		hostname: HOSTS[tenantId]!.hostname,
		os_family: 'windows',
		os_version: '10.0',
		arch: 'x86_64',
		agent_version: '0.1.0',
		ring: 'standard',
		connected: true,
		enrolled_ms: WHEN_MS,
		last_seen_ms: WHEN_MS,
		revoked_ms: null
	};
}

const JOB: JobInfo = {
	id: WILLOW_JOB,
	device_id: WILLOW_DEVICE,
	author_operator_id: '00000000-0000-4000-8000-000000000001',
	rule_id: null,
	tenant_script_version_id: '66666666-6666-4666-8666-666666666661',
	global_script_version_id: null,
	request_id: '88888888-8888-4888-8888-888888888881',
	state: 'expired',
	kind: 'script',
	updates: null,
	restart: null,
	interpreter: 'powershell',
	body_sha256: 'a'.repeat(64),
	timeout_s: 120,
	output_cap_bytes: 262_144,
	created_ms: WHEN_MS,
	expires_ms: WHEN_MS + 60_000,
	started_ms: null,
	finished_ms: null,
	cancelled_ms: null,
	exit_code: null,
	output_kept_bytes: 0,
	output_sha256: null,
	output_mismatch: false,
	signed_key_id: null,
	signed_signer: null,
	secret_env: [],
	sent_ms: null,
	acknowledged_ms: null,
	granted_ms: null,
	cancelled_by: null,
	cancel_resolved_ms: null,
	result_received_ms: null,
	restore_lost_ms: null,
	refusal_reason: null,
	check_reason: null,
	check_detail: null,
	output_bytes: null,
	agent_output_sha256: null
};

/** Answers the console as the server does: 404 for everything in a tenant the operator cannot see. */
async function mount(page: Page, fixture: Fixture): Promise<string[]> {
	const asked: string[] = [];
	const session: SessionInfo = {
		operator: {
			id: '00000000-0000-4000-8000-000000000001',
			email: 'links@example.test',
			display_name: 'Synthetic operator',
			is_super_admin: fixture.superAdmin
		},
		tenants: fixture.member.map((id) => ({
			tenant_id: id,
			name: NAMES[id]!,
			role: 'technician' as const
		})),
		expires_ms: Date.now() + 12 * 60 * 60 * 1000,
		step_up_until_ms: null
	};
	const json = (route: Route, body: unknown, status = 200) =>
		route
			.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) })
			// The page may have cancelled the request on a tenant switch.
			.catch(() => {});

	await page.addInitScript(() => localStorage.setItem('ownrmm.session', '1'));
	await page.routeWebSocket('**/output/stream**', () => {});
	await page.route('**/api/v1/**', async (route) => {
		const path = new URL(route.request().url()).pathname.replace('/api/v1', '');
		asked.push(path);
		const empty = { items: [], next_cursor: null };
		if (path === '/session') return json(route, session);
		if (path === '/tenants') {
			await fixture.listAfter;
			const listed = fixture.listed ?? [];
			return json(route, {
				items: listed.map(
					(id) =>
						({
							id,
							name: NAMES[id]!,
							archived: false,
							sites: 1,
							devices: 1,
							signed_script_mode: false
						}) satisfies TenantSummary
				),
				next_cursor: listed.length < fixture.visible.length ? 'more' : null
			});
		}
		const [, tenantId, rest] = /^\/tenants\/([^/]+)(.*)$/.exec(path) ?? [];
		if (tenantId === undefined || !fixture.visible.includes(tenantId)) {
			return json(route, { error: 'not_found', message: 'There is nothing here.' }, 404);
		}
		const own = device(tenantId);
		if (rest === '') {
			return json(route, {
				id: tenantId,
				name: NAMES[tenantId]!,
				archived: false,
				role: fixture.superAdmin ? 'super_admin' : 'technician',
				signed_script_mode: false
			});
		}
		if (rest === '/devices') return json(route, { items: [own], next_cursor: null });
		if (rest === `/devices/${own.id}`) {
			return json(route, {
				...own,
				enrollment_token_id: null,
				capabilities: {},
				reported_policy_sha256: null,
				last_protocol_version: 1
			} satisfies DeviceInfo);
		}
		if (rest === `/devices/${own.id}/inventory`) {
			return json(route, {
				device_id: own.id,
				site_id: own.site_id,
				connected: true,
				last_seen_ms: WHEN_MS,
				hardware: null,
				os: null,
				network: null,
				software: null,
				services: null,
				accounts: null,
				readiness: null
			} satisfies DeviceInventory);
		}
		if (rest === `/devices/${own.id}/signed-mode`) return json(route, NEVER_SAID);
		if (rest === `/devices/${own.id}/agent-update`) return json(route, NOTHING_KNOWN);
		if (rest === '/signed-mode') return json(route, NO_PCS);
		if (rest === '/trust-changes') return json(route, NO_CHANGES);
		if (rest === '/signature-withdrawals') return json(route, NOTHING_TAKEN_BACK);
		if (rest === '/protection-exceptions') return json(route, NO_PROTECTION_EXCEPTIONS);
		if (rest === `/jobs/${WILLOW_JOB}` && tenantId === WILLOW) return json(route, JOB);
		if (rest === '/alerts') {
			return json(route, {
				totals: { open: 0, acknowledged: 0, suppressed: 0, resolved: 0 },
				alerts: [],
				next_cursor: null
			});
		}
		if (rest === '/sites' || rest === '/jobs' || rest === '/alert-routes') {
			return json(route, empty);
		}
		return json(route, { error: 'not_found', message: 'There is nothing here.' }, 404);
	});
	return asked;
}

const picker = (page: Page) => page.getByLabel('Active tenant');

async function expectWillowDevice(page: Page) {
	await expect(page.getByRole('heading', { level: 1, name: 'WILLOW-DESK-01' })).toBeVisible();
	await expect(picker(page)).toHaveValue(WILLOW);
	await page.waitForLoadState('networkidle');
	await expect(page).toHaveURL(new RegExp(`/devices/${WILLOW}/${WILLOW_DEVICE}$`));
	await expect(page.getByRole('heading', { level: 1, name: 'WILLOW-DESK-01' })).toBeVisible();
	await expect(picker(page)).toHaveValue(WILLOW);
}

async function expectWillowJob(page: Page) {
	const heading = page.getByRole('heading', { level: 1, name: /^Job / });
	await expect(heading).toBeVisible();
	await expect(picker(page)).toHaveValue(WILLOW);
	await page.waitForLoadState('networkidle');
	await expect(page).toHaveURL(new RegExp(`/jobs/${WILLOW}/${WILLOW_JOB}$`));
	await expect(heading).toBeVisible();
	await expect(picker(page)).toHaveValue(WILLOW);
}

const OPERATORS: Array<{ name: string; fixture: Fixture }> = [
	{
		name: 'a member of both tenants',
		fixture: { superAdmin: false, member: [ASPEN, WILLOW], visible: [ASPEN, WILLOW] }
	},
	{
		name: 'a super administrator with no role of their own',
		fixture: { superAdmin: true, member: [], visible: [ASPEN, WILLOW], listed: [ASPEN, WILLOW] }
	},
	{
		name: 'a super administrator with a role in another tenant',
		fixture: {
			superAdmin: true,
			member: [ASPEN],
			visible: [ASPEN, WILLOW],
			listed: [ASPEN, WILLOW]
		}
	},
	{
		name: 'a super administrator whose first page of tenants leaves this one out',
		fixture: { superAdmin: true, member: [], visible: [ASPEN, WILLOW], listed: [ASPEN] }
	}
];

test.describe('P1.13 an address that names a tenant opens in that tenant', () => {
	for (const { name, fixture } of OPERATORS) {
		test(`device, job and alert addresses open and reload for ${name}`, async ({ page }) => {
			const asked = await mount(page, fixture);

			await page.goto(`/devices/${WILLOW}/${WILLOW_DEVICE}`);
			await expectWillowDevice(page);
			await page.reload();
			await expectWillowDevice(page);

			await page.goto(`/jobs/${WILLOW}/${WILLOW_JOB}`);
			await expectWillowJob(page);
			await page.reload();
			await expectWillowJob(page);

			for (const [query, tab, path] of [
				['scope=tenant', 'Selected tenant: Willow Clinic', '/alerts'],
				...(fixture.superAdmin ? [['tab=routes', 'Notification routes', '/alert-routes']] : [])
			] as Array<[string, string, string]>) {
				asked.length = 0;
				await page.goto(`/alerts?${query}&tenant_id=${WILLOW}`);
				await expect(page.getByRole('tab', { name: tab })).toHaveAttribute('aria-selected', 'true');
				await expect(picker(page)).toHaveValue(WILLOW);
				await page.waitForLoadState('networkidle');
				await expect(picker(page)).toHaveValue(WILLOW);
				expect(asked).toContain(`/tenants/${WILLOW}${path}`);
				expect(asked).not.toContain(`/tenants/${ASPEN}${path}`);
			}
		});
	}

	test('the device stays open when the list of tenants arrives after it', async ({ page }) => {
		let release!: () => void;
		const listAfter = new Promise<void>((done) => {
			release = done;
		});
		await mount(page, {
			superAdmin: true,
			member: [],
			visible: [ASPEN, WILLOW],
			listed: [ASPEN],
			listAfter
		});
		const list = page.waitForResponse((response) => response.url().endsWith('/api/v1/tenants'));
		await page.goto(`/devices/${WILLOW}/${WILLOW_DEVICE}`);
		await expect(page.getByRole('heading', { level: 1, name: 'WILLOW-DESK-01' })).toBeVisible();
		release();
		await list;
		await expect(picker(page).locator('option')).toHaveCount(2);
		await expectWillowDevice(page);
	});

	for (const { name, fixture } of OPERATORS.slice(0, 2))
		test(`choosing another tenant on a device or a job page leaves for that tenant, for ${name}`, async ({
			page
		}) => {
			await mount(page, fixture);

			await page.goto(`/devices/${WILLOW}/${WILLOW_DEVICE}`);
			await expectWillowDevice(page);
			await picker(page).selectOption(ASPEN);
			await expect(page).toHaveURL(/\/devices$/);
			await expect(page.getByRole('link', { name: 'ASPEN-DESK-01' })).toBeVisible();
			await expect(picker(page)).toHaveValue(ASPEN);
			await expect(page.getByText('WILLOW-DESK-01')).toHaveCount(0);

			// Back is the device's address again, and so its tenant.
			await page.goBack();
			await expectWillowDevice(page);

			await page.goto(`/jobs/${WILLOW}/${WILLOW_JOB}`);
			await expectWillowJob(page);
			await picker(page).selectOption(ASPEN);
			await expect(page).toHaveURL(/\/jobs$/);
			await expect(picker(page)).toHaveValue(ASPEN);
		});

	for (const { name, fixture } of [
		{
			name: 'a tenant the operator has no role in',
			fixture: { superAdmin: false, member: [ASPEN], visible: [ASPEN] }
		},
		{
			name: 'a tenant that does not exist, for a super administrator,',
			fixture: { superAdmin: true, member: [], visible: [ASPEN], listed: [ASPEN] }
		}
	] satisfies typeof OPERATORS)
		test(`${name} is not named, and the selection stays`, async ({ page }) => {
			await mount(page, fixture);

			await page.goto(`/devices/${WILLOW}/${WILLOW_DEVICE}`);
			await expect(page.getByRole('alert')).toHaveText('Device not found in this tenant.');
			await page.waitForLoadState('networkidle');
			await expect(page).toHaveURL(new RegExp(`/devices/${WILLOW}/${WILLOW_DEVICE}$`));
			await expect(picker(page)).toHaveValue(ASPEN);
			await expect(picker(page).locator('option')).toHaveCount(1);
			await expect(page.locator('body')).not.toContainText(/willow/i);

			await page.goto(`/jobs/${WILLOW}/${WILLOW_JOB}`);
			await expect(page.getByRole('alert')).toHaveText('There is nothing here.');
			await expect(picker(page)).toHaveValue(ASPEN);
			await expect(page.locator('body')).not.toContainText(/willow/i);

			await page.goto(`/alerts?scope=tenant&tenant_id=${WILLOW}`);
			await expect(
				page.getByRole('tab', { name: 'Selected tenant: Aspen Dental' })
			).toHaveAttribute('aria-selected', 'true');
			await expect(picker(page)).toHaveValue(ASPEN);
			await expect(page.locator('body')).not.toContainText(/willow/i);
		});
});
