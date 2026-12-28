import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import type {
	AccountFactors,
	AuditEvent,
	OperatorInfo,
	Page as ApiPage,
	SessionInfo,
	TenantInfo
} from '../src/lib/api/types.ts';
import { watch, WCAG_TAGS } from './lib/watch.ts';

// Deterministic browser tests for P1.8b invariants that do not need a 60-minute real-time wait:
// role-gated controls across all four roles, reactive step-up ONLY on `403 step_up_required`,
// duplicate-submission prevention, never replaying a request after a tenant switch, idle session
// expiry at 60 minutes of read-only polling, and user-gesture activity pings after 1 minute.

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const TENANT_B = '22222222-2222-4222-8222-222222222222';

function makeSession(
	role: 'super_admin' | 'tenant_admin' | 'technician' | 'auditor',
	tenants: SessionInfo['tenants']
): SessionInfo {
	return {
		operator: {
			id: '00000000-0000-4000-8000-000000000001',
			email: `${role}@example.test`,
			display_name: `Synthetic ${role}`,
			is_super_admin: role === 'super_admin'
		},
		tenants,
		expires_ms: Date.now() + 12 * 60 * 60 * 1000,
		step_up_until_ms: null
	};
}

async function seedSignedIn(page: Page, session: SessionInfo) {
	await page.addInitScript(() => {
		localStorage.setItem('ownrmm.session', '1');
	});
	await page.route('**/api/v1/session', async (route) => {
		if (route.request().method() === 'GET') {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(session)
			});
			return;
		}
		await route.fallback();
	});
}

async function expectAccessible(page: Page) {
	const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
	expect(
		results.violations,
		`WCAG 2.2 AA violations:\n${JSON.stringify(results.violations, null, 2)}`
	).toEqual([]);
	expect(results.passes.some((rule) => rule.id === 'color-contrast')).toBe(true);
}

test.describe('role-gated controls (MT-5, MT-48, MT-64, OA-76)', () => {
	test('super_admin sees all platform and tenant controls and passes WCAG 2.2 AA in both themes', async ({
		page,
		baseURL
	}) => {
		const session = makeSession('super_admin', [
			{ tenant_id: TENANT_A, name: 'Harbour Clinic', role: 'tenant_admin' }
		]);
		const operatorsPage: ApiPage<OperatorInfo> = {
			items: [
				{
					id: session.operator.id,
					email: session.operator.email,
					display_name: session.operator.display_name,
					is_super_admin: true,
					disabled: false,
					password_totp: true,
					passkeys: 1,
					setup_expires_ms: null
				}
			],
			next_cursor: null
		};
		const factors: AccountFactors = {
			password: true,
			totp: true,
			passkeys: [
				{
					id: '33333333-3333-4333-8333-333333333333',
					label: 'Desk key',
					algorithm: 'ES256',
					backup_eligible: false,
					backup_state: false,
					created_ms: Date.now() - 86_400_000,
					last_used_ms: Date.now() - 3_600_000
				}
			]
		};
		const auditPage: ApiPage<AuditEvent> = {
			items: [
				{
					seq: 1,
					time_ms: Date.now() - 10_000,
					actor_kind: 'operator',
					actor_id: session.operator.id,
					action: 'operator.sign_in',
					target_kind: 'operator',
					target_id: session.operator.id,
					detail: { method: 'totp' },
					entry_hash: '0'.repeat(64)
				}
			],
			next_cursor: null
		};

		await seedSignedIn(page, session);
		await page.route('**/api/v1/tenants', (route) => {
			if (route.request().method() !== 'GET') return route.fallback();
			return route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: TENANT_A,
							name: 'Harbour Clinic',
							archived: false,
							sites: 1,
							devices: 2,
							signed_script_mode: false
						}
					],
					next_cursor: null
				})
			});
		});
		await page.route(`**/api/v1/tenants/${TENANT_A}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: TENANT_A,
					name: 'Harbour Clinic',
					archived: false,
					role: 'super_admin',
					signed_script_mode: false
				} satisfies TenantInfo)
			})
		);
		await page.route('**/api/v1/operators', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(operatorsPage)
			})
		);
		await page.route('**/api/v1/account/factors', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(factors)
			})
		);
		await page.route('**/api/v1/audit', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(auditPage)
			})
		);

		const seen = watch(page);
		for (const scheme of ['light', 'dark'] as const) {
			await page.emulateMedia({ colorScheme: scheme });
			await page.goto('/', { waitUntil: 'networkidle' });
			await expect(page.getByRole('link', { name: 'Operators' })).toBeVisible();
			await expect(page.getByRole('link', { name: 'Audit' })).toBeVisible();
			await expect(page.getByRole('heading', { name: 'Create tenant' })).toBeVisible();
			await expect(page.getByRole('heading', { name: 'Manage tenant roles' })).toBeVisible();
			await expectAccessible(page);

			await page.goto('/operators', { waitUntil: 'networkidle' });
			await expect(page.getByRole('heading', { name: 'Create operator' })).toBeVisible();
			await expectAccessible(page);

			await page.goto('/account', { waitUntil: 'networkidle' });
			await expect(page.getByRole('heading', { name: 'Account security' })).toBeVisible();
			await expect(page.getByText('Desk key')).toBeVisible();
			await expectAccessible(page);
			// The licenses of what the console contains are one link away.
			const notices = page.getByRole('link', { name: 'their licenses are here' });
			const text = await page.request.get((await notices.getAttribute('href'))!);
			expect(text.headers()['content-type']).toBe('text/plain; charset=utf-8');
			expect(await text.text()).toMatch(
				/svelte \d+\.\d+\.\d+ \(MIT\)[^]+Permission is hereby granted/
			);

			await page.goto('/audit', { waitUntil: 'networkidle' });
			await expect(page.getByRole('heading', { name: 'Platform audit entries' })).toBeVisible();
			await expectAccessible(page);
		}

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('technician and auditor never see controls their role cannot use, and per-tenant roles update on switch', async ({
		page,
		baseURL
	}) => {
		const multiSession = makeSession('tenant_admin', [
			{ tenant_id: TENANT_A, name: 'Alpha Org', role: 'tenant_admin' },
			{ tenant_id: TENANT_B, name: 'Beta Org', role: 'technician' }
		]);
		let operatorsRequested = false;
		let platformAuditRequested = false;
		let betaAuditRequested = false;

		await seedSignedIn(page, multiSession);
		await page.route(`**/api/v1/tenants/${TENANT_A}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: TENANT_A,
					name: 'Alpha Org',
					archived: false,
					role: 'tenant_admin',
					signed_script_mode: false
				} satisfies TenantInfo)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_B}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: TENANT_B,
					name: 'Beta Org',
					archived: false,
					role: 'technician',
					signed_script_mode: false
				} satisfies TenantInfo)
			})
		);
		await page.route('**/api/v1/operators**', (route) => {
			operatorsRequested = true;
			return route.fulfill({ status: 403, body: '{"error":"permission_denied","message":"no"}' });
		});
		await page.route('**/api/v1/audit**', (route) => {
			platformAuditRequested = true;
			return route.fulfill({ status: 403, body: '{"error":"permission_denied","message":"no"}' });
		});
		await page.route(`**/api/v1/tenants/${TENANT_B}/audit**`, (route) => {
			betaAuditRequested = true;
			return route.fulfill({ status: 403, body: '{"error":"permission_denied","message":"no"}' });
		});

		const seen = watch(page);
		await page.goto('/', { waitUntil: 'networkidle' });

		// In Alpha Org (tenant_admin): no Operators link, no Create tenant, YES Manage tenant roles & Audit.
		await expect(page.getByRole('link', { name: 'Operators' })).toHaveCount(0);
		await expect(page.getByRole('heading', { name: 'Create tenant' })).toHaveCount(0);
		await expect(page.getByRole('heading', { name: 'Manage tenant roles' })).toBeVisible();
		await expect(page.getByRole('link', { name: 'Audit' })).toBeVisible();

		// Switch to Beta Org (technician): Manage tenant roles AND Audit disappear immediately (MT-5, MT-48).
		await page.getByLabel('Active tenant').selectOption(TENANT_B);
		await expect(page.getByRole('heading', { name: 'Tenant: Beta Org' })).toBeVisible();
		await expect(page.getByRole('heading', { name: 'Manage tenant roles' })).toHaveCount(0);
		await expect(page.getByRole('link', { name: 'Audit' })).toHaveCount(0);

		// Visiting /operators directly as non-super_admin shows Access restricted without calling the API.
		await page.goto('/operators', { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { name: 'Access restricted' })).toBeVisible();
		expect(operatorsRequested).toBe(false);

		// Verify auditor role: sees Audit (tenant only), never Manage tenant roles or Operators.
		const auditorSession = makeSession('auditor', [
			{ tenant_id: TENANT_A, name: 'Alpha Org', role: 'auditor' }
		]);
		await page.unroute('**/api/v1/session');
		await page.route('**/api/v1/session', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(auditorSession)
			})
		);
		await page.unroute(`**/api/v1/tenants/${TENANT_A}`);
		await page.route(`**/api/v1/tenants/${TENANT_A}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: TENANT_A,
					name: 'Alpha Org',
					archived: false,
					role: 'auditor',
					signed_script_mode: false
				} satisfies TenantInfo)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}/audit`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null })
			})
		);
		await page.goto('/', { waitUntil: 'networkidle' });
		await expect(page.getByRole('link', { name: 'Operators' })).toHaveCount(0);
		await expect(page.getByRole('heading', { name: 'Manage tenant roles' })).toHaveCount(0);
		await expect(page.getByRole('link', { name: 'Audit' })).toBeVisible();

		await page.getByRole('link', { name: 'Audit' }).click();
		await expect(page.getByRole('heading', { name: 'Tenant audit entries' })).toBeVisible();
		expect(platformAuditRequested).toBe(false);
		expect(betaAuditRequested).toBe(false);
		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
});

test.describe('step-up, duplicate prevention, and tenant switching', () => {
	test('prompts for step-up ONLY on 403 step_up_required, prevents duplicate submits, and never replays after a tenant switch', async ({
		page
	}) => {
		const session = makeSession('super_admin', [
			{ tenant_id: TENANT_A, name: 'Alpha Org', role: 'super_admin' },
			{ tenant_id: TENANT_B, name: 'Beta Org', role: 'super_admin' }
		]);
		await seedSignedIn(page, session);
		await page.route('**/api/v1/account/factors', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ password: true, totp: true, passkeys: [] } satisfies AccountFactors)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_A}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: TENANT_A,
					name: 'Alpha Org',
					archived: false,
					role: 'super_admin',
					signed_script_mode: false
				} satisfies TenantInfo)
			})
		);
		await page.route(`**/api/v1/tenants/${TENANT_B}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: TENANT_B,
					name: 'Beta Org',
					archived: false,
					role: 'super_admin',
					signed_script_mode: false
				} satisfies TenantInfo)
			})
		);

		// 1. Duplicate submission prevention on POST /api/v1/tenants:
		let createCount = 0;
		let releaseCreate!: () => void;
		const createStarted = new Promise<void>((resolve) => {
			page.route('**/api/v1/tenants', async (route) => {
				if (route.request().method() === 'GET') {
					await route.fulfill({
						status: 200,
						contentType: 'application/json',
						body: JSON.stringify({
							items: [
								{
									id: TENANT_A,
									name: 'Alpha Org',
									archived: false,
									sites: 0,
									devices: 0,
									signed_script_mode: false
								},
								{
									id: TENANT_B,
									name: 'Beta Org',
									archived: false,
									sites: 0,
									devices: 0,
									signed_script_mode: false
								}
							],
							next_cursor: null
						})
					});
					return;
				}
				if (route.request().method() !== 'POST') return route.fallback();
				createCount += 1;
				resolve();
				await new Promise<void>((done) => {
					releaseCreate = done;
				});
				await route.fulfill({
					status: 201,
					contentType: 'application/json',
					body: JSON.stringify({
						id: '33333333-3333-4333-8333-333333333333',
						name: 'Gamma Org',
						archived: false,
						role: 'super_admin',
						signed_script_mode: true
					} satisfies TenantInfo)
				});
			});
		});

		await page.route('**/api/v1/tenants/33333333-3333-4333-8333-333333333333', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: '33333333-3333-4333-8333-333333333333',
					name: 'Gamma Org',
					archived: false,
					role: 'super_admin',
					signed_script_mode: true
				} satisfies TenantInfo)
			})
		);
		await page.route('**/api/v1/tenants/33333333-3333-4333-8333-333333333333/signing', (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ signed_script_mode: true, key_list: null })
			})
		);

		await page.goto('/', { waitUntil: 'networkidle' });
		await page.getByLabel('Tenant name').fill('Gamma Org');
		const createButton = page.getByRole('button', { name: 'Create tenant' });
		await createButton.click();
		await createStarted;
		// Even while in flight, button is disabled and second submit cannot fire.
		await expect(page.getByRole('button', { name: 'Creating…' })).toBeDisabled();
		expect(createCount).toBe(1);
		releaseCreate();
		await expect(page.getByText('Tenant "Gamma Org" created.')).toBeVisible();
		// Step-up prompt did NOT appear because server answered 201 directly (even with step_up_until_ms: null).
		await expect(page.getByRole('dialog')).toBeHidden();

		// 2. Reactive step-up ONLY on 403 step_up_required, and NEVER replaying after tenant switch:
		let tenantARoleCalls = 0;
		await page.route(`**/api/v1/tenants/${TENANT_A}/roles`, async (route) => {
			tenantARoleCalls += 1;
			await route.fulfill({
				status: 403,
				contentType: 'application/json',
				body: JSON.stringify({ error: 'step_up_required', message: 'Fresh verification required.' })
			});
		});

		await page.getByLabel('Active tenant').selectOption(TENANT_A);
		await expect(page.getByRole('heading', { name: 'Tenant: Alpha Org' })).toBeVisible();

		await page.getByLabel('Operator email').fill('someone@example.test');
		await page.getByRole('button', { name: 'Save role' }).click();

		// Dialog opens ONLY after the server returned 403 step_up_required, with the fresh-code note.
		// Because this operator has TOTP and zero passkeys, ONLY the TOTP form is shown (no passkey button).
		const dialog = page.getByRole('dialog');
		await expect(dialog).toBeVisible();
		await expect(dialog).toContainText('A one-time code is accepted once.');
		await expect(dialog.getByRole('button', { name: 'Verify with passkey' })).toHaveCount(0);
		expect(tenantARoleCalls).toBe(1);

		// Cancel step-up (e.g. Escape) and switch tenants -> must NEVER replay the request for Tenant A.
		await page.keyboard.press('Escape');
		await expect(dialog).toBeHidden();
		await page.getByLabel('Active tenant').selectOption(TENANT_B);
		await expect(page.getByRole('heading', { name: 'Tenant: Beta Org' })).toBeVisible();
		expect(tenantARoleCalls).toBe(1);

		// 3. Switch tenants while a tenant-scoped mutation is IN FLIGHT before 403 arrives:
		// the request is aborted, step-up NEVER opens, and ZERO replay is sent.
		let tenantBRoleCalls = 0;
		let releaseTenantBRole!: () => void;
		const tenantBRoleStarted = new Promise<void>((resolve) => {
			page.route(`**/api/v1/tenants/${TENANT_B}/roles`, async (route) => {
				tenantBRoleCalls += 1;
				resolve();
				await new Promise<void>((done) => {
					releaseTenantBRole = done;
				});
				try {
					await route.fulfill({
						status: 403,
						contentType: 'application/json',
						body: JSON.stringify({ error: 'step_up_required', message: 'Fresh proof needed.' })
					});
				} catch {
					// Already aborted by client on tenant switch.
				}
			});
		});

		await page.getByLabel('Operator email').fill('other@example.test');
		await page.getByRole('button', { name: 'Save role' }).click();
		await tenantBRoleStarted;
		await page.getByLabel('Active tenant').selectOption(TENANT_A);
		releaseTenantBRole();
		await expect(page.getByRole('heading', { name: 'Tenant: Alpha Org' })).toBeVisible();
		await expect(page.getByRole('dialog')).toBeHidden();
		expect(tenantBRoleCalls).toBe(1);
	});
});

test.describe('idle timeout and read-only activity renewal (Q-45, Q-77)', () => {
	test('untouched polling tab sends zero activity pings and signs out at exactly 60 minutes; user gesture after 1 minute sends POST /api/v1/session/activity', async ({
		page
	}) => {
		const startMs = Date.UTC(2026, 11, 14, 12, 0, 0);
		await page.clock.install({ time: startMs });

		const session = makeSession('super_admin', []);
		let simulatedNow = startMs;
		let sessionReads = 0;
		let activityPosts = 0;
		let lastRenewedMs = startMs;

		await page.addInitScript(() => {
			localStorage.setItem('ownrmm.session', '1');
		});
		await page.route('**/api/v1/session', async (route) => {
			if (route.request().method() !== 'GET') return route.fallback();
			sessionReads += 1;
			// Exact 60-minute idle limit (MT-95: denied at equality 3,600,000 ms).
			if (simulatedNow - lastRenewedMs >= 3_600_000) {
				await route.fulfill({
					status: 401,
					contentType: 'application/json',
					body: JSON.stringify({ error: 'unauthenticated', message: 'Session ended.' })
				});
				return;
			}
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(session)
			});
		});
		await page.route('**/api/v1/tenants', async (route) => {
			if (route.request().method() !== 'GET') return route.fallback();
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({ items: [], next_cursor: null })
			});
		});
		await page.route('**/api/v1/session/activity', async (route) => {
			activityPosts += 1;
			lastRenewedMs = simulatedNow;
			await route.fulfill({ status: 204, body: '' });
		});

		await page.goto('/', { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();

		// Turn on read-only 30s polling, then leave the tab completely untouched for 59m 30s.
		await page.getByLabel('Auto-refresh reads (30s)').check();
		expect(activityPosts).toBe(0);

		for (let minute = 0; minute < 59; minute += 1) {
			simulatedNow += 60_000;
			await page.clock.runFor(60_000);
		}
		// Still signed in just before 60 minutes, with many GET polls and ZERO activity pings.
		expect(sessionReads).toBeGreaterThan(50);
		expect(activityPosts).toBe(0);
		await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();

		// Advance past exact 60-minute boundary (3,600,000 ms): next read gets 401 -> signed out!
		simulatedNow += 60_000;
		await page.clock.runFor(60_000);
		await expect(page.getByRole('heading', { name: 'Sign in to OwnRMM' })).toBeVisible();
		await expect(page.getByText('Your session has ended. Sign in again.')).toBeVisible();
		expect(activityPosts).toBe(0);

		// Part 2: User interaction after >= 1 minute of reads-only DOES send POST /api/v1/session/activity.
		lastRenewedMs = simulatedNow;
		await page.evaluate(() => localStorage.setItem('ownrmm.session', '1'));
		await page.goto('/', { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();

		// Advance 61 seconds with no interaction -> still 0 activity POSTs (never on a timer).
		simulatedNow += 61_000;
		await page.clock.runFor(61_000);
		expect(activityPosts).toBe(0);

		// Real keyboard press -> sends exactly one POST /api/v1/session/activity.
		// Waits for the answer, not the request: the count goes up when the route handles it, which
		// is after the browser reports that it was sent.
		const activityWait = page.waitForResponse(
			(res) =>
				res.request().method() === 'POST' &&
				new URL(res.url()).pathname === '/api/v1/session/activity'
		);
		await page.keyboard.press('Tab');
		const answered = await activityWait;
		expect(answered.request().postData()).toBeNull();
		expect(activityPosts).toBe(1);
	});
});
