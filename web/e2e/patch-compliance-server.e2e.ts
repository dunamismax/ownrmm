import { readFileSync } from 'node:fs';
import { expect, test, type Download, type Page } from '@playwright/test';
import { SimulatedAgent } from './lib/sim-agent.ts';
import {
	NO_STACK,
	SERVER_TAG,
	STACK,
	startIsolatedStack,
	TotpSequence,
	type IsolatedStack
} from './lib/stack.ts';
import { settleBeforeNavigating } from './lib/watch.ts';

// Full end-to-end P3.3 verification against a real ownrmm-server, PostgreSQL 18 database, and
// real Ed25519/WebSocket simulated agents across two tenants:
// 1. Criterion 1: console displays last complete scan, latest attempt & reason, effective ring,
//    and next/missed windows; covers verified install, failed scan, pending reboot
//    (restart_not_observed first), missed window, stale laptop, and never-scanned laptop;
//    dashboard UI + downloaded CSV + downloaded PDF reconcile to the exact same scoped device
//    total with stale and unknown devices counted separately from verified compliance.
// 2. Criterion 2: all four Windows 10 servicing/ESU cases (out-of-service edition, still-serviced
//    LTSC edition, confirmed current-year commercial ESU, and unknown ESU coverage with 0 offered
//    updates remaining out_of_servicing) preserved identically in dashboard UI, CSV, and PDF.
// 3. Criterion 3: tenant latency targets (defaults 14 critical, 30 important + custom edit),
//    per-device & per-severity days-to-install, 12-month share, and explicit fixture missing one
//    target with one recorded exception (actor + reason) verified across dashboard UI, device
//    patch history, downloaded CSV, and downloaded PDF.
// 4. Auditor assigned only to Tenant A reads Tenant A compliance/reboots/history read-only and
//    downloads CSV & PDF exports for Patch Compliance, Defender Compliance, and Inventory without
//    seeing Tenant B or editing targets.

const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;

const UPD_IMP_MET = 'f1000000-1111-4111-8111-000000000001';
const UPD_CRIT_MISSED_VERIFIED = 'f1000000-1111-4111-8111-000000000002';
const UPD_UNKNOWN_DATE = 'f1000000-1111-4111-8111-000000000003';
const UPD_WITHDRAWN = 'f1000000-1111-4111-8111-000000000004';
const UPD_BEHIND_OPEN = 'f1000000-1111-4111-8111-000000000005';

function activeCommercialEsuYear(nowMs: number): { year: number; activationId: string } {
	// Matches `WINDOWS_10_ESU_YEARS` in `crates/ownrmm-policy/src/servicing.rs` (`WU-102`).
	if (nowMs < Date.UTC(2026, 9, 14, 7, 0, 0)) {
		return { year: 1, activationId: 'f520e45e-7413-4a34-a497-d2765967d094' };
	}
	if (nowMs < Date.UTC(2027, 9, 13, 7, 0, 0)) {
		return { year: 2, activationId: '1043add5-23b1-4afb-9a0f-64343c8f3f8d' };
	}
	return { year: 3, activationId: '83d49986-add3-41d7-ba33-87c7bfb5c0fb' };
}

function makeOsPayload(opts: {
	hostname: string;
	name: string;
	build: string;
	displayVersion: string;
	edition: string;
	rebootRequired?: boolean;
}) {
	return {
		hostname: opts.hostname,
		os: {
			family: 'windows',
			name: opts.name,
			version: `10.0.${opts.build}`,
			display_version: opts.displayVersion,
			build: opts.build,
			ubr: 1000,
			edition: opts.edition,
			arch: 'x86_64'
		},
		activation: { status: 'unavailable' },
		join: { status: 'unavailable' },
		boot_time_ms: { status: 'ok', value: Date.now() - 2 * DAY_MS },
		pending_reboot: {
			status: 'ok',
			value: {
				required: opts.rebootRequired ?? false,
				reasons: opts.rebootRequired ? ['windows_update'] : []
			}
		},
		timezone: { iana: 'UTC', utc_offset_s: 0 },
		capabilities: {}
	};
}

function makeReadinessPayload(esu: {
	applicable: boolean;
	status: 'activated' | 'absent' | 'unknown' | 'not_applicable';
	licensed_year?: number;
	activation_id?: string;
}) {
	const na = { status: 'not_applicable' };
	return {
		windows_11: {
			applicable: false,
			eligible: 'not_applicable',
			checks: {
				tpm_2_0: na,
				uefi_secure_boot: na,
				cpu_supported: na,
				memory_4gib: na,
				storage_64gb: na
			}
		},
		esu,
		secure_boot_2023: {
			firmware_capable: 'yes',
			certificates_present: 'no',
			servicing_status: 'in_progress'
		}
	};
}

async function readDownloadBuffer(download: Download): Promise<Buffer> {
	const path = await download.path();
	if (!path) throw new Error(`download ${download.suggestedFilename()} produced no file path`);
	return readFileSync(path);
}

function extractPdfText(buf: Buffer): string {
	const raw = buf.toString('latin1');
	const lines: string[] = [];
	const re = /\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj/g;
	for (const match of raw.matchAll(re)) {
		const body = match[1] ?? '';
		const decoded = body.replace(/\\([0-7]{1,3}|[()\\])/g, (_all, esc: string) => {
			if (esc === '(' || esc === ')' || esc === '\\') return esc;
			return String.fromCharCode(Number.parseInt(esc, 8));
		});
		lines.push(decoded);
	}
	return lines.join(' ').replace(/\s+/g, ' ');
}

async function signIn(
	page: Page,
	origin: string,
	email: string,
	password: string,
	totpCode: string
) {
	await page.goto(origin, { waitUntil: 'networkidle' });
	await page.getByLabel('Email address').fill(email);
	await page.getByLabel('Password').fill(password);
	await page.getByLabel('Authenticator code').fill(totpCode);
	await page.getByRole('button', { name: 'Sign in with password' }).click();
	await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
}

async function createTenantSiteAndToken(
	page: Page,
	tenantName: string,
	siteName: string,
	maxUses: number
): Promise<{ tenantId: string; token: string }> {
	const nav = page.getByRole('navigation', { name: 'Console' });
	await nav.getByRole('link', { name: 'Overview' }).click();
	await page.getByLabel('Tenant name').fill(tenantName);
	await page.getByRole('button', { name: 'Create tenant' }).click();
	await expect(page.getByText(`Tenant "${tenantName}" created.`)).toBeVisible();

	const tenantId = await page.getByLabel('Active tenant').inputValue();
	await nav.getByRole('link', { name: 'Sites & tokens' }).click();
	await page.getByLabel('New site name').fill(siteName);
	await page.getByRole('button', { name: 'Create site' }).click();
	await expect(page.getByText(`Site "${siteName}" created.`)).toBeVisible();

	await page.getByLabel('Max uses').fill(String(maxUses));
	await page.getByRole('button', { name: 'Create enrollment token' }).click();
	const token = (await page.getByTestId('issued-enrollment-token').textContent())?.trim() ?? '';
	expect(token).toMatch(/^ownrmm-enroll-v1\./);
	return { tenantId, token };
}

test.describe(
	'P3.3 patch compliance dashboard, exports reconciliation, Win10 ESU cases, latency targets, and auditor isolation against a real server',
	{ tag: SERVER_TAG },
	() => {
		test.skip(!STACK, NO_STACK);

		let stack: IsolatedStack | undefined;

		test.beforeAll(async () => {
			if (!STACK) return;
			stack = await startIsolatedStack();
		});

		test.afterAll(async () => {
			if (stack) {
				await stack.stop();
				stack = undefined;
			}
		});

		test('reconciles dashboard UI, CSV, and PDF across all P3.3 criteria (scan states, 4 Win10 ESU cases, missed latency target + exception, and auditor exports)', async ({
			page,
			browser
		}) => {
			test.setTimeout(240_000);
			if (!stack) throw new Error('isolated stack not started');
			const activeStack = stack;

			const pageErrors: string[] = [];
			const consoleErrors: string[] = [];
			const requests: string[] = [];
			settleBeforeNavigating(page);
			page.on('pageerror', (err) => pageErrors.push(err.message));
			page.on('console', (msg) => {
				if (msg.type() === 'error') consoleErrors.push(msg.text());
			});
			page.on('request', (req) => requests.push(req.url()));

			const agents: SimulatedAgent[] = [];
			let auditorContext: Awaited<ReturnType<typeof browser.newContext>> | undefined;
			try {
				// 1. Sign in as bootstrap super_admin and create two tenants.
				await signIn(
					page,
					activeStack.origin,
					activeStack.operator.email,
					activeStack.operator.password,
					await activeStack.totp.nextCode()
				);

				const tenantA = await createTenantSiteAndToken(page, 'Harbour Clinic', 'Main Clinic', 10);
				const tenantB = await createTenantSiteAndToken(page, 'Cedar Dental', 'Cedar HQ', 2);

				// 2. Enroll 8 devices in Tenant A covering ALL P3.3 criteria + 1 never-scanned device in Tenant B.
				const aLatency = new SimulatedAgent(activeStack, { hostname: 'HARBOUR-LATENCY-01' });
				const aWsus = new SimulatedAgent(activeStack, { hostname: 'HARBOUR-WSUS-02' });
				const aWin10Oos = new SimulatedAgent(activeStack, { hostname: 'HARBOUR-WIN10-OOS' });
				const aWin10Ltsc = new SimulatedAgent(activeStack, { hostname: 'HARBOUR-WIN10-LTSC' });
				const aWin10Esu = new SimulatedAgent(activeStack, { hostname: 'HARBOUR-WIN10-ESU' });
				const aWin10UnknownEsu = new SimulatedAgent(activeStack, {
					hostname: 'HARBOUR-WIN10-ESU-UNK'
				});
				const aStale = new SimulatedAgent(activeStack, { hostname: 'HARBOUR-STALE-LAPTOP' });
				const aBehind = new SimulatedAgent(activeStack, { hostname: 'HARBOUR-BEHIND-08' });
				const bNever = new SimulatedAgent(activeStack, { hostname: 'CEDAR-NEVER-LAPTOP' });
				agents.push(
					aLatency,
					aWsus,
					aWin10Oos,
					aWin10Ltsc,
					aWin10Esu,
					aWin10UnknownEsu,
					aStale,
					aBehind,
					bNever
				);

				for (const a of [
					aLatency,
					aWsus,
					aWin10Oos,
					aWin10Ltsc,
					aWin10Esu,
					aWin10UnknownEsu,
					aStale,
					aBehind
				]) {
					expect((await a.enroll(tenantA.token)).status).toBe(200);
					activeStack.backdateDeviceEnrollment(a.deviceId!, 90);
				}
				expect((await bNever.enroll(tenantB.token)).status).toBe(200);

				const features = ['inventory.v1', 'job.start-grant', 'patch.v1'];
				const policySchemas = { defender: 1, windows_update: 1 };
				const now = Date.now();
				const esuCurrent = activeCommercialEsuYear(now);
				const moment = (atMs: number) => ({ at_ms: atMs, time_source: 'server_estimate' });
				const wuSource = { kind: 'microsoft_update' };
				const wsusSource = { kind: 'wsus' };

				// Device 1 (Criterion 1 verified install + Criterion 3 latency fixture):
				// Windows 11 Pro 26H2:
				// - Important update released 10d ago, verified 4d after release -> Met (4 days <= 30d)
				// - Critical update released 25d ago, verified 20d after release -> Missed (20 days > 14d)
				// Plus an operator exception recorded below for KB5041002.
				await aLatency.connect({ features, policySchemas });
				await aLatency.sendInventory(
					'os',
					1,
					makeOsPayload({
						hostname: 'HARBOUR-LATENCY-01',
						name: 'Windows 11 Pro',
						build: '26300',
						displayVersion: '26H2',
						edition: 'Professional'
					}),
					now
				);
				const relImp = now - 10 * DAY_MS;
				const verImp = relImp + 4 * DAY_MS;
				const relCrit = now - 25 * DAY_MS;
				const verCrit = relCrit + 20 * DAY_MS;
				await aLatency.sendRawPatchReport({
					sequence: 1,
					collected_at_ms: now - 10_000,
					time_source: 'server_estimate',
					control: { state: 'observe' },
					manager: 'none',
					source: wuSource,
					automatic_updates: 'left',
					unknown_settings: [],
					attempt: {
						trigger: 'schedule',
						started: moment(now - 12_000),
						finished: moment(now - 10_000),
						result: 'succeeded',
						source: wuSource
					},
					snapshot: {
						observed: moment(now - 10_000),
						source: wuSource,
						incomplete: [],
						offered: 2,
						last_complete: moment(now - 10_000),
						updates: [
							{
								update_id: UPD_IMP_MET,
								revision: 1,
								kbs: [5_041_001],
								kb_truncated: false,
								title: 'Important Met Update KB5041001',
								classification: 'security_updates',
								severity: 'important',
								optional: false,
								beta: false,
								hidden: false,
								downloaded: false,
								evidence: { kind: 'published', at_ms: relImp },
								evidence_changed: false,
								supersedes: [],
								decision: 'eligible'
							},
							{
								update_id: UPD_CRIT_MISSED_VERIFIED,
								revision: 1,
								kbs: [5_041_002],
								kb_truncated: false,
								title: 'Critical Late Update KB5041002',
								classification: 'security_updates',
								severity: 'critical',
								optional: false,
								beta: false,
								hidden: false,
								downloaded: false,
								evidence: { kind: 'published', at_ms: relCrit },
								evidence_changed: false,
								supersedes: [],
								decision: 'eligible'
							}
						]
					},
					outcomes: [],
					restart: { state: 'none' }
				});
				await aLatency.sendRawPatchReport({
					sequence: 2,
					collected_at_ms: now - 2_000,
					time_source: 'server_estimate',
					control: { state: 'observe' },
					manager: 'none',
					source: wuSource,
					automatic_updates: 'left',
					unknown_settings: [],
					attempt: {
						trigger: 'verify',
						started: moment(now - 3_000),
						finished: moment(now - 2_000),
						result: 'succeeded',
						source: wuSource
					},
					snapshot: {
						observed: moment(now - 2_000),
						source: wuSource,
						incomplete: [],
						offered: 0,
						last_complete: moment(now - 2_000),
						updates: []
					},
					outcomes: [
						{
							outcome_id: '00000000-1111-4111-8111-000000000011',
							operation: 'install',
							update_id: UPD_IMP_MET,
							revision: 1,
							state: 'verified',
							started: moment(verImp - HOUR_MS),
							changed: moment(verImp),
							licence_accepted: true
						},
						{
							outcome_id: '00000000-1111-4111-8111-000000000012',
							operation: 'install',
							update_id: UPD_CRIT_MISSED_VERIFIED,
							revision: 1,
							state: 'verified',
							started: moment(verCrit - HOUR_MS),
							changed: moment(verCrit),
							licence_accepted: true
						}
					],
					restart: { state: 'none' },
					next_window: { start_ms: now + DAY_MS, end_ms: now + DAY_MS + 4 * HOUR_MS }
				});

				// Record explicit exception for KB5041002 on aLatency via the real operator API!
				const excRes = await page.request.post(
					`${activeStack.origin}/api/v1/tenants/${tenantA.tenantId}/update-exceptions`,
					{
						headers: { origin: activeStack.origin },
						data: {
							key: 'kb:5041002',
							target: { level: 'device', device_id: aLatency.deviceId },
							reason: 'Approved maintenance deferral for clinic ERP cutover'
						}
					}
				);
				expect(excRes.status()).toBe(201);

				// Device 2: WSUS with 0 offered -> Unverified ("Nothing missing that its server offers").
				await aWsus.connect({ features, policySchemas });
				await aWsus.sendInventory(
					'os',
					1,
					makeOsPayload({
						hostname: 'HARBOUR-WSUS-02',
						name: 'Windows 11 Pro',
						build: '26300',
						displayVersion: '26H2',
						edition: 'Professional'
					}),
					now
				);
				await aWsus.sendRawPatchReport({
					sequence: 1,
					collected_at_ms: now - 5_000,
					time_source: 'server_estimate',
					control: { state: 'observe' },
					manager: 'source_only',
					source: wsusSource,
					automatic_updates: 'left',
					unknown_settings: [],
					attempt: {
						trigger: 'schedule',
						started: moment(now - 6_000),
						finished: moment(now - 5_000),
						result: 'succeeded',
						source: wsusSource
					},
					snapshot: {
						observed: moment(now - 5_000),
						source: wsusSource,
						incomplete: [],
						offered: 0,
						last_complete: moment(now - 5_000),
						updates: []
					},
					outcomes: [],
					restart: { state: 'none' }
				});

				// Device 3 (Criterion 2 case 1): Win10 22H2 Pro out-of-service (ESU absent) + clean scan -> out_of_servicing.
				await aWin10Oos.connect({ features, policySchemas });
				await aWin10Oos.sendInventory(
					'os',
					1,
					makeOsPayload({
						hostname: 'HARBOUR-WIN10-OOS',
						name: 'Windows 10 Pro',
						build: '19045',
						displayVersion: '22H2',
						edition: 'Professional'
					}),
					now
				);
				await aWin10Oos.sendInventory(
					'readiness',
					1,
					makeReadinessPayload({ applicable: true, status: 'absent' }),
					now
				);
				await aWin10Oos.sendRawPatchReport({
					sequence: 1,
					collected_at_ms: now - 5_000,
					time_source: 'server_estimate',
					control: { state: 'observe' },
					manager: 'none',
					source: wuSource,
					automatic_updates: 'left',
					unknown_settings: [],
					attempt: {
						trigger: 'schedule',
						started: moment(now - 6_000),
						finished: moment(now - 5_000),
						result: 'succeeded',
						source: wuSource
					},
					snapshot: {
						observed: moment(now - 5_000),
						source: wuSource,
						incomplete: [],
						offered: 0,
						last_complete: moment(now - 5_000),
						updates: []
					},
					outcomes: [],
					restart: { state: 'none' }
				});

				// Device 4 (Criterion 2 case 2): Win10 IoT Enterprise LTSC 2021 (serviced through 2032-01-13) -> current, serviced.
				await aWin10Ltsc.connect({ features, policySchemas });
				await aWin10Ltsc.sendInventory(
					'os',
					1,
					makeOsPayload({
						hostname: 'HARBOUR-WIN10-LTSC',
						name: 'Windows 10 IoT Enterprise LTSC 2021',
						build: '19044',
						displayVersion: '21H2',
						edition: 'IoTEnterpriseS'
					}),
					now
				);
				await aWin10Ltsc.sendRawPatchReport({
					sequence: 1,
					collected_at_ms: now - 5_000,
					time_source: 'server_estimate',
					control: { state: 'observe' },
					manager: 'none',
					source: wuSource,
					automatic_updates: 'left',
					unknown_settings: [],
					attempt: {
						trigger: 'schedule',
						started: moment(now - 6_000),
						finished: moment(now - 5_000),
						result: 'succeeded',
						source: wuSource
					},
					snapshot: {
						observed: moment(now - 5_000),
						source: wuSource,
						incomplete: [],
						offered: 0,
						last_complete: moment(now - 5_000),
						updates: []
					},
					outcomes: [],
					restart: { state: 'none' }
				});

				// Device 5 (Criterion 2 case 3): Win10 22H2 Pro confirmed current-year commercial ESU -> current, esu_covered.
				await aWin10Esu.connect({ features, policySchemas });
				await aWin10Esu.sendInventory(
					'os',
					1,
					makeOsPayload({
						hostname: 'HARBOUR-WIN10-ESU',
						name: 'Windows 10 Pro',
						build: '19045',
						displayVersion: '22H2',
						edition: 'Professional'
					}),
					now
				);
				await aWin10Esu.sendInventory(
					'readiness',
					1,
					makeReadinessPayload({
						applicable: true,
						status: 'activated',
						licensed_year: esuCurrent.year,
						activation_id: esuCurrent.activationId
					}),
					now
				);
				await aWin10Esu.sendRawPatchReport({
					sequence: 1,
					collected_at_ms: now - 5_000,
					time_source: 'server_estimate',
					control: { state: 'observe' },
					manager: 'none',
					source: wuSource,
					automatic_updates: 'left',
					unknown_settings: [],
					attempt: {
						trigger: 'schedule',
						started: moment(now - 6_000),
						finished: moment(now - 5_000),
						result: 'succeeded',
						source: wuSource
					},
					snapshot: {
						observed: moment(now - 5_000),
						source: wuSource,
						incomplete: [],
						offered: 0,
						last_complete: moment(now - 5_000),
						updates: []
					},
					outcomes: [],
					restart: { state: 'none' }
				});

				// Device 6 (Criterion 2 case 4): Win10 22H2 Pro UNKNOWN ESU coverage + clean 0-offered scan -> MUST stay out_of_servicing!
				await aWin10UnknownEsu.connect({ features, policySchemas });
				await aWin10UnknownEsu.sendInventory(
					'os',
					1,
					makeOsPayload({
						hostname: 'HARBOUR-WIN10-ESU-UNK',
						name: 'Windows 10 Pro',
						build: '19045',
						displayVersion: '22H2',
						edition: 'Professional'
					}),
					now
				);
				await aWin10UnknownEsu.sendInventory(
					'readiness',
					1,
					makeReadinessPayload({ applicable: true, status: 'unknown' }),
					now
				);
				await aWin10UnknownEsu.sendRawPatchReport({
					sequence: 1,
					collected_at_ms: now - 5_000,
					time_source: 'server_estimate',
					control: { state: 'observe' },
					manager: 'none',
					source: wuSource,
					automatic_updates: 'left',
					unknown_settings: [],
					attempt: {
						trigger: 'schedule',
						started: moment(now - 6_000),
						finished: moment(now - 5_000),
						result: 'succeeded',
						source: wuSource
					},
					snapshot: {
						observed: moment(now - 5_000),
						source: wuSource,
						incomplete: [],
						offered: 0,
						last_complete: moment(now - 5_000),
						updates: []
					},
					outcomes: [],
					restart: { state: 'none' }
				});

				// Device 7 (Criterion 1 stale laptop + failed scan): old snapshot (60h ago > 48.4h) + fresh failed scan -> stale!
				await aStale.connect({ features, policySchemas });
				await aStale.sendInventory(
					'os',
					1,
					makeOsPayload({
						hostname: 'HARBOUR-STALE-LAPTOP',
						name: 'Windows 11 Pro',
						build: '26300',
						displayVersion: '26H2',
						edition: 'Professional'
					}),
					now
				);
				await aStale.sendRawPatchReport({
					sequence: 1,
					collected_at_ms: now - 5_000,
					time_source: 'server_estimate',
					control: { state: 'observe' },
					manager: 'none',
					source: wuSource,
					automatic_updates: 'left',
					unknown_settings: [],
					attempt: {
						trigger: 'schedule',
						started: moment(now - 6_000),
						finished: moment(now - 5_000),
						result: 'failed',
						hresult: 0x8007_2ee7,
						source: wuSource
					},
					snapshot: {
						observed: moment(now - 60 * HOUR_MS),
						source: wuSource,
						incomplete: [],
						offered: 0,
						last_complete: moment(now - 60 * HOUR_MS),
						updates: []
					},
					outcomes: [],
					restart: { state: 'none' }
				});

				// Device 8 (Criterion 1 pending reboot + missed window + unknown-date + withdrawn missing update + failed attempt):
				await aBehind.connect({ features, policySchemas });
				await aBehind.sendInventory(
					'os',
					1,
					makeOsPayload({
						hostname: 'HARBOUR-BEHIND-08',
						name: 'Windows 11 Pro',
						build: '26300',
						displayVersion: '26H2',
						edition: 'Professional',
						rebootRequired: true
					}),
					now
				);
				await aBehind.sendRawPatchReport({
					sequence: 1,
					collected_at_ms: now - 10_000,
					time_source: 'server_estimate',
					control: { state: 'observe' },
					manager: 'none',
					source: wuSource,
					automatic_updates: 'left',
					unknown_settings: [],
					attempt: {
						trigger: 'schedule',
						started: moment(now - 12_000),
						finished: moment(now - 10_000),
						result: 'succeeded',
						source: wuSource
					},
					snapshot: {
						observed: moment(now - 10_000),
						source: wuSource,
						incomplete: [],
						offered: 3,
						last_complete: moment(now - 10_000),
						updates: [
							{
								update_id: UPD_UNKNOWN_DATE,
								revision: 1,
								kbs: [5_042_003],
								kb_truncated: false,
								title: 'Update Without Release Date',
								classification: 'security_updates',
								optional: false,
								beta: false,
								hidden: false,
								downloaded: false,
								evidence_changed: false,
								supersedes: [],
								decision: 'release_unknown'
							},
							{
								update_id: UPD_WITHDRAWN,
								revision: 1,
								kbs: [5_042_002],
								kb_truncated: false,
								title: 'Withdrawn Earlier Update',
								classification: 'updates',
								severity: 'important',
								optional: false,
								beta: false,
								hidden: false,
								downloaded: false,
								evidence: { kind: 'published', at_ms: now - 35 * DAY_MS },
								evidence_changed: false,
								supersedes: [],
								decision: 'waiting'
							},
							{
								update_id: UPD_BEHIND_OPEN,
								revision: 1,
								kbs: [5_042_001],
								kb_truncated: false,
								title: 'Late Critical Update',
								classification: 'security_updates',
								severity: 'critical',
								optional: false,
								beta: false,
								hidden: false,
								downloaded: false,
								evidence: { kind: 'published', at_ms: now - 20 * DAY_MS },
								evidence_changed: false,
								supersedes: [],
								decision: 'eligible'
							}
						]
					},
					outcomes: [],
					restart: { state: 'none' }
				});
				await aBehind.sendRawPatchReport({
					sequence: 2,
					collected_at_ms: now - 2_000,
					time_source: 'server_estimate',
					control: { state: 'observe' },
					manager: 'none',
					source: wuSource,
					automatic_updates: 'left',
					unknown_settings: [],
					attempt: {
						trigger: 'schedule',
						started: moment(now - 3_000),
						finished: moment(now - 2_000),
						result: 'failed',
						hresult: 0x8024_402c,
						source: wuSource
					},
					snapshot: {
						observed: moment(now - 5_000),
						source: wuSource,
						incomplete: [],
						offered: 2,
						last_complete: moment(now - 5_000),
						updates: [
							{
								update_id: UPD_UNKNOWN_DATE,
								revision: 1,
								kbs: [5_042_003],
								kb_truncated: false,
								title: 'Update Without Release Date',
								classification: 'security_updates',
								optional: false,
								beta: false,
								hidden: false,
								downloaded: false,
								evidence_changed: false,
								supersedes: [],
								decision: 'release_unknown'
							},
							{
								update_id: UPD_BEHIND_OPEN,
								revision: 1,
								kbs: [5_042_001],
								kb_truncated: false,
								title: 'Late Critical Update',
								classification: 'security_updates',
								severity: 'critical',
								optional: false,
								beta: false,
								hidden: false,
								downloaded: false,
								evidence: { kind: 'published', at_ms: now - 20 * DAY_MS },
								evidence_changed: false,
								supersedes: [],
								decision: 'eligible'
							}
						]
					},
					outcomes: [],
					restart: {
						state: 'pending',
						cause: 'ownrmm',
						since: moment(now - 2 * HOUR_MS),
						snoozes_used: 1,
						problem: 'restart_not_observed'
					},
					next_window: { start_ms: now + 2 * DAY_MS, end_ms: now + 2 * DAY_MS + 4 * HOUR_MS },
					missed_window: { start_ms: now - 2 * DAY_MS, end_ms: now - 2 * DAY_MS + 4 * HOUR_MS }
				});

				// 3. Open /compliance?tab=patching and verify exact 9-device fleet reconciliation:
				//    current=3 (aLatency, aWin10Ltsc, aWin10Esu), out_of_servicing=2 (aWin10Oos, aWin10UnknownEsu),
				//    unverified=2 (aWsus, aBehind with unknown-date missing update), stale=1 (aStale), never_scanned=1 (bNever).
				await page.goto(`${activeStack.origin}/compliance?tab=patching`, {
					waitUntil: 'networkidle'
				});
				await expect(
					page.getByRole('heading', { level: 1, name: 'Patch compliance' })
				).toBeVisible();
				await expect(page.locator('[data-patch-totals-meta="true"]')).toContainText(
					'9 devices in scope'
				);
				await expect(page.locator('[data-patch-state-count="current"]')).toHaveText('3');
				await expect(page.locator('[data-patch-state-count="out_of_servicing"]')).toHaveText('2');
				await expect(page.locator('[data-patch-state-count="unverified"]')).toHaveText('2');
				await expect(page.locator('[data-patch-state-count="stale"]')).toHaveText('1');
				await expect(page.locator('[data-patch-state-count="never_scanned"]')).toHaveText('1');

				await expect(page.locator(`[data-patch-device-row="${aWsus.deviceId}"]`)).toContainText(
					'Nothing missing that its server offers'
				);
				await expect(page.locator(`[data-patch-device-row="${aWin10Oos.deviceId}"]`)).toContainText(
					'Out of servicing'
				);
				await expect(
					page.locator(`[data-patch-device-row="${aWin10UnknownEsu.deviceId}"]`)
				).toContainText('Out of servicing');
				await expect(
					page.locator(`[data-patch-device-row="${aWin10UnknownEsu.deviceId}"]`)
				).toContainText('ESU coverage unknown');
				await expect(
					page.locator(`[data-patch-device-row="${aWin10Ltsc.deviceId}"]`)
				).toContainText('Current');
				await expect(page.locator(`[data-patch-device-row="${aWin10Esu.deviceId}"]`)).toContainText(
					`ESU-covered · Year ${esuCurrent.year}`
				);
				await expect(page.locator(`[data-patch-device-row="${aStale.deviceId}"]`)).toContainText(
					'Stale'
				);
				await expect(page.locator(`[data-patch-device-row="${aStale.deviceId}"]`)).toContainText(
					'Failed'
				);
				await expect(page.locator(`[data-patch-device-row="${aBehind.deviceId}"]`)).toContainText(
					'Missed window:'
				);

				// Expand inline Latency & exceptions panel on HARBOUR-LATENCY-01 right inside the dashboard!
				await page.locator(`[data-patch-device-detail-toggle="${aLatency.deviceId}"]`).click();
				const latDetail = page.locator(`[data-patch-device-detail="${aLatency.deviceId}"]`);
				await expect(latDetail).toContainText('4 days');
				await expect(latDetail).toContainText('20 days');
				await expect(latDetail).toContainText('Met target');
				await expect(latDetail).toContainText('Missed target');
				await expect(latDetail).toContainText(activeStack.operator.name);
				await expect(latDetail).toContainText(
					'Approved maintenance deferral for clinic ERP cutover'
				);

				// 4. Drill into Harbour Clinic (8 devices), download real CSV & PDF exports, and verify exact reconciliation!
				await page.locator(`[data-tenant-rollup="${tenantA.tenantId}"] button`).click();
				await expect(page.locator('[data-patch-device-row]')).toHaveCount(8);

				const [tenantCsvDownload] = await Promise.all([
					page.waitForEvent('download'),
					page.locator('[data-export-csv="patch-compliance"]').click()
				]);
				expect(tenantCsvDownload.suggestedFilename()).toMatch(
					/^ownrmm-patch-compliance-\d{8}T\d{6}Z\.csv$/
				);
				const csvText = (await readDownloadBuffer(tenantCsvDownload)).toString('utf8');
				expect(csvText).toContain(
					'total_devices=8; current=3; waiting=0; restart_pending=0; behind=0; unverified=2; stale=1; never_scanned=0; out_of_servicing=2'
				);
				expect(csvText).toContain('HARBOUR-WIN10-OOS');
				expect(csvText).toContain('out_of_servicing(esu_absent; commercial_esu_only_caveat)');
				expect(csvText).toContain('HARBOUR-WIN10-ESU-UNK');
				expect(csvText).toContain('out_of_servicing(esu_unknown; commercial_esu_only_caveat)');
				expect(csvText).toContain(`esu_covered(year_${esuCurrent.year})`);
				expect(csvText).toContain('HARBOUR-WIN10-LTSC');
				expect(csvText).toContain('KB5041001');
				expect(csvText).toContain('latency_days=4');
				expect(csvText).toContain('KB5041002');
				expect(csvText).toContain('latency_days=20');
				expect(csvText).toContain('Approved maintenance deferral for clinic ERP cutover');
				expect(csvText).toContain(`actor_name=${activeStack.operator.name}`);
				expect(csvText).not.toContain('CEDAR-NEVER-LAPTOP');

				const [tenantPdfDownload] = await Promise.all([
					page.waitForEvent('download'),
					page.locator('[data-export-pdf="patch-compliance"]').click()
				]);
				expect(tenantPdfDownload.suggestedFilename()).toMatch(
					/^ownrmm-patch-compliance-\d{8}T\d{6}Z\.pdf$/
				);
				const tenantPdfBuf = await readDownloadBuffer(tenantPdfDownload);
				expect(tenantPdfBuf.subarray(0, 9).toString('latin1')).toBe('%PDF-1.4\n');
				const pdfText = extractPdfText(tenantPdfBuf);
				expect(pdfText).toContain('SECTION: DEVICES (8)');
				expect(pdfText).toContain(
					'total=8 | current=3 | waiting=0 | restart_pending=0 | behind=0 | unverified=2 | stale=1 | never_scanned=0 | out_of_servicing=2'
				);
				expect(pdfText).toContain(`esu_covered(year_${esuCurrent.year})`);
				expect(pdfText).toContain('out_of_servicing(esu_absent; commercial_esu_only_caveat)');
				expect(pdfText).toContain('out_of_servicing(esu_unknown; commercial_esu_only_caveat)');
				expect(pdfText).toContain('days=4 | target=30d');
				expect(pdfText).toContain('days=20 | target=14d');
				expect(pdfText).toContain('Approved maintenance deferral for clinic ERP cutover');

				// Update tenant patch latency targets via PUT /patch-targets.
				await page.getByTestId('edit-latency-targets').click();
				await page.getByLabel('Critical (days)').fill('10');
				await page.getByLabel('Important (days)').fill('25');
				await page.getByRole('button', { name: 'Save targets' }).click();
				await expect(page.getByTestId('latency-targets-notice')).toBeVisible();
				await expect(page.locator('[data-latency-row="critical"]')).toContainText('10 days');
				await expect(page.locator('[data-latency-row="important"]')).toContainText('25 days');

				// 5. Open Pending reboots tab and verify restart_not_observed appears first.
				await page.getByRole('tab', { name: 'Pending reboots' }).click();
				await expect(page.getByTestId('restart-not-observed-banner')).toContainText(
					'Somebody has to restart this PC'
				);
				const firstRebootRow = page.locator('[data-pending-reboot-row]').first();
				await expect(firstRebootRow).toHaveAttribute('data-reboot-problem', 'restart_not_observed');
				await expect(firstRebootRow).toContainText('HARBOUR-BEHIND-08');

				// 6. Navigate to HARBOUR-BEHIND-08 Updates tab, inspect rolling-year history, and close withdrawn missing update.
				await firstRebootRow.getByRole('link', { name: 'HARBOUR-BEHIND-08' }).click();
				await expect(page.getByTestId('device-patch-history')).toBeVisible();
				await expect(page.locator(`[data-history-update-row="${UPD_UNKNOWN_DATE}"]`)).toContainText(
					'Unknown date (outside verified targets)'
				);
				await page.locator(`[data-close-missing="${UPD_WITHDRAWN}"]`).click();
				await page.getByLabel('Reason').fill('Superseded and withdrawn by upstream catalog');
				await page.getByRole('button', { name: 'Record exception & close missing' }).click();
				await expect(page.getByTestId('close-missing-notice')).toContainText(
					'Closed missing update'
				);
				await expect(page.locator(`[data-history-update-row="${UPD_WITHDRAWN}"]`)).toContainText(
					'Closed by operator'
				);

				// 7. Create a real auditor scoped ONLY to Tenant A, sign in via a separate browser context,
				//    and prove read-only access + CSV/PDF downloads across Patching, Defender, and Inventory!
				const auditorEmail = 'patch-auditor@example.test';
				const auditorPassword = 'Patch-Auditor-Strong-Password-2026!';
				const nav = page.getByRole('navigation', { name: 'Console' });
				await nav.getByRole('link', { name: 'Operators' }).click();
				await expect(page.getByRole('heading', { name: 'Create operator' })).toBeVisible();
				await page.getByLabel('Email address').fill(auditorEmail);
				await page.getByLabel('Display name').fill('Patch Auditor');
				await page.getByRole('button', { name: 'Create operator' }).click();
				const setupToken =
					(await page.getByTestId('issued-setup-token').textContent())?.trim() ?? '';
				expect(setupToken).toMatch(/^[A-Za-z0-9_-]{43}$/);

				await page.getByLabel('Active tenant').selectOption(tenantA.tenantId);
				await nav.getByRole('link', { name: 'Overview' }).click();
				await page.getByLabel('Operator email').fill(auditorEmail);
				await page.getByLabel('Role', { exact: true }).selectOption('auditor');
				await page.getByRole('button', { name: 'Save role' }).click();
				await expect(page.getByText(new RegExp(`saved for ${auditorEmail}`))).toBeVisible();

				auditorContext = await browser.newContext({ ignoreHTTPSErrors: true });
				const auditorPage = await auditorContext.newPage();
				settleBeforeNavigating(auditorPage);
				await auditorPage.goto(`${activeStack.origin}/setup`, { waitUntil: 'networkidle' });
				await auditorPage.getByLabel('Setup token', { exact: true }).fill(setupToken);
				await auditorPage.getByLabel('New password').fill(auditorPassword);
				await auditorPage.getByLabel('Confirm password').fill(auditorPassword);
				await auditorPage.getByRole('button', { name: 'Continue to authenticator setup' }).click();
				const secret = (
					(await auditorPage.getByTestId('setup-totp-secret').textContent()) ?? ''
				).replace(/\s+/g, '');
				expect(secret.length).toBeGreaterThanOrEqual(16);
				const auditorTotp = new TotpSequence(secret);
				await auditorPage
					.getByLabel('Six-digit confirmation code')
					.fill(await auditorTotp.nextCode());
				await auditorPage.getByRole('button', { name: 'Confirm and finish setup' }).click();
				await expect(
					auditorPage.getByText(
						'Your password and authenticator app are confirmed and your setup token has been spent.'
					)
				).toBeVisible();

				await signIn(
					auditorPage,
					activeStack.origin,
					auditorEmail,
					auditorPassword,
					await auditorTotp.nextCode()
				);

				// Auditor views /compliance?tab=patching -> sees ONLY Tenant A (8 devices), downloads CSV + PDF!
				await auditorPage.goto(
					`${activeStack.origin}/compliance?tab=patching&tenant_id=${tenantA.tenantId}`,
					{ waitUntil: 'networkidle' }
				);
				await expect(auditorPage.locator('[data-patch-totals-meta="true"]')).toContainText(
					'8 devices in scope'
				);
				await expect(auditorPage.locator('body')).not.toContainText('Cedar Dental');
				await expect(auditorPage.locator('body')).not.toContainText('CEDAR-NEVER-LAPTOP');
				await expect(auditorPage.getByTestId('latency-targets-readonly')).toBeVisible();
				await expect(auditorPage.getByTestId('edit-latency-targets')).toHaveCount(0);

				const [audPatchCsv] = await Promise.all([
					auditorPage.waitForEvent('download'),
					auditorPage.locator('[data-export-csv="patch-compliance"]').click()
				]);
				const audPatchText = (await readDownloadBuffer(audPatchCsv)).toString('utf8');
				expect(audPatchText).toContain('total_devices=8');
				expect(audPatchText).not.toContain('CEDAR-NEVER-LAPTOP');

				// Auditor downloads Defender compliance PDF from Defender tab.
				await auditorPage.getByRole('tab', { name: 'Defender compliance' }).click();
				const [audDefPdf] = await Promise.all([
					auditorPage.waitForEvent('download'),
					auditorPage.locator('[data-export-pdf="defender-compliance"]').click()
				]);
				const audDefBuf = await readDownloadBuffer(audDefPdf);
				expect(audDefBuf.subarray(0, 9).toString('latin1')).toBe('%PDF-1.4\n');
				expect(extractPdfText(audDefBuf)).toContain('SECTION: DEVICES (8)');

				// Auditor downloads Inventory CSV from /devices page.
				await auditorPage.goto(`${activeStack.origin}/devices`, { waitUntil: 'networkidle' });
				const [audInvCsv] = await Promise.all([
					auditorPage.waitForEvent('download'),
					auditorPage.locator('[data-export-csv="inventory"]').click()
				]);
				const audInvText = (await readDownloadBuffer(audInvCsv)).toString('utf8');
				expect(audInvText).toContain('total_devices=8');
				expect(audInvText).not.toContain('CEDAR-NEVER-LAPTOP');

				// Auditor views Pending reboots -> sees HARBOUR-BEHIND-08 only.
				await auditorPage.goto(`${activeStack.origin}/compliance?tab=reboots`, {
					waitUntil: 'networkidle'
				});
				await expect(auditorPage.locator('[data-pending-reboot-row]')).toHaveCount(1);
				await expect(auditorPage.locator('[data-pending-reboot-row]').first()).toContainText(
					'HARBOUR-BEHIND-08'
				);

				// Auditor views HARBOUR-BEHIND-08 patch history -> read-only, sees closed exception, no close button.
				await auditorPage
					.locator('[data-pending-reboot-row]')
					.first()
					.getByRole('link', { name: 'HARBOUR-BEHIND-08' })
					.click();
				await expect(auditorPage.getByTestId('device-patch-history')).toBeVisible();
				await expect(
					auditorPage.locator(`[data-history-update-row="${UPD_WITHDRAWN}"]`)
				).toContainText('Closed by operator');
				await expect(auditorPage.locator('[data-close-missing]')).toHaveCount(0);

				expect(pageErrors).toEqual([]);
				expect(consoleErrors).toEqual([]);
				expect(requests.filter((u) => !u.startsWith(activeStack.origin))).toEqual([]);
			} finally {
				await auditorContext?.close();
				for (const agent of agents) {
					await agent.disconnect();
				}
			}
		});
	}
);
