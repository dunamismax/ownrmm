import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import type {
	AccountFactors,
	AlertDeliveryListResponse,
	AlertDetailResponse,
	AlertListResponse,
	AlertRouteInfo,
	AuditEvent,
	DefenderComplianceMatrixResponse,
	DeviceDefenderComplianceDetail,
	DeviceEffectivePolicy,
	DeviceInfo,
	DeviceInventory,
	DevicePlacementInfo,
	DeviceSummary,
	EnrollmentTokenInfo,
	FleetDeviceInfo,
	GlobalPolicyInfo,
	InventoryHistoryEntry,
	JobInfo,
	JobOutputStreamFrame,
	OperatorInfo,
	Page as ApiPage,
	PolicyAssignmentInfo,
	PolicyInfo,
	PolicySummary,
	RuleInfo,
	RuleRunInfo,
	ScriptInfo,
	ScriptVersionInfo,
	SessionInfo,
	SiteInfo,
	SiteOfflineMembersPage,
	SoftwareSearchHit,
	TagInfo,
	TenantInfo,
	TenantSigningInfo,
	TenantSummary
} from '../src/lib/api/types.ts';
import { ASR_RULES } from '../src/lib/console/policy.ts';
import {
	contrast,
	parseComputed,
	parseHex,
	readTokens,
	toHex
} from '../src/lib/design/contrast.ts';
import { seedSignedMode } from './lib/signed-mode.ts';
import { seedUpdates } from './lib/updates-mock.ts';
import { watch, WCAG_TAGS } from './lib/watch.ts';

// Comprehensive P1.8 WCAG 2.2 AA verification across every console route, both themes,
// keyboard-only navigation (skip link, focus ring, roving tabs, toggle buttons, dialogs, inline
// validation errors, live status regions), and 320px/640px reflow (400% and 200% zoom of 1280px).

const tokens = readTokens(
	readFileSync(new URL('../src/lib/design/tokens.css', import.meta.url), 'utf8')
);

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const SITE_A1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1';
const SITE_A2 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2';
const DEV_A1 = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd1';
const SCRIPT_ID = '55555555-5555-4555-8555-555555555551';
const VERSION_ID = '66666666-6666-4666-8666-666666666661';
const JOB_ID = '77777777-7777-4777-8777-777777777771';
const RULE_ID = '99999999-9999-4999-8999-999999999991';
const ALERT_ID = '88888888-8888-4888-8888-888888888881';
const COLLECTED_MS = Date.UTC(2026, 11, 15, 10, 0, 0);
const RECEIVED_MS = Date.UTC(2026, 11, 15, 10, 0, 2);

function b64url(text: string): string {
	return Buffer.from(text, 'utf8').toString('base64url');
}

const ADMIN_SESSION: SessionInfo = {
	operator: {
		id: '00000000-0000-4000-8000-000000000001',
		email: 'admin@example.test',
		display_name: 'Synthetic Admin',
		is_super_admin: true
	},
	tenants: [{ tenant_id: TENANT_A, name: 'Harbour Clinic', role: 'super_admin' }],
	expires_ms: Date.now() + 12 * 60 * 60 * 1000,
	step_up_until_ms: Date.now() + 5 * 60 * 1000
};

const FULL_INVENTORY: DeviceInventory = {
	device_id: DEV_A1,
	site_id: SITE_A1,
	connected: true,
	last_seen_ms: RECEIVED_MS,
	hardware: {
		generation: 1,
		section_sha256: 'a'.repeat(64),
		collected_at_ms: COLLECTED_MS,
		time_source: 'server_estimate',
		received_at_ms: RECEIVED_MS,
		data: {
			manufacturer: { status: 'ok', value: 'Synthetic Systems' },
			model: { status: 'ok', value: 'LabStation 900' },
			serial_number: { status: 'ok', value: 'SN-LAB-0001' },
			bios: { status: 'ok', value: { vendor: 'LabBIOS', version: '2.1.0' } },
			cpu: {
				status: 'ok',
				value: {
					name: 'Synthetic x64 CPU',
					manufacturer: 'Synthetic',
					arch: 'x86_64',
					physical_cores: 4,
					logical_cores: 8
				}
			},
			memory: {
				status: 'ok',
				value: { total_kib: 16 * 1024 * 1024, slots_total: 2, slots_used: 2 }
			},
			disks: {
				status: 'ok',
				value: [
					{
						disk_index: 0,
						device_id: '\\\\.\\PHYSICALDRIVE0',
						model: 'NVMe Lab 512G',
						interface_type: 'NVMe',
						media_type: 'nvme',
						size_kib: 512 * 1024 * 1024,
						smart_status: 'healthy'
					}
				]
			},
			volumes: {
				status: 'ok',
				value: [
					{
						mount: 'C:\\',
						filesystem: 'NTFS',
						total_kib: 500 * 1024 * 1024,
						bitlocker: {
							status: 'ok',
							value: {
								conversion_status: 'fully_encrypted',
								protection_status: 'on',
								lock_status: 'unlocked'
							}
						}
					}
				]
			},
			tpm: {
				status: 'ok',
				value: {
					present: true,
					enabled: 'yes',
					activated: 'yes',
					owned: 'yes',
					spec_version: '2.0'
				}
			},
			firmware: {
				status: 'ok',
				value: { kind: 'uefi', secure_boot_capable: 'yes', secure_boot_enabled: 'yes' }
			}
		}
	},
	os: {
		generation: 1,
		section_sha256: 'b'.repeat(64),
		collected_at_ms: COLLECTED_MS,
		time_source: 'server_estimate',
		received_at_ms: RECEIVED_MS,
		data: {
			hostname: 'LAB-WIN11-01',
			os: {
				family: 'windows',
				name: 'Windows 11 Pro',
				version: '10.0',
				display_version: '26H2',
				build: '26300',
				ubr: 10253,
				edition: 'Pro',
				arch: 'x86_64'
			},
			activation: { status: 'ok', value: { status: 'licensed', license_channel: 'retail' } },
			join: { status: 'ok', value: { kind: 'workgroup', workgroup_name: 'WORKGROUP' } },
			boot_time_ms: { status: 'ok', value: COLLECTED_MS - 3_600_000 },
			pending_reboot: { status: 'ok', value: { required: false, reasons: [] } },
			timezone: { iana: 'America/New_York', utc_offset_s: -18000 },
			capabilities: { conpty: { available: true } }
		}
	},
	network: {
		generation: 1,
		section_sha256: 'c'.repeat(64),
		collected_at_ms: COLLECTED_MS,
		time_source: 'server_estimate',
		received_at_ms: RECEIVED_MS,
		data: {
			adapters: {
				status: 'ok',
				value: [
					{
						name: 'Ethernet0',
						kind: 'ethernet',
						status: 'up',
						mac_address: '00:11:22:33:44:55',
						ipv4_addresses: ['192.0.2.10/24'],
						ipv6_addresses: [],
						gateways: ['192.0.2.1'],
						dns_servers: ['192.0.2.53']
					}
				]
			}
		}
	},
	software: {
		generation: 1,
		section_sha256: 'd'.repeat(64),
		collected_at_ms: COLLECTED_MS,
		time_source: 'server_estimate',
		received_at_ms: RECEIVED_MS,
		data: {
			packages: {
				status: 'ok',
				value: [
					{
						name: 'Contoso PDF Reader',
						version: '2.0.0',
						publisher: 'Contoso Synthetic',
						scope: 'machine',
						arch: 'x86_64',
						source: 'msi'
					}
				]
			},
			unloaded_profiles: { status: 'ok', scanned_count: 1, failed_count: 0 }
		}
	},
	services: {
		generation: 1,
		section_sha256: 'e'.repeat(64),
		collected_at_ms: COLLECTED_MS,
		time_source: 'server_estimate',
		received_at_ms: RECEIVED_MS,
		data: {
			services: {
				status: 'ok',
				value: [
					{
						name: 'WinDefend',
						display_name: 'Microsoft Defender Antivirus Service',
						state: 'running',
						start_type: 'auto',
						account: 'LocalSystem',
						executable_path: 'C:\\ProgramData\\Microsoft\\Windows Defender\\MsMpEng.exe'
					}
				]
			}
		}
	},
	accounts: {
		generation: 1,
		section_sha256: 'f'.repeat(64),
		collected_at_ms: COLLECTED_MS,
		time_source: 'server_estimate',
		received_at_ms: RECEIVED_MS,
		data: {
			local_administrators: {
				status: 'ok',
				value: [
					{
						name: 'Administrator',
						principal_type: 'local_user',
						enabled: false,
						source: 'local_sam'
					}
				]
			},
			signed_in_users: { status: 'ok', value: [] },
			last_signed_in_user: {
				status: 'ok',
				value: { user: { username: 'labuser', last_logon_ms: COLLECTED_MS - 300_000 } }
			}
		}
	},
	readiness: {
		generation: 1,
		section_sha256: '1'.repeat(64),
		collected_at_ms: COLLECTED_MS,
		time_source: 'server_estimate',
		received_at_ms: RECEIVED_MS,
		data: {
			windows_11: {
				applicable: true,
				eligible: 'yes',
				checks: {
					tpm_2_0: { status: 'pass', observed: 'TPM 2.0' },
					uefi_secure_boot: { status: 'pass', observed: 'UEFI' },
					cpu_supported: { status: 'pass', observed: 'Synthetic x64' },
					memory_4gib: { status: 'pass', observed: '16 GiB' },
					storage_64gb: { status: 'pass', observed: '512 GB' }
				}
			},
			esu: { applicable: false, status: 'not_applicable' },
			secure_boot_2023: {
				firmware_capable: 'yes',
				certificates_present: 'yes',
				servicing_status: 'updated'
			}
		}
	}
};

async function mountConsoleFixtures(page: Page) {
	await page.addInitScript(() => {
		localStorage.setItem('ownrmm.session', '1');
	});

	await seedSignedMode(page);
	await page.route('**/api/v1/session', async (route) => {
		if (route.request().method() === 'GET') {
			await route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(ADMIN_SESSION)
			});
			return;
		}
		await route.fallback();
	});
	await page.route('**/api/v1/tenants', (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [
					{
						id: TENANT_A,
						name: 'Harbour Clinic',
						archived: false,
						sites: 2,
						devices: 1,
						signed_script_mode: false
					}
				] satisfies TenantSummary[],
				next_cursor: null
			})
		})
	);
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
	await page.route(`**/api/v1/tenants/${TENANT_A}/sites`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [
					{ id: SITE_A1, name: 'Harbour North', created_ms: COLLECTED_MS },
					{ id: SITE_A2, name: 'Harbour South', created_ms: COLLECTED_MS }
				] satisfies SiteInfo[],
				next_cursor: null
			})
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/enrollment-tokens**`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [
					{
						id: '99999999-9999-4999-8999-999999999991',
						site_id: SITE_A1,
						max_uses: 5,
						uses: 1,
						created_by: ADMIN_SESSION.operator.id,
						created_ms: COLLECTED_MS,
						expires_ms: Date.now() + 86_400_000,
						revoked_ms: null
					}
				] satisfies EnrollmentTokenInfo[],
				next_cursor: null
			})
		})
	);

	const devSummary: DeviceSummary = {
		id: DEV_A1,
		site_id: SITE_A1,
		hostname: 'LAB-WIN11-01',
		os_family: 'windows',
		os_version: '10.0.26300',
		arch: 'x86_64',
		agent_version: '0.1.0',
		ring: 'standard',
		connected: true,
		enrolled_ms: COLLECTED_MS,
		last_seen_ms: RECEIVED_MS,
		revoked_ms: null
	};
	const devInfo: DeviceInfo = {
		...devSummary,
		enrollment_token_id: null,
		capabilities: { conpty: { available: true }, tpm: { available: true, value: '2.0' } },
		reported_policy_sha256: null,
		last_protocol_version: 1
	};
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({ items: [devSummary], next_cursor: null })
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices?*`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({ items: [devSummary], next_cursor: null })
		})
	);
	await page.route('**/api/v1/fleet/devices**', (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [
					{
						tenant_id: TENANT_A,
						tenant_name: 'Harbour Clinic',
						device_id: DEV_A1,
						site_id: SITE_A1,
						hostname: 'LAB-WIN11-01',
						ring: 'standard',
						connected: true,
						last_seen_ms: RECEIVED_MS,
						revoked: false
					}
				] satisfies FleetDeviceInfo[],
				next_cursor: null
			})
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_A1}`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(devInfo)
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_A1}/inventory`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(FULL_INVENTORY)
		})
	);
	await page.route(
		`**/api/v1/tenants/${TENANT_A}/devices/${DEV_A1}/inventory/*/history**`,
		(route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					items: [
						{
							id: '66666666-6666-4666-8666-666666666661',
							section: 'services',
							generation: 1,
							section_sha256: 'e'.repeat(64),
							collected_at_ms: COLLECTED_MS,
							time_source: 'server_estimate',
							received_at_ms: RECEIVED_MS,
							payload: { section: 'services', data: FULL_INVENTORY.services!.data }
						}
					] satisfies InventoryHistoryEntry[],
					next_cursor: null
				})
			})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/inventory/software**`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [
					{
						id: '77777777-7777-4777-8777-777777777771',
						device_id: DEV_A1,
						hostname: 'LAB-WIN11-01',
						site_id: SITE_A1,
						site_name: 'Harbour North',
						connected: true,
						package: FULL_INVENTORY.software!.data.packages.value![0]!,
						collected_at_ms: COLLECTED_MS,
						time_source: 'server_estimate',
						received_at_ms: RECEIVED_MS
					}
				] satisfies SoftwareSearchHit[],
				next_cursor: null
			})
		})
	);

	const sampleScript: ScriptInfo = {
		id: SCRIPT_ID,
		library: 'tenant',
		name: 'WinDefend Status Check',
		description: 'Read-only service check',
		created_by: ADMIN_SESSION.operator.id,
		created_ms: COLLECTED_MS,
		archived_ms: null
	};
	const sampleVersion: ScriptVersionInfo = {
		id: VERSION_ID,
		script_id: SCRIPT_ID,
		library: 'tenant',
		version: 1,
		interpreter: 'powershell',
		body: 'Get-Service WinDefend | Select-Object Name, Status',
		body_sha256: '1'.repeat(64),
		parameters: [],
		os_families: ['windows'],
		timeout_s: 120,
		output_cap_bytes: 262_144,
		approved_for_technicians: true,
		approved_by: ADMIN_SESSION.operator.id,
		approved_ms: COLLECTED_MS,
		created_by: ADMIN_SESSION.operator.id,
		created_ms: COLLECTED_MS
	};
	await page.route(`**/api/v1/tenants/${TENANT_A}/signing`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				signed_script_mode: false,
				key_list: {
					serial: 5,
					signed_ms: COLLECTED_MS,
					expires_ms: Date.now() + 180 * 24 * 60 * 60 * 1000,
					keys: [{ key_id: '0123456789abcdef', name: 'Ada Admin' }],
					envelope: '{"purpose":"ownrmm.v1.operator-keys"}'
				}
			} satisfies TenantSigningInfo)
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/scripts`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [sampleScript],
				next_cursor: null
			} satisfies ApiPage<ScriptInfo>)
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/scripts/${SCRIPT_ID}/versions`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [sampleVersion],
				next_cursor: null
			} satisfies ApiPage<ScriptVersionInfo>)
		})
	);
	await page.route('**/api/v1/scripts', (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({ items: [], next_cursor: null })
		})
	);

	const stoppedRule: RuleInfo = {
		id: RULE_ID,
		name: 'Nightly service check',
		library: 'tenant',
		script_id: SCRIPT_ID,
		script_name: sampleScript.name,
		script_version_id: VERSION_ID,
		script_version: 1,
		parameter_names: [],
		parameters: {},
		trigger: {
			kind: 'schedule',
			weekdays: ['monday', 'wednesday'],
			local_minute: 150,
			time_zone: 'America/New_York'
		},
		target: { level: 'site', site_id: SITE_A1 },
		target_name: 'Harbour North',
		cooldown_s: 3_600,
		cutoff_runs: 5,
		late_limit_s: 3_600,
		job_life_s: 86_400,
		enabled: false,
		stop: { reason: 'version_not_approved', stopped_ms: RECEIVED_MS },
		signature: {
			signed_ms: Date.now() - 170 * 24 * 60 * 60 * 1000,
			ends_ms: Date.now() + 10 * 24 * 60 * 60 * 1000,
			key_id: '0123456789abcdef',
			signer: 'Ada',
			every_device: false,
			left_out: 1
		},
		next_due_ms: null,
		revision: 2,
		created_by: ADMIN_SESSION.operator.id,
		created_ms: COLLECTED_MS,
		author_operator_id: ADMIN_SESSION.operator.id,
		updated_ms: RECEIVED_MS
	};
	const ruleRun: RuleRunInfo = {
		id: '12121212-1212-4212-8212-121212121212',
		rule_revision: 2,
		trigger: { kind: 'schedule', scheduled_ms: COLLECTED_MS, first_missed_ms: null },
		state: 'dispatched',
		created_ms: COLLECTED_MS,
		closed_ms: COLLECTED_MS,
		devices_considered: 2,
		jobs_made: 1,
		skipped_cooldown: 1,
		skipped_ineligible: 0,
		skipped_unsigned: 0
	};
	for (const [path, body] of [
		['rules', { items: [stoppedRule], next_cursor: null }],
		[`rules/${RULE_ID}`, stoppedRule],
		[`rules/${RULE_ID}/runs`, { items: [ruleRun], next_cursor: null }]
	] as const) {
		await page.route(`**/api/v1/tenants/${TENANT_A}/${path}`, (route) =>
			route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify(body)
			})
		);
	}

	const finishedJob: JobInfo = {
		id: JOB_ID,
		device_id: DEV_A1,
		author_operator_id: ADMIN_SESSION.operator.id,
		rule_id: null,
		tenant_script_version_id: VERSION_ID,
		global_script_version_id: null,
		request_id: '88888888-8888-4888-8888-888888888881',
		state: 'finished',
		kind: 'script',
		updates: null,
		restart: null,
		interpreter: 'powershell',
		body_sha256: '1'.repeat(64),
		timeout_s: 120,
		output_cap_bytes: 262_144,
		created_ms: COLLECTED_MS,
		expires_ms: COLLECTED_MS + 86_400_000,
		started_ms: COLLECTED_MS + 1000,
		finished_ms: COLLECTED_MS + 3000,
		cancelled_ms: null,
		exit_code: 0,
		output_kept_bytes: 42,
		output_sha256: '9'.repeat(64),
		output_mismatch: false,
		signed_key_id: null,
		signed_signer: null,
		secret_env: [],
		sent_ms: COLLECTED_MS + 500,
		acknowledged_ms: COLLECTED_MS + 600,
		granted_ms: COLLECTED_MS + 900,
		cancelled_by: null,
		cancel_resolved_ms: null,
		result_received_ms: COLLECTED_MS + 3000,
		restore_lost_ms: null,
		refusal_reason: null,
		check_reason: null,
		check_detail: null,
		output_bytes: 42,
		agent_output_sha256: '9'.repeat(64)
	};
	await page.route(`**/api/v1/tenants/${TENANT_A}/jobs`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({ items: [finishedJob], next_cursor: null })
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_ID}`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(finishedJob)
		})
	);
	await page.routeWebSocket(
		`**/api/v1/tenants/${TENANT_A}/jobs/${JOB_ID}/output/stream**`,
		(ws) => {
			const stdout = 'WinDefend: Running\n';
			const stderr = 'Notice: sample stderr line\n';
			const frames: JobOutputStreamFrame[] = [
				{
					type: 'piece',
					id: 'p1',
					offset_bytes: 0,
					stream: 'stdout',
					data_b64: b64url(stdout),
					received_ms: COLLECTED_MS + 1500
				},
				{
					type: 'piece',
					id: 'p2',
					offset_bytes: Buffer.byteLength(stdout, 'utf8'),
					stream: 'stderr',
					data_b64: b64url(stderr),
					received_ms: COLLECTED_MS + 2000
				},
				{
					type: 'end',
					job_id: JOB_ID,
					state: 'finished',
					exit_code: 0,
					output_bytes: Buffer.byteLength(stdout + stderr, 'utf8'),
					output_kept_bytes: Buffer.byteLength(stdout + stderr, 'utf8'),
					output_sha256: '9'.repeat(64),
					output_mismatch: false
				}
			];
			for (const frame of frames) ws.send(JSON.stringify(frame));
			ws.close({ code: 1000, reason: 'ended' });
		}
	);

	const operatorsPage: ApiPage<OperatorInfo> = {
		items: [
			{
				id: ADMIN_SESSION.operator.id,
				email: ADMIN_SESSION.operator.email,
				display_name: ADMIN_SESSION.operator.display_name,
				is_super_admin: true,
				disabled: false,
				password_totp: true,
				passkeys: 1,
				setup_expires_ms: null
			}
		],
		next_cursor: null
	};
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
			body: JSON.stringify({
				password: true,
				totp: true,
				passkeys: [
					{
						id: '33333333-3333-4333-8333-333333333333',
						label: 'Workstation Key',
						algorithm: 'ES256',
						backup_eligible: false,
						backup_state: false,
						created_ms: COLLECTED_MS,
						last_used_ms: RECEIVED_MS
					}
				]
			} satisfies AccountFactors)
		})
	);
	const auditPage: ApiPage<AuditEvent> = {
		items: [
			{
				seq: 1,
				time_ms: RECEIVED_MS,
				actor_kind: 'operator',
				actor_id: ADMIN_SESSION.operator.id,
				action: 'job.result',
				target_kind: 'job',
				target_id: JOB_ID,
				detail: { exit_code: 0, output_sha256: '9'.repeat(64) },
				entry_hash: '0'.repeat(64)
			}
		],
		next_cursor: null
	};
	await page.route('**/api/v1/audit**', (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(auditPage)
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/audit**`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(auditPage)
		})
	);

	// P2.5b policy, assignment, tag, placement, and global policy fixtures.
	const POLICY_ID = 'cccccccc-cccc-4ccc-8ccc-ccccccccccc1';
	const TAG_ID = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1';
	const builtin = { level: 'builtin', policy_version: 1 };
	const asrRules: Record<string, unknown> = {};
	for (const rule of ASR_RULES) {
		asrRules[rule.guid] = { value: rule.builtinMode, source: builtin };
	}
	const compiledDoc: Record<string, unknown> = {
		format_version: 1,
		device_id: DEV_A1,
		sources: [{ family: 'defender', ...builtin }],
		families: {
			defender: {
				schema_version: '1.0',
				settings: {
					realtime_protection: { value: 'on', source: builtin },
					behavior_monitoring: { value: 'on', source: builtin },
					ioav_protection: { value: 'on', source: builtin },
					script_scanning: { value: 'on', source: builtin },
					network_protection: { value: 'audit', source: builtin },
					pua_protection: { value: 'audit', source: builtin },
					cloud_protection: { value: 'on', source: builtin },
					block_at_first_sight: { value: 'on', source: builtin },
					sample_submission: { value: 'safe', source: builtin },
					cloud_block_level: { value: 'high', source: builtin },
					cloud_extended_timeout_s: { value: 50, source: builtin },
					asr_rules: asrRules,
					asr_exclusions: { members: [] },
					asr_rule_exclusions: {},
					exclusion_paths: { members: [] },
					exclusion_extensions: { members: [] },
					exclusion_processes: { members: [] },
					exclusion_ip_addresses: { members: [] },
					remove_unlisted_exclusions: { value: 'off', source: builtin },
					server_primary_antivirus: { value: 'undeclared', source: builtin },
					enforcement_mode: { value: 'enforce', source: builtin },
					expect_tamper_protection: { value: 'on', source: builtin },
					signature_max_age_hours: { value: 48, source: builtin },
					drift_interval_minutes: { value: 30, source: builtin }
				}
			}
		}
	};
	await page.route(`**/api/v1/tenants/${TENANT_A}/policies**`, (route) => {
		if (route.request().url().includes(`/${POLICY_ID}`)) {
			return route.fulfill({
				status: 200,
				contentType: 'application/json',
				body: JSON.stringify({
					id: POLICY_ID,
					family: 'defender',
					name: 'Clinic Standard',
					version: 1,
					document: { network_protection: { value: 'block' } },
					updated_by: ADMIN_SESSION.operator.id,
					updated_ms: RECEIVED_MS,
					tenant_revision: 1,
					warnings: []
				} satisfies PolicyInfo)
			});
		}
		return route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [
					{
						id: POLICY_ID,
						family: 'defender',
						name: 'Clinic Standard',
						version: 1,
						updated_by: ADMIN_SESSION.operator.id,
						updated_ms: RECEIVED_MS
					}
				],
				next_cursor: null
			} satisfies ApiPage<PolicySummary>)
		});
	});
	await page.route(`**/api/v1/tenants/${TENANT_A}/policy-assignments**`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [
					{
						id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee1',
						policy_id: POLICY_ID,
						family: 'defender',
						target: { level: 'tenant' },
						assigned_by: ADMIN_SESSION.operator.id,
						assigned_ms: RECEIVED_MS
					}
				],
				next_cursor: null
			} satisfies ApiPage<PolicyAssignmentInfo>)
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/tags**`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [{ id: TAG_ID, name: 'Workstations', priority: 10, created_ms: RECEIVED_MS }],
				next_cursor: null
			} satisfies ApiPage<TagInfo>)
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_A1}/policy`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				device_id: DEV_A1,
				effective_document: compiledDoc,
				effective_sha256: 'a'.repeat(64),
				compile_error: null,
				compiled_version: 1,
				compiled_sha256: 'a'.repeat(64),
				compiled_ms: RECEIVED_MS,
				unsupported_families: [],
				global_policy_version: 0,
				builtin_policy_version: 1,
				tenant_revision: 1,
				reported_policy_sha256: 'a'.repeat(64),
				policy_refused_sha256: null,
				policy_refused_reason: null,
				policy_refused_settings: null,
				policy_refused_count: null,
				policy_refused_check: null,
				policy_refused_detail: null
			} satisfies DeviceEffectivePolicy)
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_A1}/placement`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				device_id: DEV_A1,
				site_id: SITE_A1,
				ring: 'standard',
				tags: [{ id: TAG_ID, name: 'Workstations', priority: 10, created_ms: RECEIVED_MS }],
				tenant_revision: 1
			} satisfies DevicePlacementInfo)
		})
	);
	await page.route('**/api/v1/policies/global/defender', (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				id: null,
				family: 'defender',
				version: 0,
				global_policy_version: 0,
				builtin_policy_version: 1,
				document: {},
				updated_by: null,
				updated_ms: null,
				warnings: []
			} satisfies GlobalPolicyInfo)
		})
	);
	await page.route('**/api/v1/policies/global/windows_update', (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				id: null,
				family: 'windows_update',
				version: 0,
				global_policy_version: 0,
				builtin_policy_version: 1,
				document: {},
				updated_by: null,
				updated_ms: null,
				warnings: []
			} satisfies GlobalPolicyInfo)
		})
	);
	await seedUpdates(page, TENANT_A);
	const complianceMatrixFixture: DefenderComplianceMatrixResponse = {
		evaluated_at_ms: RECEIVED_MS,
		totals: {
			total_devices: 2,
			compliant: 0,
			drifting: 1,
			failing: 0,
			not_applicable: 0,
			stale: 1,
			unknown: 0,
			df56: {
				not_applicable: 0,
				not_enforced: 0,
				defender_off: 0,
				managed_elsewhere: 0,
				not_auditable: 0,
				error: 0,
				compliant: 1,
				repaired: 0,
				drift: 1
			}
		},
		tenants: [
			{
				tenant_id: TENANT_A,
				tenant_name: 'Harbour Clinic',
				counts: {
					total_devices: 2,
					compliant: 0,
					drifting: 1,
					failing: 0,
					not_applicable: 0,
					stale: 1,
					unknown: 0,
					df56: {
						not_applicable: 0,
						not_enforced: 0,
						defender_off: 0,
						managed_elsewhere: 0,
						not_auditable: 0,
						error: 0,
						compliant: 1,
						repaired: 0,
						drift: 1
					}
				}
			}
		],
		sites: [
			{
				tenant_id: TENANT_A,
				tenant_name: 'Harbour Clinic',
				site_id: SITE_A1,
				site_name: 'Main Clinic',
				counts: {
					total_devices: 2,
					compliant: 0,
					drifting: 1,
					failing: 0,
					not_applicable: 0,
					stale: 1,
					unknown: 0,
					df56: {
						not_applicable: 0,
						not_enforced: 0,
						defender_off: 0,
						managed_elsewhere: 0,
						not_auditable: 0,
						error: 0,
						compliant: 1,
						repaired: 0,
						drift: 1
					}
				}
			}
		],
		sites_truncated: false,
		devices: [
			{
				tenant_id: TENANT_A,
				tenant_name: 'Harbour Clinic',
				site_id: SITE_A1,
				site_name: 'Main Clinic',
				device_id: DEV_A1,
				hostname: 'LAB-WIN11-01',
				ring: 'standard',
				connected: true,
				last_seen_ms: RECEIVED_MS,
				revoked_ms: null,
				status: 'drifting',
				stale_reason: null,
				unknown_reason: null,
				drift_interval_minutes: 30,
				stale_after_ms: 3_960_000,
				last_observation_received_ms: RECEIVED_MS - 60_000,
				last_observation_collected_ms: COLLECTED_MS,
				last_observation_time_source: 'server_estimate',
				policy_sha256_matches: true,
				defender_running_mode: 'active',
				tamper_protected: true,
				tamper_protection_source: 'ATP',
				signature_age_hours: 1,
				signature_never_updated: false,
				owners: ['group_policy'],
				df56_counts: {
					not_applicable: 0,
					not_enforced: 0,
					defender_off: 0,
					managed_elsewhere: 0,
					not_auditable: 0,
					error: 0,
					compliant: 1,
					repaired: 0,
					drift: 1
				},
				differing_count: 1,
				differing_fields: [
					{
						setting: 'network_protection',
						state: 'drift',
						reason: 'value_mismatch',
						owner: 'group_policy',
						desired: 'block',
						actual: 'audit',
						unmet_dependencies: []
					}
				]
			}
		],
		next_cursor: null
	};
	await page.route('**/api/v1/fleet/compliance/defender**', (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(complianceMatrixFixture)
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/compliance/defender**`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(complianceMatrixFixture)
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/devices/${DEV_A1}/compliance`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				evaluated_at_ms: RECEIVED_MS,
				tenant_id: TENANT_A,
				tenant_name: 'Harbour Clinic',
				site_id: SITE_A1,
				site_name: 'Main Clinic',
				device_id: DEV_A1,
				hostname: 'LAB-WIN11-01',
				ring: 'standard',
				connected: true,
				last_seen_ms: RECEIVED_MS,
				revoked_ms: null,
				status: 'drifting',
				stale_reason: null,
				unknown_reason: null,
				drift_interval_minutes: 30,
				stale_after_ms: 3_960_000,
				compiled_policy_sha256: 'b'.repeat(64),
				report_policy_sha256: 'b'.repeat(64),
				policy_sha256_matches: true,
				report_sequence: 1,
				report_schema_version: '1.0',
				last_observation_received_ms: RECEIVED_MS - 60_000,
				last_observation_collected_ms: COLLECTED_MS,
				last_observation_time_source: 'server_estimate',
				owners: ['group_policy'],
				df56_counts: {
					not_applicable: 0,
					not_enforced: 0,
					defender_off: 0,
					managed_elsewhere: 0,
					not_auditable: 0,
					error: 0,
					compliant: 1,
					repaired: 0,
					drift: 1
				},
				differing_count: 1,
				observation: {
					running_mode: 'active',
					raw_running_mode: 'Normal',
					disable_antispyware_gpo: false,
					tamper_protected: true,
					tamper_protection_source: 'ATP',
					signature_age_hours: 1,
					signature_never_updated: false,
					signature_version: '1.421.100.0',
					product_version: '4.18.25010.11',
					engine_version: '1.1.25010.7',
					managed_defender_product_type: 6,
					controlled_configuration_state: null,
					security_center_available: true,
					registered_antivirus: [],
					unmanaged_asr_rules: {},
					unlisted_exclusions: {}
				},
				settings: [
					{
						setting: 'network_protection',
						state: 'drift',
						reason: 'value_mismatch',
						owner: 'group_policy',
						desired: 'block',
						actual: 'audit',
						unmet_dependencies: [],
						collected_ms: COLLECTED_MS,
						time_source: 'server_estimate',
						reported_ms: RECEIVED_MS - 60_000
					}
				]
			} satisfies DeviceDefenderComplianceDetail)
		})
	);

	const alertListFixture: AlertListResponse = {
		alerts: [
			{
				id: ALERT_ID,
				tenant_id: TENANT_A,
				tenant_name: 'Harbour Clinic',
				site_id: SITE_A1,
				site_name: 'Main Clinic',
				device_id: null,
				device_hostname: null,
				kind: 'device_offline',
				severity: 'high',
				state: 'open',
				effective_status: 'open',
				flapping: false,
				flapping_since_ms: null,
				observation_stale: false,
				observation_stale_ms: null,
				title: '1 device lost connectivity at site',
				occurrences: 1,
				reopen_count: 0,
				opened_ms: RECEIVED_MS - 300_000,
				last_seen_ms: RECEIVED_MS - 60_000,
				acknowledged_by: null,
				acknowledged_ms: null,
				resolved_ms: null,
				resolved_reason: null,
				last_event_id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeee01',
				last_event_seq: 1,
				version: 1,
				offline_member_count: 1
			}
		],
		next_cursor: null,
		totals: { open: 1, acknowledged: 0, suppressed: 0, resolved: 0 }
	};
	await page.route('**/api/v1/fleet/alerts**', (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(alertListFixture)
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/alerts?**`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(alertListFixture)
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/alerts`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify(alertListFixture)
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/alerts/${ALERT_ID}/members**`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				members: [
					{
						device_id: DEV_A1,
						hostname: 'LAB-WIN11-01',
						site_id: SITE_A1,
						offline_since_ms: RECEIVED_MS - 300_000,
						last_seen_ms: RECEIVED_MS - 480_000,
						recovered_ms: null,
						drop_count: 1
					}
				],
				next_cursor: null
			} satisfies SiteOfflineMembersPage)
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/alerts/${ALERT_ID}/deliveries**`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				deliveries: [
					{
						id: 'dddd0000-0000-4000-8000-000000000001',
						alert_id: ALERT_ID,
						alert_event_id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeee01',
						alert_route_id: 'rrrr0000-0000-4000-8000-000000000001',
						route_name: 'Primary Webhook',
						channel: 'webhook',
						status: 'delivered',
						attempt_count: 1,
						max_attempts: 5,
						rate_limit_deferrals: 0,
						next_attempt_ms: null,
						last_http_status: 200,
						last_error_code: null,
						last_error_summary: null,
						created_ms: RECEIVED_MS - 290_000,
						updated_ms: RECEIVED_MS - 289_000,
						completed_ms: RECEIVED_MS - 289_000
					}
				],
				truncated: false
			} satisfies AlertDeliveryListResponse)
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/alert-routes**`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				items: [
					{
						id: 'rrrr0000-0000-4000-8000-000000000001',
						name: 'Primary Webhook',
						channel: 'webhook',
						channel_supported: true,
						min_severity: 'high',
						enabled: true,
						config: { channel: 'webhook', url: 'https://tickets.example/hooks/ownrmm' },
						has_secret: true,
						last_delivery_status: 'delivered',
						last_delivery_ms: RECEIVED_MS - 289_000,
						last_permanent_failure_ms: null,
						consecutive_failures: 0,
						permanent_failure_count: 0,
						last_error_code: null,
						last_error_summary: null,
						updated_ms: RECEIVED_MS - 3_600_000
					}
				],
				next_cursor: null
			} satisfies ApiPage<AlertRouteInfo>)
		})
	);
	await page.route(`**/api/v1/tenants/${TENANT_A}/alerts/${ALERT_ID}`, (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				alert: alertListFixture.alerts[0]!,
				detail: {
					observation: 'loss_of_connectivity',
					site_id: SITE_A1,
					offline_device_count: 1,
					monitored_device_count: 2,
					threshold_ms: 180_000,
					sample_device_ids: [DEV_A1]
				},
				acknowledged_note: null,
				events: [
					{
						id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeee01',
						alert_id: ALERT_ID,
						seq: 1,
						event_kind: 'opened',
						state_after: 'open',
						severity: 'high',
						flapping: false,
						suppressed: false,
						actor_kind: 'system',
						actor_id: null,
						detail: { observation: 'loss_of_connectivity', offline_device_count: 1 },
						occurred_ms: RECEIVED_MS - 300_000,
						notify_eligible: true
					}
				],
				events_truncated: false,
				offline_members: [
					{
						device_id: DEV_A1,
						hostname: 'LAB-WIN11-01',
						site_id: SITE_A1,
						offline_since_ms: RECEIVED_MS - 300_000,
						last_seen_ms: RECEIVED_MS - 480_000,
						recovered_ms: null,
						drop_count: 1
					}
				],
				offline_members_truncated: false
			} satisfies AlertDetailResponse)
		})
	);
}

async function expectAccessibleNoOverflow(page: Page, label: string) {
	const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
	expect(
		results.violations,
		`${label} WCAG 2.2 AA violations:\n${JSON.stringify(results.violations, null, 2)}`
	).toEqual([]);
	expect(
		results.passes.some((rule) => rule.id === 'color-contrast'),
		`${label} contrast`
	).toBe(true);
	const inline = await page.evaluate(() => ({
		scripts: document.querySelectorAll('script:not([src])').length,
		styles: document.querySelectorAll('style').length,
		styleAttributes: document.querySelectorAll('[style]').length
	}));
	expect(inline, `${label} CSP`).toEqual({ scripts: 0, styles: 0, styleAttributes: 0 });
	const overflow = await page.evaluate(
		() => document.documentElement.scrollWidth - document.documentElement.clientWidth
	);
	expect(overflow, `${label} horizontal overflow`).toBeLessThanOrEqual(0);
}

test.describe('P1.8 WCAG 2.2 AA sweep across every console route and interactive state', () => {
	test('every route, inventory tab, script editor, job output, and audit chain passes WCAG 2.2 AA in both themes with zero console errors', async ({
		page,
		baseURL
	}) => {
		test.setTimeout(180_000);
		await mountConsoleFixtures(page);
		const seen = watch(page);

		for (const scheme of ['light', 'dark'] as const) {
			await page.emulateMedia({ colorScheme: scheme });

			// 1. Overview (/)
			await page.goto('/', { waitUntil: 'networkidle' });
			await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible();
			await expectAccessibleNoOverflow(page, `/ (${scheme})`);

			// 2. Devices (/devices — both Selected tenant and All tenants (Fleet) tabs)
			await page.goto('/devices', { waitUntil: 'networkidle' });
			await expect(page.getByRole('heading', { level: 1, name: 'Devices' })).toBeVisible();
			await expectAccessibleNoOverflow(page, `/devices tenant (${scheme})`);
			await page.getByRole('tab', { name: 'All tenants (Fleet)' }).click();
			await expect(page.getByRole('heading', { name: 'Fleet devices' })).toBeVisible();
			await expectAccessibleNoOverflow(page, `/devices fleet (${scheme})`);

			// 3. Device detail (/devices/[tenantId]/[deviceId] — inventory tabs + history drawer)
			await page.goto(`/devices/${TENANT_A}/${DEV_A1}`, { waitUntil: 'networkidle' });
			await expect(page.getByRole('heading', { level: 1, name: 'LAB-WIN11-01' })).toBeVisible();
			for (const tabName of [
				'Hardware',
				'OS & readiness',
				'Network',
				'Software',
				'Services',
				'Accounts',
				'Capabilities'
			]) {
				await page.getByRole('tab', { name: tabName }).click();
				await expect(page.getByRole('tab', { name: tabName })).toHaveAttribute(
					'aria-selected',
					'true'
				);
				await expectAccessibleNoOverflow(page, `/devices/detail ${tabName} (${scheme})`);
			}
			await page.getByRole('tab', { name: 'Services' }).click();
			await page.getByRole('button', { name: 'View history' }).click();
			await expect(
				page.getByRole('heading', { name: 'Inventory history: services' })
			).toBeVisible();
			await expectAccessibleNoOverflow(page, `/devices/detail history (${scheme})`);

			// 4. Software (/software)
			await page.goto('/software', { waitUntil: 'networkidle' });
			await expect(
				page.getByRole('heading', { level: 1, name: 'Software inventory' })
			).toBeVisible();
			await expectAccessibleNoOverflow(page, `/software (${scheme})`);

			// 5. Scripts (/scripts — Tenant list + selected script + Run form + New script editor + Global tab)
			await page.goto('/scripts', { waitUntil: 'networkidle' });
			await expect(page.getByRole('heading', { level: 1, name: 'Script library' })).toBeVisible();
			await page.getByRole('button', { name: 'Inspect & run' }).click();
			await expect(page.getByTestId('q29-run-warning')).toBeVisible();
			await expectAccessibleNoOverflow(page, `/scripts run (${scheme})`);
			await page.getByRole('button', { name: 'New script' }).click();
			await expect(page.getByRole('heading', { name: /Create tenant script/ })).toBeVisible();
			await expectAccessibleNoOverflow(page, `/scripts editor (${scheme})`);
			await page.getByRole('button', { name: 'Close script editor' }).click();
			await page.getByRole('tab', { name: 'Global library' }).click();
			await expectAccessibleNoOverflow(page, `/scripts global (${scheme})`);

			// 5b. Rules (/rules — list, a stopped rule, and the form)
			await page.goto(`/rules?rule=${RULE_ID}`, { waitUntil: 'networkidle' });
			await expect(page.getByTestId('rule-stop')).toBeVisible();
			await expectAccessibleNoOverflow(page, `/rules stopped (${scheme})`);
			await page.getByRole('button', { name: 'Edit rule' }).click();
			await expect(page.getByTestId('rule-editor')).toBeVisible();
			await expectAccessibleNoOverflow(page, `/rules editor (${scheme})`);

			// 6. Jobs (/jobs — with ad-hoc runner open)
			await page.goto('/jobs', { waitUntil: 'networkidle' });
			await expect(page.getByRole('heading', { level: 1, name: 'Jobs' })).toBeVisible();
			await page.getByRole('button', { name: 'Run ad-hoc script' }).click();
			await expect(page.getByTestId('q29-adhoc-warning')).toBeVisible();
			await expectAccessibleNoOverflow(page, `/jobs adhoc (${scheme})`);

			// 7. Job detail (/jobs/[tenantId]/[jobId] — finished stdout + stderr output)
			await page.goto(`/jobs/${TENANT_A}/${JOB_ID}`, { waitUntil: 'networkidle' });
			await expect(page.getByTestId('job-output-log')).toContainText('WinDefend: Running');
			await expect(page.getByTestId('job-output-log')).toContainText('[stderr]');
			await expectAccessibleNoOverflow(page, `/jobs/detail (${scheme})`);

			// 8. Sites (/sites)
			await page.goto('/sites', { waitUntil: 'networkidle' });
			await expect(
				page.getByRole('heading', { level: 1, name: 'Sites & enrollment tokens' })
			).toBeVisible();
			await expectAccessibleNoOverflow(page, `/sites (${scheme})`);

			// 9. Operators (/operators)
			await page.goto('/operators', { waitUntil: 'networkidle' });
			await expect(page.getByRole('heading', { level: 1, name: 'Operators' })).toBeVisible();
			await expectAccessibleNoOverflow(page, `/operators (${scheme})`);

			// 10. Audit (/audit — Platform chain + Tenant chain)
			await page.goto('/audit', { waitUntil: 'networkidle' });
			await expect(page.getByRole('heading', { name: 'Platform audit entries' })).toBeVisible();
			await expectAccessibleNoOverflow(page, `/audit platform (${scheme})`);
			await page.getByRole('button', { name: 'Tenant chain' }).click();
			await expect(page.getByRole('heading', { name: 'Tenant audit entries' })).toBeVisible();
			await expectAccessibleNoOverflow(page, `/audit tenant (${scheme})`);

			// 11. Account (/account)
			await page.goto('/account', { waitUntil: 'networkidle' });
			await expect(page.getByRole('heading', { level: 1, name: 'Account security' })).toBeVisible();
			await expectAccessibleNoOverflow(page, `/account (${scheme})`);
		}

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('Defender policy tabs and Device detail Policy tab pass WCAG 2.2 AA in both themes with zero console errors', async ({
		page,
		baseURL
	}) => {
		await mountConsoleFixtures(page);
		const seen = watch(page);

		for (const scheme of ['light', 'dark'] as const) {
			await page.emulateMedia({ colorScheme: scheme });

			await page.goto(`/devices/${TENANT_A}/${DEV_A1}`, { waitUntil: 'networkidle' });
			await expect(page.getByRole('heading', { level: 1, name: 'LAB-WIN11-01' })).toBeVisible();
			await page.getByRole('tab', { name: 'Policy' }).click();
			await expect(page.getByRole('tab', { name: 'Policy' })).toHaveAttribute(
				'aria-selected',
				'true'
			);
			await expectAccessibleNoOverflow(page, `/devices/detail Policy (${scheme})`);

			await page.goto('/policies', { waitUntil: 'networkidle' });
			await expect(
				page.getByRole('heading', { level: 1, name: 'Defender policies' })
			).toBeVisible();
			for (const tabName of ['Policies', 'Assignments', 'Tags', 'Global default']) {
				await page.getByRole('tab', { name: tabName }).click();
				await expect(page.getByRole('tab', { name: tabName })).toHaveAttribute(
					'aria-selected',
					'true'
				);
				await expectAccessibleNoOverflow(page, `/policies ${tabName} (${scheme})`);
			}

			await page.goto(`/devices/${TENANT_A}/${DEV_A1}?tab=updates`, { waitUntil: 'networkidle' });
			await expect(page.getByText('The wait of its ring')).toBeVisible();
			await expectAccessibleNoOverflow(page, `/devices/detail Updates (${scheme})`);
			await page.getByRole('button', { name: 'Decide about Update for the removal tool' }).click();
			await expect(page.getByText('alone.')).toBeVisible();
			await page.getByRole('radio', { name: scheme === 'light' ? 'Hold' : 'Decline' }).check();
			await page.getByRole('button', { name: 'Preview', exact: true }).click();
			await page.getByLabel('Reason').fill('Not on this PC');
			await expectAccessibleNoOverflow(page, `/devices/detail a decision (${scheme})`);
			await page
				.getByRole('button', { name: scheme === 'light' ? 'Hold it' : 'Decline it' })
				.click();
			await expect(page.getByText(/0 PCs got another policy/)).toBeVisible();

			await page.goto('/policies?family=windows_update', { waitUntil: 'networkidle' });
			await expect(
				page.getByRole('heading', { level: 1, name: 'Windows Update policies' })
			).toBeVisible();
			await page.getByRole('tab', { name: 'Global default' }).click();
			await expect(page.getByRole('heading', { name: 'Maintenance windows' })).toBeVisible();
			await page.getByLabel('Set the windows in this policy').check();
			await page.getByLabel('Set your own words for the notice').check();
			await expectAccessibleNoOverflow(page, `/policies Windows Update (${scheme})`);

			await page.goto('/compliance', { waitUntil: 'networkidle' });
			await expect(
				page.getByRole('heading', { level: 1, name: 'Defender compliance' })
			).toBeVisible();
			await expectAccessibleNoOverflow(page, `/compliance (${scheme})`);
			await page.getByRole('button', { name: /Show 1 diff/ }).click();
			await expectAccessibleNoOverflow(page, `/compliance expanded diffs (${scheme})`);

			await page.goto('/alerts', { waitUntil: 'networkidle' });
			await expect(
				page.getByRole('heading', { level: 1, name: 'Alerts & incidents' })
			).toBeVisible();
			await expectAccessibleNoOverflow(page, `/alerts (${scheme})`);
			await page.locator(`[data-inspect-alert="${ALERT_ID}"]`).click();
			await expect(page.locator('[data-alert-detail-panel="true"]')).toBeVisible();
			await expect(page.locator('[data-alert-deliveries-panel="true"]')).toBeVisible();
			await expectAccessibleNoOverflow(page, `/alerts detail (${scheme})`);
			await page.getByRole('tab', { name: 'Notification routes' }).click();
			await expect(page.locator('[data-alert-routes-panel="true"]')).toBeVisible();
			await expectAccessibleNoOverflow(page, `/alerts routes (${scheme})`);
			await page.locator('[data-new-alert-route="true"]').click();
			await expect(page.locator('[data-alert-route-form="create"]')).toBeVisible();
			await expectAccessibleNoOverflow(page, `/alerts routes create form (${scheme})`);
			await page.getByRole('button', { name: 'Cancel' }).first().click();
			await page.locator('[data-edit-route]').first().click();
			await expect(page.locator('[data-alert-route-form="edit"]')).toBeVisible();
			await expectAccessibleNoOverflow(page, `/alerts routes edit form (${scheme})`);
		}

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
});

test.describe('P1.8 keyboard-only operation, focus visibility, and inline error association', () => {
	test('sign-in inline validation associates errors with inputs and submits by keyboard alone', async ({
		page,
		baseURL
	}) => {
		const seen = watch(page);
		await page.emulateMedia({ colorScheme: 'light' });
		await page.goto('/', { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { level: 1, name: 'Sign in to OwnRMM' })).toBeVisible();

		// Submit empty form via keyboard Enter on submit button -> inline aria-invalid + aria-describedby + role="alert".
		const submitBtn = page.getByRole('button', { name: 'Sign in with password' });
		await submitBtn.focus();
		await page.keyboard.press('Enter');

		const emailInput = page.locator('#sign-in-email');
		const passwordInput = page.locator('#sign-in-password');
		const totpInput = page.locator('#sign-in-totp');
		await expect(page.locator('label[for="sign-in-email"]')).toHaveText('Email address');
		await expect(page.locator('label[for="sign-in-password"]')).toHaveText('Password');
		await expect(page.locator('label[for="sign-in-totp"]')).toHaveText('Authenticator code');
		await expect(page.getByRole('alert')).toContainText(
			'Enter your email address, password, and six-digit authenticator code.'
		);
		await expect(emailInput).toHaveAttribute('aria-invalid', 'true');
		await expect(emailInput).toHaveAttribute('aria-describedby', 'sign-in-email-error');
		await expect(page.locator('#sign-in-email-error')).toBeVisible();
		await expect(passwordInput).toHaveAttribute('aria-invalid', 'true');
		await expect(passwordInput).toHaveAttribute('aria-describedby', 'sign-in-password-error');
		await expect(totpInput).toHaveAttribute('aria-invalid', 'true');
		await expect(totpInput).toHaveAttribute(
			'aria-describedby',
			'sign-in-totp-error sign-in-totp-hint'
		);

		// Error state itself passes WCAG 2.2 AA in both themes.
		await expectAccessibleNoOverflow(page, 'sign-in error (light)');
		await page.getByRole('group', { name: 'Theme' }).getByText('Dark', { exact: true }).click();
		await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
		await expectAccessibleNoOverflow(page, 'sign-in error (dark)');

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});

	test('skip link, roving tabs, toggle buttons, focus rings, and modal Escape work by keyboard alone', async ({
		page,
		browserName,
		baseURL
	}) => {
		await mountConsoleFixtures(page);
		const seen = watch(page);
		const tabKey = browserName === 'webkit' ? 'Alt+Tab' : 'Tab';

		await page.emulateMedia({ colorScheme: 'dark' });
		await page.goto('/devices', { waitUntil: 'networkidle' });
		await expect(page.getByRole('heading', { level: 1, name: 'Devices' })).toBeVisible();

		// 1. First Tab reaches Skip to main content; verify visible focus ring and contrast >= 3:1.
		await page.keyboard.press(tabKey);
		const skipLink = page.getByRole('link', { name: 'Skip to main content' });
		await expect(skipLink).toBeFocused();
		const skipStyle = await skipLink.evaluate((el) => {
			const s = getComputedStyle(el);
			return {
				outlineStyle: s.outlineStyle,
				outlineWidth: s.outlineWidth,
				outlineColor: s.outlineColor,
				bg: s.backgroundColor,
				color: s.color
			};
		});
		expect(skipStyle.outlineStyle).toBe('solid');
		expect(skipStyle.outlineWidth).toBe('2px');
		const skipFg = parseComputed(skipStyle.color);
		const skipBg = parseComputed(skipStyle.bg);
		const surfaceDark = parseHex(tokens.get('surface')?.dark ?? '');
		const ringColor = parseComputed(skipStyle.outlineColor);
		expect(skipFg && skipBg && surfaceDark && ringColor).toBeTruthy();
		if (skipFg && skipBg && surfaceDark && ringColor) {
			expect(toHex(ringColor)).toBe(tokens.get('accent')?.dark);
			expect(contrast(skipFg, skipBg)).toBeGreaterThanOrEqual(4.5);
			expect(contrast(ringColor, surfaceDark)).toBeGreaterThanOrEqual(3);
		}

		// Activate skip link via Enter -> focus moves to #main-content, bypassing the top bar.
		await page.keyboard.press('Enter');
		await expect(page.locator('#main-content')).toBeFocused();

		// 2. Device scope tabs operate by ArrowRight / ArrowLeft / Home / End without a mouse.
		const tenantTab = page.getByRole('tab', { name: 'Selected tenant' });
		const fleetTab = page.getByRole('tab', { name: 'All tenants (Fleet)' });
		await tenantTab.focus();
		await expect(tenantTab).toHaveAttribute('aria-selected', 'true');
		await page.keyboard.press('ArrowRight');
		await expect(fleetTab).toBeFocused();
		await expect(fleetTab).toHaveAttribute('aria-selected', 'true');
		await expect(page.getByRole('heading', { name: 'Fleet devices' })).toBeVisible();
		await page.keyboard.press('Home');
		await expect(tenantTab).toBeFocused();
		await expect(tenantTab).toHaveAttribute('aria-selected', 'true');

		// 3. Open device detail via keyboard Enter on the device link, cycle tabs, open & Escape dialog.
		const deviceLink = page.getByRole('link', { name: 'LAB-WIN11-01' });
		await deviceLink.focus();
		await page.keyboard.press('Enter');
		await expect(page.getByRole('heading', { level: 1, name: 'LAB-WIN11-01' })).toBeVisible();

		const servicesTab = page.getByRole('tab', { name: 'Services' });
		await servicesTab.focus();
		await page.keyboard.press('Home');
		await expect(page.getByRole('tab', { name: 'Hardware' })).toHaveAttribute(
			'aria-selected',
			'true'
		);
		await page.keyboard.press('End');
		await expect(page.getByRole('tab', { name: 'Updates' })).toHaveAttribute(
			'aria-selected',
			'true'
		);

		const revokeBtn = page.getByRole('button', { name: 'Revoke device' });
		await revokeBtn.focus();
		await page.keyboard.press('Enter');
		await expect(page.getByRole('dialog')).toBeVisible();
		await page.keyboard.press('Escape');
		await expect(page.getByRole('dialog')).toBeHidden();

		// 4. Script library tabs operate by ArrowRight / ArrowLeft.
		await page.goto('/scripts', { waitUntil: 'networkidle' });
		const tenantLibTab = page.getByRole('tab', { name: 'Tenant library' });
		const globalLibTab = page.getByRole('tab', { name: 'Global library' });
		await tenantLibTab.focus();
		await page.keyboard.press('ArrowRight');
		await expect(globalLibTab).toBeFocused();
		await expect(globalLibTab).toHaveAttribute('aria-selected', 'true');
		await page.keyboard.press('ArrowLeft');
		await expect(tenantLibTab).toBeFocused();
		await expect(tenantLibTab).toHaveAttribute('aria-selected', 'true');

		// 5. Job output region is keyboard-focusable (`tabindex="0"`).
		await page.goto(`/jobs/${TENANT_A}/${JOB_ID}`, { waitUntil: 'networkidle' });
		const outputLog = page.getByTestId('job-output-log');
		await outputLog.focus();
		await expect(outputLog).toBeFocused();

		// 6. Audit chain switcher buttons carry aria-pressed and live status count updates on filter.
		await page.goto('/audit', { waitUntil: 'networkidle' });
		const platformBtn = page.getByRole('button', { name: 'Platform chain' });
		const tenantBtn = page.getByRole('button', { name: 'Tenant chain' });
		await expect(platformBtn).toHaveAttribute('aria-pressed', 'true');
		await expect(tenantBtn).toHaveAttribute('aria-pressed', 'false');
		await tenantBtn.focus();
		await page.keyboard.press('Enter');
		await expect(tenantBtn).toHaveAttribute('aria-pressed', 'true');
		await expect(platformBtn).toHaveAttribute('aria-pressed', 'false');
		await expect(page.getByRole('status')).toContainText('1 of 1 loaded entry');

		expect(seen.errors).toEqual([]);
		expect(seen.foreign(baseURL)).toEqual([]);
	});
});

test.describe('P1.8 zoom and reflow (WCAG 2.2 SC 1.4.4 200% and SC 1.4.10 320px/400%)', () => {
	for (const viewport of [
		{ name: '320px (400% zoom of 1280px)', width: 320, height: 640 },
		{ name: '640px (200% zoom of 1280px)', width: 640, height: 720 }
	]) {
		test(`reflows cleanly with zero horizontal overflow at ${viewport.name}`, async ({
			page,
			baseURL
		}) => {
			await page.setViewportSize({ width: viewport.width, height: viewport.height });
			await mountConsoleFixtures(page);
			const seen = watch(page);

			const routes = [
				'/',
				'/setup',
				'/devices',
				`/devices/${TENANT_A}/${DEV_A1}`,
				'/alerts',
				`/alerts?tenant_id=${TENANT_A}&alert_id=${ALERT_ID}`,
				'/alerts?tab=routes',
				'/compliance',
				'/policies',
				'/policies?family=windows_update',
				'/updates',
				'/updates?tab=decisions',
				`/devices/${TENANT_A}/${DEV_A1}?tab=updates`,
				'/software',
				'/scripts',
				'/rules',
				`/rules?rule=${RULE_ID}`,
				'/jobs',
				`/jobs/${TENANT_A}/${JOB_ID}`,
				'/sites',
				'/operators',
				'/audit',
				'/account'
			];

			for (const route of routes) {
				await page.goto(route, { waitUntil: 'networkidle' });
				await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
				const metrics = await page.evaluate(() => {
					const vw = document.documentElement.clientWidth;
					const offenders = Array.from(document.querySelectorAll('*'))
						.filter((el) => el.getBoundingClientRect().right > vw + 1)
						.slice(0, 8)
						.map((el) => {
							const r = el.getBoundingClientRect();
							return `${el.tagName.toLowerCase()}${el.id ? '#' + el.id : ''}.${String(el.className || '').replace(/\s+/g, '.')}(right=${Math.round(r.right)},w=${Math.round(r.width)})`;
						});
					return {
						scrollWidth: document.documentElement.scrollWidth,
						clientWidth: vw,
						offenders
					};
				});
				expect(
					metrics.scrollWidth,
					`${route} at ${viewport.width}px (scrollWidth=${metrics.scrollWidth}, clientWidth=${metrics.clientWidth}, offenders=${metrics.offenders.join(', ')})`
				).toBeLessThanOrEqual(metrics.clientWidth);
			}

			expect(seen.errors).toEqual([]);
			expect(seen.foreign(baseURL)).toEqual([]);
		});
	}
});
