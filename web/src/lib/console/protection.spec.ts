import { describe, expect, it } from 'vitest';
import type {
	Exception,
	TenantExceptionItemStatus,
	TenantExceptionsStatus,
	TenantProtectionStatus
} from '#lib/api/types.ts';
import { ConsoleApiError } from './api.ts';
import {
	deduplicateExceptions,
	describeProtectionSigningError,
	exceptionKey,
	extractExceptionsFromCompiledPolicy,
	formatCanonicalSettingName,
	formatExceptionValue,
	formatProtectionSetting,
	hasProtectionAttention,
	mergeTenantExceptions,
	parseStatementDays,
	protectionListWarnings,
	resignTenantExceptions,
	shorterTenantExceptions,
	stableJson
} from './protection.ts';

const NOW = Date.UTC(2026, 11, 28, 12, 0, 0);
const DAY = 24 * 60 * 60 * 1000;

function makeList(overrides: Partial<TenantExceptionsStatus> = {}): TenantExceptionsStatus {
	return {
		signed_ms: NOW - 10 * DAY,
		expires_ms: NOW + 355 * DAY,
		key_id: 'aaaaaaaaaaaaaaaa',
		signer: 'Ada',
		signer_key_active: true,
		expired: false,
		expiring_soon: false,
		items: [],
		unneeded_count: 0,
		envelope: '{}',
		...overrides
	};
}

describe('protection floor formatting and keys (PF-10, PF-13, PF-15)', () => {
	it('produces deterministic canonical JSON regardless of object key order', () => {
		const a = { b: 2, a: { y: 'yes', x: 'no' } };
		const b = { a: { x: 'no', y: 'yes' }, b: 2 };
		expect(stableJson(a)).toBe(stableJson(b));
	});

	it('formats Defender, Windows Update, and unknown settings cleanly', () => {
		expect(formatProtectionSetting('defender', 'realtime_protection')).toContain('Defender');
		expect(formatProtectionSetting('windows_update', 'update_plan')).toContain('Update plan');
		expect(formatCanonicalSettingName('windows_update.held_updates')).toContain(
			'Held or declined updates'
		);
		expect(formatCanonicalSettingName('windows_update.own_ring_wait_days')).toContain(
			'Ring wait days'
		);
		expect(formatCanonicalSettingName('custom.setting')).toBe('custom · setting');
	});

	it('formats scalar, integer, and 9-field update_plan values as plain text', () => {
		expect(
			formatExceptionValue({
				family: 'defender',
				setting: 'realtime_protection',
				value: 'off'
			})
		).toBe('off');
		expect(
			formatExceptionValue({
				family: 'windows_update',
				setting: 'own_ring_wait_days',
				value: 21
			})
		).toBe('21');
		const formattedPlan = formatExceptionValue({
			family: 'windows_update',
			setting: 'update_plan',
			value: {
				away_sessions: 'wait',
				enforcement_mode: 'enforce',
				maintenance_windows: [{ day: 'sun', start: '02:00', duration_minutes: 120 }],
				notice_message: '<b>Reboot soon</b>',
				notice_minutes: 30,
				restart_policy: 'notify',
				snooze_limit: 3,
				snooze_minutes: 60,
				windows_automatic_updates: 'hold'
			}
		});
		expect(formattedPlan).toContain('mode=enforce');
		expect(formattedPlan).toContain('restart=notify');
		expect(formattedPlan).toContain('windows=1 window');
		expect(formattedPlan).toContain('message="<b>Reboot soon</b>"');
	});

	it('deduplicates exceptions by canonical value and optional until_ms', () => {
		const e1: Exception = {
			family: 'defender',
			setting: 'exclusion_paths',
			value: 'C:\\ClinicApp'
		};
		const e2: Exception = {
			family: 'defender',
			setting: 'exclusion_paths',
			value: 'C:\\ClinicApp'
		};
		const e3: Exception = {
			family: 'defender',
			setting: 'exclusion_paths',
			value: 'C:\\ClinicApp',
			until_ms: NOW + 10 * DAY
		};
		expect(exceptionKey(e1)).toBe(exceptionKey(e2));
		expect(exceptionKey(e1)).not.toBe(exceptionKey(e3));
		expect(deduplicateExceptions([e1, e2, e3])).toHaveLength(2);
	});
});

describe('tenant exceptions list merging and shortening (PF-13, PF-17)', () => {
	const neededItem: TenantExceptionItemStatus = {
		item: { family: 'defender', setting: 'exclusion_paths', value: 'C:\\Keep' },
		needed: true,
		expired: false
	};
	const unneededItem: TenantExceptionItemStatus = {
		item: { family: 'defender', setting: 'pua_protection', value: 'off' },
		needed: false,
		expired: false
	};
	const expiredItem: TenantExceptionItemStatus = {
		item: {
			family: 'defender',
			setting: 'exclusion_paths',
			value: 'C:\\OldTemp',
			until_ms: NOW - DAY
		},
		needed: false,
		expired: true
	};

	it('merges live existing items with newly required exceptions without duplicates', () => {
		const required: Exception[] = [
			{ family: 'defender', setting: 'exclusion_paths', value: 'C:\\Keep' },
			{ family: 'defender', setting: 'realtime_protection', value: 'off' }
		];
		const merged = mergeTenantExceptions([neededItem, unneededItem, expiredItem], required);
		expect(merged).toEqual([
			neededItem.item,
			unneededItem.item,
			{ family: 'defender', setting: 'realtime_protection', value: 'off' }
		]);
	});

	it('builds the shorter list keeping only needed, non-expired items (PF-17)', () => {
		expect(shorterTenantExceptions([neededItem, unneededItem, expiredItem])).toEqual([
			neededItem.item
		]);
	});

	it('builds the re-signed list dropping expired items while preserving live ones', () => {
		expect(resignTenantExceptions([neededItem, unneededItem, expiredItem])).toEqual([
			neededItem.item,
			unneededItem.item
		]);
	});
});

describe('protection list lifecycle warnings (MT-286, PF-13, PF-17, Q-155)', () => {
	it('returns no warnings for a healthy active list with all items needed', () => {
		const list = makeList({
			items: [
				{
					item: { family: 'defender', setting: 'pua_protection', value: 'off' },
					needed: true,
					expired: false
				}
			]
		});
		expect(protectionListWarnings(list, NOW)).toEqual([]);
		expect(protectionListWarnings(null, NOW)).toEqual([]);
	});

	it('warns critically when signer key is removed (PF-13 item 3)', () => {
		const warnings = protectionListWarnings(
			makeList({ signer: null, signer_key_active: false, key_id: 'deadbeef00112233' }),
			NOW
		);
		expect(warnings).toHaveLength(1);
		expect(warnings[0]?.kind).toBe('signer_removed');
		expect(warnings[0]?.tone).toBe('critical');
		expect(warnings[0]?.detail).toContain('deadbeef00112233');
		expect(warnings[0]?.action).toBe('resign');
	});

	it('warns critically when expired and warns within 30 days (PF-13 item 4, Q-155)', () => {
		const expired = protectionListWarnings(
			makeList({ expired: true, expiring_soon: false, expires_ms: NOW - 1_000 }),
			NOW
		);
		expect(expired.map((w) => w.kind)).toEqual(['expired']);
		expect(expired[0]?.tone).toBe('critical');

		const soon = protectionListWarnings(
			makeList({ expired: false, expiring_soon: true, expires_ms: NOW + 12 * DAY }),
			NOW
		);
		expect(soon.map((w) => w.kind)).toEqual(['expiring_soon']);
		expect(soon[0]?.tone).toBe('warn');
		expect(soon[0]?.title).toContain('12 days');
	});

	it('warns and offers shorter list when unneeded_count > 0 (PF-17)', () => {
		const warnings = protectionListWarnings(makeList({ unneeded_count: 2 }), NOW);
		expect(warnings).toHaveLength(1);
		expect(warnings[0]?.kind).toBe('unneeded_items');
		expect(warnings[0]?.action).toBe('shorten');
		expect(warnings[0]?.title).toContain('2 exceptions are');
	});

	it('reports attention when any warning or refusing/awaiting/raised device is present', () => {
		const base: TenantProtectionStatus = {
			signed_script_mode: true,
			active_device_count: 2,
			protection_enforced_count: 2,
			exceptions_list: makeList(),
			refusing_devices: [],
			refusing_device_count: 0,
			raised_devices: [],
			raised_device_count: 0,
			awaiting_signature_devices: [],
			awaiting_signature_device_count: 0
		};
		expect(hasProtectionAttention(base, NOW)).toBe(false);
		expect(hasProtectionAttention({ ...base, refusing_device_count: 1 }, NOW)).toBe(true);
		expect(hasProtectionAttention({ ...base, awaiting_signature_device_count: 1 }, NOW)).toBe(true);
		expect(hasProtectionAttention({ ...base, raised_device_count: 1 }, NOW)).toBe(true);
	});
});

describe('extractExceptionsFromCompiledPolicy (PF-14, MT-288)', () => {
	const compiledDoc = {
		format_version: 1,
		device_id: 'dev-1',
		families: {
			defender: {
				schema_version: '1.0',
				settings: {
					realtime_protection: { value: 'off' },
					asr_rules: {
						'56a863a9-875e-4185-98a7-b882c64b5ce5': { value: 'audit' }
					},
					exclusion_paths: {
						members: [{ value: 'C:\\AppA' }, { value: 'C:\\AppB' }]
					},
					asr_rule_exclusions: {
						'56a863a9-875e-4185-98a7-b882c64b5ce5': {
							members: [{ value: 'C:\\Tool.exe' }]
						}
					}
				}
			},
			windows_update: {
				schema_version: '1.0',
				settings: {
					away_sessions: { value: 'wait' },
					enforcement_mode: { value: 'enforce' },
					maintenance_windows: { value: [] },
					notice_message: { value: '' },
					notice_minutes: { value: 30 },
					restart_policy: { value: 'notify' },
					snooze_limit: { value: 3 },
					snooze_minutes: { value: 60 },
					windows_automatic_updates: { value: 'hold' },
					ring: { value: 'critical' },
					ring_approval: { critical: { value: 'manual' } },
					ring_wait_days: { critical: { value: 21 } },
					classifications: { security_updates: { value: 'exclude' } },
					update_decisions: {
						'kb:5031234': { value: { decision: 'hold' } },
						'kb:5039999': { value: { decision: 'approve' } }
					}
				}
			}
		}
	};

	it('extracts Defender scalars, ASR rules, list members, update_plan, ring settings, and held updates', () => {
		const res = extractExceptionsFromCompiledPolicy(compiledDoc, [
			'defender.realtime_protection',
			'defender.asr_rules.56a863a9-875e-4185-98a7-b882c64b5ce5',
			'defender.exclusion_paths',
			'defender.asr_rule_exclusions.56a863a9-875e-4185-98a7-b882c64b5ce5',
			'windows_update.update_plan',
			'windows_update.own_ring_approval',
			'windows_update.own_ring_wait_days',
			'windows_update.classifications.security_updates',
			'windows_update.held_updates',
			'defender.nonexistent_setting'
		]);

		expect(res.unextracted).toEqual(['defender.nonexistent_setting']);
		expect(res.exceptions).toEqual([
			{ family: 'defender', setting: 'realtime_protection', value: 'off' },
			{
				family: 'defender',
				setting: 'asr_rules.56a863a9-875e-4185-98a7-b882c64b5ce5',
				value: 'audit'
			},
			{ family: 'defender', setting: 'exclusion_paths', value: 'C:\\AppA' },
			{ family: 'defender', setting: 'exclusion_paths', value: 'C:\\AppB' },
			{
				family: 'defender',
				setting: 'asr_rule_exclusions.56a863a9-875e-4185-98a7-b882c64b5ce5',
				value: 'C:\\Tool.exe'
			},
			{
				family: 'windows_update',
				setting: 'update_plan',
				value: {
					away_sessions: 'wait',
					enforcement_mode: 'enforce',
					maintenance_windows: [],
					notice_message: '',
					notice_minutes: 30,
					restart_policy: 'notify',
					snooze_limit: 3,
					snooze_minutes: 60,
					windows_automatic_updates: 'hold'
				}
			},
			{ family: 'windows_update', setting: 'own_ring_approval', value: 'manual' },
			{ family: 'windows_update', setting: 'own_ring_wait_days', value: 21 },
			{ family: 'windows_update', setting: 'classifications.security_updates', value: 'exclude' },
			{ family: 'windows_update', setting: 'held_updates', value: 'kb:5031234' }
		]);
	});
});

describe('statement lifetime validation and error mapping (MT-288)', () => {
	it('validates statement lifetime 1..30 with default 7', () => {
		expect(parseStatementDays('')).toEqual({ ok: true, days: 7 });
		expect(parseStatementDays('14')).toEqual({ ok: true, days: 14 });
		expect(parseStatementDays(1)).toEqual({ ok: true, days: 1 });
		expect(parseStatementDays(30)).toEqual({ ok: true, days: 30 });
		expect(parseStatementDays('0').ok).toBe(false);
		expect(parseStatementDays('31').ok).toBe(false);
		expect(parseStatementDays('abc').ok).toBe(false);
	});

	it('maps protection signing API error codes to operator guidance', () => {
		expect(
			describeProtectionSigningError(new ConsoleApiError(409, 'signing_list_old', 'raw'))
		).toContain('newer protection exceptions list');
		expect(
			describeProtectionSigningError(new ConsoleApiError(409, 'signing_stale', 'raw'))
		).toContain('withdrawn');
		expect(
			describeProtectionSigningError(new ConsoleApiError(429, 'rate_limited', 'raw', 15))
		).toContain('15 s');
		expect(
			describeProtectionSigningError(new ConsoleApiError(500, 'something_else', 'Server detail'))
		).toBe('Server detail');
	});
});
