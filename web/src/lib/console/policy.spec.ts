import { describe, expect, it } from 'vitest';
import {
	ASR_RULES,
	compileErrorLabel,
	countDocumentOverrides,
	createEmptyDefenderDraft,
	documentToDraft,
	draftToDocument,
	flattenCompiledDefenderSettings,
	formatApiTarget,
	formatProvenance,
	parseCompiledDefenderDocument,
	policyRefusalLabel,
	SCALAR_SETTINGS,
	settingPathLabel,
	validateExclusionEntry,
	weakeningKindLabel,
	weakeningPassLabel
} from './policy.ts';
import { UPDATE_SETTINGS } from './update-policy.ts';

const DEVICE_ID = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd1';
const TENANT_ID = '11111111-1111-4111-8111-111111111111';
const SITE_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1';
const TAG_ID = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1';
const POLICY_ID = 'cccccccc-cccc-4ccc-8ccc-ccccccccccc1';

const RULE_1_GUID = ASR_RULES[0]?.guid ?? '';
const RULE_2_GUID = ASR_RULES[1]?.guid ?? '';
const RULE_4_GUID = ASR_RULES[3]?.guid ?? '';

function buildCompiledFixture(): Record<string, unknown> {
	const builtin = { level: 'builtin', policy_version: 1 };
	const tenantSource = {
		level: 'tenant',
		target: TENANT_ID,
		policy_id: POLICY_ID,
		policy_version: 2
	};
	const siteSource = {
		level: 'site',
		target: SITE_ID,
		policy_id: POLICY_ID,
		policy_version: 1
	};
	const tagSource = {
		level: 'tag',
		target: TAG_ID,
		tag_priority: 20,
		policy_id: POLICY_ID,
		policy_version: 3
	};

	const asrRules: Record<string, unknown> = {};
	for (const rule of ASR_RULES) {
		asrRules[rule.guid] = {
			value: rule.builtinMode,
			source: builtin
		};
	}
	asrRules[RULE_4_GUID] = {
		value: 'block',
		source: tenantSource,
		lock: { value: 'block', source: tenantSource },
		refused: [{ value: 'audit', source: tagSource }]
	};

	return {
		format_version: 1,
		device_id: DEVICE_ID,
		sources: [
			{ family: 'defender', ...builtin },
			{ family: 'defender', ...tenantSource },
			{ family: 'defender', ...siteSource },
			{ family: 'defender', ...tagSource }
		],
		families: {
			defender: {
				schema_version: '1.0',
				settings: {
					realtime_protection: { value: 'on', source: builtin },
					behavior_monitoring: { value: 'on', source: builtin },
					ioav_protection: { value: 'on', source: builtin },
					script_scanning: { value: 'on', source: builtin },
					network_protection: {
						value: 'block',
						source: tenantSource,
						lock: { value: 'block', source: tenantSource },
						refused: [{ value: 'audit', source: siteSource }]
					},
					pua_protection: { value: 'audit', source: builtin },
					cloud_protection: { value: 'on', source: builtin },
					block_at_first_sight: { value: 'on', source: builtin },
					sample_submission: { value: 'safe', source: builtin },
					cloud_block_level: { value: 'high', source: builtin },
					cloud_extended_timeout_s: { value: 50, source: builtin },
					asr_rules: asrRules,
					asr_exclusions: { members: [] },
					asr_rule_exclusions: {},
					exclusion_paths: {
						members: [{ value: 'C:\\ProgramData\\App', sources: [siteSource] }],
						lock: tenantSource,
						refused: [{ value: 'C:\\Temp\\Blocked', source: tagSource }]
					},
					exclusion_extensions: { members: [] },
					exclusion_processes: { members: [] },
					exclusion_ip_addresses: { members: [] },
					remove_unlisted_exclusions: { value: 'off', source: builtin },
					server_primary_antivirus: { value: 'undeclared', source: builtin },
					enforcement_mode: { value: 'enforce', source: builtin },
					expect_tamper_protection: { value: 'on', source: builtin },
					signature_max_age_hours: { value: 48, source: builtin },
					drift_interval_minutes: { value: 20, source: tagSource }
				}
			}
		}
	};
}

describe('Defender policy catalog and DF-30 / PR-170 validation', () => {
	it('contains all 17 scalar settings and 19 ASR rules with DF-23 warn flags', () => {
		expect(SCALAR_SETTINGS).toHaveLength(17);
		expect(ASR_RULES).toHaveLength(19);
		// Rules 2 (LSASS) and 11 (Office code injection) forbid warn mode (DF-23).
		expect(ASR_RULES.find((r) => r.number === 2)?.supportsWarn).toBe(false);
		expect(ASR_RULES.find((r) => r.number === 11)?.supportsWarn).toBe(false);
		expect(ASR_RULES.filter((r) => !r.supportsWarn)).toHaveLength(2);
	});

	it('validates path, extension, process, and IP/CIDR exclusions per DF-30', () => {
		expect(validateExclusionEntry('path', 'C:\\ProgramData\\Vendor\\App')).toBeNull();
		expect(validateExclusionEntry('path', '%ProgramFiles%\\Vendor\\App')).toBeNull();
		expect(validateExclusionEntry('path', 'C:\\')).not.toBeNull();
		expect(validateExclusionEntry('path', '*:\\Tools')).not.toBeNull();
		expect(validateExclusionEntry('path', '%USERPROFILE%\\Downloads')).not.toBeNull();
		expect(validateExclusionEntry('path', '"C:\\Quoted"')).not.toBeNull();
		expect(validateExclusionEntry('path', ' C:\\LeadingSpace')).not.toBeNull();

		expect(validateExclusionEntry('extension', '.bak')).toBeNull();
		expect(validateExclusionEntry('extension', 'tmp')).toBeNull();
		expect(validateExclusionEntry('extension', '*.bak')).not.toBeNull();
		expect(validateExclusionEntry('extension', '...')).not.toBeNull();

		expect(validateExclusionEntry('ip', '192.0.2.10')).toBeNull();
		expect(validateExclusionEntry('ip', '198.51.100.0/24')).toBeNull();
		expect(validateExclusionEntry('ip', '2001:db8::/32')).toBeNull();
		expect(validateExclusionEntry('ip', '198.51.100.1/24')).not.toBeNull();
		expect(validateExclusionEntry('ip', '2001:db8::1/32')).not.toBeNull();
		expect(validateExclusionEntry('ip', '192.0.2.0/0')).not.toBeNull();
		expect(validateExclusionEntry('ip', 'not-an-ip')).not.toBeNull();
	});

	it('round-trips source policy documents including locks, lock-only empty sets (MT-85), and integers', () => {
		const draft = createEmptyDefenderDraft();
		draft.scalars.network_protection = { value: 'block', locked: true };
		draft.scalars.enforcement_mode = { value: 'observe', locked: false };
		draft.scalars.drift_interval_minutes = { value: 20, locked: true };
		draft.asrRules[RULE_4_GUID] = { value: 'block', locked: true };
		draft.sets.exclusion_paths = {
			text: 'C:\\Zeta\\App\nC:\\Alpha\\App\n',
			locked: false
		};
		// MT-85: lock-only empty set forbids narrower levels from adding exclusions.
		draft.sets.exclusion_processes = { text: '', locked: true };

		const built = draftToDocument(draft);
		expect(built.ok).toBe(true);
		if (!built.ok) return;

		expect(built.document).toEqual({
			network_protection: { value: 'block', locked: true },
			enforcement_mode: { value: 'observe' },
			drift_interval_minutes: { value: 20, locked: true },
			asr_rules: {
				[RULE_4_GUID]: { value: 'block', locked: true }
			},
			exclusion_paths: {
				values: ['C:\\Alpha\\App', 'C:\\Zeta\\App']
			},
			exclusion_processes: {
				locked: true
			}
		});
		expect(countDocumentOverrides(built.document)).toBe(6);

		const restored = documentToDraft(built.document);
		expect(restored.scalars.network_protection).toEqual({ value: 'block', locked: true });
		expect(restored.scalars.drift_interval_minutes).toEqual({ value: '20', locked: true });
		expect(restored.sets.exclusion_processes).toEqual({ text: '', locked: true });
		expect(restored.sets.exclusion_paths.text).toBe('C:\\Alpha\\App\nC:\\Zeta\\App');
	});

	it('rejects out-of-range integers, DF-23 warn on rule 2, and duplicate exclusions', () => {
		const draft = createEmptyDefenderDraft();
		draft.scalars.drift_interval_minutes = { value: '5', locked: false };
		draft.asrRules[RULE_2_GUID] = { value: 'warn', locked: false };
		draft.sets.exclusion_extensions = { text: '.bak\n.bak', locked: false };

		const built = draftToDocument(draft);
		expect(built.ok).toBe(false);
		if (built.ok) return;
		expect(built.errors.drift_interval_minutes).toContain('15 and 60');
		expect(built.errors[`asr_rules.${RULE_2_GUID}`]).toContain('DF-23');
		expect(built.errors.exclusion_extensions).toContain('Duplicate');
	});
});

describe('Compiled Defender document parsing and provenance formatting', () => {
	it('parses compiled effective policy with provenance, locks, and refused overrides (MT-56, MT-58)', () => {
		const parsed = parseCompiledDefenderDocument(buildCompiledFixture());
		expect(parsed).not.toBeNull();
		if (!parsed) return;

		expect(parsed.formatVersion).toBe(1);
		expect(parsed.deviceId).toBe(DEVICE_ID);
		expect(parsed.schemaVersion).toBe('1.0');
		expect(parsed.sources).toHaveLength(4);

		const rows = flattenCompiledDefenderSettings(parsed);
		// 17 scalars + 19 ASR rules + 5 exclusion sets = 41 rows
		expect(rows).toHaveLength(41);

		const netRow = rows.find((r) => r.settingKey === 'network_protection');
		expect(netRow?.valueText).toBe('Block');
		expect(netRow?.source?.level).toBe('tenant');
		expect(netRow?.lockText).toBe('Block');
		expect(netRow?.refused).toHaveLength(1);
		expect(netRow?.refused[0]?.source.level).toBe('site');

		const exclRow = rows.find((r) => r.settingKey === 'exclusion_paths');
		expect(exclRow?.setMembers).toHaveLength(1);
		expect(exclRow?.lockSource?.level).toBe('tenant');
		expect(exclRow?.refused).toHaveLength(1);
		expect(exclRow?.refused[0]?.valueText).toBe('C:\\Temp\\Blocked');
	});

	it('formats provenance, targets, setting paths, weakening kinds, and refusal reasons', () => {
		const resolvers = {
			tenantName: 'Harbour Clinic',
			policyNames: new Map([[POLICY_ID, 'Hardened Baseline']]),
			siteNames: new Map([[SITE_ID, 'Harbour North']]),
			tagNames: new Map([[TAG_ID, 'Workstations']]),
			deviceNames: new Map([[DEVICE_ID, 'HARBOUR-DESK-01']])
		};

		expect(formatProvenance({ level: 'builtin', policy_version: 1 }, resolvers)).toBe(
			'Built-in floor (v1)'
		);
		expect(
			formatProvenance(
				{ level: 'tag', target: TAG_ID, tag_priority: 20, policy_id: POLICY_ID, policy_version: 3 },
				resolvers
			)
		).toBe('Tag: Workstations (priority 20) · Hardened Baseline v3');

		expect(formatApiTarget({ level: 'ring', ring: 'canary' }, resolvers)).toBe('Ring: Canary');
		expect(formatApiTarget({ level: 'device', device_id: DEVICE_ID }, resolvers)).toBe(
			'Device: HARBOUR-DESK-01'
		);

		expect(settingPathLabel('network_protection')).toBe('Network protection');
		expect(settingPathLabel(`asr_rules.${RULE_1_GUID}`)).toContain('ASR #1');
		expect(weakeningKindLabel('builtin_floor_to_explicit')).toContain('DF-61');
		expect(weakeningPassLabel('locks_ignored')).toContain('MT-63');
		expect(compileErrorLabel('set_limit_exceeded')).toContain('64-entry');
		expect(policyRefusalLabel('hash_mismatch')).toContain('Hash mismatch');
	});

	it('states WU-73 non-session caveats and the two remaining gaps beside restart_policy', () => {
		const spec = UPDATE_SETTINGS.find((s) => s.path === 'restart_policy');
		expect(spec).toBeDefined();
		const text = spec?.description ?? '';
		expect(text).toMatch(/files open over the network/i);
		expect(text).toMatch(/SSH/i);
		expect(text).toMatch(/PowerShell remoting/i);
		expect(text).toMatch(/without a user session/i);
		expect(text).toMatch(/window_only/);
		expect(text).toMatch(/earlier accepted restart/i);
		expect(text).toMatch(/between the final check and the shutdown call/i);
	});
});
