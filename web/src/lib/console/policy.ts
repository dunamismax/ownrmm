import type {
	ApiPolicyTarget,
	DeviceRing,
	PolicyCompileErrorKind,
	PolicyRefusal,
	PolicyWeakeningKind,
	PolicyWeakeningPass
} from '#lib/api/types.ts';
import {
	parseBoundedIntegerInput,
	ringLabel,
	shortId,
	type BadgeTone,
	type NumericInputValue
} from './format.ts';

/**
 * Pure Defender policy schema metadata, draft-to-document conversion (`PR-170`), client-side
 * validation (`DF-23`, `DF-30`), compiled document parsing (`PR-168`, `PR-169`, `PR-171`), and
 * provenance formatting (`MT-50` to `MT-63`, `MT-85`, `MT-96`, `DF-61`).
 */

export const DEFENDER_FAMILY = 'defender';
export const MAX_EXCLUSION_ENTRY_BYTES = 512;
export const MAX_EFFECTIVE_EXCLUSIONS = 64;
export const MAX_TAGS_PER_DEVICE = 64;

export const CLOUD_EXTENDED_TIMEOUT_MIN_S = 0;
export const CLOUD_EXTENDED_TIMEOUT_MAX_S = 50;
export const CLOUD_EXTENDED_TIMEOUT_BUILTIN_S = 50;

export const SIGNATURE_MAX_AGE_MIN_HOURS = 12;
export const SIGNATURE_MAX_AGE_MAX_HOURS = 168;
export const SIGNATURE_MAX_AGE_BUILTIN_HOURS = 48;

export const DRIFT_INTERVAL_MIN_MINUTES = 15;
export const DRIFT_INTERVAL_MAX_MINUTES = 60;
export const DRIFT_INTERVAL_BUILTIN_MINUTES = 30;

export type PolicyLevel = 'builtin' | 'global' | 'tenant' | 'site' | 'ring' | 'tag' | 'device';

export type ToggleValue = 'off' | 'on';
export type ProtectionModeValue = 'off' | 'audit' | 'block';
export type SampleSubmissionValue = 'never' | 'prompt' | 'safe' | 'all';
export type CloudBlockLevelValue = 'default' | 'high' | 'high_plus' | 'zero_tolerance';
export type AsrRuleModeValue = 'off' | 'unmanaged' | 'audit' | 'warn' | 'block';
export type ServerPrimaryAntivirusValue = 'undeclared' | 'defender' | 'third_party';
export type EnforcementModeValue = 'enforce' | 'observe';

export type ScalarSettingKey =
	| 'realtime_protection'
	| 'behavior_monitoring'
	| 'ioav_protection'
	| 'script_scanning'
	| 'network_protection'
	| 'pua_protection'
	| 'cloud_protection'
	| 'block_at_first_sight'
	| 'sample_submission'
	| 'cloud_block_level'
	| 'cloud_extended_timeout_s'
	| 'remove_unlisted_exclusions'
	| 'server_primary_antivirus'
	| 'enforcement_mode'
	| 'expect_tamper_protection'
	| 'signature_max_age_hours'
	| 'drift_interval_minutes';

export type ExclusionSetKey =
	| 'exclusion_paths'
	| 'exclusion_extensions'
	| 'exclusion_processes'
	| 'exclusion_ip_addresses'
	| 'asr_exclusions';

export type ExclusionKind = 'path' | 'extension' | 'process' | 'ip' | 'asr_path';

export type ScalarSettingOption = {
	value: string;
	label: string;
};

export type ScalarSettingSpec = {
	key: ScalarSettingKey;
	label: string;
	section: 'core' | 'cloud' | 'operations';
	kind: 'enum' | 'integer';
	mergeKind: 'graded' | 'choice';
	builtinValue: string | number;
	description: string;
	options?: ReadonlyArray<ScalarSettingOption>;
	min?: number;
	max?: number;
	unit?: string;
	higherIsStronger?: boolean;
};

export type ExclusionSetSpec = {
	key: ExclusionSetKey;
	kind: ExclusionKind;
	label: string;
	description: string;
	placeholder: string;
	warning?: string;
};

export type AsrRuleSpec = {
	number: number;
	guid: string;
	name: string;
	builtinMode: AsrRuleModeValue;
	supportsWarn: boolean;
	requiresCloud: boolean;
	honoursAvExclusions: boolean;
};

const TOGGLE_OPTIONS: ReadonlyArray<ScalarSettingOption> = [
	{ value: 'off', label: 'Off' },
	{ value: 'on', label: 'On' }
];

const PROTECTION_MODE_OPTIONS: ReadonlyArray<ScalarSettingOption> = [
	{ value: 'off', label: 'Off' },
	{ value: 'audit', label: 'Audit' },
	{ value: 'block', label: 'Block' }
];

const SAMPLE_SUBMISSION_OPTIONS: ReadonlyArray<ScalarSettingOption> = [
	{ value: 'never', label: 'Never send' },
	{ value: 'prompt', label: 'Always prompt' },
	{ value: 'safe', label: 'Send safe samples automatically' },
	{ value: 'all', label: 'Send all samples automatically' }
];

const CLOUD_BLOCK_LEVEL_OPTIONS: ReadonlyArray<ScalarSettingOption> = [
	{ value: 'default', label: 'Default' },
	{ value: 'high', label: 'High' },
	{ value: 'high_plus', label: 'High+' },
	{ value: 'zero_tolerance', label: 'Zero tolerance' }
];

const SERVER_PRIMARY_AV_OPTIONS: ReadonlyArray<ScalarSettingOption> = [
	{ value: 'undeclared', label: 'Undeclared (leave Windows Server untouched)' },
	{ value: 'defender', label: 'Microsoft Defender is primary' },
	{ value: 'third_party', label: 'Third-party antivirus is primary' }
];

const ENFORCEMENT_MODE_OPTIONS: ReadonlyArray<ScalarSettingOption> = [
	{ value: 'enforce', label: 'Enforce (repair drift)' },
	{ value: 'observe', label: 'Observe only (no Defender writes, DF-64)' }
];

export const ASR_MODE_OPTIONS_ALL: ReadonlyArray<ScalarSettingOption> = [
	{ value: 'off', label: 'Off' },
	{ value: 'unmanaged', label: 'Unmanaged (leave as found)' },
	{ value: 'audit', label: 'Audit' },
	{ value: 'warn', label: 'Warn' },
	{ value: 'block', label: 'Block' }
];

export const ASR_MODE_OPTIONS_NO_WARN: ReadonlyArray<ScalarSettingOption> =
	ASR_MODE_OPTIONS_ALL.filter((option) => option.value !== 'warn');

export const SCALAR_SETTINGS: ReadonlyArray<ScalarSettingSpec> = [
	{
		key: 'realtime_protection',
		label: 'Real-time protection',
		section: 'core',
		kind: 'enum',
		mergeKind: 'graded',
		builtinValue: 'on',
		description: 'Scans files and processes as they run (DisableRealtimeMonitoring).',
		options: TOGGLE_OPTIONS
	},
	{
		key: 'behavior_monitoring',
		label: 'Behaviour monitoring',
		section: 'core',
		kind: 'enum',
		mergeKind: 'graded',
		builtinValue: 'on',
		description: 'Watches running processes for suspicious behaviour (DisableBehaviorMonitoring).',
		options: TOGGLE_OPTIONS
	},
	{
		key: 'ioav_protection',
		label: 'Downloaded files & attachments (IOAV)',
		section: 'core',
		kind: 'enum',
		mergeKind: 'graded',
		builtinValue: 'on',
		description: 'Scans downloaded files and attachments on arrival (DisableIOAVProtection).',
		options: TOGGLE_OPTIONS
	},
	{
		key: 'script_scanning',
		label: 'Script scanning',
		section: 'core',
		kind: 'enum',
		mergeKind: 'graded',
		builtinValue: 'on',
		description: 'Scans PowerShell, VBScript, and other scripts during execution.',
		options: TOGGLE_OPTIONS
	},
	{
		key: 'network_protection',
		label: 'Network protection',
		section: 'core',
		kind: 'enum',
		mergeKind: 'graded',
		builtinValue: 'audit',
		description:
			'Blocks or audits outbound connections to malicious domains and IPs. Built-in starts in audit (Q-30).',
		options: PROTECTION_MODE_OPTIONS
	},
	{
		key: 'pua_protection',
		label: 'PUA protection',
		section: 'core',
		kind: 'enum',
		mergeKind: 'graded',
		builtinValue: 'audit',
		description:
			'Detects potentially unwanted applications. Built-in starts in audit so remote tools can be audited first (Q-30).',
		options: PROTECTION_MODE_OPTIONS
	},
	{
		key: 'enforcement_mode',
		label: 'Enforcement mode',
		section: 'core',
		kind: 'enum',
		mergeKind: 'choice',
		builtinValue: 'enforce',
		description:
			'Observe-only mode reports compliance without writing any Defender settings (DF-64). Changing this choice in either direction requires step-up (MT-96).',
		options: ENFORCEMENT_MODE_OPTIONS
	},
	{
		key: 'server_primary_antivirus',
		label: 'Windows Server primary antivirus',
		section: 'core',
		kind: 'enum',
		mergeKind: 'choice',
		builtinValue: 'undeclared',
		description:
			'Windows Server is left untouched until primary AV ownership is declared (DF-60, Q-31). Changing this choice requires step-up (MT-96).',
		options: SERVER_PRIMARY_AV_OPTIONS
	},
	{
		key: 'cloud_protection',
		label: 'Cloud-delivered protection',
		section: 'cloud',
		kind: 'enum',
		mergeKind: 'graded',
		builtinValue: 'on',
		description: 'Enables Microsoft cloud protection (MAPSReporting Advanced).',
		options: TOGGLE_OPTIONS
	},
	{
		key: 'block_at_first_sight',
		label: 'Block at first sight',
		section: 'cloud',
		kind: 'enum',
		mergeKind: 'graded',
		builtinValue: 'on',
		description:
			'Holds suspicious new files briefly for a cloud verdict (DisableBlockAtFirstSeen).',
		options: TOGGLE_OPTIONS
	},
	{
		key: 'sample_submission',
		label: 'Sample submission',
		section: 'cloud',
		kind: 'enum',
		mergeKind: 'graded',
		builtinValue: 'safe',
		description: 'Controls automatic submission of suspicious samples (SubmitSamplesConsent).',
		options: SAMPLE_SUBMISSION_OPTIONS
	},
	{
		key: 'cloud_block_level',
		label: 'Cloud block level',
		section: 'cloud',
		kind: 'enum',
		mergeKind: 'graded',
		builtinValue: 'high',
		description: 'Aggressiveness of cloud-delivered blocking (CloudBlockLevel).',
		options: CLOUD_BLOCK_LEVEL_OPTIONS
	},
	{
		key: 'cloud_extended_timeout_s',
		label: 'Cloud extended timeout (seconds)',
		section: 'cloud',
		kind: 'integer',
		mergeKind: 'graded',
		builtinValue: CLOUD_EXTENDED_TIMEOUT_BUILTIN_S,
		description:
			'Additional seconds Defender waits for a cloud verdict (0 to 50; higher is stronger).',
		min: CLOUD_EXTENDED_TIMEOUT_MIN_S,
		max: CLOUD_EXTENDED_TIMEOUT_MAX_S,
		unit: 's',
		higherIsStronger: true
	},
	{
		key: 'expect_tamper_protection',
		label: 'Expect Tamper Protection',
		section: 'operations',
		kind: 'enum',
		mergeKind: 'graded',
		builtinValue: 'on',
		description:
			'Audits Tamper Protection state and alerts when disabled on eligible Windows clients (DF-43).',
		options: TOGGLE_OPTIONS
	},
	{
		key: 'remove_unlisted_exclusions',
		label: 'Remove unlisted exclusions',
		section: 'operations',
		kind: 'enum',
		mergeKind: 'graded',
		builtinValue: 'off',
		description:
			'When on, the agent actively removes local exclusions not listed in policy (DF-34). Always alerts on unlisted entries.',
		options: TOGGLE_OPTIONS
	},
	{
		key: 'signature_max_age_hours',
		label: 'Signature max age (hours)',
		section: 'operations',
		kind: 'integer',
		mergeKind: 'graded',
		builtinValue: SIGNATURE_MAX_AGE_BUILTIN_HOURS,
		description:
			'Alert threshold for stale Defender signatures (12 to 168 hours; lower is stronger, DF-14).',
		min: SIGNATURE_MAX_AGE_MIN_HOURS,
		max: SIGNATURE_MAX_AGE_MAX_HOURS,
		unit: 'h',
		higherIsStronger: false
	},
	{
		key: 'drift_interval_minutes',
		label: 'Offline drift check interval (minutes)',
		section: 'operations',
		kind: 'integer',
		mergeKind: 'graded',
		builtinValue: DRIFT_INTERVAL_BUILTIN_MINUTES,
		description:
			'How often the agent re-checks and repairs Defender drift locally (15 to 60 minutes; lower is stronger, DF-50).',
		min: DRIFT_INTERVAL_MIN_MINUTES,
		max: DRIFT_INTERVAL_MAX_MINUTES,
		unit: 'min',
		higherIsStronger: false
	}
];

export const SCALAR_SETTING_MAP: ReadonlyMap<ScalarSettingKey, ScalarSettingSpec> = new Map(
	SCALAR_SETTINGS.map((spec) => [spec.key, spec])
);

export const EXCLUSION_SETS: ReadonlyArray<ExclusionSetSpec> = [
	{
		key: 'exclusion_paths',
		kind: 'path',
		label: 'Path exclusions',
		description:
			'Files or folders excluded from Defender scanning (ExclusionPath). One entry per line; max 64 effective entries across all cascade levels.',
		placeholder: 'C:\\ProgramData\\Contoso\\Cache'
	},
	{
		key: 'exclusion_extensions',
		kind: 'extension',
		label: 'Extension exclusions',
		description:
			'File extensions excluded from scanning (ExclusionExtension). No wildcards or slashes.',
		placeholder: '.bak'
	},
	{
		key: 'exclusion_processes',
		kind: 'process',
		label: 'Process exclusions',
		description: 'Processes whose opened files are excluded from scanning (ExclusionProcess).',
		placeholder: 'C:\\Program Files\\Contoso\\backup-agent.exe',
		warning:
			'Every Attack Surface Reduction rule honours Defender process exclusions (DF-28). Adding a process exclusion weakens all 19 ASR rules at once.'
	},
	{
		key: 'exclusion_ip_addresses',
		kind: 'ip',
		label: 'IP address exclusions',
		description:
			'IPv4, IPv6, or canonical CIDR blocks excluded from network inspection (ExclusionIpAddress).',
		placeholder: '192.0.2.10 or 198.51.100.0/24'
	},
	{
		key: 'asr_exclusions',
		kind: 'asr_path',
		label: 'Global ASR exclusions',
		description:
			'Paths honoured by every Attack Surface Reduction rule (AttackSurfaceReductionOnlyExclusions, DF-28).',
		placeholder: 'C:\\Tools\\ApprovedAutomation\\runner.exe'
	}
];

export const EXCLUSION_SET_MAP: ReadonlyMap<ExclusionSetKey, ExclusionSetSpec> = new Map(
	EXCLUSION_SETS.map((spec) => [spec.key, spec])
);

/** All 19 Microsoft Defender Attack Surface Reduction rules (`defender-baseline.md` §5, `policy.rs`). */
export const ASR_RULES: ReadonlyArray<AsrRuleSpec> = [
	{
		number: 1,
		guid: '56a863a9-875e-4185-98a7-b882c64b5ce5',
		name: 'Block abuse of exploited vulnerable signed drivers (Device)',
		builtinMode: 'block',
		supportsWarn: true,
		requiresCloud: false,
		honoursAvExclusions: true
	},
	{
		number: 2,
		guid: '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2',
		name: 'Block credential stealing from the Windows local security authority subsystem',
		builtinMode: 'block',
		supportsWarn: false,
		requiresCloud: false,
		honoursAvExclusions: false
	},
	{
		number: 3,
		guid: 'e6db77e5-3df2-4cf1-b95a-636979351e5b',
		name: 'Block persistence through WMI event subscription',
		builtinMode: 'block',
		supportsWarn: true,
		requiresCloud: false,
		honoursAvExclusions: false
	},
	{
		number: 4,
		guid: '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c',
		name: 'Block Adobe Reader from creating child processes',
		builtinMode: 'audit',
		supportsWarn: true,
		requiresCloud: false,
		honoursAvExclusions: false
	},
	{
		number: 5,
		guid: 'd4f940ab-401b-4efc-aadc-ad5f3c50688a',
		name: 'Block all Office applications from creating child processes',
		builtinMode: 'audit',
		supportsWarn: true,
		requiresCloud: false,
		honoursAvExclusions: true
	},
	{
		number: 6,
		guid: 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550',
		name: 'Block executable content from email client and webmail',
		builtinMode: 'audit',
		supportsWarn: true,
		requiresCloud: false,
		honoursAvExclusions: true
	},
	{
		number: 7,
		guid: '01443614-cd74-433a-b99e-2ecdc07bfc25',
		name: 'Block executable files from running unless they meet a prevalence, age, or trusted list criterion',
		builtinMode: 'audit',
		supportsWarn: true,
		requiresCloud: true,
		honoursAvExclusions: true
	},
	{
		number: 8,
		guid: '5beb7efe-fd9a-4556-801d-275e5ffc04cc',
		name: 'Block execution of potentially obfuscated scripts',
		builtinMode: 'audit',
		supportsWarn: true,
		requiresCloud: true,
		honoursAvExclusions: true
	},
	{
		number: 9,
		guid: 'd3e037e1-3eb8-44c8-a917-57927947596d',
		name: 'Block JavaScript or VBScript from launching downloaded executable content',
		builtinMode: 'audit',
		supportsWarn: true,
		requiresCloud: false,
		honoursAvExclusions: true
	},
	{
		number: 10,
		guid: '3b576869-a4ec-4529-8536-b80a7769e899',
		name: 'Block Office applications from creating executable content',
		builtinMode: 'audit',
		supportsWarn: true,
		requiresCloud: false,
		honoursAvExclusions: false
	},
	{
		number: 11,
		guid: '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84',
		name: 'Block Office applications from injecting code into other processes',
		builtinMode: 'audit',
		supportsWarn: false,
		requiresCloud: false,
		honoursAvExclusions: false
	},
	{
		number: 12,
		guid: '26190899-1602-49e8-8b27-eb1d0a1ce869',
		name: 'Block Office communication application from creating child processes',
		builtinMode: 'audit',
		supportsWarn: true,
		requiresCloud: false,
		honoursAvExclusions: false
	},
	{
		number: 13,
		guid: 'd1e49aac-8f56-4280-b9ba-993a6d77406c',
		name: 'Block process creations originating from PSExec and WMI commands',
		builtinMode: 'audit',
		supportsWarn: true,
		requiresCloud: false,
		honoursAvExclusions: false
	},
	{
		number: 14,
		guid: '33ddedf1-c6e0-47cb-833e-de6133960387',
		name: 'Block rebooting machine in Safe Mode',
		builtinMode: 'audit',
		supportsWarn: true,
		requiresCloud: false,
		honoursAvExclusions: true
	},
	{
		number: 15,
		guid: 'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4',
		name: 'Block untrusted and unsigned processes that run from USB',
		builtinMode: 'audit',
		supportsWarn: true,
		requiresCloud: false,
		honoursAvExclusions: true
	},
	{
		number: 16,
		guid: 'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb',
		name: 'Block use of copied or impersonated system tools',
		builtinMode: 'audit',
		supportsWarn: true,
		requiresCloud: false,
		honoursAvExclusions: true
	},
	{
		number: 17,
		guid: 'a8f5898e-1dc8-49a9-9878-85004b8a61e6',
		name: 'Block Webshell creation for Servers',
		builtinMode: 'unmanaged',
		supportsWarn: true,
		requiresCloud: false,
		honoursAvExclusions: true
	},
	{
		number: 18,
		guid: '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b',
		name: 'Block Win32 API calls from Office macros',
		builtinMode: 'audit',
		supportsWarn: true,
		requiresCloud: false,
		honoursAvExclusions: true
	},
	{
		number: 19,
		guid: 'c1db55ab-c21a-4637-bb3f-a12568109d35',
		name: 'Use advanced protection against ransomware',
		builtinMode: 'audit',
		supportsWarn: true,
		requiresCloud: true,
		honoursAvExclusions: true
	}
];

export const ASR_RULE_BY_GUID: ReadonlyMap<string, AsrRuleSpec> = new Map(
	ASR_RULES.map((rule) => [rule.guid, rule])
);

const USER_ENV_VARS: ReadonlyArray<string> = [
	'%userprofile%',
	'%appdata%',
	'%localappdata%',
	'%temp%',
	'%tmp%',
	'%homedrive%',
	'%homepath%',
	'%username%',
	'%userdomain%',
	'%userdomain_roamingprofile%',
	'%onedrive%',
	'%onedrivecommercial%',
	'%onedriveconsumer%'
];

const utf8Encoder = new TextEncoder();

function hasControlChar(text: string): boolean {
	for (let i = 0; i < text.length; i += 1) {
		const code = text.charCodeAt(i);
		if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) {
			return true;
		}
	}
	return false;
}

function parsePlainUnsignedInt(text: string, maxLen: number): number | null {
	if (text === '' || text.length > maxLen) return null;
	if (!/^\d+$/.test(text)) return null;
	if (text !== '0' && text.startsWith('0')) return null;
	return Number(text);
}

function parseIpv4Bits(text: string): number | null {
	const parts = text.split('.');
	if (parts.length !== 4) return null;
	let bits = 0;
	for (const part of parts) {
		const octet = parsePlainUnsignedInt(part, 3);
		if (octet === null || octet > 255) return null;
		bits = (bits << 8) | octet;
	}
	return bits >>> 0;
}

function parseIpv6Bits(text: string): bigint | null {
	if (text === '' || text.includes('%')) return null;
	const doubleColonParts = text.split('::');
	if (doubleColonParts.length > 2) return null;

	const parseSide = (side: string): number[] | null => {
		if (side === '') return [];
		const parts = side.split(':');
		const groups: number[] = [];
		for (let i = 0; i < parts.length; i += 1) {
			const part = parts[i] ?? '';
			if (part.includes('.')) {
				if (i !== parts.length - 1) return null;
				const v4 = parseIpv4Bits(part);
				if (v4 === null) return null;
				groups.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
			} else {
				if (part.length === 0 || part.length > 4 || !/^[0-9a-fA-F]+$/.test(part)) return null;
				groups.push(Number.parseInt(part, 16));
			}
		}
		return groups;
	};

	const left = parseSide(doubleColonParts[0] ?? '');
	if (left === null) return null;
	let groups: number[];
	if (doubleColonParts.length === 2) {
		const right = parseSide(doubleColonParts[1] ?? '');
		if (right === null) return null;
		const missing = 8 - (left.length + right.length);
		if (missing < 1) return null;
		groups = [...left, ...new Array<number>(missing).fill(0), ...right];
	} else {
		if (left.length !== 8) return null;
		groups = left;
	}

	let bits = 0n;
	for (const group of groups) {
		bits = (bits << 16n) | BigInt(group);
	}
	return bits;
}

/** Validates one exclusion entry against `DF-30` and `PR-170`, returning an error message or `null`. */
export function validateExclusionEntry(kind: ExclusionKind, entry: string): string | null {
	if (entry === '') {
		return 'Exclusion entries cannot be empty.';
	}
	const byteLength = utf8Encoder.encode(entry).byteLength;
	if (byteLength > MAX_EXCLUSION_ENTRY_BYTES) {
		return `Entry exceeds ${MAX_EXCLUSION_ENTRY_BYTES} UTF-8 bytes (${byteLength} bytes).`;
	}
	if (entry.trim() !== entry) {
		return 'Entries cannot have leading or trailing whitespace.';
	}
	if (hasControlChar(entry) || entry.includes('"') || entry.includes("'")) {
		return 'Entries cannot contain control characters or quotation marks.';
	}

	if (kind === 'path' || kind === 'process' || kind === 'asr_path') {
		const lower = entry.toLowerCase();
		for (const envVar of USER_ENV_VARS) {
			if (lower.includes(envVar)) {
				return `User environment variables such as ${envVar} are not allowed (DF-30).`;
			}
		}
		const slashIdx = entry.search(/[\\/]/);
		const prefixEnd = slashIdx === -1 ? entry.length : slashIdx;
		const colonIdx = entry.slice(0, prefixEnd).indexOf(':');
		if (colonIdx !== -1 && /[*?]/.test(entry.slice(0, colonIdx))) {
			return 'Wildcards are not allowed in place of a drive letter (DF-30).';
		}
		let afterDevice = entry;
		if (afterDevice.startsWith('\\\\?\\') || afterDevice.startsWith('\\\\.\\')) {
			afterDevice = afterDevice.slice(4);
		}
		let afterDrive = afterDevice;
		if (/^[A-Za-z]:/.test(afterDrive)) {
			afterDrive = afterDrive.slice(2);
		}
		if (/^[\\/*?.]*$/.test(afterDrive)) {
			return 'Bare drive roots and bare wildcards cannot be excluded (DF-30).';
		}
		return null;
	}

	if (kind === 'extension') {
		if (/[*?\\/:\s]/.test(entry)) {
			return 'Extension exclusions cannot contain wildcards, slashes, colons, or whitespace.';
		}
		if (/^\.+$/.test(entry)) {
			return 'Extension exclusion must contain characters other than dots.';
		}
		return null;
	}

	// IP address or CIDR
	const slashIndex = entry.indexOf('/');
	if (slashIndex !== -1) {
		const addrPart = entry.slice(0, slashIndex);
		const prefixPart = entry.slice(slashIndex + 1);
		if (prefixPart.includes('/')) {
			return 'Invalid CIDR notation.';
		}
		const prefix = parsePlainUnsignedInt(prefixPart, 3);
		if (prefix === null) {
			return 'CIDR prefix length must be a plain integer.';
		}
		const v4 = parseIpv4Bits(addrPart);
		if (v4 !== null) {
			if (prefix < 1 || prefix > 32) {
				return 'IPv4 CIDR prefix must be between 1 and 32.';
			}
			const hostMask = prefix === 32 ? 0 : (0xffffffff >>> prefix) >>> 0;
			if ((v4 & hostMask) !== 0) {
				return 'IPv4 CIDR must use a canonical network address (host bits zero).';
			}
			return null;
		}
		const v6 = parseIpv6Bits(addrPart);
		if (v6 !== null) {
			if (prefix < 1 || prefix > 128) {
				return 'IPv6 CIDR prefix must be between 1 and 128.';
			}
			const hostMask = prefix === 128 ? 0n : (1n << BigInt(128 - prefix)) - 1n;
			if ((v6 & hostMask) !== 0n) {
				return 'IPv6 CIDR must use a canonical network address (host bits zero).';
			}
			return null;
		}
		return 'Enter a valid IPv4 or IPv6 address (with optional CIDR prefix).';
	}

	if (parseIpv4Bits(entry) !== null || parseIpv6Bits(entry) !== null) {
		return null;
	}
	return 'Enter a valid IPv4 or IPv6 address (with optional CIDR prefix).';
}

// ---------------------------------------------------------------------------------------------------------
// Editable source policy draft (`PR-170`)
// ---------------------------------------------------------------------------------------------------------

export type ScalarDraftEntry = {
	/** `""` means unset (inherit from wider level); otherwise enum wire string or numeric input. */
	value: NumericInputValue;
	locked: boolean;
};

export type SetDraftEntry = {
	/** Newline-separated entries in the form editor. */
	text: string;
	locked: boolean;
};

export type DefenderPolicyDraft = {
	scalars: Record<ScalarSettingKey, ScalarDraftEntry>;
	asrRules: Record<string, { value: '' | AsrRuleModeValue; locked: boolean }>;
	sets: Record<ExclusionSetKey, SetDraftEntry>;
	asrRuleExclusions: Record<string, SetDraftEntry>;
};

export function createEmptyDefenderDraft(): DefenderPolicyDraft {
	const scalars = {} as Record<ScalarSettingKey, ScalarDraftEntry>;
	for (const spec of SCALAR_SETTINGS) {
		scalars[spec.key] = { value: '', locked: false };
	}
	const asrRules: Record<string, { value: '' | AsrRuleModeValue; locked: boolean }> = {};
	const asrRuleExclusions: Record<string, SetDraftEntry> = {};
	for (const rule of ASR_RULES) {
		asrRules[rule.guid] = { value: '', locked: false };
		asrRuleExclusions[rule.guid] = { text: '', locked: false };
	}
	const sets = {} as Record<ExclusionSetKey, SetDraftEntry>;
	for (const spec of EXCLUSION_SETS) {
		sets[spec.key] = { text: '', locked: false };
	}
	return { scalars, asrRules, sets, asrRuleExclusions };
}

function asRecord(value: unknown): Record<string, unknown> | null {
	if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
		return value as Record<string, unknown>;
	}
	return null;
}

function parseSetDraftFromRaw(raw: unknown): SetDraftEntry {
	const obj = asRecord(raw);
	if (!obj) return { text: '', locked: false };
	const values = Array.isArray(obj.values)
		? obj.values.filter((item): item is string => typeof item === 'string')
		: [];
	return {
		text: values.join('\n'),
		locked: obj.locked === true
	};
}

/** Converts a server `PolicyInfo.document` or `GlobalPolicyInfo.document` into editable draft state. */
export function documentToDraft(
	doc: Record<string, unknown> | null | undefined
): DefenderPolicyDraft {
	const draft = createEmptyDefenderDraft();
	if (!doc) return draft;

	for (const spec of SCALAR_SETTINGS) {
		const raw = asRecord(doc[spec.key]);
		if (!raw) continue;
		if (spec.kind === 'integer' && typeof raw.value === 'number') {
			draft.scalars[spec.key] = { value: String(raw.value), locked: raw.locked === true };
		} else if (spec.kind === 'enum' && typeof raw.value === 'string') {
			draft.scalars[spec.key] = { value: raw.value, locked: raw.locked === true };
		}
	}

	const rawAsrRules = asRecord(doc.asr_rules);
	if (rawAsrRules) {
		for (const rule of ASR_RULES) {
			const entry = asRecord(rawAsrRules[rule.guid]);
			if (entry && typeof entry.value === 'string') {
				draft.asrRules[rule.guid] = {
					value: entry.value as AsrRuleModeValue,
					locked: entry.locked === true
				};
			}
		}
	}

	for (const spec of EXCLUSION_SETS) {
		if (doc[spec.key] !== undefined) {
			draft.sets[spec.key] = parseSetDraftFromRaw(doc[spec.key]);
		}
	}

	const rawAsrExcl = asRecord(doc.asr_rule_exclusions);
	if (rawAsrExcl) {
		for (const rule of ASR_RULES) {
			if (rawAsrExcl[rule.guid] !== undefined) {
				draft.asrRuleExclusions[rule.guid] = parseSetDraftFromRaw(rawAsrExcl[rule.guid]);
			}
		}
	}

	return draft;
}

export type DraftBuildResult =
	{ ok: true; document: Record<string, unknown> } | { ok: false; errors: Record<string, string> };

function parseAndValidateSetLines(
	key: string,
	kind: ExclusionKind,
	entry: SetDraftEntry,
	errors: Record<string, string>
): { values?: string[]; locked?: true } | null {
	const lines = entry.text
		.split(/\r?\n/)
		.map((line) => line.trim())
		.filter((line) => line !== '');

	if (lines.length === 0 && !entry.locked) {
		return null;
	}

	if (lines.length > MAX_EFFECTIVE_EXCLUSIONS) {
		errors[key] =
			`At most ${MAX_EFFECTIVE_EXCLUSIONS} entries are allowed (currently ${lines.length}).`;
		return null;
	}

	const seen = new Set<string>();
	for (const line of lines) {
		const err = validateExclusionEntry(kind, line);
		if (err !== null) {
			errors[key] = `"${line}": ${err}`;
			return null;
		}
		if (seen.has(line)) {
			errors[key] = `Duplicate entry "${line}".`;
			return null;
		}
		seen.add(line);
	}

	const sorted = [...lines].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
	const out: { values?: string[]; locked?: true } = {};
	if (sorted.length > 0) {
		out.values = sorted;
	}
	if (entry.locked) {
		out.locked = true;
	}
	return out;
}

/** Validates and converts an editable draft into a canonical `PR-170` Defender source policy JSON document. */
export function draftToDocument(draft: DefenderPolicyDraft): DraftBuildResult {
	const errors: Record<string, string> = {};
	const doc: Record<string, unknown> = {};

	for (const spec of SCALAR_SETTINGS) {
		const entry = draft.scalars[spec.key];
		if (!entry) continue;
		if (spec.kind === 'integer') {
			const parsed = parseBoundedIntegerInput(entry.value, { min: spec.min, max: spec.max });
			if (parsed.status === 'invalid') {
				errors[spec.key] = `Enter a whole number between ${spec.min} and ${spec.max}.`;
				continue;
			}
			if (parsed.status === 'ok') {
				const out: Record<string, unknown> = { value: parsed.value };
				if (entry.locked) out.locked = true;
				doc[spec.key] = out;
			}
		} else {
			const raw = typeof entry.value === 'string' ? entry.value.trim() : '';
			if (raw === '') continue;
			const allowed = spec.options?.some((opt) => opt.value === raw) ?? false;
			if (!allowed) {
				errors[spec.key] = `Unsupported value "${raw}".`;
				continue;
			}
			const out: Record<string, unknown> = { value: raw };
			if (entry.locked) out.locked = true;
			doc[spec.key] = out;
		}
	}

	const asrRulesOut: Record<string, unknown> = {};
	for (const rule of ASR_RULES) {
		const entry = draft.asrRules[rule.guid];
		if (!entry || entry.value === '') continue;
		if (entry.value === 'warn' && !rule.supportsWarn) {
			errors[`asr_rules.${rule.guid}`] = `Rule #${rule.number} does not support warn mode (DF-23).`;
			continue;
		}
		const out: Record<string, unknown> = { value: entry.value };
		if (entry.locked) out.locked = true;
		asrRulesOut[rule.guid] = out;
	}
	if (Object.keys(asrRulesOut).length > 0) {
		doc.asr_rules = asrRulesOut;
	}

	for (const spec of EXCLUSION_SETS) {
		const entry = draft.sets[spec.key];
		if (!entry) continue;
		const parsed = parseAndValidateSetLines(spec.key, spec.kind, entry, errors);
		if (parsed !== null) {
			doc[spec.key] = parsed;
		}
	}

	const asrRuleExclOut: Record<string, unknown> = {};
	for (const rule of ASR_RULES) {
		const entry = draft.asrRuleExclusions[rule.guid];
		if (!entry) continue;
		const parsed = parseAndValidateSetLines(
			`asr_rule_exclusions.${rule.guid}`,
			'asr_path',
			entry,
			errors
		);
		if (parsed !== null) {
			asrRuleExclOut[rule.guid] = parsed;
		}
	}
	if (Object.keys(asrRuleExclOut).length > 0) {
		doc.asr_rule_exclusions = asrRuleExclOut;
	}

	if (Object.keys(errors).length > 0) {
		return { ok: false, errors };
	}
	return { ok: true, document: doc };
}

/** Counts how many explicit overrides/locks a source policy document contains. */
export function countDocumentOverrides(doc: Record<string, unknown> | null | undefined): number {
	if (!doc) return 0;
	let count = 0;
	for (const [key, value] of Object.entries(doc)) {
		if (key === 'asr_rules' || key === 'asr_rule_exclusions') {
			const nested = asRecord(value);
			if (nested) count += Object.keys(nested).length;
		} else {
			count += 1;
		}
	}
	return count;
}

// ---------------------------------------------------------------------------------------------------------
// Compiled effective policy parsing & provenance (`PR-168`, `PR-169`, `MT-58`, `MT-85`)
// ---------------------------------------------------------------------------------------------------------

export type ProvenanceSource = {
	level: PolicyLevel;
	target?: string;
	tag_priority?: number;
	policy_id?: string;
	policy_version: number;
};

export type CompiledPolicySource = ProvenanceSource & {
	family: string;
};

export type CompiledScalarLock = {
	value: string | number;
	source: ProvenanceSource;
};

export type CompiledRefusedScalar = {
	value: string | number;
	source: ProvenanceSource;
};

export type CompiledScalar = {
	value: string | number;
	source: ProvenanceSource;
	lock: CompiledScalarLock | null;
	refused: CompiledRefusedScalar[];
};

export type CompiledSetMember = {
	value: string;
	sources: ProvenanceSource[];
};

export type CompiledRefusedSetEntry = {
	value: string;
	source: ProvenanceSource;
};

export type CompiledSet = {
	members: CompiledSetMember[];
	lock: ProvenanceSource | null;
	refused: CompiledRefusedSetEntry[];
};

export type ParsedCompiledDefenderPolicy = {
	formatVersion: number;
	deviceId: string;
	schemaVersion: string;
	sources: CompiledPolicySource[];
	scalars: Record<ScalarSettingKey, CompiledScalar>;
	asrRules: Record<string, CompiledScalar>;
	sets: Record<ExclusionSetKey, CompiledSet>;
	asrRuleExclusions: Record<string, CompiledSet>;
};

const VALID_LEVELS = new Set<PolicyLevel>([
	'builtin',
	'global',
	'tenant',
	'site',
	'ring',
	'tag',
	'device'
]);

export function parseProvenance(raw: unknown): ProvenanceSource | null {
	const obj = asRecord(raw);
	if (!obj) return null;
	if (typeof obj.level !== 'string' || !VALID_LEVELS.has(obj.level as PolicyLevel)) return null;
	if (typeof obj.policy_version !== 'number') return null;
	const out: ProvenanceSource = {
		level: obj.level as PolicyLevel,
		policy_version: obj.policy_version
	};
	if (typeof obj.target === 'string') out.target = obj.target;
	if (typeof obj.tag_priority === 'number') out.tag_priority = obj.tag_priority;
	if (typeof obj.policy_id === 'string') out.policy_id = obj.policy_id;
	return out;
}

function parseCompiledScalar(raw: unknown): CompiledScalar | null {
	const obj = asRecord(raw);
	if (!obj) return null;
	if (typeof obj.value !== 'string' && typeof obj.value !== 'number') return null;
	const source = parseProvenance(obj.source);
	if (!source) return null;

	let lock: CompiledScalarLock | null = null;
	const rawLock = asRecord(obj.lock);
	if (rawLock && (typeof rawLock.value === 'string' || typeof rawLock.value === 'number')) {
		const lockSource = parseProvenance(rawLock.source);
		if (lockSource) {
			lock = { value: rawLock.value, source: lockSource };
		}
	}

	const refused: CompiledRefusedScalar[] = [];
	if (Array.isArray(obj.refused)) {
		for (const item of obj.refused) {
			const rec = asRecord(item);
			if (!rec || (typeof rec.value !== 'string' && typeof rec.value !== 'number')) continue;
			const refSource = parseProvenance(rec.source);
			if (refSource) {
				refused.push({ value: rec.value, source: refSource });
			}
		}
	}

	return { value: obj.value, source, lock, refused };
}

function parseCompiledSet(raw: unknown): CompiledSet {
	const obj = asRecord(raw);
	if (!obj) return { members: [], lock: null, refused: [] };

	const members: CompiledSetMember[] = [];
	if (Array.isArray(obj.members)) {
		for (const item of obj.members) {
			const rec = asRecord(item);
			if (!rec || typeof rec.value !== 'string' || !Array.isArray(rec.sources)) continue;
			const sources: ProvenanceSource[] = [];
			for (const src of rec.sources) {
				const parsed = parseProvenance(src);
				if (parsed) sources.push(parsed);
			}
			members.push({ value: rec.value, sources });
		}
	}

	const lock = parseProvenance(obj.lock);

	const refused: CompiledRefusedSetEntry[] = [];
	if (Array.isArray(obj.refused)) {
		for (const item of obj.refused) {
			const rec = asRecord(item);
			if (!rec || typeof rec.value !== 'string') continue;
			const refSource = parseProvenance(rec.source);
			if (refSource) {
				refused.push({ value: rec.value, source: refSource });
			}
		}
	}

	return { members, lock, refused };
}

/** Parses a `PR-168` compiled effective policy document from `GET .../devices/{id}/policy` or preview. */
export function parseCompiledDefenderDocument(
	doc: Record<string, unknown> | null | undefined
): ParsedCompiledDefenderPolicy | null {
	const root = asRecord(doc);
	if (!root) return null;
	if (typeof root.format_version !== 'number' || typeof root.device_id !== 'string') return null;

	const families = asRecord(root.families);
	const defender = asRecord(families?.defender);
	const settings = asRecord(defender?.settings);
	if (!defender || typeof defender.schema_version !== 'string' || !settings) return null;

	const sources: CompiledPolicySource[] = [];
	if (Array.isArray(root.sources)) {
		for (const item of root.sources) {
			const rec = asRecord(item);
			if (!rec || typeof rec.family !== 'string') continue;
			const prov = parseProvenance(rec);
			if (prov) {
				sources.push({ family: rec.family, ...prov });
			}
		}
	}

	const scalars = {} as Record<ScalarSettingKey, CompiledScalar>;
	for (const spec of SCALAR_SETTINGS) {
		const parsed = parseCompiledScalar(settings[spec.key]);
		if (!parsed) return null;
		scalars[spec.key] = parsed;
	}

	const asrRules: Record<string, CompiledScalar> = {};
	const rawAsr = asRecord(settings.asr_rules);
	if (rawAsr) {
		for (const [guid, rawEntry] of Object.entries(rawAsr)) {
			const parsed = parseCompiledScalar(rawEntry);
			if (parsed) asrRules[guid] = parsed;
		}
	}

	const sets = {} as Record<ExclusionSetKey, CompiledSet>;
	for (const spec of EXCLUSION_SETS) {
		sets[spec.key] = parseCompiledSet(settings[spec.key]);
	}

	const asrRuleExclusions: Record<string, CompiledSet> = {};
	const rawAsrExcl = asRecord(settings.asr_rule_exclusions);
	if (rawAsrExcl) {
		for (const [guid, rawEntry] of Object.entries(rawAsrExcl)) {
			asrRuleExclusions[guid] = parseCompiledSet(rawEntry);
		}
	}

	return {
		formatVersion: root.format_version,
		deviceId: root.device_id,
		schemaVersion: defender.schema_version,
		sources,
		scalars,
		asrRules,
		sets,
		asrRuleExclusions
	};
}

export type EffectiveSettingRow = {
	settingKey: string;
	label: string;
	category: 'core' | 'cloud' | 'operations' | 'asr' | 'exclusions' | 'asr_rule_exclusions';
	valueText: string;
	isOverridden: boolean;
	source: ProvenanceSource | null;
	setMembers?: CompiledSetMember[];
	lockText: string | null;
	lockSource: ProvenanceSource | null;
	refused: Array<{ valueText: string; source: ProvenanceSource }>;
};

export function formatSettingValue(settingKey: string, value: string | number): string {
	const scalarSpec = SCALAR_SETTING_MAP.get(settingKey as ScalarSettingKey);
	if (scalarSpec) {
		if (scalarSpec.kind === 'integer') {
			return scalarSpec.unit ? `${value} ${scalarSpec.unit}` : String(value);
		}
		const match = scalarSpec.options?.find((opt) => opt.value === String(value));
		return match ? match.label : String(value);
	}
	if (settingKey.startsWith('asr_rules.')) {
		const match = ASR_MODE_OPTIONS_ALL.find((opt) => opt.value === String(value));
		return match ? match.label : String(value);
	}
	return String(value);
}

export function flattenCompiledDefenderSettings(
	parsed: ParsedCompiledDefenderPolicy
): EffectiveSettingRow[] {
	const rows: EffectiveSettingRow[] = [];

	for (const spec of SCALAR_SETTINGS) {
		const scalar = parsed.scalars[spec.key];
		rows.push({
			settingKey: spec.key,
			label: spec.label,
			category: spec.section,
			valueText: formatSettingValue(spec.key, scalar.value),
			isOverridden:
				scalar.source.level !== 'builtin' || scalar.lock !== null || scalar.refused.length > 0,
			source: scalar.source,
			lockText: scalar.lock ? formatSettingValue(spec.key, scalar.lock.value) : null,
			lockSource: scalar.lock ? scalar.lock.source : null,
			refused: scalar.refused.map((entry) => ({
				valueText: formatSettingValue(spec.key, entry.value),
				source: entry.source
			}))
		});
	}

	const orderedAsrGuids = [
		...ASR_RULES.map((rule) => rule.guid),
		...Object.keys(parsed.asrRules)
			.filter((guid) => !ASR_RULE_BY_GUID.has(guid))
			.sort()
	];
	for (const guid of orderedAsrGuids) {
		const scalar = parsed.asrRules[guid];
		if (!scalar) continue;
		const spec = ASR_RULE_BY_GUID.get(guid);
		const settingKey = `asr_rules.${guid}`;
		rows.push({
			settingKey,
			label: spec ? `#${spec.number} ${spec.name}` : `ASR rule ${guid}`,
			category: 'asr',
			valueText: formatSettingValue(settingKey, scalar.value),
			isOverridden:
				scalar.source.level !== 'builtin' || scalar.lock !== null || scalar.refused.length > 0,
			source: scalar.source,
			lockText: scalar.lock ? formatSettingValue(settingKey, scalar.lock.value) : null,
			lockSource: scalar.lock ? scalar.lock.source : null,
			refused: scalar.refused.map((entry) => ({
				valueText: formatSettingValue(settingKey, entry.value),
				source: entry.source
			}))
		});
	}

	for (const spec of EXCLUSION_SETS) {
		const set = parsed.sets[spec.key];
		rows.push({
			settingKey: spec.key,
			label: spec.label,
			category: 'exclusions',
			valueText:
				set.members.length === 0
					? 'None'
					: `${set.members.length} ${set.members.length === 1 ? 'entry' : 'entries'}`,
			isOverridden: set.members.length > 0 || set.lock !== null || set.refused.length > 0,
			source: set.lock,
			setMembers: set.members,
			lockText: set.lock ? 'Locked (no narrower additions)' : null,
			lockSource: set.lock,
			refused: set.refused.map((entry) => ({
				valueText: entry.value,
				source: entry.source
			}))
		});
	}

	for (const guid of Object.keys(parsed.asrRuleExclusions).sort()) {
		const set = parsed.asrRuleExclusions[guid];
		if (!set) continue;
		const spec = ASR_RULE_BY_GUID.get(guid);
		rows.push({
			settingKey: `asr_rule_exclusions.${guid}`,
			label: spec
				? `Per-rule ASR exclusions (#${spec.number})`
				: `Per-rule ASR exclusions (${guid})`,
			category: 'asr_rule_exclusions',
			valueText:
				set.members.length === 0
					? 'None'
					: `${set.members.length} ${set.members.length === 1 ? 'entry' : 'entries'}`,
			isOverridden: true,
			source: set.lock,
			setMembers: set.members,
			lockText: set.lock ? 'Locked (no narrower additions)' : null,
			lockSource: set.lock,
			refused: set.refused.map((entry) => ({
				valueText: entry.value,
				source: entry.source
			}))
		});
	}

	return rows;
}

// ---------------------------------------------------------------------------------------------------------
// Display & label helpers
// ---------------------------------------------------------------------------------------------------------

export type PolicyNameResolvers = {
	policyNames?: ReadonlyMap<string, string>;
	siteNames?: ReadonlyMap<string, string>;
	tagNames?: ReadonlyMap<string, string>;
	deviceNames?: ReadonlyMap<string, string>;
	tenantName?: string;
};

export function policyLevelLabel(level: PolicyLevel): string {
	switch (level) {
		case 'builtin':
			return 'Built-in floor';
		case 'global':
			return 'Global';
		case 'tenant':
			return 'Tenant';
		case 'site':
			return 'Site';
		case 'ring':
			return 'Ring';
		case 'tag':
			return 'Tag';
		case 'device':
			return 'Device';
	}
}

export function policyLevelTone(level: PolicyLevel): BadgeTone {
	switch (level) {
		case 'builtin':
			return 'neutral';
		case 'global':
			return 'info';
		case 'tenant':
			return 'info';
		case 'site':
			return 'ok';
		case 'ring':
			return 'warn';
		case 'tag':
			return 'warn';
		case 'device':
			return 'ok';
	}
}

export function formatProvenance(
	source: ProvenanceSource,
	resolvers: PolicyNameResolvers = {}
): string {
	const versionSuffix = `v${source.policy_version}`;
	if (source.level === 'builtin') {
		return `Built-in floor (${versionSuffix})`;
	}
	const policyName = source.policy_id
		? (resolvers.policyNames?.get(source.policy_id) ?? shortId(source.policy_id))
		: null;
	if (source.level === 'global') {
		return `Global default (${versionSuffix})`;
	}
	let targetDesc = '';
	if (source.level === 'tenant') {
		targetDesc = resolvers.tenantName ?? (source.target ? shortId(source.target) : 'Tenant');
	} else if (source.level === 'site') {
		targetDesc = source.target
			? (resolvers.siteNames?.get(source.target) ?? shortId(source.target))
			: 'Site';
	} else if (source.level === 'ring') {
		const r = source.target as DeviceRing | undefined;
		targetDesc =
			r === 'canary' || r === 'standard' || r === 'critical' ? ringLabel(r) : (source.target ?? '');
	} else if (source.level === 'tag') {
		const name = source.target
			? (resolvers.tagNames?.get(source.target) ?? shortId(source.target))
			: 'Tag';
		targetDesc =
			source.tag_priority !== undefined ? `${name} (priority ${source.tag_priority})` : name;
	} else if (source.level === 'device') {
		targetDesc = source.target
			? (resolvers.deviceNames?.get(source.target) ?? shortId(source.target))
			: 'Device';
	}
	const policyPart = policyName ? ` · ${policyName} ${versionSuffix}` : ` ${versionSuffix}`;
	return `${policyLevelLabel(source.level)}: ${targetDesc}${policyPart}`;
}

export function formatApiTarget(
	target: ApiPolicyTarget,
	resolvers: PolicyNameResolvers = {}
): string {
	switch (target.level) {
		case 'tenant':
			return resolvers.tenantName ? `Tenant: ${resolvers.tenantName}` : 'Tenant default';
		case 'site':
			return `Site: ${resolvers.siteNames?.get(target.site_id) ?? shortId(target.site_id)}`;
		case 'ring':
			return `Ring: ${ringLabel(target.ring)}`;
		case 'tag':
			return `Tag: ${resolvers.tagNames?.get(target.tag_id) ?? shortId(target.tag_id)}`;
		case 'device':
			return `Device: ${resolvers.deviceNames?.get(target.device_id) ?? shortId(target.device_id)}`;
	}
}

export function settingPathLabel(settingPath: string): string {
	if (settingPath === '*') {
		return 'Full compiled policy (overflow recovery)';
	}
	const scalar = SCALAR_SETTING_MAP.get(settingPath as ScalarSettingKey);
	if (scalar) return scalar.label;
	const excl = EXCLUSION_SET_MAP.get(settingPath as ExclusionSetKey);
	if (excl) return excl.label;
	if (settingPath.startsWith('asr_rules.')) {
		const guid = settingPath.slice('asr_rules.'.length);
		const rule = ASR_RULE_BY_GUID.get(guid);
		return rule ? `ASR #${rule.number}: ${rule.name}` : settingPath;
	}
	if (settingPath.startsWith('asr_rule_exclusions.')) {
		const guid = settingPath.slice('asr_rule_exclusions.'.length);
		const rule = ASR_RULE_BY_GUID.get(guid);
		return rule ? `ASR #${rule.number} exclusions` : settingPath;
	}
	return settingPath;
}

export function weakeningKindLabel(kind: PolicyWeakeningKind): string {
	switch (kind) {
		case 'value_weakened':
			return 'Effective value weakened';
		case 'builtin_floor_to_explicit':
			return 'Built-in floor replaced by explicit override (can lower stricter local settings, DF-61)';
		case 'enforcement_scope_relaxed':
			return 'Enforcement scope relaxed';
		case 'choice_changed':
			return 'Enforcement or AV ownership choice changed (MT-96)';
		case 'set_gained_members':
			return 'Exclusion allowlist gained entries';
		case 'lock_removed':
			return 'Lock removed';
		case 'lock_weakened':
			return 'Lock floor lowered';
		case 'lock_scope_narrowed':
			return 'Lock scope narrowed';
		case 'unknown_setting_changed':
			return 'Unrecognized setting or overflow recovery (fail-closed, MT-96)';
	}
}

export function weakeningPassLabel(pass: PolicyWeakeningPass): string {
	switch (pass) {
		case 'effective':
			return 'Effective cascade';
		case 'locks_ignored':
			return 'With locks ignored (MT-63)';
		case 'global_document':
			return 'Global document';
	}
}

export function compileErrorLabel(error: PolicyCompileErrorKind): string {
	switch (error) {
		case 'set_limit_exceeded':
			return 'Effective exclusion set exceeds the 64-entry limit (MT-55). Trim exclusions or remove an assignment to recover.';
		case 'document_too_large':
			return 'Compiled policy document exceeds the 256 KiB wire limit (PR-92). Reduce policy size to recover.';
	}
}

export function policyRefusalLabel(reason: PolicyRefusal): string {
	switch (reason) {
		case 'hash_mismatch':
			return 'Hash mismatch (document digest did not match policy.set)';
		case 'invalid':
			return 'Invalid policy document';
		case 'unsupported_schema':
			return 'Unsupported schema version on agent';
		case 'below_floor':
			return 'Below the device protection floor';
	}
}
