import type {
	Exception,
	TenantExceptionItemStatus,
	TenantExceptionsStatus,
	TenantProtectionStatus
} from '#lib/api/types.ts';
import type { ConsoleApiError } from './api.ts';
import {
	formatDateTime,
	parseBoundedIntegerInput,
	type BadgeTone,
	type NumericInputValue
} from './format.ts';
import { DEFENDER_FAMILY, settingPathLabel } from './policy.ts';
import { updateSettingLabel, WINDOWS_UPDATE_FAMILY } from './update-policy.ts';

/**
 * Pure formatting, list-merging, warning classification, compiled-policy extraction, and error
 * mapping for the protection floor (`docs/spec/protection-floor.md`, `PF-1`–`PF-27`, `MT-285`–`MT-288`,
 * `Q-155`). Every endpoint or setting string is treated as untrusted plain text.
 */

export const STATEMENT_DAYS_MIN = 1;
export const STATEMENT_DAYS_MAX = 30;
export const STATEMENT_DAYS_DEFAULT = 7;

export const UPDATE_PLAN_KEYS = [
	'away_sessions',
	'enforcement_mode',
	'maintenance_windows',
	'notice_message',
	'notice_minutes',
	'restart_policy',
	'snooze_limit',
	'snooze_minutes',
	'windows_automatic_updates'
] as const;

const DEFENDER_LIST_SETTINGS = new Set([
	'asr_exclusions',
	'exclusion_paths',
	'exclusion_extensions',
	'exclusion_processes',
	'exclusion_ip_addresses'
]);

const DAY_MS = 24 * 60 * 60 * 1000;

function asRecord(value: unknown): Record<string, unknown> | null {
	if (typeof value !== 'object' || value === null || Array.isArray(value)) return null;
	return value as Record<string, unknown>;
}

/** Deterministic key-sorted JSON encoding for comparing or keying `Exception` values. */
export function stableJson(value: unknown): string {
	if (value === null || typeof value !== 'object') {
		return JSON.stringify(value);
	}
	if (Array.isArray(value)) {
		return `[${value.map((item) => stableJson(item)).join(',')}]`;
	}
	const obj = value as Record<string, unknown>;
	const keys = Object.keys(obj).sort();
	return `{${keys.map((key) => `${JSON.stringify(key)}:${stableJson(obj[key])}`).join(',')}}`;
}

/** Stable identity key for a single `Exception` item. */
export function exceptionKey(item: Exception): string {
	return `${item.family}\0${item.setting}\0${stableJson(item.value)}\0${item.until_ms ?? ''}`;
}

/** Canonical wire name `<family>.<setting>`. */
export function canonicalSettingName(family: string, setting: string): string {
	return `${family}.${setting}`;
}

/** Human-readable label for a protection-floor `(family, setting)` pair. */
export function formatProtectionSetting(family: string, setting: string): string {
	if (family === DEFENDER_FAMILY) {
		return `Defender · ${settingPathLabel(setting)}`;
	}
	if (family === WINDOWS_UPDATE_FAMILY) {
		if (setting === 'update_plan') return 'Windows Update · Update plan (9 settings)';
		if (setting === 'own_ring_approval') return 'Windows Update · Ring approval mode';
		if (setting === 'own_ring_wait_days') return 'Windows Update · Ring wait days';
		if (setting === 'held_updates') return 'Windows Update · Held or declined updates';
		if (setting === 'approved_updates') return 'Windows Update · Approved updates';
		const known = updateSettingLabel(setting);
		if (known) return `Windows Update · ${known}`;
		return `Windows Update · ${setting}`;
	}
	return `${family} · ${setting}`;
}

/** Human-readable label for a canonical `<family>.<setting>` wire name. */
export function formatCanonicalSettingName(canonical: string): string {
	const dot = canonical.indexOf('.');
	if (dot <= 0 || dot >= canonical.length - 1) return canonical;
	return formatProtectionSetting(canonical.slice(0, dot), canonical.slice(dot + 1));
}

/** Formats an `Exception.value` into readable plain text (never markup). */
export function formatExceptionValue(
	item: Pick<Exception, 'family' | 'setting' | 'value'>
): string {
	const { value } = item;
	if (typeof value === 'string') return value;
	if (typeof value === 'number' || typeof value === 'boolean') return String(value);
	if (item.family === WINDOWS_UPDATE_FAMILY && item.setting === 'update_plan') {
		const plan = asRecord(value);
		if (plan) {
			const parts: string[] = [];
			if (typeof plan.enforcement_mode === 'string') parts.push(`mode=${plan.enforcement_mode}`);
			if (typeof plan.windows_automatic_updates === 'string') {
				parts.push(`automatic_updates=${plan.windows_automatic_updates}`);
			}
			if (typeof plan.restart_policy === 'string') parts.push(`restart=${plan.restart_policy}`);
			if (typeof plan.notice_minutes === 'number') parts.push(`notice=${plan.notice_minutes}m`);
			if (typeof plan.snooze_minutes === 'number') parts.push(`snooze=${plan.snooze_minutes}m`);
			if (typeof plan.snooze_limit === 'number') parts.push(`snoozes=${plan.snooze_limit}`);
			if (typeof plan.away_sessions === 'string') parts.push(`away=${plan.away_sessions}`);
			if (Array.isArray(plan.maintenance_windows)) {
				parts.push(
					`windows=${plan.maintenance_windows.length === 0 ? 'none' : `${plan.maintenance_windows.length} window${plan.maintenance_windows.length === 1 ? '' : 's'}`}`
				);
			}
			if (typeof plan.notice_message === 'string' && plan.notice_message !== '') {
				parts.push(`message="${plan.notice_message}"`);
			}
			if (parts.length > 0) return parts.join(', ');
		}
	}
	return stableJson(value);
}

/** Deduplicates `Exception` items by canonical identity, preserving first occurrence order. */
export function deduplicateExceptions(items: readonly Exception[]): Exception[] {
	const seen = new Set<string>();
	const out: Exception[] = [];
	for (const item of items) {
		const key = exceptionKey(item);
		if (seen.has(key)) continue;
		seen.add(key);
		out.push(item);
	}
	return out;
}

/**
 * Merges live (non-expired) items from the tenant's current exceptions list with newly required
 * exceptions from a weakening preview (`PF-13`), so signing new exceptions never silently drops
 * other sites' live exceptions.
 */
export function mergeTenantExceptions(
	existingItems: readonly TenantExceptionItemStatus[],
	required: readonly Exception[]
): Exception[] {
	const live = existingItems.filter((entry) => !entry.expired).map((entry) => entry.item);
	return deduplicateExceptions([...live, ...required]);
}

/**
 * Builds the shorter exceptions list (`PF-17`) containing only currently needed, non-expired items.
 */
export function shorterTenantExceptions(
	existingItems: readonly TenantExceptionItemStatus[]
): Exception[] {
	return deduplicateExceptions(
		existingItems.filter((entry) => entry.needed && !entry.expired).map((entry) => entry.item)
	);
}

/**
 * Builds the re-signed exceptions list (`PF-13` items 3 & 4) keeping all non-expired items.
 */
export function resignTenantExceptions(
	existingItems: readonly TenantExceptionItemStatus[]
): Exception[] {
	return deduplicateExceptions(
		existingItems.filter((entry) => !entry.expired).map((entry) => entry.item)
	);
}

export type ProtectionWarningKind =
	'signer_removed' | 'expired' | 'expiring_soon' | 'unneeded_items';

export type ProtectionWarning = {
	kind: ProtectionWarningKind;
	tone: BadgeTone;
	title: string;
	detail: string;
	action: 'resign' | 'shorten';
};

/**
 * Classifies lifecycle warnings for a tenant's protection exceptions list (`MT-286`, `PF-13` items
 * 3 & 4, `PF-17`, `Q-155`). Accepts `nowMs` explicitly so tests never depend on the real clock.
 */
export function protectionListWarnings(
	list: TenantExceptionsStatus | null,
	nowMs: number
): ProtectionWarning[] {
	if (list === null) return [];
	const warnings: ProtectionWarning[] = [];

	if (!list.signer_key_active) {
		warnings.push({
			kind: 'signer_removed',
			tone: 'critical',
			title: 'Exceptions list signer key is no longer active',
			detail: `Key ${list.key_id} is no longer on this tenant's active signing key list. Existing policies stay in force, but PCs will refuse new lowerings covered only by this list until an active operator signs it again.`,
			action: 'resign'
		});
	}

	if (list.expired) {
		warnings.push({
			kind: 'expired',
			tone: 'critical',
			title: 'Exceptions list has expired',
			detail: `This list ended on ${formatDateTime(list.expires_ms)}. Existing policies stay in force, but new PCs and PCs moving to sites with exceptions will refuse those policies until the list is signed again.`,
			action: 'resign'
		});
	} else if (list.expiring_soon) {
		const daysLeft = Math.max(0, Math.ceil((list.expires_ms - nowMs) / DAY_MS));
		const daysText =
			daysLeft === 0 ? 'less than a day' : daysLeft === 1 ? '1 day' : `${daysLeft} days`;
		warnings.push({
			kind: 'expiring_soon',
			tone: 'warn',
			title: `Exceptions list expires in ${daysText}`,
			detail: `This list ends on ${formatDateTime(list.expires_ms)}. Sign a renewed list before it expires so new or relocated PCs keep accepting approved exceptions.`,
			action: 'resign'
		});
	}

	const removableCount = list.items.filter((entry) => !entry.needed || entry.expired).length;
	if (list.unneeded_count > 0 || removableCount > 0) {
		const count = list.unneeded_count > 0 ? list.unneeded_count : removableCount;
		warnings.push({
			kind: 'unneeded_items',
			tone: 'warn',
			title: `${count} ${count === 1 ? 'exception is' : 'exceptions are'} no longer needed`,
			detail:
				'Current policies no longer require every item on this list. Until a shorter list is signed, a compromised server could still lower any PC of this tenant to those weaker values.',
			action: 'shorten'
		});
	}

	return warnings;
}

/** Whether a tenant's protection status has any actionable warning or refusing/awaiting/raised PCs. */
export function hasProtectionAttention(status: TenantProtectionStatus, nowMs: number): boolean {
	return (
		protectionListWarnings(status.exceptions_list, nowMs).length > 0 ||
		status.refusing_device_count > 0 ||
		status.awaiting_signature_device_count > 0 ||
		status.raised_device_count > 0
	);
}

/**
 * Extracts `Exception` items from a device's compiled `effective_document` for the given canonical
 * `<family>.<setting>` names (`PF-3`, `PF-14`, `MT-288`). Used to pre-populate a per-PC signing
 * request (`ownrmm-cli signing pc-exception`) from the device's refusing or awaiting setting list.
 */
export function extractExceptionsFromCompiledPolicy(
	effectiveDocument: Record<string, unknown> | null | undefined,
	canonicalNames: readonly string[]
): { exceptions: Exception[]; unextracted: string[] } {
	const root = asRecord(effectiveDocument);
	const families = asRecord(root?.families);
	const defenderSettings = asRecord(asRecord(families?.[DEFENDER_FAMILY])?.settings);
	const updateSettings = asRecord(asRecord(families?.[WINDOWS_UPDATE_FAMILY])?.settings);

	const extracted: Exception[] = [];
	const unextracted: string[] = [];

	for (const canonical of canonicalNames) {
		const dot = canonical.indexOf('.');
		if (dot <= 0 || dot >= canonical.length - 1) {
			unextracted.push(canonical);
			continue;
		}
		const family = canonical.slice(0, dot);
		const setting = canonical.slice(dot + 1);

		if (family === DEFENDER_FAMILY && defenderSettings) {
			if (setting.startsWith('asr_rules.')) {
				const guid = setting.slice('asr_rules.'.length);
				const asrRules = asRecord(defenderSettings.asr_rules);
				const entry = asRecord(asrRules?.[guid]);
				if (entry && entry.value !== undefined) {
					extracted.push({ family, setting, value: entry.value });
					continue;
				}
			} else if (setting.startsWith('asr_rule_exclusions.')) {
				const guid = setting.slice('asr_rule_exclusions.'.length);
				const byRule = asRecord(defenderSettings.asr_rule_exclusions);
				const members = extractSetMembers(byRule?.[guid]);
				if (members.length > 0) {
					for (const member of members) {
						extracted.push({ family, setting, value: member });
					}
					continue;
				}
			} else if (DEFENDER_LIST_SETTINGS.has(setting)) {
				const members = extractSetMembers(defenderSettings[setting]);
				if (members.length > 0) {
					for (const member of members) {
						extracted.push({ family, setting, value: member });
					}
					continue;
				}
			} else {
				const entry = asRecord(defenderSettings[setting]);
				if (entry && entry.value !== undefined) {
					extracted.push({ family, setting, value: entry.value });
					continue;
				}
			}
		} else if (family === WINDOWS_UPDATE_FAMILY && updateSettings) {
			if (setting === 'update_plan') {
				const plan: Record<string, unknown> = {};
				let complete = true;
				for (const key of UPDATE_PLAN_KEYS) {
					const entry = asRecord(updateSettings[key]);
					if (!entry || entry.value === undefined) {
						complete = false;
						break;
					}
					plan[key] = entry.value;
				}
				if (complete) {
					extracted.push({ family, setting, value: plan });
					continue;
				}
			} else if (setting.startsWith('classifications.')) {
				const kind = setting.slice('classifications.'.length);
				const cls = asRecord(updateSettings.classifications);
				const entry = asRecord(cls?.[kind]);
				if (entry && entry.value !== undefined) {
					extracted.push({ family, setting, value: entry.value });
					continue;
				}
			} else if (setting === 'own_ring_approval' || setting === 'own_ring_wait_days') {
				const ringEntry = asRecord(updateSettings.ring);
				const ring = typeof ringEntry?.value === 'string' ? ringEntry.value : null;
				const mapKey = setting === 'own_ring_approval' ? 'ring_approval' : 'ring_wait_days';
				const ringMap = asRecord(updateSettings[mapKey]);
				const entry = ring ? asRecord(ringMap?.[ring]) : null;
				if (entry && entry.value !== undefined) {
					extracted.push({ family, setting, value: entry.value });
					continue;
				}
			} else if (setting === 'held_updates') {
				const decisions = asRecord(updateSettings.update_decisions);
				if (decisions) {
					const keys: string[] = [];
					for (const [key, raw] of Object.entries(decisions)) {
						if (isHeldOrDeclinedDecision(raw)) {
							keys.push(key);
						}
					}
					keys.sort();
					if (keys.length > 0) {
						for (const key of keys) {
							extracted.push({ family, setting, value: key });
						}
						continue;
					}
				}
			} else {
				const entry = asRecord(updateSettings[setting]);
				if (entry && entry.value !== undefined) {
					extracted.push({ family, setting, value: entry.value });
					continue;
				}
			}
		}

		unextracted.push(canonical);
	}

	return {
		exceptions: deduplicateExceptions(extracted),
		unextracted
	};
}

function extractSetMembers(raw: unknown): string[] {
	const rec = asRecord(raw);
	if (!rec || !Array.isArray(rec.members)) return [];
	const out: string[] = [];
	for (const item of rec.members) {
		const member = asRecord(item);
		if (member && typeof member.value === 'string') {
			out.push(member.value);
		}
	}
	return out;
}

function isHeldOrDeclinedDecision(raw: unknown): boolean {
	const rec = asRecord(raw);
	if (!rec) return false;
	const checkEntry = (entry: unknown): boolean => {
		const val = asRecord(asRecord(entry)?.value) ?? asRecord(entry);
		if (!val) return false;
		const decision = val.decision ?? val.kind;
		return decision !== 'approve';
	};
	if (checkEntry(rec)) return true;
	if (rec.fallback && checkEntry(rec.fallback)) return true;
	return false;
}

/** Parses statement lifetime in days (`1..=30`, default `7`) for `PF-14` and `PF-23` requests. */
export function parseStatementDays(
	raw: NumericInputValue
): { ok: true; days: number } | { ok: false; error: string } {
	const trimmed = typeof raw === 'string' ? raw.trim() : raw;
	if (trimmed === '' || trimmed === null || trimmed === undefined) {
		return { ok: true, days: STATEMENT_DAYS_DEFAULT };
	}
	const parsed = parseBoundedIntegerInput(trimmed, {
		min: STATEMENT_DAYS_MIN,
		max: STATEMENT_DAYS_MAX
	});
	if (parsed.status !== 'ok') {
		return {
			ok: false,
			error: `Enter a whole number of days between ${STATEMENT_DAYS_MIN} and ${STATEMENT_DAYS_MAX}.`
		};
	}
	return { ok: true, days: parsed.value };
}

/** Operator-facing explanation for protection-floor signing API errors (`MT-285`, `MT-288`). */
export function describeProtectionSigningError(error: ConsoleApiError): string {
	switch (error.code) {
		case 'signing_not_signed':
			return 'The signing tool has not submitted a signature for this request yet.';
		case 'signing_stale':
			return 'This signature was withdrawn or is no longer valid. Prepare a new signing request.';
		case 'signing_list_old':
			return 'A newer protection exceptions list is already stored for this tenant. Refresh and sign again.';
		case 'signing_no_key_list':
		case 'signing_key_list_expired':
			return 'This tenant has no active signing key list. Upload a valid key list on Scripts before signing.';
		case 'signing_key_unknown':
			return 'The signing key is not on this tenant’s active key list.';
		case 'signing_clock':
			return 'The signature timestamp is outside the allowed clock window. Check the signing machine’s clock and try again.';
		case 'device_revoked':
			return 'This PC is revoked and cannot accept signed statements or uninstall requests.';
		case 'device_agent_removed':
			return 'The agent on this PC is already confirmed removed.';
		case 'conflict':
			return 'The device or policy changed before this request completed. Refresh and try again.';
		case 'permission_denied':
			return 'Your role does not allow signing or storing protection exceptions for this tenant.';
		case 'rate_limited':
			return `Too many signing requests in flight. Try again in ${error.retryAfterSeconds ?? 1} s.`;
		default:
			return error.message;
	}
}
