import type { DeviceRing, Interpreter } from '#lib/api/types.ts';

/** Frozen placement snapshot bound to an open device placement preview (H04-01). */
export type PlacementDraftSnapshot = {
	tenantId: string;
	deviceId: string;
	siteId: string;
	ring: DeviceRing;
	tagIds: readonly string[];
};

/** Returns a deterministic, sorted, deduplicated list of tag IDs (preserving off-page tags). */
export function normalizeTagIds(tagIds: readonly string[]): string[] {
	return [...new Set(tagIds)].sort();
}

/** True iff two device placement drafts match on tenant, device, site, ring, and full tag set. */
export function samePlacementDraft(
	a: PlacementDraftSnapshot | null,
	b: PlacementDraftSnapshot | null
): boolean {
	if (a === null || b === null) return false;
	if (
		a.tenantId !== b.tenantId ||
		a.deviceId !== b.deviceId ||
		a.siteId !== b.siteId ||
		a.ring !== b.ring
	) {
		return false;
	}
	const tagsA = normalizeTagIds(a.tagIds);
	const tagsB = normalizeTagIds(b.tagIds);
	if (tagsA.length !== tagsB.length) return false;
	return tagsA.every((id, idx) => id === tagsB[idx]);
}

/** Minimal identity of a pending tenant policy/tag action for target compatibility checks (W01-02). */
export type TenantPreviewActionIdentity =
	| { kind: 'update_policy'; policyId: string }
	| { kind: 'delete_policy'; policyId: string }
	| { kind: 'assign_policy'; policyId: string }
	| { kind: 'unassign_policy'; assignmentId: string }
	| { kind: 'update_tag'; tagId: string }
	| { kind: 'delete_tag'; tagId: string };

export type TenantPreviewContext = {
	selectedPolicyId: string | null;
	editingTagId: string | null;
};

/**
 * Checks whether a preview action still belongs to the active editor target (W01-02).
 * Prevents merging a previous policy ID with another selected policy's draft or reviving a
 * cancelled/switched tag edit.
 */
export function isTenantPreviewCompatible(
	action: TenantPreviewActionIdentity,
	context: TenantPreviewContext
): boolean {
	if (action.kind === 'update_policy') {
		return context.selectedPolicyId !== null && context.selectedPolicyId === action.policyId;
	}
	if (action.kind === 'update_tag') {
		return context.editingTagId !== null && context.editingTagId === action.tagId;
	}
	return true;
}

function canonicalizeValue(value: unknown): unknown {
	if (Array.isArray(value)) {
		return value.map(canonicalizeValue);
	}
	if (value !== null && typeof value === 'object') {
		const sorted: Record<string, unknown> = {};
		for (const key of Object.keys(value as Record<string, unknown>).sort()) {
			const entry = (value as Record<string, unknown>)[key];
			if (entry !== undefined) sorted[key] = canonicalizeValue(entry);
		}
		return sorted;
	}
	return value;
}

/** Deterministic deep equality for compiled/source policy documents. */
export function samePolicyDocument(
	a: Record<string, unknown>,
	b: Record<string, unknown>
): boolean {
	return JSON.stringify(canonicalizeValue(a)) === JSON.stringify(canonicalizeValue(b));
}

/** True iff the current tag editor form still matches a reviewed tag-update action. */
export function sameTagDraft(
	reviewed: { tagId: string; name: string; priority: number },
	current: { tagId: string | null; name: string; priority: string | number | null | undefined }
): boolean {
	if (current.tagId !== reviewed.tagId) return false;
	if (current.name.trim() !== reviewed.name) return false;
	const rawPriority =
		typeof current.priority === 'number'
			? String(current.priority)
			: (current.priority ?? '').trim();
	if (!/^-?\d+$/.test(rawPriority)) return false;
	return Number(rawPriority) === reviewed.priority;
}

export const DEFAULT_AD_HOC_INTERPRETER: Interpreter = 'powershell';
export const DEFAULT_AD_HOC_TIMEOUT_S = '300';
export const DEFAULT_AD_HOC_OUTPUT_CAP = '262144';
export const DEFAULT_UNSIGNED_EXPIRES_IN_S = '86400';

export type AdHocEnvDraft = {
	key: number;
	name: string;
	value: string;
	secret: boolean;
};

export type AdHocRunnerDefaults = {
	showAdHoc: boolean;
	deviceIds: string[];
	interpreter: Interpreter;
	body: string;
	timeoutS: string;
	outputCap: string;
	expiresInS: string;
	env: AdHocEnvDraft[];
	error: string | null;
	createdJobs: never[];
	withoutSignature: boolean;
};

/** Clean ad-hoc script runner defaults for tenant switches and operator sign-out (F216, Q-29, TM-50). */
export function createEmptyAdHocDraft(): AdHocRunnerDefaults {
	return {
		showAdHoc: false,
		deviceIds: [],
		interpreter: DEFAULT_AD_HOC_INTERPRETER,
		body: '',
		timeoutS: DEFAULT_AD_HOC_TIMEOUT_S,
		outputCap: DEFAULT_AD_HOC_OUTPUT_CAP,
		expiresInS: DEFAULT_UNSIGNED_EXPIRES_IN_S,
		env: [],
		error: null,
		createdJobs: [],
		withoutSignature: false
	};
}
