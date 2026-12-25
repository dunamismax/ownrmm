import {
	countDocumentOverrides,
	createEmptyDefenderDraft,
	DEFENDER_FAMILY,
	documentToDraft,
	draftToDocument,
	type DefenderPolicyDraft,
	type DraftBuildResult
} from './policy.ts';
import {
	countUpdateOverrides,
	createEmptyUpdateDraft,
	documentToUpdateDraft,
	updateDraftToDocument,
	WINDOWS_UPDATE_FAMILY,
	type UpdatePolicyDraft
} from './update-policy.ts';

/** The two policy families of the console, behind one shape, so that one page edits either of them. */
export type PolicyFamily = typeof DEFENDER_FAMILY | typeof WINDOWS_UPDATE_FAMILY;

export const POLICY_FAMILIES: ReadonlyArray<{ id: PolicyFamily; name: string }> = [
	{ id: DEFENDER_FAMILY, name: 'Defender' },
	{ id: WINDOWS_UPDATE_FAMILY, name: 'Windows Update' }
];

export function parsePolicyFamily(raw: string | null): PolicyFamily {
	return raw === WINDOWS_UPDATE_FAMILY ? WINDOWS_UPDATE_FAMILY : DEFENDER_FAMILY;
}

export function policyFamilyName(family: PolicyFamily): string {
	return POLICY_FAMILIES.find((known) => known.id === family)?.name ?? family;
}

/** What a form of either family holds. The part of the other family stays empty. */
export type FamilyDraft = { defender: DefenderPolicyDraft; update: UpdatePolicyDraft };

export function emptyFamilyDraft(): FamilyDraft {
	return { defender: createEmptyDefenderDraft(), update: createEmptyUpdateDraft() };
}

export function documentToFamilyDraft(
	family: PolicyFamily,
	doc: Record<string, unknown> | null | undefined
): FamilyDraft {
	return family === WINDOWS_UPDATE_FAMILY
		? { defender: createEmptyDefenderDraft(), update: documentToUpdateDraft(doc) }
		: { defender: documentToDraft(doc), update: createEmptyUpdateDraft() };
}

export function familyDraftToDocument(family: PolicyFamily, draft: FamilyDraft): DraftBuildResult {
	return family === WINDOWS_UPDATE_FAMILY
		? updateDraftToDocument(draft.update)
		: draftToDocument(draft.defender);
}

export function countFamilyOverrides(
	family: PolicyFamily,
	doc: Record<string, unknown> | null | undefined
): number {
	return family === WINDOWS_UPDATE_FAMILY ? countUpdateOverrides(doc) : countDocumentOverrides(doc);
}
