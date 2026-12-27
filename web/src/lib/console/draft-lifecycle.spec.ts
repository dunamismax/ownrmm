import { describe, expect, it } from 'vitest';
import {
	createEmptyAdHocDraft,
	DEFAULT_AD_HOC_INTERPRETER,
	DEFAULT_AD_HOC_OUTPUT_CAP,
	DEFAULT_AD_HOC_TIMEOUT_S,
	DEFAULT_UNSIGNED_EXPIRES_IN_S,
	isTenantPreviewCompatible,
	normalizeTagIds,
	samePlacementDraft,
	samePolicyDocument,
	sameTagDraft,
	type PlacementDraftSnapshot
} from './draft-lifecycle.ts';

const TENANT_A = '11111111-1111-4111-8111-111111111111';
const TENANT_B = '22222222-2222-4222-8222-222222222222';
const DEV_1 = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd1';
const DEV_2 = 'dddddddd-dddd-4ddd-8ddd-ddddddddddd2';
const SITE_1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1';
const SITE_2 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2';
const TAG_1 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1';
const TAG_2 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2';
const TAG_OFF_1 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb3';
const TAG_OFF_2 = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb4';
const POLICY_A = 'cccccccc-cccc-4ccc-8ccc-ccccccccccc1';
const POLICY_B = 'cccccccc-cccc-4ccc-8ccc-ccccccccccc2';

describe('H04-01 placement draft snapshot comparison', () => {
	const base: PlacementDraftSnapshot = {
		tenantId: TENANT_A,
		deviceId: DEV_1,
		siteId: SITE_1,
		ring: 'canary',
		tagIds: [TAG_1, TAG_OFF_1]
	};

	it('treats identical placement snapshots with reordered or duplicated tag IDs as equal', () => {
		expect(normalizeTagIds([TAG_OFF_1, TAG_1, TAG_1])).toEqual([TAG_1, TAG_OFF_1]);
		expect(
			samePlacementDraft(base, {
				...base,
				tagIds: [TAG_OFF_1, TAG_1]
			})
		).toBe(true);
	});

	it('detects changes to site, ring, visible tags, off-page tags, device, tenant, or null snapshot', () => {
		expect(samePlacementDraft(null, base)).toBe(false);
		expect(samePlacementDraft(base, null)).toBe(false);
		expect(samePlacementDraft(base, { ...base, tenantId: TENANT_B })).toBe(false);
		expect(samePlacementDraft(base, { ...base, deviceId: DEV_2 })).toBe(false);
		expect(samePlacementDraft(base, { ...base, siteId: SITE_2 })).toBe(false);
		expect(samePlacementDraft(base, { ...base, ring: 'critical' })).toBe(false);
		expect(samePlacementDraft(base, { ...base, tagIds: [TAG_1, TAG_2, TAG_OFF_1] })).toBe(false);
		expect(samePlacementDraft(base, { ...base, tagIds: [TAG_1, TAG_OFF_2] })).toBe(false);
		expect(samePlacementDraft(base, { ...base, tagIds: [TAG_1] })).toBe(false);
	});
});

describe('W01-02 policy and tag preview compatibility', () => {
	it('rejects update_policy previews when selected policy differs or is null', () => {
		expect(
			isTenantPreviewCompatible(
				{ kind: 'update_policy', policyId: POLICY_A },
				{ selectedPolicyId: POLICY_B, editingTagId: null }
			)
		).toBe(false);
		expect(
			isTenantPreviewCompatible(
				{ kind: 'update_policy', policyId: POLICY_A },
				{ selectedPolicyId: null, editingTagId: null }
			)
		).toBe(false);
		expect(
			isTenantPreviewCompatible(
				{ kind: 'update_policy', policyId: POLICY_B },
				{ selectedPolicyId: POLICY_B, editingTagId: null }
			)
		).toBe(true);
	});

	it('rejects update_tag previews when tag edit was cancelled or switched to another tag', () => {
		expect(
			isTenantPreviewCompatible(
				{ kind: 'update_tag', tagId: TAG_1 },
				{ selectedPolicyId: POLICY_A, editingTagId: null }
			)
		).toBe(false);
		expect(
			isTenantPreviewCompatible(
				{ kind: 'update_tag', tagId: TAG_1 },
				{ selectedPolicyId: POLICY_A, editingTagId: TAG_2 }
			)
		).toBe(false);
		expect(
			isTenantPreviewCompatible(
				{ kind: 'update_tag', tagId: TAG_1 },
				{ selectedPolicyId: null, editingTagId: TAG_1 }
			)
		).toBe(true);
	});

	it('keeps non-editor preview actions (assign, unassign, delete) compatible regardless of editor selection', () => {
		const emptyCtx = { selectedPolicyId: null, editingTagId: null };
		expect(isTenantPreviewCompatible({ kind: 'assign_policy', policyId: POLICY_A }, emptyCtx)).toBe(
			true
		);
		expect(
			isTenantPreviewCompatible({ kind: 'unassign_policy', assignmentId: 'a1' }, emptyCtx)
		).toBe(true);
		expect(isTenantPreviewCompatible({ kind: 'delete_policy', policyId: POLICY_A }, emptyCtx)).toBe(
			true
		);
		expect(isTenantPreviewCompatible({ kind: 'delete_tag', tagId: TAG_1 }, emptyCtx)).toBe(true);
	});

	it('compares policy documents regardless of object key order and detects setting edits', () => {
		expect(
			samePolicyDocument(
				{ pua_protection: { value: 'block' }, drift_interval_minutes: { value: 20 } },
				{ drift_interval_minutes: { value: 20 }, pua_protection: { value: 'block' } }
			)
		).toBe(true);
		expect(
			samePolicyDocument(
				{ pua_protection: { value: 'block' } },
				{ pua_protection: { value: 'audit' } }
			)
		).toBe(false);
	});

	it('matches reviewed tag drafts against live form values and detects mid-flight edits', () => {
		const reviewed = { tagId: TAG_1, name: 'Workstations', priority: 15 };
		expect(sameTagDraft(reviewed, { tagId: TAG_1, name: ' Workstations ', priority: '15' })).toBe(
			true
		);
		expect(sameTagDraft(reviewed, { tagId: TAG_1, name: 'Workstations', priority: 15 })).toBe(true);
		expect(sameTagDraft(reviewed, { tagId: TAG_1, name: 'Workstations', priority: '16' })).toBe(
			false
		);
		expect(sameTagDraft(reviewed, { tagId: TAG_1, name: 'Other', priority: '15' })).toBe(false);
		expect(sameTagDraft(reviewed, { tagId: TAG_2, name: 'Workstations', priority: '15' })).toBe(
			false
		);
		expect(sameTagDraft(reviewed, { tagId: null, name: 'Workstations', priority: '15' })).toBe(
			false
		);
		expect(sameTagDraft(reviewed, { tagId: TAG_1, name: 'Workstations', priority: '' })).toBe(
			false
		);
	});
});

describe('F216 (Q-29/TM-50) ad-hoc script draft defaults', () => {
	it('returns fresh, empty runner defaults with zero retained body, devices, or secret env rows', () => {
		const first = createEmptyAdHocDraft();
		expect(first).toEqual({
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
		});
		// Mutating one snapshot must never leak into the next reset.
		first.deviceIds.push(DEV_1);
		first.env.push({ key: 1, name: 'INERT_KEY', value: 'INERT_SECRET', secret: true });
		const second = createEmptyAdHocDraft();
		expect(second.deviceIds).toEqual([]);
		expect(second.env).toEqual([]);
	});
});
