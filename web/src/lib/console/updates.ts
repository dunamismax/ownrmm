import type {
	ApprovalLimitInfo,
	ApiPolicyTarget,
	AttentionReason,
	Classification,
	GlobalUpdateDecisionPreviewResponse,
	IncompleteReason,
	OfferedUpdateInfo,
	PatchDecision,
	PatchSeverity,
	PolicyLevel,
	ReleaseEvidenceInfo,
	RingCounts,
	ScanResult,
	SourceKind,
	UpdateCause,
	UpdateDecisionEffect,
	UpdateDecisionInfo,
	UpdateDecisionKind,
	UpdateDecisionPreviewResponse,
	UpdateOuterEffect
} from '#lib/api/types.ts';
import type { ConsoleApiError } from './api.ts';
import { formatDateTime, formatUtcDate, shortId, type BadgeTone } from './format.ts';
import { policyLevelLabel } from './policy.ts';
import { CLASSIFICATIONS, updateSettingLabel } from './update-policy.ts';

/**
 * Deciding about single Windows updates (`WU-59` to `WU-64`, `WU-95`, `WU-121` to `WU-129`, `MT-183` to `MT-189`): keys, limits,
 * and the words for what the server answers. Pure. A title and everything else that a PC reports is plain text.
 */

/** What is true until a release of the agent can install updates (`P3.2d`). It stands wherever somebody could expect more. */
export const NOT_YET =
	'OwnRMM does not install Windows updates yet. PCs report what Windows offers them, and go on updating as Windows is set up. Policies and decisions are saved, and count once PCs run an agent that can install updates.';

export const MAX_REASON_CHARS = 500;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Reads what somebody types for an update: `KB5031234`, the number alone, or an UpdateID (`WU-60`). */
export function parseUpdateKey(text: string): string | null {
	const typed = text.trim().toLowerCase();
	if (UUID.test(typed)) return `update:${typed}`;
	const number = /^(?:kb\s*)?([1-9]\d{0,9})$/.exec(typed)?.[1];
	return number !== undefined && Number(number) <= 0xffff_ffff ? `kb:${number}` : null;
}

export function kbKey(number: number): string {
	return `kb:${number}`;
}

export function updateKey(updateId: string): string {
	return `update:${updateId}`;
}

/** A key in words: `KB5031234`, or the start of an identifier. */
export function keyLabel(key: string): string {
	return key.startsWith('kb:') ? `KB${key.slice(3)}` : `Update ${key.slice(7, 15)}…`;
}

/** Why a reason would be refused, or `null`. */
export function reasonError(text: string): string | null {
	if (text.trim() === '') return 'Say why. It is kept in the audit log.';
	if ([...text].length > MAX_REASON_CHARS) return `At most ${MAX_REASON_CHARS} characters.`;
	const hasControl = [...text].some((char) => {
		const code = char.codePointAt(0) ?? 0;
		return code <= 0x1f || (code >= 0x7f && code <= 0x9f);
	});
	return hasControl ? 'Write it on one line.' : null;
}

// ------------------------------------------------------------------------------------------ words

export function decisionKindLabel(kind: UpdateDecisionKind): string {
	switch (kind) {
		case 'approve':
			return 'Approved';
		case 'hold':
			return 'On hold';
		case 'decline':
			return 'Declined';
	}
}

export function decisionKindTone(kind: UpdateDecisionKind): BadgeTone {
	switch (kind) {
		case 'approve':
			return 'ok';
		case 'hold':
			return 'warn';
		case 'decline':
			return 'neutral';
	}
}

/** Those that need somebody first (`WU-63`). */
export const PATCH_DECISIONS: ReadonlyArray<PatchDecision> = [
	'awaiting_approval',
	'release_unknown',
	'held',
	'waiting',
	'eligible',
	'declined',
	'excluded',
	'superseded'
];

/** What a policy or a PC says about one update (`WU-63`). None of these words says that something installs now. */
export function patchDecisionLabel(decision: PatchDecision): string {
	switch (decision) {
		case 'eligible':
			return 'Allowed';
		case 'excluded':
			return 'Not wanted by policy';
		case 'held':
			return 'On hold';
		case 'declined':
			return 'Declined';
		case 'superseded':
			return 'Replaced by a newer one';
		case 'awaiting_approval':
			return 'Needs an approval';
		case 'release_unknown':
			return 'Release date unknown';
		case 'waiting':
			return 'Waits for its ring';
	}
}

export function patchDecisionTone(decision: PatchDecision): BadgeTone {
	switch (decision) {
		case 'eligible':
			return 'ok';
		case 'held':
		case 'release_unknown':
			return 'warn';
		case 'awaiting_approval':
		case 'waiting':
			return 'info';
		case 'excluded':
		case 'declined':
		case 'superseded':
			return 'neutral';
	}
}

export function classificationLabel(kind: Classification): string {
	return CLASSIFICATIONS.find((known) => known.value === kind)?.label ?? 'Unknown kind';
}

export function severityLabel(severity: PatchSeverity): string {
	return severity.charAt(0).toUpperCase() + severity.slice(1);
}

export function severityTone(severity: PatchSeverity): BadgeTone {
	switch (severity) {
		case 'critical':
			return 'critical';
		case 'important':
			return 'warn';
		case 'moderate':
		case 'low':
			return 'neutral';
	}
}

/** The date of a release, and what kind of date it is: a WSUS server gives a later one (`WU-48`). */
export function evidenceText(evidence: ReleaseEvidenceInfo | null): string {
	if (evidence === null) return 'Unknown';
	const date = formatUtcDate(evidence.at_ms);
	return evidence.kind === 'published' ? date : `${date} (when a WSUS server offered it)`;
}

export function updateTitle(update: OfferedUpdateInfo): string {
	return update.title === '' ? `Untitled update ${update.update_id.slice(0, 8)}` : update.title;
}

export function kbList(update: OfferedUpdateInfo): string {
	const numbers = update.kbs.map((number) => `KB${number}`).join(', ');
	if (numbers === '') return 'No KB number';
	return update.kbs_truncated ? `${numbers} and more` : numbers;
}

export function ringTotal(rings: RingCounts): number {
	return rings.canary + rings.standard + rings.critical;
}

export function pcs(count: number): string {
	return `${count.toLocaleString()} ${count === 1 ? 'PC' : 'PCs'}`;
}

/** How far an approval reaches (`WU-62`). */
export function limitText(limit: {
	through_revision: number | null;
	released_through_ms: number | null;
}): string | null {
	if (limit.through_revision !== null) return `up to revision ${limit.through_revision}`;
	if (limit.released_through_ms !== null) {
		// Microsoft names a day (`WU-48`), and a WSUS server a moment.
		const isDay = limit.released_through_ms % 86_400_000 === 0;
		return `released up to ${isDay ? formatUtcDate(limit.released_through_ms) : formatDateTime(limit.released_through_ms)}`;
	}
	return null;
}

export function limitId(limit: {
	through_revision: number | null;
	released_through_ms: number | null;
}): string {
	return `${limit.through_revision ?? ''}:${limit.released_through_ms ?? ''}`;
}

/** What to beware of when a limit is chosen (`WU-121`). Any PC can report anything. */
export function limitCaution(
	limit: ApprovalLimitInfo,
	all: ReadonlyArray<ApprovalLimitInfo>
): string | null {
	const isOnlyOne = limit.device_count === 1;
	const parts: string[] = [];
	if (isOnlyOne && all.length > 1) {
		parts.push('Only one PC reports this, and others report something else.');
	} else if (isOnlyOne) {
		parts.push('Only one PC reports this.');
	}
	if (limit.released_through_ms !== null && limit.wsus_device_count > 0) {
		parts.push(
			`${limit.wsus_device_count.toLocaleString()} of ${pcs(limit.device_count)} have this date from a WSUS server. It is later than the release, so the approval can reach further on PCs that ask Microsoft.`
		);
	}
	return parts.length > 0 ? parts.join(' ') : null;
}

/** What decided about an update on a PC (`WU-64`). */
export function causeText(cause: UpdateCause | null): string {
	if (cause === null) return 'Not known here';
	switch (cause.kind) {
		case 'never_installed':
			return 'OwnRMM never installs betas and feature updates';
		case 'unknown_classification':
			return 'Its kind is unknown';
		case 'unreadable':
			return 'Part of it could not be read on the PC';
		case 'decision':
			return `Decision for ${keyLabel(cause.key)} (${policyLevelLabel(cause.level)})`;
		case 'replaced_by':
			return `Replaced by update ${cause.update_id.slice(0, 8)}…`;
		case 'setting':
			return settingCauseText(cause.setting);
		case 'no_evidence':
			return 'It has no release date that counts';
	}
}

function settingCauseText(setting: string): string {
	switch (setting) {
		case 'ring_wait_days':
			return 'The wait of its ring';
		case 'ring_approval':
			return 'Its ring needs an approval for each update';
		case 'classifications':
			return 'Its kind is excluded by policy';
		case 'ring':
			return 'The PC has no policy with a ring yet';
		default:
			return updateSettingLabel(setting) ?? setting;
	}
}

export function attentionText(reason: AttentionReason): string {
	switch (reason) {
		case 'licence_terms':
			return 'Its licence terms are not accepted';
		case 'user_input':
			return 'It may ask the user something';
		case 'hidden_locally':
			return 'Somebody hid it on the PC';
		case 'repeated_failure':
			return 'It failed three times';
		case 'low_disk':
			return 'The system drive is too full';
	}
}

export function sourceLabel(source: SourceKind): string {
	switch (source) {
		case 'windows_update':
			return 'Windows Update';
		case 'microsoft_update':
			return 'Microsoft Update';
		case 'wsus':
			return 'A WSUS server';
		case 'other':
			return 'Another update service';
		case 'unknown':
			return 'Unknown';
	}
}

/** Why something can be missing from what a PC reported (`WU-22`). */
export function incompleteText(reason: IncompleteReason): string {
	switch (reason) {
		case 'cut':
			return 'Windows offers more updates than a report holds.';
		case 'paused':
			return 'Somebody paused updates on the PC.';
		case 'restart':
			return 'Windows waits for a restart.';
		case 'source':
			return 'The update service could not be told for certain.';
		case 'unreadable':
			return 'Part of an update could not be read on the PC.';
	}
}

export function scanResultLabel(result: ScanResult): { label: string; tone: BadgeTone } {
	const words = result.replaceAll('_', ' ');
	return {
		label: words.charAt(0).toUpperCase() + words.slice(1),
		tone: result === 'succeeded' ? 'ok' : 'warn'
	};
}

export function hresultText(code: number): string {
	return `0x${code.toString(16).toUpperCase().padStart(8, '0')}`;
}

/**
 * What a decision does to what wider levels say (`WU-96`). After a withdrawal they alone speak, and what they say is compared
 * with what counted until then.
 */
export function outerEffectText(outer: UpdateOuterEffect, isWithdrawal: boolean): string {
	if (isWithdrawal) {
		const much = { widens: 'more', narrows: 'less', same: 'as much' }[outer];
		return `After this the wider levels decide, and they allow ${much === 'as much' ? 'as much as' : `${much} than`} now.`;
	}
	switch (outer) {
		case 'widens':
			return 'It allows more than the wider levels do.';
		case 'narrows':
			return 'It allows less than the wider levels do.';
		case 'same':
			return 'It allows as much as the wider levels do.';
	}
}

export function voidedText(level: PolicyLevel): string {
	return `A locked decision at the level “${policyLevelLabel(level)}” is in force, so this one does nothing.`;
}

/**
 * The PCs that a decision does not reach, or on which it does nothing yet, in the order in which they matter. `kept` is what a
 * preview for one tenant counts beside the effect.
 */
export function notReached(effect: UpdateDecisionEffect, kept: number | null): string[] {
	const lines: string[] = [];
	const add = (count: number, words: (are: string, their: string) => string) => {
		if (count > 0) {
			lines.push(`${pcs(count)} ${count === 1 ? words('is', 'its') : words('are', 'their')}`);
		}
	};
	if (kept !== null && kept > 0) {
		lines.push(
			`${pcs(kept)} would keep ${kept === 1 ? 'its' : 'their'} present policy, because more is set for ${kept === 1 ? 'it' : 'them'} than a policy holds or part of it cannot be read. This decision would not reach ${kept === 1 ? 'it' : 'them'} until that is solved.`
		);
	}
	add(
		effect.not_judged_count,
		(are, their) =>
			`${are} not in the counts below: the server cannot read ${their} report or policy, or the policy is past a limit.`
	);
	add(
		effect.unsupported_agent_count,
		(are) => `${are} running an agent that takes no update policy yet, so nothing is sent there.`
	);
	add(
		effect.observing_count,
		(are) => `${are} under a policy that only observes, so nothing installs there.`
	);
	add(effect.without_snapshot_count, (are) => `${are} yet to report what Windows offers.`);
	add(
		effect.stale_snapshot_count,
		(are, their) => `${are} judged by an old report: ${their} last scans are missing.`
	);
	return lines;
}

/** Words for a refusal that an operator can do something about (`MT-189`). Others keep the server's own. */
export function refusalText(error: ConsoleApiError): string {
	switch (error.code) {
		case 'conflict':
			return 'Something changed since this preview: a decision, a policy or a tag, here or for all tenants. Look at a fresh preview before you decide.';
		case 'update_not_reported':
			return 'No PC reports this update with this limit any more. Look at a fresh preview and choose again.';
		case 'update_decisions_full':
			return 'There is no room for another decision. Withdraw some that are no longer needed first.';
		case 'update_policy_full':
			return 'Some PC would get more decisions than its policy has room for. Withdraw some at its site, ring, tags or tenant first.';
		case 'update_exceptions_full':
			return 'This tenant has the most exceptions that are kept.';
		case 'update_reason':
			return 'The reason needs 1 to 500 characters on one line.';
		case 'update_limit':
			return 'This limit does not go with this decision. Look at a fresh preview.';
		case 'device_revoked':
			return 'This PC has been revoked, so nothing can be decided for it.';
		case 'permission_denied':
			return 'Your role does not allow this. A locked decision is changed by an administrator of the tenant.';
		case 'rate_limited':
			return `You have several previews under way. Try again in ${error.retryAfterSeconds ?? 1} s.`;
		default:
			return error.message;
	}
}

/**
 * Whether a decision speaks about this very revision. An approval has a limit, and a hold or a decline has none (`WU-62`).
 * `depends` if that is judged by a date and each PC reports its own: one that a WSUS server gives is later (`WU-48`).
 */
export function coversUpdate(
	decision: UpdateDecisionInfo,
	update: OfferedUpdateInfo
): 'yes' | 'no' | 'depends' {
	if (decision.decision !== 'approve') return 'yes';
	if (decision.through_revision !== null) {
		return update.revision <= decision.through_revision ? 'yes' : 'no';
	}
	const { evidence } = update;
	const isReleaseDate = evidence?.kind === 'published';
	const limit = decision.released_through_ms ?? 0;
	return isReleaseDate && evidence.at_ms > limit ? 'no' : 'depends';
}

/** The decisions in force about an update, by its identifier or one of its numbers. */
export function decisionsAbout(
	update: OfferedUpdateInfo,
	decisions: ReadonlyArray<UpdateDecisionInfo>
): UpdateDecisionInfo[] {
	const keys = new Set([updateKey(update.update_id), ...update.kbs.map(kbKey)]);
	return decisions.filter((decision) => keys.has(decision.key));
}

/** Who decided: this session's operator, or the start of an identifier. */
export function whoText(operatorId: string, ownId: string | null): string {
	return operatorId === ownId ? 'You' : `Operator ${shortId(operatorId)}`;
}

// ------------------------------------------------------------------------------------------ previews

/** What the console shows of a preview, for one tenant or for all of them. */
export type DecisionPreview = {
	/** To send back, so that a decision is never made on an old look. */
	base: { tenantRevision: number; globalVersion: number } | { globalVersion: number };
	current: UpdateDecisionInfo | null;
	isInForce: boolean;
	limit: { through_revision: number | null; released_through_ms: number | null };
	outerEffect: UpdateOuterEffect | null;
	refusedBy: PolicyLevel | null;
	effect: UpdateDecisionEffect;
	/** Only for one tenant. */
	changedDevices: number | null;
	keptDevices: number | null;
	/** Only for all tenants. */
	tenants: { count: number; hasMore: boolean } | null;
};

export function tenantPreview(answer: UpdateDecisionPreviewResponse): DecisionPreview {
	return {
		base: { tenantRevision: answer.tenant_revision, globalVersion: answer.global_version },
		current: answer.decision,
		isInForce: answer.is_in_force,
		limit: answer,
		outerEffect: answer.outer_effect,
		refusedBy: answer.refused_by,
		effect: answer.effect,
		changedDevices: answer.changed_device_count,
		keptDevices: answer.kept_device_count,
		tenants: null
	};
}

export function globalPreview(answer: GlobalUpdateDecisionPreviewResponse): DecisionPreview {
	return {
		base: { globalVersion: answer.global_version },
		current: answer.decision,
		isInForce: answer.is_in_force,
		limit: answer,
		outerEffect: null,
		refusedBy: null,
		effect: answer.effect,
		changedDevices: null,
		keptDevices: null,
		tenants: { count: answer.tenant_count, hasMore: answer.has_more_tenants }
	};
}

/** Why a preview cannot be confirmed, or `null`. */
export function blockedText(
	preview: DecisionPreview,
	kind: UpdateDecisionKind | 'withdraw'
): string | null {
	if (kind === 'withdraw') return null;
	if (preview.isInForce) {
		return 'The same decision is in force already, so there is nothing to save. To give failed updates new attempts, withdraw it first.';
	}
	if (kind === 'approve' && preview.effect.limits.length === 0) {
		return 'No PC that this is for has reported this update with a release that counts, so it cannot be approved. A hold or a decline works before it arrives.';
	}
	return null;
}

export type TargetLevel = ApiPolicyTarget['level'];

/** What to know about a list of targets: that it is still loading, is cut or could not be read. */
export type ListNotes = Partial<Record<TargetLevel, string>>;

/** Makes a target of a level and what was chosen at it. `null` if nothing was. */
export function makeTarget(level: TargetLevel, id: string): ApiPolicyTarget | null {
	switch (level) {
		case 'tenant':
			return { level };
		case 'ring':
			return id === 'canary' || id === 'standard' || id === 'critical' ? { level, ring: id } : null;
		case 'site':
			return id === '' ? null : { level, site_id: id };
		case 'tag':
			return id === '' ? null : { level, tag_id: id };
		case 'device':
			return id === '' ? null : { level, device_id: id };
	}
}
