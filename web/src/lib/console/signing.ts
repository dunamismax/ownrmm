import type {
	Containment,
	JobSummary,
	RuleSignatureInfo,
	RuleWithdrawalInfo,
	ScriptParameter,
	SignatureWithdrawalInfo,
	SigningKeyListInfo,
	SigningRequestState,
	TenantSignedModeInfo,
	TenantSigningInfo,
	TrustChangeInfo,
	TrustChangeKind,
	TrustChangeLeftOutReason,
	TrustChangeState,
	WithdrawalPendingPc
} from '#lib/api/types.ts';

/**
 * What the console says about signed scripts (docs/spec/signed-intent.md, section 15; MT-163, MT-164).
 *
 * The console prepares a run and shows a code. It never signs, never holds a key, and is not what an
 * operator trusts: the signing tool shows them what they sign.
 */

/** Q-141: from this long before its end, a key list is called out. */
export const LIST_WARNING_MS = 30 * 24 * 60 * 60 * 1000;

/** How long a signed run may wait for a PC when nothing else is chosen: three days, so a weekend is covered. */
export const SIGNED_EXPIRES_IN_S = 259_200;

/** The largest key list file that is read (SI-52). */
export const KEY_LIST_FILE_BYTES = 256 * 1024;

/** The largest file of signed trust changes that is read (SI-96). */
export const TRUST_CHANGES_FILE_BYTES = 480 * 1024;

/** The largest file of withdrawals (SI-103). */
export const WITHDRAWALS_FILE_BYTES = 480 * 1024;

/** How long a rule's signature may be good, and what is proposed (MT-169, Q-160). */
export const RULE_SIGNATURE_DAYS = { min: 7, max: 365 };
export const RULE_SIGNATURE_DAYS_DEFAULT = 180;

/** The shortest life of a job that a signed rule for an alert may have (MT-169, item 1). */
export const SIGNED_ALERT_JOB_LIFE_S = 600;

export type SignatureStatus = 'none' | 'ended' | 'ending' | 'good';

/** SI-89: called out with 30 days left, or a third of its life when that is shorter. */
export function ruleSignatureStatus(
	signature: Pick<RuleSignatureInfo, 'signed_ms' | 'ends_ms'> | null,
	nowMs: number
): SignatureStatus {
	if (signature === null) return 'none';
	if (signature.ends_ms <= nowMs) return 'ended';
	const warning = Math.min(LIST_WARNING_MS, (signature.ends_ms - signature.signed_ms) / 3);
	return signature.ends_ms - nowMs <= warning ? 'ending' : 'good';
}

export type ListStatus = 'none' | 'ended' | 'ending' | 'good';

export function listStatus(list: SigningKeyListInfo | null, nowMs: number): ListStatus {
	if (list === null) return 'none';
	if (list.expires_ms <= nowMs) return 'ended';
	return list.expires_ms - nowMs <= LIST_WARNING_MS ? 'ending' : 'good';
}

/** Whether a run can be prepared for signing: the tenant has a list, and it has not ended. */
export function canSignRuns(signing: TenantSigningInfo | null, nowMs: number): boolean {
	const status = listStatus(signing?.key_list ?? null, nowMs);
	return status === 'good' || status === 'ending';
}

/** SI-48: a secret is typed into the signing tool, so its value never goes into a signing request. */
export function withoutSecrets(
	declared: readonly ScriptParameter[],
	values: Readonly<Record<string, string>>
): Record<string, string> {
	const secret = new Set(declared.filter((param) => param.secret).map((param) => param.name));
	return Object.fromEntries(Object.entries(values).filter(([name]) => !secret.has(name)));
}

/** What waits for the signing tool: a run, a rule, a withdrawal, or a protection-floor statement. */
export type SigningSubject =
	'run' | 'rule' | 'withdrawal' | 'protection_exceptions' | 'pc_exception' | 'remove_agent';

/** The exact `ownrmm-cli` command the operator types on their own PC (`SI-45`, `SI-118`–`SI-120`). */
export function signingCommand(subject: SigningSubject): string {
	switch (subject) {
		case 'run':
		case 'rule':
			return 'ownrmm-cli sign';
		case 'withdrawal':
			return 'ownrmm-cli signing take-back';
		case 'protection_exceptions':
			return 'ownrmm-cli signing exceptions';
		case 'pc_exception':
			return 'ownrmm-cli signing pc-exception';
		case 'remove_agent':
			return 'ownrmm-cli signing remove-agent';
	}
}

export const SIGNING_WORDS = {
	run: {
		heading: 'Sign this run on your own PC',
		use: 'Start the script',
		nothing: 'Nothing was started.',
		failed: 'The script could not be started. Try again.',
		tooLate: 'It was too late to cancel: the script is being started, or was.',
		notUsed: 'It is signed. You asked to cancel it, so it is not started from here.',
		using: 'Signed. Starting the script…',
		used: 'The script was started.'
	},
	rule: {
		heading: 'Sign this rule on your own PC',
		use: 'Switch the rule on',
		nothing: 'The rule was not changed.',
		failed: 'The rule could not be switched on. Try again.',
		tooLate: 'It was too late to cancel: the rule is being switched on, or was.',
		notUsed: 'It is signed. You asked to cancel it, so the rule is not switched on from here.',
		using: 'Signed. Switching the rule on…',
		used: 'The rule was switched on.'
	},
	// The tool's file is judged and stored when it comes, and no session has to use it (MT-211). The tool is told what
	// became of it, and this page is not.
	withdrawal: {
		heading: 'Send it from your own PC',
		use: 'Show the list',
		nothing: 'If the signing tool says that it sent something, look at the list first.',
		failed: 'The list could not be read. Refresh the page.',
		tooLate: 'It was too late to cancel: the signing tool is handing it in, or has.',
		notUsed: 'The signing tool has handed it in.',
		using: 'The signing tool has handed it in.',
		used: 'The signing tool has handed it in.'
	},
	protection_exceptions: {
		heading: 'Sign the tenant protection exceptions list on your own PC',
		use: 'Store exceptions list',
		nothing: 'No protection exceptions were stored.',
		failed: 'The signed exceptions list could not be stored. Try again.',
		tooLate: 'It was too late to cancel: the exceptions list is being stored, or was.',
		notUsed: 'It is signed. You asked to cancel it, so the list was not stored from here.',
		using: 'Signed. Storing the protection exceptions list…',
		used: 'Protection exceptions list stored.'
	},
	pc_exception: {
		heading: 'Sign this per-PC policy exception on your own PC',
		use: 'Attach exception to this PC',
		nothing: 'No exception was attached to this PC.',
		failed: 'The signed exception could not be attached. Try again.',
		tooLate: 'It was too late to cancel: the exception is being attached, or was.',
		notUsed: 'It is signed. You asked to cancel it, so it was not attached from here.',
		using: 'Signed. Attaching the exception to this PC…',
		used: 'Signed exception attached to this PC.'
	},
	remove_agent: {
		heading: 'Sign agent removal on your own PC',
		use: 'Send signed removal',
		nothing: 'No removal request was sent.',
		failed: 'The signed removal request could not be sent. Try again.',
		tooLate: 'It was too late to cancel: the removal request is being sent, or was.',
		notUsed: 'It is signed. You asked to cancel it, so the removal was not sent from here.',
		using: 'Signed. Sending the signed agent removal…',
		used: 'Signed agent removal requested.'
	}
} as const satisfies Record<SigningSubject, Record<string, string>>;

export function describeSigningState(
	state: SigningRequestState,
	subject: SigningSubject = 'run'
): string {
	switch (state) {
		case 'waiting':
			return 'Waiting for the signing tool.';
		case 'opened':
			return 'The signing tool has it. Read it there and sign. If you left the tool, type the same code again.';
		case 'signed':
			return SIGNING_WORDS[subject].using;
		case 'ran':
			return SIGNING_WORDS[subject].used;
	}
}

/** What the check on the PC refused a script for, in words (SI-30, MT-167). `null` for a word this console does not know. */
export function describeCheck(reason: string, detail: string | null): string | null {
	switch (reason) {
		case 'unsigned':
			return 'No operator had signed it.';
		case 'malformed':
		case 'bad_signature':
			return 'Its signature is not valid.';
		case 'unknown_signer':
			return "Whoever signed it is not on the PC's list of signing keys.";
		case 'unsupported':
			return 'This version of the agent cannot check what was signed. Update the agent.';
		case 'wrong_tenant':
			return 'It was signed for another tenant.';
		case 'wrong_device':
			return 'It was signed for another PC.';
		case 'wrong_hostname':
			return 'The PC has another name now than the one the signer saw. Sign it again.';
		case 'signed_in_future':
			return 'It was signed on a PC whose clock is ahead.';
		case 'expired':
			return detail === 'wall'
				? "The signature had ended by the PC's own clock. Check that clock."
				: 'The signature had ended.';
		case 'already_used':
			return 'This signature was used before. It starts a script once, and a rule once for each time or device.';
		case 'withdrawn':
			return 'The signature was taken back.';
		case 'too_old':
			return 'It was signed before the time from which this PC accepts signatures. Sign it again.';
		case 'mismatch':
			return 'What the server sent is not what the operator signed.';
		case 'superseded':
			return 'The PC has already run this rule under a newer signature.';
		case 'outside_times':
			return 'It was not one of the times that were signed for this rule, or the PC came back too late for it.';
		case 'clocks_differ':
			return "The PC's clock and the server's differ by more than 10 minutes. The PC runs no rule until they agree. Check the PC's clock.";
		case 'not_yet':
			return 'Its time has not come yet by both clocks.';
		case 'too_often':
			return 'It ran as often as its signature allows. It waits until it may run again.';
		case 'no_room':
			return 'The PC remembers as many rules as it can. It runs no further one until an old one has ended.';
		case 'on_probation':
			return 'The agent was just updated and is still being checked. It runs rules after that.';
		case 'no_key_list':
			return 'The PC has no list of signing keys yet. The server sends it by itself.';
		case 'no_time':
			return 'The PC does not know the time from the server yet.';
		case 'key_list_expired':
			return "The PC's list of signing keys has ended. The root holder has to sign a new one.";
		default:
			return null;
	}
}

/** Every state of SI-38, the ones that need somebody first. Only the last is a PC that checks signatures. */
export const CONTAINMENT_STATES = [
	'needs_repair',
	'other_anchor',
	'no_key_list',
	'not_enforcing',
	'unknown',
	'not_in_mode',
	'contained'
] as const satisfies readonly Containment[];

export type ContainmentText = {
	label: string;
	detail: string;
	tone: 'neutral' | 'ok' | 'warn' | 'critical';
};

/** What a PC's state means, in the words of somebody who runs scripts on it (SI-38, SI-42). */
export function describeContainment(state: Containment): ContainmentText {
	switch (state) {
		case 'unknown':
			return {
				label: 'Has not said',
				detail:
					'The PC has not said whether it is in signed-script mode. Its agent may be an older version, or has not connected since the server was updated.',
				tone: 'neutral'
			};
		case 'not_in_mode':
			return {
				label: 'Not in signed-script mode',
				detail: 'The PC runs what this server sends, signed or not.',
				tone: 'neutral'
			};
		case 'needs_repair':
			return {
				label: 'Needs somebody at the PC',
				detail:
					'The PC is in signed-script mode, but it cannot read what it trusts, or its clock was far ahead when it joined. It runs no script from this server. An administrator starts a new record on the PC.',
				tone: 'critical'
			};
		case 'other_anchor':
			return {
				label: 'Trusts another root key',
				detail:
					"The PC trusts another root key than this tenant's. It runs no script that is signed with this tenant's keys.",
				tone: 'critical'
			};
		case 'not_enforcing':
			return {
				label: 'Agent too old to check signatures',
				detail:
					"The PC holds this tenant's root key, but this version of its agent cannot check a signature. It refuses every script until the agent is updated.",
				tone: 'warn'
			};
		case 'no_key_list':
			return {
				label: 'No list of signing keys that is good now',
				detail: 'The PC runs no script until it has one. The server sends the list by itself.',
				tone: 'warn'
			};
		case 'contained':
			return {
				label: 'Runs only signed scripts',
				detail: 'The PC says that it runs only what an operator of this tenant has signed.',
				tone: 'ok'
			};
	}
}

/** The states that some PC is in, with how many there are. */
export function containmentCounts(
	info: TenantSignedModeInfo
): { state: Containment; count: number }[] {
	return CONTAINMENT_STATES.map((state) => ({ state, count: info[state] })).filter(
		({ count }) => count > 0
	);
}

/** What a trust change does to a PC (SI-7). */
export function describeTrustChangeKind(kind: TrustChangeKind): string {
	return kind === 'leave' ? 'Leaves signed-script mode' : 'Trusts another root key';
}

/** Every state of MT-175, the ones that need somebody first. */
export const TRUST_CHANGE_STATES = [
	'refused',
	'held_back',
	'overtaken',
	'ended',
	'waiting',
	'carried_out'
] as const satisfies readonly TrustChangeState[];

export const TRUST_CHANGE_STATE_WORDS = {
	refused: { label: 'Refused', tone: 'critical' },
	held_back: { label: 'Held back', tone: 'warn' },
	overtaken: { label: 'No longer fits', tone: 'warn' },
	ended: { label: 'Ended', tone: 'warn' },
	waiting: { label: 'Waiting', tone: 'neutral' },
	carried_out: { label: 'Carried out', tone: 'ok' }
} as const satisfies Record<TrustChangeState, { label: string; tone: ContainmentText['tone'] }>;

/** What a PC's change stands at, and what to do about it. It goes by what the PC reported (MT-175). */
export function describeTrustChange(
	change: Pick<TrustChangeInfo, 'state' | 'sent_ms' | 'reason' | 'detail'>
): string {
	const why = change.reason === null ? null : describeTrustRefusal(change.reason, change.detail);
	switch (change.state) {
		case 'waiting':
			if (why !== null) return `${why} The server tries again.`;
			return change.sent_ms === null
				? 'The PC gets it as soon as it is connected.'
				: 'It was sent, and the PC has not said yet that it carried it out.';
		case 'held_back':
			return "This tenant's list of signing keys is not one of the new root key that is good now. The PC would run nothing, so the change is not sent. Upload that list.";
		case 'refused':
			return why ?? 'The PC did not take it.';
		case 'ended':
			return 'The PC did not carry it out before it ended. The root holder signs a new one.';
		case 'overtaken':
			return 'The PC has left the mode, trusts another root key by now, or took another change.';
		case 'carried_out':
			return 'The PC says that it has carried it out.';
	}
}

function describeTrustRefusal(reason: string, detail: string | null): string {
	switch (reason) {
		case 'stale_serial':
			return 'The PC has taken a change with a higher number. The clock of the PC that signed was behind, or another copy of the root key signed since.';
		case 'not_in_mode':
			return 'The PC is not in signed-script mode.';
		case 'no_record':
			return 'The PC could not read what it trusts.';
		case 'not_stored':
			return 'The PC could not write it to its disk.';
		case 'no_time':
			return 'The PC did not know the time yet.';
		case 'unknown_signer':
		case 'bad_signature':
			return 'The PC trusts another root key than the one that signed.';
		case 'expired':
			return detail === 'wall'
				? "By the PC's own clock it has ended. Check that clock."
				: 'For the PC it has ended.';
		case 'signed_in_future':
			return "It was signed later than the PC's clock says it is now. Check that clock.";
		default:
			return describeCheck(reason, detail) ?? 'The PC did not take it.';
	}
}

/** Why one PC's change was not stored (MT-174, item 3). */
export function describeLeftOut(reason: TrustChangeLeftOutReason): string {
	switch (reason) {
		case 'no_such_pc':
			return 'This tenant has no such PC, or its agent was removed.';
		case 'wrong_device':
			return 'The PC has another key now. Was it installed again?';
		case 'not_in_mode':
			return 'The PC says that it is not in signed-script mode.';
		case 'no_record':
			return 'The PC says that it cannot read what it trusts. That takes an administrator at the PC.';
		case 'other_root':
			return 'The PC says that it trusts another root key than the one that signed.';
		case 'too_old':
			return 'It was signed before the time from which the PC accepts signatures. Sign it again.';
		case 'stale_serial':
			return 'The PC has taken this change or a later one, or a later one is stored. If neither is so, the clock of the PC that signed was behind.';
		case 'wrong_hostname':
			return 'The PC has another name now. Make a new file of PCs and sign again.';
	}
}

/** `1 PC` or `3 PCs`. */
const pcs = (count: number) => (count === 1 ? '1 PC' : `${count} PCs`);

/** What was taken back (MT-177, item 5). The names are what this server knows. */
export function describeWithdrawn(
	withdrawal: Pick<SignatureWithdrawalInfo, 'rule_id' | 'name'>
): string {
	if (withdrawal.rule_id !== null)
		return withdrawal.name === null
			? 'A rule that this server does not know'
			: `The rule ${withdrawal.name}`;
	return withdrawal.name === null
		? 'A script on a PC without a name'
		: `A script on ${withdrawal.name}`;
}

/** Which PCs have a withdrawal, by their own word (MT-177, item 5; SI-38; SI-105). */
export function describeWithdrawalReach(
	withdrawal: Pick<
		SignatureWithdrawalInfo,
		'accepted' | 'pending' | 'outside' | 'unknown' | 'other_tenant' | 'signer'
	>
): { label: string; tone: ContainmentText['tone']; more: string } {
	const { accepted, pending, outside, unknown, other_tenant, signer } = withdrawal;
	const clauses: string[] = [];
	if (unknown > 0) {
		const unknownClause = `${pcs(unknown)} ${unknown === 1 ? 'has' : 'have'} not said whether ${unknown === 1 ? 'it is' : 'they are'} in signed-script mode.`;
		clauses.push(
			pending === 0 && signer === null
				? `${unknownClause} The key that signed this has left the list, so any of them that are in the mode would not be sent it. Take it back once more with another key.`
				: unknownClause
		);
	}
	if (other_tenant > 0) {
		clauses.push(
			`${pcs(other_tenant)} ${other_tenant === 1 ? 'trusts' : 'trust'} another tenant's anchor, so this withdrawal is not sent there.`
		);
	}
	if (outside > 0) {
		clauses.push(
			`${pcs(outside)} ${outside === 1 ? 'is' : 'are'} not in signed-script mode and ${outside === 1 ? 'checks' : 'check'} no signature. Only this server keeps it from running there.`
		);
	}
	const more = clauses.join(' ');
	if (pending > 0 && signer === null)
		return {
			label: 'Not sent',
			tone: 'critical',
			more: `The key that signed this has left the list, so ${pcs(pending)} would refuse it. Take it back once more with another key. ${more}`.trim()
		};
	if (pending > 0)
		return { label: `${accepted} of ${pcs(accepted + pending)} have it`, tone: 'warn', more };
	if (accepted > 0 && unknown === 0 && other_tenant === 0)
		return { label: accepted === 1 ? '1 PC has it' : `${accepted} PCs have it`, tone: 'ok', more };
	if (accepted > 0)
		return {
			label: accepted === 1 ? '1 PC has it' : `${accepted} PCs have it`,
			tone: unknown > 0 && signer === null ? 'critical' : 'warn',
			more
		};
	if (unknown > 0)
		return {
			label: unknown === 1 ? '1 PC has not said' : `${unknown} PCs have not said`,
			tone: signer === null ? 'critical' : 'warn',
			more
		};
	if (other_tenant > 0)
		return {
			label:
				other_tenant === 1
					? '1 PC trusts another tenant'
					: `${other_tenant} PCs trust another tenant`,
			tone: 'warn',
			more
		};
	if (outside > 0) return { label: 'No PC checks it', tone: 'neutral', more };
	return { label: 'No active PCs', tone: 'neutral', more: '' };
}

/** Why a PC does not have a withdrawal yet (PR-208). */
export function describePending(pc: Pick<WithdrawalPendingPc, 'reason'>): string {
	switch (pc.reason) {
		case null:
			return 'gets it as soon as it is connected';
		case 'unknown_signer':
		case 'bad_signature':
			return 'does not know the key that signed it';
		case 'no_key_list':
			return 'has no list of signing keys yet';
		case 'malformed':
			return 'has an agent that is too old for this';
		case 'no_room':
			return 'remembers too many rules already';
		default:
			return describeTrustRefusal(pc.reason, null).replace(/\.$/, '');
	}
}

export type JobSignatureView =
	| { state: 'signed'; signer: string; keyId: string }
	| { state: 'signed_removed'; keyId: string }
	| { state: 'unsigned' }
	| { state: 'not_applicable' };

/** How a job's durable script signer provenance is presented (MT-279). */
export function describeJobSignature(
	job: Pick<JobSummary, 'kind' | 'signed_key_id' | 'signed_signer'>
): JobSignatureView {
	if (job.kind !== 'script') return { state: 'not_applicable' };
	if (job.signed_key_id !== null && job.signed_key_id !== undefined) {
		if (job.signed_signer !== null && job.signed_signer !== undefined) {
			return { state: 'signed', signer: job.signed_signer, keyId: job.signed_key_id };
		}
		return { state: 'signed_removed', keyId: job.signed_key_id };
	}
	return { state: 'unsigned' };
}

export type WalkthroughStepStatus = 'done' | 'next' | 'pending';

/** Progress across the four first-operator signed-script setup stages (MT-277 item 6). */
export function walkthroughStepStatuses(
	hasKeyList: boolean,
	containedCount: number | null
): {
	rootKey: WalkthroughStepStatus;
	keyList: WalkthroughStepStatus;
	enrollPc: WalkthroughStepStatus;
	firstScript: WalkthroughStepStatus;
} {
	const hasContained = containedCount !== null && containedCount > 0;
	return {
		rootKey: hasKeyList ? 'done' : 'next',
		keyList: hasKeyList ? 'done' : 'pending',
		enrollPc: hasContained ? 'done' : hasKeyList ? 'next' : 'pending',
		firstScript: hasKeyList && hasContained ? 'next' : 'pending'
	};
}

/** What became of a rule whose signature was taken back (MT-178, item 2). */
export function describeRuleWithdrawal(rule: RuleWithdrawalInfo): string {
	const name = rule.name ?? 'The rule';
	switch (rule.outcome) {
		case 'stopped':
			return `${name} is stopped. It needs a new signature to run again.`;
		case 'dropped':
			return `${name} was not running, and has no signature now.`;
		case 'unsigned':
			return `${name} runs on: it had no signature here. Disable it in Rules to stop it.`;
		case 'later':
			return `${name} runs on. It was signed again after this was taken back. To stop it, take it back once more.`;
		case 'unknown':
			return 'This server does not know the rule. Its PCs are told all the same.';
	}
}
