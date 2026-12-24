import type {
	Containment,
	RuleSignatureInfo,
	ScriptParameter,
	SigningKeyListInfo,
	SigningRequestState,
	TenantSignedModeInfo,
	TenantSigningInfo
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

/** What waits for a signature: a run of a script, once on each device, or a rule. */
export type SigningSubject = 'run' | 'rule';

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
