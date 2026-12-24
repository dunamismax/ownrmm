import type {
	Containment,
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

export function describeSigningState(state: SigningRequestState): string {
	switch (state) {
		case 'waiting':
			return 'Waiting for the signing tool.';
		case 'opened':
			return 'The signing tool has it. Read it there and sign. If you left the tool, type the same code again.';
		case 'signed':
			return 'Signed. Starting the script…';
		case 'ran':
			return 'The script was started.';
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
			return 'It was signed for a newer version of the agent.';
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
			return 'This signature was used before. A signature starts a script once.';
		case 'withdrawn':
			return 'The signature was taken back.';
		case 'too_old':
			return 'It was signed before the time from which this PC accepts signatures. Sign it again.';
		case 'mismatch':
			return 'What the server sent is not what the operator signed.';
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
