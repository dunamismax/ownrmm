import type {
	ScriptParameter,
	SigningKeyListInfo,
	SigningRequestState,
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
