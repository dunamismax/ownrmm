import { describe, expect, it } from 'vitest';
import type {
	ScriptParameter,
	SigningKeyListInfo,
	TrustChangeInfo,
	SignatureWithdrawalInfo
} from '#lib/api/types.ts';
import {
	canSignRuns,
	ruleSignatureStatus,
	CONTAINMENT_STATES,
	containmentCounts,
	describeCheck,
	describeContainment,
	describeJobSignature,
	describeLeftOut,
	describePending,
	describeRuleWithdrawal,
	describeSigningState,
	describeTrustChange,
	describeWithdrawalReach,
	describeWithdrawn,
	listStatus,
	signingCommand,
	walkthroughStepStatuses,
	withoutSecrets
} from './signing.ts';

const NOW = Date.UTC(2026, 11, 23);
const DAY = 24 * 60 * 60 * 1000;

const list = (expiresMs: number): SigningKeyListInfo => ({
	serial: 1,
	signed_ms: NOW - DAY,
	expires_ms: expiresMs,
	keys: [],
	envelope: '{}'
});

describe('a key list (MT-163, Q-141)', () => {
	it('is called out 30 days before its end and is worth nothing at its end', () => {
		expect(listStatus(null, NOW)).toBe('none');
		expect(listStatus(list(NOW + 31 * DAY), NOW)).toBe('good');
		expect(listStatus(list(NOW + 30 * DAY), NOW)).toBe('ending');
		expect(listStatus(list(NOW + 1), NOW)).toBe('ending');
		expect(listStatus(list(NOW), NOW)).toBe('ended');
	});

	it('lets runs be signed while it lasts', () => {
		const signing = (key_list: SigningKeyListInfo | null) => ({
			signed_script_mode: false,
			key_list
		});
		expect(canSignRuns(null, NOW)).toBe(false);
		expect(canSignRuns(signing(null), NOW)).toBe(false);
		expect(canSignRuns(signing(list(NOW)), NOW)).toBe(false);
		expect(canSignRuns(signing(list(NOW + 1)), NOW)).toBe(true);
	});
});

describe('a signing request (SI-48, MT-164)', () => {
	it('never carries a secret, whatever was typed', () => {
		const declared = [
			{ name: 'SERVICE', type: 'string', description: '', required: true, secret: false },
			{ name: 'PASSWORD', type: 'string', description: '', required: true, secret: true }
		] as ScriptParameter[];
		expect(withoutSecrets(declared, { SERVICE: 'Spooler', PASSWORD: 'typed anyway' })).toEqual({
			SERVICE: 'Spooler'
		});
	});

	it('says in plain words how far it is', () => {
		for (const state of ['waiting', 'opened', 'signed', 'ran'] as const) {
			expect(describeSigningState(state)).toMatch(/\.$|…$/);
		}
	});
});

describe('why a PC did not run a script (SI-30, MT-167)', () => {
	const FINAL = [
		'unsigned',
		'malformed',
		'unknown_signer',
		'bad_signature',
		'unsupported',
		'wrong_tenant',
		'wrong_device',
		'wrong_hostname',
		'signed_in_future',
		'expired',
		'already_used',
		'withdrawn',
		'too_old',
		'mismatch',
		'superseded',
		'outside_times'
	];
	const PASSES = [
		'no_key_list',
		'no_time',
		'key_list_expired',
		'on_probation',
		'clocks_differ',
		'not_yet',
		'too_often',
		'no_room'
	];

	it('has a sentence for each reason that ends a job', () => {
		for (const reason of FINAL) expect(describeCheck(reason, null), reason).toMatch(/\.$/);
		expect(describeCheck('expired', 'wall')).toContain('clock');
		expect(describeCheck('expired', 'server')).not.toContain('clock');
	});

	it('has a sentence for each reason that can pass, while the job waits (MT-172)', () => {
		for (const reason of PASSES) expect(describeCheck(reason, null), reason).toMatch(/\.$/);
		const all = [...FINAL, ...PASSES].map((reason) => describeCheck(reason, null));
		// Two words say one thing: the signature is not valid.
		expect(new Set(all).size).toBe(all.length - 1);
	});

	it('makes up no sentence for a word it does not know: the PC chose it', () => {
		expect(describeCheck('<b>anything</b>', null)).toBeNull();
	});
});

describe('what the PCs say (SI-38, MT-165)', () => {
	it('calls only a contained PC good, and says of the others what they do with a script', () => {
		const texts = CONTAINMENT_STATES.map((state) => [state, describeContainment(state)] as const);
		expect(new Set(texts.map(([, text]) => text.label)).size).toBe(7);
		expect(texts.filter(([, text]) => text.tone === 'ok').map(([state]) => state)).toEqual([
			'contained'
		]);
		// SI-42: a PC that holds the root key and cannot check a signature runs nothing.
		expect(describeContainment('not_enforcing').detail).toContain('refuses every script');
	});

	it('counts each state that some PC is in, and leaves out the ones with an older list', () => {
		const info = {
			unknown: 2,
			not_in_mode: 0,
			needs_repair: 1,
			other_anchor: 0,
			not_enforcing: 0,
			no_key_list: 0,
			contained: 4,
			older_list: 3,
			protection_enforced: 0
		};
		expect(containmentCounts(info)).toEqual([
			{ state: 'needs_repair', count: 1 },
			{ state: 'unknown', count: 2 },
			{ state: 'contained', count: 4 }
		]);
	});
});

describe('the signature of a rule (SI-89, MT-169)', () => {
	const DAY = 24 * 60 * 60 * 1000;
	const lasts = (days: number) => ({ signed_ms: 0, ends_ms: days * DAY });

	it('is called out with 30 days left, or a third of its life when that is shorter', () => {
		expect(ruleSignatureStatus(null, 0)).toBe('none');
		expect(ruleSignatureStatus(lasts(180), 150 * DAY - 1)).toBe('good');
		expect(ruleSignatureStatus(lasts(180), 150 * DAY)).toBe('ending');
		expect(ruleSignatureStatus(lasts(9), 6 * DAY - 1)).toBe('good');
		expect(ruleSignatureStatus(lasts(9), 6 * DAY)).toBe('ending');
		expect(ruleSignatureStatus(lasts(9), 9 * DAY)).toBe('ended');
	});

	it('speaks of the rule and not of a run', () => {
		expect(describeSigningState('ran')).toBe('The script was started.');
		expect(describeSigningState('ran', 'rule')).toBe('The rule was switched on.');
		expect(describeSigningState('signed', 'rule')).not.toContain('script');
	});
});

describe('trust changes (MT-174, MT-175)', () => {
	const change = (edit: Partial<TrustChangeInfo>) =>
		describeTrustChange({ state: 'waiting', sent_ms: null, reason: null, detail: null, ...edit });

	it('says what each state means for the PC', () => {
		expect(change({})).toBe('The PC gets it as soon as it is connected.');
		expect(change({ sent_ms: 1 })).toContain('has not said yet');
		expect(change({ state: 'held_back' })).toContain('Upload that list');
		expect(change({ state: 'overtaken' })).toContain('trusts another root key by now');
		expect(change({ state: 'carried_out' })).toBe('The PC says that it has carried it out.');
	});

	it('names every reason a PC can give, and one that it does not know', () => {
		const reasons = [
			'stale_serial',
			'not_in_mode',
			'no_record',
			'not_stored',
			'no_time',
			'unknown_signer',
			'bad_signature',
			'expired',
			'signed_in_future',
			'wrong_hostname',
			'wrong_device',
			'wrong_tenant',
			'too_old',
			'malformed',
			'unsupported'
		];
		const fallback = change({ state: 'refused', reason: 'something_new' });
		expect(fallback).toBe('The PC did not take it.');
		for (const reason of reasons) {
			expect(change({ state: 'refused', reason }), reason).not.toBe(fallback);
		}
		expect(change({ reason: 'expired', detail: 'wall' })).toContain('Check that clock');
	});

	it('has words for every reason to leave a PC out', () => {
		const reasons = [
			'no_such_pc',
			'wrong_device',
			'not_in_mode',
			'no_record',
			'other_root',
			'too_old',
			'stale_serial',
			'wrong_hostname'
		] as const;
		expect(new Set(reasons.map(describeLeftOut)).size).toBe(reasons.length);
	});
});

describe('what was taken back', () => {
	const reach = (edit: Partial<SignatureWithdrawalInfo>) =>
		describeWithdrawalReach({
			accepted: 0,
			pending: 0,
			outside: 0,
			unknown: 0,
			other_tenant: 0,
			signer: 'Ada',
			...edit
		});

	it('counts only the PCs that say that they have it, and never calls a script stopped', () => {
		expect(reach({ accepted: 2, pending: 3 })).toEqual({
			label: '2 of 5 PCs have it',
			tone: 'warn',
			more: ''
		});
		expect(reach({ accepted: 1 })).toEqual({ label: '1 PC has it', tone: 'ok', more: '' });
		expect(reach({ accepted: 4 })).toEqual({ label: '4 PCs have it', tone: 'ok', more: '' });
		expect(reach({ accepted: 2, outside: 1 })).toEqual({
			label: '2 PCs have it',
			tone: 'ok',
			more: '1 PC is not in signed-script mode and checks no signature. Only this server keeps it from running there.'
		});
		expect(reach({ accepted: 2, signer: null }).tone).toBe('ok');
		expect(reach({ outside: 1 })).toEqual({
			label: 'No PC checks it',
			tone: 'neutral',
			more: '1 PC is not in signed-script mode and checks no signature. Only this server keeps it from running there.'
		});
		expect(reach({ outside: 2 }).more).toBe(
			'2 PCs are not in signed-script mode and check no signature. Only this server keeps it from running there.'
		);
		expect(reach({})).toEqual({ label: 'No active PCs', tone: 'neutral', more: '' });
		expect(reach({ signer: null })).toEqual({ label: 'No active PCs', tone: 'neutral', more: '' });
	});

	it('partitions unknown and foreign-tenant PCs with escalated tones (MT-177, SI-38)', () => {
		// Pending with removed signer stays critical and appends unknown/other_tenant/outside clauses without duplicating removed-key advice.
		const notSent = reach({
			pending: 2,
			unknown: 1,
			other_tenant: 1,
			outside: 1,
			signer: null
		});
		expect(notSent).toEqual({
			label: 'Not sent',
			tone: 'critical',
			more: "The key that signed this has left the list, so 2 PCs would refuse it. Take it back once more with another key. 1 PC has not said whether it is in signed-script mode. 1 PC trusts another tenant's anchor, so this withdrawal is not sent there. 1 PC is not in signed-script mode and checks no signature. Only this server keeps it from running there."
		});

		// Pending with active signer includes secondary clauses.
		expect(reach({ accepted: 1, pending: 1, unknown: 2, other_tenant: 2 })).toEqual({
			label: '1 of 2 PCs have it',
			tone: 'warn',
			more: "2 PCs have not said whether they are in signed-script mode. 2 PCs trust another tenant's anchor, so this withdrawal is not sent there."
		});

		// Accepted alongside unknown or other_tenant downgrades from ok to warn (or critical when unknown + signer null).
		expect(reach({ accepted: 1, unknown: 1 })).toEqual({
			label: '1 PC has it',
			tone: 'warn',
			more: '1 PC has not said whether it is in signed-script mode.'
		});
		expect(reach({ accepted: 2, unknown: 1, signer: null })).toEqual({
			label: '2 PCs have it',
			tone: 'critical',
			more: '1 PC has not said whether it is in signed-script mode. The key that signed this has left the list, so any of them that are in the mode would not be sent it. Take it back once more with another key.'
		});
		expect(reach({ accepted: 1, other_tenant: 1, signer: null })).toEqual({
			label: '1 PC has it',
			tone: 'warn',
			more: "1 PC trusts another tenant's anchor, so this withdrawal is not sent there."
		});

		// Unknown without accepted/pending.
		expect(reach({ unknown: 1 })).toEqual({
			label: '1 PC has not said',
			tone: 'warn',
			more: '1 PC has not said whether it is in signed-script mode.'
		});
		expect(reach({ unknown: 3, other_tenant: 2, outside: 1, signer: null })).toEqual({
			label: '3 PCs have not said',
			tone: 'critical',
			more: "3 PCs have not said whether they are in signed-script mode. The key that signed this has left the list, so any of them that are in the mode would not be sent it. Take it back once more with another key. 2 PCs trust another tenant's anchor, so this withdrawal is not sent there. 1 PC is not in signed-script mode and checks no signature. Only this server keeps it from running there."
		});

		// Other tenant without accepted/pending/unknown.
		expect(reach({ other_tenant: 1 })).toEqual({
			label: '1 PC trusts another tenant',
			tone: 'warn',
			more: "1 PC trusts another tenant's anchor, so this withdrawal is not sent there."
		});
		expect(reach({ other_tenant: 2, outside: 2, signer: null })).toEqual({
			label: '2 PCs trust another tenant',
			tone: 'warn',
			more: "2 PCs trust another tenant's anchor, so this withdrawal is not sent there. 2 PCs are not in signed-script mode and check no signature. Only this server keeps it from running there."
		});
	});

	it('has words for every reason and every outcome', () => {
		const reasons = [
			null,
			'unknown_signer',
			'no_key_list',
			'malformed',
			'no_room',
			'no_time',
			'no_record',
			'not_stored',
			'signed_in_future'
		];
		const words = reasons.map((reason) => describePending({ reason }));
		expect(new Set(words).size).toBe(reasons.length);
		expect(words.every((text) => !text.endsWith('.'))).toBe(true);
		const outcomes = (['stopped', 'dropped', 'unsigned', 'later', 'unknown'] as const).map(
			(outcome) => describeRuleWithdrawal({ rule_id: 'r', name: 'Nightly', outcome })
		);
		expect(new Set(outcomes).size).toBe(5);
		expect(describeWithdrawn({ rule_id: null, name: 'LAB-1' })).toBe('A script on LAB-1');
		expect(describeWithdrawn({ rule_id: 'r', name: null })).toContain('does not know');
	});
});

describe('durable job signer provenance (MT-279)', () => {
	it('classifies signed, removed-key, unsigned, and non-script jobs', () => {
		expect(
			describeJobSignature({
				kind: 'script',
				signed_key_id: '0123456789abcdef',
				signed_signer: 'Ada <img src=x>'
			})
		).toEqual({
			state: 'signed',
			signer: 'Ada <img src=x>',
			keyId: '0123456789abcdef'
		});
		expect(
			describeJobSignature({
				kind: 'script',
				signed_key_id: '0123456789abcdef',
				signed_signer: null
			})
		).toEqual({
			state: 'signed_removed',
			keyId: '0123456789abcdef'
		});
		expect(
			describeJobSignature({
				kind: 'script',
				signed_key_id: null,
				signed_signer: null
			})
		).toEqual({ state: 'unsigned' });
		expect(
			describeJobSignature({
				kind: 'install_updates',
				signed_key_id: null,
				signed_signer: null
			})
		).toEqual({ state: 'not_applicable' });
		expect(
			describeJobSignature({
				kind: 'restart',
				signed_key_id: null,
				signed_signer: null
			})
		).toEqual({ state: 'not_applicable' });
	});
});

describe('first-operator signed-script walkthrough (MT-277 item 6)', () => {
	it('advances step statuses as key list and contained PCs become available', () => {
		expect(walkthroughStepStatuses(false, null)).toEqual({
			rootKey: 'next',
			keyList: 'pending',
			enrollPc: 'pending',
			firstScript: 'pending'
		});
		expect(walkthroughStepStatuses(true, null)).toEqual({
			rootKey: 'done',
			keyList: 'done',
			enrollPc: 'next',
			firstScript: 'pending'
		});
		expect(walkthroughStepStatuses(true, 0)).toEqual({
			rootKey: 'done',
			keyList: 'done',
			enrollPc: 'next',
			firstScript: 'pending'
		});
		expect(walkthroughStepStatuses(true, 1)).toEqual({
			rootKey: 'done',
			keyList: 'done',
			enrollPc: 'done',
			firstScript: 'next'
		});
		expect(walkthroughStepStatuses(false, 2)).toEqual({
			rootKey: 'next',
			keyList: 'pending',
			enrollPc: 'done',
			firstScript: 'pending'
		});
	});
});

describe('protection-floor signing subjects (MT-288, SI-118 to SI-120)', () => {
	it('maps each protection subject to its exact CLI command and state wording', () => {
		expect(signingCommand('run')).toBe('ownrmm-cli sign');
		expect(signingCommand('rule')).toBe('ownrmm-cli sign');
		expect(signingCommand('withdrawal')).toBe('ownrmm-cli signing take-back');
		expect(signingCommand('protection_exceptions')).toBe('ownrmm-cli signing exceptions');
		expect(signingCommand('pc_exception')).toBe('ownrmm-cli signing pc-exception');
		expect(signingCommand('remove_agent')).toBe('ownrmm-cli signing remove-agent');

		for (const subject of ['protection_exceptions', 'pc_exception', 'remove_agent'] as const) {
			for (const state of ['waiting', 'opened', 'signed', 'ran'] as const) {
				expect(describeSigningState(state, subject)).toMatch(/\.$|…$/);
			}
		}
	});
});
