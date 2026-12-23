import { describe, expect, it } from 'vitest';
import type { ScriptParameter, SigningKeyListInfo } from '#lib/api/types.ts';
import { canSignRuns, describeSigningState, listStatus, withoutSecrets } from './signing.ts';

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
