import { describe, expect, it } from 'vitest';
import { base32Decode, codeAt, stepAt } from './totp.js';

// RFC 6238, appendix B: the SHA-1 seed is the ASCII text below, and these are the last six digits
// of its eight-digit codes. ownrmm-db's own test of `TotpSeed` uses the same times.
const RFC_SEED = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

describe('a TOTP code', () => {
	it('decodes base32 with and without padding, in either letter case', () => {
		expect(base32Decode(RFC_SEED).toString('ascii')).toBe('12345678901234567890');
		expect(base32Decode('MZXW6===').toString('ascii')).toBe('foo');
		expect(base32Decode('mzxw6ytboi').toString('ascii')).toBe('foobar');
		expect(() => base32Decode('MZXW6YT1')).toThrow('not base32');
	});

	it('is the code of RFC 6238 at each of its test times', () => {
		for (const [seconds, code] of [
			[59, '287082'],
			[1_111_111_109, '081804'],
			[1_111_111_111, '050471'],
			[1_234_567_890, '005924'],
			[2_000_000_000, '279037'],
			[20_000_000_000, '353130']
		] as const) {
			expect(codeAt(RFC_SEED, stepAt(seconds * 1000)), `at ${seconds}`).toBe(code);
		}
	});

	it('changes every thirty seconds, on the second', () => {
		expect(stepAt(29_999)).toBe(0);
		expect(stepAt(30_000)).toBe(1);
		expect(stepAt(59_999)).toBe(1);
	});
});
