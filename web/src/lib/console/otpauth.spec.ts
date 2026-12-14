import { describe, expect, it } from 'vitest';
import { buildOtpAuthUri, formatBase32Secret } from './otpauth.ts';

describe('otpauth URI builder (OA-31)', () => {
	it('builds a valid RFC 6238 SHA1 6-digit 30s otpauth URI in memory', () => {
		const uri = buildOtpAuthUri('alice+ops@example.test', 'jbsw y3dp ehpk 3pxp');
		expect(uri).toBe(
			'otpauth://totp/OwnRMM:alice%2Bops%40example.test?secret=JBSWY3DPEHPK3PXP&issuer=OwnRMM&algorithm=SHA1&digits=6&period=30'
		);
	});

	it('formats base32 secrets in four-character groups', () => {
		expect(formatBase32Secret('jbswy3dpehpk3pxp')).toBe('JBSW Y3DP EHPK 3PXP');
	});
});
