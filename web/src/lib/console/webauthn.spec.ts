import { describe, expect, it } from 'vitest';
import {
	base64UrlToBytes,
	bytesToBase64Url,
	describeWebAuthnError,
	serializeCredential
} from './webauthn.ts';

describe('WebAuthn helpers', () => {
	it('round-trips base64url without padding (PR-13)', () => {
		const raw = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255]);
		const encoded = bytesToBase64Url(raw);
		expect(encoded).not.toContain('=');
		expect(encoded).not.toContain('+');
		expect(encoded).not.toContain('/');
		expect([...base64UrlToBytes(encoded)]).toEqual([...raw]);
	});

	it('drops null authenticatorAttachment from toJSON() to satisfy OA-46/OA-61', () => {
		const fake = {
			toJSON: () => ({
				id: 'abc',
				rawId: 'abc',
				type: 'public-key',
				authenticatorAttachment: null,
				clientExtensionResults: {},
				response: {
					clientDataJSON: 'e30',
					authenticatorData: 'AA',
					signature: 'AA'
				}
			})
		} as unknown as PublicKeyCredential;

		const result = serializeCredential(fake);
		expect('authenticatorAttachment' in result).toBe(false);
		expect(result.id).toBe('abc');
	});

	it('drops null response.userHandle from toJSON() to satisfy OA-46', () => {
		const fake = {
			toJSON: () => ({
				id: 'abc',
				rawId: 'abc',
				type: 'public-key',
				clientExtensionResults: {},
				response: {
					clientDataJSON: 'e30',
					authenticatorData: 'AA',
					signature: 'AA',
					userHandle: null
				}
			})
		} as unknown as PublicKeyCredential;

		const result = serializeCredential(fake);
		expect('userHandle' in (result.response as Record<string, unknown>)).toBe(false);
	});

	it('maps DOMException names to clear messages', () => {
		expect(describeWebAuthnError(new DOMException('cancel', 'NotAllowedError'))).toMatch(
			/cancelled or timed out/
		);
		expect(describeWebAuthnError(new DOMException('dup', 'InvalidStateError'))).toMatch(
			/already has a passkey/
		);
	});
});
