import type { PasskeyCreationOptions, PasskeyRequestOptions } from '#lib/api/types.ts';

/**
 * Browser WebAuthn ceremony helpers (OA-41, OA-43, OA-60, OA-68).
 *
 * Uses WebAuthn Level 3 `PublicKeyCredential.parseCreationOptionsFromJSON`,
 * `parseRequestOptionsFromJSON` and `credential.toJSON()` where supported, with a faithful
 * base64url fallback for browsers that expose only the ArrayBuffer API.
 */

export function isWebAuthnSupported(): boolean {
	return (
		typeof globalThis.PublicKeyCredential !== 'undefined' &&
		typeof globalThis.navigator !== 'undefined' &&
		typeof globalThis.navigator.credentials?.get === 'function' &&
		typeof globalThis.navigator.credentials?.create === 'function'
	);
}

export function base64UrlToBytes(text: string): Uint8Array<ArrayBuffer> {
	const padded = text.replace(/-/g, '+').replace(/_/g, '/');
	const pad = (4 - (padded.length % 4)) % 4;
	const binary = atob(padded + '='.repeat(pad));
	const bytes = new Uint8Array(new ArrayBuffer(binary.length));
	for (let index = 0; index < binary.length; index += 1) {
		bytes[index] = binary.charCodeAt(index);
	}
	return bytes;
}

export function bytesToBase64Url(input: ArrayBuffer | ArrayBufferView): string {
	const bytes =
		input instanceof ArrayBuffer
			? new Uint8Array(input)
			: new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
	let binary = '';
	for (const byte of bytes) binary += String.fromCharCode(byte);
	return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

type Level3PublicKeyCredential = typeof PublicKeyCredential & {
	parseCreationOptionsFromJSON?: (options: unknown) => PublicKeyCredentialCreationOptions;
	parseRequestOptionsFromJSON?: (options: unknown) => PublicKeyCredentialRequestOptions;
};

type SerializableCredential = PublicKeyCredential & {
	toJSON?: () => Record<string, unknown>;
};

export function toCreationOptions(
	options: PasskeyCreationOptions
): PublicKeyCredentialCreationOptions {
	const ctor = globalThis.PublicKeyCredential as Level3PublicKeyCredential | undefined;
	if (typeof ctor?.parseCreationOptionsFromJSON === 'function') {
		return ctor.parseCreationOptionsFromJSON(options);
	}
	return {
		rp: { id: options.rp.id, name: options.rp.name },
		user: {
			id: base64UrlToBytes(options.user.id),
			name: options.user.name,
			displayName: options.user.displayName
		},
		challenge: base64UrlToBytes(options.challenge),
		pubKeyCredParams: options.pubKeyCredParams.map((param) => ({
			type: param.type,
			alg: param.alg
		})),
		timeout: options.timeout,
		excludeCredentials: options.excludeCredentials.map((descriptor) => ({
			type: descriptor.type,
			id: base64UrlToBytes(descriptor.id)
		})),
		authenticatorSelection: {
			residentKey: options.authenticatorSelection.residentKey,
			requireResidentKey: options.authenticatorSelection.requireResidentKey,
			userVerification: options.authenticatorSelection.userVerification
		},
		attestation: options.attestation
	};
}

export function toRequestOptions(
	options: PasskeyRequestOptions
): PublicKeyCredentialRequestOptions {
	const ctor = globalThis.PublicKeyCredential as Level3PublicKeyCredential | undefined;
	if (typeof ctor?.parseRequestOptionsFromJSON === 'function') {
		return ctor.parseRequestOptionsFromJSON(options);
	}
	return {
		challenge: base64UrlToBytes(options.challenge),
		timeout: options.timeout,
		rpId: options.rpId,
		allowCredentials: options.allowCredentials.map((descriptor) => ({
			type: descriptor.type,
			id: base64UrlToBytes(descriptor.id)
		})),
		userVerification: options.userVerification
	};
}

export function serializeCredential(credential: PublicKeyCredential): Record<string, unknown> {
	const level3 = credential as SerializableCredential;
	if (typeof level3.toJSON === 'function') {
		const json = { ...(level3.toJSON() as unknown as Record<string, unknown>) };
		// OA-46/OA-61: `authenticatorAttachment`, when present, must be a string (never null).
		if (json.authenticatorAttachment === null) {
			delete json.authenticatorAttachment;
		}
		// OA-46: `response.userHandle`, when present, must be base64url text (never null).
		if (json.response && typeof json.response === 'object') {
			const response = { ...(json.response as Record<string, unknown>) };
			if (response.userHandle === null) {
				delete response.userHandle;
			}
			json.response = response;
		}
		return json;
	}
	const base: Record<string, unknown> = {
		id: credential.id,
		rawId: bytesToBase64Url(credential.rawId),
		type: credential.type,
		clientExtensionResults: credential.getClientExtensionResults()
	};
	if (typeof credential.authenticatorAttachment === 'string') {
		base.authenticatorAttachment = credential.authenticatorAttachment;
	}
	const response = credential.response;
	if ('attestationObject' in response) {
		const attestation = response as AuthenticatorAttestationResponse;
		base.response = {
			clientDataJSON: bytesToBase64Url(attestation.clientDataJSON),
			attestationObject: bytesToBase64Url(attestation.attestationObject)
		};
	} else {
		const assertion = response as AuthenticatorAssertionResponse;
		const serialized: Record<string, unknown> = {
			clientDataJSON: bytesToBase64Url(assertion.clientDataJSON),
			authenticatorData: bytesToBase64Url(assertion.authenticatorData),
			signature: bytesToBase64Url(assertion.signature)
		};
		if (assertion.userHandle !== null) {
			serialized.userHandle = bytesToBase64Url(assertion.userHandle);
		}
		base.response = serialized;
	}
	return base;
}

export async function createPasskeyCredential(
	options: PasskeyCreationOptions
): Promise<Record<string, unknown>> {
	if (!isWebAuthnSupported()) {
		throw new Error('This browser does not support passkeys.');
	}
	const created = await navigator.credentials.create({ publicKey: toCreationOptions(options) });
	if (!(created instanceof PublicKeyCredential)) {
		throw new Error('The authenticator did not return a passkey credential.');
	}
	return serializeCredential(created);
}

export async function getPasskeyAssertion(
	options: PasskeyRequestOptions
): Promise<Record<string, unknown>> {
	if (!isWebAuthnSupported()) {
		throw new Error('This browser does not support passkeys.');
	}
	const asserted = await navigator.credentials.get({ publicKey: toRequestOptions(options) });
	if (!(asserted instanceof PublicKeyCredential)) {
		throw new Error('The authenticator did not return a passkey assertion.');
	}
	return serializeCredential(asserted);
}

export function describeWebAuthnError(error: unknown): string {
	if (error instanceof DOMException) {
		switch (error.name) {
			case 'NotAllowedError':
				return 'Passkey verification was cancelled or timed out. Try again when ready.';
			case 'InvalidStateError':
				return 'This authenticator already has a passkey registered for this account.';
			case 'NotSupportedError':
				return 'This authenticator does not support the required passkey algorithms or user verification.';
			case 'SecurityError':
				return 'Passkeys require a trusted domain origin over HTTPS (or localhost for development).';
			case 'AbortError':
				return 'Passkey verification was interrupted.';
		}
	}
	if (error instanceof Error && error.message !== '') {
		return error.message;
	}
	return 'Passkey verification could not be completed.';
}
