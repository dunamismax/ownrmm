// Writes cases.json: the WebAuthn fixtures of docs/spec/operator-accounts.md (OA-80 to OA-83).
//
//   node crates/ownrmm-proto/fixtures/webauthn/make.mjs            writes cases.json beside this file
//   node crates/ownrmm-proto/fixtures/webauthn/make.mjs --check    fails if cases.json is not what it would write
//
// It needs Node and nothing else. Change this script, never the file it writes.
//
// THE KEYS ARE TEST MATERIAL. Every private key below is derived from a label that is printed in this
// file, so anyone can recompute it. No build of OwnRMM trusts one, and none may ever be registered with a
// real instance. No private key is stored in the repository: the script derives each one again when it runs.
//
// So that this script cannot agree with itself by mistake, it signs with its own arithmetic (ECDSA over
// P-256 with the deterministic nonce of RFC 6979, and RSASSA-PKCS1-v1_5 of RFC 8017), and check.mjs
// verifies every signature with a different implementation (Node's crypto, which is OpenSSL).

import { createHash, createHmac } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

// ---------------------------------------------------------------------------------------------------
// Bytes

const sha256 = (...parts) => {
	const hash = createHash('sha256');
	for (const part of parts) hash.update(part);
	return hash.digest();
};
const utf8 = (text) => Buffer.from(text, 'utf8');
const b64 = (bytes) => Buffer.from(bytes).toString('base64url');
const cat = (...parts) => Buffer.concat(parts.map((part) => Buffer.from(part)));
const derive = (label, length = 32) => {
	// Bytes that depend on nothing but a label: SHA-256(label || counter), joined.
	const blocks = [];
	for (let counter = 0; blocks.length * 32 < length; counter += 1) {
		blocks.push(sha256(utf8(`ownrmm webauthn fixture: ${label}`), Buffer.from([counter >> 8, counter & 255])));
	}
	return Buffer.concat(blocks).subarray(0, length);
};
const toBig = (bytes) => BigInt(`0x${Buffer.from(bytes).toString('hex') || '0'}`);
const toBytes = (value, length) => {
	let hex = value.toString(16);
	if (hex.length % 2) hex = `0${hex}`;
	const bytes = Buffer.from(hex, 'hex');
	if (length === undefined) return bytes;
	if (bytes.length > length) throw new Error('integer too large');
	return cat(Buffer.alloc(length - bytes.length), bytes);
};
const mod = (value, modulus) => ((value % modulus) + modulus) % modulus;
const modPow = (base, exponent, modulus) => {
	let result = 1n;
	let square = mod(base, modulus);
	for (let bits = exponent; bits > 0n; bits >>= 1n) {
		if (bits & 1n) result = (result * square) % modulus;
		square = (square * square) % modulus;
	}
	return result;
};
const modInverse = (value, modulus) => {
	let [oldR, r] = [mod(value, modulus), modulus];
	let [oldS, s] = [1n, 0n];
	while (r !== 0n) {
		const quotient = oldR / r;
		[oldR, r] = [r, oldR - quotient * r];
		[oldS, s] = [s, oldS - quotient * s];
	}
	if (oldR !== 1n) throw new Error('no inverse');
	return mod(oldS, modulus);
};
const gcd = (a, b) => (b === 0n ? a : gcd(b, a % b));

// ---------------------------------------------------------------------------------------------------
// P-256 (FIPS 186-5; SEC 2), ECDSA with SHA-256 and the nonce of RFC 6979, section 3.2

const P256 = {
	p: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
	b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
	n: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
	g: [
		0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
		0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n
	]
};
const onCurve = ([x, y]) => mod(y * y - (x * x * x - 3n * x + P256.b), P256.p) === 0n;
const pointAdd = (first, second) => {
	if (first === null) return second;
	if (second === null) return first;
	const [x1, y1] = first;
	const [x2, y2] = second;
	const { p } = P256;
	if (x1 === x2 && mod(y1 + y2, p) === 0n) return null;
	const slope =
		x1 === x2
			? mod((3n * x1 * x1 - 3n) * modInverse(2n * y1, p), p)
			: mod((y2 - y1) * modInverse(x2 - x1, p), p);
	const x3 = mod(slope * slope - x1 - x2, p);
	return [x3, mod(slope * (x1 - x3) - y1, p)];
};
const pointMul = (scalar, point) => {
	let result = null;
	let addend = point;
	for (let bits = scalar; bits > 0n; bits >>= 1n) {
		if (bits & 1n) result = pointAdd(result, addend);
		addend = pointAdd(addend, addend);
	}
	return result;
};
const rfc6979Nonce = (privateKey, digest) => {
	const { n } = P256;
	const x = toBytes(privateKey, 32);
	const h1 = toBytes(mod(toBig(digest), n), 32);
	let v = Buffer.alloc(32, 1);
	let k = Buffer.alloc(32, 0);
	const hmac = (key, ...parts) => {
		const mac = createHmac('sha256', key);
		for (const part of parts) mac.update(part);
		return mac.digest();
	};
	k = hmac(k, v, Buffer.from([0]), x, h1);
	v = hmac(k, v);
	k = hmac(k, v, Buffer.from([1]), x, h1);
	v = hmac(k, v);
	for (;;) {
		v = hmac(k, v);
		const candidate = toBig(v);
		if (candidate >= 1n && candidate < n) return candidate;
		k = hmac(k, v, Buffer.from([0]));
		v = hmac(k, v);
	}
};
/** ECDSA over P-256 with SHA-256. Returns [r, s] with s as the arithmetic gives it (low or high). */
const ecdsaSign = (privateKey, message) => {
	const { n } = P256;
	const digest = sha256(message);
	const k = rfc6979Nonce(privateKey, digest);
	const r = mod(pointMul(k, P256.g)[0], n);
	const s = mod(modInverse(k, n) * (toBig(digest) + r * privateKey), n);
	if (r === 0n || s === 0n) throw new Error('degenerate signature');
	return [r, s];
};
const derInteger = (value) => {
	let bytes = toBytes(value);
	if (bytes[0] & 0x80) bytes = cat([0], bytes);
	return cat([0x02, bytes.length], bytes);
};
/** An Ecdsa-Sig-Value in DER (RFC 3279, section 2.2.3), which is what WebAuthn sends for ES256. */
const derSignature = ([r, s]) => {
	const body = cat(derInteger(r), derInteger(s));
	return cat([0x30, body.length], body);
};

// ---------------------------------------------------------------------------------------------------
// RSA (RFC 8017), RSASSA-PKCS1-v1_5 with SHA-256

const SMALL_PRIMES = (() => {
	const primes = [];
	for (let candidate = 3; primes.length < 300; candidate += 2) {
		if (primes.every((prime) => candidate % prime)) primes.push(candidate);
	}
	return primes.map(BigInt);
})();
const isProbablePrime = (candidate) => {
	if (SMALL_PRIMES.some((prime) => candidate % prime === 0n)) return false;
	let odd = candidate - 1n;
	let twos = 0n;
	while ((odd & 1n) === 0n) [odd, twos] = [odd >> 1n, twos + 1n];
	witness: for (const base of [2n, ...SMALL_PRIMES.slice(0, 15)]) {
		let x = modPow(base, odd, candidate);
		if (x === 1n || x === candidate - 1n) continue;
		for (let round = 1n; round < twos; round += 1n) {
			x = (x * x) % candidate;
			if (x === candidate - 1n) continue witness;
		}
		return false;
	}
	return true;
};
/** The first probable prime at or after a number derived from the label, with its top two bits set. */
const derivedPrime = (label, bits, exponent) => {
	let candidate = toBig(derive(label, bits / 8)) | (3n << BigInt(bits - 2)) | 1n;
	while (!isProbablePrime(candidate) || gcd(candidate - 1n, exponent) !== 1n) candidate += 2n;
	return candidate;
};
const rsaKey = (p, q, e = 65537n) => {
	const lambda = ((p - 1n) * (q - 1n)) / gcd(p - 1n, q - 1n);
	return { n: p * q, e, d: gcd(e, lambda) === 1n ? modInverse(e, lambda) : null };
};
const byteLength = (value) => toBytes(value).length;
/** T of RFC 8017, section 9.2, note 1, for SHA-256. */
const SHA256_DIGEST_INFO = Buffer.from('3031300d060960864801650304020105000420', 'hex');
const pkcs1Encode = (message, length, digestInfo = SHA256_DIGEST_INFO, tail = Buffer.alloc(0)) => {
	const t = cat(digestInfo, sha256(message), tail);
	return cat([0x00, 0x01], Buffer.alloc(length - t.length - 3, 0xff), [0x00], t);
};
const rsaSignEncoded = (key, encoded) => toBytes(modPow(toBig(encoded), key.d, key.n), byteLength(key.n));
const rsaSign = (key, message) => rsaSignEncoded(key, pkcs1Encode(message, byteLength(key.n)));

// ---------------------------------------------------------------------------------------------------
// CBOR (RFC 8949) in the CTAP2 canonical form, and ways to break it on purpose

const cborHead = (major, value) => {
	const type = major << 5;
	if (value < 24) return Buffer.from([type | value]);
	if (value < 0x100) return Buffer.from([type | 24, value]);
	if (value < 0x10000) return Buffer.from([type | 25, value >> 8, value & 255]);
	return Buffer.from([type | 26, (value >>> 24) & 255, (value >> 16) & 255, (value >> 8) & 255, value & 255]);
};
const cbor = {
	int: (value) => (value >= 0 ? cborHead(0, value) : cborHead(1, -1 - value)),
	bytes: (bytes) => cat(cborHead(2, bytes.length), bytes),
	text: (text) => cat(cborHead(3, utf8(text).length), utf8(text)),
	array: (items) => cat(cborHead(4, items.length), ...items),
	/** A map with its entries exactly in the order given: the caller chooses canonical or not. */
	map: (entries) => cat(cborHead(5, entries.length), ...entries.flat()),
	bool: (value) => Buffer.from([value ? 0xf5 : 0xf4])
};

// ---------------------------------------------------------------------------------------------------
// The synthetic world: one relying party, two operators, a handful of keys

const RP = { id: 'console.ownrmm.test', origin: 'https://console.ownrmm.test', name: 'OwnRMM' };
const T0 = 1_797_000_000_000; // The moment every ceremony below was begun, in milliseconds (PR-15).
const LIFETIME_MS = 600_000; // OA-13.

const OPERATORS = {
	ada: { user_handle: b64(derive('operator ada', 16)) },
	grace: { user_handle: b64(derive('operator grace', 16)) }
};

const ecKey = (label) => {
	const d = mod(toBig(derive(`P-256 private key ${label}`)), P256.n - 1n) + 1n;
	const [x, y] = pointMul(d, P256.g);
	return { alg: -7, d, x, y };
};
const coseEc = ({ x, y }) =>
	cbor.map([
		[cbor.int(1), cbor.int(2)],
		[cbor.int(3), cbor.int(-7)],
		[cbor.int(-1), cbor.int(1)],
		[cbor.int(-2), cbor.bytes(toBytes(x, 32))],
		[cbor.int(-3), cbor.bytes(toBytes(y, 32))]
	]);
const coseRsa = ({ n, e }) =>
	cbor.map([
		[cbor.int(1), cbor.int(3)],
		[cbor.int(3), cbor.int(-257)],
		[cbor.int(-1), cbor.bytes(toBytes(n))],
		[cbor.int(-2), cbor.bytes(toBytes(e))]
	]);
const mersenne = (exponent) => (1n << BigInt(exponent)) - 1n;

const KEYS = {};
const defineKeys = () => {
	KEYS.es256_a = ecKey('a');
	KEYS.es256_b = ecKey('b');
	// A 2048-bit key, the size a TPM behind Windows Hello makes.
	KEYS.rs256_a = {
		alg: -257,
		...rsaKey(derivedPrime('RSA-2048 prime p', 1024, 65537n), derivedPrime('RSA-2048 prime q', 1024, 65537n))
	};
	// Products of two Mersenne primes: sizes that are not powers of two, with factors anyone can name.
	KEYS.rs256_3482 = { alg: -257, ...rsaKey(mersenne(1279), mersenne(2203)) };
	KEYS.rs256_1128 = { alg: -257, ...rsaKey(mersenne(521), mersenne(607)) };
	KEYS.rs256_4484 = { alg: -257, ...rsaKey(mersenne(2203), mersenne(2281)) };
	for (const [name, key] of Object.entries(KEYS)) {
		key.name = name;
		key.cose = key.alg === -7 ? coseEc(key) : coseRsa(key);
		key.credentialId = derive(`credential id ${name}`, 32);
	}
	if (!onCurve(P256.g) || pointMul(P256.n, P256.g) !== null) throw new Error('the curve constants are wrong');
	if (byteLength(KEYS.rs256_a.n) !== 256) throw new Error('the derived RSA key is not 2048 bits');
};
const sign = (key, message) => (key.alg === -7 ? derSignature(ecdsaSign(key.d, message)) : rsaSign(key, message));

// ---------------------------------------------------------------------------------------------------
// What a browser and an authenticator produce

const FLAG = { up: 0x01, rfu1: 0x02, uv: 0x04, be: 0x08, bs: 0x10, rfu2: 0x20, at: 0x40, ed: 0x80 };
const flagsByte = (names) => names.reduce((byte, name) => byte | FLAG[name], 0);
const u32 = (value) => Buffer.from([(value >>> 24) & 255, (value >> 16) & 255, (value >> 8) & 255, value & 255]);
const u16 = (value) => Buffer.from([value >> 8, value & 255]);

/** clientDataJSON as section 5.8.1.1 of WebAuthn serializes it. */
const clientData = ({ type, challenge, origin, crossOrigin = false, topOrigin, extra, order }) => {
	const members = [
		['type', type],
		['challenge', b64(challenge)],
		['origin', origin]
	];
	if (crossOrigin !== undefined) members.push(['crossOrigin', crossOrigin]);
	if (topOrigin !== undefined) members.push(['topOrigin', topOrigin]);
	if (extra) members.push(...extra);
	const ordered = order ? order.map((name) => members.find(([member]) => member === name)) : members;
	return utf8(`{${ordered.map(([name, value]) => `${JSON.stringify(name)}:${JSON.stringify(value)}`).join(',')}}`);
};
const attested = (key, { aaguid = Buffer.alloc(16), credentialId = key.credentialId, cose = key.cose, length } = {}) =>
	cat(aaguid, u16(length ?? credentialId.length), credentialId, cose);

// ---------------------------------------------------------------------------------------------------
// Cases

const cases = [];
const challengeOf = (name) => derive(`challenge ${name}`);
const passkey = (key, overrides = {}) => ({
	id: b64(key.credentialId),
	public_key: b64(key.cose),
	sign_count: 0,
	backup_eligible: false,
	backup_state: false,
	...overrides
});
const operator = (name, passkeys = [], disabled = false) => ({
	name,
	user_handle: OPERATORS[name].user_handle,
	disabled,
	passkeys
});

/**
 * One authentication ceremony. `o` says how it differs from a plain, valid sign-in with the first ES256 key.
 * Everything that is signed is built before `o.signature` may break the signature, and `o.finish` may then
 * change what the server holds or what the request says without touching what the authenticator signed.
 */
const assertion = (name, expect, rules, why, o = {}) => {
	const key = KEYS[o.key ?? 'es256_a'];
	const purpose = o.purpose ?? 'sign_in';
	const owner = o.owner ?? 'ada';
	const challenge = challengeOf(name);
	const flags = o.flags ?? ['up', 'uv'];
	const counter = o.counter ?? 0;
	const clientDataJSON =
		o.clientDataJSON ??
		clientData({ type: 'webauthn.get', challenge, origin: RP.origin, ...(o.clientData ?? {}) });
	const authenticatorData =
		o.authenticatorData ??
		cat(sha256(utf8(o.rpId ?? RP.id)), [flagsByte(flags)], u32(counter), o.authenticatorDataTail ?? []);
	const signed = cat(authenticatorData, sha256(clientDataJSON));
	const signature = o.signature ? o.signature(key, signed) : sign(KEYS[o.signedBy ?? key.name], signed);
	const stored = passkey(key, {
		sign_count: o.storedCounter ?? 0,
		backup_eligible: flags.includes('be'),
		backup_state: flags.includes('bs'),
		...(o.stored ?? {})
	});
	const session = purpose === 'sign_in' ? null : 's1';
	const response = {
		clientDataJSON: b64(clientDataJSON),
		authenticatorData: b64(authenticatorData),
		signature: b64(signature)
	};
	if (purpose === 'sign_in') response.userHandle = OPERATORS[owner].user_handle;
	const one = {
		name,
		ceremony: 'assertion',
		expect,
		rules,
		why,
		now_ms: T0 + 20_000,
		presented: { purpose, browser: 'b1', session },
		ceremony_record: {
			purpose,
			challenge: b64(challenge),
			issued_ms: T0,
			expires_ms: T0 + LIFETIME_MS,
			consumed: false,
			browser: 'b1',
			session,
			operator: purpose === 'sign_in' ? null : owner,
			candidate: null
		},
		sessions: session ? [{ name: 's1', operator: owner }] : [],
		operators: [operator(owner, [stored]), operator(owner === 'ada' ? 'grace' : 'ada')],
		response: {
			id: b64(key.credentialId),
			rawId: b64(key.credentialId),
			type: 'public-key',
			response,
			authenticatorAttachment: 'platform',
			clientExtensionResults: {}
		}
	};
	if (expect === 'accept') {
		one.accepted = {
			operator: owner,
			credential_id: b64(key.credentialId),
			sign_count: counter,
			backup_state: flags.includes('bs')
		};
	}
	o.finish?.(one);
	cases.push(one);
};

/** One registration ceremony: a plain, valid first passkey with the first ES256 key unless `o` says otherwise. */
const registration = (name, expect, rules, why, o = {}) => {
	const key = KEYS[o.key ?? 'es256_a'];
	const purpose = o.purpose ?? 'passkey_register';
	const challenge = challengeOf(name);
	const flags = o.flags ?? ['up', 'uv', 'at'];
	const clientDataJSON =
		o.clientDataJSON ??
		clientData({ type: 'webauthn.create', challenge, origin: RP.origin, ...(o.clientData ?? {}) });
	const authData =
		o.authData ??
		cat(
			sha256(utf8(o.rpId ?? RP.id)),
			[flagsByte(flags)],
			u32(o.counter ?? 0),
			o.attested ?? attested(key),
			o.extensions ?? []
		);
	const signed = cat(authData, sha256(clientDataJSON));
	const [fmt, attStmt] = o.attestation ? o.attestation(key, signed) : ['none', cbor.map([])];
	const attestationObject =
		o.attestationObject?.(fmt, attStmt, authData) ??
		cbor.map([
			[cbor.text('fmt'), cbor.text(fmt)],
			[cbor.text('attStmt'), attStmt],
			[cbor.text('authData'), cbor.bytes(authData)]
		]);
	const session = purpose === 'passkey_register' ? 's1' : null;
	const one = {
		name,
		ceremony: 'registration',
		expect,
		rules,
		why,
		now_ms: T0 + 20_000,
		presented: { purpose, browser: 'b1', session },
		ceremony_record: {
			purpose,
			challenge: b64(challenge),
			issued_ms: T0,
			expires_ms: T0 + LIFETIME_MS,
			consumed: false,
			browser: 'b1',
			session,
			operator: 'ada',
			candidate: null
		},
		sessions: session ? [{ name: 's1', operator: 'ada' }] : [],
		operators: [operator('ada'), operator('grace')],
		response: {
			id: b64(key.credentialId),
			rawId: b64(key.credentialId),
			type: 'public-key',
			response: {
				clientDataJSON: b64(clientDataJSON),
				attestationObject: b64(attestationObject),
				transports: ['internal']
			},
			authenticatorAttachment: 'platform',
			clientExtensionResults: {}
		}
	};
	if (purpose === 'setup_register') {
		one.presented.setup_token = 't1';
		one.ceremony_record.setup_token = 't1';
		one.setup_tokens = [{ name: 't1', operator: 'ada', issued_ms: T0 - 60_000, expires_ms: T0 + 3_600_000, spent: false, replaced: false }];
	}
	if (expect === 'accept') {
		one.accepted = {
			operator: 'ada',
			credential_id: b64(key.credentialId),
			public_key: b64(key.cose),
			algorithm: key.alg,
			sign_count: o.counter ?? 0,
			backup_eligible: flags.includes('be'),
			backup_state: flags.includes('bs')
		};
	}
	o.finish?.(one, { key, authData });
	cases.push(one);
};

const build = () => {
	defineKeys();
	const { es256_a: ecA, es256_b: ecB, rs256_a: rsaA } = KEYS;
	const high = ([r, s]) => [r, s > P256.n / 2n ? s : P256.n - s];
	const low = ([r, s]) => [r, s > P256.n / 2n ? P256.n - s : s];
	const flip = (bytes, index) => {
		const copy = Buffer.from(bytes);
		copy[index < 0 ? copy.length + index : index] ^= 0x01;
		return copy;
	};

	// --- Assertions that are accepted -----------------------------------------------------------
	assertion('assert_es256_sign_in', 'accept', ['OA-41', 'OA-57'], 'A discoverable ES256 passkey signs in.');
	assertion('assert_es256_synced_passkey', 'accept', ['OA-53'], 'A multi-device passkey that is backed up: BE and BS set, counter always 0.', {
		flags: ['up', 'uv', 'be', 'bs']
	});
	assertion('assert_es256_backup_state_cleared', 'accept', ['OA-53'], 'BS may change between ceremonies; only BE may not.', {
		flags: ['up', 'uv', 'be'],
		stored: { backup_state: true }
	});
	assertion('assert_rs256_sign_in', 'accept', ['OA-41', 'OA-57'], 'A 2048-bit RS256 passkey, as a TPM makes, with a counter that rises.', {
		key: 'rs256_a',
		counter: 6,
		storedCounter: 5
	});
	assertion('assert_rs256_3482_bit_key', 'accept', ['OA-65', 'OA-57'], 'A modulus whose size is not a power of two; the signature is as long as the modulus.', {
		key: 'rs256_3482',
		counter: 1
	});
	assertion('assert_es256_step_up', 'accept', ['OA-43', 'OA-55'], 'A step-up by the session that began it. The response need not carry a user handle.', {
		purpose: 'step_up',
		counter: 12,
		storedCounter: 11
	});
	assertion('assert_es256_step_up_with_own_user_handle', 'accept', ['OA-55'], 'A user handle that is present must be the operator\'s own, and here it is.', {
		purpose: 'step_up',
		finish: (one) => {
			one.response.response.userHandle = OPERATORS.ada.user_handle;
		}
	});
	assertion('assert_es256_high_s', 'accept', ['OA-57'], 'WebAuthn does not ask for the lower of the two s values, so the higher one is valid.', {
		signature: (key, signed) => derSignature(high(ecdsaSign(key.d, signed)))
	});
	assertion('assert_es256_low_s', 'accept', ['OA-57'], 'The same signature with the lower s.', {
		signature: (key, signed) => derSignature(low(ecdsaSign(key.d, signed)))
	});
	assertion('assert_client_data_with_unknown_member', 'accept', ['OA-47'], 'A browser may add members to clientDataJSON; a verifier must tolerate them.', {
		clientData: { extra: [['other_keys_can_be_added_here', 'do not compare clientDataJSON against a template']] }
	});
	assertion('assert_client_data_reordered', 'accept', ['OA-47'], 'The members of clientDataJSON in another order.', {
		clientData: { order: ['origin', 'crossOrigin', 'challenge', 'type'] }
	});
	assertion('assert_client_data_without_cross_origin', 'accept', ['OA-49'], 'crossOrigin is optional; absent means the same as false.', {
		clientData: { crossOrigin: undefined }
	});
	assertion('assert_counter_from_zero', 'accept', ['OA-58'], 'A counter that starts to count: stored 0, now 1.', { counter: 1 });
	assertion('assert_one_ms_before_expiry', 'accept', ['OA-13'], 'The last millisecond of a ceremony\'s life.', {
		finish: (one) => {
			one.now_ms = T0 + LIFETIME_MS - 1;
		}
	});

	// --- The ceremony: purpose, binding, lifetime, single use --------------------------------------
	const ceremony = (name, why, rules, finish, o = {}) => assertion(name, 'ceremony', rules, why, { ...o, finish });
	ceremony('assert_at_expiry', 'A ceremony ends at its expiry: equality is refused (MT-95).', ['OA-13'], (one) => {
		one.now_ms = T0 + LIFETIME_MS;
	});
	ceremony('assert_after_expiry', 'An hour too late.', ['OA-13'], (one) => {
		one.now_ms = T0 + 3_600_000;
	});
	ceremony('assert_before_issue', 'A ceremony dated after the server\'s clock is refused, so a clock that steps back extends nothing.', ['OA-13'], (one) => {
		one.now_ms = T0 - 1;
	});
	ceremony('assert_consumed_challenge', 'A challenge is used once: a second response to it is refused, valid or not.', ['OA-14'], (one) => {
		one.ceremony_record.consumed = true;
	});
	ceremony('assert_no_such_ceremony', 'The server holds no ceremony of this identifier.', ['OA-12'], (one) => {
		one.ceremony_record = null;
	});
	ceremony('assert_step_up_proof_sent_to_sign_in', 'A response made for a step-up cannot sign in: the purpose is fixed when the ceremony begins.', ['OA-11'], (one) => {
		one.presented = { purpose: 'sign_in', browser: 'b1', session: null };
	}, { purpose: 'step_up' });
	ceremony('assert_sign_in_proof_sent_to_step_up', 'A response made for a sign-in is not a step-up.', ['OA-11'], (one) => {
		one.presented = { purpose: 'step_up', browser: 'b1', session: 's1' };
		one.sessions = [{ name: 's1', operator: 'ada' }];
	});
	ceremony('assert_step_up_proof_sent_to_confirm', 'A step-up response does not confirm a new passkey.', ['OA-11'], (one) => {
		one.presented.purpose = 'passkey_confirm';
	}, { purpose: 'step_up' });
	ceremony('assert_other_browser', 'The ceremony was begun by another browser.', ['OA-12'], (one) => {
		one.presented.browser = 'b2';
	});
	ceremony('assert_other_session', 'A step-up begun by one session and finished by another of the same operator.', ['OA-12'], (one) => {
		one.presented.session = 's2';
		one.sessions.push({ name: 's2', operator: 'ada' });
	}, { purpose: 'step_up' });
	ceremony('assert_other_operators_session', 'A step-up begun by one operator and finished from another operator\'s session.', ['OA-12'], (one) => {
		one.presented.session = 's2';
		one.sessions.push({ name: 's2', operator: 'grace' });
	}, { purpose: 'step_up' });
	ceremony('assert_expired_and_badly_signed', 'Two faults: the ceremony is judged first, so the answer names it (OA-44).', ['OA-13', 'OA-44'], (one) => {
		one.now_ms = T0 + LIFETIME_MS;
	}, { signature: (key, signed) => flip(sign(key, signed), -1) });

	// --- Client data ------------------------------------------------------------------------------
	assertion('assert_type_create', 'type', ['OA-48'], 'A registration\'s client data in an authentication.', {
		clientData: { type: 'webauthn.create' }
	});
	assertion('assert_challenge_of_another_ceremony', 'challenge', ['OA-48'], 'Signed over another challenge.', {
		clientData: { challenge: challengeOf('some other ceremony') }
	});
	assertion('assert_challenge_padded', 'challenge', ['OA-48'], 'The right challenge with base64 padding: the text must be equal, not only the bytes.', {
		clientDataJSON: utf8(
			`{"type":"webauthn.get","challenge":"${b64(challengeOf('assert_challenge_padded'))}=","origin":"${RP.origin}","crossOrigin":false}`
		)
	});
	for (const [suffix, origin, why] of [
		['other_host', 'https://console.ownrmm-test.example', 'Another site.'],
		['parent_domain', 'https://ownrmm.test', 'The parent domain of the console.'],
		['subdomain', 'https://evil.console.ownrmm.test', 'A subdomain of the console.'],
		['http', 'http://console.ownrmm.test', 'The right host over http.'],
		['port', 'https://console.ownrmm.test:8443', 'The right host on another port.'],
		['default_port', 'https://console.ownrmm.test:443', 'The default port written out: the comparison is of text.'],
		['trailing_slash', 'https://console.ownrmm.test/', 'A trailing slash.'],
		['upper_case', 'https://CONSOLE.ownrmm.test', 'Another letter case.']
	]) {
		assertion(`assert_origin_${suffix}`, 'origin', ['OA-48'], why, { clientData: { origin } });
	}
	assertion('assert_cross_origin_true', 'cross_origin', ['OA-49'], 'Made inside a frame of another origin. The console is never framed.', {
		clientData: { crossOrigin: true }
	});
	assertion('assert_top_origin_present', 'cross_origin', ['OA-49'], 'topOrigin is only present when the call was cross-origin.', {
		clientData: { crossOrigin: true, topOrigin: 'https://elsewhere.example' }
	});
	assertion('assert_top_origin_equal_to_origin', 'cross_origin', ['OA-49'], 'topOrigin present at all is refused, whatever it says.', {
		clientData: { topOrigin: RP.origin }
	});
	assertion('assert_client_data_not_json', 'encoding', ['OA-47'], 'clientDataJSON that is not JSON.', {
		clientDataJSON: utf8('{"type":"webauthn.get"')
	});
	assertion('assert_client_data_duplicate_member', 'encoding', ['OA-47'], 'Two origin members: the one parser refuses a duplicate, so no two readers can disagree.', {
		clientDataJSON: utf8(
			`{"type":"webauthn.get","challenge":"${b64(challengeOf('assert_client_data_duplicate_member'))}","origin":"https://elsewhere.example","origin":"${RP.origin}","crossOrigin":false}`
		)
	});
	assertion('assert_client_data_with_byte_order_mark', 'encoding', ['OA-47'], 'No conforming client writes a byte order mark.', {
		clientDataJSON: cat(
			[0xef, 0xbb, 0xbf],
			clientData({ type: 'webauthn.get', challenge: challengeOf('assert_client_data_with_byte_order_mark'), origin: RP.origin })
		)
	});
	assertion('assert_cross_origin_not_boolean', 'encoding', ['OA-47'], 'crossOrigin as text.', {
		clientData: { crossOrigin: 'false' }
	});
	assertion('assert_client_data_with_fraction', 'encoding', ['OA-47'], 'A member the server does not know holds 1.5. The one parser reads integers only, whatever the member.', {
		clientData: { extra: [['ratio', 1.5]] }
	});

	// --- Authenticator data -------------------------------------------------------------------------
	assertion('assert_rp_id_parent_domain', 'rp_id', ['OA-50'], 'Made for the parent domain: a credential scoped more widely than the console.', {
		rpId: 'ownrmm.test'
	});
	assertion('assert_rp_id_other_site', 'rp_id', ['OA-50'], 'Made for another relying party.', { rpId: 'example.org' });
	assertion('assert_rp_id_is_the_origin', 'rp_id', ['OA-50'], 'The hash of the origin, not of the RP ID.', { rpId: RP.origin });
	assertion('assert_user_not_present', 'user_presence', ['OA-52'], 'UP is not set.', { flags: ['uv'] });
	assertion('assert_user_not_verified', 'user_verification', ['OA-52'], 'UV is not set: someone touched the key, and nobody was verified.', {
		flags: ['up']
	});
	assertion('assert_step_up_user_not_verified', 'user_verification', ['OA-52'], 'A step-up needs user verification as a sign-in does.', {
		purpose: 'step_up',
		flags: ['up']
	});
	assertion('assert_backed_up_but_not_eligible', 'backup_flags', ['OA-53'], 'BS without BE is a combination WebAuthn does not allow.', {
		flags: ['up', 'uv', 'bs'],
		stored: { backup_eligible: false, backup_state: false }
	});
	assertion('assert_backup_eligibility_gained', 'backup_flags', ['OA-53'], 'BE is set once, at registration, and must not change.', {
		flags: ['up', 'uv', 'be'],
		stored: { backup_eligible: false, backup_state: false }
	});
	assertion('assert_backup_eligibility_lost', 'backup_flags', ['OA-53'], 'The stored credential is backup eligible and the response says it is not.', {
		stored: { backup_eligible: true, backup_state: true }
	});
	assertion('assert_reserved_flag_1', 'flags', ['OA-51'], 'A reserved bit is set. The server does not know what it would mean.', {
		flags: ['up', 'uv', 'rfu1']
	});
	assertion('assert_reserved_flag_2', 'flags', ['OA-51'], 'The other reserved bit.', { flags: ['up', 'uv', 'rfu2'] });
	assertion('assert_attested_data_in_assertion', 'flags', ['OA-51'], 'AT must not be set in an assertion.', {
		flags: ['up', 'uv', 'at'],
		authenticatorDataTail: attested(ecA)
	});
	assertion('assert_authenticator_data_too_short', 'encoding', ['OA-46', 'OA-50'], '36 bytes: one short of the fixed part.', {
		authenticatorData: cat(sha256(utf8(RP.id)), [flagsByte(['up', 'uv'])], [0, 0, 0])
	});
	assertion('assert_authenticator_data_trailing_byte', 'encoding', ['OA-51'], 'A byte after the 37 that the flags account for.', {
		authenticatorDataTail: [0x00]
	});
	assertion('assert_extension_data', 'extension', ['OA-54'], 'An authenticator extension output that nobody asked for.', {
		flags: ['up', 'uv', 'ed'],
		authenticatorDataTail: cbor.map([[cbor.text('hmac-secret'), cbor.bool(true)]])
	});
	assertion('assert_extension_flag_without_data', 'encoding', ['OA-51'], 'ED is set and nothing follows.', {
		flags: ['up', 'uv', 'ed']
	});
	assertion('assert_client_extension_output', 'extension', ['OA-54'], 'A client extension output the server did not ask for and does not know.', {
		finish: (one) => {
			one.response.clientExtensionResults = { appid: true };
		}
	});

	// --- The request's own shape ---------------------------------------------------------------------
	assertion('assert_id_and_raw_id_differ', 'encoding', ['OA-46'], 'id and rawId name different credentials.', {
		finish: (one) => {
			one.response.id = b64(ecB.credentialId);
		}
	});
	assertion('assert_type_not_public_key', 'encoding', ['OA-46'], 'The credential\'s type is not public-key.', {
		finish: (one) => {
			one.response.type = 'password';
		}
	});
	assertion('assert_signature_not_base64url', 'encoding', ['OA-46'], 'Base64 with padding and the wrong alphabet.', {
		finish: (one) => {
			one.response.response.signature = `${Buffer.from(one.response.response.signature, 'base64url').toString('base64')}=`;
		}
	});

	assertion('assert_empty_signature', 'encoding', ['OA-46'], 'No signature bytes at all: a member out of its size, judged before any key is looked for.', {
		signature: () => Buffer.alloc(0)
	});
	assertion('assert_signature_too_long', 'encoding', ['OA-46'], 'A signature of 513 bytes: longer than any key the server accepts could make.', {
		signature: () => derive('a signature that is too long', 513)
	});
	assertion('assert_client_data_too_long', 'encoding', ['OA-46'], 'clientDataJSON of 1,025 bytes, valid in every other way and validly signed.', {
		clientData: { extra: [['pad', 'x'.repeat(1025 - 149)]] },
		finish: (one) => {
			const length = Buffer.from(one.response.response.clientDataJSON, 'base64url').length;
			if (length !== 1025) throw new Error(`the long client data is ${length} bytes`);
		}
	});
	assertion('assert_client_data_longest', 'accept', ['OA-46'], 'clientDataJSON of exactly 1,024 bytes.', {
		clientData: { extra: [['pad', 'x'.repeat(1024 - 149)]] },
		finish: (one) => {
			const length = Buffer.from(one.response.response.clientDataJSON, 'base64url').length;
			if (length !== 1024) throw new Error(`the longest client data is ${length} bytes`);
		}
	});
	assertion('assert_user_handle_too_long', 'encoding', ['OA-46'], 'A user handle of 65 bytes.', {
		finish: (one) => {
			one.response.response.userHandle = b64(derive('a user handle that is too long', 65));
		}
	});
	assertion('assert_undeclared_member', 'encoding', ['OA-46'], 'A member the request\'s type does not declare.', {
		finish: (one) => {
			one.response.response.attestationObject = '';
		}
	});
	assertion('assert_undeclared_outer_member', 'encoding', ['OA-46'], 'A member beside the credential that the type does not declare.', {
		finish: (one) => {
			one.response.remember = true;
		}
	});
	assertion('assert_without_authenticator_attachment', 'accept', ['OA-46'], 'authenticatorAttachment is optional: a browser that does not know it leaves it out.', {
		finish: (one) => {
			delete one.response.authenticatorAttachment;
		}
	});
	assertion('assert_authenticator_attachment_not_text', 'encoding', ['OA-46'], 'authenticatorAttachment is text when it is present.', {
		finish: (one) => {
			one.response.authenticatorAttachment = 7;
		}
	});
	assertion('assert_without_client_extension_results', 'encoding', ['OA-46'], 'clientExtensionResults is required, and is judged with the request\'s shape.', {
		finish: (one) => {
			delete one.response.clientExtensionResults;
		}
	});

	// --- Whose credential ------------------------------------------------------------------------------
	assertion('assert_unknown_credential', 'unknown_credential', ['OA-55'], 'No operator has this credential.', {
		finish: (one) => {
			one.operators[0].passkeys = [];
		}
	});
	assertion('assert_removed_by_recovery', 'unknown_credential', ['OA-33', 'OA-55'], 'Recovery removed every passkey of the operator; the one on their old device no longer signs in.', {
		finish: (one) => {
			one.operators[0].passkeys = [];
			one.setup_tokens = [{ name: 't1', operator: 'ada', issued_ms: T0 - 60_000, expires_ms: T0 + 3_600_000, spent: false, replaced: false }];
		}
	});
	assertion('assert_swapped_user_handle', 'ownership', ['OA-55'], 'A valid assertion by one operator\'s passkey, sent with another operator\'s user handle.', {
		finish: (one) => {
			one.response.response.userHandle = OPERATORS.grace.user_handle;
		}
	});
	assertion('assert_user_handle_of_nobody', 'unknown_credential', ['OA-55'], 'The user handle names no operator.', {
		finish: (one) => {
			one.response.response.userHandle = b64(derive('operator nobody', 16));
		}
	});
	assertion('assert_sign_in_without_user_handle', 'user_handle', ['OA-55'], 'Nobody was identified before the ceremony, so the response must say who.', {
		finish: (one) => {
			delete one.response.response.userHandle;
		}
	});
	assertion('assert_step_up_with_another_operators_passkey', 'ownership', ['OA-55'], 'A valid assertion by a passkey that belongs to another operator, in this operator\'s step-up.', {
		purpose: 'step_up',
		owner: 'grace',
		finish: (one) => {
			one.sessions = [{ name: 's1', operator: 'ada' }];
			one.ceremony_record.operator = 'ada';
		}
	});
	assertion('assert_step_up_with_another_user_handle', 'user_handle', ['OA-55'], 'The operator\'s own passkey with a user handle that is not theirs.', {
		purpose: 'step_up',
		finish: (one) => {
			one.response.response.userHandle = OPERATORS.grace.user_handle;
		}
	});
	assertion('assert_disabled_operator', 'disabled', ['OA-55'], 'Everything is valid and the operator is disabled.', {
		finish: (one) => {
			one.operators[0].disabled = true;
		}
	});

	// --- Signatures ------------------------------------------------------------------------------------
	const badSignature = (name, why, o) => assertion(name, 'signature', ['OA-57'], why, o);
	badSignature('assert_es256_signature_bit_flipped', 'One bit of s is changed.', {
		signature: (key, signed) => flip(sign(key, signed), -1)
	});
	badSignature('assert_es256_signed_by_another_key', 'A valid signature by a key that is not the stored one.', {
		signedBy: 'es256_b'
	});
	badSignature('assert_es256_signature_over_other_data', 'A valid signature over other authenticator data.', {
		signature: (key, signed) => sign(key, flip(signed, 33))
	});
	badSignature('assert_es256_signature_without_client_data_hash', 'A valid signature over the authenticator data alone.', {
		signature: (key, signed) => sign(key, signed.subarray(0, 37))
	});
	badSignature('assert_es256_raw_signature', 'r and s joined as 64 bytes, as COSE writes them. WebAuthn asks for DER.', {
		signature: (key, signed) => {
			const [r, s] = ecdsaSign(key.d, signed);
			return cat(toBytes(r, 32), toBytes(s, 32));
		}
	});
	badSignature('assert_es256_der_trailing_byte', 'A valid DER signature with one byte after it.', {
		signature: (key, signed) => cat(sign(key, signed), [0x00])
	});
	badSignature('assert_es256_der_padded_integer', 'r with a leading zero byte it does not need: BER, not DER.', {
		signature: (key, signed) => {
			const [r, s] = ecdsaSign(key.d, signed);
			const paddedR = cat([0x02, toBytes(r, 32).length + 2, 0x00, 0x00], toBytes(r, 32));
			const body = cat(paddedR, derInteger(s));
			return cat([0x30, body.length], body);
		}
	});
	badSignature('assert_es256_der_long_form_length', 'The outer length in the long form, which DER forbids below 128.', {
		signature: (key, signed) => {
			const der = sign(key, signed);
			return cat([0x30, 0x81, der[1]], der.subarray(2));
		}
	});
	badSignature('assert_es256_r_zero', 'r is 0.', {
		signature: (key, signed) => derSignature([0n, ecdsaSign(key.d, signed)[1]])
	});
	badSignature('assert_es256_s_is_the_group_order', 's is n, which is 0 modulo n.', {
		signature: (key, signed) => derSignature([ecdsaSign(key.d, signed)[0], P256.n])
	});
	badSignature('assert_rs256_signature_bit_flipped', 'One bit is changed.', {
		key: 'rs256_a',
		signature: (key, signed) => flip(sign(key, signed), -1)
	});
	badSignature('assert_rs256_signature_one_byte_longer', 'A zero byte in front: the signature must be exactly as long as the modulus (RFC 8017, 8.2.2, step 1).', {
		key: 'rs256_a',
		signature: (key, signed) => cat([0x00], sign(key, signed))
	});
	badSignature('assert_rs256_signature_one_byte_shorter', 'The last byte is missing.', {
		key: 'rs256_a',
		signature: (key, signed) => sign(key, signed).subarray(0, 255)
	});
	badSignature('assert_rs256_signature_is_the_modulus', 's is n: the signature representative is out of range.', {
		key: 'rs256_a',
		signature: (key) => toBytes(key.n, 256)
	});
	badSignature('assert_rs256_digest_info_without_null', 'The encoded message leaves out the NULL parameters of the hash: a lenient parser accepts it, a comparison does not.', {
		key: 'rs256_a',
		signature: (key, signed) =>
			rsaSignEncoded(key, pkcs1Encode(signed, 256, Buffer.from('302f300b06096086480165030402010420', 'hex')))
	});
	badSignature('assert_rs256_short_padding_and_trailing_bytes', 'Eight bytes of padding and garbage after the hash: the shape of a forgery against a verifier that parses.', {
		key: 'rs256_a',
		signature: (key, signed) => {
			const t = cat(SHA256_DIGEST_INFO, sha256(signed));
			const encoded = cat([0x00, 0x01], Buffer.alloc(8, 0xff), [0x00], t, Buffer.alloc(256 - 11 - t.length, 0xa5));
			return rsaSignEncoded(key, encoded);
		}
	});
	badSignature('assert_rs256_sha1_digest_info', 'A valid PKCS #1 signature whose DigestInfo names SHA-1.', {
		key: 'rs256_a',
		signature: (key, signed) => {
			const t = cat(Buffer.from('3021300906052b0e03021a05000414', 'hex'), createHash('sha1').update(signed).digest());
			return rsaSignEncoded(key, cat([0x00, 0x01], Buffer.alloc(256 - t.length - 3, 0xff), [0x00], t));
		}
	});
	badSignature('assert_rs256_signed_by_another_key', 'A valid signature by another RSA key.', {
		key: 'rs256_a',
		signature: (key, signed) => sign(KEYS.rs256_3482, signed).subarray(0, 256)
	});

	// --- The counter --------------------------------------------------------------------------------------
	assertion('assert_counter_repeated', 'counter', ['OA-58'], 'The counter did not rise: stored 6, now 6. A copy of the credential may exist.', {
		key: 'rs256_a',
		counter: 6,
		storedCounter: 6
	});
	assertion('assert_counter_went_back', 'counter', ['OA-58'], 'Stored 6, now 5.', { key: 'rs256_a', counter: 5, storedCounter: 6 });
	assertion('assert_counter_reset_to_zero', 'counter', ['OA-58'], 'Stored 7, now 0: either value being nonzero makes the comparison apply.', {
		counter: 0,
		storedCounter: 7
	});

	// --- A stored key the server cannot use ------------------------------------------------------------------
	const okp = cbor.map([
		[cbor.int(1), cbor.int(1)],
		[cbor.int(3), cbor.int(-8)],
		[cbor.int(-1), cbor.int(6)],
		[cbor.int(-2), cbor.bytes(derive('an Ed25519 public key'))]
	]);
	assertion('assert_stored_key_eddsa', 'algorithm', ['OA-56'], 'The stored key is for EdDSA. The server refuses it and does not guess.', {
		stored: { public_key: b64(okp) }
	});
	assertion('assert_stored_key_not_cbor', 'key', ['OA-56'], 'The stored key is not a COSE key at all: a row that was tampered with refuses, and nothing panics.', {
		stored: { public_key: b64(derive('not a key', 40)) }
	});

	// --- Registrations that are accepted ---------------------------------------------------------------------
	registration('register_es256_none', 'accept', ['OA-60', 'OA-65', 'OA-66'], 'An ES256 passkey with no attestation.');
	registration('register_es256_synced', 'accept', ['OA-53', 'OA-60'], 'A multi-device passkey: BE and BS are recorded.', {
		flags: ['up', 'uv', 'at', 'be', 'bs']
	});
	registration('register_rs256_none', 'accept', ['OA-60', 'OA-65'], 'A 2048-bit RS256 passkey, as Windows Hello makes with a TPM.', {
		key: 'rs256_a',
		counter: 1
	});
	registration('register_rs256_3482_bit_key', 'accept', ['OA-65'], 'A modulus between the two limits whose size is not a power of two.', {
		key: 'rs256_3482'
	});
	registration('register_es256_packed_self', 'accept', ['OA-66'], 'Self attestation: the new key signs its own registration.', {
		attestation: (key, signed) => [
			'packed',
			cbor.map([
				[cbor.text('alg'), cbor.int(-7)],
				[cbor.text('sig'), cbor.bytes(sign(key, signed))]
			])
		]
	});
	registration('register_rs256_packed_self', 'accept', ['OA-66'], 'Self attestation with RS256.', {
		key: 'rs256_a',
		attestation: (key, signed) => [
			'packed',
			cbor.map([
				[cbor.text('alg'), cbor.int(-257)],
				[cbor.text('sig'), cbor.bytes(sign(key, signed))]
			])
		]
	});
	registration('register_with_cred_protect', 'accept', ['OA-54'], 'A security key reports its credProtect level unasked (CTAP 2.2, 12.1). It is read and not used.', {
		flags: ['up', 'uv', 'at', 'ed'],
		extensions: cbor.map([[cbor.text('credProtect'), cbor.int(2)]])
	});
	registration('register_with_cred_props', 'accept', ['OA-54'], 'The client says the credential is discoverable. It is read and not used.', {
		finish: (one) => {
			one.response.clientExtensionResults = { credProps: { rk: true } };
		}
	});
	registration('register_longest_credential_id', 'accept', ['OA-63'], 'A credential id of 1,023 bytes, the longest there is.', {
		attested: attested(ecA, { credentialId: derive('a long credential id', 1023) }),
		finish: (one) => {
			one.response.id = one.response.rawId = b64(derive('a long credential id', 1023));
			one.accepted.credential_id = one.response.id;
		}
	});
	registration('register_setup_es256', 'accept', ['OA-30', 'OA-60'], 'A new operator\'s first passkey, with their setup token.', {
		purpose: 'setup_register'
	});
	registration('register_second_passkey', 'accept', ['OA-67'], 'An operator who has one passkey adds another.', {
		key: 'es256_b',
		finish: (one) => {
			one.operators[0].passkeys = [passkey(ecA)];
		}
	});
	// The SubjectPublicKeyInfo of a P-256 key (RFC 5480), which is what getPublicKey() returns.
	const spki = ({ x, y }) =>
		cat(Buffer.from('3059301306072a8648ce3d020106082a8648ce3d03010703420004', 'hex'), toBytes(x, 32), toBytes(y, 32));
	registration('register_with_every_member_to_json_writes', 'accept', ['OA-61'], 'The whole of what toJSON() writes: the copies beside the attestation object are declared and not read.', {
		finish: (one, { key, authData }) => {
			Object.assign(one.response.response, {
				authenticatorData: b64(authData),
				publicKey: b64(spki(key)),
				publicKeyAlgorithm: -7,
				transports: ['hybrid', 'internal']
			});
		}
	});
	registration('register_copies_that_disagree', 'accept', ['OA-61'], 'The copies say other things than the attestation object. Nothing is taken from them, so what is recorded is the attestation object\'s.', {
		finish: (one) => {
			Object.assign(one.response.response, {
				authenticatorData: b64(derive('not the authenticator data', 37)),
				publicKey: null,
				publicKeyAlgorithm: -8,
				transports: 7
			});
		}
	});

	// --- Registration: the ceremony, the setup token, recovery ------------------------------------------------
	registration('register_at_expiry', 'ceremony', ['OA-13'], 'Exactly at the ceremony\'s expiry.', {
		finish: (one) => {
			one.now_ms = T0 + LIFETIME_MS;
		}
	});
	registration('register_consumed_challenge', 'ceremony', ['OA-14'], 'A second response to one challenge.', {
		finish: (one) => {
			one.ceremony_record.consumed = true;
		}
	});
	registration('register_in_another_session', 'ceremony', ['OA-12'], 'Begun by one session, finished by another.', {
		finish: (one) => {
			one.presented.session = 's2';
			one.sessions.push({ name: 's2', operator: 'grace' });
		}
	});
	registration('register_response_sent_to_setup', 'ceremony', ['OA-11'], 'A response made for adding a passkey, sent as a new operator\'s setup.', {
		finish: (one) => {
			one.presented = { purpose: 'setup_register', browser: 'b1', session: null, setup_token: 't1' };
			one.setup_tokens = [{ name: 't1', operator: 'ada', issued_ms: T0 - 60_000, expires_ms: T0 + 3_600_000, spent: false, replaced: false }];
		}
	});
	const setup = (name, why, finish) => registration(name, 'setup', ['OA-27', 'OA-28'], why, { purpose: 'setup_register', finish });
	setup('register_setup_token_expired', 'The setup token expired, at exactly its expiry, while the ceremony was open.', (one) => {
		one.setup_tokens[0].expires_ms = one.now_ms;
	});
	setup('register_setup_token_replaced', 'A newer setup token was issued for the operator: the older one, and what was begun with it, is dead.', (one) => {
		one.setup_tokens[0].replaced = true;
		one.setup_tokens.push({ name: 't2', operator: 'ada', issued_ms: T0 - 60_000, expires_ms: T0 + 3_600_000, spent: false, replaced: false });
	});
	setup('register_setup_token_spent', 'The setup was already completed with this token.', (one) => {
		one.setup_tokens[0].spent = true;
	});
	setup('register_setup_token_unknown', 'The request carries a token the server does not hold.', (one) => {
		one.presented.setup_token = 't9';
	});
	setup('register_setup_token_issued_after_the_clock', 'The token is dated after the server\'s clock, so a clock that steps back extends no token.', (one) => {
		one.setup_tokens[0].issued_ms = one.now_ms + 1;
	});
	registration('register_setup_token_of_another_operator', 'ceremony', ['OA-12'], 'A valid token of another operator, with a ceremony that was begun with this operator\'s token.', {
		purpose: 'setup_register',
		finish: (one) => {
			one.presented.setup_token = 't2';
			one.setup_tokens.push({ name: 't2', operator: 'grace', issued_ms: T0 - 60_000, expires_ms: T0 + 3_600_000, spent: false, replaced: false });
		}
	});
	registration('register_setup_disabled_operator', 'disabled', ['OA-28'], 'The operator was disabled after the token was issued.', {
		purpose: 'setup_register',
		finish: (one) => {
			one.operators[0].disabled = true;
		}
	});

	// --- Registration: client data and authenticator data --------------------------------------------------------
	registration('register_type_get', 'type', ['OA-62'], 'An authentication\'s client data in a registration.', {
		clientData: { type: 'webauthn.get' }
	});
	registration('register_challenge_of_another_ceremony', 'challenge', ['OA-62'], 'Made for another challenge.', {
		clientData: { challenge: challengeOf('some other ceremony') }
	});
	registration('register_origin_other_host', 'origin', ['OA-62'], 'Made on another site.', {
		clientData: { origin: 'https://console.ownrmm-test.example' }
	});
	registration('register_cross_origin_true', 'cross_origin', ['OA-62'], 'Made inside a frame of another origin.', {
		clientData: { crossOrigin: true }
	});
	registration('register_rp_id_parent_domain', 'rp_id', ['OA-63'], 'A credential scoped to the parent domain.', {
		rpId: 'ownrmm.test'
	});
	registration('register_user_not_present', 'user_presence', ['OA-63'], 'UP is not set.', { flags: ['uv', 'at'] });
	registration('register_user_not_verified', 'user_verification', ['OA-63'], 'UV is not set: the passkey could not be the two factors it must be.', {
		flags: ['up', 'at']
	});
	registration('register_backed_up_but_not_eligible', 'backup_flags', ['OA-63'], 'BS without BE.', {
		flags: ['up', 'uv', 'at', 'bs']
	});
	registration('register_reserved_flag', 'flags', ['OA-63'], 'A reserved bit is set.', { flags: ['up', 'uv', 'at', 'rfu1'] });
	registration('register_without_attested_data', 'flags', ['OA-63'], 'AT is not set, so there is no key to register.', {
		authData: cat(sha256(utf8(RP.id)), [flagsByte(['up', 'uv'])], u32(0))
	});
	registration('register_attested_data_cut_short', 'encoding', ['OA-63'], 'The authenticator data ends inside the credential id.', {
		authData: cat(sha256(utf8(RP.id)), [flagsByte(['up', 'uv', 'at'])], u32(0), attested(ecA).subarray(0, 30))
	});
	registration('register_trailing_byte_after_key', 'encoding', ['OA-63'], 'A byte after the public key with ED not set.', {
		attested: cat(attested(ecA), [0x00])
	});
	registration('register_credential_id_too_long', 'encoding', ['OA-63'], 'A credential id of 1,024 bytes.', {
		attested: attested(ecA, { credentialId: derive('a credential id that is too long', 1024) }),
		finish: (one) => {
			one.response.id = one.response.rawId = b64(derive('a credential id that is too long', 1024));
		}
	});
	registration('register_credential_id_empty', 'encoding', ['OA-63'], 'A credential id of no bytes.', {
		attested: attested(ecA, { credentialId: Buffer.alloc(0) }),
		finish: (one) => {
			one.response.id = one.response.rawId = '';
		}
	});
	registration('register_raw_id_is_not_the_attested_id', 'encoding', ['OA-63'], 'rawId names one credential and the authenticator data another.', {
		finish: (one) => {
			one.response.id = one.response.rawId = b64(ecB.credentialId);
		}
	});

	// --- Registration: algorithms and keys ---------------------------------------------------------------------------
	const withKey = (name, expect, rules, why, cose) => registration(name, expect, rules, why, { attested: attested(ecA, { cose }) });
	withKey('register_eddsa', 'algorithm', ['OA-65'], 'EdDSA (-8) with an Ed25519 key. The server did not offer it.', okp);
	withKey('register_es384', 'algorithm', ['OA-65'], 'ES384 (-35).', cbor.map([
		[cbor.int(1), cbor.int(2)],
		[cbor.int(3), cbor.int(-35)],
		[cbor.int(-1), cbor.int(2)],
		[cbor.int(-2), cbor.bytes(derive('P-384 x', 48))],
		[cbor.int(-3), cbor.bytes(derive('P-384 y', 48))]
	]));
	withKey('register_ps256', 'algorithm', ['OA-65'], 'PS256 (-37): the same RSA key under an algorithm the server did not offer.', cbor.map([
		[cbor.int(1), cbor.int(3)],
		[cbor.int(3), cbor.int(-37)],
		[cbor.int(-1), cbor.bytes(toBytes(rsaA.n))],
		[cbor.int(-2), cbor.bytes(toBytes(rsaA.e))]
	]));
	withKey('register_rs1', 'algorithm', ['OA-65'], 'RS1 (-65535): RSA with SHA-1.', cbor.map([
		[cbor.int(1), cbor.int(3)],
		[cbor.int(3), cbor.int(-65535)],
		[cbor.int(-1), cbor.bytes(toBytes(rsaA.n))],
		[cbor.int(-2), cbor.bytes(toBytes(rsaA.e))]
	]));
	withKey('register_key_alg_as_text', 'algorithm', ['OA-65'], 'alg as the text ES256. COSE allows a text there; the server offered -7 and -257, and any other value is an algorithm it did not offer.', cbor.map([
		[cbor.int(1), cbor.int(2)],
		[cbor.int(3), cbor.text('ES256')],
		[cbor.int(-1), cbor.int(1)],
		[cbor.int(-2), cbor.bytes(toBytes(ecA.x, 32))],
		[cbor.int(-3), cbor.bytes(toBytes(ecA.y, 32))]
	]));
	withKey('register_key_without_alg', 'key', ['OA-65'], 'No alg at all: there is no algorithm to refuse, and the key is not one the server can read.', cbor.map([
		[cbor.int(1), cbor.int(2)],
		[cbor.int(-1), cbor.int(1)],
		[cbor.int(-2), cbor.bytes(toBytes(ecA.x, 32))],
		[cbor.int(-3), cbor.bytes(toBytes(ecA.y, 32))]
	]));
	withKey('register_es256_with_rsa_key_type', 'key', ['OA-65'], 'alg says ES256 and kty says RSA.', cbor.map([
		[cbor.int(1), cbor.int(3)],
		[cbor.int(3), cbor.int(-7)],
		[cbor.int(-1), cbor.bytes(toBytes(rsaA.n))],
		[cbor.int(-2), cbor.bytes(toBytes(rsaA.e))]
	]));
	const ecWith = (changes) => {
		const entries = new Map([
			[1, cbor.int(2)],
			[3, cbor.int(-7)],
			[-1, cbor.int(1)],
			[-2, cbor.bytes(toBytes(ecA.x, 32))],
			[-3, cbor.bytes(toBytes(ecA.y, 32))]
		]);
		for (const [label, value] of changes) entries.set(label, value);
		return cbor.map([...entries].map(([label, value]) => [cbor.int(label), value]));
	};
	withKey('register_es256_on_p384', 'key', ['OA-65'], 'ES256 must name P-256.', ecWith([[-1, cbor.int(2)]]));
	withKey('register_es256_point_not_on_curve', 'key', ['OA-65'], 'y is one more than it should be: the point is not on P-256.', ecWith([
		[-3, cbor.bytes(toBytes(ecA.y + 1n, 32))]
	]));
	withKey('register_es256_compressed_point', 'key', ['OA-65'], 'y as a boolean: the compressed form, which WebAuthn forbids for ES256.', ecWith([
		[-3, cbor.bool(true)]
	]));
	withKey('register_es256_short_coordinate', 'key', ['OA-65'], 'x of 31 bytes: a leading zero must be kept.', ecWith([
		[-2, cbor.bytes(toBytes(ecA.x, 32).subarray(1))]
	]));
	withKey('register_es256_x_is_the_field_prime', 'key', ['OA-65'], 'x is p: a coordinate must be less than the field\'s prime.', ecWith([
		[-2, cbor.bytes(toBytes(P256.p, 32))]
	]));
	withKey('register_es256_with_key_id', 'key', ['OA-65'], 'An optional parameter (kid) that a credential public key must not carry.', cbor.map([
		[cbor.int(1), cbor.int(2)],
		[cbor.int(2), cbor.bytes(utf8('kid'))],
		[cbor.int(3), cbor.int(-7)],
		[cbor.int(-1), cbor.int(1)],
		[cbor.int(-2), cbor.bytes(toBytes(ecA.x, 32))],
		[cbor.int(-3), cbor.bytes(toBytes(ecA.y, 32))]
	]));
	withKey('register_es256_members_out_of_order', 'key', ['OA-65'], 'The right members, not in the canonical order.', cbor.map([
		[cbor.int(3), cbor.int(-7)],
		[cbor.int(1), cbor.int(2)],
		[cbor.int(-1), cbor.int(1)],
		[cbor.int(-2), cbor.bytes(toBytes(ecA.x, 32))],
		[cbor.int(-3), cbor.bytes(toBytes(ecA.y, 32))]
	]));
	withKey('register_es256_duplicate_member', 'key', ['OA-65'], 'alg twice, with two values.', cbor.map([
		[cbor.int(1), cbor.int(2)],
		[cbor.int(3), cbor.int(-7)],
		[cbor.int(3), cbor.int(-257)],
		[cbor.int(-1), cbor.int(1)],
		[cbor.int(-2), cbor.bytes(toBytes(ecA.x, 32))],
		[cbor.int(-3), cbor.bytes(toBytes(ecA.y, 32))]
	]));
	withKey('register_es256_integer_not_shortest', 'key', ['OA-65'], 'kty written in two bytes where one is enough.', cat(
		[0xa5, 0x01, 0x18, 0x02],
		coseEc(ecA).subarray(3)
	));
	withKey('register_es256_indefinite_length_map', 'key', ['OA-65'], 'The key as an indefinite-length map.', cat(
		[0xbf],
		coseEc(ecA).subarray(1),
		[0xff]
	));
	const rsaWith = (n, e) =>
		cbor.map([
			[cbor.int(1), cbor.int(3)],
			[cbor.int(3), cbor.int(-257)],
			[cbor.int(-1), cbor.bytes(n)],
			[cbor.int(-2), cbor.bytes(e)]
		]);
	withKey('register_rs256_1128_bit_key', 'key', ['OA-65'], 'A modulus under 2,048 bits.', KEYS.rs256_1128.cose);
	withKey('register_rs256_2047_bit_key', 'key', ['OA-65'], 'A modulus of 256 bytes whose top bit is clear: 2,047 bits.', rsaWith(
		toBytes(rsaA.n >> 1n, 256),
		toBytes(65537n)
	));
	withKey('register_rs256_4484_bit_key', 'key', ['OA-65'], 'A modulus over 4,096 bits.', KEYS.rs256_4484.cose);
	withKey('register_rs256_exponent_3', 'key', ['OA-65'], 'A public exponent of 3.', rsaWith(toBytes(rsaA.n), toBytes(3n)));
	withKey('register_rs256_exponent_padded', 'key', ['OA-65'], '65537 with a leading zero byte: not the fewest bytes (RFC 8230, section 4).', rsaWith(
		toBytes(rsaA.n),
		Buffer.from([0, 1, 0, 1])
	));
	withKey('register_rs256_modulus_padded', 'key', ['OA-65'], 'The modulus with a leading zero byte.', rsaWith(
		cat([0x00], toBytes(rsaA.n)),
		toBytes(65537n)
	));
	withKey('register_rs256_even_modulus', 'key', ['OA-65'], 'An even modulus.', rsaWith(toBytes(rsaA.n - 1n), toBytes(65537n)));

	// --- Registration: attestation and extensions -----------------------------------------------------------------------
	const packed = (entries) => (key, signed) => ['packed', cbor.map(entries(key, signed))];
	registration('register_none_with_a_statement', 'attestation', ['OA-66'], 'fmt is none and attStmt is not empty.', {
		attestation: () => ['none', cbor.map([[cbor.text('sig'), cbor.bytes(derive('a stray signature', 8))]])]
	});
	registration('register_packed_bad_signature', 'attestation', ['OA-66'], 'Self attestation whose signature does not verify.', {
		attestation: packed((key, signed) => [
			[cbor.text('alg'), cbor.int(-7)],
			[cbor.text('sig'), cbor.bytes(flip(sign(key, signed), -1))]
		])
	});
	registration('register_packed_other_algorithm', 'attestation', ['OA-66'], 'Self attestation that names another algorithm than the key\'s.', {
		attestation: packed((key, signed) => [
			[cbor.text('alg'), cbor.int(-257)],
			[cbor.text('sig'), cbor.bytes(sign(key, signed))]
		])
	});
	registration('register_packed_with_certificates', 'attestation', ['OA-66'], 'A certificate chain. The server asked for no attestation and holds no trust anchors.', {
		attestation: packed((key, signed) => [
			[cbor.text('alg'), cbor.int(-7)],
			[cbor.text('sig'), cbor.bytes(sign(key, signed))],
			[cbor.text('x5c'), cbor.array([cbor.bytes(derive('not a certificate', 64))])]
		])
	});
	for (const fmt of ['fido-u2f', 'tpm', 'android-key', 'apple', 'unheard-of']) {
		registration(`register_fmt_${fmt.replace('-', '_')}`, 'attestation', ['OA-66'], `An attestation statement of format ${fmt}.`, {
			attestation: () => [fmt, cbor.map([])]
		});
	}
	registration('register_attestation_object_extra_member', 'encoding', ['OA-63'], 'A fourth member in the attestation object.', {
		attestationObject: (fmt, attStmt, authData) =>
			cbor.map([
				[cbor.text('fmt'), cbor.text(fmt)],
				[cbor.text('attStmt'), attStmt],
				[cbor.text('authData'), cbor.bytes(authData)],
				[cbor.text('more'), cbor.int(1)]
			])
	});
	registration('register_attestation_object_without_auth_data', 'encoding', ['OA-63'], 'No authData member.', {
		attestationObject: (fmt, attStmt) =>
			cbor.map([
				[cbor.text('fmt'), cbor.text(fmt)],
				[cbor.text('attStmt'), attStmt]
			])
	});
	registration('register_attestation_object_trailing_byte', 'encoding', ['OA-63'], 'A byte after the attestation object.', {
		attestationObject: (fmt, attStmt, authData) =>
			cat(
				cbor.map([
					[cbor.text('fmt'), cbor.text(fmt)],
					[cbor.text('attStmt'), attStmt],
					[cbor.text('authData'), cbor.bytes(authData)]
				]),
				[0x00]
			)
	});
	registration('register_attestation_object_tagged', 'encoding', ['OA-63'], 'The attestation object inside a CBOR tag.', {
		attestationObject: (fmt, attStmt, authData) =>
			cat(
				[0xd8, 0x18],
				cbor.map([
					[cbor.text('fmt'), cbor.text(fmt)],
					[cbor.text('attStmt'), attStmt],
					[cbor.text('authData'), cbor.bytes(authData)]
				])
			)
	});
	registration('register_attestation_object_members_in_another_order', 'accept', ['OA-63'], 'authData first: only a credential public key must be in canonical order.', {
		attestationObject: (fmt, attStmt, authData) =>
			cbor.map([
				[cbor.text('authData'), cbor.bytes(authData)],
				[cbor.text('fmt'), cbor.text(fmt)],
				[cbor.text('attStmt'), attStmt]
			])
	});
	// --- Registration: how strictly CBOR is read (OA-64) ------------------------------------------------------------------
	const nested = (innermost) => packed((key, signed) => [
		[cbor.text('alg'), cbor.int(-7)],
		[cbor.text('sig'), cbor.bytes(sign(key, signed))],
		[cbor.text('x5c'), cbor.array([innermost])]
	]);
	registration('register_four_levels_of_cbor', 'attestation', ['OA-64', 'OA-66'], 'Four arrays and maps, one inside another, are read: the statement is then refused for its certificates.', {
		attestation: nested(cbor.array([cbor.bytes(derive('not a certificate', 64))]))
	});
	registration('register_five_levels_of_cbor', 'encoding', ['OA-64'], 'A fifth array inside the fourth, empty as it is, is one level too many.', {
		attestation: nested(cbor.array([cbor.array([])]))
	});
	registration('register_extension_with_eight_byte_integer', 'encoding', ['OA-64'], '4,294,967,296 needs an eight-byte argument, which the server reads nowhere.', {
		flags: ['up', 'uv', 'at', 'ed'],
		extensions: cbor.map([[cbor.text('example'), Buffer.from('1b0000000100000000', 'hex')]])
	});
	registration('register_extension_with_byte_string_key', 'encoding', ['OA-64'], 'A map whose key is a byte string. A key is an integer or text.', {
		flags: ['up', 'uv', 'at', 'ed'],
		extensions: cbor.map([[cbor.bytes(utf8('example')), cbor.bool(true)]])
	});
	registration('register_fmt_not_utf8', 'encoding', ['OA-64'], 'fmt is a text string whose bytes are not UTF-8.', {
		attestationObject: (fmt, attStmt, authData) =>
			cbor.map([
				[cbor.text('fmt'), Buffer.from([0x64, 0x6e, 0x6f, 0xff, 0x65])],
				[cbor.text('attStmt'), attStmt],
				[cbor.text('authData'), cbor.bytes(authData)]
			])
	});
	registration('register_unknown_extension', 'extension', ['OA-54'], 'An authenticator extension output outside the two the server reads.', {
		flags: ['up', 'uv', 'at', 'ed'],
		extensions: cbor.map([[cbor.text('hmac-secret'), cbor.bool(true)]])
	});
	registration('register_cred_protect_out_of_range', 'extension', ['OA-54'], 'credProtect is 1, 2 or 3.', {
		flags: ['up', 'uv', 'at', 'ed'],
		extensions: cbor.map([[cbor.text('credProtect'), cbor.int(4)]])
	});
	registration('register_extension_flag_without_data', 'encoding', ['OA-63'], 'ED is set and the authenticator data ends after the key.', {
		flags: ['up', 'uv', 'at', 'ed']
	});
	registration('register_extension_data_without_flag', 'encoding', ['OA-63'], 'An extension map follows the key and ED is not set.', {
		extensions: cbor.map([[cbor.text('credProtect'), cbor.int(2)]])
	});
	registration('register_unknown_client_extension', 'extension', ['OA-54'], 'A client extension output the server does not know.', {
		finish: (one) => {
			one.response.clientExtensionResults = { largeBlob: { supported: true } };
		}
	});

	// --- Registration: what the operator already has ------------------------------------------------------------------------
	registration('register_credential_already_registered', 'duplicate_credential', ['OA-67'], 'The operator already has this credential.', {
		finish: (one) => {
			one.operators[0].passkeys = [passkey(ecA)];
		}
	});
	registration('register_credential_of_another_operator', 'duplicate_credential', ['OA-67'], 'Another operator has a credential of this id. The answer does not say whose.', {
		finish: (one) => {
			one.operators[1].passkeys = [passkey(ecA)];
		}
	});
	registration('register_eleventh_passkey', 'limit', ['OA-67'], 'The operator has ten passkeys already.', {
		finish: (one) => {
			one.operators[0].passkeys = Array.from({ length: 10 }, (_, index) =>
				passkey(ecB, { id: b64(derive(`one of ten credentials ${index}`)) })
			);
		}
	});

	// --- Confirming a new passkey (OA-68): an assertion by the candidate, and nothing else ------------------------------------
	const confirm = (name, expect, why, o = {}) =>
		assertion(name, expect, ['OA-68'], why, {
			purpose: 'passkey_confirm',
			...o,
			finish: (one) => {
				one.ceremony_record.candidate = one.operators[0].passkeys[0];
				one.operators[0].passkeys = [];
				if (expect === 'accept') one.accepted.confirmed = true;
				o.finish?.(one);
			}
		});
	confirm('confirm_es256', 'accept', 'The new passkey proves itself: only now is it stored.');
	confirm('confirm_rs256', 'accept', 'The same with RS256.', { key: 'rs256_a', counter: 2, storedCounter: 1 });
	confirm('confirm_with_another_credential', 'unknown_credential', 'An assertion by a passkey the operator already has does not confirm the new one.', {
		finish: (one) => {
			one.ceremony_record.candidate = passkey(ecB);
			one.operators[0].passkeys = [passkey(ecA)];
		}
	});
	confirm('confirm_with_own_user_handle', 'accept', 'A discoverable credential returns its user handle, which is the handle the creation options gave it.', {
		finish: (one) => {
			one.response.response.userHandle = OPERATORS.ada.user_handle;
		}
	});
	confirm('confirm_with_another_user_handle', 'user_handle', 'A user handle that is present must be the operator\'s own at a confirmation too (OA-55).', {
		finish: (one) => {
			one.response.response.userHandle = OPERATORS.grace.user_handle;
		}
	});
	confirm('confirm_when_ten_passkeys_exist', 'limit', 'Two registrations were open when the operator had nine passkeys. The first was confirmed; the second would be an eleventh.', {
		finish: (one) => {
			one.operators[0].passkeys = Array.from({ length: 10 }, (_, index) =>
				passkey(ecB, { id: b64(derive(`one of ten credentials ${index}`)) })
			);
		}
	});
	confirm('confirm_credential_registered_meanwhile', 'duplicate_credential', 'The credential id was stored for another operator after this registration was accepted.', {
		finish: (one) => {
			one.operators[1].passkeys = [passkey(ecA)];
		}
	});
	confirm('confirm_badly_signed', 'signature', 'Whoever answers does not hold the new key.', { signedBy: 'es256_b' });
	confirm('confirm_without_user_verification', 'user_verification', 'The confirmation needs user verification too.', { flags: ['up'] });
	confirm('confirm_setup_es256', 'accept', 'A new operator\'s first passkey proves itself, and the setup token is spent.', {
		purpose: 'setup_confirm',
		finish: (one) => {
			one.presented = { purpose: 'setup_confirm', browser: 'b1', session: null, setup_token: 't1' };
			one.ceremony_record.session = null;
			one.ceremony_record.setup_token = 't1';
			one.sessions = [];
			one.setup_tokens = [{ name: 't1', operator: 'ada', issued_ms: T0 - 60_000, expires_ms: T0 + 3_600_000, spent: false, replaced: false }];
		}
	});
	confirm('confirm_setup_after_token_replaced', 'setup', 'Recovery began again while this setup was open: a newer token replaced the one it was begun with.', {
		purpose: 'setup_confirm',
		finish: (one) => {
			one.presented = { purpose: 'setup_confirm', browser: 'b1', session: null, setup_token: 't1' };
			one.ceremony_record.session = null;
			one.ceremony_record.setup_token = 't1';
			one.sessions = [];
			one.setup_tokens = [
				{ name: 't1', operator: 'ada', issued_ms: T0 - 60_000, expires_ms: T0 + 3_600_000, spent: false, replaced: true },
				{ name: 't2', operator: 'ada', issued_ms: T0 - 60_000, expires_ms: T0 + 3_600_000, spent: false, replaced: false }
			];
		}
	});

	return {
		v: 1,
		about:
			'Synthetic WebAuthn ceremonies for docs/spec/operator-accounts.md (OA-80 to OA-83). Written by make.mjs and checked by check.mjs, both beside this file. Every key is test material derived from a label printed in make.mjs: no build trusts one.',
		relying_party: RP,
		lifetime_ms: LIFETIME_MS,
		algorithms: [-7, -257],
		outcomes: [...new Set(cases.map((one) => one.expect))].sort(),
		cases
	};
};

// ---------------------------------------------------------------------------------------------------

const target = fileURLToPath(new URL('./cases.json', import.meta.url));
const text = `${JSON.stringify(build(), null, '\t')}\n`;
const names = new Set(cases.map((one) => one.name));
if (names.size !== cases.length) throw new Error('two cases share a name');
if (process.argv.includes('--check')) {
	if (readFileSync(target, 'utf8') !== text) {
		console.error('cases.json is not what make.mjs writes. Run make.mjs and review the difference.');
		process.exit(1);
	}
	console.log(`cases.json is what make.mjs writes: ${cases.length} cases.`);
} else {
	writeFileSync(target, text);
	console.log(`wrote ${cases.length} cases to ${target}`);
}
