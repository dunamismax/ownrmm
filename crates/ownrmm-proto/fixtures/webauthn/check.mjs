// Checks cases.json against the rules of docs/spec/operator-accounts.md (OA-44 to OA-68).
//
//   node crates/ownrmm-proto/fixtures/webauthn/check.mjs
//
// It needs Node and nothing else. For every case it decides, from the case's inputs alone, what a server
// that follows the rules answers, and fails unless that is the case's `expect`.
//
// It shares no code with make.mjs. make.mjs writes CBOR, DER and signatures with its own arithmetic; this
// file reads them with its own readers and verifies every signature with Node's crypto (OpenSSL). A fault
// in one of the two shows as a disagreement. This file is a check of the fixtures and is not the server's
// verifier: it is written to be read beside the rules, one rule at a time.

import { createHash, createPublicKey, verify as cryptoVerify, constants } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

class Refused extends Error {
	constructor(reason) {
		super(reason);
		this.reason = reason;
	}
}
const refuse = (reason) => {
	throw new Refused(reason);
};
const sha256 = (bytes) => createHash('sha256').update(bytes).digest();

// --- base64url without padding, with one encoding for every byte string (PR-13) ----------------------
const unb64 = (text, reason = 'encoding') => {
	if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) refuse(reason);
	const bytes = Buffer.from(text, 'base64url');
	if (bytes.toString('base64url') !== text) refuse(reason);
	return bytes;
};

// --- JSON as ownrmm_proto::json reads it: no duplicate member, no byte order mark --------------------
const parseClientData = (bytes) => {
	let text;
	try {
		text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
	} catch {
		refuse('encoding');
	}
	if (text.charCodeAt(0) === 0xfeff) refuse('encoding');
	let value;
	try {
		value = JSON.parse(text);
	} catch {
		refuse('encoding');
	}
	if (value === null || typeof value !== 'object' || Array.isArray(value)) refuse('encoding');
	// JSON.parse keeps the last of two members with one name. Count the names at the top level instead.
	const names = [...text.matchAll(/"((?:[^"\\]|\\.)*)"\s*:/g)].map((match) => match[1]);
	const topLevel = names.filter((name) => Object.hasOwn(value, name));
	if (new Set(topLevel).size !== topLevel.length) refuse('encoding');
	return value;
};

// --- CBOR (RFC 8949): definite lengths, shortest heads, no tag, no float, unique keys ------------------
/** Reads one item at `offset`. Returns [value, next offset]. Maps come back as arrays of [key, value]. */
const readCbor = (bytes, offset, depth = 0) => {
	if (depth > 4 || offset >= bytes.length) refuse('cbor');
	const first = bytes[offset];
	const major = first >> 5;
	const info = first & 31;
	let argument;
	let at = offset + 1;
	if (info < 24) argument = info;
	else if (info <= 26) {
		const width = 1 << (info - 24);
		if (at + width > bytes.length) refuse('cbor');
		argument = Number(bytes.readUIntBE(at, width));
		at += width;
		if (argument < [24, 0x100, 0x10000][info - 24]) refuse('cbor'); // not the shortest form
	} else refuse('cbor'); // 64-bit arguments, reserved values and indefinite lengths
	switch (major) {
		case 0:
			return [argument, at];
		case 1:
			return [-1 - argument, at];
		case 2:
		case 3: {
			if (at + argument > bytes.length) refuse('cbor');
			const slice = bytes.subarray(at, at + argument);
			if (major === 2) return [Buffer.from(slice), at + argument];
			try {
				return [new TextDecoder('utf-8', { fatal: true }).decode(slice), at + argument];
			} catch {
				return refuse('cbor');
			}
		}
		case 4: {
			const items = [];
			for (let index = 0; index < argument; index += 1) {
				let item;
				[item, at] = readCbor(bytes, at, depth + 1);
				items.push(item);
			}
			return [items, at];
		}
		case 5: {
			const entries = [];
			const seen = new Set();
			for (let index = 0; index < argument; index += 1) {
				const keyStart = at;
				let key;
				let value;
				[key, at] = readCbor(bytes, at, depth + 1);
				if (typeof key !== 'number' && typeof key !== 'string') refuse('cbor');
				const encodedKey = bytes.subarray(keyStart, at).toString('hex');
				if (seen.has(encodedKey)) refuse('cbor');
				seen.add(encodedKey);
				[value, at] = readCbor(bytes, at, depth + 1);
				entries.push({ key, value, encodedKey });
			}
			return [{ map: entries }, at];
		}
		case 7:
			if (first === 0xf4) return [false, at];
			if (first === 0xf5) return [true, at];
			return refuse('cbor');
		default:
			return refuse('cbor'); // a tag
	}
};
/** CTAP2 canonical order: a shorter key first, then byte by byte (CTAP 2.2, section 8). */
const inCanonicalOrder = (entries) =>
	entries.every((entry, index) => {
		if (index === 0) return true;
		const before = entries[index - 1].encodedKey;
		return before.length < entry.encodedKey.length || (before.length === entry.encodedKey.length && before < entry.encodedKey);
	});
const asObject = (item) => new Map(item.map.map(({ key, value }) => [key, value]));

// --- A credential public key (OA-56, OA-64, OA-65) ---------------------------------------------------------------
const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
const big = (bytes) => BigInt(`0x${bytes.toString('hex') || '0'}`);
const readKey = (bytes) => {
	let item;
	let end;
	try {
		[item, end] = readCbor(bytes, 0);
	} catch {
		refuse('key');
	}
	if (end !== bytes.length || !item?.map || !inCanonicalOrder(item.map)) refuse('key');
	const key = asObject(item);
	const alg = key.get(3);
	if (!Number.isInteger(alg)) refuse('key');
	if (alg !== -7 && alg !== -257) refuse('algorithm');
	const labels = [...key.keys()].join(',');
	if (alg === -7) {
		const [x, y] = [key.get(-2), key.get(-3)];
		if (labels !== '1,3,-1,-2,-3' || key.get(1) !== 2 || key.get(-1) !== 1) refuse('key');
		if (!Buffer.isBuffer(x) || !Buffer.isBuffer(y) || x.length !== 32 || y.length !== 32) refuse('key');
		const [bx, by] = [big(x), big(y)];
		if (bx >= P || by >= P || (by * by - (bx * bx * bx - 3n * bx + B)) % P !== 0n) refuse('key');
		const jwk = { kty: 'EC', crv: 'P-256', x: x.toString('base64url'), y: y.toString('base64url') };
		return { alg, publicKey: createPublicKey({ key: jwk, format: 'jwk' }) };
	}
	const [n, e] = [key.get(-1), key.get(-2)];
	if (labels !== '1,3,-1,-2' || key.get(1) !== 3 || !Buffer.isBuffer(n) || !Buffer.isBuffer(e)) refuse('key');
	if (n.length === 0 || n[0] === 0 || !e.equals(Buffer.from([1, 0, 1]))) refuse('key');
	const bits = big(n).toString(2).length;
	if (bits < 2048 || bits > 4096 || (n[n.length - 1] & 1) === 0) refuse('key');
	const jwk = { kty: 'RSA', n: n.toString('base64url'), e: e.toString('base64url') };
	return { alg, publicKey: createPublicKey({ key: jwk, format: 'jwk' }), modulusBytes: n.length };
};
/** OA-57. OpenSSL reads the DER strictly and compares the whole encoded message. */
const signatureIsValid = (key, signed, signature) => {
	try {
		if (key.alg === -7) return cryptoVerify('sha256', signed, { key: key.publicKey, dsaEncoding: 'der' }, signature);
		if (signature.length !== key.modulusBytes) return false;
		return cryptoVerify('sha256', signed, { key: key.publicKey, padding: constants.RSA_PKCS1_PADDING }, signature);
	} catch {
		return false;
	}
};

// --- Authenticator data (OA-50 to OA-53, OA-63) -------------------------------------------------------
const readAuthenticatorData = (bytes, { rpId, registering }) => {
	if (bytes.length < 37) refuse('encoding');
	if (!bytes.subarray(0, 32).equals(sha256(Buffer.from(rpId)))) refuse('rp_id');
	const flags = bytes[32];
	const flag = { up: flags & 1, uv: flags & 4, be: flags & 8, bs: flags & 16, at: flags & 64, ed: flags & 128 };
	if (flags & 0x22) refuse('flags');
	if (Boolean(flag.at) !== registering) refuse('flags');
	const data = { flag, signCount: bytes.readUInt32BE(33) };
	let at = 37;
	if (registering) {
		if (bytes.length < at + 18) refuse('encoding');
		const length = bytes.readUInt16BE(at + 16);
		if (length < 1 || length > 1023 || bytes.length < at + 18 + length) refuse('encoding');
		data.credentialId = bytes.subarray(at + 18, at + 18 + length);
		at += 18 + length;
		// The key is one CBOR item. Where it ends is where the item ends, whatever the item is.
		let end;
		try {
			[, end] = readCbor(bytes, at);
		} catch {
			refuse('key');
		}
		data.publicKeyBytes = bytes.subarray(at, end);
		at = end;
	}
	if (flag.ed) {
		let item;
		try {
			[item, at] = readCbor(bytes, at);
		} catch {
			refuse('encoding');
		}
		if (!item?.map || item.map.length === 0) refuse('encoding');
		data.extensions = item.map;
	}
	if (at !== bytes.length) refuse('encoding');
	if (!flag.up) refuse('user_presence');
	if (!flag.uv) refuse('user_verification');
	if (flag.bs && !flag.be) refuse('backup_flags');
	return data;
};
/** OA-54: nothing in an authentication; credProtect and credProps, read and not used, in a registration. */
const checkExtensions = (data, clientExtensionResults, registering) => {
	for (const { key, value } of data.extensions ?? []) {
		if (!registering || key !== 'credProtect' || ![1, 2, 3].includes(value)) refuse('extension');
	}
	if (clientExtensionResults === null || typeof clientExtensionResults !== 'object' || Array.isArray(clientExtensionResults)) {
		refuse('encoding');
	}
	for (const [name, value] of Object.entries(clientExtensionResults)) {
		if (!registering || name !== 'credProps') refuse('extension');
		const members = Object.keys(value ?? {});
		if (value === null || typeof value !== 'object' || members.some((member) => member !== 'rk')) refuse('extension');
		if ('rk' in value && typeof value.rk !== 'boolean') refuse('extension');
	}
};

// --- OA-45: the setup token (OA-27, OA-28), then the ceremony (OA-11 to OA-14) ---------------------------------------------
const checkCeremony = (one) => {
	const { presented, ceremony_record: record, now_ms: now } = one;
	if (presented.setup_token !== undefined) {
		const token = (one.setup_tokens ?? []).find((candidate) => candidate.name === presented.setup_token);
		if (!token || token.spent || token.replaced || now >= token.expires_ms) refuse('setup');
		if (one.operators.find((operator) => operator.name === token.operator).disabled) refuse('disabled');
	}
	if (!record || record.consumed) refuse('ceremony');
	if (record.purpose !== presented.purpose || record.browser !== presented.browser) refuse('ceremony');
	if ((record.session ?? null) !== (presented.session ?? null)) refuse('ceremony');
	if ((record.setup_token ?? null) !== (presented.setup_token ?? null)) refuse('ceremony');
	if (now < record.issued_ms || now >= record.expires_ms) refuse('ceremony');
	if (presented.session) {
		const session = one.sessions.find((candidate) => candidate.name === presented.session);
		if (!session || session.operator !== record.operator) refuse('ceremony');
	}
	return record;
};
/** OA-47 to OA-49, and OA-62. */
const checkClientData = (bytes, type, record, relyingParty) => {
	const data = parseClientData(bytes);
	for (const member of ['type', 'challenge', 'origin']) if (typeof data[member] !== 'string') refuse('encoding');
	if ('crossOrigin' in data && typeof data.crossOrigin !== 'boolean') refuse('encoding');
	if (data.type !== type) refuse('type');
	if (data.challenge !== record.challenge) refuse('challenge');
	if (data.origin !== relyingParty.origin) refuse('origin');
	if (data.crossOrigin === true || 'topOrigin' in data) refuse('cross_origin');
};
/** OA-46 and OA-61: the declared members and no other, and the sizes of what they decode to. */
const OUTER = ['id', 'rawId', 'type', 'response', 'clientExtensionResults', 'authenticatorAttachment'];
const INNER = {
	assertion: { clientDataJSON: [1, 1024], authenticatorData: [0, 256], signature: [1, 512], userHandle: [0, 64] },
	registration: { clientDataJSON: [1, 1024], attestationObject: [1, 4096] }
};
const UNREAD = ['authenticatorData', 'publicKey', 'publicKeyAlgorithm', 'transports'];
const checkEnvelope = (response, kind) => {
	if (Object.keys(response).some((member) => !OUTER.includes(member))) refuse('encoding');
	if (response.type !== 'public-key' || typeof response.id !== 'string' || response.id !== response.rawId) refuse('encoding');
	const rawId = unb64(response.rawId);
	if (rawId.length < 1 || rawId.length > 1023) refuse('encoding');
	const inner = response.response;
	if (inner === null || typeof inner !== 'object' || Array.isArray(inner)) refuse('encoding');
	const decoded = { rawId };
	for (const member of Object.keys(inner)) {
		if (kind === 'registration' && UNREAD.includes(member)) continue;
		if (!(member in INNER[kind])) refuse('encoding');
	}
	for (const [member, [least, most]] of Object.entries(INNER[kind])) {
		if (member === 'userHandle' && inner[member] === undefined) continue;
		decoded[member] = unb64(inner[member]);
		if (decoded[member].length < least || decoded[member].length > most) refuse('encoding');
	}
	return decoded;
};

const judgeAssertion = (one, relyingParty) => {
	const record = checkCeremony(one);
	const { rawId, clientDataJSON, authenticatorData, signature, userHandle = null } = checkEnvelope(one.response, 'assertion');
	const inner = one.response.response;
	checkClientData(clientDataJSON, 'webauthn.get', record, relyingParty);
	const data = readAuthenticatorData(authenticatorData, { rpId: relyingParty.id, registering: false });
	checkExtensions(data, one.response.clientExtensionResults, false);

	// OA-55: whose credential.
	const everyPasskey = one.operators.flatMap((operator) => operator.passkeys.map((passkey) => ({ operator, passkey })));
	const held = everyPasskey.find(({ passkey }) => passkey.id === one.response.rawId);
	let operator;
	let passkey;
	if (record.purpose === 'sign_in') {
		if (!userHandle) refuse('user_handle');
		operator = one.operators.find((candidate) => candidate.user_handle === inner.userHandle);
		if (!operator || !held) refuse('unknown_credential');
		if (held.operator !== operator) refuse('ownership');
		passkey = held.passkey;
	} else {
		operator = one.operators.find((candidate) => candidate.name === record.operator);
		if (record.purpose.endsWith('_confirm')) {
			if (!record.candidate || record.candidate.id !== one.response.rawId) refuse('unknown_credential');
			passkey = record.candidate;
		} else {
			if (!held) refuse('unknown_credential');
			if (held.operator !== operator) refuse('ownership');
			passkey = held.passkey;
		}
		if (userHandle && inner.userHandle !== operator.user_handle) refuse('user_handle');
	}
	if (operator.disabled) refuse('disabled');

	const key = readKey(unb64(passkey.public_key, 'key'));
	if (Boolean(data.flag.be) !== passkey.backup_eligible) refuse('backup_flags');
	if (!signatureIsValid(key, Buffer.concat([authenticatorData, sha256(clientDataJSON)]), signature)) refuse('signature');
	if ((data.signCount !== 0 || passkey.sign_count !== 0) && data.signCount <= passkey.sign_count) refuse('counter');
	const accepted = {
		operator: operator.name,
		credential_id: rawId.toString('base64url'),
		sign_count: data.signCount,
		backup_state: Boolean(data.flag.bs)
	};
	if (record.purpose.endsWith('_confirm')) accepted.confirmed = true;
	return accepted;
};

const judgeRegistration = (one, relyingParty) => {
	const record = checkCeremony(one);
	const { rawId, clientDataJSON, attestationObject } = checkEnvelope(one.response, 'registration');
	checkClientData(clientDataJSON, 'webauthn.create', record, relyingParty);

	// OA-63: the attestation object is one CBOR map with exactly fmt, attStmt and authData.
	let item;
	let end;
	try {
		[item, end] = readCbor(attestationObject, 0);
	} catch {
		refuse('encoding');
	}
	if (end !== attestationObject.length || !item?.map) refuse('encoding');
	const object = asObject(item);
	const [fmt, attStmt, authData] = [object.get('fmt'), object.get('attStmt'), object.get('authData')];
	if (object.size !== 3 || typeof fmt !== 'string' || !attStmt?.map || !Buffer.isBuffer(authData)) refuse('encoding');

	const data = readAuthenticatorData(authData, { rpId: relyingParty.id, registering: true });
	if (!data.credentialId.equals(rawId)) refuse('encoding');
	const key = readKey(data.publicKeyBytes);
	checkExtensions(data, one.response.clientExtensionResults, true);

	// OA-66: no attestation, or the key's own signature, and nothing else.
	const statement = asObject(attStmt);
	if (fmt === 'none') {
		if (statement.size !== 0) refuse('attestation');
	} else if (fmt === 'packed') {
		const sig = statement.get('sig');
		if (statement.size !== 2 || statement.get('alg') !== key.alg || !Buffer.isBuffer(sig)) refuse('attestation');
		if (!signatureIsValid(key, Buffer.concat([authData, sha256(clientDataJSON)]), sig)) refuse('attestation');
	} else refuse('attestation');

	// OA-67: not registered to anyone, and not an eleventh.
	const operator = one.operators.find((candidate) => candidate.name === record.operator);
	if (one.operators.some((other) => other.passkeys.some((passkey) => passkey.id === one.response.rawId))) {
		refuse('duplicate_credential');
	}
	if (operator.passkeys.length >= 10) refuse('limit');
	return {
		operator: operator.name,
		credential_id: rawId.toString('base64url'),
		public_key: data.publicKeyBytes.toString('base64url'),
		algorithm: key.alg,
		sign_count: data.signCount,
		backup_eligible: Boolean(data.flag.be),
		backup_state: Boolean(data.flag.bs)
	};
};

// The readers, for whoever wants to try this file on vectors from elsewhere (README.md says which were tried).
export { readCbor, readKey, signatureIsValid };

/** What a server that follows the rules answers: ['accept', what it records] or [the reason]. */
export const judge = (one, relyingParty) => {
	try {
		return ['accept', (one.ceremony === 'registration' ? judgeRegistration : judgeAssertion)(one, relyingParty)];
	} catch (error) {
		if (error instanceof Refused) return [error.reason === 'cbor' ? 'encoding' : error.reason];
		throw error;
	}
};

const main = () => {
	const fixtures = JSON.parse(readFileSync(fileURLToPath(new URL('./cases.json', import.meta.url)), 'utf8'));
	const wrong = [];
	const seen = new Map();
	for (const one of fixtures.cases) {
		const [outcome, accepted] = judge(one, fixtures.relying_party);
		seen.set(outcome, (seen.get(outcome) ?? 0) + 1);
		if (outcome !== one.expect) wrong.push(`${one.name}: expected ${one.expect}, judged ${outcome}`);
		else if (outcome === 'accept' && JSON.stringify(accepted) !== JSON.stringify(one.accepted)) {
			wrong.push(`${one.name}: accepted, and records ${JSON.stringify(accepted)}, not ${JSON.stringify(one.accepted)}`);
		}
	}
	// A reason with no case that is refused for it is a rule with no proof.
	for (const outcome of fixtures.outcomes) if (!seen.has(outcome)) wrong.push(`no case is judged ${outcome}`);
	for (const algorithm of fixtures.algorithms) {
		for (const ceremony of ['assertion', 'registration']) {
			const accepted = fixtures.cases.some(
				(one) => one.ceremony === ceremony && one.expect === 'accept' && keyAlgorithm(one) === algorithm
			);
			if (!accepted) wrong.push(`no ${ceremony} with algorithm ${algorithm} is accepted`);
		}
	}
	if (wrong.length > 0) {
		console.error(wrong.join('\n'));
		console.error(`${wrong.length} of ${fixtures.cases.length} cases disagree with the rules.`);
		process.exit(1);
	}
	const summary = [...seen].sort().map(([outcome, count]) => `${outcome} ${count}`).join(', ');
	console.log(`${fixtures.cases.length} cases agree with the rules: ${summary}.`);
};
const keyAlgorithm = (one) => {
	if (one.ceremony === 'registration') return one.accepted?.algorithm;
	const stored = one.ceremony_record?.candidate ?? one.operators.flatMap((operator) => operator.passkeys)[0];
	try {
		return readKey(unb64(stored.public_key)).alg;
	} catch {
		return undefined;
	}
};

/**
 * Proves that this check can fail. Every accepted case is damaged in one place at a time, and each damaged
 * copy must be refused: a checker that accepted everything would pass `main` and fail here.
 */
const selfTest = () => {
	const fixtures = JSON.parse(readFileSync(fileURLToPath(new URL('./cases.json', import.meta.url)), 'utf8'));
	const flipLast = (text) => {
		const bytes = Buffer.from(text, 'base64url');
		bytes[bytes.length - 1] ^= 0x01;
		return bytes.toString('base64url');
	};
	const damages = {
		'the challenge the server holds': (one) => {
			one.ceremony_record.challenge = flipLast(one.ceremony_record.challenge);
		},
		'the client data': (one) => {
			one.response.response.clientDataJSON = flipLast(one.response.response.clientDataJSON);
		},
		'the relying party': (one, relyingParty) => {
			relyingParty.id = `x${relyingParty.id}`;
		},
		'the origin': (one, relyingParty) => {
			relyingParty.origin = `${relyingParty.origin}.example`;
		},
		'the clock': (one) => {
			one.now_ms = one.ceremony_record.expires_ms;
		},
		'the signature': (one) => {
			if (one.ceremony !== 'assertion') return false;
			one.response.response.signature = flipLast(one.response.response.signature);
			return true;
		},
		'the signed authenticator data': (one) => {
			if (one.ceremony !== 'assertion') return false;
			// The counter's last byte: the data still parses, and the signature no longer covers it.
			one.response.response.authenticatorData = flipLast(one.response.response.authenticatorData.slice(0, 50));
			return true;
		},
		'the attested key': (one) => {
			if (one.ceremony !== 'registration') return false;
			const object = Buffer.from(one.response.response.attestationObject, 'base64url');
			const key = Buffer.from(one.accepted.public_key, 'base64url');
			object[object.indexOf(key) + key.length - 1] ^= 0x01;
			one.response.response.attestationObject = object.toString('base64url');
			return true;
		}
	};
	let tried = 0;
	const wrong = [];
	for (const original of fixtures.cases.filter((one) => one.expect === 'accept')) {
		for (const [what, damage] of Object.entries(damages)) {
			const one = structuredClone(original);
			const relyingParty = structuredClone(fixtures.relying_party);
			if (damage(one, relyingParty) === false) continue;
			tried += 1;
			const [outcome, accepted] = judge(one, relyingParty);
			// With no attestation nothing signs a new key, so a damaged key can still be a valid key. What is
			// recorded must then differ from what the undamaged case records.
			if (outcome === 'accept' && JSON.stringify(accepted) === JSON.stringify(original.accepted)) {
				wrong.push(`${original.name}: still accepted unchanged after damage to ${what}`);
			}
		}
	}
	if (wrong.length > 0 || tried === 0) {
		console.error(wrong.join('\n'));
		console.error(`the check did not notice ${wrong.length} of ${tried} damaged cases.`);
		process.exit(1);
	}
	console.log(`the check refused or changed all ${tried} damaged copies of accepted cases.`);
};

if (process.argv[1] === fileURLToPath(import.meta.url)) {
	if (process.argv.includes('--self-test')) selfTest();
	else main();
}
