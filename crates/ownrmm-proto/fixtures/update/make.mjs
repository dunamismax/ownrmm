// Writes manifests.json: release manifests, and what an agent has to answer to each
// (docs/spec/self-update.md, UP-4 and UP-6; docs/spec/protocol.md, PR-97 and PR-100).
//
//   node crates/ownrmm-proto/fixtures/update/make.mjs            writes manifests.json beside this file
//   node crates/ownrmm-proto/fixtures/update/make.mjs --check    fails if manifests.json is not what it would write
//
// It needs Node and nothing else, and shares no code with ownrmm-proto. The keys are made from the public words
// below. They are for tests and protect nothing; no build trusts them.

import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const sha256 = (bytes) => createHash('sha256').update(bytes).digest();
const b64 = (bytes) => Buffer.from(bytes).toString('base64url');

const key = (words) => {
	const seed = sha256(`ownrmm test key, protects nothing: ${words}`);
	// RFC 8410: the fixed start of a PKCS #8 Ed25519 key, then the seed.
	const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
	const secret = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
	const raw = createPublicKey(secret).export({ format: 'der', type: 'spki' }).subarray(-32);
	return { secret, raw, id: sha256(raw).toString('hex').slice(0, 16) };
};
const first = key('first release key');
const second = key('second release key');
const next = key('a release key that this agent does not hold');

const target = 'x86_64-pc-windows-msvc';
const release = (changes = {}) => ({
	format: 1,
	version: '1.6.0',
	target_triple: target,
	sha256: sha256('the release file').toString('hex'),
	size_bytes: 9_000_000,
	min_version: '1.0.0',
	created_ms: 1_800_000_000_000,
	retired_keys: [],
	...changes
});
const seal = (signer, payload) => {
	const bytes = Buffer.from(JSON.stringify(payload), 'utf8');
	const purpose = 'ownrmm.v1.release-manifest';
	const message = Buffer.concat([Buffer.from(`${purpose}\0`), bytes]);
	return { purpose, key_id: signer.id, payload: b64(bytes), signature: b64(sign(null, message, signer.secret)) };
};
const without = (name) => {
	const payload = release();
	delete payload[name];
	return payload;
};

// `installed` is the running program. `retired` and `barred` are what the PC's update record says (UP-3). `by_itself`
// is the answer to the manifest alone, `answer` the one with the record. null means that it is accepted.
const cases = [];
const add = (name, manifest, answer, pc = {}) => {
	const { by_itself = answer, installed = '1.5.0', retired = [], barred = null } = pc;
	cases.push({ name, installed, retired, barred, manifest, by_itself, answer });
};
const ids = (count) => Array.from({ length: count }, (_, n) => n.toString(16).padStart(16, '0'));

add('a newer release', seal(first, release()), null);
add('signed with the second key', seal(second, release()), null);
add('signed with a key that this agent does not hold', seal(next, release()), 'untrusted_key');
add('retires the first key, signed with the second', seal(second, release({ retired_keys: [first.id] })), null);
add('retires a key that this agent never held', seal(first, release({ retired_keys: [next.id] })), null);
add('retires the key it is signed with', seal(first, release({ retired_keys: [first.id] })), 'retires_signer');
add('signed with a retired key, after a rollback', seal(first, release({ version: '1.7.0' })), 'retired_key', {
	by_itself: null, retired: [first.id], barred: '1.6.0'
});
add('signed with the key that is left', seal(second, release({ version: '1.7.0' })), null, {
	retired: [first.id], barred: '1.6.0'
});
add('the release that was rolled back', seal(first, release()), 'previously_failed', { by_itself: null, barred: '1.6.0' });
add('one below it', seal(first, release({ version: '1.5.9' })), 'previously_failed', { by_itself: null, barred: '1.6.0' });
add('the same source under a higher number', seal(first, release({ version: '1.6.1' })), null, { barred: '1.6.0' });
add('the version that runs, although it was barred once', seal(first, release()), 'not_newer', {
	installed: '1.6.0', barred: '1.6.0'
});
add('a genuine old release', seal(first, release({ version: '1.4.0' })), 'not_newer');
add('an agent too old for it', seal(first, release({ min_version: '1.5.1' })), 'min_version');
add('for another processor', seal(first, release({ target_triple: 'aarch64-pc-windows-msvc' })), 'target_triple');
add('another format', seal(first, release({ format: 2 })), 'format');
add('a file over the limit', seal(first, release({ size_bytes: 67_108_865 })), 'size_bytes');
add('without the list of retired keys', seal(first, without('retired_keys')), 'malformed');
add('eight retired keys', seal(first, release({ retired_keys: ids(8) })), null);
add('nine retired keys', seal(first, release({ retired_keys: ids(9) })), 'malformed');
add('retired keys out of order', seal(first, release({ retired_keys: ids(3).reverse() })), 'malformed');
add('a retired key twice', seal(first, release({ retired_keys: [first.id, first.id] })), 'malformed');
add('a retired key in capitals', seal(first, release({ retired_keys: ['ABCDEF0123456789'] })), 'malformed');
add('two faults: a retired signer, and not newer', seal(first, release({ version: '1.4.0' })), 'retired_key', {
	by_itself: 'not_newer', retired: [first.id]
});
add('two faults: not newer, and below the bar', seal(first, release({ version: '1.4.0' })), 'not_newer', { barred: '1.6.0' });
add('two faults: for another processor, and not newer', seal(first, release({ target_triple: 'aarch64-pc-windows-msvc', version: '1.4.0' })), 'target_triple');
const changed = seal(first, release());
changed.payload = seal(first, release({ version: '1.6.2' })).payload;
add('a payload that was changed', changed, 'signature');

const text = `${JSON.stringify({ target, trusted: [b64(first.raw), b64(second.raw)], cases }, null, '\t')}\n`;
const file = fileURLToPath(new URL('manifests.json', import.meta.url));
if (process.argv.includes('--check')) {
	if (readFileSync(file, 'utf8') !== text) {
		console.error('manifests.json is not what make.mjs writes');
		process.exit(1);
	}
	console.log(`manifests.json: ${cases.length} cases, unchanged`);
} else {
	writeFileSync(file, text);
	console.log(`manifests.json: ${cases.length} cases`);
}
