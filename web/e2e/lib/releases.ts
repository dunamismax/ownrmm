import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/**
 * A release store with programs that nobody can run, signed as `ownrmm-cli release sign` signs (PR-97, PR-99) with the
 * development release key. That key is public on purpose (`DEV_RELEASE_KEY_SEED` in ownrmm-proto). A server trusts it only if
 * it was built with the feature `dev-release-key`, as the one behind these tests is, and nothing that ships does (PR-98).
 */

const PURPOSE = 'ownrmm.v1.release-manifest';
const sha256 = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex');

const secret = createPrivateKey({
	// RFC 8410: the fixed start of a PKCS #8 Ed25519 key, then the seed.
	key: Buffer.concat([
		Buffer.from('302e020100300506032b657004220420', 'hex'),
		Buffer.from('ownrmm development release key!!')
	]),
	format: 'der',
	type: 'pkcs8'
});
const publicKey = createPublicKey(secret).export({ format: 'der', type: 'spki' }).subarray(-32);
const keyId = sha256(publicKey).slice(0, 16);

export function makeReleaseStore(versions: string[]): string {
	const store = mkdtempSync(join(tmpdir(), 'ownrmm-releases-'));
	for (const version of versions) {
		const program = Buffer.from(`not a program: ${version}`);
		const hash = sha256(program);
		const payload = Buffer.from(
			JSON.stringify({
				format: 1,
				version,
				target_triple: 'x86_64-pc-windows-msvc',
				sha256: hash,
				size_bytes: program.length,
				min_version: '0.0.0',
				created_ms: Date.now(),
				retired_keys: []
			})
		);
		const signature = sign(null, Buffer.concat([Buffer.from(`${PURPOSE}\0`), payload]), secret);
		writeFileSync(join(store, `${hash}.bin`), program);
		writeFileSync(
			join(store, `${hash}.manifest.json`),
			JSON.stringify({
				purpose: PURPOSE,
				key_id: keyId,
				payload: payload.toString('base64url'),
				signature: signature.toString('base64url')
			})
		);
	}
	return store;
}
