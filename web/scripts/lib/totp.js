/**
 * The six digits an authenticator shows for a TOTP secret: RFC 6238 with HMAC-SHA-1 and a
 * 30-second step, which is what ownrmm-server checks (docs/security.md, section 13).
 *
 * For the browser tests, which sign in as the operator that `ownrmm-cli bootstrap` made. The
 * secret is passed in and is never kept or printed here.
 */

import { createHmac } from 'node:crypto';

export const STEP_SECONDS = 30;
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/**
 * @param {string} text Base32 (RFC 4648), with or without padding.
 * @returns {Buffer}
 */
export function base32Decode(text) {
	const bytes = [];
	let bits = 0;
	let value = 0;
	for (const character of text.replace(/=+$/, '').toUpperCase()) {
		const index = ALPHABET.indexOf(character);
		if (index < 0) throw new Error('not base32');
		value = (value << 5) | index;
		bits += 5;
		if (bits >= 8) {
			bits -= 8;
			bytes.push((value >>> bits) & 0xff);
		}
	}
	return Buffer.from(bytes);
}

/** @param {number} milliseconds Since the Unix epoch. */
export function stepAt(milliseconds) {
	return Math.floor(milliseconds / 1000 / STEP_SECONDS);
}

/**
 * @param {string} secret Base32.
 * @param {number} step
 * @returns {string} Six digits, with leading zeros.
 */
export function codeAt(secret, step) {
	const counter = Buffer.alloc(8);
	counter.writeBigUInt64BE(BigInt(step));
	const mac = createHmac('sha1', base32Decode(secret)).update(counter).digest();
	const offset = (mac[mac.length - 1] ?? 0) & 0x0f;
	return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}
