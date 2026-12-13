/**
 * A throwaway TLS certificate for the local console origin, made in memory when a server starts
 * (scripts/serve-build.js). The session cookie is `Secure` and `__Host-`, and a browser that will
 * not keep such a cookie from `http://127.0.0.1` needs the origin served over TLS.
 *
 * Nothing here is trusted by anything, and nothing is written to disk: the key lives in the
 * process and is gone when it ends. A browser test accepts the certificate for its own context
 * only (`ignoreHTTPSErrors`); a person sees their browser's warning and may go on. It is never
 * added to a keychain or a trust store, and no build of the agent or the server would accept it.
 *
 * Written out as DER by hand because Node can read a certificate but has no call that makes one,
 * and the alternative is a tool on the PATH and a private key in a temporary file.
 */

import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';

/** @param {number} length */
function derLength(length) {
	if (length < 0x80) return Buffer.from([length]);
	const bytes = [];
	for (let rest = length; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest % 256);
	return Buffer.from([0x80 | bytes.length, ...bytes]);
}

/**
 * @param {number} tag
 * @param {...Uint8Array} parts
 */
function tlv(tag, ...parts) {
	const body = Buffer.concat(parts);
	return Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
}

/** @param {...Uint8Array} parts */
const sequence = (...parts) => tlv(0x30, ...parts);
/** @param {...Uint8Array} parts */
const set = (...parts) => tlv(0x31, ...parts);
/** @param {Uint8Array} bytes */
const octetString = (bytes) => tlv(0x04, bytes);
/** @param {Uint8Array} bytes With no unused bits. */
const bitString = (bytes) => tlv(0x03, Buffer.from([0]), bytes);
/** @param {string} text */
const utf8String = (text) => tlv(0x0c, Buffer.from(text, 'utf8'));
const TRUE = tlv(0x01, Buffer.from([0xff]));

/** @param {Uint8Array} bytes A non-negative integer, most significant byte first. */
function integer(bytes) {
	let start = 0;
	while (start < bytes.length - 1 && bytes[start] === 0) start += 1;
	const trimmed = Buffer.from(bytes.subarray(start));
	const first = trimmed[0] ?? 0;
	return tlv(0x02, first >= 0x80 ? Buffer.concat([Buffer.from([0]), trimmed]) : trimmed);
}

/** @param {string} dotted */
function objectIdentifier(dotted) {
	const arcs = dotted.split('.').map(Number);
	const bytes = [(arcs[0] ?? 0) * 40 + (arcs[1] ?? 0)];
	for (const arc of arcs.slice(2)) {
		const groups = [arc % 128];
		for (let rest = Math.floor(arc / 128); rest > 0; rest = Math.floor(rest / 128)) {
			groups.unshift((rest % 128) | 0x80);
		}
		bytes.push(...groups);
	}
	return tlv(0x06, Buffer.from(bytes));
}

/** @param {Date} date UTCTime, which X.509 uses for every year before 2050. */
function utcTime(date) {
	if (date.getUTCFullYear() >= 2050) throw new Error('a development certificate ends before 2050');
	const text = date.toISOString().replace(/[-:T]/g, '').slice(2, 14);
	return tlv(0x17, Buffer.from(`${text}Z`, 'ascii'));
}

/**
 * @param {string} identifier
 * @param {Uint8Array} value
 * @param {{ critical?: boolean }} [options]
 */
function extension(identifier, value, { critical = false } = {}) {
	return sequence(objectIdentifier(identifier), ...(critical ? [TRUE] : []), octetString(value));
}

const ECDSA_WITH_SHA256 = sequence(objectIdentifier('1.2.840.10045.4.3.2'));
const COMMON_NAME = '2.5.4.3';
const KEY_USAGE = '2.5.29.15';
const SUBJECT_ALT_NAME = '2.5.29.17';
const BASIC_CONSTRAINTS = '2.5.29.19';
const EXTENDED_KEY_USAGE = '2.5.29.37';
const SERVER_AUTH = '1.3.6.1.5.5.7.3.1';

export const DEVELOPMENT_SUBJECT = 'OwnRMM development origin (not trusted)';
const LIFETIME_MS = 30 * 24 * 60 * 60 * 1000;
const BACKDATE_MS = 5 * 60 * 1000;

/**
 * A self-signed certificate for `localhost`, `127.0.0.1` and `::1`, and its key.
 *
 * @param {Date} [now]
 * @returns {{ cert: string, key: string }} Both in PEM, for `https.createServer`.
 */
export function createDevelopmentCertificate(now = new Date()) {
	const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });

	const serial = randomBytes(16);
	serial[0] = ((serial[0] ?? 0) & 0x7f) | 0x40;
	const name = sequence(
		set(sequence(objectIdentifier(COMMON_NAME), utf8String(DEVELOPMENT_SUBJECT)))
	);
	const loopback6 = Buffer.alloc(16);
	loopback6[15] = 1;

	const tbsCertificate = sequence(
		tlv(0xa0, integer(Buffer.from([2]))),
		integer(serial),
		ECDSA_WITH_SHA256,
		name,
		sequence(
			utcTime(new Date(now.getTime() - BACKDATE_MS)),
			utcTime(new Date(now.getTime() + LIFETIME_MS))
		),
		name,
		publicKey.export({ type: 'spki', format: 'der' }),
		tlv(
			0xa3,
			sequence(
				// Not a certificate authority: it can vouch for nothing but this origin.
				extension(BASIC_CONSTRAINTS, sequence(), { critical: true }),
				// digitalSignature: the first bit, with seven unused after it.
				extension(KEY_USAGE, tlv(0x03, Buffer.from([0x07, 0x80])), { critical: true }),
				extension(EXTENDED_KEY_USAGE, sequence(objectIdentifier(SERVER_AUTH))),
				extension(
					SUBJECT_ALT_NAME,
					sequence(
						tlv(0x82, Buffer.from('localhost', 'ascii')),
						tlv(0x87, Buffer.from([127, 0, 0, 1])),
						tlv(0x87, loopback6)
					)
				)
			)
		)
	);

	const certificate = sequence(
		tbsCertificate,
		ECDSA_WITH_SHA256,
		bitString(sign('sha256', tbsCertificate, privateKey))
	);
	const lines = certificate.toString('base64').match(/.{1,64}/g) ?? [];
	return {
		cert: `-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n-----END CERTIFICATE-----\n`,
		key: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
	};
}
