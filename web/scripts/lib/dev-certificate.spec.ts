import { createPrivateKey, X509Certificate } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { createDevelopmentCertificate, DEVELOPMENT_SUBJECT } from './dev-certificate.js';

describe('the development certificate', () => {
	const now = new Date('2026-12-13T09:00:00Z');
	const made = createDevelopmentCertificate(now);
	const certificate = new X509Certificate(made.cert);

	it('names the loopback origin and nothing else', () => {
		expect(certificate.subject).toBe(`CN=${DEVELOPMENT_SUBJECT}`);
		expect(certificate.issuer).toBe(certificate.subject);
		expect(certificate.subjectAltName).toBe(
			'DNS:localhost, IP Address:127.0.0.1, IP Address:0:0:0:0:0:0:0:1'
		);
		expect(certificate.checkHost('localhost')).toBe('localhost');
		expect(certificate.checkIP('127.0.0.1')).toBe('127.0.0.1');
		expect(certificate.checkIP('::1')).toBe('::1');
		expect(certificate.checkHost('ownrmm.com')).toBeUndefined();
		expect(certificate.checkIP('127.0.0.2')).toBeUndefined();
	});

	it('is signed by its own key, which is the key returned with it', () => {
		expect(certificate.verify(certificate.publicKey)).toBe(true);
		expect(certificate.checkPrivateKey(createPrivateKey(made.key))).toBe(true);
		const other = createDevelopmentCertificate(now);
		expect(certificate.verify(new X509Certificate(other.cert).publicKey)).toBe(false);
		expect(certificate.checkPrivateKey(createPrivateKey(other.key))).toBe(false);
	});

	it('can vouch for nothing else: it is not a certificate authority and may only serve TLS', () => {
		expect(certificate.ca).toBe(false);
		expect(certificate.keyUsage).toEqual(['1.3.6.1.5.5.7.3.1']);
	});

	it('is short-lived, and is made new each time', () => {
		expect(certificate.validFromDate.toISOString()).toBe('2026-12-13T08:55:00.000Z');
		expect(certificate.validToDate.toISOString()).toBe('2027-01-12T09:00:00.000Z');
		const other = new X509Certificate(createDevelopmentCertificate(now).cert);
		expect(other.serialNumber).not.toBe(certificate.serialNumber);
		expect(other.fingerprint256).not.toBe(certificate.fingerprint256);
	});

	it('refuses to be made for a year X.509 would write differently', () => {
		expect(() => createDevelopmentCertificate(new Date('2049-12-31T00:00:00Z'))).toThrow(/2050/);
	});
});
