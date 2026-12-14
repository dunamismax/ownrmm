/**
 * In-memory `otpauth://` URI construction and base32 formatting for TOTP setup and rotation
 * (OA-31, OA-39). The URI is built purely in memory for display or copying, and is never stored,
 * logged or navigated to.
 */

const ISSUER = 'OwnRMM';

export function buildOtpAuthUri(accountLabel: string, base32Secret: string): string {
	const label = encodeURIComponent(accountLabel.trim() || 'operator');
	const secret = encodeURIComponent(base32Secret.replace(/\s+/g, '').toUpperCase());
	const issuer = encodeURIComponent(ISSUER);
	return `otpauth://totp/${issuer}:${label}?secret=${secret}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`;
}

export function formatBase32Secret(base32Secret: string): string {
	const clean = base32Secret.replace(/\s+/g, '').toUpperCase();
	return clean.replace(/(.{4})(?=.)/g, '$1 ');
}
