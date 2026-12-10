/**
 * The response headers every page of the public site is served with.
 *
 * The site ships no JavaScript (D-8), so its policy is stricter than the console's: nothing is
 * allowed by default, and only its own stylesheets, images and fonts are let back in. No script
 * can run on it at all, from any origin.
 *
 * scripts/serve-build.js sends these to the browser tests. In production Caddy sets them; the
 * deploy step checks its fragment against this list (BUILD.md, P0.7).
 */

export const CONTENT_SECURITY_POLICY = [
	"default-src 'none'",
	"style-src 'self'",
	"img-src 'self'",
	"font-src 'self'",
	"form-action 'none'",
	"base-uri 'none'",
	"frame-ancestors 'none'"
].join('; ');

/** @type {Readonly<Record<string, string>>} */
export const SECURITY_HEADERS = Object.freeze({
	'content-security-policy': CONTENT_SECURITY_POLICY,
	'x-content-type-options': 'nosniff',
	'referrer-policy': 'no-referrer',
	'cross-origin-opener-policy': 'same-origin',
	'cross-origin-resource-policy': 'same-origin',
	'permissions-policy':
		'accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()',
	'strict-transport-security': 'max-age=63072000; includeSubDomains'
});
