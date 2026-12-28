import type {
	DeviceRemoteAccessSummary,
	RustDeskObservationStatus,
	RustDeskRelayConfig,
	RustDeskRelayVerdictCode,
	RustDeskServiceState,
	TenantRemoteAccessPolicyResponse
} from '#lib/api/types.ts';
import type { BadgeTone } from './format.ts';

/** Default RustDesk ID/rendezvous server port (hbbs). */
export const DEFAULT_RUSTDESK_PORT = 21116;

/** Maximum ASCII byte length of a normalized RustDesk server host. */
export const RUSTDESK_HOST_MAX_BYTES = 253;

/** Maximum ASCII byte length of a RustDesk server public key (`id_ed25519.pub`). */
export const RUSTDESK_PUBLIC_KEY_MAX_BYTES = 128;

/** Freshness horizon for running-process and RustDesk relay observations (11 minutes = 2 * 1.1 * 5 min). */
export const RUSTDESK_RELAY_STALE_AFTER_MS = 660_000;

/** Future clock-skew allowance before an observation is treated as stale (5 minutes). */
export const REMOTE_ACCESS_FUTURE_SKEW_MS = 300_000;

/** Maximum allowlisted catalog product IDs per tenant. */
export const MAX_ALLOWED_REMOTE_ACCESS_PRODUCTS = 64;

const PUBLIC_KEY_RE = /^[A-Za-z0-9+/=_-]+$/;
const STRICT_PORT_RE = /^[1-9]\d{0,4}$/;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV4_PART_RE = /^(?:0|[1-9]\d{0,2})$/;
const RUSTDESK_CLIENT_ID_RE = /^[0-9]{6,16}$/;
const RUSTDESK_LAUNCH_URI_RE = /^rustdesk:\/\/([0-9]{6,16})$/;

/**
 * Plain-text security boundary note shown before connecting (`MT-272`, `MT-276`).
 */
export const RUSTDESK_CONNECT_SECURITY_NOTE =
	'OwnRMM stores no RustDesk password and no permanent credential. Verify that your local RustDesk client is configured for this tenant’s relay and authenticate with a per-device password or interactive approval.';

/**
 * Validates a canonical RustDesk client ID (`6..=16` raw ASCII digits, preserving leading zeros).
 */
export function isCanonicalRustDeskClientId(value: string | null | undefined): value is string {
	return typeof value === 'string' && RUSTDESK_CLIENT_ID_RE.test(value);
}

/**
 * Parses a strict raw-ASCII canonical RustDesk launch URI (`^rustdesk://[0-9]{6,16}$`), preserving
 * leading zeros and never invoking `new URL()`. Rejects uppercase or other schemes, userinfo,
 * ports, paths, queries, fragments, percent-encoding, backslashes, whitespace, control characters,
 * and non-ASCII digits (`MT-273`, `MT-276`).
 */
export function parseRustDeskLaunchUri(uri: string | null | undefined): string | null {
	if (typeof uri !== 'string') return null;
	const match = RUSTDESK_LAUNCH_URI_RE.exec(uri);
	return match?.[1] ?? null;
}

/**
 * Formats a canonical RustDesk launch URI (`^rustdesk://[0-9]{6,16}$`) or returns `null` when
 * `clientId` is not canonical.
 */
export function formatRustDeskLaunchUri(clientId: string | null | undefined): string | null {
	if (!isCanonicalRustDeskClientId(clientId)) return null;
	return `rustdesk://${clientId}`;
}

function isCanonicalIpv4(input: string): boolean {
	const parts = input.split('.');
	if (parts.length !== 4) return false;
	for (const part of parts) {
		if (!IPV4_PART_RE.test(part)) return false;
		const n = Number(part);
		if (n < 0 || n > 255) return false;
	}
	return true;
}

/**
 * Basic RFC 4291 / RFC 5952 IPv6 address syntax check (without zone IDs).
 * Server performs final canonical normalization; client validation catches malformed inputs early.
 */
function isValidIpv6(input: string): boolean {
	if (!input.includes(':') || input.length > 45) return false;
	if (/[^0-9a-fA-F:.]/.test(input)) return false;
	const doubleColonParts = input.split('::');
	if (doubleColonParts.length > 2) return false;

	const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
	const right =
		doubleColonParts.length === 2 && doubleColonParts[1] ? doubleColonParts[1].split(':') : [];

	const groups = [...left, ...right];
	let count = 0;
	for (let i = 0; i < groups.length; i += 1) {
		const group = groups[i]!;
		if (group.includes('.')) {
			if (i !== groups.length - 1 || !isCanonicalIpv4(group)) return false;
			count += 2;
		} else {
			if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return false;
			count += 1;
		}
	}
	return doubleColonParts.length === 2 ? count < 8 : count === 8;
}

/**
 * Normalizes a RustDesk relay host to canonical lowercase DNS hostname or IPv4/IPv6 literal,
 * returning `null` if empty, oversized, or malformed.
 */
export function normalizeRustDeskHost(raw: string): string | null {
	const trimmed = raw.trim();
	if (trimmed === '' || trimmed.length > RUSTDESK_HOST_MAX_BYTES + 1) return null;
	for (let i = 0; i < trimmed.length; i += 1) {
		const code = trimmed.charCodeAt(i);
		if (code <= 0x20 || code >= 0x7f) return null;
	}

	// Check IP literals BEFORE stripping trailing dot so "192.0.2.1." is rejected cleanly.
	if (isCanonicalIpv4(trimmed)) {
		return trimmed;
	}
	if (isValidIpv6(trimmed)) {
		return trimmed.toLowerCase();
	}

	const withoutDot = trimmed.endsWith('.') ? trimmed.slice(0, -1) : trimmed;
	if (withoutDot === '' || withoutDot.length > RUSTDESK_HOST_MAX_BYTES) return null;
	const lowered = withoutDot.toLowerCase();
	const labels = lowered.split('.');
	for (const label of labels) {
		if (!DNS_LABEL_RE.test(label)) return null;
	}
	const lastLabel = labels[labels.length - 1] ?? '';
	if (/^\d+$/.test(lastLabel)) return null;
	return lowered;
}

/**
 * Parses a strict ASCII RustDesk port in `1..=65535` without leading zeros.
 */
export function parseRustDeskPort(raw: string): number | null {
	const trimmed = raw.trim();
	if (!STRICT_PORT_RE.test(trimmed)) return null;
	const port = Number(trimmed);
	if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
	return port;
}

/**
 * Validates a RustDesk server public key (`1..=128` ASCII `[A-Za-z0-9+/=_-]`, trimmed).
 */
export function isValidRustDeskPublicKey(raw: string): boolean {
	const trimmed = raw.trim();
	return (
		trimmed.length >= 1 &&
		trimmed.length <= RUSTDESK_PUBLIC_KEY_MAX_BYTES &&
		PUBLIC_KEY_RE.test(trimmed)
	);
}

export type RustDeskRelayDraft = {
	enabled: boolean;
	host: string;
	port: string;
	publicKey: string;
};

export type RustDeskRelayValidationErrors = {
	host?: string;
	port?: string;
	publicKey?: string;
};

export type RustDeskRelayValidationResult =
	| { valid: true; relay: RustDeskRelayConfig | null; errors: RustDeskRelayValidationErrors }
	| { valid: false; relay: null; errors: RustDeskRelayValidationErrors };

/**
 * Validates the tenant RustDesk relay identity form fields against the server contract.
 */
export function validateRustDeskRelayDraft(
	draft: RustDeskRelayDraft
): RustDeskRelayValidationResult {
	if (!draft.enabled) {
		return { valid: true, relay: null, errors: {} };
	}

	const errors: RustDeskRelayValidationErrors = {};
	const normalizedHost = normalizeRustDeskHost(draft.host);
	if (normalizedHost === null) {
		errors.host =
			'Enter a valid DNS hostname or IPv4/IPv6 address (1–253 ASCII characters, no scheme or path).';
	}

	const parsedPort = parseRustDeskPort(draft.port);
	if (parsedPort === null) {
		errors.port = 'Enter a port number between 1 and 65535 (default 21116).';
	}

	const trimmedKey = draft.publicKey.trim();
	if (!isValidRustDeskPublicKey(trimmedKey)) {
		errors.publicKey =
			'Enter the RustDesk server public key (1–128 ASCII letters, digits, or + / = _ - characters).';
	}

	if (errors.host || errors.port || errors.publicKey) {
		return { valid: false, relay: null, errors };
	}

	return {
		valid: true,
		relay: {
			host: normalizedHost!,
			port: parsedPort!,
			public_key: trimmedKey
		},
		errors: {}
	};
}

/**
 * Checks whether a remote-access observation is stale relative to `nowMs`.
 */
export function isRemoteAccessObservationStale(
	receivedAtMs: number,
	nowMs: number = Date.now()
): boolean {
	if (receivedAtMs > nowMs + REMOTE_ACCESS_FUTURE_SKEW_MS) return true;
	return nowMs - receivedAtMs >= RUSTDESK_RELAY_STALE_AFTER_MS;
}

export function rustDeskStatusBadge(status: RustDeskObservationStatus): {
	label: string;
	tone: BadgeTone;
} {
	switch (status) {
		// The agent found no RustDesk configuration file. RustDesk itself may still be installed or running.
		case 'not_installed':
			return { label: 'No configuration file', tone: 'neutral' };
		case 'configured':
			return { label: 'Configured', tone: 'info' };
		case 'unconfigured':
			return { label: 'Unconfigured (public relay)', tone: 'warn' };
		case 'ambiguous':
			return { label: 'Ambiguous configuration', tone: 'warn' };
		case 'unreadable':
			return { label: 'Configuration unreadable', tone: 'warn' };
		case 'parse_error':
			return { label: 'Configuration parse error', tone: 'warn' };
		case 'unavailable':
			return { label: 'Unavailable', tone: 'neutral' };
	}
}

export function rustDeskVerdictBadge(verdict: RustDeskRelayVerdictCode): {
	label: string;
	tone: BadgeTone;
	summary: string;
} {
	switch (verdict) {
		case 'trusted_match':
			return {
				label: 'Trusted tenant relay',
				tone: 'ok',
				summary:
					'Observed RustDesk host, port, and public key match this tenant’s configured relay.'
			};
		case 'no_tenant_relay_configured':
			return {
				label: 'No tenant relay configured',
				tone: 'neutral',
				summary:
					'No tenant RustDesk relay is configured, so RustDesk does not receive automatic relay trust.'
			};
		case 'observation_missing':
			return {
				label: 'Observation missing',
				tone: 'warn',
				summary: 'No RustDesk relay observation has arrived from this device; relay is not trusted.'
			};
		case 'observation_stale':
			return {
				label: 'Observation stale',
				tone: 'warn',
				summary:
					'The latest remote-access observation is stale; relay trust is withheld until a fresh report arrives.'
			};
		case 'relay_unknown':
			return {
				label: 'Unknown relay',
				tone: 'critical',
				summary: 'RustDesk relay identity could not be verified and is never trusted automatically.'
			};
		case 'host_mismatch':
			return {
				label: 'Relay host mismatch',
				tone: 'critical',
				summary: 'Observed RustDesk relay host does not match this tenant’s configured relay.'
			};
		case 'port_mismatch':
			return {
				label: 'Relay port mismatch',
				tone: 'critical',
				summary: 'Observed RustDesk relay port does not match this tenant’s configured relay.'
			};
		case 'key_mismatch':
			return {
				label: 'Public key mismatch',
				tone: 'critical',
				summary: 'Observed RustDesk public key does not match this tenant’s configured relay.'
			};
	}
}

/** What the service does (`PR-311`). `null` is an agent that does not say it. */
export function rustDeskServiceLabel(state: RustDeskServiceState | null | undefined): string {
	switch (state) {
		case 'not_registered':
			return 'No RustDesk service';
		case 'running':
			return 'Running';
		case 'stopped':
			return 'Stopped';
		case 'start_pending':
			return 'Starting';
		case 'stop_pending':
			return 'Stopping';
		case 'paused':
			return 'Paused';
		default:
			return 'Not known';
	}
}

/** What stands in place of an ID that is not shown (`PR-312`, `MT-271`), or `null` where there is nothing to say. */
export function rustDeskIdText(summary: DeviceRemoteAccessSummary): string | null {
	if (summary.rustdesk_client_id_withheld)
		return 'Not shown: your role cannot start a session, or this PC is no longer managed.';
	switch (summary.rustdesk_client_id_problem) {
		case 'no_service':
			return 'Not known: RustDesk is not installed as a service here.';
		case 'not_trusted':
			return 'Not known: the agent did not start RustDesk to ask. Its program has no valid signature, or others than administrators can change it.';
		case 'no_answer':
			return 'Not known: RustDesk did not answer when the agent asked it, or its service is not running.';
		case 'not_canonical':
			return 'Not known: RustDesk’s ID on this PC is not a number.';
		default:
			return null;
	}
}

export type RustDeskAttentionNotice = {
	tone: 'warn' | 'critical' | 'info';
	message: string;
};

/**
 * Plain-text guidance explaining what needs attention for the last reported RustDesk service state
 * (`MT-276`). Returns `null` when the service is `running`.
 */
export function rustDeskServiceAttention(
	state: RustDeskServiceState | null | undefined
): RustDeskAttentionNotice | null {
	switch (state) {
		case 'running':
			return null;
		case 'stopped':
			return {
				tone: 'warn',
				message:
					'The RustDesk Windows service was last reported stopped. Start the RustDesk service on this PC or verify it is running before expecting a connection.'
			};
		case 'paused':
			return {
				tone: 'warn',
				message:
					'The RustDesk Windows service was last reported paused. Resume the service on this PC if the connection does not answer.'
			};
		case 'start_pending':
			return {
				tone: 'info',
				message:
					'The RustDesk Windows service was last reported starting. Wait a moment if the connection does not answer immediately.'
			};
		case 'stop_pending':
			return {
				tone: 'warn',
				message:
					'The RustDesk Windows service was last reported stopping. Verify the service is running on this PC before expecting a connection.'
			};
		case 'not_registered':
			return {
				tone: 'critical',
				message:
					'No RustDesk Windows service is registered on this PC. Install and register the RustDesk service before connecting.'
			};
		default:
			return {
				tone: 'info',
				message:
					'The RustDesk Windows service state was not confirmed in the latest report. Verify the service is running on this PC if the connection does not answer.'
			};
	}
}

/**
 * Plain-text guidance explaining relay mismatches, `--silent-install` missing tenant relay, and
 * `ambiguous` leftover user-profile `AppData\Roaming\RustDesk\config\RustDesk2.toml` files
 * (`MT-276`, shown in both the device detail page and the pre-connect dialog).
 */
export function rustDeskRelayAttention(
	summary: DeviceRemoteAccessSummary
): RustDeskAttentionNotice | null {
	if (summary.rustdesk_status === 'ambiguous') {
		return {
			tone: 'critical',
			message:
				'Multiple or conflicting RustDesk configuration files were found, so the relay could not be confirmed. A likely cause is a leftover AppData\\Roaming\\RustDesk\\config\\RustDesk2.toml file inside a user profile without the tenant relay alongside the service configuration. Remove or align the user-profile configuration file so all files match the tenant relay.'
		};
	}
	if (
		summary.rustdesk_relay_verdict === 'host_mismatch' ||
		summary.rustdesk_relay_verdict === 'port_mismatch' ||
		summary.rustdesk_relay_verdict === 'key_mismatch' ||
		summary.rustdesk_status === 'unconfigured'
	) {
		return {
			tone: 'critical',
			message:
				'RustDesk on this PC does not match this tenant’s configured relay. Check the relay host, port, and public key on the endpoint before connecting. Note: installing RustDesk directly with --silent-install can leave the service on RustDesk’s public servers without the tenant relay; opening RustDesk first or applying the tenant relay configuration before installing keeps the service on the tenant relay.'
		};
	}
	if (summary.rustdesk_relay_verdict === 'relay_unknown') {
		return {
			tone: 'critical',
			message:
				'RustDesk’s relay configuration could not be confirmed from the latest report. Check that the endpoint’s RustDesk configuration matches this tenant’s relay before connecting.'
		};
	}
	if (summary.rustdesk_relay_verdict === 'observation_stale') {
		return {
			tone: 'warn',
			message:
				'The latest RustDesk observation is stale, so relay trust is withheld until a fresh report arrives.'
		};
	}
	if (summary.rustdesk_relay_verdict === 'no_tenant_relay_configured') {
		return {
			tone: 'info',
			message:
				'No tenant RustDesk relay is configured for this tenant, so OwnRMM cannot verify which relay this PC uses.'
		};
	}
	return null;
}

/**
 * Maps server refusal codes from `POST .../rustdesk/connect` into operator-facing plain text.
 */
export function rustDeskConnectErrorMessage(
	code: string | null | undefined,
	fallback: string
): string {
	switch (code) {
		case 'rustdesk_id_changed':
			return 'This device’s RustDesk ID changed since you opened this dialog. The latest details have been reloaded — review the updated ID before connecting.';
		case 'rustdesk_unavailable':
			return 'RustDesk is not available on this device right now. Confirm that RustDesk is installed as a service and has reported a valid ID.';
		case 'device_revoked':
			return 'This device has been revoked and can no longer be connected to.';
		case 'device_agent_removed':
			return 'This device’s agent has been removed and can no longer be connected to.';
		case 'permission_denied':
			return 'Your role does not allow starting a RustDesk session in this tenant.';
		case 'conflict':
			return 'This tenant is archived, so a RustDesk session cannot be started.';
		case 'unavailable':
			return 'The server could not record the audit entry right now. No launch occurred; try again shortly.';
		default:
			return fallback;
	}
}

export function evidenceSourceLabel(source: string): string {
	switch (source) {
		case 'installed_software':
			return 'Installed software';
		case 'services':
			return 'Windows services';
		case 'running_processes':
			return 'Running processes';
		default:
			return source
				.split(/[_.]+/)
				.filter((part) => part.length > 0)
				.map((part) => part.charAt(0).toUpperCase() + part.slice(1))
				.join(' ');
	}
}

export function formatRustDeskEndpoint(host: string | null, port: number | null): string {
	if (!host) return '—';
	if (port === null) return host;
	return host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`;
}

export type ParsedUnapprovedProduct = {
	productId: string;
	displayName: string;
	evidenceSources: string[];
	evidence: string[];
	rustdeskRelayVerdict: RustDeskRelayVerdictCode | null;
	rustdeskObservationStatus: RustDeskObservationStatus | null;
};

export type ParsedUnapprovedRemoteAccessDetail = {
	catalogVersion: string | null;
	evidenceSources: string[];
	trackedSources: string[];
	unapprovedProductCount: number;
	products: ParsedUnapprovedProduct[];
};

const VALID_VERDICTS: ReadonlySet<string> = new Set<RustDeskRelayVerdictCode>([
	'trusted_match',
	'no_tenant_relay_configured',
	'observation_missing',
	'observation_stale',
	'relay_unknown',
	'host_mismatch',
	'port_mismatch',
	'key_mismatch'
]);

const VALID_RUSTDESK_STATUSES: ReadonlySet<string> = new Set<RustDeskObservationStatus>([
	'not_installed',
	'configured',
	'unconfigured',
	'ambiguous',
	'unreadable',
	'parse_error',
	'unavailable'
]);

export function parseRustDeskVerdictCode(value: unknown): RustDeskRelayVerdictCode | null {
	return typeof value === 'string' && VALID_VERDICTS.has(value)
		? (value as RustDeskRelayVerdictCode)
		: null;
}

export function parseRustDeskObservationStatus(value: unknown): RustDeskObservationStatus | null {
	return typeof value === 'string' && VALID_RUSTDESK_STATUSES.has(value)
		? (value as RustDeskObservationStatus)
		: null;
}

function stringList(value: unknown): string[] {
	if (!Array.isArray(value)) return [];
	return value.filter((item): item is string => typeof item === 'string' && item.length > 0);
}

/**
 * Safely extracts structured plain-text details from an `unapproved_remote_access` alert's
 * `detail` JSON object. Never interprets untrusted strings as markup.
 */
export function parseUnapprovedRemoteAccessDetail(
	detail: Record<string, unknown> | null | undefined
): ParsedUnapprovedRemoteAccessDetail | null {
	if (!detail || typeof detail !== 'object') return null;

	const rawProducts = Array.isArray(detail.products) ? detail.products : [];
	const products: ParsedUnapprovedProduct[] = [];
	for (const entry of rawProducts) {
		if (!entry || typeof entry !== 'object') continue;
		const rec = entry as Record<string, unknown>;
		const productId = typeof rec.product_id === 'string' ? rec.product_id : '';
		const displayName =
			typeof rec.display_name === 'string' && rec.display_name.trim() !== ''
				? rec.display_name
				: productId || 'Unknown product';
		if (productId === '' && displayName === 'Unknown product') continue;
		products.push({
			productId,
			displayName,
			evidenceSources: stringList(rec.evidence_sources),
			evidence: stringList(rec.evidence),
			rustdeskRelayVerdict: parseRustDeskVerdictCode(rec.rustdesk_relay_verdict),
			rustdeskObservationStatus: parseRustDeskObservationStatus(rec.rustdesk_observation_status)
		});
	}

	const evidenceSources = stringList(detail.evidence_sources);
	const trackedSources = stringList(detail.tracked_sources);
	const catalogVersion = typeof detail.catalog_version === 'string' ? detail.catalog_version : null;
	const rawCount = detail.unapproved_product_count;
	const unapprovedProductCount =
		typeof rawCount === 'number' && Number.isFinite(rawCount) && rawCount >= 0
			? rawCount
			: products.length;

	if (
		products.length === 0 &&
		evidenceSources.length === 0 &&
		trackedSources.length === 0 &&
		catalogVersion === null
	) {
		return null;
	}

	return {
		catalogVersion,
		evidenceSources,
		trackedSources,
		unapprovedProductCount,
		products
	};
}

/**
 * Returns `true` when the operator's draft allowlist or RustDesk relay differs from the
 * currently loaded tenant policy.
 */
export function remoteAccessPolicyChanged(
	current: TenantRemoteAccessPolicyResponse,
	draftAllowed: readonly string[],
	draftRelay: RustDeskRelayConfig | null
): boolean {
	const curAllowed = [...current.allowed_products].sort();
	const nextAllowed = [...new Set(draftAllowed)].sort();
	if (curAllowed.length !== nextAllowed.length) return true;
	for (let i = 0; i < curAllowed.length; i += 1) {
		if (curAllowed[i] !== nextAllowed[i]) return true;
	}
	const curRelay = current.rustdesk_relay;
	if (curRelay === null && draftRelay === null) return false;
	if (curRelay === null || draftRelay === null) return true;
	return (
		curRelay.host !== draftRelay.host ||
		curRelay.port !== draftRelay.port ||
		curRelay.public_key !== draftRelay.public_key
	);
}
