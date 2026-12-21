import type {
	AlertChannel,
	AlertDeliveryStatus,
	AlertRouteConfig,
	AlertRouteInfo,
	AlertRouteSecretInput,
	AlertRouteSecretUpdate,
	AlertSeverity,
	CreateAlertRouteRequest,
	SmtpTlsMode,
	TestAlertRouteResponse,
	UpdateAlertRouteRequest
} from '#lib/api/types.ts';
import type { ConsoleApiError } from './api.ts';
import type { BadgeTone } from './format.ts';

/** Maximum UTF-8 byte length for route names (`AL-32`). */
export const ALERT_ROUTE_NAME_MAX_BYTES = 128;
/** Maximum byte length for outbound URLs (`AL-23`, `AL-31`). */
export const OUTBOUND_URL_MAX_BYTES = 2_048;
/** Maximum UTF-8 byte length for signing secrets and SMTP passwords (`AL-31`). */
export const ROUTE_SECRET_MAX_BYTES = 512;
/** Maximum number of SMTP recipient addresses (`AL-31.6`). */
export const SMTP_MAX_RECIPIENTS = 20;

const utf8Encoder = new TextEncoder();

export type AlertChannelSecretMode = 'optional' | 'required' | 'paired_with_username';

export type AlertChannelMeta = {
	channel: AlertChannel;
	label: string;
	secretMode: AlertChannelSecretMode;
	description: string;
};

export const ALERT_CHANNELS: readonly AlertChannelMeta[] = [
	{
		channel: 'webhook',
		label: 'JSON webhook',
		secretMode: 'optional',
		description: 'Versioned v1 HTTPS JSON webhook with optional HMAC-SHA256 signing secret.'
	},
	{
		channel: 'discord',
		label: 'Discord',
		secretMode: 'required',
		description: 'Discord incoming webhook URL stored encrypted with optional display username.'
	},
	{
		channel: 'slack',
		label: 'Slack',
		secretMode: 'required',
		description: 'Slack incoming webhook URL stored encrypted.'
	},
	{
		channel: 'ntfy',
		label: 'ntfy',
		secretMode: 'optional',
		description: 'HTTPS ntfy server and topic with optional encrypted Bearer access token.'
	},
	{
		channel: 'pushover',
		label: 'Pushover',
		secretMode: 'required',
		description: 'Pushover application API token and user/group key stored encrypted.'
	},
	{
		channel: 'smtp',
		label: 'Email (SMTP)',
		secretMode: 'paired_with_username',
		description: 'Implicit TLS (465) or STARTTLS (587) mail submission with optional paired AUTH.'
	}
];

const CHANNEL_META_BY_KEY: Record<AlertChannel, AlertChannelMeta> = {
	webhook: ALERT_CHANNELS[0]!,
	discord: ALERT_CHANNELS[1]!,
	slack: ALERT_CHANNELS[2]!,
	ntfy: ALERT_CHANNELS[3]!,
	pushover: ALERT_CHANNELS[4]!,
	smtp: ALERT_CHANNELS[5]!
};

export function alertChannelMeta(channel: AlertChannel): AlertChannelMeta {
	return CHANNEL_META_BY_KEY[channel];
}

export function channelRequiresSecret(channel: AlertChannel): boolean {
	return CHANNEL_META_BY_KEY[channel].secretMode === 'required';
}

export function channelAllowsSecretClear(channel: AlertChannel): boolean {
	return !channelRequiresSecret(channel);
}

export function smtpPortForTlsMode(mode: SmtpTlsMode): 465 | 587 {
	return mode === 'implicit_tls' ? 465 : 587;
}

export function alertDeliveryStatusMeta(status: AlertDeliveryStatus): {
	label: string;
	tone: BadgeTone;
} {
	switch (status) {
		case 'pending':
			return { label: 'Pending', tone: 'info' };
		case 'retrying':
			return { label: 'Retrying', tone: 'warn' };
		case 'delivered':
			return { label: 'Delivered', tone: 'ok' };
		case 'permanent_failure':
			return { label: 'Permanent failure', tone: 'critical' };
		case 'cancelled':
			return { label: 'Cancelled', tone: 'neutral' };
	}
}

export function routeLastDeliveryMeta(status: string | null): {
	label: string;
	tone: BadgeTone;
} {
	switch (status) {
		case null:
			return { label: 'No deliveries yet', tone: 'neutral' };
		case 'delivered':
			return { label: 'Delivered', tone: 'ok' };
		case 'retrying':
			return { label: 'Retrying', tone: 'warn' };
		case 'permanent_failure':
			return { label: 'Permanent failure', tone: 'critical' };
		default:
			return { label: status, tone: 'neutral' };
	}
}

/**
 * Formats a concise, plain-text summary of a route's non-secret configuration (`AL-2`, `AL-31`).
 */
export function formatRouteConfigSummary(config: AlertRouteConfig): string {
	switch (config.channel) {
		case 'webhook':
			return config.url;
		case 'discord':
			return config.username ? `Username: ${config.username}` : 'Webhook URL stored encrypted';
		case 'slack':
			return 'Incoming webhook URL stored encrypted';
		case 'ntfy':
			return `${config.server_url} / ${config.topic}`;
		case 'pushover': {
			const parts: string[] = [];
			if (config.device) parts.push(`Device: ${config.device}`);
			if (config.sound) parts.push(`Sound: ${config.sound}`);
			return parts.length > 0 ? parts.join(' · ') : 'API token & user key stored encrypted';
		}
		case 'smtp': {
			const tls = config.tls_mode === 'implicit_tls' ? 'Implicit TLS' : 'STARTTLS';
			const rcptCount = config.to_addresses.length;
			const rcptLabel = rcptCount === 1 ? '1 recipient' : `${rcptCount} recipients`;
			const auth = config.username ? ` · AUTH (${config.username})` : '';
			return `${config.host}:${config.port} (${tls}) · ${config.from_address} → ${rcptLabel}${auth}`;
		}
	}
}

export type AlertRouteSecretAction = 'keep' | 'replace' | 'clear';

export type AlertRouteFormDraft = {
	name: string;
	channel: AlertChannel;
	min_severity: AlertSeverity;
	enabled: boolean;
	webhookUrl: string;
	webhookSigningSecret: string;
	discordUsername: string;
	discordWebhookUrl: string;
	slackWebhookUrl: string;
	ntfyServerUrl: string;
	ntfyTopic: string;
	ntfyAccessToken: string;
	pushoverDevice: string;
	pushoverSound: string;
	pushoverApiToken: string;
	pushoverUserKey: string;
	smtpHost: string;
	smtpTlsMode: SmtpTlsMode;
	smtpFromAddress: string;
	smtpToAddresses: string;
	smtpUsername: string;
	smtpPassword: string;
	secretAction: AlertRouteSecretAction;
};

export function createEmptyAlertRouteDraft(channel: AlertChannel = 'webhook'): AlertRouteFormDraft {
	return {
		name: '',
		channel,
		min_severity: 'warning',
		enabled: true,
		webhookUrl: '',
		webhookSigningSecret: '',
		discordUsername: '',
		discordWebhookUrl: '',
		slackWebhookUrl: '',
		ntfyServerUrl: '',
		ntfyTopic: '',
		ntfyAccessToken: '',
		pushoverDevice: '',
		pushoverSound: '',
		pushoverApiToken: '',
		pushoverUserKey: '',
		smtpHost: '',
		smtpTlsMode: 'starttls',
		smtpFromAddress: '',
		smtpToAddresses: '',
		smtpUsername: '',
		smtpPassword: '',
		secretAction: 'keep'
	};
}

/**
 * Builds an edit-mode form draft from a saved `AlertRouteInfo`. Never populates secret fields
 * because saved secrets are never returned by the API (`AL-31`, `AL-32`).
 */
export function draftFromAlertRoute(route: AlertRouteInfo): AlertRouteFormDraft {
	const draft = createEmptyAlertRouteDraft(route.channel);
	draft.name = route.name;
	draft.min_severity = route.min_severity;
	draft.enabled = route.enabled;
	draft.secretAction = 'keep';

	switch (route.config.channel) {
		case 'webhook':
			draft.webhookUrl = route.config.url;
			break;
		case 'discord':
			draft.discordUsername = route.config.username ?? '';
			break;
		case 'slack':
			break;
		case 'ntfy':
			draft.ntfyServerUrl = route.config.server_url;
			draft.ntfyTopic = route.config.topic;
			break;
		case 'pushover':
			draft.pushoverDevice = route.config.device ?? '';
			draft.pushoverSound = route.config.sound ?? '';
			break;
		case 'smtp':
			draft.smtpHost = route.config.host;
			draft.smtpTlsMode = route.config.tls_mode;
			draft.smtpFromAddress = route.config.from_address;
			draft.smtpToAddresses = route.config.to_addresses.join('\n');
			draft.smtpUsername = route.config.username ?? '';
			break;
	}
	return draft;
}

export type AlertRouteFieldErrors = Partial<
	Record<
		| 'name'
		| 'webhookUrl'
		| 'webhookSigningSecret'
		| 'discordUsername'
		| 'discordWebhookUrl'
		| 'slackWebhookUrl'
		| 'ntfyServerUrl'
		| 'ntfyTopic'
		| 'ntfyAccessToken'
		| 'pushoverDevice'
		| 'pushoverSound'
		| 'pushoverApiToken'
		| 'pushoverUserKey'
		| 'smtpHost'
		| 'smtpFromAddress'
		| 'smtpToAddresses'
		| 'smtpUsername'
		| 'smtpPassword'
		| 'secretAction',
		string
	>
>;

function hasControlChar(value: string): boolean {
	for (const ch of value) {
		const code = ch.codePointAt(0) ?? 0;
		if ((code >= 0x00 && code <= 0x1f) || (code >= 0x7f && code <= 0x9f)) {
			return true;
		}
	}
	return false;
}

function hasAsciiControlChar(value: string): boolean {
	for (const ch of value) {
		const code = ch.codePointAt(0) ?? 0;
		if ((code >= 0x00 && code <= 0x1f) || code === 0x7f) {
			return true;
		}
	}
	return false;
}

function isVisibleAscii(value: string): boolean {
	for (let i = 0; i < value.length; i += 1) {
		const code = value.charCodeAt(i);
		if (code < 0x21 || code > 0x7e) return false;
	}
	return true;
}

function utf8Bytes(value: string): number {
	return utf8Encoder.encode(value).byteLength;
}

function splitAuthorityAndRest(url: string): { authority: string; rest: string } | null {
	if (!url.startsWith('https://')) return null;
	const afterScheme = url.slice('https://'.length);
	let splitIdx = afterScheme.length;
	for (let i = 0; i < afterScheme.length; i += 1) {
		const ch = afterScheme[i];
		if (ch === '/' || ch === '?') {
			splitIdx = i;
			break;
		}
	}
	return {
		authority: afterScheme.slice(0, splitIdx),
		rest: afterScheme.slice(splitIdx)
	};
}

function validateBasicHttpsUrl(raw: string): string | null {
	if (raw.length === 0) return 'Enter an HTTPS destination URL.';
	if (utf8Bytes(raw) > OUTBOUND_URL_MAX_BYTES) {
		return `URL must be at most ${OUTBOUND_URL_MAX_BYTES} bytes.`;
	}
	if (!isVisibleAscii(raw)) {
		return 'URL must contain only printable ASCII characters with no spaces or control characters.';
	}
	if (raw.includes('#')) {
		return 'URL must not contain a fragment (#).';
	}
	const parts = splitAuthorityAndRest(raw);
	if (!parts) {
		return 'URL must use the https:// scheme.';
	}
	if (parts.authority === '') {
		return 'URL must include a hostname.';
	}
	if (parts.authority.includes('\\')) {
		return 'URL authority must not contain backslashes.';
	}
	if (parts.authority.includes('@')) {
		return 'URL must not embed credentials (@); store secrets in the encrypted secret field instead.';
	}
	return null;
}

function validateDiscordWebhookUrl(raw: string): string | null {
	const baseErr = validateBasicHttpsUrl(raw);
	if (baseErr) return baseErr;
	const parts = splitAuthorityAndRest(raw)!;
	const host = parts.authority.toLowerCase();
	if (host !== 'discord.com' && host !== 'discordapp.com') {
		return 'Discord webhook URL must use https://discord.com or https://discordapp.com on the default port.';
	}
	if (parts.rest.includes('?')) {
		return 'Discord webhook URL must not include a query string.';
	}
	const segments = parts.rest.split('/');
	// Expected: ['', 'api', 'webhooks', '<id>', '<token>']
	if (
		segments.length !== 5 ||
		segments[0] !== '' ||
		segments[1] !== 'api' ||
		segments[2] !== 'webhooks'
	) {
		return 'Discord webhook URL path must be /api/webhooks/<id>/<token>.';
	}
	const id = segments[3] ?? '';
	const token = segments[4] ?? '';
	if (!/^[0-9]{1,32}$/.test(id)) {
		return 'Discord webhook ID must be 1 to 32 digits.';
	}
	if (token === '.' || token === '..' || !/^[A-Za-z0-9._-]{1,256}$/.test(token)) {
		return 'Discord webhook token must be 1 to 256 valid token characters.';
	}
	return null;
}

function validateSlackWebhookUrl(raw: string): string | null {
	const baseErr = validateBasicHttpsUrl(raw);
	if (baseErr) return baseErr;
	const parts = splitAuthorityAndRest(raw)!;
	const host = parts.authority.toLowerCase();
	if (host !== 'hooks.slack.com' && host !== 'hooks.slack-gov.com') {
		return 'Slack webhook URL must use https://hooks.slack.com or https://hooks.slack-gov.com on the default port.';
	}
	if (parts.rest.includes('?')) {
		return 'Slack webhook URL must not include a query string.';
	}
	const segments = parts.rest.split('/');
	// Expected: ['', 'services', '<s1>', '<s2>', '<s3>']
	if (segments.length !== 5 || segments[0] !== '' || segments[1] !== 'services') {
		return 'Slack webhook URL path must be /services/<seg1>/<seg2>/<seg3>.';
	}
	for (const seg of segments.slice(2)) {
		if (!/^[A-Za-z0-9_-]{1,64}$/.test(seg)) {
			return 'Each Slack webhook path segment must be 1 to 64 alphanumeric, dash, or underscore characters.';
		}
	}
	return null;
}

function normalizeAndValidateNtfyServerUrl(raw: string): { normalized?: string; error?: string } {
	const baseErr = validateBasicHttpsUrl(raw);
	if (baseErr) return { error: baseErr };
	const parts = splitAuthorityAndRest(raw)!;
	if (parts.rest.includes('?')) {
		return { error: 'ntfy server URL must not include a query string.' };
	}
	// Strip at most one trailing '/' if the user pasted `https://ntfy.sh/` or `https://ntfy.example/prefix/`.
	const stripped = raw.endsWith('/') ? raw.slice(0, -1) : raw;
	if (stripped.endsWith('/')) {
		return { error: 'ntfy server URL must not contain empty path segments (//).' };
	}
	const strippedParts = splitAuthorityAndRest(stripped)!;
	if (strippedParts.rest !== '') {
		const segs = strippedParts.rest.slice(1).split('/');
		for (const seg of segs) {
			if (seg === '' || seg === '.' || seg === '..') {
				return { error: 'ntfy server URL must not contain empty or dot path segments.' };
			}
		}
	}
	return { normalized: stripped };
}

const SMTP_LOCAL_RE = /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function isValidRfc1123MultiLabelHost(host: string): boolean {
	if (host.length === 0 || host.length > 253) return false;
	const lower = host.toLowerCase();
	const labels = lower.split('.');
	if (labels.length < 2) return false;
	for (const label of labels) {
		if (!DNS_LABEL_RE.test(label)) return false;
	}
	const tld = labels[labels.length - 1]!;
	if (/^[0-9]/.test(tld)) return false;
	return true;
}

export function isValidSmtpMailbox(address: string): boolean {
	if (address.length < 3 || address.length > 254 || !isVisibleAscii(address)) return false;
	const at = address.indexOf('@');
	if (at <= 0 || at !== address.lastIndexOf('@')) return false;
	const local = address.slice(0, at);
	const domain = address.slice(at + 1);
	if (local.length === 0 || local.length > 64) return false;
	if (!SMTP_LOCAL_RE.test(local)) return false;
	return isValidRfc1123MultiLabelHost(domain);
}

/**
 * Splits comma- or newline-separated SMTP recipient addresses into trimmed non-empty strings.
 */
export function parseSmtpRecipients(raw: string): string[] {
	return raw
		.split(/[\n,]+/)
		.map((entry) => entry.trim())
		.filter((entry) => entry.length > 0);
}

function validateAndBuildConfig(
	draft: AlertRouteFormDraft,
	errors: AlertRouteFieldErrors
): AlertRouteConfig | null {
	switch (draft.channel) {
		case 'webhook': {
			const url = draft.webhookUrl.trim();
			const urlErr = validateBasicHttpsUrl(url);
			if (urlErr) {
				errors.webhookUrl = urlErr;
				return null;
			}
			return { channel: 'webhook', url };
		}
		case 'discord': {
			const username = draft.discordUsername.trim();
			if (username !== '') {
				if (utf8Bytes(username) > 80) {
					errors.discordUsername = 'Discord username must be at most 80 UTF-8 bytes.';
					return null;
				}
				if (hasControlChar(username)) {
					errors.discordUsername = 'Discord username must not contain control characters.';
					return null;
				}
				return { channel: 'discord', username };
			}
			return { channel: 'discord' };
		}
		case 'slack':
			return { channel: 'slack' };
		case 'ntfy': {
			const rawServer = draft.ntfyServerUrl.trim();
			const topic = draft.ntfyTopic.trim();
			const serverCheck = normalizeAndValidateNtfyServerUrl(rawServer);
			if (serverCheck.error) {
				errors.ntfyServerUrl = serverCheck.error;
			}
			if (!/^[A-Za-z0-9_-]{1,64}$/.test(topic)) {
				errors.ntfyTopic = 'Topic must be 1 to 64 ASCII letters, digits, underscores, or hyphens.';
			}
			if (serverCheck.normalized && !errors.ntfyTopic) {
				if (serverCheck.normalized.length + 1 + topic.length > OUTBOUND_URL_MAX_BYTES) {
					errors.ntfyServerUrl = `Combined ntfy server URL and topic must be at most ${OUTBOUND_URL_MAX_BYTES} bytes.`;
				}
			}
			if (errors.ntfyServerUrl || errors.ntfyTopic || !serverCheck.normalized) return null;
			return { channel: 'ntfy', server_url: serverCheck.normalized, topic };
		}
		case 'pushover': {
			const device = draft.pushoverDevice.trim();
			const sound = draft.pushoverSound.trim();
			if (device !== '' && !/^[A-Za-z0-9_-]{1,25}$/.test(device)) {
				errors.pushoverDevice =
					'Device name must be 1 to 25 ASCII letters, digits, underscores, or hyphens.';
			}
			if (sound !== '' && !/^[a-z0-9_-]{1,32}$/.test(sound)) {
				errors.pushoverSound =
					'Sound name must be 1 to 32 lowercase ASCII letters, digits, underscores, or hyphens.';
			}
			if (errors.pushoverDevice || errors.pushoverSound) return null;
			const cfg: AlertRouteConfig = { channel: 'pushover' };
			if (device !== '') cfg.device = device;
			if (sound !== '') cfg.sound = sound;
			return cfg;
		}
		case 'smtp': {
			const host = draft.smtpHost.trim();
			const from = draft.smtpFromAddress.trim();
			const recipients = parseSmtpRecipients(draft.smtpToAddresses);
			const username = draft.smtpUsername.trim();

			if (host === '') {
				errors.smtpHost = 'Enter the SMTP server hostname or public IP address.';
			} else if (
				host.length > 253 ||
				!isVisibleAscii(host) ||
				host.includes('/') ||
				host.includes(':')
			) {
				errors.smtpHost =
					'Enter a hostname or IP literal without scheme, port, or path (select port via TLS mode).';
			}

			if (!isValidSmtpMailbox(from)) {
				errors.smtpFromAddress = 'Enter a valid sender email address (local@domain).';
			}

			if (recipients.length === 0) {
				errors.smtpToAddresses = 'Enter at least one recipient email address.';
			} else if (recipients.length > SMTP_MAX_RECIPIENTS) {
				errors.smtpToAddresses = `At most ${SMTP_MAX_RECIPIENTS} recipient addresses are allowed.`;
			} else {
				const seen = new Set<string>();
				for (const rcpt of recipients) {
					if (!isValidSmtpMailbox(rcpt)) {
						errors.smtpToAddresses = `Invalid recipient email address: ${rcpt}`;
						break;
					}
					const lower = rcpt.toLowerCase();
					if (seen.has(lower)) {
						errors.smtpToAddresses = `Duplicate recipient address: ${rcpt}`;
						break;
					}
					seen.add(lower);
				}
			}

			if (username !== '') {
				if (utf8Bytes(username) > 256) {
					errors.smtpUsername = 'SMTP username must be at most 256 UTF-8 bytes.';
				} else if (hasControlChar(username)) {
					errors.smtpUsername = 'SMTP username must not contain control characters.';
				}
			}

			if (
				errors.smtpHost ||
				errors.smtpFromAddress ||
				errors.smtpToAddresses ||
				errors.smtpUsername
			) {
				return null;
			}

			const cfg: AlertRouteConfig = {
				channel: 'smtp',
				host,
				port: smtpPortForTlsMode(draft.smtpTlsMode),
				tls_mode: draft.smtpTlsMode,
				from_address: from,
				to_addresses: recipients
			};
			if (username !== '') cfg.username = username;
			return cfg;
		}
	}
}

function validateAndBuildSecretInput(
	draft: AlertRouteFormDraft,
	required: boolean,
	errors: AlertRouteFieldErrors
): AlertRouteSecretInput | undefined {
	switch (draft.channel) {
		case 'webhook': {
			const secret = draft.webhookSigningSecret;
			if (secret === '') {
				if (required) {
					errors.webhookSigningSecret = 'Enter a replacement signing secret.';
				}
				return undefined;
			}
			if (utf8Bytes(secret) > ROUTE_SECRET_MAX_BYTES) {
				errors.webhookSigningSecret = `Signing secret must be at most ${ROUTE_SECRET_MAX_BYTES} UTF-8 bytes.`;
				return undefined;
			}
			if (hasAsciiControlChar(secret)) {
				errors.webhookSigningSecret = 'Signing secret must not contain ASCII control characters.';
				return undefined;
			}
			return { channel: 'webhook', signing_secret: secret };
		}
		case 'discord': {
			const url = draft.discordWebhookUrl.trim();
			const err = validateDiscordWebhookUrl(url);
			if (err) {
				errors.discordWebhookUrl = err;
				return undefined;
			}
			return { channel: 'discord', webhook_url: url };
		}
		case 'slack': {
			const url = draft.slackWebhookUrl.trim();
			const err = validateSlackWebhookUrl(url);
			if (err) {
				errors.slackWebhookUrl = err;
				return undefined;
			}
			return { channel: 'slack', webhook_url: url };
		}
		case 'ntfy': {
			const token = draft.ntfyAccessToken.trim();
			if (token === '') {
				if (required) {
					errors.ntfyAccessToken = 'Enter a replacement ntfy access token.';
				}
				return undefined;
			}
			if (utf8Bytes(token) > ROUTE_SECRET_MAX_BYTES) {
				errors.ntfyAccessToken = `Access token must be at most ${ROUTE_SECRET_MAX_BYTES} bytes.`;
				return undefined;
			}
			if (!isVisibleAscii(token)) {
				errors.ntfyAccessToken =
					'Access token must contain only visible ASCII characters with no whitespace.';
				return undefined;
			}
			return { channel: 'ntfy', access_token: token };
		}
		case 'pushover': {
			const apiToken = draft.pushoverApiToken.trim();
			const userKey = draft.pushoverUserKey.trim();
			if (!/^[A-Za-z0-9]{1,64}$/.test(apiToken)) {
				errors.pushoverApiToken =
					'Application API token must be 1 to 64 ASCII alphanumeric characters.';
			}
			if (!/^[A-Za-z0-9]{1,64}$/.test(userKey)) {
				errors.pushoverUserKey = 'User or group key must be 1 to 64 ASCII alphanumeric characters.';
			}
			if (errors.pushoverApiToken || errors.pushoverUserKey) return undefined;
			return { channel: 'pushover', api_token: apiToken, user_key: userKey };
		}
		case 'smtp': {
			const password = draft.smtpPassword;
			if (password === '') {
				if (required) {
					errors.smtpPassword = 'Enter an SMTP password.';
				}
				return undefined;
			}
			if (utf8Bytes(password) > ROUTE_SECRET_MAX_BYTES) {
				errors.smtpPassword = `SMTP password must be at most ${ROUTE_SECRET_MAX_BYTES} UTF-8 bytes.`;
				return undefined;
			}
			if (hasAsciiControlChar(password)) {
				errors.smtpPassword = 'SMTP password must not contain ASCII control characters.';
				return undefined;
			}
			return { channel: 'smtp', password };
		}
	}
}

function validateRouteName(raw: string, errors: AlertRouteFieldErrors): string | null {
	const name = raw.trim();
	if (name === '') {
		errors.name = 'Enter a route name.';
		return null;
	}
	if (utf8Bytes(name) > ALERT_ROUTE_NAME_MAX_BYTES) {
		errors.name = `Route name must be at most ${ALERT_ROUTE_NAME_MAX_BYTES} UTF-8 bytes.`;
		return null;
	}
	if (hasControlChar(name)) {
		errors.name = 'Route name must not contain control characters.';
		return null;
	}
	return name;
}

export function alertRouteConfigEquals(a: AlertRouteConfig, b: AlertRouteConfig): boolean {
	if (a.channel !== b.channel) return false;
	switch (a.channel) {
		case 'webhook':
			return b.channel === 'webhook' && a.url === b.url;
		case 'discord':
			return b.channel === 'discord' && (a.username ?? undefined) === (b.username ?? undefined);
		case 'slack':
			return b.channel === 'slack';
		case 'ntfy':
			return b.channel === 'ntfy' && a.server_url === b.server_url && a.topic === b.topic;
		case 'pushover':
			return (
				b.channel === 'pushover' &&
				(a.device ?? undefined) === (b.device ?? undefined) &&
				(a.sound ?? undefined) === (b.sound ?? undefined)
			);
		case 'smtp':
			return (
				b.channel === 'smtp' &&
				a.host === b.host &&
				a.port === b.port &&
				a.tls_mode === b.tls_mode &&
				a.from_address === b.from_address &&
				(a.username ?? undefined) === (b.username ?? undefined) &&
				a.to_addresses.length === b.to_addresses.length &&
				a.to_addresses.every((addr, idx) => addr === b.to_addresses[idx])
			);
	}
}

export type CreatePayloadResult =
	{ ok: true; payload: CreateAlertRouteRequest } | { ok: false; errors: AlertRouteFieldErrors };

/**
 * Validates a create-route draft against `AL-31` and `AL-32` and builds `CreateAlertRouteRequest`.
 */
export function buildCreateAlertRoutePayload(draft: AlertRouteFormDraft): CreatePayloadResult {
	const errors: AlertRouteFieldErrors = {};
	const name = validateRouteName(draft.name, errors);
	const config = validateAndBuildConfig(draft, errors);

	const isRequired = channelRequiresSecret(draft.channel);
	let secret = validateAndBuildSecretInput(draft, isRequired, errors);

	// AL-31.6: SMTP username and password are strictly paired.
	if (draft.channel === 'smtp') {
		const hasUsername = draft.smtpUsername.trim() !== '';
		const hasPassword = draft.smtpPassword !== '';
		if (hasUsername && !hasPassword && !errors.smtpPassword) {
			errors.smtpPassword = 'SMTP authentication requires a password when a username is set.';
		} else if (!hasUsername && hasPassword && !errors.smtpUsername) {
			errors.smtpUsername = 'Enter an SMTP username when setting an SMTP password.';
		}
		if (!hasUsername && !hasPassword) {
			secret = undefined;
		}
	}

	if (Object.keys(errors).length > 0 || !name || !config) {
		return { ok: false, errors };
	}

	const payload: CreateAlertRouteRequest = {
		name,
		min_severity: draft.min_severity,
		enabled: draft.enabled,
		config
	};
	if (secret !== undefined) {
		payload.secret = secret;
	}
	return { ok: true, payload };
}

export type UpdatePayloadResult =
	| { status: 'ok'; payload: UpdateAlertRouteRequest }
	| { status: 'no_changes' }
	| { status: 'invalid'; errors: AlertRouteFieldErrors };

/**
 * Diffs an edit draft against the saved `AlertRouteInfo`, enforcing `AL-31` & `AL-32` non-null
 * partial updates (`UpdateAlertRouteRequest` omits unchanged fields and never emits `null`).
 */
export function buildUpdateAlertRoutePayload(
	existing: AlertRouteInfo,
	draft: AlertRouteFormDraft
): UpdatePayloadResult {
	const errors: AlertRouteFieldErrors = {};
	// Channel is immutable after creation (`AL-31`).
	const lockedDraft: AlertRouteFormDraft = { ...draft, channel: existing.channel };

	const name = validateRouteName(lockedDraft.name, errors);
	const config = validateAndBuildConfig(lockedDraft, errors);

	let secretUpdate: AlertRouteSecretUpdate | undefined;
	let willHaveSecret = existing.has_secret;

	if (lockedDraft.secretAction === 'clear') {
		if (!channelAllowsSecretClear(existing.channel)) {
			errors.secretAction = `${alertChannelMeta(existing.channel).label} requires an encrypted secret and cannot be cleared.`;
		} else {
			willHaveSecret = false;
			if (existing.has_secret) {
				secretUpdate = { action: 'clear' };
			}
		}
	} else if (lockedDraft.secretAction === 'replace') {
		const secret = validateAndBuildSecretInput(lockedDraft, true, errors);
		if (secret !== undefined) {
			secretUpdate = { action: 'replace', secret };
			willHaveSecret = true;
		}
	}

	// AL-31.6: SMTP username/password pairing checked against merged post-patch state.
	if (existing.channel === 'smtp') {
		const hasUsername = lockedDraft.smtpUsername.trim() !== '';
		if (hasUsername && !willHaveSecret) {
			if (!errors.smtpPassword && !errors.secretAction) {
				errors.secretAction =
					'Setting an SMTP username requires an SMTP password. Choose "Replace secret" and enter a password, or clear the username.';
			}
		} else if (!hasUsername && willHaveSecret) {
			if (!errors.smtpUsername && !errors.secretAction) {
				errors.secretAction =
					'Clearing the SMTP username also requires clearing the stored password. Choose "Clear stored secret" or keep a username.';
			}
		}
	}

	if (Object.keys(errors).length > 0 || !name || !config) {
		return { status: 'invalid', errors };
	}

	const payload: UpdateAlertRouteRequest = {};
	if (name !== existing.name) {
		payload.name = name;
	}
	if (lockedDraft.min_severity !== existing.min_severity) {
		payload.min_severity = lockedDraft.min_severity;
	}
	if (lockedDraft.enabled !== existing.enabled) {
		payload.enabled = lockedDraft.enabled;
	}
	if (!alertRouteConfigEquals(config, existing.config)) {
		payload.config = config;
	}
	if (secretUpdate !== undefined) {
		payload.secret_update = secretUpdate;
	}

	if (Object.keys(payload).length === 0) {
		return { status: 'no_changes' };
	}

	return { status: 'ok', payload };
}

/**
 * Formats the redacted `TestAlertRouteResponse` (`AL-28`, `AL-34`) into a concise operator banner.
 */
export function formatTestRouteResult(response: TestAlertRouteResponse): {
	tone: 'ok' | 'warn' | 'critical';
	summary: string;
} {
	if (response.delivered) {
		const statusPart = response.http_status !== null ? ` (HTTP ${response.http_status})` : '';
		return {
			tone: 'ok',
			summary: `Test notification delivered${statusPart}.`
		};
	}
	const tone = response.error_code === 'unsupported_channel' ? 'warn' : 'critical';
	const parts: string[] = [];
	if (response.error_summary) {
		parts.push(response.error_summary);
	} else {
		parts.push('Test notification failed');
	}
	const meta: string[] = [];
	if (response.error_code) meta.push(response.error_code);
	if (response.http_status !== null) meta.push(`HTTP ${response.http_status}`);
	const suffix = meta.length > 0 ? ` (${meta.join(', ')})` : '';
	return {
		tone,
		summary: `${parts.join(' ')}${suffix}.`
	};
}

/**
 * Formats HTTP errors from `POST .../alert-routes/{id}/test` (`AL-33`, `AL-34`: 429 Retry-After, 503, 409).
 */
export function formatTestRouteError(error: ConsoleApiError): {
	tone: 'warn' | 'critical';
	summary: string;
} {
	if (error.status === 429) {
		const retry =
			error.retryAfterSeconds !== null
				? ` Try again in ${error.retryAfterSeconds} ${error.retryAfterSeconds === 1 ? 'second' : 'seconds'}.`
				: ' Wait a moment before testing again.';
		return {
			tone: 'warn',
			summary: `Test notifications are rate limited for this tenant.${retry}`
		};
	}
	if (error.status === 503) {
		return {
			tone: 'warn',
			summary: 'Test-send capacity is temporarily full (503). Wait a moment and try again.'
		};
	}
	if (error.status === 409) {
		return {
			tone: 'warn',
			summary: 'Archived tenants are read-only; test notifications cannot be sent.'
		};
	}
	return {
		tone: 'critical',
		summary: error.message
	};
}

/**
 * Explains `409 conflict` when deleting an alert route referenced by historical deliveries (`AL-30.3`, `AL-33`).
 */
export function deleteRouteConflictMessage(code: string): string | null {
	if (code === 'conflict') {
		return 'This route has historical delivery records and cannot be deleted. Disable the route instead to stop future notifications while preserving delivery history.';
	}
	return null;
}
