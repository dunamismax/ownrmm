import { describe, expect, it } from 'vitest';
import type { AlertRouteInfo } from '#lib/api/types.ts';
import {
	ALERT_CHANNELS,
	alertChannelMeta,
	alertDeliveryStatusMeta,
	alertRouteConfigEquals,
	buildCreateAlertRoutePayload,
	buildUpdateAlertRoutePayload,
	channelAllowsSecretClear,
	channelRequiresSecret,
	createEmptyAlertRouteDraft,
	deleteRouteConflictMessage,
	draftFromAlertRoute,
	formatRouteConfigSummary,
	formatTestRouteError,
	formatTestRouteResult,
	isValidSmtpMailbox,
	parseSmtpRecipients,
	routeLastDeliveryMeta,
	smtpPortForTlsMode
} from './alert-routes.ts';
import { ConsoleApiError } from './api.ts';

// Assemble synthetic webhook URLs dynamically so scanners never flag literal patterns.
function syntheticDiscordWebhook(id = '123456789012345678', token = 'SyntheticToken_01'): string {
	return ['https://', 'discord.com', '/api/webhooks/', id, '/', token].join('');
}

function syntheticSlackWebhook(
	s1 = 'T00000000',
	s2 = 'B00000000',
	s3 = 'SyntheticSlackToken01'
): string {
	return ['https://', 'hooks.slack.com', '/services/', s1, '/', s2, '/', s3].join('');
}

function makeRoute(overrides: Partial<AlertRouteInfo> = {}): AlertRouteInfo {
	return {
		id: 'rrrr0000-0000-4000-8000-000000000001',
		name: 'Primary Webhook',
		channel: 'webhook',
		channel_supported: true,
		min_severity: 'high',
		enabled: true,
		config: { channel: 'webhook', url: 'https://tickets.example/hooks/ownrmm' },
		has_secret: true,
		last_delivery_status: 'delivered',
		last_delivery_ms: 1_800_000_000_000,
		last_permanent_failure_ms: null,
		consecutive_failures: 0,
		permanent_failure_count: 0,
		last_error_code: null,
		last_error_summary: null,
		updated_ms: 1_800_000_000_000,
		...overrides
	};
}

describe('alert route metadata, formatting, and delivery status helpers (P2.6e, AL-31 to AL-34)', () => {
	it('covers all 6 channels, secret requirements, SMTP ports, and delivery statuses', () => {
		expect(ALERT_CHANNELS.map((c) => c.channel)).toEqual([
			'webhook',
			'discord',
			'slack',
			'ntfy',
			'pushover',
			'smtp'
		]);
		expect(alertChannelMeta('webhook').label).toBe('JSON webhook');
		expect(alertChannelMeta('smtp').label).toBe('Email (SMTP)');

		expect(channelRequiresSecret('discord')).toBe(true);
		expect(channelRequiresSecret('slack')).toBe(true);
		expect(channelRequiresSecret('pushover')).toBe(true);
		expect(channelRequiresSecret('webhook')).toBe(false);
		expect(channelRequiresSecret('ntfy')).toBe(false);
		expect(channelRequiresSecret('smtp')).toBe(false);

		expect(channelAllowsSecretClear('discord')).toBe(false);
		expect(channelAllowsSecretClear('slack')).toBe(false);
		expect(channelAllowsSecretClear('pushover')).toBe(false);
		expect(channelAllowsSecretClear('webhook')).toBe(true);
		expect(channelAllowsSecretClear('ntfy')).toBe(true);
		expect(channelAllowsSecretClear('smtp')).toBe(true);

		expect(smtpPortForTlsMode('implicit_tls')).toBe(465);
		expect(smtpPortForTlsMode('starttls')).toBe(587);

		expect(alertDeliveryStatusMeta('pending')).toEqual({ label: 'Pending', tone: 'info' });
		expect(alertDeliveryStatusMeta('retrying')).toEqual({ label: 'Retrying', tone: 'warn' });
		expect(alertDeliveryStatusMeta('delivered')).toEqual({ label: 'Delivered', tone: 'ok' });
		expect(alertDeliveryStatusMeta('permanent_failure')).toEqual({
			label: 'Permanent failure',
			tone: 'critical'
		});
		expect(alertDeliveryStatusMeta('cancelled')).toEqual({ label: 'Cancelled', tone: 'neutral' });

		expect(routeLastDeliveryMeta(null).label).toBe('No deliveries yet');
		expect(routeLastDeliveryMeta('delivered').tone).toBe('ok');
		expect(routeLastDeliveryMeta('retrying').tone).toBe('warn');
		expect(routeLastDeliveryMeta('permanent_failure').tone).toBe('critical');
	});

	it('formats non-secret config summaries cleanly across all 6 channels', () => {
		expect(
			formatRouteConfigSummary({ channel: 'webhook', url: 'https://tickets.example/hook' })
		).toBe('https://tickets.example/hook');
		expect(formatRouteConfigSummary({ channel: 'discord', username: 'OwnRMM Bot' })).toBe(
			'Username: OwnRMM Bot'
		);
		expect(formatRouteConfigSummary({ channel: 'discord' })).toContain('stored encrypted');
		expect(formatRouteConfigSummary({ channel: 'slack' })).toContain('stored encrypted');
		expect(
			formatRouteConfigSummary({
				channel: 'ntfy',
				server_url: 'https://ntfy.example',
				topic: 'ops-alerts'
			})
		).toBe('https://ntfy.example / ops-alerts');
		expect(
			formatRouteConfigSummary({ channel: 'pushover', device: 'oncall-phone', sound: 'siren' })
		).toBe('Device: oncall-phone · Sound: siren');
		expect(formatRouteConfigSummary({ channel: 'pushover' })).toContain('stored encrypted');
		expect(
			formatRouteConfigSummary({
				channel: 'smtp',
				host: 'mail.example',
				port: 587,
				tls_mode: 'starttls',
				from_address: 'alerts@example.test',
				to_addresses: ['ops@example.test', 'noc@example.test'],
				username: 'mailer'
			})
		).toBe('mail.example:587 (STARTTLS) · alerts@example.test → 2 recipients · AUTH (mailer)');
	});
});

describe('create alert route validation and payload building across all 6 channels (AL-31, AL-32)', () => {
	it('builds valid webhook payloads with optional signing secret and rejects invalid URLs', () => {
		const draft = createEmptyAlertRouteDraft('webhook');
		draft.name = '  Ticketing Hook  ';
		draft.min_severity = 'high';
		draft.webhookUrl = 'https://tickets.example/hooks/ownrmm';
		draft.webhookSigningSecret = 'synthetic-hmac-secret-value';

		const res = buildCreateAlertRoutePayload(draft);
		expect(res).toEqual({
			ok: true,
			payload: {
				name: 'Ticketing Hook',
				min_severity: 'high',
				enabled: true,
				config: { channel: 'webhook', url: 'https://tickets.example/hooks/ownrmm' },
				secret: { channel: 'webhook', signing_secret: 'synthetic-hmac-secret-value' }
			}
		});

		// Without signing secret -> omits `secret` key entirely.
		draft.webhookSigningSecret = '';
		const unsigned = buildCreateAlertRoutePayload(draft);
		expect(unsigned.ok).toBe(true);
		if (unsigned.ok) {
			expect('secret' in unsigned.payload).toBe(false);
		}

		// Plaintext HTTP or embedded userinfo rejected.
		draft.webhookUrl = 'http://tickets.example/hook';
		expect(buildCreateAlertRoutePayload(draft).ok).toBe(false);
		draft.webhookUrl = 'https://user:pass@tickets.example/hook';
		const userinfoRes = buildCreateAlertRoutePayload(draft);
		expect(userinfoRes.ok).toBe(false);
		if (!userinfoRes.ok) {
			expect(userinfoRes.errors.webhookUrl).toContain('credentials');
		}
	});

	it('validates Discord required webhook URL and optional trimmed username', () => {
		const draft = createEmptyAlertRouteDraft('discord');
		draft.name = 'Discord Ops';
		draft.discordUsername = '  OwnRMM Alerts  ';
		draft.discordWebhookUrl = syntheticDiscordWebhook();

		const res = buildCreateAlertRoutePayload(draft);
		expect(res).toEqual({
			ok: true,
			payload: {
				name: 'Discord Ops',
				min_severity: 'warning',
				enabled: true,
				config: { channel: 'discord', username: 'OwnRMM Alerts' },
				secret: { channel: 'discord', webhook_url: syntheticDiscordWebhook() }
			}
		});

		// Rejects dot-segment token, query string, wrong host, and missing secret.
		draft.discordWebhookUrl = syntheticDiscordWebhook('123456', '..');
		expect(buildCreateAlertRoutePayload(draft).ok).toBe(false);

		draft.discordWebhookUrl = `${syntheticDiscordWebhook()}?wait=true`;
		expect(buildCreateAlertRoutePayload(draft).ok).toBe(false);

		draft.discordWebhookUrl = '';
		const missing = buildCreateAlertRoutePayload(draft);
		expect(missing.ok).toBe(false);
		if (!missing.ok) {
			expect(missing.errors.discordWebhookUrl).toBeTruthy();
		}
	});

	it('validates Slack required webhook URL with empty config object', () => {
		const draft = createEmptyAlertRouteDraft('slack');
		draft.name = 'Slack NOC';
		draft.slackWebhookUrl = syntheticSlackWebhook();

		const res = buildCreateAlertRoutePayload(draft);
		expect(res).toEqual({
			ok: true,
			payload: {
				name: 'Slack NOC',
				min_severity: 'warning',
				enabled: true,
				config: { channel: 'slack' },
				secret: { channel: 'slack', webhook_url: syntheticSlackWebhook() }
			}
		});

		// Rejects non-Slack host.
		draft.slackWebhookUrl = 'https://example.test/services/T1/B1/X1';
		expect(buildCreateAlertRoutePayload(draft).ok).toBe(false);
	});

	it('normalizes ntfy server_url trailing slash, validates topic, and handles optional access token', () => {
		const draft = createEmptyAlertRouteDraft('ntfy');
		draft.name = 'ntfy On-call';
		draft.ntfyServerUrl = 'https://ntfy.example/prefix/';
		draft.ntfyTopic = 'clinic_alerts-01';
		draft.ntfyAccessToken = 'tk_synthetic_token_value';

		const res = buildCreateAlertRoutePayload(draft);
		expect(res).toEqual({
			ok: true,
			payload: {
				name: 'ntfy On-call',
				min_severity: 'warning',
				enabled: true,
				config: {
					channel: 'ntfy',
					server_url: 'https://ntfy.example/prefix',
					topic: 'clinic_alerts-01'
				},
				secret: { channel: 'ntfy', access_token: 'tk_synthetic_token_value' }
			}
		});

		// Rejects dot-segments, invalid topic characters, and whitespace in token.
		draft.ntfyServerUrl = 'https://ntfy.example/../escape';
		expect(buildCreateAlertRoutePayload(draft).ok).toBe(false);

		draft.ntfyServerUrl = 'https://ntfy.example';
		draft.ntfyTopic = 'bad topic!';
		expect(buildCreateAlertRoutePayload(draft).ok).toBe(false);

		draft.ntfyTopic = 'valid-topic';
		draft.ntfyAccessToken = 'token with space';
		expect(buildCreateAlertRoutePayload(draft).ok).toBe(false);
	});

	it('validates Pushover required api_token and user_key plus optional device and sound', () => {
		const draft = createEmptyAlertRouteDraft('pushover');
		draft.name = 'Pushover Pager';
		draft.pushoverDevice = 'iphone-oncall';
		draft.pushoverSound = 'siren';
		draft.pushoverApiToken = 'aSyntheticToken12345';
		draft.pushoverUserKey = 'uSyntheticUserKey123';

		const res = buildCreateAlertRoutePayload(draft);
		expect(res).toEqual({
			ok: true,
			payload: {
				name: 'Pushover Pager',
				min_severity: 'warning',
				enabled: true,
				config: { channel: 'pushover', device: 'iphone-oncall', sound: 'siren' },
				secret: {
					channel: 'pushover',
					api_token: 'aSyntheticToken12345',
					user_key: 'uSyntheticUserKey123'
				}
			}
		});

		// Uppercase sound rejected (`AL-31.5`: `[a-z0-9_-]`).
		draft.pushoverSound = 'Siren';
		expect(buildCreateAlertRoutePayload(draft).ok).toBe(false);
	});

	it('validates SMTP mailboxes, deduplication, port/TLS pairing, and paired username/password (AL-31.6)', () => {
		expect(isValidSmtpMailbox('alerts@example.test')).toBe(true);
		expect(isValidSmtpMailbox('bad@localhost')).toBe(false);
		expect(isValidSmtpMailbox('.leading@example.test')).toBe(false);
		expect(parseSmtpRecipients('a@example.test, b@example.test\nc@example.test')).toEqual([
			'a@example.test',
			'b@example.test',
			'c@example.test'
		]);

		const draft = createEmptyAlertRouteDraft('smtp');
		draft.name = 'Mail Relay';
		draft.smtpHost = 'mail.example';
		draft.smtpTlsMode = 'implicit_tls';
		draft.smtpFromAddress = 'alerts@example.test';
		draft.smtpToAddresses = 'ops@example.test\nnoc@example.test';
		draft.smtpUsername = 'smtp-user';
		draft.smtpPassword = 'synthetic-smtp-password';

		const res = buildCreateAlertRoutePayload(draft);
		expect(res).toEqual({
			ok: true,
			payload: {
				name: 'Mail Relay',
				min_severity: 'warning',
				enabled: true,
				config: {
					channel: 'smtp',
					host: 'mail.example',
					port: 465,
					tls_mode: 'implicit_tls',
					from_address: 'alerts@example.test',
					to_addresses: ['ops@example.test', 'noc@example.test'],
					username: 'smtp-user'
				},
				secret: { channel: 'smtp', password: 'synthetic-smtp-password' }
			}
		});

		// Unpaired username without password rejected.
		draft.smtpPassword = '';
		const missingPw = buildCreateAlertRoutePayload(draft);
		expect(missingPw.ok).toBe(false);
		if (!missingPw.ok) {
			expect(missingPw.errors.smtpPassword).toContain('requires a password');
		}

		// Case-insensitive duplicate recipients rejected.
		draft.smtpUsername = '';
		draft.smtpToAddresses = 'OPS@example.test, ops@example.test';
		const dupRcpt = buildCreateAlertRoutePayload(draft);
		expect(dupRcpt.ok).toBe(false);
		if (!dupRcpt.ok) {
			expect(dupRcpt.errors.smtpToAddresses).toContain('Duplicate');
		}
	});
});

describe('PATCH alert route diffing and secret update directives (AL-31, AL-32)', () => {
	it('returns no_changes when nothing changed and emits only changed non-null fields', () => {
		const route = makeRoute();
		const draft = draftFromAlertRoute(route);
		expect(buildUpdateAlertRoutePayload(route, draft)).toEqual({ status: 'no_changes' });

		draft.enabled = false;
		const toggleOnly = buildUpdateAlertRoutePayload(route, draft);
		expect(toggleOnly).toEqual({
			status: 'ok',
			payload: { enabled: false }
		});
		if (toggleOnly.status === 'ok') {
			expect(Object.keys(toggleOnly.payload)).toEqual(['enabled']);
		}

		// Replacing secret omits unchanged config/name/severity/enabled.
		const secretOnlyDraft = draftFromAlertRoute(route);
		secretOnlyDraft.secretAction = 'replace';
		secretOnlyDraft.webhookSigningSecret = 'rotated-secret-value';
		expect(buildUpdateAlertRoutePayload(route, secretOnlyDraft)).toEqual({
			status: 'ok',
			payload: {
				secret_update: {
					action: 'replace',
					secret: { channel: 'webhook', signing_secret: 'rotated-secret-value' }
				}
			}
		});

		// Clearing an existing optional secret sends `{ action: 'clear' }`; clearing an absent secret is a no-op.
		const clearDraft = draftFromAlertRoute(route);
		clearDraft.secretAction = 'clear';
		expect(buildUpdateAlertRoutePayload(route, clearDraft)).toEqual({
			status: 'ok',
			payload: { secret_update: { action: 'clear' } }
		});

		const routeNoSecret = makeRoute({ has_secret: false });
		const clearAbsentDraft = draftFromAlertRoute(routeNoSecret);
		clearAbsentDraft.secretAction = 'clear';
		expect(buildUpdateAlertRoutePayload(routeNoSecret, clearAbsentDraft)).toEqual({
			status: 'no_changes'
		});
	});

	it('refuses clear on required-secret channels and enforces SMTP username/password pairing on PATCH', () => {
		const discordRoute = makeRoute({
			name: 'Discord Ops',
			channel: 'discord',
			channel_supported: false,
			config: { channel: 'discord', username: 'OwnRMM' },
			has_secret: true
		});
		const discordDraft = draftFromAlertRoute(discordRoute);
		discordDraft.secretAction = 'clear';
		const discordClear = buildUpdateAlertRoutePayload(discordRoute, discordDraft);
		expect(discordClear.status).toBe('invalid');
		if (discordClear.status === 'invalid') {
			expect(discordClear.errors.secretAction).toContain('cannot be cleared');
		}

		// SMTP route with existing username + secret: clearing username while keeping secret fails.
		const smtpRoute = makeRoute({
			name: 'SMTP Relay',
			channel: 'smtp',
			channel_supported: false,
			config: {
				channel: 'smtp',
				host: 'mail.example',
				port: 587,
				tls_mode: 'starttls',
				from_address: 'alerts@example.test',
				to_addresses: ['ops@example.test'],
				username: 'mailer'
			},
			has_secret: true
		});
		const smtpDraft = draftFromAlertRoute(smtpRoute);
		smtpDraft.smtpUsername = '';
		smtpDraft.secretAction = 'keep';
		expect(buildUpdateAlertRoutePayload(smtpRoute, smtpDraft).status).toBe('invalid');

		// Clearing BOTH username and stored secret succeeds cleanly.
		smtpDraft.secretAction = 'clear';
		expect(buildUpdateAlertRoutePayload(smtpRoute, smtpDraft)).toEqual({
			status: 'ok',
			payload: {
				config: {
					channel: 'smtp',
					host: 'mail.example',
					port: 587,
					tls_mode: 'starttls',
					from_address: 'alerts@example.test',
					to_addresses: ['ops@example.test']
				},
				secret_update: { action: 'clear' }
			}
		});
	});

	it('compares AlertRouteConfig objects structurally and formats test/conflict feedback', () => {
		expect(
			alertRouteConfigEquals(
				{ channel: 'pushover', device: 'phone' },
				{ channel: 'pushover', device: 'phone', sound: undefined }
			)
		).toBe(true);
		expect(
			alertRouteConfigEquals(
				{ channel: 'ntfy', server_url: 'https://ntfy.example', topic: 'a' },
				{ channel: 'ntfy', server_url: 'https://ntfy.example', topic: 'b' }
			)
		).toBe(false);

		expect(
			formatTestRouteResult({
				delivered: true,
				http_status: 200,
				error_code: null,
				error_summary: null
			})
		).toEqual({ tone: 'ok', summary: 'Test notification delivered (HTTP 200).' });

		expect(
			formatTestRouteResult({
				delivered: false,
				http_status: null,
				error_code: 'unsupported_channel',
				error_summary: 'alert channel adapter is not enabled'
			})
		).toEqual({
			tone: 'warn',
			summary: 'alert channel adapter is not enabled (unsupported_channel).'
		});

		expect(
			formatTestRouteResult({
				delivered: false,
				http_status: 502,
				error_code: 'http_server_error',
				error_summary: 'remote server returned an error'
			})
		).toEqual({
			tone: 'critical',
			summary: 'remote server returned an error (http_server_error, HTTP 502).'
		});

		expect(formatTestRouteError(new ConsoleApiError(429, 'rate_limited', 'Too fast', 12))).toEqual({
			tone: 'warn',
			summary: 'Test notifications are rate limited for this tenant. Try again in 12 seconds.'
		});
		expect(formatTestRouteError(new ConsoleApiError(503, 'unavailable', 'Busy'))).toEqual({
			tone: 'warn',
			summary: 'Test-send capacity is temporarily full (503). Wait a moment and try again.'
		});
		expect(deleteRouteConflictMessage('conflict')).toContain('Disable the route instead');
		expect(deleteRouteConflictMessage('not_found')).toBeNull();
	});
});
