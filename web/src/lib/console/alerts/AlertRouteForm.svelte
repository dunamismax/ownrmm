<script lang="ts">
	import type {
		AlertChannel,
		AlertRouteInfo,
		AlertSeverity,
		CreateAlertRouteRequest,
		SmtpTlsMode,
		UpdateAlertRouteRequest
	} from '#lib/api/types.ts';
	import {
		ALERT_CHANNELS,
		alertChannelMeta,
		buildCreateAlertRoutePayload,
		buildUpdateAlertRoutePayload,
		channelAllowsSecretClear,
		channelRequiresSecret,
		createEmptyAlertRouteDraft,
		draftFromAlertRoute,
		type AlertRouteFieldErrors,
		type AlertRouteFormDraft,
		type AlertRouteSecretAction
	} from '#lib/console/alert-routes.ts';
	import { ALERT_SEVERITIES } from '#lib/console/alerts.ts';

	let {
		mode,
		existing = null,
		submitting = false,
		serverError = null,
		onCreate,
		onUpdate,
		onCancel
	}: {
		mode: 'create' | 'edit';
		existing?: AlertRouteInfo | null;
		submitting?: boolean;
		serverError?: string | null;
		onCreate: (payload: CreateAlertRouteRequest) => Promise<void> | void;
		onUpdate: (routeId: string, payload: UpdateAlertRouteRequest) => Promise<void> | void;
		onCancel: () => void;
	} = $props();

	let draft = $state<AlertRouteFormDraft>(createEmptyAlertRouteDraft('webhook'));
	let fieldErrors = $state<AlertRouteFieldErrors>({});
	let formNotice = $state<string | null>(null);

	// Re-initialize draft whenever mode or target route changes.
	$effect(() => {
		if (mode === 'edit' && existing) {
			draft = draftFromAlertRoute(existing);
		} else {
			draft = createEmptyAlertRouteDraft('webhook');
		}
		fieldErrors = {};
		formNotice = null;
	});

	const channelMeta = $derived(alertChannelMeta(draft.channel));
	const requiresSecret = $derived(channelRequiresSecret(draft.channel));
	const allowsClear = $derived(
		mode === 'edit' &&
			existing !== null &&
			existing.has_secret &&
			channelAllowsSecretClear(draft.channel)
	);
	const showSecretInputs = $derived(mode === 'create' || draft.secretAction === 'replace');

	function clearError(key: keyof AlertRouteFieldErrors) {
		if (key in fieldErrors) {
			const next = { ...fieldErrors };
			delete next[key];
			fieldErrors = next;
		}
		formNotice = null;
	}

	function handleChannelChange(event: Event) {
		const nextChannel = (event.currentTarget as HTMLSelectElement).value as AlertChannel;
		draft.channel = nextChannel;
		fieldErrors = {};
		formNotice = null;
	}

	function handleSeverityChange(event: Event) {
		draft.min_severity = (event.currentTarget as HTMLSelectElement).value as AlertSeverity;
		formNotice = null;
	}

	function handleSmtpTlsModeChange(event: Event) {
		draft.smtpTlsMode = (event.currentTarget as HTMLSelectElement).value as SmtpTlsMode;
		formNotice = null;
	}

	function handleSecretActionChange(action: AlertRouteSecretAction) {
		draft.secretAction = action;
		clearError('secretAction');
		clearError('webhookSigningSecret');
		clearError('discordWebhookUrl');
		clearError('slackWebhookUrl');
		clearError('ntfyAccessToken');
		clearError('pushoverApiToken');
		clearError('pushoverUserKey');
		clearError('smtpPassword');
	}

	async function handleSubmit(event: Event) {
		event.preventDefault();
		if (submitting) return;
		fieldErrors = {};
		formNotice = null;

		if (mode === 'create') {
			const result = buildCreateAlertRoutePayload(draft);
			if (!result.ok) {
				fieldErrors = result.errors;
				formNotice = 'Fix the highlighted fields before creating the route.';
				return;
			}
			await onCreate(result.payload);
		} else if (existing) {
			const result = buildUpdateAlertRoutePayload(existing, draft);
			if (result.status === 'invalid') {
				fieldErrors = result.errors;
				formNotice = 'Fix the highlighted fields before saving changes.';
				return;
			}
			if (result.status === 'no_changes') {
				formNotice = 'No changes to save.';
				return;
			}
			await onUpdate(existing.id, result.payload);
		}
	}
</script>

<section
	class="panel form-panel"
	aria-labelledby="alert-route-form-heading"
	data-alert-route-form={mode}
>
	<div class="section-head">
		<div>
			<h3 id="alert-route-form-heading">
				{mode === 'create' ? 'New notification route' : `Edit route: ${existing?.name ?? ''}`}
			</h3>
			<p class="field-hint">{channelMeta.description}</p>
		</div>
		<button type="button" class="button button-compact" onclick={onCancel} disabled={submitting}>
			Cancel
		</button>
	</div>

	{#if serverError}
		<div class="notice notice-critical" role="alert" data-route-form-error="true">
			{serverError}
		</div>
	{/if}

	{#if formNotice}
		<div
			class={Object.keys(fieldErrors).length > 0 ? 'notice notice-critical' : 'notice notice-info'}
			role={Object.keys(fieldErrors).length > 0 ? 'alert' : 'status'}
			data-route-form-notice="true"
		>
			{formNotice}
		</div>
	{/if}

	<form class="route-form" onsubmit={(e) => void handleSubmit(e)} novalidate>
		<div class="form-grid">
			<div class="field">
				<label for="route-name">Route name</label>
				<input
					id="route-name"
					type="text"
					maxlength="128"
					placeholder="Primary ticketing webhook"
					bind:value={draft.name}
					aria-invalid={fieldErrors.name ? 'true' : undefined}
					aria-describedby={fieldErrors.name
						? 'route-name-error route-name-hint'
						: 'route-name-hint'}
					oninput={() => clearError('name')}
				/>
				{#if fieldErrors.name}
					<p id="route-name-error" class="field-error" role="alert">{fieldErrors.name}</p>
				{/if}
				<p id="route-name-hint" class="field-hint">
					Unique within this tenant (1–128 UTF-8 bytes).
				</p>
			</div>

			{#if mode === 'create'}
				<div class="field">
					<label for="route-channel">Channel</label>
					<select id="route-channel" value={draft.channel} onchange={handleChannelChange}>
						{#each ALERT_CHANNELS as ch (ch.channel)}
							<option value={ch.channel}>{ch.label}</option>
						{/each}
					</select>
					<p class="field-hint">Channel type cannot be changed after creation.</p>
				</div>
			{:else}
				<div class="field">
					<span class="static-label">Channel (fixed)</span>
					<div class="static-value">
						<span class="badge badge-info">{channelMeta.label}</span>
						{#if existing && !existing.channel_supported}
							<span class="badge badge-warn">Adapter pending</span>
						{/if}
					</div>
					<p class="field-hint">Channel type is immutable after creation.</p>
				</div>
			{/if}

			<div class="field">
				<label for="route-min-severity">Minimum severity</label>
				<select id="route-min-severity" value={draft.min_severity} onchange={handleSeverityChange}>
					{#each [...ALERT_SEVERITIES].reverse() as sev (sev.severity)}
						<option value={sev.severity}>{sev.label}</option>
					{/each}
				</select>
				<p class="field-hint">Only incidents at or above this severity deliver to this route.</p>
			</div>
		</div>

		<label class="check">
			<input type="checkbox" bind:checked={draft.enabled} />
			Enabled (deliver matching alert transitions)
		</label>

		<!-- Channel-specific non-secret configuration (`AL-31`) -->
		<fieldset class="sub-fieldset">
			<legend>{channelMeta.label} configuration</legend>

			{#if draft.channel === 'webhook'}
				<div class="field">
					<label for="route-webhook-url">Destination HTTPS URL</label>
					<input
						id="route-webhook-url"
						type="url"
						placeholder="https://tickets.example/hooks/ownrmm"
						bind:value={draft.webhookUrl}
						aria-invalid={fieldErrors.webhookUrl ? 'true' : undefined}
						aria-describedby={fieldErrors.webhookUrl
							? 'route-webhook-url-error route-webhook-url-hint'
							: 'route-webhook-url-hint'}
						oninput={() => clearError('webhookUrl')}
					/>
					{#if fieldErrors.webhookUrl}
						<p id="route-webhook-url-error" class="field-error" role="alert">
							{fieldErrors.webhookUrl}
						</p>
					{/if}
					<p id="route-webhook-url-hint" class="field-hint">
						HTTPS only on allowed ports (443 or 8443). Private, loopback, link-local, and tailnet
						addresses are refused.
					</p>
				</div>
			{:else if draft.channel === 'discord'}
				<div class="field">
					<label for="route-discord-username">Display username (optional)</label>
					<input
						id="route-discord-username"
						type="text"
						maxlength="80"
						placeholder="OwnRMM Alerts"
						bind:value={draft.discordUsername}
						aria-invalid={fieldErrors.discordUsername ? 'true' : undefined}
						aria-describedby={fieldErrors.discordUsername
							? 'route-discord-username-error route-discord-username-hint'
							: 'route-discord-username-hint'}
						oninput={() => clearError('discordUsername')}
					/>
					{#if fieldErrors.discordUsername}
						<p id="route-discord-username-error" class="field-error" role="alert">
							{fieldErrors.discordUsername}
						</p>
					{/if}
					<p id="route-discord-username-hint" class="field-hint">
						Optional trimmed username (up to 80 UTF-8 bytes). The Discord webhook URL itself is a
						bearer credential and is stored encrypted below.
					</p>
				</div>
			{:else if draft.channel === 'slack'}
				<p class="field-hint">
					Slack routes have no separate non-secret settings. Enter the Slack incoming webhook URL in
					the encrypted secret section below.
				</p>
			{:else if draft.channel === 'ntfy'}
				<div class="form-grid">
					<div class="field">
						<label for="route-ntfy-server-url">ntfy server HTTPS URL</label>
						<input
							id="route-ntfy-server-url"
							type="url"
							placeholder="https://ntfy.example"
							bind:value={draft.ntfyServerUrl}
							aria-invalid={fieldErrors.ntfyServerUrl ? 'true' : undefined}
							aria-describedby={fieldErrors.ntfyServerUrl
								? 'route-ntfy-server-url-error route-ntfy-server-url-hint'
								: 'route-ntfy-server-url-hint'}
							oninput={() => clearError('ntfyServerUrl')}
						/>
						{#if fieldErrors.ntfyServerUrl}
							<p id="route-ntfy-server-url-error" class="field-error" role="alert">
								{fieldErrors.ntfyServerUrl}
							</p>
						{/if}
						<p id="route-ntfy-server-url-hint" class="field-hint">
							Base HTTPS URL without query strings; trailing slash is normalized away.
						</p>
					</div>

					<div class="field">
						<label for="route-ntfy-topic">Topic</label>
						<input
							id="route-ntfy-topic"
							type="text"
							maxlength="64"
							placeholder="ownrmm-alerts"
							bind:value={draft.ntfyTopic}
							aria-invalid={fieldErrors.ntfyTopic ? 'true' : undefined}
							aria-describedby={fieldErrors.ntfyTopic
								? 'route-ntfy-topic-error route-ntfy-topic-hint'
								: 'route-ntfy-topic-hint'}
							oninput={() => clearError('ntfyTopic')}
						/>
						{#if fieldErrors.ntfyTopic}
							<p id="route-ntfy-topic-error" class="field-error" role="alert">
								{fieldErrors.ntfyTopic}
							</p>
						{/if}
						<p id="route-ntfy-topic-hint" class="field-hint">
							1–64 ASCII letters, digits, underscores, or hyphens.
						</p>
					</div>
				</div>
			{:else if draft.channel === 'pushover'}
				<div class="form-grid">
					<div class="field">
						<label for="route-pushover-device">Device name (optional)</label>
						<input
							id="route-pushover-device"
							type="text"
							maxlength="25"
							placeholder="oncall-phone"
							bind:value={draft.pushoverDevice}
							aria-invalid={fieldErrors.pushoverDevice ? 'true' : undefined}
							aria-describedby={fieldErrors.pushoverDevice
								? 'route-pushover-device-error route-pushover-device-hint'
								: 'route-pushover-device-hint'}
							oninput={() => clearError('pushoverDevice')}
						/>
						{#if fieldErrors.pushoverDevice}
							<p id="route-pushover-device-error" class="field-error" role="alert">
								{fieldErrors.pushoverDevice}
							</p>
						{/if}
						<p id="route-pushover-device-hint" class="field-hint">
							Optional target device (1–25 ASCII letters, digits, underscores, or hyphens).
						</p>
					</div>

					<div class="field">
						<label for="route-pushover-sound">Sound name (optional)</label>
						<input
							id="route-pushover-sound"
							type="text"
							maxlength="32"
							placeholder="pushover"
							bind:value={draft.pushoverSound}
							aria-invalid={fieldErrors.pushoverSound ? 'true' : undefined}
							aria-describedby={fieldErrors.pushoverSound
								? 'route-pushover-sound-error route-pushover-sound-hint'
								: 'route-pushover-sound-hint'}
							oninput={() => clearError('pushoverSound')}
						/>
						{#if fieldErrors.pushoverSound}
							<p id="route-pushover-sound-error" class="field-error" role="alert">
								{fieldErrors.pushoverSound}
							</p>
						{/if}
						<p id="route-pushover-sound-hint" class="field-hint">
							Optional lowercase Pushover sound name (1–32 chars).
						</p>
					</div>
				</div>
			{:else if draft.channel === 'smtp'}
				<div class="form-grid">
					<div class="field">
						<label for="route-smtp-host">SMTP server host</label>
						<input
							id="route-smtp-host"
							type="text"
							maxlength="253"
							placeholder="mail.example"
							bind:value={draft.smtpHost}
							aria-invalid={fieldErrors.smtpHost ? 'true' : undefined}
							aria-describedby={fieldErrors.smtpHost
								? 'route-smtp-host-error route-smtp-host-hint'
								: 'route-smtp-host-hint'}
							oninput={() => clearError('smtpHost')}
						/>
						{#if fieldErrors.smtpHost}
							<p id="route-smtp-host-error" class="field-error" role="alert">
								{fieldErrors.smtpHost}
							</p>
						{/if}
						<p id="route-smtp-host-hint" class="field-hint">
							Multi-label DNS hostname or public IP address (private/loopback hosts refused).
						</p>
					</div>

					<div class="field">
						<label for="route-smtp-tls-mode">TLS mode &amp; port</label>
						<select
							id="route-smtp-tls-mode"
							value={draft.smtpTlsMode}
							onchange={handleSmtpTlsModeChange}
						>
							<option value="starttls">587 — STARTTLS</option>
							<option value="implicit_tls">465 — Implicit TLS (SMTPS)</option>
						</select>
						<p class="field-hint">Plaintext port 25 is refused; verified TLS is required.</p>
					</div>

					<div class="field">
						<label for="route-smtp-from">From address</label>
						<input
							id="route-smtp-from"
							type="email"
							maxlength="254"
							placeholder="alerts@example.test"
							bind:value={draft.smtpFromAddress}
							aria-invalid={fieldErrors.smtpFromAddress ? 'true' : undefined}
							aria-describedby={fieldErrors.smtpFromAddress ? 'route-smtp-from-error' : undefined}
							oninput={() => clearError('smtpFromAddress')}
						/>
						{#if fieldErrors.smtpFromAddress}
							<p id="route-smtp-from-error" class="field-error" role="alert">
								{fieldErrors.smtpFromAddress}
							</p>
						{/if}
					</div>

					<div class="field">
						<label for="route-smtp-username">SMTP AUTH username (optional)</label>
						<input
							id="route-smtp-username"
							type="text"
							maxlength="256"
							placeholder="mailer@example.test"
							bind:value={draft.smtpUsername}
							aria-invalid={fieldErrors.smtpUsername ? 'true' : undefined}
							aria-describedby={fieldErrors.smtpUsername
								? 'route-smtp-username-error route-smtp-username-hint'
								: 'route-smtp-username-hint'}
							oninput={() => clearError('smtpUsername')}
						/>
						{#if fieldErrors.smtpUsername}
							<p id="route-smtp-username-error" class="field-error" role="alert">
								{fieldErrors.smtpUsername}
							</p>
						{/if}
						<p id="route-smtp-username-hint" class="field-hint">
							Must be paired with an SMTP password below; leave both blank for unauthenticated
							submission.
						</p>
					</div>
				</div>

				<div class="field">
					<label for="route-smtp-to">Recipient addresses</label>
					<textarea
						id="route-smtp-to"
						rows="3"
						placeholder="ops@example.test&#10;oncall@example.test"
						bind:value={draft.smtpToAddresses}
						aria-invalid={fieldErrors.smtpToAddresses ? 'true' : undefined}
						aria-describedby={fieldErrors.smtpToAddresses
							? 'route-smtp-to-error route-smtp-to-hint'
							: 'route-smtp-to-hint'}
						oninput={() => clearError('smtpToAddresses')}></textarea>
					{#if fieldErrors.smtpToAddresses}
						<p id="route-smtp-to-error" class="field-error" role="alert">
							{fieldErrors.smtpToAddresses}
						</p>
					{/if}
					<p id="route-smtp-to-hint" class="field-hint">
						1 to 20 distinct email addresses, separated by commas or newlines.
					</p>
				</div>
			{/if}
		</fieldset>

		<!-- Write-only encrypted secret section (`AL-31`, `AL-32`, `TM-34`) -->
		<fieldset class="sub-fieldset">
			<legend>Encrypted secret (write-only)</legend>

			{#if mode === 'edit' && existing}
				<div class="secret-status-row">
					{#if existing.has_secret}
						<span class="badge badge-info">Encrypted secret currently stored</span>
					{:else}
						<span class="badge">No secret stored</span>
					{/if}
					<span class="field-hint">Saved secrets are never shown again.</span>
				</div>

				<div class="radio-row" role="radiogroup" aria-label="Secret update action">
					<label class="check">
						<input
							type="radio"
							name="route-secret-action"
							value="keep"
							checked={draft.secretAction === 'keep'}
							onchange={() => handleSecretActionChange('keep')}
						/>
						Keep current secret
					</label>
					<label class="check">
						<input
							type="radio"
							name="route-secret-action"
							value="replace"
							checked={draft.secretAction === 'replace'}
							onchange={() => handleSecretActionChange('replace')}
						/>
						{existing.has_secret ? 'Replace secret' : 'Set secret'}
					</label>
					{#if allowsClear}
						<label class="check">
							<input
								type="radio"
								name="route-secret-action"
								value="clear"
								checked={draft.secretAction === 'clear'}
								onchange={() => handleSecretActionChange('clear')}
							/>
							Clear stored secret
						</label>
					{/if}
				</div>

				{#if fieldErrors.secretAction}
					<p class="field-error" role="alert" data-secret-action-error="true">
						{fieldErrors.secretAction}
					</p>
				{/if}
			{/if}

			{#if showSecretInputs}
				{#if draft.channel === 'webhook'}
					<div class="field">
						<label for="route-webhook-secret">
							Signing secret {mode === 'create' ? '(optional)' : '(replacement)'}
						</label>
						<input
							id="route-webhook-secret"
							type="password"
							autocomplete="new-password"
							spellcheck="false"
							placeholder="Leave blank for unsigned webhook"
							bind:value={draft.webhookSigningSecret}
							aria-invalid={fieldErrors.webhookSigningSecret ? 'true' : undefined}
							aria-describedby={fieldErrors.webhookSigningSecret
								? 'route-webhook-secret-error route-webhook-secret-hint'
								: 'route-webhook-secret-hint'}
							oninput={() => clearError('webhookSigningSecret')}
						/>
						{#if fieldErrors.webhookSigningSecret}
							<p id="route-webhook-secret-error" class="field-error" role="alert">
								{fieldErrors.webhookSigningSecret}
							</p>
						{/if}
						<p id="route-webhook-secret-hint" class="field-hint">
							When set, deliveries include <code>X-OwnRMM-Signature-256</code> (HMAC-SHA256).
						</p>
					</div>
				{:else if draft.channel === 'discord'}
					<div class="field">
						<label for="route-discord-secret">Discord webhook URL (required)</label>
						<input
							id="route-discord-secret"
							type="password"
							autocomplete="new-password"
							spellcheck="false"
							placeholder="Paste Discord webhook HTTPS URL"
							bind:value={draft.discordWebhookUrl}
							aria-invalid={fieldErrors.discordWebhookUrl ? 'true' : undefined}
							aria-describedby={fieldErrors.discordWebhookUrl
								? 'route-discord-secret-error route-discord-secret-hint'
								: 'route-discord-secret-hint'}
							oninput={() => clearError('discordWebhookUrl')}
						/>
						{#if fieldErrors.discordWebhookUrl}
							<p id="route-discord-secret-error" class="field-error" role="alert">
								{fieldErrors.discordWebhookUrl}
							</p>
						{/if}
						<p id="route-discord-secret-hint" class="field-hint">
							Must be on <code>discord.com</code> or <code>discordapp.com</code> under
							<code>/api/webhooks/&lt;id&gt;/&lt;token&gt;</code>. Stored encrypted and never shown
							again.
						</p>
					</div>
				{:else if draft.channel === 'slack'}
					<div class="field">
						<label for="route-slack-secret">Slack incoming webhook URL (required)</label>
						<input
							id="route-slack-secret"
							type="password"
							autocomplete="new-password"
							spellcheck="false"
							placeholder="Paste Slack incoming webhook HTTPS URL"
							bind:value={draft.slackWebhookUrl}
							aria-invalid={fieldErrors.slackWebhookUrl ? 'true' : undefined}
							aria-describedby={fieldErrors.slackWebhookUrl
								? 'route-slack-secret-error route-slack-secret-hint'
								: 'route-slack-secret-hint'}
							oninput={() => clearError('slackWebhookUrl')}
						/>
						{#if fieldErrors.slackWebhookUrl}
							<p id="route-slack-secret-error" class="field-error" role="alert">
								{fieldErrors.slackWebhookUrl}
							</p>
						{/if}
						<p id="route-slack-secret-hint" class="field-hint">
							Must be on <code>hooks.slack.com</code> or <code>hooks.slack-gov.com</code> under
							<code>/services/&lt;s1&gt;/&lt;s2&gt;/&lt;s3&gt;</code>. Stored encrypted and never
							shown again.
						</p>
					</div>
				{:else if draft.channel === 'ntfy'}
					<div class="field">
						<label for="route-ntfy-secret">
							Bearer access token {mode === 'create' ? '(optional)' : '(replacement)'}
						</label>
						<input
							id="route-ntfy-secret"
							type="password"
							autocomplete="new-password"
							spellcheck="false"
							placeholder="Optional ntfy Bearer token"
							bind:value={draft.ntfyAccessToken}
							aria-invalid={fieldErrors.ntfyAccessToken ? 'true' : undefined}
							aria-describedby={fieldErrors.ntfyAccessToken
								? 'route-ntfy-secret-error route-ntfy-secret-hint'
								: 'route-ntfy-secret-hint'}
							oninput={() => clearError('ntfyAccessToken')}
						/>
						{#if fieldErrors.ntfyAccessToken}
							<p id="route-ntfy-secret-error" class="field-error" role="alert">
								{fieldErrors.ntfyAccessToken}
							</p>
						{/if}
						<p id="route-ntfy-secret-hint" class="field-hint">
							1–512 visible ASCII characters with no whitespace. Stored encrypted.
						</p>
					</div>
				{:else if draft.channel === 'pushover'}
					<div class="form-grid">
						<div class="field">
							<label for="route-pushover-api-token">Application API token (required)</label>
							<input
								id="route-pushover-api-token"
								type="password"
								autocomplete="new-password"
								spellcheck="false"
								bind:value={draft.pushoverApiToken}
								aria-invalid={fieldErrors.pushoverApiToken ? 'true' : undefined}
								aria-describedby={fieldErrors.pushoverApiToken
									? 'route-pushover-api-token-error'
									: undefined}
								oninput={() => clearError('pushoverApiToken')}
							/>
							{#if fieldErrors.pushoverApiToken}
								<p id="route-pushover-api-token-error" class="field-error" role="alert">
									{fieldErrors.pushoverApiToken}
								</p>
							{/if}
						</div>

						<div class="field">
							<label for="route-pushover-user-key">User or group key (required)</label>
							<input
								id="route-pushover-user-key"
								type="password"
								autocomplete="new-password"
								spellcheck="false"
								bind:value={draft.pushoverUserKey}
								aria-invalid={fieldErrors.pushoverUserKey ? 'true' : undefined}
								aria-describedby={fieldErrors.pushoverUserKey
									? 'route-pushover-user-key-error'
									: undefined}
								oninput={() => clearError('pushoverUserKey')}
							/>
							{#if fieldErrors.pushoverUserKey}
								<p id="route-pushover-user-key-error" class="field-error" role="alert">
									{fieldErrors.pushoverUserKey}
								</p>
							{/if}
						</div>
					</div>
				{:else if draft.channel === 'smtp'}
					<div class="field">
						<label for="route-smtp-password">SMTP password (paired with username)</label>
						<input
							id="route-smtp-password"
							type="password"
							autocomplete="new-password"
							spellcheck="false"
							placeholder="Required when SMTP username is set"
							bind:value={draft.smtpPassword}
							aria-invalid={fieldErrors.smtpPassword ? 'true' : undefined}
							aria-describedby={fieldErrors.smtpPassword
								? 'route-smtp-password-error route-smtp-password-hint'
								: 'route-smtp-password-hint'}
							oninput={() => clearError('smtpPassword')}
						/>
						{#if fieldErrors.smtpPassword}
							<p id="route-smtp-password-error" class="field-error" role="alert">
								{fieldErrors.smtpPassword}
							</p>
						{/if}
						<p id="route-smtp-password-hint" class="field-hint">
							Required iff an SMTP username is configured. Stored encrypted and never shown again.
						</p>
					</div>
				{/if}
			{:else if mode === 'edit' && requiresSecret}
				<p class="field-hint">
					The stored {channelMeta.label} credential will be kept unchanged. Choose "Replace secret" to
					rotate it.
				</p>
			{/if}
		</fieldset>

		<div class="form-actions">
			<button
				type="submit"
				class="button button-primary"
				disabled={submitting}
				data-submit-alert-route="true"
			>
				{#if submitting}
					{mode === 'create' ? 'Creating route…' : 'Saving changes…'}
				{:else}
					{mode === 'create' ? 'Create route' : 'Save changes'}
				{/if}
			</button>
			<button type="button" class="button" onclick={onCancel} disabled={submitting}>Cancel</button>
		</div>
	</form>
</section>

<style>
	.form-panel {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1rem;
		border-color: var(--line-strong);
	}

	.section-head {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-start;
		justify-content: space-between;
		gap: 0.75rem;
		min-width: 0;
	}

	.section-head h3 {
		margin: 0 0 0.2rem;
		font-size: 1.0625rem;
		overflow-wrap: anywhere;
	}

	.route-form {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1rem;
		min-width: 0;
	}

	.form-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 15rem), 1fr));
		gap: 0.875rem;
		min-width: 0;
	}

	.static-label {
		font-size: 0.875rem;
		font-weight: 600;
	}

	.static-value {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.4rem;
		min-height: 2.5rem;
	}

	.sub-fieldset {
		margin: 0;
		padding: 0.875rem 1rem;
		border: 1px solid var(--line);
		border-radius: var(--radius-control);
		background-color: var(--surface);
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.75rem;
		min-width: 0;
	}

	.sub-fieldset legend {
		padding: 0 0.375rem;
		font-size: 0.875rem;
		font-weight: 600;
		color: var(--ink);
	}

	.secret-status-row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.5rem;
	}

	.radio-row {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem 1.25rem;
	}

	.form-actions {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
	}

	.button-compact {
		min-height: 2.25rem;
		padding: 0.2rem 0.7rem;
		font-size: 0.8125rem;
	}
</style>
