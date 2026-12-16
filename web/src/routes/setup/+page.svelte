<script lang="ts">
	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';
	import type { PasskeyAssertionCeremony, PendingTotp } from '#lib/api/types.ts';
	import { ConsoleApiError, DuplicateSubmissionError } from '#lib/console/api.ts';
	import { buildOtpAuthUri, formatBase32Secret } from '#lib/console/otpauth.ts';
	import { consoleStore } from '#lib/console/store.svelte.ts';
	import {
		createPasskeyCredential,
		describeWebAuthnError,
		getPasskeyAssertion,
		isWebAuthnSupported
	} from '#lib/console/webauthn.ts';
	import ThemeSwitch from '#lib/design/ThemeSwitch.svelte';
	import Wordmark from '#lib/design/Wordmark.svelte';

	// OA-25: setup tokens are NEVER read from the page's URL query or hash.
	let ready = $state(false);
	let webAuthnAvailable = $state(false);
	let setupToken = $state('');
	let showToken = $state(false);
	let method = $state<'passkey' | 'password'>('password');

	// Password + TOTP setup state (OA-31).
	let newPassword = $state('');
	let confirmPassword = $state('');
	let pendingTotp = $state<PendingTotp | null>(null);
	let totpCode = $state('');
	let copiedSecret = $state(false);
	let copiedUri = $state(false);

	// Passkey setup state (OA-30, OA-68: two gestures).
	let passkeyLabel = $state('Primary passkey');
	let pendingPasskeyConfirm = $state<PasskeyAssertionCeremony | null>(null);

	let busy = $state(false);
	let errorMessage = $state<string | null>(null);
	let completedMethod = $state<'passkey' | 'password' | null>(null);

	const utf8Bytes = (text: string): number => new TextEncoder().encode(text).length;

	// Built strictly in memory; never stored, logged, or placed in an href (OA-31).
	const otpAuthUri = $derived(
		pendingTotp ? buildOtpAuthUri('OwnRMM Operator', pendingTotp.totp_secret) : ''
	);

	onMount(() => {
		ready = true;
		webAuthnAvailable = isWebAuthnSupported();
	});

	function resetPendingFlows() {
		pendingTotp = null;
		pendingPasskeyConfirm = null;
		totpCode = '';
		errorMessage = null;
		copiedSecret = false;
		copiedUri = false;
	}

	function mapSetupError(error: unknown): string {
		if (error instanceof ConsoleApiError) {
			if (error.code === 'setup_refused' || error.status === 401) {
				return 'This setup token is invalid, expired, or already used.';
			}
			if (error.status === 429) {
				return error.retryAfterSeconds !== null
					? `Too many setup attempts. Wait ${error.retryAfterSeconds} seconds and try again.`
					: 'Too many setup attempts. Wait a moment and try again.';
			}
			if (error.status === 404) {
				return 'Passkey setup is unavailable on this address because the server origin has no domain name.';
			}
			if (error.code === 'passkey_refused') {
				return 'The passkey response was rejected. Begin passkey setup again.';
			}
			return error.message;
		}
		return describeWebAuthnError(error);
	}

	async function beginPasswordSetup(event: SubmitEvent) {
		event.preventDefault();
		if (busy) return;
		errorMessage = null;

		const token = setupToken.trim();
		if (token === '') {
			errorMessage = 'Paste or type the setup token you were given.';
			return;
		}
		const passwordBytes = utf8Bytes(newPassword);
		if (passwordBytes < 12 || passwordBytes > 128) {
			errorMessage = 'Choose a password between 12 and 128 bytes.';
			return;
		}
		if (newPassword !== confirmPassword) {
			errorMessage = 'The two password fields do not match.';
			return;
		}

		busy = true;
		try {
			const pending = await consoleStore.api.setupPassword({
				setup_token: token,
				new_password: newPassword
			});
			newPassword = '';
			confirmPassword = '';
			pendingTotp = pending;
			totpCode = '';
		} catch (error) {
			if (error instanceof DuplicateSubmissionError) return;
			errorMessage = mapSetupError(error);
		} finally {
			busy = false;
		}
	}

	async function confirmPasswordSetup(event: SubmitEvent) {
		event.preventDefault();
		if (busy || !pendingTotp) return;
		errorMessage = null;

		const token = setupToken.trim();
		const code = totpCode.replace(/\s+/g, '');
		if (code === '') {
			errorMessage = 'Enter the six-digit code shown by your authenticator app.';
			return;
		}

		busy = true;
		try {
			await consoleStore.api.confirmSetupPassword({
				setup_token: token,
				ceremony_id: pendingTotp.ceremony_id,
				totp: code
			});
			pendingTotp = null;
			setupToken = '';
			totpCode = '';
			completedMethod = 'password';
			consoleStore.setNotice('Account setup complete. Sign in with your new credentials.');
		} catch (error) {
			if (error instanceof DuplicateSubmissionError) return;
			if (error instanceof ConsoleApiError && error.code === 'step_up_failed') {
				// OA-31: a wrong code consumes the ceremony; the operator begins again with a new seed.
				pendingTotp = null;
				totpCode = '';
				errorMessage =
					'That authenticator code did not match. The pending seed was cancelled; enter your password again to generate a new seed.';
			} else {
				errorMessage = mapSetupError(error);
			}
		} finally {
			busy = false;
		}
	}

	async function beginPasskeySetup(event: SubmitEvent) {
		event.preventDefault();
		if (busy) return;
		errorMessage = null;

		const token = setupToken.trim();
		const label = passkeyLabel.trim();
		if (token === '') {
			errorMessage = 'Paste or type the setup token you were given.';
			return;
		}
		const labelBytes = utf8Bytes(label);
		if (labelBytes < 1 || labelBytes > 64) {
			errorMessage = 'Enter a passkey label between 1 and 64 bytes.';
			return;
		}

		busy = true;
		try {
			const registration = await consoleStore.api.beginSetupPasskey({ setup_token: token });
			const credential = await createPasskeyCredential(registration.public_key);
			const confirmCeremony = await consoleStore.api.registerSetupPasskey({
				setup_token: token,
				ceremony_id: registration.ceremony_id,
				label,
				credential
			});
			pendingPasskeyConfirm = confirmCeremony;
		} catch (error) {
			if (error instanceof DuplicateSubmissionError) return;
			errorMessage = mapSetupError(error);
		} finally {
			busy = false;
		}
	}

	async function confirmPasskeySetup() {
		if (busy || !pendingPasskeyConfirm) return;
		errorMessage = null;
		const token = setupToken.trim();
		busy = true;
		try {
			const assertion = await getPasskeyAssertion(pendingPasskeyConfirm.public_key);
			await consoleStore.api.confirmSetupPasskey({
				setup_token: token,
				ceremony_id: pendingPasskeyConfirm.ceremony_id,
				credential: assertion
			});
			pendingPasskeyConfirm = null;
			setupToken = '';
			completedMethod = 'passkey';
			consoleStore.setNotice('Passkey setup complete. Sign in with your new passkey.');
		} catch (error) {
			if (error instanceof DuplicateSubmissionError) return;
			// Only clear pending confirmation if the server answered (ceremony consumed); keep it on
			// client-side WebAuthn cancel/timeout so the operator can retry Gesture 2 cleanly.
			if (error instanceof ConsoleApiError) {
				pendingPasskeyConfirm = null;
			}
			errorMessage = mapSetupError(error);
		} finally {
			busy = false;
		}
	}

	async function copyText(text: string, which: 'secret' | 'uri') {
		try {
			await navigator.clipboard.writeText(text);
			if (which === 'secret') copiedSecret = true;
			else copiedUri = true;
		} catch {
			// Clipboard may be unavailable; the text remains selectable in the secret box.
		}
	}
</script>

<svelte:head>
	<title>Account setup · OwnRMM</title>
</svelte:head>

<main class="setup-page" data-ready={ready}>
	<header class="setup-header">
		<div class="brand">
			<a href={resolve('/')} aria-label="OwnRMM sign in">
				<Wordmark />
			</a>
			<span class="subtitle">Operator setup</span>
		</div>
		<ThemeSwitch />
	</header>

	<section class="panel card" aria-labelledby="setup-heading">
		<h1 id="setup-heading">Set up your OwnRMM account</h1>

		{#if completedMethod}
			<div class="notice notice-ok" role="status">
				{#if completedMethod === 'passkey'}
					Your passkey is confirmed and your setup token has been spent.
				{:else}
					Your password and authenticator app are confirmed and your setup token has been spent.
				{/if}
			</div>
			<p class="text-muted">
				Setting up does not sign you in automatically. Continue to the sign-in page to start a
				session.
			</p>
			<div class="row">
				<a href={resolve('/')} class="button button-primary">Continue to sign in</a>
			</div>
		{:else}
			<p class="text-muted">
				Enter the one-time setup token from your administrator. Setup tokens are never read from the
				page address.
			</p>

			{#if errorMessage}
				<div id="setup-error" class="notice notice-critical" role="alert">{errorMessage}</div>
			{/if}

			<div class="field">
				<label for="setup-token">Setup token</label>
				<input
					id="setup-token"
					name="setup_token"
					type={showToken ? 'text' : 'password'}
					autocomplete="off"
					spellcheck="false"
					disabled={busy || pendingTotp !== null || pendingPasskeyConfirm !== null}
					aria-invalid={errorMessage && setupToken.trim() === '' ? 'true' : undefined}
					aria-describedby={errorMessage && setupToken.trim() === ''
						? 'setup-error setup-token-hint'
						: 'setup-token-hint'}
					bind:value={setupToken}
				/>
				<p class="field-hint" id="setup-token-hint">
					43-character token issued once by a super administrator.
				</p>
			</div>

			<label class="check">
				<input type="checkbox" bind:checked={showToken} />
				Show setup token
			</label>

			{#if pendingTotp === null && pendingPasskeyConfirm === null}
				<fieldset class="method-switch">
					<legend>Choose a sign-in method</legend>
					<div class="method-options">
						<label class="check">
							<input
								type="radio"
								name="setup-method"
								value="passkey"
								checked={method === 'passkey'}
								onchange={() => {
									method = 'passkey';
									errorMessage = null;
								}}
							/>
							Passkey (recommended)
						</label>
						<label class="check">
							<input
								type="radio"
								name="setup-method"
								value="password"
								checked={method === 'password'}
								onchange={() => {
									method = 'password';
									errorMessage = null;
								}}
							/>
							Password and authenticator app (TOTP)
						</label>
					</div>
				</fieldset>
			{/if}

			{#if method === 'passkey'}
				{#if pendingPasskeyConfirm}
					<div class="notice notice-info" role="status">
						Passkey registered. Complete the second verification gesture to confirm possession of
						the key and finish setup.
					</div>
					<div class="row">
						<button
							type="button"
							class="button button-primary"
							disabled={busy}
							onclick={confirmPasskeySetup}
						>
							{busy ? 'Confirming passkey…' : 'Confirm passkey'}
						</button>
						<button type="button" class="button" disabled={busy} onclick={resetPendingFlows}>
							Start over
						</button>
					</div>
				{:else}
					<form class="stack" onsubmit={beginPasskeySetup} novalidate>
						<div class="field">
							<label for="setup-passkey-label">Passkey label</label>
							<input
								id="setup-passkey-label"
								type="text"
								maxlength="64"
								disabled={busy || !webAuthnAvailable}
								aria-describedby="setup-passkey-hint"
								bind:value={passkeyLabel}
							/>
							<p class="field-hint" id="setup-passkey-hint">
								A name to help you recognize this authenticator (1 to 64 characters).
							</p>
						</div>
						<button
							type="submit"
							class="button button-primary"
							disabled={busy || !webAuthnAvailable}
						>
							{busy ? 'Waiting for authenticator…' : 'Register passkey'}
						</button>
						{#if !webAuthnAvailable}
							<p class="field-hint">This browser does not support WebAuthn passkeys.</p>
						{/if}
					</form>
				{/if}
			{:else if pendingTotp}
				<div class="stack">
					<div class="notice notice-info" role="status">
						Add this authenticator seed to your authenticator app now. It is shown once and is not
						active until you confirm a six-digit code below.
					</div>

					<div class="secret-box">
						<span class="field-hint">Authenticator secret (base32, shown once)</span>
						<code class="secret-value" data-testid="setup-totp-secret">
							{formatBase32Secret(pendingTotp.totp_secret)}
						</code>
						<div class="row">
							<button
								type="button"
								class="button"
								onclick={() => copyText(pendingTotp?.totp_secret ?? '', 'secret')}
							>
								{copiedSecret ? 'Copied secret' : 'Copy secret'}
							</button>
						</div>
					</div>

					<div class="secret-box">
						<span class="field-hint">Authenticator URI (built in memory; never stored)</span>
						<code class="secret-value" data-testid="setup-otpauth-uri">{otpAuthUri}</code>
						<div class="row">
							<button type="button" class="button" onclick={() => copyText(otpAuthUri, 'uri')}>
								{copiedUri ? 'Copied URI' : 'Copy otpauth URI'}
							</button>
						</div>
					</div>

					<form class="stack" onsubmit={confirmPasswordSetup} novalidate>
						<div class="field">
							<label for="setup-totp-code">Six-digit confirmation code</label>
							<input
								id="setup-totp-code"
								type="text"
								inputmode="numeric"
								autocomplete="one-time-code"
								maxlength="12"
								disabled={busy}
								aria-invalid={errorMessage ? 'true' : undefined}
								aria-describedby={errorMessage ? 'setup-error' : undefined}
								bind:value={totpCode}
							/>
						</div>
						<div class="row">
							<button type="submit" class="button button-primary" disabled={busy}>
								{busy ? 'Confirming…' : 'Confirm and finish setup'}
							</button>
							<button type="button" class="button" disabled={busy} onclick={resetPendingFlows}>
								Cancel
							</button>
						</div>
					</form>
				</div>
			{:else}
				<form class="stack" onsubmit={beginPasswordSetup} novalidate>
					<div class="field">
						<label for="setup-new-password">New password</label>
						<input
							id="setup-new-password"
							type="password"
							autocomplete="new-password"
							disabled={busy}
							aria-describedby="setup-password-hint"
							bind:value={newPassword}
						/>
						<p class="field-hint" id="setup-password-hint">12 to 128 characters.</p>
					</div>
					<div class="field">
						<label for="setup-confirm-password">Confirm password</label>
						<input
							id="setup-confirm-password"
							type="password"
							autocomplete="new-password"
							disabled={busy}
							bind:value={confirmPassword}
						/>
					</div>
					<button type="submit" class="button button-primary" disabled={busy}>
						{busy ? 'Creating authenticator seed…' : 'Continue to authenticator setup'}
					</button>
				</form>
			{/if}

			<footer class="setup-footer">
				<a href={resolve('/')}>Back to sign in</a>
			</footer>
		{/if}
	</section>
</main>

<style>
	.setup-page {
		display: grid;
		gap: 1.5rem;
		width: min(100%, 34rem);
		margin-inline: auto;
		padding: 2rem 1.25rem 4rem;
	}

	.setup-header {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: 1rem;
	}

	.brand {
		display: grid;
		gap: 0.25rem;
	}

	.brand :global(img) {
		width: 11rem;
		height: auto;
	}

	.subtitle {
		color: var(--muted);
		font-size: 0.875rem;
		font-weight: 600;
	}

	.card,
	.stack {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		min-width: 0;
		gap: 1rem;
	}

	h1 {
		font-size: 1.5rem;
		font-weight: 650;
		letter-spacing: -0.02em;
		line-height: 1.25;
	}

	.method-switch {
		border: 1px solid var(--line);
		border-radius: var(--radius-control);
		padding: 0.75rem 1rem;
	}

	.method-options {
		display: grid;
		gap: 0.25rem;
	}

	.method-switch legend {
		padding: 0 0.375rem;
		font-size: 0.875rem;
		font-weight: 600;
	}

	.row {
		display: flex;
		flex-wrap: wrap;
		gap: 0.75rem;
	}

	.setup-footer {
		border-top: 1px solid var(--line);
		padding-top: 1rem;
		font-size: 0.875rem;
	}
</style>
