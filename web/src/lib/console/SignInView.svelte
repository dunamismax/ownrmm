<script lang="ts">
	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';
	import ThemeSwitch from '#lib/design/ThemeSwitch.svelte';
	import Wordmark from '#lib/design/Wordmark.svelte';
	import { ConsoleApiError, DuplicateSubmissionError } from './api.ts';
	import { consoleStore } from './store.svelte.ts';
	import { describeWebAuthnError, getPasskeyAssertion, isWebAuthnSupported } from './webauthn.ts';

	let email = $state('');
	let password = $state('');
	let totp = $state('');
	let busy = $state(false);
	let passkeyBusy = $state(false);
	let errorMessage = $state<string | null>(null);
	let emailError = $state<string | null>(null);
	let passwordError = $state<string | null>(null);
	let totpError = $state<string | null>(null);
	let webAuthnAvailable = $state(false);

	onMount(() => {
		webAuthnAvailable = isWebAuthnSupported();
	});

	async function submitPasswordSignIn(event: SubmitEvent) {
		event.preventDefault();
		if (busy || passkeyBusy) return;
		errorMessage = null;
		emailError = null;
		passwordError = null;
		totpError = null;

		const trimmedEmail = email.trim();
		const trimmedCode = totp.replace(/\s+/g, '');
		if (trimmedEmail === '') emailError = 'Enter your email address.';
		if (password === '') passwordError = 'Enter your password.';
		if (trimmedCode === '') totpError = 'Enter your six-digit authenticator code.';
		if (emailError || passwordError || totpError) {
			errorMessage = 'Enter your email address, password, and six-digit authenticator code.';
			return;
		}

		busy = true;
		try {
			const session = await consoleStore.api.signIn({
				email: trimmedEmail,
				password,
				totp: trimmedCode
			});
			password = '';
			totp = '';
			consoleStore.applySignedIn(session);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError) return;
			if (error instanceof ConsoleApiError) {
				if (error.status === 429) {
					errorMessage =
						error.retryAfterSeconds !== null
							? `Too many sign-in attempts. Wait ${error.retryAfterSeconds} seconds and try again.`
							: 'Too many sign-in attempts. Wait a moment and try again.';
				} else if (error.status === 401) {
					errorMessage = 'Sign-in failed. Check your email, password, and current six-digit code.';
				} else {
					errorMessage = error.message;
				}
			} else {
				errorMessage = 'Could not reach the OwnRMM server.';
			}
		} finally {
			busy = false;
		}
	}

	async function signInWithPasskey() {
		if (busy || passkeyBusy) return;
		errorMessage = null;
		passkeyBusy = true;
		try {
			const ceremony = await consoleStore.api.beginPasskeySignIn();
			const credential = await getPasskeyAssertion(ceremony.public_key);
			const session = await consoleStore.api.finishPasskeySignIn({
				ceremony_id: ceremony.ceremony_id,
				credential
			});
			consoleStore.applySignedIn(session);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError) return;
			if (error instanceof ConsoleApiError) {
				if (error.status === 404) {
					errorMessage =
						'Passkeys are unavailable on this address because the server origin has no domain name.';
				} else if (error.status === 429) {
					errorMessage =
						error.retryAfterSeconds !== null
							? `Too many sign-in attempts. Wait ${error.retryAfterSeconds} seconds and try again.`
							: 'Too many sign-in attempts. Wait a moment and try again.';
				} else if (error.status === 401) {
					errorMessage = 'Passkey sign-in failed. Verify your passkey and try again.';
				} else {
					errorMessage = error.message;
				}
			} else {
				errorMessage = describeWebAuthnError(error);
			}
		} finally {
			passkeyBusy = false;
		}
	}
</script>

<div class="auth-page">
	<header class="auth-header">
		<div class="brand">
			<Wordmark />
			<span class="subtitle">Operator console</span>
		</div>
		<ThemeSwitch />
	</header>

	<section class="panel auth-card" aria-labelledby="sign-in-heading">
		<h1 id="sign-in-heading">Sign in to OwnRMM</h1>
		<p class="intro text-muted">
			Use a registered passkey, or sign in with your email address, password, and authenticator
			code.
		</p>

		{#if consoleStore.sessionNotice}
			<div class="notice notice-info" role="status">{consoleStore.sessionNotice}</div>
		{/if}

		{#if errorMessage}
			<div id="sign-in-error" class="notice notice-critical" role="alert">{errorMessage}</div>
		{/if}

		<div class="passkey-block">
			<button
				type="button"
				class="button button-primary full-width"
				disabled={busy || passkeyBusy || !webAuthnAvailable}
				onclick={signInWithPasskey}
			>
				{passkeyBusy ? 'Waiting for passkey…' : 'Sign in with passkey'}
			</button>
			{#if !webAuthnAvailable}
				<p class="field-hint">Passkeys are not supported in this browser.</p>
			{/if}
		</div>

		<div class="divider" role="separator">
			<span>Or use password and authenticator</span>
		</div>

		<form class="stack" onsubmit={submitPasswordSignIn} novalidate>
			<div class="field">
				<label for="sign-in-email">Email address</label>
				<input
					id="sign-in-email"
					name="email"
					type="email"
					autocomplete="username"
					required
					disabled={busy || passkeyBusy}
					aria-invalid={emailError ? 'true' : undefined}
					aria-describedby={emailError ? 'sign-in-email-error' : undefined}
					bind:value={email}
				/>
				{#if emailError}
					<p id="sign-in-email-error" class="field-error">{emailError}</p>
				{/if}
			</div>

			<div class="field">
				<label for="sign-in-password">Password</label>
				<input
					id="sign-in-password"
					name="password"
					type="password"
					autocomplete="current-password"
					required
					disabled={busy || passkeyBusy}
					aria-invalid={passwordError ? 'true' : undefined}
					aria-describedby={passwordError ? 'sign-in-password-error' : undefined}
					bind:value={password}
				/>
				{#if passwordError}
					<p id="sign-in-password-error" class="field-error">{passwordError}</p>
				{/if}
			</div>

			<div class="field">
				<label for="sign-in-totp">Authenticator code</label>
				<input
					id="sign-in-totp"
					name="totp"
					type="text"
					inputmode="numeric"
					autocomplete="one-time-code"
					maxlength="12"
					required
					disabled={busy || passkeyBusy}
					aria-invalid={totpError ? 'true' : undefined}
					aria-describedby={totpError
						? 'sign-in-totp-error sign-in-totp-hint'
						: 'sign-in-totp-hint'}
					bind:value={totp}
				/>
				{#if totpError}
					<p id="sign-in-totp-error" class="field-error">{totpError}</p>
				{/if}
				<p class="field-hint" id="sign-in-totp-hint">Six digits from your authenticator app.</p>
			</div>

			<button type="submit" class="button full-width" disabled={busy || passkeyBusy}>
				{busy ? 'Signing in…' : 'Sign in with password'}
			</button>
		</form>

		<footer class="auth-links">
			<a href={resolve('/setup')}>Have a setup token? Set up your account</a>
			<a href={resolve('/style')}>Design kit</a>
		</footer>
	</section>
</div>

<style>
	.auth-page {
		display: grid;
		gap: 1.5rem;
		width: min(100%, 30rem);
		margin-inline: auto;
		padding: 2rem 1.25rem 4rem;
	}

	.auth-header {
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

	.auth-card {
		display: grid;
		gap: 1.125rem;
	}

	h1 {
		font-size: 1.5rem;
		font-weight: 650;
		letter-spacing: -0.02em;
		line-height: 1.25;
	}

	.intro {
		font-size: 0.875rem;
	}

	.passkey-block,
	.stack {
		display: grid;
		gap: 0.875rem;
	}

	.full-width {
		width: 100%;
	}

	.divider {
		display: flex;
		align-items: center;
		gap: 0.75rem;
		color: var(--muted);
		font-size: 0.8125rem;
	}

	.divider::before,
	.divider::after {
		content: '';
		flex: 1;
		border-top: 1px solid var(--line);
	}

	.auth-links {
		display: flex;
		flex-wrap: wrap;
		justify-content: space-between;
		gap: 0.75rem;
		border-top: 1px solid var(--line);
		padding-top: 1rem;
		font-size: 0.875rem;
	}
</style>
