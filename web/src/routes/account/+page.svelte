<script lang="ts">
	import { onMount } from 'svelte';
	import type { PasskeyAssertionCeremony, PendingTotp } from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import ConsoleShell from '#lib/console/ConsoleShell.svelte';
	import { buildOtpAuthUri, formatBase32Secret } from '#lib/console/otpauth.ts';
	import { canAddPasskey, canManageTotp, canRemovePasskey } from '#lib/console/permissions.ts';
	import SignInView from '#lib/console/SignInView.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';
	import {
		createPasskeyCredential,
		describeWebAuthnError,
		getPasskeyAssertion,
		isWebAuthnSupported
	} from '#lib/console/webauthn.ts';

	let ready = $state(false);
	let webAuthnAvailable = $state(false);
	let loadingFactors = $state(false);
	let loadError = $state<string | null>(null);

	// Passkey addition (OA-37, OA-68: two gestures).
	let passkeyLabel = $state('');
	let passkeyBusy = $state(false);
	let pendingPasskeyConfirm = $state<PasskeyAssertionCeremony | null>(null);
	let passkeyError = $state<string | null>(null);
	let passkeyNotice = $state<string | null>(null);
	let removingPasskeyId = $state<string | null>(null);

	// TOTP rotation (OA-39).
	let pendingTotp = $state<PendingTotp | null>(null);
	let totpCode = $state('');
	let totpBusy = $state(false);
	let totpError = $state<string | null>(null);
	let totpNotice = $state<string | null>(null);
	let copiedSecret = $state(false);
	let copiedUri = $state(false);

	// Change password.
	let newPassword = $state('');
	let confirmPassword = $state('');
	let passwordBusy = $state(false);
	let passwordError = $state<string | null>(null);
	let passwordNotice = $state<string | null>(null);

	const utf8Bytes = (text: string): number => new TextEncoder().encode(text).length;

	const session = $derived(consoleStore.session);
	const factors = $derived(consoleStore.factors);
	const allowRemovePasskey = $derived(canRemovePasskey(factors));
	const allowAddPasskey = $derived(canAddPasskey(factors));
	const allowManageTotp = $derived(canManageTotp(factors));
	const otpAuthUri = $derived(
		pendingTotp && session ? buildOtpAuthUri(session.operator.email, pendingTotp.totp_secret) : ''
	);

	onMount(() => {
		ready = true;
		webAuthnAvailable = isWebAuthnSupported();
		void consoleStore.ensureLoaded({ forceCheck: true });
	});

	$effect(() => {
		if (consoleStore.status === 'signed_in') {
			void refreshFactors();
		} else {
			// Clear all pending secrets, passwords, codes and status messages when signed out.
			loadError = null;
			passkeyLabel = '';
			pendingPasskeyConfirm = null;
			passkeyError = null;
			passkeyNotice = null;
			removingPasskeyId = null;
			pendingTotp = null;
			totpCode = '';
			totpError = null;
			totpNotice = null;
			copiedSecret = false;
			copiedUri = false;
			newPassword = '';
			confirmPassword = '';
			passwordError = null;
			passwordNotice = null;
		}
	});

	async function refreshFactors() {
		loadingFactors = true;
		loadError = null;
		try {
			await consoleStore.loadFactors();
		} catch (error) {
			if (error instanceof ConsoleApiError && error.status === 401) return;
			loadError =
				error instanceof ConsoleApiError ? error.message : 'Could not load your sign-in factors.';
		} finally {
			loadingFactors = false;
		}
	}

	async function handleAddPasskey(event: SubmitEvent) {
		event.preventDefault();
		if (passkeyBusy) return;
		passkeyError = null;
		passkeyNotice = null;

		const label = passkeyLabel.trim();
		const labelBytes = utf8Bytes(label);
		if (labelBytes < 1 || labelBytes > 64) {
			passkeyError = 'Enter a passkey label between 1 and 64 bytes.';
			return;
		}

		passkeyBusy = true;
		try {
			const registration = await consoleStore.api.beginAddPasskey();
			const credential = await createPasskeyCredential(registration.public_key);
			const confirmCeremony = await consoleStore.api.registerAddPasskey({
				ceremony_id: registration.ceremony_id,
				label,
				credential
			});
			pendingPasskeyConfirm = confirmCeremony;
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError) {
				if (error.status === 401) return;
				if (error.status === 404) {
					passkeyError =
						'Passkeys are unavailable on this address because the server origin has no domain name.';
				} else if (error.status === 409) {
					passkeyError = 'You already have the maximum of 10 passkeys registered.';
				} else if (error.code === 'passkey_refused') {
					passkeyError = 'The passkey registration was rejected. Try again.';
				} else {
					passkeyError = error.message;
				}
			} else {
				passkeyError = describeWebAuthnError(error);
			}
		} finally {
			passkeyBusy = false;
		}
	}

	async function confirmAddPasskey() {
		if (passkeyBusy || !pendingPasskeyConfirm) return;
		passkeyError = null;
		passkeyBusy = true;
		try {
			const assertion = await getPasskeyAssertion(pendingPasskeyConfirm.public_key);
			const saved = await consoleStore.api.confirmAddPasskey({
				ceremony_id: pendingPasskeyConfirm.ceremony_id,
				credential: assertion
			});
			pendingPasskeyConfirm = null;
			passkeyLabel = '';
			passkeyNotice = `Passkey "${saved.label}" added. Any other active sessions were ended.`;
			await refreshFactors();
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError) {
				pendingPasskeyConfirm = null;
				if (error.status === 401) return;
				passkeyError =
					error.code === 'passkey_refused'
						? 'Passkey confirmation was rejected. Nothing was stored.'
						: error.message;
			} else {
				// Client-side WebAuthn cancel/timeout consumed nothing on the server; allow retrying Gesture 2.
				passkeyError = describeWebAuthnError(error);
			}
		} finally {
			passkeyBusy = false;
		}
	}

	function cancelPendingPasskey() {
		pendingPasskeyConfirm = null;
		passkeyError = null;
		passkeyNotice = 'Passkey registration cancelled. No passkey was added.';
	}

	async function handleRemovePasskey(id: string, label: string) {
		if (removingPasskeyId !== null) return;
		passkeyError = null;
		passkeyNotice = null;
		removingPasskeyId = id;
		try {
			await consoleStore.api.removePasskey(id);
			passkeyNotice = `Passkey "${label}" removed. Any other active sessions were ended.`;
			await refreshFactors();
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			passkeyError =
				error instanceof ConsoleApiError ? error.message : 'Could not remove that passkey.';
		} finally {
			removingPasskeyId = null;
		}
	}

	async function beginTotpRotation() {
		if (totpBusy) return;
		totpError = null;
		totpNotice = null;
		copiedSecret = false;
		copiedUri = false;
		totpBusy = true;
		try {
			pendingTotp = await consoleStore.api.beginReplaceTotp();
			totpCode = '';
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			totpError =
				error instanceof ConsoleApiError
					? error.message
					: 'Could not start authenticator seed replacement.';
		} finally {
			totpBusy = false;
		}
	}

	async function confirmTotpRotation(event: SubmitEvent) {
		event.preventDefault();
		if (totpBusy || !pendingTotp) return;
		totpError = null;
		totpNotice = null;
		const code = totpCode.replace(/\s+/g, '');
		if (code === '') {
			totpError = 'Enter the six-digit code from your new authenticator entry.';
			return;
		}
		totpBusy = true;
		try {
			await consoleStore.api.confirmReplaceTotp({
				ceremony_id: pendingTotp.ceremony_id,
				totp: code
			});
			pendingTotp = null;
			totpCode = '';
			totpNotice = 'Authenticator seed replaced. Any other active sessions were ended.';
			await refreshFactors();
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (error instanceof ConsoleApiError && error.code === 'step_up_failed') {
				pendingTotp = null;
				totpCode = '';
				totpError =
					'That code did not match the new seed. Your previous authenticator is unchanged; start again when ready.';
			} else {
				totpError =
					error instanceof ConsoleApiError
						? error.message
						: 'Could not confirm the new authenticator seed.';
			}
		} finally {
			totpBusy = false;
		}
	}

	function cancelTotpRotation() {
		pendingTotp = null;
		totpCode = '';
		totpError = null;
		totpNotice = 'Authenticator rotation cancelled. Your existing authenticator still works.';
	}

	async function handleChangePassword(event: SubmitEvent) {
		event.preventDefault();
		if (passwordBusy) return;
		passwordError = null;
		passwordNotice = null;
		const passwordBytes = utf8Bytes(newPassword);
		if (passwordBytes < 12 || passwordBytes > 128) {
			passwordError = 'Choose a password between 12 and 128 bytes.';
			return;
		}
		if (newPassword !== confirmPassword) {
			passwordError = 'The two password fields do not match.';
			return;
		}
		passwordBusy = true;
		try {
			await consoleStore.api.changePassword({ new_password: newPassword });
			newPassword = '';
			confirmPassword = '';
			passwordNotice = 'Password updated. Any other active sessions were ended.';
			await refreshFactors();
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			passwordError =
				error instanceof ConsoleApiError ? error.message : 'Could not update your password.';
		} finally {
			passwordBusy = false;
		}
	}

	async function copyText(text: string, which: 'secret' | 'uri') {
		if (text === '') return;
		try {
			await navigator.clipboard.writeText(text);
			if (which === 'secret') copiedSecret = true;
			else copiedUri = true;
		} catch {
			// Secret stays selectable.
		}
	}

	function passkeySyncLabel(backupEligible: boolean, backupState: boolean): string {
		if (!backupEligible) return 'Device-bound';
		return backupState ? 'Synced' : 'Sync-eligible';
	}

	function formatTime(ms: number | null): string {
		if (ms === null) return 'Never';
		return new Date(ms).toLocaleString();
	}
</script>

<svelte:head>
	<title>Account · OwnRMM</title>
</svelte:head>

{#if consoleStore.status === 'signed_in' && session}
	<ConsoleShell current="/account">
		<div class="heading-row">
			<div>
				<h1>Account security</h1>
				<p class="text-muted">
					Manage your passkeys, authenticator app, and password. Every factor change ends your other
					active sessions.
				</p>
			</div>
			<button type="button" class="button" disabled={loadingFactors} onclick={refreshFactors}>
				{loadingFactors ? 'Refreshing…' : 'Refresh factors'}
			</button>
		</div>

		{#if loadError}
			<div class="notice notice-critical" role="alert">{loadError}</div>
		{/if}

		{#if factors}
			<section class="panel section-grid" aria-labelledby="passkeys-heading">
				<h2 id="passkeys-heading">Passkeys ({factors.passkeys.length} / 10)</h2>

				{#if passkeyError}
					<div class="notice notice-critical" role="alert">{passkeyError}</div>
				{/if}
				{#if passkeyNotice}
					<div class="notice notice-ok" role="status">{passkeyNotice}</div>
				{/if}

				{#if factors.passkeys.length > 0}
					<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
					<div class="table-scroll" role="region" aria-labelledby="passkeys-heading" tabindex="0">
						<table class="data-table">
							<thead>
								<tr>
									<th scope="col">Label</th>
									<th scope="col">Algorithm</th>
									<th scope="col">Sync</th>
									<th scope="col">Created</th>
									<th scope="col">Last used</th>
									<th scope="col">Actions</th>
								</tr>
							</thead>
							<tbody>
								{#each factors.passkeys as passkey (passkey.id)}
									<tr>
										<th scope="row">{passkey.label}</th>
										<td><code>{passkey.algorithm}</code></td>
										<td>
											<span class="badge {passkey.backup_eligible ? 'badge-info' : 'badge-ok'}">
												{passkeySyncLabel(passkey.backup_eligible, passkey.backup_state)}
											</span>
										</td>
										<td class="numeric">{formatTime(passkey.created_ms)}</td>
										<td class="numeric">{formatTime(passkey.last_used_ms)}</td>
										<td>
											<button
												type="button"
												class="button button-danger"
												disabled={!allowRemovePasskey || removingPasskeyId !== null}
												onclick={() => handleRemovePasskey(passkey.id, passkey.label)}
											>
												{removingPasskeyId === passkey.id ? 'Removing…' : 'Remove passkey'}
											</button>
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
					{#if !allowRemovePasskey}
						<p class="field-hint">
							Your last usable sign-in method cannot be removed. Add another passkey or confirm a
							password and authenticator first.
						</p>
					{/if}
				{:else}
					<p class="text-muted">No passkeys are registered on your account yet.</p>
				{/if}

				{#if pendingPasskeyConfirm}
					<div class="notice notice-info" role="status">
						Passkey registered. Complete the second gesture to confirm it and save it to your
						account.
					</div>
					<div class="row">
						<button
							type="button"
							class="button button-primary"
							disabled={passkeyBusy}
							onclick={confirmAddPasskey}
						>
							{passkeyBusy ? 'Confirming passkey…' : 'Confirm new passkey'}
						</button>
						<button
							type="button"
							class="button"
							disabled={passkeyBusy}
							onclick={cancelPendingPasskey}
						>
							Cancel
						</button>
					</div>
				{:else if allowAddPasskey}
					<form class="inline-form" onsubmit={handleAddPasskey} novalidate>
						<div class="field">
							<label for="account-passkey-label">New passkey label</label>
							<input
								id="account-passkey-label"
								type="text"
								maxlength="64"
								disabled={passkeyBusy || !webAuthnAvailable}
								bind:value={passkeyLabel}
							/>
						</div>
						<button
							type="submit"
							class="button button-primary"
							disabled={passkeyBusy || !webAuthnAvailable}
						>
							{passkeyBusy ? 'Waiting for authenticator…' : 'Add passkey'}
						</button>
					</form>
				{:else}
					<p class="field-hint">You have reached the maximum of 10 passkeys.</p>
				{/if}
			</section>

			<section class="panel section-grid" aria-labelledby="totp-heading">
				<div class="heading-row">
					<h2 id="totp-heading">Authenticator app (TOTP)</h2>
					<span class="badge {factors.totp ? 'badge-ok' : 'badge-warn'}">
						{factors.totp ? 'Configured' : 'Not configured'}
					</span>
				</div>

				{#if totpError}
					<div class="notice notice-critical" role="alert">{totpError}</div>
				{/if}
				{#if totpNotice}
					<div class="notice notice-ok" role="status">{totpNotice}</div>
				{/if}

				{#if !allowManageTotp}
					<p class="text-muted">
						Set a password below before configuring an authenticator app seed.
					</p>
				{:else if pendingTotp}
					<div class="notice notice-info" role="status">
						Your current authenticator remains active until you confirm a six-digit code from the
						new seed below. Cancelling leaves your existing authenticator untouched.
					</div>
					<div class="secret-box">
						<span class="field-hint">Pending authenticator secret (shown once)</span>
						<code class="secret-value" data-testid="rotate-totp-secret">
							{formatBase32Secret(pendingTotp.totp_secret)}
						</code>
						<span class="field-hint">URI (built in memory; never stored)</span>
						<code class="secret-value" data-testid="rotate-otpauth-uri">{otpAuthUri}</code>
						<div class="row">
							<button
								type="button"
								class="button"
								onclick={() => copyText(pendingTotp?.totp_secret ?? '', 'secret')}
							>
								{copiedSecret ? 'Copied secret' : 'Copy secret'}
							</button>
							<button type="button" class="button" onclick={() => copyText(otpAuthUri, 'uri')}>
								{copiedUri ? 'Copied URI' : 'Copy otpauth URI'}
							</button>
						</div>
					</div>
					<form class="inline-form" onsubmit={confirmTotpRotation} novalidate>
						<div class="field">
							<label for="rotate-totp-code">Six-digit code from new seed</label>
							<input
								id="rotate-totp-code"
								type="text"
								inputmode="numeric"
								autocomplete="one-time-code"
								maxlength="12"
								disabled={totpBusy}
								bind:value={totpCode}
							/>
						</div>
						<button type="submit" class="button button-primary" disabled={totpBusy}>
							{totpBusy ? 'Confirming…' : 'Confirm new authenticator'}
						</button>
						<button type="button" class="button" disabled={totpBusy} onclick={cancelTotpRotation}>
							Cancel rotation
						</button>
					</form>
				{:else}
					<div class="row">
						<button
							type="button"
							class="button button-primary"
							disabled={totpBusy}
							onclick={beginTotpRotation}
						>
							{totpBusy
								? 'Starting…'
								: factors.totp
									? 'Replace authenticator seed'
									: 'Set up authenticator'}
						</button>
					</div>
				{/if}
			</section>

			<section class="panel section-grid" aria-labelledby="password-heading">
				<div class="heading-row">
					<h2 id="password-heading">Password</h2>
					<span class="badge {factors.password ? 'badge-ok' : 'badge-info'}">
						{factors.password ? 'Password set' : 'No password set'}
					</span>
				</div>

				{#if passwordError}
					<div class="notice notice-critical" role="alert">{passwordError}</div>
				{/if}
				{#if passwordNotice}
					<div class="notice notice-ok" role="status">{passwordNotice}</div>
				{/if}

				<form class="inline-form" onsubmit={handleChangePassword} novalidate>
					<div class="field">
						<label for="account-new-password">New password</label>
						<input
							id="account-new-password"
							type="password"
							autocomplete="new-password"
							disabled={passwordBusy}
							aria-describedby="account-password-hint"
							bind:value={newPassword}
						/>
						<p class="field-hint" id="account-password-hint">12 to 128 characters.</p>
					</div>
					<div class="field">
						<label for="account-confirm-password">Confirm new password</label>
						<input
							id="account-confirm-password"
							type="password"
							autocomplete="new-password"
							disabled={passwordBusy}
							bind:value={confirmPassword}
						/>
					</div>
					<button type="submit" class="button button-primary" disabled={passwordBusy}>
						{passwordBusy ? 'Updating…' : factors.password ? 'Change password' : 'Set password'}
					</button>
				</form>
			</section>
		{/if}

		<section class="panel section-grid" aria-labelledby="notices-heading">
			<h2 id="notices-heading">About this console</h2>
			<p>
				OwnRMM is free software under the MIT License. The console contains software of others, and
				<!-- A file beside the pages, and none of the console's own routes. -->
				<!-- eslint-disable-next-line svelte/no-navigation-without-resolve -->
				<a href="/third-party-notices.txt" rel="external">their licenses are here</a>.
			</p>
		</section>
	</ConsoleShell>
{:else if consoleStore.status === 'loading'}
	<main class="loading-page" data-ready={ready}>
		<p class="text-muted" role="status">Checking session…</p>
	</main>
{:else}
	<main data-ready={ready}>
		<SignInView />
	</main>
{/if}

<style>
	.loading-page {
		min-height: 100dvh;
		display: grid;
		place-items: center;
		padding: 2rem;
	}

	.section-grid {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		min-width: 0;
		gap: 1rem;
	}

	.heading-row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: 1rem;
	}

	.inline-form {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-end;
		gap: 0.875rem;
	}

	.inline-form .field {
		min-width: min(100%, 14rem);
		flex: 1 1 14rem;
	}

	.row {
		display: flex;
		flex-wrap: wrap;
		gap: 0.75rem;
		align-items: center;
	}

	h1 {
		font-size: 2rem;
		font-weight: 650;
		letter-spacing: -0.03em;
		line-height: 1.2;
	}

	h2 {
		font-size: 1.25rem;
		font-weight: 650;
		line-height: 1.3;
	}
</style>
