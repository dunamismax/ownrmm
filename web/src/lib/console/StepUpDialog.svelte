<script lang="ts">
	import { ConsoleApiError, DuplicateSubmissionError } from './api.ts';
	import { consoleStore } from './store.svelte.ts';
	import { describeWebAuthnError, getPasskeyAssertion, isWebAuthnSupported } from './webauthn.ts';

	let dialogEl: HTMLDialogElement | undefined = $state();
	let totp = $state('');
	let busy = $state(false);
	let passkeyBusy = $state(false);
	let errorMessage = $state<string | null>(null);

	const prompt = $derived(consoleStore.stepUpPrompt);
	const factors = $derived(consoleStore.factors);
	const canOfferPasskey = $derived(
		isWebAuthnSupported() && (factors === null ? false : factors.passkeys.length > 0)
	);
	const canOfferTotp = $derived(factors === null || factors.totp);

	$effect(() => {
		const el = dialogEl;
		if (!el) return;
		if (prompt !== null) {
			totp = '';
			errorMessage = null;
			if (!el.open) {
				el.showModal();
			}
		} else if (el.open) {
			el.close();
		}
	});

	function handleCancel(event: Event) {
		event.preventDefault();
		if (busy || passkeyBusy) return;
		consoleStore.cancelStepUp();
	}

	async function submitTotp(event: SubmitEvent) {
		event.preventDefault();
		if (busy || passkeyBusy || prompt === null) return;
		errorMessage = null;

		const trimmed = totp.replace(/\s+/g, '');
		if (trimmed === '') {
			errorMessage = 'Enter the current six-digit code from your authenticator app.';
			return;
		}

		busy = true;
		try {
			const updated = await consoleStore.api.stepUpTotp({ totp: trimmed });
			totp = '';
			consoleStore.completeStepUp(updated);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError) return;
			if (error instanceof ConsoleApiError) {
				if (error.status === 401) return;
				if (error.code === 'step_up_failed') {
					errorMessage =
						'That code was not accepted. Wait for the next six-digit code and try again.';
				} else if (error.status === 429) {
					errorMessage =
						error.retryAfterSeconds !== null
							? `Too many verification attempts. Wait ${error.retryAfterSeconds} seconds.`
							: 'Too many verification attempts. Wait a moment and try again.';
				} else {
					errorMessage = error.message;
				}
			} else {
				errorMessage = 'Could not verify the code.';
			}
		} finally {
			busy = false;
		}
	}

	async function verifyWithPasskey() {
		if (busy || passkeyBusy || prompt === null) return;
		errorMessage = null;
		passkeyBusy = true;
		try {
			const ceremony = await consoleStore.api.beginPasskeyStepUp();
			const credential = await getPasskeyAssertion(ceremony.public_key);
			const updated = await consoleStore.api.finishPasskeyStepUp({
				ceremony_id: ceremony.ceremony_id,
				credential
			});
			consoleStore.completeStepUp(updated);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError) return;
			if (error instanceof ConsoleApiError) {
				if (error.status === 401) return;
				if (error.status === 409) {
					errorMessage = 'You have no passkey registered. Enter an authenticator code instead.';
				} else if (error.status === 404) {
					errorMessage = 'Passkey verification is unavailable on this origin.';
				} else if (error.code === 'step_up_failed') {
					errorMessage = 'Passkey verification was not accepted. Try again.';
				} else if (error.status === 429) {
					errorMessage =
						error.retryAfterSeconds !== null
							? `Too many verification attempts. Wait ${error.retryAfterSeconds} seconds.`
							: 'Too many verification attempts. Wait a moment and try again.';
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

<dialog
	bind:this={dialogEl}
	class="dialog"
	aria-labelledby="step-up-title"
	aria-describedby="step-up-desc"
	oncancel={handleCancel}
>
	{#if prompt}
		<div class="dialog-stack">
			<h2 id="step-up-title">Confirm your identity</h2>
			<p id="step-up-desc" class="text-muted">
				A fresh second-factor check is required to {prompt.actionLabel}.
			</p>

			{#if canOfferTotp}
				<div class="notice notice-warn">
					A one-time code is accepted once. If you just signed in with a code, wait for your
					authenticator’s next six-digit code.
				</div>
			{/if}

			{#if errorMessage}
				<div id="step-up-error" class="notice notice-critical" role="alert">{errorMessage}</div>
			{/if}

			{#if canOfferPasskey}
				<button
					type="button"
					class="button button-primary"
					disabled={busy || passkeyBusy}
					onclick={verifyWithPasskey}
				>
					{passkeyBusy ? 'Waiting for passkey…' : 'Verify with passkey'}
				</button>
			{/if}

			{#if canOfferTotp}
				<form class="dialog-stack" onsubmit={submitTotp} novalidate>
					<div class="field">
						<label for="step-up-totp">Six-digit authenticator code</label>
						<input
							id="step-up-totp"
							name="totp"
							type="text"
							inputmode="numeric"
							autocomplete="one-time-code"
							maxlength="12"
							disabled={busy || passkeyBusy}
							aria-invalid={errorMessage ? 'true' : undefined}
							aria-describedby={errorMessage ? 'step-up-error' : undefined}
							bind:value={totp}
						/>
					</div>

					<div class="actions">
						<button
							type="submit"
							class="button {canOfferPasskey ? '' : 'button-primary'}"
							disabled={busy || passkeyBusy}
						>
							{busy ? 'Verifying…' : 'Verify code'}
						</button>
						<button
							type="button"
							class="button"
							disabled={busy || passkeyBusy}
							onclick={() => consoleStore.cancelStepUp()}
						>
							Cancel
						</button>
					</div>
				</form>
			{:else}
				{#if !canOfferPasskey}
					<div class="notice notice-critical" role="alert">
						No supported second factor is available in this browser to verify this action.
					</div>
				{/if}
				<div class="actions">
					<button
						type="button"
						class="button"
						disabled={busy || passkeyBusy}
						onclick={() => consoleStore.cancelStepUp()}
					>
						Cancel
					</button>
				</div>
			{/if}
		</div>
	{/if}
</dialog>

<style>
	.dialog-stack {
		display: grid;
		gap: 0.875rem;
	}

	h2 {
		font-size: 1.25rem;
		font-weight: 650;
		line-height: 1.3;
	}

	.actions {
		display: flex;
		flex-wrap: wrap;
		gap: 0.75rem;
		justify-content: flex-end;
	}
</style>
