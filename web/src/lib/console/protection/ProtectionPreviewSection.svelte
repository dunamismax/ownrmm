<script lang="ts">
	import type { CreatedSigningRequest, PolicyProtectionPreview } from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import { shortId } from '#lib/console/format.ts';
	import {
		describeProtectionSigningError,
		exceptionKey,
		formatCanonicalSettingName,
		formatExceptionValue,
		formatProtectionSetting,
		mergeTenantExceptions
	} from '#lib/console/protection.ts';
	import SignPanel from '#lib/console/signing/SignPanel.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	// Protection-floor preview & inline tenant-exceptions signing workflow (MT-287, MT-288, PF-13, PF-22).
	// Shared by PolicyPreviewPanel and DecisionPanel.
	let {
		tenantId = null,
		protection,
		canSignExceptions = false,
		idPrefix = 'protection-preview',
		allowSaveWithoutTenantExceptions = $bindable(false),
		disabled = false,
		onsigned
	}: {
		tenantId?: string | null;
		protection: PolicyProtectionPreview;
		canSignExceptions?: boolean;
		idPrefix?: string;
		allowSaveWithoutTenantExceptions?: boolean;
		disabled?: boolean;
		onsigned: () => void;
	} = $props();

	let preparing = $state(false);
	let signingRequest = $state.raw<CreatedSigningRequest | null>(null);
	let signError = $state<string | null>(null);
	let signNotice = $state<string | null>(null);

	// Reset signing state when a fresh preview arrives or the tenant changes.
	$effect(() => {
		void tenantId;
		void protection;
		signingRequest = null;
		signError = null;
		allowSaveWithoutTenantExceptions = false;
	});

	const canPrepareTenantList = $derived(
		tenantId !== null &&
			canSignExceptions &&
			protection.needs_signature &&
			protection.required_exceptions.length > 0 &&
			protection.unsignable_settings.length === 0 &&
			!protection.required_exceptions_truncated
	);

	async function startSignExceptions() {
		if (!tenantId || preparing || !canPrepareTenantList) return;
		preparing = true;
		signError = null;
		signNotice = null;
		try {
			// Load the current tenant exceptions list first so signing newly required exceptions
			// preserves existing live exceptions for other sites/settings (PF-13).
			const status = await consoleStore.api.getTenantProtectionStatus(tenantId);
			const existingItems = status.exceptions_list?.items ?? [];
			const merged = mergeTenantExceptions(existingItems, protection.required_exceptions);
			signingRequest = await consoleStore.api.prepareProtectionExceptions(tenantId, {
				exceptions: merged
			});
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError) {
				return;
			}
			if (error instanceof ConsoleApiError && error.status === 401) return;
			signError =
				error instanceof ConsoleApiError
					? describeProtectionSigningError(error)
					: 'Could not prepare the protection exceptions signing request.';
		} finally {
			preparing = false;
		}
	}

	async function applySignedExceptions(): Promise<() => void> {
		if (!tenantId || !signingRequest) {
			return () => {};
		}
		const response = await consoleStore.api.applyProtectionExceptions(tenantId, signingRequest.id);
		return () => {
			signingRequest = null;
			signError = null;
			signNotice = `Stored signed protection exceptions list (${response.exception_count} ${response.exception_count === 1 ? 'item' : 'items'}, key ${response.key_id}). Refreshing preview…`;
			onsigned();
		};
	}
</script>

{#if protection.signed_script_mode}
	<section
		class="protection-box"
		aria-labelledby={`${idPrefix}-protection-heading`}
		data-testid={`${idPrefix}-protection`}
	>
		<h3 id={`${idPrefix}-protection-heading`}>Protection floor (signed-script mode)</h3>

		{#if signNotice}
			<div class="notice notice-ok" role="status" data-testid={`${idPrefix}-protection-signed`}>
				{signNotice}
			</div>
		{/if}

		{#if !protection.needs_signature}
			{#if protection.covered_by_tenant_exceptions}
				<div
					class="notice notice-info"
					role="status"
					data-testid={`${idPrefix}-protection-covered`}
				>
					<strong>Covered by active tenant exceptions:</strong> Every setting weakened by this change
					is already allowed by this tenant’s active signed exceptions list. No new protection signature
					is required.
				</div>
			{:else}
				<div class="notice notice-ok" role="status" data-testid={`${idPrefix}-protection-none`}>
					<strong>No protection signature required:</strong> This change only strengthens or keeps every
					setting at or above the protection floor. You can save without signing.
				</div>
			{/if}
		{:else}
			<div class="notice notice-warn" role="alert" data-testid={`${idPrefix}-protection-required`}>
				<strong>Protection signature required before sending:</strong>
				{#if protection.weakened_device_count > 0}
					{protection.weakened_device_count}
					{protection.weakened_device_count === 1 ? 'PC' : 'PCs'} would weaken below the protection floor
					({protection.protected_weakened_device_count} currently protected against weakening).
				{:else}
					This target baseline weakens below the protection floor for future PCs in this scope.
				{/if}
				{#if !protection.exceptions_list_valid}
					This tenant currently has no valid active exceptions list.
				{/if}
				PCs enforcing the protection floor will refuse this policy until an operator signs covering exceptions.
			</div>

			{#if protection.unsignable_settings.length > 0}
				<div
					class="notice notice-critical"
					role="alert"
					data-testid={`${idPrefix}-protection-unsignable`}
				>
					<strong>Cannot be covered by a signed exception:</strong>
					The following settings contain unknown or unclassified values that the protection floor always
					refuses:
					{#each protection.unsignable_settings as name, idx (name)}
						{idx > 0 ? ', ' : ' '}<code>{name}</code>
					{/each}.
				</div>
			{/if}

			{#if protection.affected_devices.length > 0}
				<div class="sub-block">
					<h4 id={`${idPrefix}-protection-devices-heading`}>
						Affected PCs ({protection.weakened_device_count}{protection.affected_devices_truncated
							? ' total, showing sample'
							: ''})
					</h4>
					<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
					<div
						class="table-scroll"
						role="region"
						aria-labelledby={`${idPrefix}-protection-devices-heading`}
						tabindex="0"
						data-testid={`${idPrefix}-protection-devices`}
					>
						<table class="data-table">
							<thead>
								<tr>
									<th scope="col">PC</th>
									<th scope="col">Protection floor</th>
									<th scope="col">Settings weakening below floor</th>
								</tr>
							</thead>
							<tbody>
								{#each protection.affected_devices as dev (dev.device_id)}
									<tr>
										<th scope="row" class="wrap-cell">
											<div class="untrusted">
												{dev.hostname ?? `Unnamed (${shortId(dev.device_id)})`}
											</div>
											<div class="field-hint"><code>{dev.device_id}</code></div>
										</th>
										<td>
											{#if dev.enforces_protection}
												<span class="badge badge-ok">Protected against weakening</span>
											{:else}
												<span class="badge">Not yet enforcing</span>
											{/if}
										</td>
										<td class="wrap-cell">
											<ul class="setting-list">
												{#each dev.weakened_settings as setting (setting)}
													<li>
														{formatCanonicalSettingName(setting)}
														<span class="field-hint"><code>{setting}</code></span>
													</li>
												{/each}
											</ul>
											{#if dev.weakened_count > dev.weakened_settings.length}
												<p class="field-hint">
													+{dev.weakened_count - dev.weakened_settings.length} more weakened setting(s)
												</p>
											{/if}
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
					{#if protection.affected_devices_truncated}
						<p class="field-hint">
							Showing {protection.affected_devices.length} of {protection.weakened_device_count}
							affected PCs.
						</p>
					{/if}
				</div>
			{/if}

			{#if protection.required_exceptions.length > 0}
				<div class="sub-block">
					<h4 id={`${idPrefix}-protection-exceptions-heading`}>
						Required missing exceptions ({protection.required_exceptions
							.length}{protection.required_exceptions_truncated ? '+' : ''})
					</h4>
					<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
					<div
						class="table-scroll"
						role="region"
						aria-labelledby={`${idPrefix}-protection-exceptions-heading`}
						tabindex="0"
						data-testid={`${idPrefix}-protection-exceptions`}
					>
						<table class="data-table">
							<thead>
								<tr>
									<th scope="col">Setting</th>
									<th scope="col">Allowed weakened value</th>
								</tr>
							</thead>
							<tbody>
								{#each protection.required_exceptions as item (exceptionKey(item))}
									<tr>
										<th scope="row" class="wrap-cell">
											<div>{formatProtectionSetting(item.family, item.setting)}</div>
											<div class="field-hint"><code>{item.family}.{item.setting}</code></div>
										</th>
										<td class="wrap-cell untrusted">
											<code>{formatExceptionValue(item)}</code>
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
					{#if protection.required_exceptions_truncated}
						<div class="notice notice-critical" role="alert">
							More than 1,024 exceptions are required for this change, which exceeds the tenant
							exceptions list limit. Split the change or sign per-PC statements instead.
						</div>
					{/if}
				</div>
			{/if}

			{#if signError}
				<div class="notice notice-critical" role="alert">{signError}</div>
			{/if}

			{#if signingRequest && tenantId}
				{#key signingRequest.id}
					<SignPanel
						{tenantId}
						request={signingRequest}
						subject="protection_exceptions"
						heading="h4"
						use={applySignedExceptions}
						onclosed={() => {
							signingRequest = null;
						}}
					/>
				{/key}
			{:else if canPrepareTenantList}
				<div class="row-actions">
					<button
						type="button"
						class="button button-primary"
						disabled={disabled || preparing}
						data-testid={`${idPrefix}-sign-exceptions-btn`}
						onclick={() => void startSignExceptions()}
					>
						{preparing ? 'Preparing signing code…' : 'Sign tenant exceptions list'}
					</button>
				</div>
				<p class="field-hint">
					Signing the tenant exceptions list runs <code>ownrmm-cli signing exceptions</code> on your own
					PC and covers every PC of this tenant. Once stored, this preview refreshes automatically.
				</p>
			{:else if !canSignExceptions}
				<div class="notice notice-info" role="note">
					A tenant administrator must sign the tenant protection exceptions list (or attach per-PC
					statements after saving) before PCs enforcing the protection floor will accept this
					change.
				</div>
			{/if}

			{#if protection.unsignable_settings.length === 0}
				<label class="check" for={`${idPrefix}-allow-unsigned-save`}>
					<input
						id={`${idPrefix}-allow-unsigned-save`}
						type="checkbox"
						bind:checked={allowSaveWithoutTenantExceptions}
						disabled={disabled || preparing}
						data-testid={`${idPrefix}-allow-unsigned-save`}
					/>
					Save without tenant-wide exceptions (for per-PC signing afterwards; protected PCs will refuse
					this policy until signed)
				</label>
			{/if}
		{/if}
	</section>
{/if}

<style>
	.protection-box {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.875rem;
		min-width: 0;
		padding: 1rem;
		border: 1px solid var(--line-strong);
		border-radius: var(--radius-panel);
		background-color: var(--surface);
	}

	.protection-box h3 {
		font-size: 1.0625rem;
		font-weight: 650;
		margin: 0;
	}

	.protection-box h4 {
		font-size: 0.9375rem;
		font-weight: 650;
		margin: 0;
	}

	.sub-block {
		display: grid;
		gap: 0.5rem;
		min-width: 0;
	}

	.row-actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.5rem;
	}

	.setting-list {
		margin: 0;
		padding-left: 1.125rem;
		list-style: disc;
		display: grid;
		gap: 0.25rem;
	}

	.wrap-cell {
		white-space: normal;
	}

	.untrusted {
		overflow-wrap: anywhere;
	}
</style>
