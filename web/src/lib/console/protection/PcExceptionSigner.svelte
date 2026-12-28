<script lang="ts">
	import type {
		CreatedSigningRequest,
		Exception,
		PolicyStatementResponse
	} from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import { shortId, type NumericInputValue } from '#lib/console/format.ts';
	import {
		describeProtectionSigningError,
		exceptionKey,
		extractExceptionsFromCompiledPolicy,
		formatCanonicalSettingName,
		formatExceptionValue,
		formatProtectionSetting,
		parseStatementDays,
		STATEMENT_DAYS_DEFAULT,
		STATEMENT_DAYS_MAX,
		STATEMENT_DAYS_MIN
	} from '#lib/console/protection.ts';
	import SignPanel from '#lib/console/signing/SignPanel.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	// Per-PC policy exception signing workflow (`PF-14`, `MT-288`, `SI-119`).
	// Binds a single-use signed statement to one device's exact compiled `policy_sha256`.
	let {
		tenantId,
		deviceId,
		hostname = null,
		policySha256,
		settingNames,
		effectiveDocument = null,
		heading = 'h3',
		onapplied,
		onclose
	}: {
		tenantId: string;
		deviceId: string;
		hostname?: string | null;
		policySha256: string;
		settingNames: readonly string[];
		effectiveDocument?: Record<string, unknown> | null;
		heading?: 'h3' | 'h4';
		onapplied: (response: PolicyStatementResponse) => void;
		onclose: () => void;
	} = $props();

	let loading = $state(false);
	let loadError = $state<string | null>(null);
	let candidates = $state.raw<Exception[]>([]);
	let selectedKeys = $state<string[]>([]);
	let unextracted = $state.raw<string[]>([]);
	let daysInput = $state<NumericInputValue>(String(STATEMENT_DAYS_DEFAULT));
	let daysError = $state<string | null>(null);
	let preparing = $state(false);
	let prepareError = $state<string | null>(null);
	let signingRequest = $state.raw<CreatedSigningRequest | null>(null);
	let loadSeq = 0;

	const pcLabel = $derived(hostname ?? `Unnamed (${shortId(deviceId)})`);
	const selectedExceptions = $derived(
		candidates.filter((item) => selectedKeys.includes(exceptionKey(item)))
	);

	$effect(() => {
		const activeTenant = tenantId;
		const activeDevice = deviceId;
		const names = [...settingNames];
		const providedDoc = effectiveDocument;
		const seq = ++loadSeq;
		signingRequest = null;
		prepareError = null;
		loadError = null;

		if (providedDoc !== null) {
			applyExtracted(providedDoc, names);
			loading = false;
			return;
		}

		loading = true;
		void consoleStore.api
			.getDevicePolicy(activeTenant, activeDevice)
			.then((eff) => {
				if (seq !== loadSeq) return;
				if (!eff.effective_document) {
					loadError =
						'This PC has no readable compiled policy document to extract exception values from.';
					candidates = [];
					selectedKeys = [];
					unextracted = names;
					return;
				}
				applyExtracted(eff.effective_document, names);
			})
			.catch((error) => {
				if (seq !== loadSeq || error instanceof RequestCancelledError) return;
				if (error instanceof ConsoleApiError && error.status === 401) return;
				loadError =
					error instanceof ConsoleApiError
						? error.message
						: 'Could not load this PC’s compiled policy.';
			})
			.finally(() => {
				if (seq === loadSeq) loading = false;
			});
	});

	function applyExtracted(doc: Record<string, unknown>, names: readonly string[]) {
		const result = extractExceptionsFromCompiledPolicy(doc, names);
		candidates = result.exceptions;
		selectedKeys = result.exceptions.map((item) => exceptionKey(item));
		unextracted = result.unextracted;
	}

	function toggleException(key: string, checked: boolean) {
		if (checked) {
			if (!selectedKeys.includes(key)) selectedKeys = [...selectedKeys, key];
		} else {
			selectedKeys = selectedKeys.filter((existing) => existing !== key);
		}
	}

	async function prepare(event: SubmitEvent) {
		event.preventDefault();
		if (preparing || selectedExceptions.length === 0) return;
		prepareError = null;
		const parsedDays = parseStatementDays(daysInput);
		if (!parsedDays.ok) {
			daysError = parsedDays.error;
			return;
		}
		daysError = null;
		preparing = true;
		try {
			signingRequest = await consoleStore.api.preparePolicyStatement(tenantId, deviceId, {
				policy_sha256: policySha256,
				exceptions: selectedExceptions,
				expires_in_days: parsedDays.days
			});
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError) {
				return;
			}
			if (error instanceof ConsoleApiError && error.status === 401) return;
			prepareError =
				error instanceof ConsoleApiError
					? describeProtectionSigningError(error)
					: 'Could not prepare the per-PC signing request.';
		} finally {
			preparing = false;
		}
	}

	async function applySigned(): Promise<() => void> {
		if (!signingRequest) return () => {};
		const response = await consoleStore.api.applyPolicyStatement(
			tenantId,
			deviceId,
			signingRequest.id
		);
		return () => {
			signingRequest = null;
			onapplied(response);
		};
	}
</script>

<section
	class="pc-signer"
	aria-labelledby="pc-exception-signer-heading"
	data-testid="pc-exception-signer"
>
	<div class="header-row">
		<div>
			<svelte:element this={heading} id="pc-exception-signer-heading">
				Sign per-PC exception for <span class="untrusted">{pcLabel}</span>
			</svelte:element>
			<p class="field-hint">
				Bound to this single PC (<code>{deviceId}</code>) and compiled policy
				<code>{policySha256}</code>. Used once when this PC accepts the policy; never widens the
				tenant-wide exceptions list.
			</p>
		</div>
		<button type="button" class="button" disabled={preparing} onclick={onclose}>Close</button>
	</div>

	{#if loading}
		<p class="text-muted" role="status">Loading compiled policy values…</p>
	{:else if loadError}
		<div class="notice notice-critical" role="alert">{loadError}</div>
	{:else}
		{#if unextracted.length > 0}
			<div class="notice notice-warn" role="status">
				Some reported settings could not be extracted automatically from the compiled document:
				{#each unextracted as name, idx (name)}
					{idx > 0 ? ', ' : ' '}<code>{name}</code> ({formatCanonicalSettingName(name)})
				{/each}.
			</div>
		{/if}

		{#if candidates.length === 0}
			<div class="notice notice-warn" role="status">
				No signable exception values were found in this PC’s current compiled policy for the
				reported settings. Refresh policy status or sign a tenant-wide exceptions list.
			</div>
		{:else if signingRequest}
			{#key signingRequest.id}
				<SignPanel
					{tenantId}
					request={signingRequest}
					subject="pc_exception"
					heading="h4"
					use={applySigned}
					onclosed={() => {
						signingRequest = null;
					}}
				/>
			{/key}
		{:else}
			<form class="stack" onsubmit={prepare} novalidate>
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div
					class="table-scroll"
					role="region"
					aria-label="Per-PC exception items to sign"
					tabindex="0"
				>
					<table class="data-table">
						<thead>
							<tr>
								<th scope="col">Include</th>
								<th scope="col">Setting</th>
								<th scope="col">Compiled value</th>
							</tr>
						</thead>
						<tbody>
							{#each candidates as item (exceptionKey(item))}
								{const key = $derived(exceptionKey(item))}
								<tr>
									<td>
										<label class="check">
											<input
												type="checkbox"
												checked={selectedKeys.includes(key)}
												disabled={preparing}
												onchange={(event) =>
													toggleException(key, (event.currentTarget as HTMLInputElement).checked)}
											/>
											<span class="sr-only">
												Include {formatProtectionSetting(item.family, item.setting)}
											</span>
										</label>
									</td>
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

				<div class="field narrow">
					<label for="pc-statement-days">
						Statement valid for (days, {STATEMENT_DAYS_MIN}–{STATEMENT_DAYS_MAX})
					</label>
					<input
						id="pc-statement-days"
						type="number"
						inputmode="numeric"
						min={STATEMENT_DAYS_MIN}
						max={STATEMENT_DAYS_MAX}
						step="1"
						disabled={preparing}
						aria-invalid={daysError ? 'true' : undefined}
						aria-describedby={daysError ? 'pc-statement-days-error' : 'pc-statement-days-hint'}
						bind:value={daysInput}
						oninput={() => {
							daysError = null;
						}}
					/>
					{#if daysError}
						<p id="pc-statement-days-error" class="field-error" role="alert">{daysError}</p>
					{/if}
					<p id="pc-statement-days-hint" class="field-hint">
						How long the PC may take to connect and accept this one-time signed statement.
					</p>
				</div>

				{#if prepareError}
					<div class="notice notice-critical" role="alert">{prepareError}</div>
				{/if}

				<div class="row-actions">
					<button
						type="submit"
						class="button button-primary"
						disabled={preparing || selectedExceptions.length === 0}
						data-testid="prepare-pc-exception-btn"
					>
						{preparing ? 'Preparing signing code…' : 'Prepare per-PC signing code'}
					</button>
					<button type="button" class="button" disabled={preparing} onclick={onclose}>
						Cancel
					</button>
				</div>
			</form>
		{/if}
	{/if}
</section>

<style>
	.pc-signer {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.875rem;
		min-width: 0;
		padding: 1rem;
		border: 1px solid var(--line-strong);
		border-radius: var(--radius-panel);
		background-color: var(--surface);
	}

	.header-row {
		display: flex;
		flex-wrap: wrap;
		align-items: start;
		justify-content: space-between;
		gap: 0.75rem;
	}

	.stack {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.875rem;
		min-width: 0;
	}

	.narrow {
		max-width: 18rem;
	}

	.row-actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.5rem;
	}

	.wrap-cell {
		white-space: normal;
	}

	.untrusted {
		overflow-wrap: anywhere;
	}

	.sr-only {
		position: absolute;
		width: 1px;
		height: 1px;
		padding: 0;
		margin: -1px;
		overflow: hidden;
		clip: rect(0, 0, 0, 0);
		white-space: nowrap;
		border: 0;
	}
</style>
