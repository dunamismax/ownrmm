<script lang="ts">
	import type {
		RemoteAccessCatalogEntry,
		TenantRemoteAccessPolicyResponse
	} from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import { formatDateTime } from '#lib/console/format.ts';
	import {
		DEFAULT_RUSTDESK_PORT,
		MAX_ALLOWED_REMOTE_ACCESS_PRODUCTS,
		remoteAccessPolicyChanged,
		RUSTDESK_HOST_MAX_BYTES,
		RUSTDESK_PUBLIC_KEY_MAX_BYTES,
		type RustDeskRelayValidationErrors,
		validateRustDeskRelayDraft
	} from '#lib/console/remote-access.ts';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	let {
		tenantId,
		tenantName,
		archived = false,
		canManage = false
	}: {
		tenantId: string;
		tenantName: string;
		archived?: boolean;
		canManage?: boolean;
	} = $props();

	let policy = $state<TenantRemoteAccessPolicyResponse | null>(null);
	let loading = $state(false);
	let loadError = $state<string | null>(null);

	// Editable draft state synced from the latest loaded policy.
	let draftAllowed = $state<string[]>([]);
	let relayEnabled = $state(false);
	let relayHost = $state('');
	let relayPort = $state(String(DEFAULT_RUSTDESK_PORT));
	let relayPublicKey = $state('');
	let productFilter = $state('');

	let fieldErrors = $state<RustDeskRelayValidationErrors>({});
	let saving = $state(false);
	let serverError = $state<string | null>(null);
	let statusNotice = $state<{ tone: 'ok' | 'info' | 'warn'; text: string } | null>(null);

	let loadController: AbortController | null = null;
	let loadSeq = 0;

	const allowedSet = $derived(new Set(draftAllowed));

	const filteredCatalog = $derived.by((): RemoteAccessCatalogEntry[] => {
		const entries = policy?.catalog ?? [];
		const q = productFilter.trim().toLowerCase();
		if (q === '') return entries;
		return entries.filter(
			(entry) =>
				entry.display_name.toLowerCase().includes(q) || entry.product_id.toLowerCase().includes(q)
		);
	});

	const relayValidation = $derived(
		validateRustDeskRelayDraft({
			enabled: relayEnabled,
			host: relayHost,
			port: relayPort,
			publicKey: relayPublicKey
		})
	);

	const hasUnsavedChanges = $derived.by(() => {
		if (!policy) return false;
		if (relayEnabled && !relayValidation.valid) {
			// Draft has unnormalized or incomplete relay edits; allow saving so validation messages show.
			return true;
		}
		return remoteAccessPolicyChanged(policy, draftAllowed, relayValidation.relay);
	});

	function syncDraftFromPolicy(loaded: TenantRemoteAccessPolicyResponse) {
		draftAllowed = [...loaded.allowed_products].sort();
		if (loaded.rustdesk_relay) {
			relayEnabled = true;
			relayHost = loaded.rustdesk_relay.host;
			relayPort = String(loaded.rustdesk_relay.port);
			relayPublicKey = loaded.rustdesk_relay.public_key;
		} else {
			relayEnabled = false;
			relayHost = '';
			relayPort = String(DEFAULT_RUSTDESK_PORT);
			relayPublicKey = '';
		}
		fieldErrors = {};
		serverError = null;
	}

	async function loadPolicy(tid: string) {
		loadController?.abort();
		const controller = new AbortController();
		loadController = controller;
		const seq = ++loadSeq;
		loading = true;
		loadError = null;
		try {
			const loaded = await consoleStore.api.getRemoteAccessPolicy(tid, controller.signal);
			if (seq !== loadSeq) return;
			policy = loaded;
			syncDraftFromPolicy(loaded);
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (seq !== loadSeq) return;
			loadError =
				error instanceof ConsoleApiError
					? error.message
					: 'Could not load tenant remote-access policy.';
		} finally {
			if (seq === loadSeq) {
				loading = false;
			}
		}
	}

	$effect(() => {
		const tid = tenantId;
		policy = null;
		draftAllowed = [];
		relayEnabled = false;
		relayHost = '';
		relayPort = String(DEFAULT_RUSTDESK_PORT);
		relayPublicKey = '';
		productFilter = '';
		fieldErrors = {};
		serverError = null;
		statusNotice = null;

		if (consoleStore.status !== 'signed_in') {
			loadController?.abort();
			return;
		}

		void loadPolicy(tid);
		return () => {
			loadController?.abort();
		};
	});

	function toggleProduct(productId: string, checked: boolean) {
		if (!canManage) return;
		statusNotice = null;
		serverError = null;
		if (checked) {
			if (
				!draftAllowed.includes(productId) &&
				draftAllowed.length < MAX_ALLOWED_REMOTE_ACCESS_PRODUCTS
			) {
				draftAllowed = [...draftAllowed, productId].sort();
			}
		} else {
			draftAllowed = draftAllowed.filter((id) => id !== productId);
		}
	}

	function clearAllowedProducts() {
		if (!canManage) return;
		draftAllowed = [];
		statusNotice = null;
		serverError = null;
	}

	function resetDraft() {
		if (!policy) return;
		syncDraftFromPolicy(policy);
		statusNotice = null;
	}

	async function handleSave(event: SubmitEvent) {
		event.preventDefault();
		if (!canManage || !policy || saving) return;

		serverError = null;
		statusNotice = null;

		const validated = validateRustDeskRelayDraft({
			enabled: relayEnabled,
			host: relayHost,
			port: relayPort,
			publicKey: relayPublicKey
		});
		if (!validated.valid) {
			fieldErrors = validated.errors;
			return;
		}
		fieldErrors = {};

		const sortedAllowed = [...new Set(draftAllowed)].sort();
		const targetTenantId = tenantId;
		saving = true;
		try {
			const updated = await consoleStore.api.updateRemoteAccessPolicy(targetTenantId, {
				allowed_products: sortedAllowed,
				rustdesk_relay: validated.relay
			});
			if (targetTenantId !== tenantId) return;
			policy = updated;
			syncDraftFromPolicy(updated);
			statusNotice = {
				tone: 'ok',
				text: 'Remote-access policy saved. Active devices in this tenant are being re-evaluated.'
			};
		} catch (error) {
			if (error instanceof DuplicateSubmissionError) return;
			if (error instanceof RequestCancelledError) {
				if (error.reason === 'step_up_cancelled') {
					statusNotice = {
						tone: 'warn',
						text: 'Additional verification was cancelled. Your changes were not saved.'
					};
				}
				return;
			}
			if (error instanceof ConsoleApiError && error.status === 401) return;
			serverError =
				error instanceof ConsoleApiError
					? error.message
					: 'Could not save tenant remote-access policy.';
		} finally {
			saving = false;
		}
	}
</script>

<section
	class="section-grid"
	aria-labelledby="remote-access-policy-heading"
	data-remote-access-policy-panel="true"
>
	<div class="section-head">
		<div>
			<h2 id="remote-access-policy-heading">Remote-access policy — {tenantName}</h2>
			<p class="field-hint">
				Control which monitored remote-access and RMM products are approved for this tenant and
				define your trusted RustDesk relay identity. Unapproved products detected in installed
				software, Windows services, or running processes open a high-severity alert.
			</p>
		</div>
		<div class="head-actions">
			{#if policy}
				<span class="badge badge-info" data-catalog-version={policy.catalog_version}>
					Catalog {policy.catalog_version}
				</span>
			{/if}
			<button
				type="button"
				class="button"
				disabled={loading || saving}
				onclick={() => void loadPolicy(tenantId)}
			>
				{loading ? 'Refreshing…' : 'Refresh policy'}
			</button>
		</div>
	</div>

	{#if archived}
		<div class="notice notice-info" role="status" data-remote-access-archived-notice="true">
			Tenant <strong>{tenantName}</strong> is archived. The remote-access allowlist and RustDesk relay
			settings are read-only.
		</div>
	{:else if !canManage}
		<div class="notice notice-info" role="status" data-remote-access-readonly-notice="true">
			Read-only view: your role in this tenant can inspect the remote-access allowlist and RustDesk
			relay policy, but only tenant admins and super admins can edit it.
		</div>
	{/if}

	{#if loadError}
		<div class="notice notice-critical" role="alert">{loadError}</div>
	{:else if loading && !policy}
		<p class="text-muted" role="status">Loading remote-access policy…</p>
	{:else if policy}
		{#if statusNotice}
			<div
				class={statusNotice.tone === 'ok'
					? 'notice notice-ok'
					: statusNotice.tone === 'warn'
						? 'notice notice-warn'
						: 'notice notice-info'}
				role="status"
				data-remote-access-status-notice={statusNotice.tone}
			>
				{statusNotice.text}
			</div>
		{/if}

		{#if serverError}
			<div class="notice notice-critical" role="alert" data-remote-access-server-error="true">
				{serverError}
			</div>
		{/if}

		{#if canManage}
			<form
				class="section-grid"
				data-remote-access-policy-form="true"
				novalidate
				onsubmit={(event) => void handleSave(event)}
			>
				<!-- Tenant RustDesk relay identity -->
				<fieldset class="panel section-grid relay-fieldset">
					<legend>Tenant RustDesk relay identity</legend>
					<p class="field-hint">
						RustDesk pointed at your tenant’s own relay (matching host, port, and public key) is
						allowed by default without allowlisting RustDesk for arbitrary relays. Any device with
						an unknown, unconfigured, stale, or mismatched relay is never trusted automatically.
					</p>

					<label class="check">
						<input
							type="checkbox"
							bind:checked={relayEnabled}
							disabled={saving}
							onchange={() => {
								fieldErrors = {};
								serverError = null;
								statusNotice = null;
							}}
						/>
						Configure tenant RustDesk relay identity
					</label>

					{#if relayEnabled}
						<div class="relay-fields">
							<div class="field">
								<label for="rustdesk-relay-host">Relay host</label>
								<input
									id="rustdesk-relay-host"
									type="text"
									autocomplete="off"
									maxlength={RUSTDESK_HOST_MAX_BYTES}
									placeholder="rustdesk.example.com"
									bind:value={relayHost}
									disabled={saving}
									aria-invalid={fieldErrors.host ? 'true' : undefined}
									aria-describedby={fieldErrors.host
										? 'rustdesk-relay-host-error rustdesk-relay-host-hint'
										: 'rustdesk-relay-host-hint'}
									oninput={() => {
										if (fieldErrors.host) fieldErrors = { ...fieldErrors, host: undefined };
									}}
								/>
								{#if fieldErrors.host}
									<p id="rustdesk-relay-host-error" class="field-error" role="alert">
										{fieldErrors.host}
									</p>
								{/if}
								<p id="rustdesk-relay-host-hint" class="field-hint">
									DNS hostname or IPv4/IPv6 address (stored lowercase without trailing dot).
								</p>
							</div>

							<div class="field relay-port-field">
								<label for="rustdesk-relay-port">Port</label>
								<input
									id="rustdesk-relay-port"
									type="text"
									inputmode="numeric"
									autocomplete="off"
									maxlength="5"
									placeholder={String(DEFAULT_RUSTDESK_PORT)}
									bind:value={relayPort}
									disabled={saving}
									aria-invalid={fieldErrors.port ? 'true' : undefined}
									aria-describedby={fieldErrors.port
										? 'rustdesk-relay-port-error rustdesk-relay-port-hint'
										: 'rustdesk-relay-port-hint'}
									oninput={() => {
										if (fieldErrors.port) fieldErrors = { ...fieldErrors, port: undefined };
									}}
								/>
								{#if fieldErrors.port}
									<p id="rustdesk-relay-port-error" class="field-error" role="alert">
										{fieldErrors.port}
									</p>
								{/if}
								<p id="rustdesk-relay-port-hint" class="field-hint">
									ID/rendezvous port (1–65535; default {DEFAULT_RUSTDESK_PORT}).
								</p>
							</div>

							<div class="field relay-key-field">
								<label for="rustdesk-relay-key">Server public key</label>
								<input
									id="rustdesk-relay-key"
									type="text"
									autocomplete="off"
									maxlength={RUSTDESK_PUBLIC_KEY_MAX_BYTES}
									placeholder="Public key from id_ed25519.pub"
									bind:value={relayPublicKey}
									disabled={saving}
									aria-invalid={fieldErrors.publicKey ? 'true' : undefined}
									aria-describedby={fieldErrors.publicKey
										? 'rustdesk-relay-key-error rustdesk-relay-key-hint'
										: 'rustdesk-relay-key-hint'}
									oninput={() => {
										if (fieldErrors.publicKey) {
											fieldErrors = { ...fieldErrors, publicKey: undefined };
										}
									}}
								/>
								{#if fieldErrors.publicKey}
									<p id="rustdesk-relay-key-error" class="field-error" role="alert">
										{fieldErrors.publicKey}
									</p>
								{/if}
								<p id="rustdesk-relay-key-hint" class="field-hint">
									Public key from your RustDesk server (not a secret). Required together with host
									and port so endpoints cannot be spoofed onto an unverified server.
								</p>
							</div>
						</div>
					{:else}
						<p class="field-hint" data-rustdesk-relay-unconfigured="true">
							No tenant RustDesk relay is configured. RustDesk will trigger an unapproved
							remote-access alert unless explicitly allowlisted below.
						</p>
					{/if}
				</fieldset>

				<!-- Product allowlist -->
				<fieldset class="panel section-grid relay-fieldset">
					<legend>Approved remote-access products</legend>
					<div class="section-head">
						<p class="field-hint numeric" data-allowlist-count="true">
							{draftAllowed.length.toLocaleString()} of {policy.catalog.length.toLocaleString()} monitored
							products allowlisted · Last updated {formatDateTime(policy.updated_ms)}
						</p>
						<div class="head-actions">
							{#if draftAllowed.length > 0}
								<button
									type="button"
									class="button button-compact"
									disabled={saving}
									onclick={clearAllowedProducts}
								>
									Clear allowlist
								</button>
							{/if}
						</div>
					</div>

					<div class="field filter-input">
						<label for="remote-access-product-filter">Filter monitored products</label>
						<input
							id="remote-access-product-filter"
							type="search"
							autocomplete="off"
							placeholder="Search by product name or ID…"
							bind:value={productFilter}
						/>
					</div>

					<div class="catalog-grid" data-remote-access-catalog-list="true">
						{#each filteredCatalog as entry (entry.product_id)}
							{const checked = $derived(allowedSet.has(entry.product_id))}
							<label
								class={['product-card', checked && 'product-card-selected']}
								data-catalog-product={entry.product_id}
							>
								<input
									type="checkbox"
									{checked}
									disabled={saving}
									onchange={(event) =>
										toggleProduct(
											entry.product_id,
											(event.currentTarget as HTMLInputElement).checked
										)}
								/>
								<span class="product-card-body">
									<span class="product-card-title">
										<span>{entry.display_name}</span>
										<code>{entry.product_id}</code>
									</span>
									{#if entry.supports_tenant_relay_exception}
										<span class="field-hint">
											Allowed automatically when pointing at your configured tenant relay. While you
											have one configured, every other relay is reported, also with this selected.
											Without one, selecting it allows RustDesk on any relay.
										</span>
									{/if}
								</span>
							</label>
						{:else}
							<p class="text-muted">No monitored products match “{productFilter}”.</p>
						{/each}
					</div>
				</fieldset>

				<div class="form-actions">
					<button
						type="submit"
						class="button button-primary"
						disabled={saving || !hasUnsavedChanges}
						data-save-remote-access-policy="true"
					>
						{saving ? 'Saving policy…' : 'Save remote-access policy'}
					</button>
					<button
						type="button"
						class="button"
						disabled={saving || !hasUnsavedChanges}
						onclick={resetDraft}
					>
						Reset changes
					</button>
				</div>
			</form>
		{:else}
			<!-- Read-only view for technicians, auditors, and archived tenants -->
			<section class="panel section-grid" aria-labelledby="ro-rustdesk-heading">
				<div class="section-head">
					<h3 id="ro-rustdesk-heading">Tenant RustDesk relay identity</h3>
					{#if policy.rustdesk_relay}
						<span class="badge badge-ok">Configured</span>
					{:else}
						<span class="badge">Not configured</span>
					{/if}
				</div>
				<p class="field-hint">
					RustDesk pointed at this tenant’s configured relay is allowed by default. Unknown or
					mismatched relays are never trusted automatically.
				</p>
				{#if policy.rustdesk_relay}
					<dl class="kv-grid" data-ro-rustdesk-relay="true">
						<div class="kv-item">
							<dt class="kv-label">Relay host</dt>
							<dd class="kv-value"><code>{policy.rustdesk_relay.host}</code></dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Port</dt>
							<dd class="kv-value numeric"><code>{policy.rustdesk_relay.port}</code></dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Server public key</dt>
							<dd class="kv-value"><code>{policy.rustdesk_relay.public_key}</code></dd>
						</div>
					</dl>
				{:else}
					<p class="text-muted" data-rustdesk-relay-unconfigured="true">
						No tenant RustDesk relay is configured.
					</p>
				{/if}
			</section>

			<section class="panel section-grid" aria-labelledby="ro-catalog-heading">
				<div class="section-head">
					<h3 id="ro-catalog-heading">Monitored remote-access products</h3>
					<p class="field-hint numeric" data-allowlist-count="true">
						{policy.allowed_products.length.toLocaleString()} of
						{policy.catalog.length.toLocaleString()} allowlisted · Updated
						{formatDateTime(policy.updated_ms)}
					</p>
				</div>

				<div class="field filter-input">
					<label for="remote-access-ro-filter">Filter monitored products</label>
					<input
						id="remote-access-ro-filter"
						type="search"
						autocomplete="off"
						placeholder="Search by product name or ID…"
						bind:value={productFilter}
					/>
				</div>

				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div class="table-scroll" role="region" aria-labelledby="ro-catalog-heading" tabindex="0">
					<table class="data-table" data-remote-access-readonly-table="true">
						<thead>
							<tr>
								<th scope="col">Product</th>
								<th scope="col">Catalog ID</th>
								<th scope="col">Tenant policy</th>
							</tr>
						</thead>
						<tbody>
							{#each filteredCatalog as entry (entry.product_id)}
								{const allowed = $derived(allowedSet.has(entry.product_id))}
								<tr data-catalog-product={entry.product_id}>
									<th scope="row">{entry.display_name}</th>
									<td><code>{entry.product_id}</code></td>
									<td>
										{#if allowed}
											<span class="badge badge-ok">Allowlisted</span>
										{:else if entry.supports_tenant_relay_exception && policy.rustdesk_relay !== null}
											<span class="badge badge-info">Allowed on tenant relay</span>
										{:else}
											<span class="badge badge-warn">Alert if detected</span>
										{/if}
									</td>
								</tr>
							{:else}
								<tr>
									<td colspan="3" class="text-muted">
										No monitored products match “{productFilter}”.
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			</section>
		{/if}
	{/if}
</section>

<style>
	.section-grid {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.85rem;
		min-width: 0;
	}

	.section-head {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-start;
		justify-content: space-between;
		gap: 0.75rem;
		min-width: 0;
	}

	.section-head h2 {
		margin: 0 0 0.25rem;
		font-size: 1.125rem;
		overflow-wrap: anywhere;
	}

	.section-head h3 {
		margin: 0;
		font-size: 1rem;
		overflow-wrap: anywhere;
	}

	.head-actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.5rem;
	}

	/* A block, not one more nested grid: WebKit measures nested grids again at every level, and as a grid each
	   keystroke in the product filter took it 240 to 380 ms (4 ms as a block). */
	.relay-fieldset {
		display: block;
		margin: 0;
		min-inline-size: 0;
	}

	.relay-fieldset > :not(legend) + * {
		margin-top: 0.85rem;
	}

	.relay-fieldset legend {
		padding: 0 0.375rem;
		font-size: 1rem;
		font-weight: 600;
		color: var(--ink);
	}

	.relay-fields {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 15rem), 1fr));
		gap: 0.85rem;
		min-width: 0;
	}

	.relay-port-field {
		max-width: 14rem;
	}

	.relay-key-field {
		grid-column: 1 / -1;
	}

	.relay-key-field input {
		font-family: var(--font-mono);
		font-size: 0.875rem;
	}

	.filter-input {
		max-width: 24rem;
	}

	.catalog-grid {
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(min(100%, 16rem), 1fr));
		gap: 0.6rem;
		min-width: 0;
	}

	.product-card {
		display: flex;
		align-items: flex-start;
		gap: 0.625rem;
		min-height: 2.5rem;
		padding: 0.65rem 0.75rem;
		border: 1px solid var(--line-strong);
		border-radius: var(--radius-control);
		background-color: var(--surface);
		color: var(--ink);
		cursor: pointer;
		min-width: 0;
	}

	.product-card:hover {
		background-color: var(--accent-soft);
	}

	.product-card-selected {
		border-color: var(--accent);
		background-color: var(--accent-soft);
	}

	/* Keep WCAG AA contrast on accent-soft (ink on accent-soft: 14.54 light / 12.33 dark). */
	.product-card:hover .field-hint,
	.product-card-selected .field-hint {
		color: var(--ink);
	}

	.product-card input[type='checkbox'] {
		margin-top: 0.2rem;
		width: 1.125rem;
		height: 1.125rem;
		flex: 0 0 auto;
		accent-color: var(--accent);
	}

	.product-card-body {
		display: grid;
		gap: 0.25rem;
		min-width: 0;
	}

	.product-card-title {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		gap: 0.35rem 0.5rem;
		font-size: 0.875rem;
		font-weight: 600;
		overflow-wrap: anywhere;
	}

	.product-card-title code {
		font-size: 0.75rem;
		font-weight: 400;
		color: var(--muted);
	}

	.product-card:hover .product-card-title code,
	.product-card-selected .product-card-title code {
		color: var(--ink);
	}

	.form-actions {
		display: flex;
		flex-wrap: wrap;
		gap: 0.6rem;
	}

	.button-compact {
		min-height: 2.25rem;
		padding: 0.2rem 0.7rem;
		font-size: 0.8125rem;
	}

	.numeric {
		font-variant-numeric: tabular-nums;
	}
</style>
