<script lang="ts">
	import { resolve } from '$app/paths';
	import type {
		CreatedSigningRequest,
		Exception,
		PolicyStatementResponse,
		TenantProtectionStatus
	} from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import { formatDateTime, shortId } from '#lib/console/format.ts';
	import {
		describeProtectionSigningError,
		exceptionKey,
		formatCanonicalSettingName,
		formatExceptionValue,
		formatProtectionSetting,
		protectionListWarnings,
		resignTenantExceptions,
		shorterTenantExceptions
	} from '#lib/console/protection.ts';
	import PcExceptionSigner from '#lib/console/protection/PcExceptionSigner.svelte';
	import SignPanel from '#lib/console/signing/SignPanel.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	// Tenant protection-floor dashboard, exceptions list lifecycle, refusing/awaiting/raised PCs
	// (MT-286, MT-288, PF-3, PF-5, PF-13, PF-17, PF-22, Q-155).
	let {
		tenantId,
		canManageExceptions,
		canSignPcStatements
	}: {
		tenantId: string;
		canManageExceptions: boolean;
		canSignPcStatements: boolean;
	} = $props();

	type PcSigningTarget = {
		deviceId: string;
		hostname: string | null;
		policySha256: string;
		settingNames: string[];
	};

	let status = $state.raw<TenantProtectionStatus | null>(null);
	let loading = $state(false);
	let loadError = $state<string | null>(null);
	let actionNotice = $state<string | null>(null);
	let actionError = $state<string | null>(null);
	let preparingList = $state(false);
	let listSigningRequest = $state.raw<CreatedSigningRequest | null>(null);
	let listActionLabel = $state<string>('');
	let pcTarget = $state.raw<PcSigningTarget | null>(null);
	let loadSeq = 0;

	const warnings = $derived(
		status !== null ? protectionListWarnings(status.exceptions_list, Date.now()) : []
	);
	const list = $derived(status?.exceptions_list ?? null);
	const removableItemCount = $derived(
		list === null ? 0 : list.items.filter((entry) => !entry.needed || entry.expired).length
	);

	$effect(() => {
		const activeTenant = tenantId;
		listSigningRequest = null;
		pcTarget = null;
		actionNotice = null;
		actionError = null;
		void load(activeTenant);
	});

	async function load(activeTenant: string) {
		const seq = ++loadSeq;
		loading = true;
		loadError = null;
		try {
			const read = await consoleStore.api.getTenantProtectionStatus(activeTenant);
			if (seq !== loadSeq) return;
			status = read;
		} catch (error) {
			if (seq !== loadSeq || error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			loadError =
				error instanceof ConsoleApiError
					? error.message
					: 'Could not load tenant protection-floor status.';
		} finally {
			if (seq === loadSeq) loading = false;
		}
	}

	async function prepareTenantList(exceptions: Exception[], label: string) {
		if (!canManageExceptions || preparingList) return;
		preparingList = true;
		actionError = null;
		actionNotice = null;
		listActionLabel = label;
		try {
			listSigningRequest = await consoleStore.api.prepareProtectionExceptions(tenantId, {
				exceptions
			});
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError) {
				return;
			}
			if (error instanceof ConsoleApiError && error.status === 401) return;
			actionError =
				error instanceof ConsoleApiError
					? describeProtectionSigningError(error)
					: 'Could not prepare the protection exceptions signing request.';
		} finally {
			preparingList = false;
		}
	}

	async function applyTenantList(): Promise<() => void> {
		if (!listSigningRequest) return () => {};
		const response = await consoleStore.api.applyProtectionExceptions(
			tenantId,
			listSigningRequest.id
		);
		const label = listActionLabel;
		return () => {
			listSigningRequest = null;
			actionError = null;
			actionNotice = `${label} stored (${response.exception_count} ${response.exception_count === 1 ? 'exception' : 'exceptions'}, signed by key ${response.key_id}, expires ${formatDateTime(response.expires_ms)}).`;
			void load(tenantId);
		};
	}

	function handlePcStatementApplied(response: PolicyStatementResponse) {
		const host = pcTarget?.hostname ?? (pcTarget ? shortId(pcTarget.deviceId) : 'this PC');
		pcTarget = null;
		actionError = null;
		actionNotice = `Attached signed per-PC exception statement (${response.exception_count} ${response.exception_count === 1 ? 'item' : 'items'}, key ${response.key_id}) to ${host}. The server will re-push the policy now.`;
		void load(tenantId);
	}
</script>

<div class="section-grid" data-testid="protection-floor-panel">
	<section class="panel section-grid" aria-labelledby="protection-overview-heading">
		<div class="heading-row">
			<div>
				<h2 id="protection-overview-heading">Protection floor &amp; signed exceptions</h2>
				<p class="text-muted">
					In signed-script mode, each PC keeps its own protection floor and refuses policy changes
					that weaken protection unless an operator signs covering exceptions.
				</p>
			</div>
			<div class="row-actions">
				<button type="button" class="button" disabled={loading} onclick={() => void load(tenantId)}>
					{loading ? 'Refreshing…' : 'Refresh'}
				</button>
			</div>
		</div>

		{#if loadError}
			<div class="notice notice-critical" role="alert">{loadError}</div>
		{/if}
		{#if actionError}
			<div class="notice notice-critical" role="alert">{actionError}</div>
		{/if}
		{#if actionNotice}
			<div class="notice notice-ok" role="status" data-testid="protection-action-notice">
				{actionNotice}
			</div>
		{/if}

		{#if loading && status === null}
			<p class="text-muted" role="status">Loading protection-floor status…</p>
		{:else if status !== null}
			{#if !status.signed_script_mode}
				<div class="notice notice-info" role="status" data-testid="protection-unsigned-mode">
					This tenant is not in signed-script mode. Policies can weaken without signed exceptions.
					Enable signed-script mode on <a href={resolve('/scripts')}>Scripts (Signing keys)</a> to enforce
					the protection floor.
				</div>
			{/if}

			<dl class="kv-grid">
				<div class="kv-item">
					<dt class="kv-label">Signed-script mode</dt>
					<dd class="kv-value">
						<span class={['badge', status.signed_script_mode ? 'badge-ok' : '']}>
							{status.signed_script_mode ? 'Enabled' : 'Disabled'}
						</span>
					</dd>
				</div>
				<div class="kv-item">
					<dt class="kv-label">Protected against weakening</dt>
					<dd class="kv-value numeric" data-testid="protection-enforced-summary">
						<strong>{status.protection_enforced_count.toLocaleString()}</strong> of
						{status.active_device_count.toLocaleString()} active
						{status.active_device_count === 1 ? 'PC' : 'PCs'}
					</dd>
				</div>
				<div class="kv-item">
					<dt class="kv-label">Refusing policy (below floor)</dt>
					<dd class="kv-value numeric" data-testid="protection-refusing-count">
						{status.refusing_device_count.toLocaleString()}
					</dd>
				</div>
				<div class="kv-item">
					<dt class="kv-label">Awaiting initial signature</dt>
					<dd class="kv-value numeric" data-testid="protection-awaiting-count">
						{status.awaiting_signature_device_count.toLocaleString()}
					</dd>
				</div>
				<div class="kv-item">
					<dt class="kv-label">Enforcing raised settings</dt>
					<dd class="kv-value numeric" data-testid="protection-raised-count">
						{status.raised_device_count.toLocaleString()}
					</dd>
				</div>
			</dl>

			{#each warnings as warning (warning.kind)}
				<div
					class={['notice', warning.tone === 'critical' ? 'notice-critical' : 'notice-warn']}
					role="alert"
					data-testid={`protection-warning-${warning.kind}`}
				>
					<div class="warning-body">
						<p>
							<strong>{warning.title}:</strong>
							{warning.detail}
						</p>
						{#if canManageExceptions && list !== null}
							<div class="row-actions">
								{#if warning.action === 'shorten'}
									<button
										type="button"
										class="button button-primary"
										disabled={preparingList}
										data-testid="protection-shorten-btn"
										onclick={() =>
											void prepareTenantList(
												shorterTenantExceptions(list.items),
												'Shorter protection exceptions list'
											)}
									>
										Sign shorter list (remove {removableItemCount})
									</button>
								{:else}
									<button
										type="button"
										class="button button-primary"
										disabled={preparingList}
										data-testid={`protection-resign-btn-${warning.kind}`}
										onclick={() =>
											void prepareTenantList(
												resignTenantExceptions(list.items),
												'Re-signed protection exceptions list'
											)}
									>
										Re-sign exceptions list
									</button>
								{/if}
							</div>
						{/if}
					</div>
				</div>
			{/each}

			{#if listSigningRequest}
				{#key listSigningRequest.id}
					<SignPanel
						{tenantId}
						request={listSigningRequest}
						subject="protection_exceptions"
						heading="h3"
						use={applyTenantList}
						onclosed={() => {
							listSigningRequest = null;
						}}
					/>
				{/key}
			{/if}
		{/if}
	</section>

	{#if status !== null}
		<!-- Active tenant exceptions list -->
		<section class="panel section-grid" aria-labelledby="tenant-exceptions-heading">
			<div class="heading-row">
				<div>
					<h3 id="tenant-exceptions-heading">Active tenant exceptions list</h3>
					<p class="field-hint">
						Applies to every PC of this tenant. Signed with <code>
							ownrmm-cli signing exceptions
						</code>.
					</p>
				</div>
				{#if canManageExceptions && list !== null}
					<div class="row-actions">
						<button
							type="button"
							class="button"
							disabled={preparingList}
							data-testid="protection-resign-current-btn"
							onclick={() =>
								void prepareTenantList(
									resignTenantExceptions(list.items),
									'Re-signed protection exceptions list'
								)}
						>
							Re-sign current list
						</button>
						{#if removableItemCount > 0}
							<button
								type="button"
								class="button button-primary"
								disabled={preparingList}
								onclick={() =>
									void prepareTenantList(
										shorterTenantExceptions(list.items),
										'Shorter protection exceptions list'
									)}
							>
								Sign shorter list
							</button>
						{/if}
						{#if list.items.length > 0}
							<button
								type="button"
								class="button button-danger"
								disabled={preparingList}
								data-testid="protection-clear-list-btn"
								onclick={() => void prepareTenantList([], 'Empty protection exceptions list')}
							>
								Clear all exceptions
							</button>
						{/if}
					</div>
				{/if}
			</div>

			{#if list === null}
				<p class="text-muted" data-testid="protection-no-list">
					No tenant protection exceptions list is stored yet. All PCs enforcing the protection floor
					hold every setting at or above their floor.
				</p>
			{:else}
				<dl class="kv-grid" data-testid="protection-list-meta">
					<div class="kv-item">
						<dt class="kv-label">Signed by</dt>
						<dd class="kv-value">
							{#if list.signer !== null}
								<span class="untrusted">{list.signer}</span>
							{:else}
								<span class="badge badge-critical">Removed key</span>
							{/if}
							<span class="field-hint">key <code>{list.key_id}</code></span>
						</dd>
					</div>
					<div class="kv-item">
						<dt class="kv-label">Signer key status</dt>
						<dd class="kv-value">
							<span class={['badge', list.signer_key_active ? 'badge-ok' : 'badge-critical']}>
								{list.signer_key_active ? 'Active' : 'Removed or key list invalid'}
							</span>
						</dd>
					</div>
					<div class="kv-item">
						<dt class="kv-label">Signed</dt>
						<dd class="kv-value">{formatDateTime(list.signed_ms)}</dd>
					</div>
					<div class="kv-item">
						<dt class="kv-label">Expires</dt>
						<dd class="kv-value">
							{formatDateTime(list.expires_ms)}
							{#if list.expired}
								<span class="badge badge-critical">Expired</span>
							{:else if list.expiring_soon}
								<span class="badge badge-warn">Expiring soon</span>
							{:else}
								<span class="badge badge-ok">Valid</span>
							{/if}
						</dd>
					</div>
				</dl>

				{#if list.items.length === 0}
					<p class="text-muted">
						This signed list allows zero exceptions (all prior tenant-wide exceptions were removed).
					</p>
				{:else}
					<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
					<div
						class="table-scroll"
						role="region"
						aria-labelledby="tenant-exceptions-heading"
						tabindex="0"
						data-testid="protection-exceptions-table"
					>
						<table class="data-table">
							<thead>
								<tr>
									<th scope="col">Setting</th>
									<th scope="col">Allowed value</th>
									<th scope="col">Ends</th>
									<th scope="col">Status</th>
								</tr>
							</thead>
							<tbody>
								{#each list.items as entry (exceptionKey(entry.item))}
									<tr>
										<th scope="row" class="wrap-cell">
											<div>{formatProtectionSetting(entry.item.family, entry.item.setting)}</div>
											<div class="field-hint">
												<code>{entry.item.family}.{entry.item.setting}</code>
											</div>
										</th>
										<td class="wrap-cell untrusted">
											<code>{formatExceptionValue(entry.item)}</code>
										</td>
										<td>
											{#if entry.item.until_ms !== undefined && entry.item.until_ms !== null}
												{formatDateTime(entry.item.until_ms)}
											{:else}
												No end date
											{/if}
										</td>
										<td>
											{#if entry.expired}
												<span class="badge badge-critical">Expired</span>
											{:else if entry.needed}
												<span class="badge badge-ok">Needed</span>
											{:else}
												<span class="badge badge-warn">No longer needed</span>
											{/if}
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				{/if}
			{/if}
		</section>

		{#if pcTarget !== null}
			<PcExceptionSigner
				{tenantId}
				deviceId={pcTarget.deviceId}
				hostname={pcTarget.hostname}
				policySha256={pcTarget.policySha256}
				settingNames={pcTarget.settingNames}
				onapplied={handlePcStatementApplied}
				onclose={() => {
					pcTarget = null;
				}}
			/>
		{/if}

		<!-- Refusing devices (`below_floor`, PF-3) -->
		<section class="panel section-grid" aria-labelledby="refusing-devices-heading">
			<div>
				<h3 id="refusing-devices-heading">
					PCs refusing policy (below floor) ({status.refusing_device_count.toLocaleString()})
				</h3>
				<p class="field-hint">
					These PCs refused a compiled policy because one or more settings fell below their
					protection floor without a covering signature. Each keeps its last good policy until
					covered by a tenant exceptions list or a one-time per-PC statement.
				</p>
			</div>

			{#if status.refusing_devices.length === 0}
				<p class="text-muted">No PCs are currently refusing their policy as below floor.</p>
			{:else}
				{#if status.refusing_device_count > status.refusing_devices.length}
					<div class="notice notice-info" role="status">
						Showing the first {status.refusing_devices.length} of
						{status.refusing_device_count.toLocaleString()} refusing PCs.
					</div>
				{/if}
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div
					class="table-scroll"
					role="region"
					aria-labelledby="refusing-devices-heading"
					tabindex="0"
					data-testid="protection-refusing-table"
				>
					<table class="data-table">
						<thead>
							<tr>
								<th scope="col">PC</th>
								<th scope="col">Protection floor</th>
								<th scope="col">Refused settings</th>
								<th scope="col">Policy SHA-256</th>
								{#if canSignPcStatements}
									<th scope="col">Action</th>
								{/if}
							</tr>
						</thead>
						<tbody>
							{#each status.refusing_devices as dev (dev.device_id)}
								<tr>
									<th scope="row" class="wrap-cell">
										<a
											href="{resolve('/devices/[tenantId]/[deviceId]', {
												tenantId,
												deviceId: dev.device_id
											})}?tab=policy"
											class="untrusted"
										>
											{dev.hostname ?? `Unnamed (${shortId(dev.device_id)})`}
										</a>
										<div class="field-hint"><code>{dev.device_id}</code></div>
									</th>
									<td>
										{#if dev.enforces_protection}
											<span class="badge badge-ok">Protected against weakening</span>
										{:else}
											<span class="badge">Not enforcing</span>
										{/if}
									</td>
									<td class="wrap-cell">
										{#if dev.refused_check}
											<div>
												Check: <code>{dev.refused_check}</code>{#if dev.refused_detail}
													(<code>{dev.refused_detail}</code>){/if}
											</div>
										{/if}
										{#if dev.refused_settings.length > 0}
											<ul class="setting-list">
												{#each dev.refused_settings as setting (setting)}
													<li>
														{formatCanonicalSettingName(setting)}
														<span class="field-hint"><code>{setting}</code></span>
													</li>
												{/each}
											</ul>
											{#if dev.refused_count > dev.refused_settings.length}
												<p class="field-hint">
													+{dev.refused_count - dev.refused_settings.length} more setting(s)
												</p>
											{/if}
										{:else if !dev.refused_check}
											<span class="text-muted">—</span>
										{/if}
									</td>
									<td class="wrap-cell">
										{#if dev.policy_sha256}
											<code>{shortId(dev.policy_sha256)}</code>
										{:else}
											<span class="text-muted">—</span>
										{/if}
										{#if dev.has_matching_statement}
											<div><span class="badge badge-info">Per-PC statement attached</span></div>
										{/if}
									</td>
									{#if canSignPcStatements}
										<td>
											{#if dev.policy_sha256 !== null}
												<button
													type="button"
													class="button"
													data-testid={`sign-pc-refusing-${dev.device_id}`}
													onclick={() => {
														if (dev.policy_sha256 === null) return;
														pcTarget = {
															deviceId: dev.device_id,
															hostname: dev.hostname,
															policySha256: dev.policy_sha256,
															settingNames: dev.refused_settings
														};
													}}
												>
													Sign per-PC exception
												</button>
											{:else}
												<span class="text-muted">No compiled hash</span>
											{/if}
										</td>
									{/if}
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		</section>

		<!-- Awaiting initial signature devices (MT-286, MT-287 item 2) -->
		<section class="panel section-grid" aria-labelledby="awaiting-devices-heading">
			<div>
				<h3 id="awaiting-devices-heading">
					PCs awaiting initial policy signature ({status.awaiting_signature_device_count.toLocaleString()})
				</h3>
				<p class="field-hint">
					Newly enrolled PCs whose first compiled policy weakens below the built-in floor. The
					server withholds delivery until a tenant exceptions list or per-PC statement covers these
					settings.
				</p>
			</div>

			{#if status.awaiting_signature_devices.length === 0}
				<p class="text-muted">No PCs are waiting for an initial policy signature.</p>
			{:else}
				{#if status.awaiting_signature_device_count > status.awaiting_signature_devices.length}
					<div class="notice notice-info" role="status">
						Showing the first {status.awaiting_signature_devices.length} of
						{status.awaiting_signature_device_count.toLocaleString()} awaiting PCs.
					</div>
				{/if}
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div
					class="table-scroll"
					role="region"
					aria-labelledby="awaiting-devices-heading"
					tabindex="0"
					data-testid="protection-awaiting-table"
				>
					<table class="data-table">
						<thead>
							<tr>
								<th scope="col">PC</th>
								<th scope="col">Protection floor</th>
								<th scope="col">Missing exceptions</th>
								<th scope="col">Policy SHA-256</th>
								{#if canSignPcStatements}
									<th scope="col">Action</th>
								{/if}
							</tr>
						</thead>
						<tbody>
							{#each status.awaiting_signature_devices as dev (dev.device_id)}
								<tr>
									<th scope="row" class="wrap-cell">
										<a
											href="{resolve('/devices/[tenantId]/[deviceId]', {
												tenantId,
												deviceId: dev.device_id
											})}?tab=policy"
											class="untrusted"
										>
											{dev.hostname ?? `Unnamed (${shortId(dev.device_id)})`}
										</a>
										<div class="field-hint"><code>{dev.device_id}</code></div>
									</th>
									<td>
										{#if dev.enforces_protection}
											<span class="badge badge-ok">Protected against weakening</span>
										{:else}
											<span class="badge">Not enforcing</span>
										{/if}
									</td>
									<td class="wrap-cell">
										<ul class="setting-list">
											{#each dev.missing_settings as setting (setting)}
												<li>
													{formatCanonicalSettingName(setting)}
													<span class="field-hint"><code>{setting}</code></span>
												</li>
											{/each}
										</ul>
										{#if dev.missing_count > dev.missing_settings.length}
											<p class="field-hint">
												+{dev.missing_count - dev.missing_settings.length} more setting(s)
											</p>
										{/if}
									</td>
									<td><code>{shortId(dev.policy_sha256)}</code></td>
									{#if canSignPcStatements}
										<td>
											<button
												type="button"
												class="button"
												data-testid={`sign-pc-awaiting-${dev.device_id}`}
												onclick={() => {
													pcTarget = {
														deviceId: dev.device_id,
														hostname: dev.hostname,
														policySha256: dev.policy_sha256,
														settingNames: dev.missing_settings
													};
												}}
											>
												Sign per-PC exception
											</button>
										</td>
									{/if}
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		</section>

		<!-- Raised settings devices (PF-5) -->
		<section class="panel section-grid" aria-labelledby="raised-devices-heading">
			<div>
				<h3 id="raised-devices-heading">
					PCs enforcing raised settings ({status.raised_device_count.toLocaleString()})
				</h3>
				<p class="field-hint">
					These PCs automatically raised settings back to their protection floor (for example, after
					a timed exception expired).
				</p>
			</div>

			{#if status.raised_devices.length === 0}
				<p class="text-muted">No PCs are currently reporting settings raised above their policy.</p>
			{:else}
				{#if status.raised_device_count > status.raised_devices.length}
					<div class="notice notice-info" role="status">
						Showing the first {status.raised_devices.length} of
						{status.raised_device_count.toLocaleString()} PCs with raised settings.
					</div>
				{/if}
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div
					class="table-scroll"
					role="region"
					aria-labelledby="raised-devices-heading"
					tabindex="0"
					data-testid="protection-raised-table"
				>
					<table class="data-table">
						<thead>
							<tr>
								<th scope="col">PC</th>
								<th scope="col">Defender settings raised to floor</th>
								<th scope="col">Windows Update settings raised to floor</th>
							</tr>
						</thead>
						<tbody>
							{#each status.raised_devices as dev (dev.device_id)}
								<tr>
									<th scope="row" class="wrap-cell">
										<a
											href="{resolve('/devices/[tenantId]/[deviceId]', {
												tenantId,
												deviceId: dev.device_id
											})}?tab=policy"
											class="untrusted"
										>
											{dev.hostname ?? `Unnamed (${shortId(dev.device_id)})`}
										</a>
										<div class="field-hint"><code>{dev.device_id}</code></div>
									</th>
									<td class="wrap-cell">
										{#if dev.policy_raised_settings.length > 0}
											<ul class="setting-list">
												{#each dev.policy_raised_settings as setting (setting)}
													<li>
														{formatCanonicalSettingName(setting)}
														<span class="field-hint"><code>{setting}</code></span>
													</li>
												{/each}
											</ul>
										{:else}
											<span class="text-muted">—</span>
										{/if}
									</td>
									<td class="wrap-cell">
										{#if dev.patch_raised_settings.length > 0}
											<ul class="setting-list">
												{#each dev.patch_raised_settings as setting (setting)}
													<li>
														{formatCanonicalSettingName(setting)}
														<span class="field-hint"><code>{setting}</code></span>
													</li>
												{/each}
											</ul>
										{:else}
											<span class="text-muted">—</span>
										{/if}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		</section>
	{/if}
</div>

<style>
	.section-grid {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1.125rem;
		min-width: 0;
	}

	.heading-row {
		display: flex;
		flex-wrap: wrap;
		align-items: start;
		justify-content: space-between;
		gap: 1rem;
	}

	.row-actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.5rem;
	}

	.warning-body {
		display: grid;
		gap: 0.625rem;
	}

	.warning-body p {
		margin: 0;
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

	h2 {
		font-size: 1.25rem;
		font-weight: 650;
		margin: 0;
	}

	h3 {
		font-size: 1.0625rem;
		font-weight: 650;
		margin: 0;
	}
</style>
