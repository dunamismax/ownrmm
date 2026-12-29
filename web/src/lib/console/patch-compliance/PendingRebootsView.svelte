<script lang="ts">
	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';
	import type {
		DeviceRing,
		PendingRebootDeviceRow,
		PendingRebootsResponse,
		SiteInfo
	} from '#lib/api/types.ts';
	import { ConsoleApiError, RequestCancelledError } from '../api.ts';
	import { formatElapsedFrom } from '../compliance.ts';
	import { badgeClass, deviceStatus, formatDateTime, ringLabel, shortId } from '../format.ts';
	import {
		pendingRebootCauseLabel,
		pendingRebootReasonLabel,
		RESTART_NOT_OBSERVED_GUIDANCE,
		restartPolicyLabel,
		restartProblemMeta,
		restartStateMeta
	} from '../patch-compliance.ts';
	import { consoleStore } from '../store.svelte.ts';
	import { RINGS } from '../update-policy.ts';

	const PAGE_LIMIT = 100;

	let {
		initialTenantId = '',
		initialSiteId = '',
		initialRing = '',
		initialQuery = ''
	}: {
		initialTenantId?: string;
		initialSiteId?: string;
		initialRing?: DeviceRing | '';
		initialQuery?: string;
	} = $props();

	let tenantFilter = $state<string>('');
	let siteFilter = $state<string>('');
	let ringFilter = $state<DeviceRing | ''>('');
	let searchInput = $state<string>('');
	let appliedQuery = $state<string>('');
	let initialized = $state(false);

	let tenantSites = $state.raw<SiteInfo[]>([]);
	let response = $state.raw<PendingRebootsResponse | null>(null);
	let devices = $state.raw<PendingRebootDeviceRow[]>([]);
	let nextCursor = $state<string | null>(null);
	let loading = $state(false);
	let loadingMore = $state(false);
	let errorMessage = $state<string | null>(null);

	let activeController: AbortController | null = null;
	let requestSeq = 0;
	let sitesTurn = 0;

	const tenants = $derived(consoleStore.tenants);
	const selectedTenantRecord = $derived(
		consoleStore.tenants.find((t) => t.tenant_id === consoleStore.selectedTenantId) ?? null
	);
	const hasActiveFilters = $derived(
		tenantFilter !== '' || siteFilter !== '' || ringFilter !== '' || appliedQuery !== ''
	);

	onMount(() => {
		tenantFilter = initialTenantId;
		siteFilter = initialSiteId;
		ringFilter = initialRing;
		searchInput = initialQuery;
		appliedQuery = initialQuery;
		initialized = true;
		return () => {
			activeController?.abort();
		};
	});

	$effect(() => {
		if (!initialized || consoleStore.status !== 'signed_in') {
			tenantSites = [];
			return;
		}
		const t = tenantFilter;
		if (t === '') {
			tenantSites = [];
			return;
		}
		void loadSites(t);
	});

	$effect(() => {
		if (!initialized) return;
		if (consoleStore.status !== 'signed_in') {
			activeController?.abort();
			activeController = null;
			response = null;
			devices = [];
			nextCursor = null;
			loading = false;
			loadingMore = false;
			errorMessage = null;
			return;
		}
		const t = tenantFilter;
		const s = siteFilter;
		const r = ringFilter;
		const q = appliedQuery;
		void loadReboots({
			tenantId: t,
			siteId: s,
			ring: r,
			q,
			after: undefined,
			append: false
		});
	});

	async function loadSites(forTenant: string) {
		const mine = ++sitesTurn;
		try {
			const page = await consoleStore.api.listSites(forTenant);
			if (mine === sitesTurn) tenantSites = page.items;
		} catch {
			if (mine === sitesTurn) tenantSites = [];
		}
	}

	async function loadReboots(opts: {
		tenantId: string;
		siteId: string;
		ring: DeviceRing | '';
		q: string;
		after: string | undefined;
		append: boolean;
	}) {
		if (!opts.append) activeController?.abort();
		const controller = new AbortController();
		if (!opts.append) activeController = controller;
		const seq = ++requestSeq;
		if (opts.append) {
			loadingMore = true;
		} else {
			loading = true;
			errorMessage = null;
		}

		try {
			const next =
				opts.tenantId !== ''
					? await consoleStore.api.getTenantPendingReboots(
							opts.tenantId,
							{
								siteId: opts.siteId || undefined,
								ring: opts.ring || undefined,
								q: opts.q || undefined,
								after: opts.after,
								limit: PAGE_LIMIT
							},
							controller.signal
						)
					: await consoleStore.api.getFleetPendingReboots(
							{
								siteId: opts.siteId || undefined,
								ring: opts.ring || undefined,
								q: opts.q || undefined,
								after: opts.after,
								limit: PAGE_LIMIT
							},
							controller.signal
						);
			if (seq !== requestSeq) return;
			response = next;
			if (opts.append) {
				const seen = new Set(devices.map((d) => d.device_id));
				devices = [...devices, ...next.devices.filter((d) => !seen.has(d.device_id))];
			} else {
				devices = next.devices;
			}
			nextCursor = next.next_cursor;
		} catch (error) {
			if (error instanceof RequestCancelledError || seq !== requestSeq) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			errorMessage =
				error instanceof ConsoleApiError ? error.message : 'Could not load pending reboots.';
		} finally {
			if (seq === requestSeq) {
				loading = false;
				loadingMore = false;
			}
		}
	}

	function handleTenantSelect(event: Event) {
		tenantFilter = (event.currentTarget as HTMLSelectElement).value;
		siteFilter = '';
	}

	function handleSiteSelect(event: Event) {
		siteFilter = (event.currentTarget as HTMLSelectElement).value;
	}

	function handleRingSelect(event: Event) {
		ringFilter = (event.currentTarget as HTMLSelectElement).value as DeviceRing | '';
	}

	function handleSearchSubmit(event: Event) {
		event.preventDefault();
		appliedQuery = searchInput.trim();
	}

	function clearSearch() {
		searchInput = '';
		appliedQuery = '';
	}

	function resetFilters() {
		tenantFilter = '';
		siteFilter = '';
		ringFilter = '';
		searchInput = '';
		appliedQuery = '';
	}

	function refreshNow() {
		void loadReboots({
			tenantId: tenantFilter,
			siteId: siteFilter,
			ring: ringFilter,
			q: appliedQuery,
			after: undefined,
			append: false
		});
	}

	function loadMore() {
		if (!nextCursor || loadingMore || loading) return;
		void loadReboots({
			tenantId: tenantFilter,
			siteId: siteFilter,
			ring: ringFilter,
			q: appliedQuery,
			after: nextCursor,
			append: true
		});
	}
</script>

<div
	class="reboots-view"
	data-pending-reboots-page="true"
	data-loading={loading ? 'true' : 'false'}
>
	<div class="sub-head">
		<p class="text-muted">
			Every PC whose patch report or heartbeat says a restart is needed. PCs where Windows accepted
			a restart request and did not restart are listed first so somebody can restart them.
		</p>
		<div class="head-actions">
			<button type="button" class="button" onclick={refreshNow} disabled={loading}>
				{loading ? 'Refreshing…' : 'Refresh'}
			</button>
		</div>
	</div>

	{#if selectedTenantRecord?.archived && tenantFilter !== selectedTenantRecord.tenant_id}
		<div class="notice notice-info" role="status">
			Archived tenant <strong>{selectedTenantRecord.name}</strong> is excluded from the active fleet
			list.
			<button
				type="button"
				class="button button-inline"
				onclick={() => {
					tenantFilter = selectedTenantRecord.tenant_id;
					siteFilter = '';
				}}
			>
				Inspect archived tenant
			</button>
		</div>
	{/if}

	{#if errorMessage}
		<div class="notice notice-critical" role="alert">{errorMessage}</div>
	{/if}

	{#if response && response.restart_not_observed_count > 0}
		<div class="notice notice-critical" role="alert" data-testid="restart-not-observed-banner">
			<strong>
				{response.restart_not_observed_count.toLocaleString()}
				{response.restart_not_observed_count === 1 ? 'PC needs' : 'PCs need'} a manual restart:
			</strong>
			{RESTART_NOT_OBSERVED_GUIDANCE}
		</div>
	{/if}

	<!-- Summary cards -->
	{#if response}
		<div class="summary-strip" role="status" aria-live="polite">
			<div class="panel summary-card">
				<span class="field-hint">Pending reboots in scope</span>
				<span class="summary-value numeric" data-testid="pending-reboots-total">
					{response.total_matching.toLocaleString()}
				</span>
			</div>
			<div class="panel summary-card">
				<span class="field-hint">Restart not observed (action needed)</span>
				<span class="summary-value numeric" data-testid="pending-reboots-not-observed">
					{response.restart_not_observed_count.toLocaleString()}
				</span>
			</div>
			<div class="panel summary-card">
				<span class="field-hint">Evaluated</span>
				<span class="summary-time numeric">{formatDateTime(response.evaluated_at_ms)}</span>
			</div>
		</div>
	{/if}

	<!-- Filter bar -->
	<section class="panel section-grid" aria-labelledby="reboots-filters-heading">
		<div class="section-head">
			<h2 id="reboots-filters-heading">Filters</h2>
			{#if hasActiveFilters}
				<button
					type="button"
					class="button"
					onclick={resetFilters}
					data-reboots-reset-filters="true"
				>
					Reset filters
				</button>
			{/if}
		</div>

		<div class="filter-bar">
			<div class="field">
				<label for="reboots-tenant-filter">Tenant</label>
				<select id="reboots-tenant-filter" value={tenantFilter} onchange={handleTenantSelect}>
					<option value="">All authorized tenants</option>
					{#each tenants as tenant (tenant.tenant_id)}
						<option value={tenant.tenant_id}>
							{tenant.name}{tenant.archived ? ' (archived)' : ''}
						</option>
					{/each}
				</select>
			</div>

			{#if tenantFilter !== ''}
				<div class="field">
					<label for="reboots-site-filter">Site</label>
					<select id="reboots-site-filter" value={siteFilter} onchange={handleSiteSelect}>
						<option value="">All sites ({tenantSites.length})</option>
						{#each tenantSites as site (site.id)}
							<option value={site.id}>{site.name}</option>
						{/each}
					</select>
				</div>
			{/if}

			<div class="field">
				<label for="reboots-ring-filter">Ring</label>
				<select id="reboots-ring-filter" value={ringFilter} onchange={handleRingSelect}>
					<option value="">All rings</option>
					{#each RINGS as ring (ring)}
						<option value={ring}>{ringLabel(ring)}</option>
					{/each}
				</select>
			</div>

			<form class="search-form" onsubmit={handleSearchSubmit}>
				<div class="field">
					<label for="reboots-hostname-search">Hostname</label>
					<div class="search-row">
						<input
							id="reboots-hostname-search"
							type="search"
							maxlength="64"
							placeholder="Substring match…"
							bind:value={searchInput}
						/>
						<button type="submit" class="button">Search</button>
						{#if appliedQuery !== ''}
							<button type="button" class="button" onclick={clearSearch}>Clear</button>
						{/if}
					</div>
				</div>
			</form>
		</div>
	</section>

	<!-- Pending reboots table -->
	<section class="section-grid" aria-labelledby="reboots-list-heading">
		<div class="section-head">
			<h2 id="reboots-list-heading">Devices needing a restart</h2>
			<p class="field-hint numeric" role="status" aria-live="polite">
				{#if loading}
					Loading pending reboots…
				{:else if response}
					Showing {devices.length.toLocaleString()} of {response.total_matching.toLocaleString()}
					{response.total_matching === 1 ? 'device' : 'devices'}{nextCursor
						? ' (more available)'
						: ''}
				{/if}
			</p>
		</div>

		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<div class="table-scroll" role="region" aria-labelledby="reboots-list-heading" tabindex="0">
			<table class="data-table" data-pending-reboots-table="true">
				<thead>
					<tr>
						<th scope="col">Device</th>
						<th scope="col">Restart state &amp; problem</th>
						<th scope="col">Pending since &amp; source</th>
						<th scope="col">Cause &amp; policy</th>
						<th scope="col" class="numeric">Snoozes &amp; sessions</th>
					</tr>
				</thead>
				<tbody>
					{#each devices as device (device.device_id)}
						{const conn = $derived(deviceStatus({ connected: device.connected }))}
						{const rState = $derived(restartStateMeta(device.wu75_state))}
						{const problemMeta = $derived(
							device.problem ? restartProblemMeta(device.problem) : null
						)}
						<tr
							data-pending-reboot-row={device.device_id}
							data-reboot-problem={device.problem ?? 'none'}
						>
							<th scope="row">
								<div class="cell-stack">
									<a
										href="{resolve('/devices/[tenantId]/[deviceId]', {
											tenantId: device.tenant_id,
											deviceId: device.device_id
										})}?tab=updates"
									>
										{device.hostname ?? `Unnamed (${shortId(device.device_id)})`}
									</a>
									<div class="cell-meta">
										<span class={badgeClass(conn.tone)}>{conn.label}</span>
										<span class="text-muted">{ringLabel(device.ring)}</span>
									</div>
									<span class="field-hint">{device.tenant_name} · {device.site_name}</span>
								</div>
							</th>
							<td>
								<div class="cell-stack">
									<div class="cell-meta">
										{#if problemMeta}
											<span class={badgeClass(problemMeta.tone)}>{problemMeta.label}</span>
										{/if}
										<span class={badgeClass(rState.tone)}>{rState.label}</span>
									</div>
									{#if problemMeta}
										<span class="reason-text">{problemMeta.guidance}</span>
									{/if}
									{#if device.until_ms !== null}
										<span class="field-hint numeric">
											{device.wu75_state === 'snoozed' ? 'Snoozed until' : 'Deadline'}:
											{formatDateTime(device.until_ms)}
										</span>
									{/if}
								</div>
							</td>
							<td>
								<div class="cell-stack">
									<span class="numeric">
										{#if device.since_ms !== null && response}
											{formatDateTime(device.since_ms)}
											<span class="text-muted">
												({formatElapsedFrom(device.since_ms, response.evaluated_at_ms)})
											</span>
										{:else}
											Time unknown
										{/if}
									</span>
									<span class="field-hint">
										{[
											device.reported_by_patch_report ? 'Patch report' : null,
											device.reported_by_heartbeat ? 'Heartbeat' : null
										]
											.filter((s) => s !== null)
											.join(' · ')}
									</span>
									{#if device.reasons.length > 0}
										<span class="field-hint">
											Reasons: {device.reasons.map(pendingRebootReasonLabel).join(', ')}
										</span>
									{/if}
								</div>
							</td>
							<td>
								<div class="cell-stack">
									<span>{pendingRebootCauseLabel(device.cause)}</span>
									<span class="field-hint">{restartPolicyLabel(device.restart_policy)}</span>
								</div>
							</td>
							<td class="numeric">
								<div class="cell-stack numeric-end">
									<span>{device.snoozes_used.toLocaleString()} snoozes used</span>
									{#if device.signed_in !== null || device.away !== null}
										<span class="field-hint">
											{device.signed_in ?? 0} signed in · {device.away ?? 0} away
										</span>
									{/if}
								</div>
							</td>
						</tr>
					{:else}
						<tr>
							<td colspan="5" class="text-muted">
								{loading
									? 'Loading pending reboots…'
									: 'No devices in scope currently need a restart.'}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>

		{#if nextCursor}
			<div class="pager-row">
				<button type="button" class="button" onclick={loadMore} disabled={loadingMore || loading}>
					{loadingMore ? 'Loading more…' : 'Load more devices'}
				</button>
			</div>
		{/if}
	</section>
</div>

<style>
	.reboots-view {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1.25rem;
		min-width: 0;
	}

	.sub-head {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-start;
		justify-content: space-between;
		gap: 1rem;
	}

	.sub-head p {
		margin: 0;
		max-width: 56rem;
	}

	.head-actions {
		display: flex;
		gap: 0.5rem;
	}

	.summary-strip {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(13rem, 1fr));
		gap: 0.75rem;
	}

	.summary-card {
		display: grid;
		gap: 0.25rem;
	}

	.summary-value {
		font-size: 1.5rem;
		font-weight: 700;
		line-height: 1.2;
	}

	.summary-time {
		font-size: 0.9375rem;
		font-weight: 600;
	}

	.section-grid {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.85rem;
		min-width: 0;
	}

	.section-head {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		justify-content: space-between;
		gap: 0.75rem;
	}

	.section-head h2 {
		margin: 0;
		font-size: 1.125rem;
	}

	.filter-bar {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-end;
		gap: 0.85rem;
	}

	.filter-bar .field {
		min-width: 11rem;
		flex: 1 1 11rem;
	}

	.search-form {
		flex: 1 1 16rem;
	}

	.search-row {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
	}

	.search-row input {
		flex: 1 1 10rem;
		min-width: 0;
	}

	.cell-stack {
		display: grid;
		gap: 0.2rem;
	}

	.numeric-end {
		justify-items: end;
	}

	.cell-meta {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.4rem;
		font-size: 0.8125rem;
	}

	.reason-text {
		font-size: 0.8125rem;
		color: var(--muted);
		white-space: normal;
		overflow-wrap: anywhere;
	}

	.button-inline {
		margin-left: 0.75rem;
		min-height: 2rem;
		padding: 0.2rem 0.75rem;
	}

	.pager-row {
		display: flex;
		justify-content: flex-start;
	}
</style>
