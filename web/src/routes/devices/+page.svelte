<script lang="ts">
	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';
	import type { DeviceSummary, FleetDeviceInfo, SiteInfo } from '#lib/api/types.ts';
	import { ConsoleApiError, RequestCancelledError } from '#lib/console/api.ts';
	import ConsoleShell from '#lib/console/ConsoleShell.svelte';
	import {
		badgeClass,
		deviceStatus,
		formatDateTime,
		ringLabel,
		shortId
	} from '#lib/console/format.ts';
	import SignInView from '#lib/console/SignInView.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	const LIVE_POLL_MS = 2_500;

	let ready = $state(false);
	let scope = $state<'tenant' | 'fleet'>('tenant');
	let initialSiteParam = $state<string>('');
	let siteFilter = $state<string>('');
	let includeRevoked = $state(false);
	let liveUpdates = $state(true);

	// Tenant-scoped data
	let sites = $state<SiteInfo[]>([]);
	let tenantDevices = $state<DeviceSummary[]>([]);
	let tenantNextCursor = $state<string | null>(null);

	// Fleet-wide data
	let fleetDevices = $state<FleetDeviceInfo[]>([]);
	let fleetNextCursor = $state<string | null>(null);

	let loading = $state(false);
	let errorMessage = $state<string | null>(null);
	let lastUpdatedAt = $state<string | null>(null);

	let loadSeq = 0;
	let sitesSeq = 0;

	const session = $derived(consoleStore.session);
	const selectedTenantId = $derived(consoleStore.selectedTenantId);
	const effectiveScope = $derived<'tenant' | 'fleet'>(
		scope === 'tenant' && selectedTenantId !== null ? 'tenant' : 'fleet'
	);
	const siteNameById = $derived(new Map(sites.map((site) => [site.id, site.name])));

	const onlineCount = $derived(
		effectiveScope === 'tenant'
			? tenantDevices.filter((d) => d.connected && d.revoked_ms === null).length
			: fleetDevices.filter((d) => d.connected && !d.revoked).length
	);
	const totalLoadedCount = $derived(
		effectiveScope === 'tenant' ? tenantDevices.length : fleetDevices.length
	);

	onMount(() => {
		ready = true;
		const params = new URLSearchParams(window.location.search);
		const siteFromUrl = params.get('site') ?? '';
		if (siteFromUrl !== '') {
			initialSiteParam = siteFromUrl;
			siteFilter = siteFromUrl;
		}
		const viewFromUrl = params.get('view');
		if (viewFromUrl === 'fleet') {
			scope = 'fleet';
		}
		void consoleStore.ensureLoaded({ forceCheck: true });
	});

	// Reload sites when the selected tenant changes.
	$effect(() => {
		if (consoleStore.status !== 'signed_in') {
			sitesSeq += 1;
			loadSeq += 1;
			sites = [];
			siteFilter = '';
			tenantDevices = [];
			tenantNextCursor = null;
			fleetDevices = [];
			fleetNextCursor = null;
			loading = false;
			errorMessage = null;
			lastUpdatedAt = null;
			return;
		}
		const tenantId = selectedTenantId;
		// Clear previous tenant's rows immediately on switch so stale rows never linger.
		sites = [];
		tenantDevices = [];
		tenantNextCursor = null;
		errorMessage = null;
		if (initialSiteParam === '') {
			siteFilter = '';
		}
		if (!tenantId) {
			sitesSeq += 1;
			return;
		}
		void loadSitesForTenant(tenantId);
	});

	// Load devices whenever scope, selected tenant, site filter, or includeRevoked changes.
	$effect(() => {
		if (consoleStore.status !== 'signed_in') return;
		const activeScope = effectiveScope;
		const tenantId = selectedTenantId;
		const siteId = siteFilter;
		const revoked = includeRevoked;

		if (activeScope === 'tenant') {
			if (!tenantId) {
				tenantDevices = [];
				tenantNextCursor = null;
				return;
			}
			tenantDevices = [];
			tenantNextCursor = null;
			void loadTenantDevicesPage(tenantId, siteId, revoked, undefined, false);
		} else {
			fleetDevices = [];
			fleetNextCursor = null;
			void loadFleetDevicesPage(revoked, undefined, false);
		}
	});

	// Live presence polling: strictly read-only GET (never renews session, Q-45), paused when hidden.
	$effect(() => {
		if (consoleStore.status !== 'signed_in' || !liveUpdates) return;
		const activeScope = effectiveScope;
		const tenantId = selectedTenantId;
		const siteId = siteFilter;
		const revoked = includeRevoked;

		const timer = window.setInterval(() => {
			if (document.hidden || loading) return;
			if (activeScope === 'tenant' && tenantId) {
				void loadTenantDevicesPage(tenantId, siteId, revoked, undefined, true);
			} else if (activeScope === 'fleet') {
				void loadFleetDevicesPage(revoked, undefined, true);
			}
		}, LIVE_POLL_MS);
		return () => window.clearInterval(timer);
	});

	async function loadSitesForTenant(tenantId: string) {
		const seq = ++sitesSeq;
		try {
			const page = await consoleStore.api.listSites(tenantId);
			if (seq !== sitesSeq || consoleStore.selectedTenantId !== tenantId) return;
			sites = page.items;
			if (initialSiteParam !== '') {
				if (page.items.some((s) => s.id === initialSiteParam)) {
					siteFilter = initialSiteParam;
				} else {
					siteFilter = '';
				}
				initialSiteParam = '';
			}
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			// Non-fatal: device list still works with site IDs as fallback.
		}
	}

	async function loadTenantDevicesPage(
		tenantId: string,
		siteId: string,
		revoked: boolean,
		after: string | undefined,
		silent: boolean
	) {
		const seq = ++loadSeq;
		if (!silent) {
			loading = true;
			errorMessage = null;
		}
		try {
			const page = await consoleStore.api.listTenantDevices(tenantId, {
				siteId: siteId !== '' ? siteId : undefined,
				includeRevoked: revoked,
				after
			});
			if (
				seq !== loadSeq ||
				effectiveScope !== 'tenant' ||
				consoleStore.selectedTenantId !== tenantId ||
				siteFilter !== siteId ||
				includeRevoked !== revoked
			) {
				return;
			}
			if (after) {
				const seen = new Set(tenantDevices.map((d) => d.id));
				tenantDevices = [...tenantDevices, ...page.items.filter((d) => !seen.has(d.id))];
			} else {
				tenantDevices = page.items;
			}
			tenantNextCursor = page.next_cursor;
			errorMessage = null;
			lastUpdatedAt = new Date().toLocaleTimeString();
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== loadSeq || consoleStore.selectedTenantId !== tenantId) return;
			if (!silent) {
				errorMessage =
					error instanceof ConsoleApiError ? error.message : 'Could not load tenant devices.';
			}
		} finally {
			if (!silent && seq === loadSeq) {
				loading = false;
			}
		}
	}

	async function loadFleetDevicesPage(
		revoked: boolean,
		after: string | undefined,
		silent: boolean
	) {
		const seq = ++loadSeq;
		if (!silent) {
			loading = true;
			errorMessage = null;
		}
		try {
			const page = await consoleStore.api.listFleetDevices({
				includeRevoked: revoked,
				after
			});
			if (seq !== loadSeq || effectiveScope !== 'fleet' || includeRevoked !== revoked) {
				return;
			}
			if (after) {
				const seen = new Set(fleetDevices.map((d) => d.device_id));
				fleetDevices = [...fleetDevices, ...page.items.filter((d) => !seen.has(d.device_id))];
			} else {
				fleetDevices = page.items;
			}
			fleetNextCursor = page.next_cursor;
			errorMessage = null;
			lastUpdatedAt = new Date().toLocaleTimeString();
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== loadSeq) return;
			if (!silent) {
				errorMessage =
					error instanceof ConsoleApiError && error.status === 409
						? 'Your account is assigned to more than 50 active tenants. Select a specific tenant to browse its devices.'
						: error instanceof ConsoleApiError
							? error.message
							: 'Could not load fleet devices.';
			}
		} finally {
			if (!silent && seq === loadSeq) {
				loading = false;
			}
		}
	}

	function handleManualRefresh() {
		if (effectiveScope === 'tenant' && selectedTenantId) {
			void loadTenantDevicesPage(selectedTenantId, siteFilter, includeRevoked, undefined, false);
		} else {
			void loadFleetDevicesPage(includeRevoked, undefined, false);
		}
	}

	function handleScopeTabKeydown(event: KeyboardEvent) {
		if (selectedTenantId === null) return;
		if (
			event.key === 'ArrowRight' ||
			event.key === 'ArrowLeft' ||
			event.key === 'Home' ||
			event.key === 'End'
		) {
			event.preventDefault();
			const next: 'tenant' | 'fleet' =
				event.key === 'Home'
					? 'tenant'
					: event.key === 'End'
						? 'fleet'
						: effectiveScope === 'tenant'
							? 'fleet'
							: 'tenant';
			scope = next;
			document.getElementById(`devices-tab-${next}`)?.focus();
		}
	}
</script>

<svelte:head>
	<title>Devices · OwnRMM</title>
</svelte:head>

{#if consoleStore.status === 'signed_in' && session}
	<ConsoleShell current="/devices">
		<div class="heading-row">
			<div>
				<h1>Devices</h1>
				<p class="text-muted">
					Live presence and device directory across the selected tenant or your entire fleet.
				</p>
			</div>
			<div class="row-actions">
				<button type="button" class="button" disabled={loading} onclick={handleManualRefresh}>
					Refresh
				</button>
				<label class="check">
					<input type="checkbox" bind:checked={liveUpdates} />
					Live status updates
				</label>
			</div>
		</div>

		<div class="tabs" role="tablist" aria-label="Device scope">
			{#if selectedTenantId !== null}
				<button
					id="devices-tab-tenant"
					type="button"
					class="tab"
					role="tab"
					aria-selected={effectiveScope === 'tenant'}
					aria-controls="devices-tabpanel-tenant"
					tabindex={effectiveScope === 'tenant' ? 0 : -1}
					onclick={() => {
						scope = 'tenant';
					}}
					onkeydown={handleScopeTabKeydown}
				>
					Selected tenant
				</button>
			{/if}
			<button
				id="devices-tab-fleet"
				type="button"
				class="tab"
				role="tab"
				aria-selected={effectiveScope === 'fleet'}
				aria-controls="devices-tabpanel-fleet"
				tabindex={effectiveScope === 'fleet' ? 0 : -1}
				onclick={() => {
					scope = 'fleet';
				}}
				onkeydown={handleScopeTabKeydown}
			>
				All tenants (Fleet)
			</button>
		</div>

		<section class="panel section-grid" aria-labelledby="device-filters-heading">
			<h2 id="device-filters-heading" class="sr-only">Device filters</h2>
			<div class="filter-bar">
				{#if effectiveScope === 'tenant'}
					<div class="field">
						<label for="devices-site-filter">Site</label>
						<select id="devices-site-filter" bind:value={siteFilter}>
							<option value="">All sites</option>
							{#each sites as site (site.id)}
								<option value={site.id}>{site.name}</option>
							{/each}
						</select>
					</div>
				{/if}

				<label class="check">
					<input type="checkbox" bind:checked={includeRevoked} />
					Include revoked devices
				</label>

				<p class="field-hint status-summary" role="status">
					{onlineCount} online of {totalLoadedCount} shown{lastUpdatedAt
						? ` · Updated ${lastUpdatedAt}`
						: ''}
				</p>
			</div>
		</section>

		{#if errorMessage}
			<div class="notice notice-critical" role="alert">{errorMessage}</div>
		{/if}

		{#if effectiveScope === 'tenant' && selectedTenantId}
			<div
				id="devices-tabpanel-tenant"
				role="tabpanel"
				class="section-grid"
				aria-labelledby="devices-tab-tenant"
			>
				<h2 id="tenant-devices-heading">Tenant devices</h2>
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div
					class="table-scroll"
					role="region"
					aria-labelledby="tenant-devices-heading"
					tabindex="0"
				>
					<table class="data-table">
						<thead>
							<tr>
								<th scope="col">Device</th>
								<th scope="col">Site</th>
								<th scope="col">Status</th>
								<th scope="col">OS</th>
								<th scope="col">Agent</th>
								<th scope="col">Ring</th>
								<th scope="col" class="numeric">Last seen</th>
							</tr>
						</thead>
						<tbody>
							{#each tenantDevices as device (device.id)}
								{const status = $derived(deviceStatus(device))}
								<tr>
									<th scope="row">
										<a
											href={resolve('/devices/[tenantId]/[deviceId]', {
												tenantId: selectedTenantId,
												deviceId: device.id
											})}
										>
											{device.hostname ?? `Unnamed (${shortId(device.id)})`}
										</a>
									</th>
									<td>{siteNameById.get(device.site_id) ?? shortId(device.site_id)}</td>
									<td><span class={badgeClass(status.tone)}>{status.label}</span></td>
									<td>
										{#if device.os_family}
											{device.os_family}{device.os_version
												? ` ${device.os_version}`
												: ''}{device.arch ? ` (${device.arch})` : ''}
										{:else}
											<span class="text-muted">Awaiting inventory</span>
										{/if}
									</td>
									<td>
										{#if device.agent_version}
											<code>{device.agent_version}</code>
										{:else}
											<span class="text-muted">—</span>
										{/if}
									</td>
									<td>{ringLabel(device.ring)}</td>
									<td class="numeric">{formatDateTime(device.last_seen_ms)}</td>
								</tr>
							{:else}
								<tr>
									<td colspan="7" class="text-muted">
										{loading ? 'Loading devices…' : 'No devices found for this filter.'}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>

				{#if tenantNextCursor}
					<div class="row-actions">
						<button
							type="button"
							class="button"
							disabled={loading}
							onclick={() => {
								if (selectedTenantId && tenantNextCursor) {
									void loadTenantDevicesPage(
										selectedTenantId,
										siteFilter,
										includeRevoked,
										tenantNextCursor,
										false
									);
								}
							}}
						>
							Load more devices
						</button>
					</div>
				{/if}
			</div>
		{:else}
			<div
				id="devices-tabpanel-fleet"
				role="tabpanel"
				class="section-grid"
				aria-labelledby="devices-tab-fleet"
			>
				<h2 id="fleet-devices-heading">Fleet devices</h2>
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div
					class="table-scroll"
					role="region"
					aria-labelledby="fleet-devices-heading"
					tabindex="0"
				>
					<table class="data-table">
						<thead>
							<tr>
								<th scope="col">Device</th>
								<th scope="col">Tenant</th>
								<th scope="col">Site ID</th>
								<th scope="col">Status</th>
								<th scope="col">Ring</th>
								<th scope="col" class="numeric">Last seen</th>
							</tr>
						</thead>
						<tbody>
							{#each fleetDevices as device (device.device_id)}
								{const status = $derived(deviceStatus(device))}
								<tr>
									<th scope="row">
										<a
											href={resolve('/devices/[tenantId]/[deviceId]', {
												tenantId: device.tenant_id,
												deviceId: device.device_id
											})}
										>
											{device.hostname ?? `Unnamed (${shortId(device.device_id)})`}
										</a>
									</th>
									<td>{device.tenant_name}</td>
									<td><code>{shortId(device.site_id)}</code></td>
									<td><span class={badgeClass(status.tone)}>{status.label}</span></td>
									<td>{ringLabel(device.ring)}</td>
									<td class="numeric">{formatDateTime(device.last_seen_ms)}</td>
								</tr>
							{:else}
								<tr>
									<td colspan="6" class="text-muted">
										{loading ? 'Loading fleet devices…' : 'No fleet devices found.'}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>

				{#if fleetNextCursor}
					<div class="row-actions">
						<button
							type="button"
							class="button"
							disabled={loading}
							onclick={() => {
								if (fleetNextCursor) {
									void loadFleetDevicesPage(includeRevoked, fleetNextCursor, false);
								}
							}}
						>
							Load more fleet devices
						</button>
					</div>
				{/if}
			</div>
		{/if}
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
		align-items: flex-end;
		justify-content: space-between;
		gap: 1rem;
	}

	.row-actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.75rem;
	}

	.filter-bar {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-end;
		gap: 1rem;
	}

	.filter-bar .field {
		min-width: min(100%, 14rem);
		flex: 0 1 18rem;
	}

	.status-summary {
		margin-inline-start: auto;
		font-variant-numeric: tabular-nums;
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
