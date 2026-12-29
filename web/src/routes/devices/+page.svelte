<script lang="ts">
	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';
	import type {
		DeviceSummary,
		DeviceUninstallRecord,
		FleetDeviceInfo,
		SiteInfo,
		UninstallSource
	} from '#lib/api/types.ts';
	import { ConsoleApiError, RequestCancelledError } from '#lib/console/api.ts';
	import ConsoleShell from '#lib/console/ConsoleShell.svelte';
	import ExportButtons from '#lib/console/ExportButtons.svelte';
	import {
		badgeClass,
		deviceStatus,
		formatDateTime,
		formatUninstallActor,
		isAgentRemoved,
		ringLabel,
		shortId,
		uninstallActorKindLabel,
		uninstallMechanismLabel,
		uninstallSourceLabel
	} from '#lib/console/format.ts';
	import { canExportReports, canStartRustDesk } from '#lib/console/permissions.ts';
	import RustDeskConnectDialog, {
		type RustDeskConnectTarget
	} from '#lib/console/RustDeskConnectDialog.svelte';
	import SignInView from '#lib/console/SignInView.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	const LIVE_POLL_MS = 2_500;
	const UNINSTALL_HISTORY_PAGE_LIMIT = 50;

	type DeviceScope = 'tenant' | 'fleet' | 'uninstall-history';

	let ready = $state(false);
	let scope = $state<DeviceScope>('tenant');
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

	// Tenant confirmed uninstall history (loaded lazily when the Uninstall history tab opens)
	let uninstallHistory = $state<DeviceUninstallRecord[]>([]);
	let uninstallHistoryNextCursor = $state<string | null>(null);
	let historySiteFilter = $state<string>('');
	let historySourceFilter = $state<UninstallSource | ''>('');
	let loadingHistory = $state(false);
	let historyError = $state<string | null>(null);

	let loading = $state(false);
	let errorMessage = $state<string | null>(null);
	let exportError = $state<string | null>(null);
	let exportNotice = $state<string | null>(null);
	let lastUpdatedAt = $state<string | null>(null);
	let connectTarget = $state<RustDeskConnectTarget | null>(null);

	let loadSeq = 0;
	let sitesSeq = 0;
	let historySeq = 0;

	const session = $derived(consoleStore.session);
	const selectedTenantId = $derived(consoleStore.selectedTenantId);
	const selectedTenantArchived = $derived(consoleStore.selectedTenant?.archived === true);
	const allowTenantRustDesk = $derived(
		canStartRustDesk(session, selectedTenantId, selectedTenantArchived)
	);
	const allowAnyFleetRustDesk = $derived(
		fleetDevices.some((device) => canStartRustDesk(session, device.tenant_id, false))
	);
	const effectiveScope = $derived<DeviceScope>(selectedTenantId !== null ? scope : 'fleet');
	const allowInventoryExport = $derived(
		effectiveScope === 'tenant'
			? canExportReports(session, selectedTenantId, selectedTenantArchived)
			: effectiveScope === 'fleet'
				? canExportReports(session, null)
				: false
	);
	const siteNameById = $derived(new Map(sites.map((site) => [site.id, site.name])));

	const onlineCount = $derived(
		effectiveScope === 'tenant'
			? tenantDevices.filter((d) => d.connected && d.revoked_ms === null && !isAgentRemoved(d))
					.length
			: fleetDevices.filter((d) => d.connected && !d.revoked && !isAgentRemoved(d)).length
	);
	const agentRemovedCount = $derived(
		effectiveScope === 'tenant'
			? tenantDevices.filter((d) => d.revoked_ms === null && isAgentRemoved(d)).length
			: fleetDevices.filter((d) => !d.revoked && isAgentRemoved(d)).length
	);
	const totalLoadedCount = $derived(
		effectiveScope === 'tenant' ? tenantDevices.length : fleetDevices.length
	);
	const deviceSummaryText = $derived.by(() => {
		const parts = [`${onlineCount} online`];
		if (agentRemovedCount > 0) {
			parts.push(`${agentRemovedCount} agent removed`);
		}
		const base = `${parts.join(' · ')} of ${totalLoadedCount} shown`;
		return lastUpdatedAt ? `${base} · Updated ${lastUpdatedAt}` : base;
	});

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
		} else if (viewFromUrl === 'uninstall-history') {
			scope = 'uninstall-history';
		}
		void consoleStore.ensureLoaded({ forceCheck: true });
	});

	// Reload sites when the selected tenant changes.
	$effect(() => {
		if (consoleStore.status !== 'signed_in') {
			sitesSeq += 1;
			loadSeq += 1;
			historySeq += 1;
			sites = [];
			siteFilter = '';
			tenantDevices = [];
			tenantNextCursor = null;
			fleetDevices = [];
			fleetNextCursor = null;
			uninstallHistory = [];
			uninstallHistoryNextCursor = null;
			historySiteFilter = '';
			historySourceFilter = '';
			loadingHistory = false;
			historyError = null;
			loading = false;
			errorMessage = null;
			lastUpdatedAt = null;
			return;
		}
		const tenantId = selectedTenantId;
		// Clear previous tenant's rows immediately on switch so stale rows never linger.
		connectTarget = null;
		sites = [];
		tenantDevices = [];
		tenantNextCursor = null;
		uninstallHistory = [];
		uninstallHistoryNextCursor = null;
		historySiteFilter = '';
		historySourceFilter = '';
		historyError = null;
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
		} else if (activeScope === 'fleet') {
			fleetDevices = [];
			fleetNextCursor = null;
			void loadFleetDevicesPage(revoked, undefined, false);
		}
	});

	// Lazily load confirmed uninstall history only when the Uninstall history tab is active.
	$effect(() => {
		if (consoleStore.status !== 'signed_in') return;
		if (effectiveScope !== 'uninstall-history') return;
		const tenantId = selectedTenantId;
		const siteId = historySiteFilter;
		const source = historySourceFilter;
		if (!tenantId) {
			uninstallHistory = [];
			uninstallHistoryNextCursor = null;
			return;
		}
		uninstallHistory = [];
		uninstallHistoryNextCursor = null;
		void loadUninstallHistoryPage(tenantId, siteId, source, undefined);
	});

	// Live presence polling: strictly read-only GET (never renews session, Q-45), paused when hidden.
	$effect(() => {
		if (consoleStore.status !== 'signed_in' || !liveUpdates) return;
		const activeScope = effectiveScope;
		if (activeScope === 'uninstall-history') return;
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

	async function loadUninstallHistoryPage(
		tenantId: string,
		siteId: string,
		source: UninstallSource | '',
		after: string | undefined
	) {
		const seq = ++historySeq;
		loadingHistory = true;
		historyError = null;
		try {
			const page = await consoleStore.api.listUninstallHistory(tenantId, {
				siteId: siteId !== '' ? siteId : undefined,
				source: source !== '' ? source : undefined,
				after,
				limit: UNINSTALL_HISTORY_PAGE_LIMIT
			});
			if (
				seq !== historySeq ||
				effectiveScope !== 'uninstall-history' ||
				consoleStore.selectedTenantId !== tenantId ||
				historySiteFilter !== siteId ||
				historySourceFilter !== source
			) {
				return;
			}
			if (after) {
				const seen = new Set(uninstallHistory.map((item) => item.id));
				uninstallHistory = [
					...uninstallHistory,
					...page.items.filter((item) => !seen.has(item.id))
				];
			} else {
				uninstallHistory = page.items;
			}
			uninstallHistoryNextCursor = page.next_cursor;
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== historySeq || consoleStore.selectedTenantId !== tenantId) return;
			historyError =
				error instanceof ConsoleApiError
					? error.message
					: 'Could not load confirmed uninstall history.';
		} finally {
			if (seq === historySeq) {
				loadingHistory = false;
			}
		}
	}

	function handleManualRefresh() {
		if (effectiveScope === 'tenant' && selectedTenantId) {
			void loadTenantDevicesPage(selectedTenantId, siteFilter, includeRevoked, undefined, false);
		} else if (effectiveScope === 'uninstall-history' && selectedTenantId) {
			void loadUninstallHistoryPage(
				selectedTenantId,
				historySiteFilter,
				historySourceFilter,
				undefined
			);
		} else {
			void loadFleetDevicesPage(includeRevoked, undefined, false);
		}
	}

	function handleScopeTabKeydown(event: KeyboardEvent) {
		if (selectedTenantId === null) return;
		const order: readonly DeviceScope[] = ['tenant', 'fleet', 'uninstall-history'];
		const currentIndex = order.indexOf(effectiveScope);
		let nextIndex: number | null = null;
		if (event.key === 'ArrowRight') nextIndex = (currentIndex + 1) % order.length;
		else if (event.key === 'ArrowLeft')
			nextIndex = (currentIndex - 1 + order.length) % order.length;
		else if (event.key === 'Home') nextIndex = 0;
		else if (event.key === 'End') nextIndex = order.length - 1;
		if (nextIndex === null) return;
		event.preventDefault();
		const next = order[nextIndex];
		if (!next) return;
		scope = next;
		document.getElementById(`devices-tab-${next}`)?.focus();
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
				<a href="{resolve('/compliance')}?tab=backups" class="button">Backup status</a>
				{#if allowInventoryExport}
					<ExportButtons
						scopeTag="inventory"
						disabled={loading}
						onExport={(format) =>
							consoleStore.api.exportInventory({
								format,
								tenantId: effectiveScope === 'tenant' ? (selectedTenantId ?? undefined) : undefined,
								siteId: effectiveScope === 'tenant' && siteFilter !== '' ? siteFilter : undefined
							})}
						onError={(msg) => {
							exportError = msg;
						}}
						onSuccess={(msg) => {
							exportNotice = msg;
						}}
					/>
				{/if}
				<button
					type="button"
					class="button"
					disabled={effectiveScope === 'uninstall-history' ? loadingHistory : loading}
					onclick={handleManualRefresh}
				>
					Refresh
				</button>
				{#if effectiveScope !== 'uninstall-history'}
					<label class="check">
						<input type="checkbox" bind:checked={liveUpdates} />
						Live status updates
					</label>
				{/if}
			</div>
		</div>

		{#if exportError}
			<div class="notice notice-critical" role="alert" data-export-error="inventory">
				{exportError}
			</div>
		{/if}

		{#if exportNotice}
			<div class="notice notice-ok" role="status" data-export-notice="inventory">
				{exportNotice}
			</div>
		{/if}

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
			{#if selectedTenantId !== null}
				<button
					id="devices-tab-uninstall-history"
					type="button"
					class="tab"
					role="tab"
					aria-selected={effectiveScope === 'uninstall-history'}
					aria-controls="devices-tabpanel-uninstall-history"
					tabindex={effectiveScope === 'uninstall-history' ? 0 : -1}
					onclick={() => {
						scope = 'uninstall-history';
					}}
					onkeydown={handleScopeTabKeydown}
				>
					Uninstall history
				</button>
			{/if}
		</div>

		{#if effectiveScope !== 'uninstall-history'}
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
						{deviceSummaryText}
					</p>
				</div>
			</section>

			{#if errorMessage}
				<div class="notice notice-critical" role="alert">{errorMessage}</div>
			{/if}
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
								{#if allowTenantRustDesk}
									<th scope="col">Actions</th>
								{/if}
							</tr>
						</thead>
						<tbody>
							{#each tenantDevices as device (device.id)}
								{const status = $derived(deviceStatus(device))}
								{const rowCanConnect = $derived(
									allowTenantRustDesk && device.revoked_ms === null && !isAgentRemoved(device)
								)}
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
									{#if allowTenantRustDesk}
										<td>
											{#if rowCanConnect}
												<button
													type="button"
													class="button"
													data-rustdesk-connect-device={device.id}
													onclick={() => {
														connectTarget = {
															tenantId: selectedTenantId,
															deviceId: device.id,
															hostname: device.hostname,
															tenantName: consoleStore.selectedTenant?.name ?? null
														};
													}}
												>
													Connect
												</button>
											{:else}
												<span class="text-muted">—</span>
											{/if}
										</td>
									{/if}
								</tr>
							{:else}
								<tr>
									<td colspan={allowTenantRustDesk ? 8 : 7} class="text-muted">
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
		{:else if effectiveScope === 'fleet'}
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
								{#if allowAnyFleetRustDesk}
									<th scope="col">Actions</th>
								{/if}
							</tr>
						</thead>
						<tbody>
							{#each fleetDevices as device (device.device_id)}
								{const status = $derived(deviceStatus(device))}
								{const rowCanConnect = $derived(
									canStartRustDesk(session, device.tenant_id, false) &&
										!device.revoked &&
										!isAgentRemoved(device)
								)}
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
									{#if allowAnyFleetRustDesk}
										<td>
											{#if rowCanConnect}
												<button
													type="button"
													class="button"
													data-rustdesk-connect-device={device.device_id}
													onclick={() => {
														connectTarget = {
															tenantId: device.tenant_id,
															deviceId: device.device_id,
															hostname: device.hostname,
															tenantName: device.tenant_name
														};
													}}
												>
													Connect
												</button>
											{:else}
												<span class="text-muted">—</span>
											{/if}
										</td>
									{/if}
								</tr>
							{:else}
								<tr>
									<td colspan={allowAnyFleetRustDesk ? 7 : 6} class="text-muted">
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
		{:else if effectiveScope === 'uninstall-history' && selectedTenantId}
			<div
				id="devices-tabpanel-uninstall-history"
				role="tabpanel"
				class="section-grid"
				aria-labelledby="devices-tab-uninstall-history"
				data-uninstall-history-panel="true"
			>
				<section class="panel section-grid" aria-labelledby="uninstall-history-filters-heading">
					<h2 id="uninstall-history-filters-heading" class="sr-only">Uninstall history filters</h2>
					<div class="filter-bar">
						<div class="field">
							<label for="uninstall-history-site-filter">Site</label>
							<select id="uninstall-history-site-filter" bind:value={historySiteFilter}>
								<option value="">All sites</option>
								{#each sites as site (site.id)}
									<option value={site.id}>{site.name}</option>
								{/each}
							</select>
						</div>

						<div class="field">
							<label for="uninstall-history-source-filter">Source</label>
							<select id="uninstall-history-source-filter" bind:value={historySourceFilter}>
								<option value="">All sources</option>
								<option value="local">Local uninstall</option>
								<option value="remote_operator">Remote operator</option>
							</select>
						</div>

						<p class="field-hint status-summary" role="status">
							{uninstallHistory.length} confirmed removal{uninstallHistory.length === 1 ? '' : 's'}
							loaded{uninstallHistoryNextCursor ? ' (more available)' : ''}
						</p>
					</div>
				</section>

				{#if historyError}
					<div class="notice notice-critical" role="alert">{historyError}</div>
				{/if}

				<h2 id="uninstall-history-heading">Confirmed uninstall history</h2>
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div
					class="table-scroll"
					role="region"
					aria-labelledby="uninstall-history-heading"
					tabindex="0"
				>
					<table class="data-table" data-uninstall-history-table="true">
						<thead>
							<tr>
								<th scope="col">Device</th>
								<th scope="col">Site</th>
								<th scope="col">Source</th>
								<th scope="col">Removed by</th>
								<th scope="col">Mechanism</th>
								<th scope="col">Agent</th>
								<th scope="col" class="numeric">Confirmed</th>
							</tr>
						</thead>
						<tbody>
							{#each uninstallHistory as record (record.id)}
								{const actorText = $derived(formatUninstallActor(record.actor))}
								<tr data-uninstall-record-row={record.id}>
									<th scope="row">
										<a
											href={resolve('/devices/[tenantId]/[deviceId]', {
												tenantId: selectedTenantId,
												deviceId: record.device_id
											})}
										>
											{record.device_hostname ?? `Unnamed (${shortId(record.device_id)})`}
										</a>
									</th>
									<td>{siteNameById.get(record.site_id) ?? shortId(record.site_id)}</td>
									<td>
										<span class={badgeClass(record.source === 'local' ? 'warn' : 'info')}>
											{uninstallSourceLabel(record.source)}
										</span>
									</td>
									<td>
										<div class="actor-cell">
											<span>{actorText}</span>
											{#if record.actor.kind !== 'unknown'}
												<span class="field-hint">
													{uninstallActorKindLabel(record.actor.kind)}{#if record.actor.sid}
														· <code>{record.actor.sid}</code>{/if}
												</span>
											{/if}
										</div>
									</td>
									<td>{uninstallMechanismLabel(record.mechanism)}</td>
									<td>
										{#if record.agent_version}
											<code>{record.agent_version}</code>
										{:else}
											<span class="text-muted">—</span>
										{/if}
									</td>
									<td class="numeric">{formatDateTime(record.confirmed_at_ms)}</td>
								</tr>
							{:else}
								<tr>
									<td colspan="7" class="text-muted">
										{loadingHistory
											? 'Loading confirmed uninstall history…'
											: 'No confirmed agent removals recorded for this filter.'}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>

				{#if uninstallHistoryNextCursor}
					<div class="row-actions">
						<button
							type="button"
							class="button"
							disabled={loadingHistory}
							data-load-more-uninstall-history="true"
							onclick={() => {
								if (selectedTenantId && uninstallHistoryNextCursor) {
									void loadUninstallHistoryPage(
										selectedTenantId,
										historySiteFilter,
										historySourceFilter,
										uninstallHistoryNextCursor
									);
								}
							}}
						>
							{loadingHistory ? 'Loading…' : 'Load more history'}
						</button>
					</div>
				{/if}
			</div>
		{/if}

		<RustDeskConnectDialog
			target={connectTarget}
			onclose={() => {
				connectTarget = null;
			}}
		/>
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

	.actor-cell {
		display: grid;
		gap: 0.125rem;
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
