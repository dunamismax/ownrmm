<script lang="ts">
	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';
	import type {
		BackupDeviceHealth,
		ComplianceDeviceSummary,
		ComplianceState,
		ComplianceStatus,
		DefenderComplianceMatrixResponse,
		DeviceDefenderComplianceDetail,
		DeviceRing,
		PatchDeviceState,
		PatchServicingStatus,
		PolicyOwner
	} from '#lib/api/types.ts';
	import { ConsoleApiError, RequestCancelledError } from '#lib/console/api.ts';
	import {
		COMPLIANCE_STATUSES,
		complianceStatusMeta,
		DF56_STATES,
		df56StateMeta,
		formatComplianceValue,
		formatElapsedFrom,
		formatSettingLabel,
		formatStaleThresholdMinutes,
		POLICY_OWNERS,
		policyOwnerLabel,
		PUBLISHED_STALE_THRESHOLDS,
		runningModeLabel,
		staleReasonLabel,
		unknownReasonLabel
	} from '#lib/console/compliance.ts';
	import { BACKUP_DEVICE_HEALTHS } from '#lib/console/backups.ts';
	import BackupsPanel from '#lib/console/backups/BackupsPanel.svelte';
	import ConsoleShell from '#lib/console/ConsoleShell.svelte';
	import ExportButtons from '#lib/console/ExportButtons.svelte';
	import {
		badgeClass,
		deviceStatus,
		formatDateTime,
		ringLabel,
		shortId,
		timeSourceLabel
	} from '#lib/console/format.ts';
	import { PATCH_DEVICE_STATES, PATCH_SERVICING_STATUSES } from '#lib/console/patch-compliance.ts';
	import PatchComplianceDashboard from '#lib/console/patch-compliance/PatchComplianceDashboard.svelte';
	import PendingRebootsView from '#lib/console/patch-compliance/PendingRebootsView.svelte';
	import { canExportReports } from '#lib/console/permissions.ts';
	import SignInView from '#lib/console/SignInView.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';
	import { RINGS } from '#lib/console/update-policy.ts';

	type ComplianceTab = 'defender' | 'patching' | 'reboots' | 'backups';

	const COMPLIANCE_TABS: readonly { id: ComplianceTab; label: string }[] = [
		{ id: 'defender', label: 'Defender compliance' },
		{ id: 'patching', label: 'Patch compliance' },
		{ id: 'reboots', label: 'Pending reboots' },
		{ id: 'backups', label: 'Backups' }
	];

	const PAGE_LIMIT = 100;

	let ready = $state(false);
	let activeTab = $state<ComplianceTab>('defender');
	let initialPatchRing = $state<DeviceRing | ''>('');
	let initialPatchState = $state<PatchDeviceState | ''>('');
	let initialPatchServicing = $state<PatchServicingStatus | ''>('');
	let initialBackupStatus = $state<BackupDeviceHealth | ''>('');
	let tenantFilter = $state<string>('');
	let siteFilter = $state<string>('');
	let statusFilter = $state<ComplianceStatus | ''>('');
	let df56Filter = $state<ComplianceState | ''>('');
	let ownerFilter = $state<PolicyOwner | ''>('');
	let searchInput = $state<string>('');
	let appliedQuery = $state<string>('');

	let matrix = $state<DefenderComplianceMatrixResponse | null>(null);
	// Cache the full authorized tenant & site lists from unfiltered loads so selecting one tenant
	// or site never hides sibling options in the filter dropdowns.
	let knownTenants = $state<DefenderComplianceMatrixResponse['tenants']>([]);
	let knownSites = $state<DefenderComplianceMatrixResponse['sites']>([]);
	let devices = $state<ComplianceDeviceSummary[]>([]);
	let nextCursor = $state<string | null>(null);
	let loading = $state(false);
	let loadingMore = $state(false);
	let errorMessage = $state<string | null>(null);
	let exportError = $state<string | null>(null);
	let exportNotice = $state<string | null>(null);
	let filterGeneration = $state(0);

	// Expanded inline differing-fields rows and lazily loaded full device compliance details.
	let expandedDeviceIds = $state<Record<string, boolean>>({});
	let deviceDetails = $state<Record<string, DeviceDefenderComplianceDetail>>({});
	let deviceDetailLoading = $state<Record<string, boolean>>({});
	let deviceDetailError = $state<Record<string, string>>({});

	let activeController: AbortController | null = null;
	let requestSeq = 0;

	const session = $derived(consoleStore.session);
	const allTenants = $derived(matrix?.tenants ?? []);
	const allSites = $derived(matrix?.sites ?? []);
	const filterTenants = $derived(knownTenants.length > 0 ? knownTenants : allTenants);
	const filterSitesSource = $derived(knownSites.length > 0 ? knownSites : allSites);
	const visibleFilterSites = $derived(
		tenantFilter === ''
			? filterSitesSource
			: filterSitesSource.filter((site) => site.tenant_id === tenantFilter)
	);
	const visibleSites = $derived(
		tenantFilter === '' ? allSites : allSites.filter((site) => site.tenant_id === tenantFilter)
	);
	const selectedTenantRecord = $derived(
		consoleStore.tenants.find((t) => t.tenant_id === consoleStore.selectedTenantId) ?? null
	);
	const filteredTenantArchived = $derived(
		tenantFilter !== '' &&
			consoleStore.tenants.some((t) => t.tenant_id === tenantFilter && t.archived === true)
	);
	const allowDefenderExport = $derived(
		canExportReports(session, tenantFilter === '' ? null : tenantFilter, filteredTenantArchived)
	);
	const hasActiveFilters = $derived(
		tenantFilter !== '' ||
			siteFilter !== '' ||
			statusFilter !== '' ||
			df56Filter !== '' ||
			ownerFilter !== '' ||
			appliedQuery !== ''
	);

	onMount(() => {
		const params = new URLSearchParams(window.location.search);
		const urlTab = params.get('tab');
		if (
			urlTab === 'patching' ||
			urlTab === 'reboots' ||
			urlTab === 'backups' ||
			urlTab === 'defender'
		) {
			activeTab = urlTab;
		}
		const urlTenant = params.get('tenant_id') ?? '';
		const urlSite = params.get('site_id') ?? '';
		const urlStatus = params.get('status') ?? '';
		const urlDf56 = params.get('df56_state') ?? '';
		const urlOwner = params.get('owner') ?? '';
		const urlRing = params.get('ring') ?? '';
		const urlPatchState = params.get('state') ?? '';
		const urlServicing = params.get('servicing') ?? '';
		const urlQ = params.get('q') ?? '';
		if (urlTenant !== '') tenantFilter = urlTenant;
		if (urlSite !== '') siteFilter = urlSite;
		if (COMPLIANCE_STATUSES.some((s) => s.status === urlStatus)) {
			statusFilter = urlStatus as ComplianceStatus;
		}
		if (BACKUP_DEVICE_HEALTHS.some((s) => s.status === urlStatus)) {
			initialBackupStatus = urlStatus as BackupDeviceHealth;
		}
		if (DF56_STATES.some((s) => s.state === urlDf56)) {
			df56Filter = urlDf56 as ComplianceState;
		}
		if (POLICY_OWNERS.some((o) => o.owner === urlOwner)) {
			ownerFilter = urlOwner as PolicyOwner;
		}
		if ((RINGS as readonly string[]).includes(urlRing)) {
			initialPatchRing = urlRing as DeviceRing;
		}
		if (PATCH_DEVICE_STATES.some((s) => s.state === urlPatchState)) {
			initialPatchState = urlPatchState as PatchDeviceState;
		}
		if (PATCH_SERVICING_STATUSES.some((s) => s.status === urlServicing)) {
			initialPatchServicing = urlServicing as PatchServicingStatus;
		}
		if (urlQ !== '') {
			searchInput = urlQ;
			appliedQuery = urlQ;
		}
		ready = true;
		void consoleStore.ensureLoaded({ forceCheck: true });
		return () => {
			activeController?.abort();
		};
	});

	// Reload Defender compliance matrix whenever signed-in status or any filter changes on the Defender tab.
	$effect(() => {
		if (!ready) return;
		if (consoleStore.status !== 'signed_in') {
			activeController?.abort();
			activeController = null;
			matrix = null;
			knownTenants = [];
			knownSites = [];
			devices = [];
			nextCursor = null;
			loading = false;
			loadingMore = false;
			errorMessage = null;
			expandedDeviceIds = {};
			deviceDetails = {};
			return;
		}
		if (activeTab !== 'defender') {
			return;
		}
		const t = tenantFilter;
		const s = siteFilter;
		const st = statusFilter;
		const df = df56Filter;
		const ow = ownerFilter;
		const q = appliedQuery;
		void loadMatrix({
			tenantId: t,
			siteId: s,
			status: st,
			df56State: df,
			owner: ow,
			q,
			after: undefined,
			append: false
		});
	});

	function selectTab(next: ComplianceTab) {
		activeTab = next;
	}

	function handleTabKeydown(event: KeyboardEvent, index: number) {
		const count = COMPLIANCE_TABS.length;
		let next: number | null = null;
		if (event.key === 'ArrowRight') next = (index + 1) % count;
		else if (event.key === 'ArrowLeft') next = (index - 1 + count) % count;
		else if (event.key === 'Home') next = 0;
		else if (event.key === 'End') next = count - 1;
		const target = next === null ? undefined : COMPLIANCE_TABS[next];
		if (!target) return;
		event.preventDefault();
		selectTab(target.id);
		document.getElementById(`compliance-tab-${target.id}`)?.focus();
	}

	async function loadMatrix(opts: {
		tenantId: string;
		siteId: string;
		status: ComplianceStatus | '';
		df56State: ComplianceState | '';
		owner: PolicyOwner | '';
		q: string;
		after: string | undefined;
		append: boolean;
	}) {
		if (!opts.append) {
			activeController?.abort();
		}
		const controller = new AbortController();
		if (!opts.append) {
			activeController = controller;
		}
		const seq = ++requestSeq;
		if (opts.append) {
			loadingMore = true;
		} else {
			loading = true;
			errorMessage = null;
		}

		try {
			const isArchivedTenant =
				opts.tenantId !== '' &&
				consoleStore.tenants.some((t) => t.tenant_id === opts.tenantId && t.archived === true);

			const response = isArchivedTenant
				? await consoleStore.api.getTenantDefenderCompliance(
						opts.tenantId,
						{
							siteId: opts.siteId || undefined,
							status: opts.status || undefined,
							df56State: opts.df56State || undefined,
							owner: opts.owner || undefined,
							q: opts.q || undefined,
							after: opts.after,
							limit: PAGE_LIMIT
						},
						controller.signal
					)
				: await consoleStore.api.getFleetDefenderCompliance(
						{
							tenantId: opts.tenantId || undefined,
							siteId: opts.siteId || undefined,
							status: opts.status || undefined,
							df56State: opts.df56State || undefined,
							owner: opts.owner || undefined,
							q: opts.q || undefined,
							after: opts.after,
							limit: PAGE_LIMIT
						},
						controller.signal
					);

			if (seq !== requestSeq) return;
			matrix = response;
			if (opts.tenantId === '' && opts.siteId === '') {
				knownTenants = response.tenants;
				knownSites = response.sites;
			} else if (opts.tenantId !== '' && opts.siteId === '' && knownSites.length === 0) {
				knownSites = response.sites;
			}
			devices = opts.append ? [...devices, ...response.devices] : response.devices;
			nextCursor = response.next_cursor;
			if (!opts.append) {
				filterGeneration += 1;
			}
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (seq !== requestSeq) return;
			if (error instanceof ConsoleApiError) {
				errorMessage = error.message;
			} else {
				errorMessage = 'Could not load Defender compliance matrix.';
			}
		} finally {
			if (seq === requestSeq) {
				loading = false;
				loadingMore = false;
			}
		}
	}

	function handleTenantSelect(event: Event) {
		const value = (event.currentTarget as HTMLSelectElement).value;
		tenantFilter = value;
		if (
			value !== '' &&
			siteFilter !== '' &&
			!filterSitesSource.some((site) => site.site_id === siteFilter && site.tenant_id === value)
		) {
			siteFilter = '';
		}
	}

	function handleSiteSelect(event: Event) {
		const value = (event.currentTarget as HTMLSelectElement).value;
		siteFilter = value;
		if (value !== '') {
			const matched = filterSitesSource.find((site) => site.site_id === value);
			if (matched && tenantFilter === '') {
				tenantFilter = matched.tenant_id;
			}
		}
	}

	function selectTenantRollup(tenantId: string) {
		if (tenantFilter === tenantId && siteFilter === '') {
			tenantFilter = '';
		} else {
			tenantFilter = tenantId;
			siteFilter = '';
		}
	}

	function selectSiteRollup(tenantId: string, siteId: string) {
		if (tenantFilter === tenantId && siteFilter === siteId) {
			siteFilter = '';
		} else {
			tenantFilter = tenantId;
			siteFilter = siteId;
		}
	}

	function toggleStatus(status: ComplianceStatus) {
		statusFilter = statusFilter === status ? '' : status;
	}

	function toggleDf56(state: ComplianceState) {
		df56Filter = df56Filter === state ? '' : state;
	}

	function handleOwnerChange(event: Event) {
		const value = (event.currentTarget as HTMLSelectElement).value;
		ownerFilter = value as PolicyOwner | '';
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
		statusFilter = '';
		df56Filter = '';
		ownerFilter = '';
		searchInput = '';
		appliedQuery = '';
	}

	function refreshNow() {
		exportError = null;
		exportNotice = null;
		void loadMatrix({
			tenantId: tenantFilter,
			siteId: siteFilter,
			status: statusFilter,
			df56State: df56Filter,
			owner: ownerFilter,
			q: appliedQuery,
			after: undefined,
			append: false
		});
	}

	function loadMore() {
		if (!nextCursor || loadingMore || loading) return;
		void loadMatrix({
			tenantId: tenantFilter,
			siteId: siteFilter,
			status: statusFilter,
			df56State: df56Filter,
			owner: ownerFilter,
			q: appliedQuery,
			after: nextCursor,
			append: true
		});
	}

	function toggleDeviceExpand(deviceId: string) {
		expandedDeviceIds = {
			...expandedDeviceIds,
			[deviceId]: !expandedDeviceIds[deviceId]
		};
	}

	async function loadFullDeviceDetail(device: ComplianceDeviceSummary) {
		const id = device.device_id;
		if (deviceDetailLoading[id]) return;
		deviceDetailLoading = { ...deviceDetailLoading, [id]: true };
		deviceDetailError = { ...deviceDetailError, [id]: '' };
		try {
			const detail = await consoleStore.api.getDeviceDefenderCompliance(
				device.tenant_id,
				device.device_id
			);
			deviceDetails = { ...deviceDetails, [id]: detail };
			expandedDeviceIds = { ...expandedDeviceIds, [id]: true };
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			const msg =
				error instanceof ConsoleApiError
					? error.message
					: 'Could not load full Defender compliance report for this device.';
			deviceDetailError = { ...deviceDetailError, [id]: msg };
		} finally {
			deviceDetailLoading = { ...deviceDetailLoading, [id]: false };
		}
	}

	function countForStatus(status: ComplianceStatus): number {
		if (!matrix) return 0;
		switch (status) {
			case 'compliant':
				return matrix.totals.compliant;
			case 'drifting':
				return matrix.totals.drifting;
			case 'failing':
				return matrix.totals.failing;
			case 'not_applicable':
				return matrix.totals.not_applicable;
			case 'stale':
				return matrix.totals.stale;
			case 'unknown':
				return matrix.totals.unknown;
		}
	}
</script>

<svelte:head>
	<title>
		{activeTab === 'patching'
			? 'Patch compliance — OwnRMM'
			: activeTab === 'reboots'
				? 'Pending reboots — OwnRMM'
				: activeTab === 'backups'
					? 'Backups — OwnRMM'
					: 'Defender compliance — OwnRMM'}
	</title>
</svelte:head>

{#if !ready || consoleStore.status === 'loading'}
	<main class="loading-shell">
		<p class="text-muted" role="status">Checking session…</p>
	</main>
{:else if consoleStore.status === 'signed_out' || !session}
	<SignInView />
{:else}
	<ConsoleShell current="/compliance">
		<div class="tabs" role="tablist" aria-label="Compliance views">
			{#each COMPLIANCE_TABS as tabItem, index (tabItem.id)}
				<button
					id={`compliance-tab-${tabItem.id}`}
					type="button"
					class="tab"
					role="tab"
					aria-selected={activeTab === tabItem.id}
					aria-controls={`compliance-tabpanel-${tabItem.id}`}
					tabindex={activeTab === tabItem.id ? 0 : -1}
					onclick={() => selectTab(tabItem.id)}
					onkeydown={(event) => handleTabKeydown(event, index)}
				>
					{tabItem.label}
				</button>
			{/each}
		</div>

		{#if activeTab === 'patching'}
			<div
				id="compliance-tabpanel-patching"
				role="tabpanel"
				aria-labelledby="compliance-tab-patching"
			>
				<div class="page-head">
					<h1>Patch compliance</h1>
				</div>
				<PatchComplianceDashboard
					initialTenantId={tenantFilter}
					initialSiteId={siteFilter}
					initialRing={initialPatchRing}
					initialState={initialPatchState}
					initialServicing={initialPatchServicing}
					initialQuery={appliedQuery}
				/>
			</div>
		{:else if activeTab === 'reboots'}
			<div
				id="compliance-tabpanel-reboots"
				role="tabpanel"
				aria-labelledby="compliance-tab-reboots"
			>
				<div class="page-head">
					<h1>Pending reboots</h1>
				</div>
				<PendingRebootsView
					initialTenantId={tenantFilter}
					initialSiteId={siteFilter}
					initialRing={initialPatchRing}
					initialQuery={appliedQuery}
				/>
			</div>
		{:else if activeTab === 'backups'}
			<div
				id="compliance-tabpanel-backups"
				role="tabpanel"
				aria-labelledby="compliance-tab-backups"
			>
				<div class="page-head">
					<h1>Backups</h1>
				</div>
				<BackupsPanel
					initialTenantId={tenantFilter}
					initialSiteId={siteFilter}
					initialStatus={initialBackupStatus}
					initialQuery={appliedQuery}
				/>
			</div>
		{:else}
			<div
				id="compliance-tabpanel-defender"
				role="tabpanel"
				aria-labelledby="compliance-tab-defender"
			>
				<div
					class="page-head"
					data-compliance-page="true"
					data-loading={loading ? 'true' : 'false'}
					data-filter-generation={filterGeneration}
				>
					<div>
						<h1>Defender compliance</h1>
						<p class="text-muted">
							Fleet-wide Windows Defender policy compliance across every authorized tenant, site,
							and device. Stale and unknown endpoints are reported separately and excluded from
							current compliance counts.
						</p>
					</div>
					<div class="head-actions">
						{#if allowDefenderExport}
							<ExportButtons
								scopeTag="defender-compliance"
								disabled={loading}
								onExport={(format) =>
									consoleStore.api.exportDefenderCompliance({
										format,
										tenantId: tenantFilter || undefined,
										siteId: siteFilter || undefined,
										status: statusFilter || undefined,
										df56State: df56Filter || undefined,
										owner: ownerFilter || undefined,
										q: appliedQuery || undefined
									})}
								onError={(msg) => {
									exportError = msg;
								}}
								onSuccess={(msg) => {
									exportNotice = msg;
								}}
							/>
						{/if}
						<button type="button" class="button" onclick={refreshNow} disabled={loading}>
							{loading ? 'Refreshing…' : 'Refresh'}
						</button>
					</div>
				</div>

				{#if exportError}
					<div class="notice notice-critical" role="alert" data-export-error="defender-compliance">
						{exportError}
					</div>
				{/if}

				{#if exportNotice}
					<div class="notice notice-ok" role="status" data-export-notice="defender-compliance">
						{exportNotice}
					</div>
				{/if}

				{#if selectedTenantRecord?.archived && tenantFilter !== selectedTenantRecord.tenant_id}
					<div class="notice notice-info" role="status">
						Archived tenant <strong>{selectedTenantRecord.name}</strong> is excluded from the active
						fleet matrix.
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

				<!-- Six mutually exclusive status buckets (DF-65, Q-50) -->
				<section class="section-grid" aria-labelledby="compliance-summary-heading">
					<div class="section-head">
						<h2 id="compliance-summary-heading">Compliance summary</h2>
						{#if matrix}
							<p class="field-hint numeric" role="status" aria-live="polite">
								{matrix.totals.total_devices.toLocaleString()} devices in scope · Evaluated
								{formatDateTime(matrix.evaluated_at_ms)}
							</p>
						{/if}
					</div>

					<div class="status-grid" role="group" aria-label="Filter by compliance status">
						{#each COMPLIANCE_STATUSES as entry (entry.status)}
							{const count = $derived(countForStatus(entry.status))}
							{const active = $derived(statusFilter === entry.status)}
							<button
								type="button"
								class={['status-card', active && 'status-card-active']}
								data-status-card={entry.status}
								aria-pressed={active}
								onclick={() => toggleStatus(entry.status)}
							>
								<span class="status-card-head">
									<span class={badgeClass(entry.tone)}>{entry.label}</span>
								</span>
								<span class="status-card-count numeric" data-status-count={entry.status}>
									{count.toLocaleString()}
								</span>
								<span class="status-card-desc">{entry.shortDescription}</span>
							</button>
						{/each}
					</div>
				</section>

				<!-- Filter bar + DF-56 9-state drilldown -->
				<section class="panel section-grid" aria-labelledby="compliance-filters-heading">
					<div class="section-head">
						<h2 id="compliance-filters-heading">Filters</h2>
						{#if hasActiveFilters}
							<button type="button" class="button" onclick={resetFilters} data-reset-filters="true">
								Reset filters
							</button>
						{/if}
					</div>

					<div class="filter-bar">
						<div class="field">
							<label for="compliance-tenant-filter">Tenant</label>
							<select
								id="compliance-tenant-filter"
								value={tenantFilter}
								onchange={handleTenantSelect}
							>
								<option value="">All authorized tenants ({filterTenants.length})</option>
								{#each filterTenants as tenant (tenant.tenant_id)}
									<option value={tenant.tenant_id}>
										{tenant.tenant_name} ({tenant.counts.total_devices})
									</option>
								{/each}
								{#if selectedTenantRecord?.archived && !filterTenants.some((t) => t.tenant_id === selectedTenantRecord.tenant_id)}
									<option value={selectedTenantRecord.tenant_id}>
										{selectedTenantRecord.name} (archived)
									</option>
								{/if}
							</select>
						</div>

						<div class="field">
							<label for="compliance-site-filter">Site</label>
							<select id="compliance-site-filter" value={siteFilter} onchange={handleSiteSelect}>
								<option value="">All sites ({visibleFilterSites.length})</option>
								{#each visibleFilterSites as site (site.site_id)}
									<option value={site.site_id}>
										{tenantFilter === '' ? `${site.tenant_name} — ` : ''}{site.site_name} ({site
											.counts.total_devices})
									</option>
								{/each}
							</select>
						</div>

						<div class="field">
							<label for="compliance-owner-filter">Controlling authority</label>
							<select id="compliance-owner-filter" value={ownerFilter} onchange={handleOwnerChange}>
								<option value="">All authorities</option>
								{#each POLICY_OWNERS as entry (entry.owner)}
									<option value={entry.owner}>{entry.label}</option>
								{/each}
							</select>
						</div>

						<form class="search-form" onsubmit={handleSearchSubmit}>
							<div class="field">
								<label for="compliance-hostname-search">Hostname</label>
								<div class="search-row">
									<input
										id="compliance-hostname-search"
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

					<div class="df56-block">
						<p class="field-hint">
							<strong>Setting states</strong> (each count is the devices with a current report that have
							at least one setting in that state):
						</p>
						<div class="df56-pills" role="group" aria-label="Filter by setting state">
							{#each DF56_STATES as entry (entry.state)}
								{const count = $derived(matrix ? matrix.totals.df56[entry.countKey] : 0)}
								{const active = $derived(df56Filter === entry.state)}
								<button
									type="button"
									class={['df56-pill', active && 'df56-pill-active']}
									data-df56-pill={entry.state}
									aria-pressed={active}
									onclick={() => toggleDf56(entry.state)}
								>
									<span class={badgeClass(entry.tone)}>{entry.label}</span>
									<span class="df56-pill-count numeric">{count.toLocaleString()}</span>
								</button>
							{/each}
						</div>
					</div>
				</section>

				<!-- Devices table -->
				<section class="section-grid" aria-labelledby="compliance-devices-heading">
					<div class="section-head">
						<h2 id="compliance-devices-heading">Devices</h2>
						<p
							class="field-hint numeric"
							role="status"
							aria-live="polite"
							data-devices-summary="true"
						>
							{#if loading}
								Updating compliance matrix…
							{:else if matrix}
								Showing {devices.length.toLocaleString()} matching {devices.length === 1
									? 'device'
									: 'devices'}{nextCursor ? ' (more available)' : ''}
							{/if}
						</p>
					</div>

					<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
					<div
						class="table-scroll"
						role="region"
						aria-labelledby="compliance-devices-heading"
						tabindex="0"
					>
						<table class="data-table" data-compliance-devices-table="true">
							<thead>
								<tr>
									<th scope="col">Device</th>
									<th scope="col">Tenant / Site</th>
									<th scope="col">Compliance</th>
									<th scope="col">Last Defender observation</th>
									<th scope="col">Authority</th>
									<th scope="col">Differing fields</th>
								</tr>
							</thead>
							<tbody>
								{#each devices as device (device.device_id)}
									{const meta = $derived(complianceStatusMeta(device.status))}
									{const conn = $derived(
										deviceStatus({
											connected: device.connected,
											revoked_ms: device.revoked_ms
										})
									)}
									{const expanded = $derived(Boolean(expandedDeviceIds[device.device_id]))}
									{const fullDetail = $derived(deviceDetails[device.device_id])}
									<tr data-device-row={device.device_id} data-device-status={device.status}>
										<th scope="row">
											<div class="cell-stack">
												<a
													href={resolve('/devices/[tenantId]/[deviceId]', {
														tenantId: device.tenant_id,
														deviceId: device.device_id
													})}
												>
													{device.hostname ?? `Unnamed (${shortId(device.device_id)})`}
												</a>
												<div class="cell-meta">
													<span class={badgeClass(conn.tone)}>{conn.label}</span>
													<span class="text-muted">{ringLabel(device.ring)}</span>
													{#if device.last_seen_ms !== null && matrix}
														<span class="numeric text-muted">
															Heartbeat {formatElapsedFrom(
																device.last_seen_ms,
																matrix.evaluated_at_ms
															)}
														</span>
													{/if}
												</div>
											</div>
										</th>
										<td>
											<div class="cell-stack">
												<span>{device.tenant_name}</span>
												<span class="text-muted">{device.site_name}</span>
											</div>
										</td>
										<td>
											<div class="cell-stack">
												<span class={badgeClass(meta.tone)}>{meta.label}</span>
												{#if device.stale_reason}
													<span class="reason-text">{staleReasonLabel(device.stale_reason)}</span>
												{:else if device.unknown_reason}
													<span class="reason-text">
														{unknownReasonLabel(device.unknown_reason)}
													</span>
												{/if}
											</div>
										</td>
										<td>
											<div class="cell-stack numeric">
												{#if device.last_observation_received_ms !== null && matrix}
													<span>
														{formatDateTime(device.last_observation_received_ms)}
														<span class="text-muted">
															({formatElapsedFrom(
																device.last_observation_received_ms,
																matrix.evaluated_at_ms
															)})
														</span>
													</span>
													<span class="text-muted">
														{#if device.last_observation_time_source}
															{timeSourceLabel(device.last_observation_time_source)} ·
														{/if}
														Stale after {formatStaleThresholdMinutes(device.stale_after_ms)}
													</span>
												{:else}
													<span class="text-muted">No Defender report</span>
													<span class="text-muted">
														Stale after {formatStaleThresholdMinutes(device.stale_after_ms)}
													</span>
												{/if}
											</div>
										</td>
										<td>
											{#if device.owners.length > 0}
												<div class="owner-list">
													{#each device.owners as owner (owner)}
														<span class="badge badge-info">{policyOwnerLabel(owner)}</span>
													{/each}
												</div>
											{:else}
												<span class="text-muted">—</span>
											{/if}
										</td>
										<td>
											<div class="diff-actions">
												{#if device.differing_count > 0}
													<button
														type="button"
														class="button button-compact"
														aria-expanded={expanded}
														onclick={() => toggleDeviceExpand(device.device_id)}
													>
														{expanded ? 'Hide' : 'Show'}
														{device.differing_count}
														{device.differing_count === 1 ? 'diff' : 'diffs'}
													</button>
												{:else}
													<span class="text-muted">None</span>
												{/if}
												<button
													type="button"
													class="button button-compact"
													aria-expanded={expanded && Boolean(fullDetail)}
													disabled={Boolean(deviceDetailLoading[device.device_id])}
													onclick={() => void loadFullDeviceDetail(device)}
												>
													{deviceDetailLoading[device.device_id]
														? 'Loading…'
														: fullDetail
															? 'Refresh report'
															: 'Full report'}
												</button>
											</div>
										</td>
									</tr>

									{#if expanded}
										<tr class="diff-detail-row" data-diff-row={device.device_id}>
											<td colspan="6">
												<div class="diff-panel">
													{#if device.differing_fields.length > 0}
														<div class="diff-section">
															<h3>
																Differing Defender settings ({device.differing_fields.length})
															</h3>
															<div class="table-scroll">
																<table class="data-table diff-table">
																	<thead>
																		<tr>
																			<th scope="col">Setting</th>
																			<th scope="col">State</th>
																			<th scope="col">Authority</th>
																			<th scope="col">Desired</th>
																			<th scope="col">Actual</th>
																			<th scope="col">Reason / dependencies</th>
																		</tr>
																	</thead>
																	<tbody>
																		{#each device.differing_fields as diff (diff.setting)}
																			{const stateMeta = $derived(df56StateMeta(diff.state))}
																			<tr>
																				<th scope="row">
																					<div class="cell-stack">
																						<span>{formatSettingLabel(diff.setting)}</span>
																						<code class="text-muted">{diff.setting}</code>
																					</div>
																				</th>
																				<td>
																					<span class={badgeClass(stateMeta.tone)}>
																						{stateMeta.label}
																					</span>
																				</td>
																				<td>
																					{#if diff.owner}
																						<span class="badge badge-info">
																							{policyOwnerLabel(diff.owner)}
																						</span>
																					{:else}
																						<span class="text-muted">—</span>
																					{/if}
																				</td>
																				<td><code>{formatComplianceValue(diff.desired)}</code></td>
																				<td><code>{formatComplianceValue(diff.actual)}</code></td>
																				<td>
																					<div class="cell-stack">
																						{#if diff.reason}
																							<code>{diff.reason}</code>
																						{/if}
																						{#if diff.unmet_dependencies.length > 0}
																							<span class="text-muted">
																								Unmet: {diff.unmet_dependencies.join(', ')}
																							</span>
																						{/if}
																						{#if !diff.reason && diff.unmet_dependencies.length === 0}
																							<span class="text-muted">—</span>
																						{/if}
																					</div>
																				</td>
																			</tr>
																		{/each}
																	</tbody>
																</table>
															</div>
														</div>
													{:else if !fullDetail}
														<p class="text-muted">No differing fields reported for this device.</p>
													{/if}

													{#if deviceDetailError[device.device_id]}
														<div class="notice notice-critical" role="alert">
															{deviceDetailError[device.device_id]}
														</div>
													{/if}

													{#if fullDetail}
														<div class="diff-section">
															<h3>Full Defender observation</h3>
															{#if fullDetail.observation}
																<dl class="obs-meta">
																	<div>
																		<dt>Running mode</dt>
																		<dd>{runningModeLabel(fullDetail.observation.running_mode)}</dd>
																	</div>
																	<div>
																		<dt>Tamper protection</dt>
																		<dd>
																			{fullDetail.observation.tamper_protected === null
																				? 'Unknown'
																				: fullDetail.observation.tamper_protected
																					? 'Enabled'
																					: 'Disabled'}
																		</dd>
																	</div>
																	<div>
																		<dt>Signature age</dt>
																		<dd class="numeric">
																			{fullDetail.observation.signature_never_updated
																				? 'Never updated'
																				: fullDetail.observation.signature_age_hours !== null
																					? `${fullDetail.observation.signature_age_hours}h`
																					: 'Unknown'}
																		</dd>
																	</div>
																	<div>
																		<dt>Product / engine</dt>
																		<dd class="numeric">
																			<code>{fullDetail.observation.product_version ?? '—'}</code> /
																			<code>{fullDetail.observation.engine_version ?? '—'}</code>
																		</dd>
																	</div>
																</dl>
															{:else}
																<p class="text-muted">
																	No Defender observation metadata has been recorded yet.
																</p>
															{/if}

															{#if fullDetail.settings.length > 0}
																<div class="table-scroll">
																	<table class="data-table diff-table">
																		<thead>
																			<tr>
																				<th scope="col">Setting</th>
																				<th scope="col">State</th>
																				<th scope="col">Authority</th>
																				<th scope="col">Desired</th>
																				<th scope="col">Actual</th>
																				<th scope="col">Reason</th>
																			</tr>
																		</thead>
																		<tbody>
																			{#each fullDetail.settings as row (row.setting)}
																				{const rowMeta = $derived(df56StateMeta(row.state))}
																				<tr>
																					<th scope="row">
																						<span>{formatSettingLabel(row.setting)}</span>
																					</th>
																					<td>
																						<span class={badgeClass(rowMeta.tone)}>
																							{rowMeta.label}
																						</span>
																					</td>
																					<td>
																						{row.owner ? policyOwnerLabel(row.owner) : '—'}
																					</td>
																					<td><code>{formatComplianceValue(row.desired)}</code></td>
																					<td><code>{formatComplianceValue(row.actual)}</code></td>
																					<td>
																						{#if row.reason}
																							<code>{row.reason}</code>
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
														</div>
													{/if}
												</div>
											</td>
										</tr>
									{/if}
								{:else}
									<tr>
										<td colspan="6" class="text-muted">
											{loading
												? 'Loading Defender compliance…'
												: 'No devices match the current filters.'}
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>

					{#if nextCursor}
						<div class="pager-row">
							<button
								type="button"
								class="button"
								onclick={loadMore}
								disabled={loadingMore || loading}
							>
								{loadingMore ? 'Loading more…' : 'Load more devices'}
							</button>
						</div>
					{/if}
				</section>

				<!-- Tenant & site rollups on the same screen (Criterion 1) -->
				{#if matrix && (allTenants.length > 0 || allSites.length > 0)}
					<details class="panel section-grid" open={allTenants.length <= 12}>
						<summary class="disclosure-summary">
							Tenant &amp; site breakdown ({allTenants.length}
							{allTenants.length === 1 ? 'tenant' : 'tenants'}, {visibleSites.length}
							{visibleSites.length === 1 ? 'site' : 'sites'})
						</summary>

						{#if matrix.sites_truncated}
							<p class="notice notice-warn" role="status">
								Site table truncated to the first 2,000 sites; filter by tenant to inspect
								additional sites. Summary totals remain exact across all authorized devices.
							</p>
						{/if}

						<div class="rollup-tables">
							<div class="section-grid">
								<h2 id="compliance-tenants-heading">By tenant</h2>
								<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
								<div
									class="table-scroll"
									role="region"
									aria-labelledby="compliance-tenants-heading"
									tabindex="0"
								>
									<table class="data-table">
										<thead>
											<tr>
												<th scope="col">Tenant</th>
												<th scope="col" class="numeric">Total</th>
												<th scope="col" class="numeric">Compliant</th>
												<th scope="col" class="numeric">Drifting</th>
												<th scope="col" class="numeric">Failing</th>
												<th scope="col" class="numeric">Not applicable</th>
												<th scope="col" class="numeric">Stale</th>
												<th scope="col" class="numeric">Unknown</th>
											</tr>
										</thead>
										<tbody>
											{#each allTenants as tenant (tenant.tenant_id)}
												<tr>
													<th scope="row">
														<button
															type="button"
															class="link-button"
															aria-pressed={tenantFilter === tenant.tenant_id && siteFilter === ''}
															onclick={() => selectTenantRollup(tenant.tenant_id)}
														>
															{tenant.tenant_name}
														</button>
													</th>
													<td class="numeric">{tenant.counts.total_devices.toLocaleString()}</td>
													<td class="numeric">{tenant.counts.compliant.toLocaleString()}</td>
													<td class="numeric">{tenant.counts.drifting.toLocaleString()}</td>
													<td class="numeric">{tenant.counts.failing.toLocaleString()}</td>
													<td class="numeric">{tenant.counts.not_applicable.toLocaleString()}</td>
													<td class="numeric">{tenant.counts.stale.toLocaleString()}</td>
													<td class="numeric">{tenant.counts.unknown.toLocaleString()}</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
							</div>

							<div class="section-grid">
								<h2 id="compliance-sites-heading">By site</h2>
								<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
								<div
									class="table-scroll"
									role="region"
									aria-labelledby="compliance-sites-heading"
									tabindex="0"
								>
									<table class="data-table">
										<thead>
											<tr>
												<th scope="col">Site</th>
												<th scope="col">Tenant</th>
												<th scope="col" class="numeric">Total</th>
												<th scope="col" class="numeric">Compliant</th>
												<th scope="col" class="numeric">Drifting</th>
												<th scope="col" class="numeric">Failing</th>
												<th scope="col" class="numeric">Not applicable</th>
												<th scope="col" class="numeric">Stale</th>
												<th scope="col" class="numeric">Unknown</th>
											</tr>
										</thead>
										<tbody>
											{#each visibleSites as site (site.site_id)}
												<tr>
													<th scope="row">
														<button
															type="button"
															class="link-button"
															aria-pressed={siteFilter === site.site_id}
															onclick={() => selectSiteRollup(site.tenant_id, site.site_id)}
														>
															{site.site_name}
														</button>
													</th>
													<td>{site.tenant_name}</td>
													<td class="numeric">{site.counts.total_devices.toLocaleString()}</td>
													<td class="numeric">{site.counts.compliant.toLocaleString()}</td>
													<td class="numeric">{site.counts.drifting.toLocaleString()}</td>
													<td class="numeric">{site.counts.failing.toLocaleString()}</td>
													<td class="numeric">{site.counts.not_applicable.toLocaleString()}</td>
													<td class="numeric">{site.counts.stale.toLocaleString()}</td>
													<td class="numeric">{site.counts.unknown.toLocaleString()}</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
							</div>
						</div>
					</details>
				{/if}

				<!-- Published Q-50 / DF-65 freshness thresholds (Criterion 2) -->
				<details class="panel section-grid">
					<summary class="disclosure-summary"> When reports become stale </summary>
					<p class="text-muted">
						A Defender policy report becomes <strong>stale</strong> once two scheduled observations
						(including ±10% bounded jitter) are missed on either server receipt time or endpoint
						observation age, when the endpoint's clock cannot be relied on (the time came from the
						device clock alone, or is more than 5 min ahead of server time), or when a newer policy
						has replaced the one last reported. Stale endpoints are always excluded from current
						<strong>Compliant</strong> counts and setting state counts.
					</p>
					<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
					<div
						class="table-scroll"
						role="region"
						aria-label="Published staleness thresholds"
						tabindex="0"
					>
						<table class="data-table">
							<thead>
								<tr>
									<th scope="col">Signal</th>
									<th scope="col">Cadence</th>
									<th scope="col">Stale threshold</th>
									<th scope="col">Rule</th>
								</tr>
							</thead>
							<tbody>
								{#each PUBLISHED_STALE_THRESHOLDS as row (row.signal)}
									<tr>
										<th scope="row">{row.signal}</th>
										<td>{row.cadence}</td>
										<td class="numeric">{row.staleAfter}</td>
										<td>{row.rule}</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				</details>
			</div>
		{/if}
	</ConsoleShell>
{/if}

<style>
	.loading-shell {
		max-width: 72rem;
		margin: 0 auto;
		padding: 3rem 1.25rem;
	}

	.page-head {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-start;
		justify-content: space-between;
		gap: 1rem;
		margin-bottom: 1.25rem;
	}

	.page-head h1 {
		margin: 0 0 0.25rem;
		font-size: 1.5rem;
		line-height: 1.25;
	}

	.page-head p {
		margin: 0;
		max-width: 52rem;
	}

	.head-actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.5rem;
	}

	.section-grid {
		display: grid;
		gap: 0.85rem;
		margin-bottom: 1.25rem;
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

	.status-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(11.5rem, 1fr));
		gap: 0.75rem;
	}

	.status-card {
		display: grid;
		gap: 0.35rem;
		padding: 0.85rem 1rem;
		text-align: left;
		border: 1px solid var(--line-strong);
		border-radius: var(--radius-panel);
		background-color: var(--surface-raised);
		color: var(--ink);
		cursor: pointer;
	}

	.status-card:hover {
		background-color: var(--accent-soft);
	}

	.status-card-active {
		border-color: var(--accent);
		box-shadow: inset 0 0 0 1px var(--accent);
		background-color: var(--accent-soft);
	}

	.status-card-head {
		display: flex;
	}

	.status-card-count {
		font-size: 1.5rem;
		font-weight: 700;
		line-height: 1.2;
	}

	.status-card-desc {
		font-size: 0.8125rem;
		color: var(--muted);
		line-height: 1.35;
	}

	.filter-bar {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-end;
		gap: 0.85rem;
	}

	.filter-bar .field {
		min-width: 12rem;
		flex: 1 1 12rem;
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

	.df56-block {
		display: grid;
		gap: 0.5rem;
		padding-top: 0.5rem;
		border-top: 1px solid var(--line);
	}

	.df56-pills {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
	}

	.df56-pill {
		display: inline-flex;
		align-items: center;
		gap: 0.5rem;
		min-height: 2.25rem;
		padding: 0.25rem 0.65rem;
		border: 1px solid var(--line-strong);
		border-radius: var(--radius-control);
		background-color: var(--surface);
		color: var(--ink);
		font-size: 0.875rem;
		cursor: pointer;
	}

	.df56-pill:hover {
		background-color: var(--accent-soft);
	}

	.df56-pill-active {
		border-color: var(--accent);
		box-shadow: inset 0 0 0 1px var(--accent);
		background-color: var(--accent-soft);
	}

	.df56-pill-count {
		font-weight: 700;
	}

	.cell-stack {
		display: grid;
		gap: 0.2rem;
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
	}

	.owner-list {
		display: flex;
		flex-wrap: wrap;
		gap: 0.35rem;
	}

	.diff-actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.4rem;
	}

	.button-compact {
		min-height: 2rem;
		padding: 0.2rem 0.65rem;
		font-size: 0.8125rem;
	}

	.button-inline {
		margin-left: 0.75rem;
		min-height: 2rem;
		padding: 0.2rem 0.75rem;
	}

	.diff-detail-row td {
		background-color: var(--surface-sunken);
		padding: 1rem;
	}

	.diff-panel {
		display: grid;
		gap: 1rem;
	}

	.diff-section {
		display: grid;
		gap: 0.5rem;
	}

	.diff-section h3 {
		margin: 0;
		font-size: 0.9375rem;
	}

	.diff-table {
		background-color: var(--surface);
	}

	.obs-meta {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(11rem, 1fr));
		gap: 0.75rem;
		margin: 0;
		padding: 0.75rem 1rem;
		border: 1px solid var(--line);
		border-radius: var(--radius-control);
		background-color: var(--surface);
	}

	.obs-meta dt {
		font-size: 0.75rem;
		color: var(--muted);
		font-weight: 600;
	}

	.obs-meta dd {
		margin: 0.15rem 0 0;
		font-size: 0.875rem;
	}

	.pager-row {
		display: flex;
		justify-content: flex-start;
	}

	.disclosure-summary {
		font-weight: 600;
		cursor: pointer;
		padding: 0.25rem 0;
	}

	.rollup-tables {
		display: grid;
		gap: 1.25rem;
	}

	.link-button {
		padding: 0;
		border: 0;
		background: transparent;
		color: var(--accent);
		font: inherit;
		font-weight: 600;
		text-align: left;
		text-decoration: underline;
		text-decoration-thickness: from-font;
		text-underline-offset: 0.18em;
		cursor: pointer;
	}

	.link-button:hover {
		color: var(--accent-strong);
	}
</style>
