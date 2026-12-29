<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { resolve } from '$app/paths';
	import type {
		DevicePatchHistoryResponse,
		DeviceRing,
		PatchComplianceDeviceRow,
		PatchComplianceSummaryResponse,
		PatchDeviceState,
		PatchLatencyTargetsResponse,
		PatchServicingStatus
	} from '#lib/api/types.ts';
	import { ConsoleApiError, DuplicateSubmissionError, RequestCancelledError } from '../api.ts';
	import { formatElapsedFrom } from '../compliance.ts';
	import ExportButtons from '../ExportButtons.svelte';
	import {
		badgeClass,
		deviceStatus,
		formatDateTime,
		ringLabel,
		shortId,
		timeSourceLabel
	} from '../format.ts';
	import {
		COMMERCIAL_ESU_CAVEAT,
		esuCoverageDetail,
		exceptionSourceLabel,
		formatExceptionSummary,
		formatLatencyDays,
		formatLatencyShare,
		formatServicingRelease,
		formatTargetDays,
		LATENCY_SEVERITY_ROWS,
		latencyBucketMeta,
		latencyShareTone,
		parseTargetDaysInput,
		PATCH_DEVICE_STATES,
		PATCH_SERVICING_STATUSES,
		patchControlLabel,
		patchDeviceStateMeta,
		patchServicingCount,
		patchServicingMeta,
		patchStateCount,
		restartPolicyLabel,
		unverifiedDetailNotes,
		updateManagerLabel
	} from '../patch-compliance.ts';
	import { canExportReports, canManagePatchTargets } from '../permissions.ts';
	import { consoleStore } from '../store.svelte.ts';
	import { RINGS } from '../update-policy.ts';
	import {
		hresultText,
		scanResultLabel,
		severityLabel,
		severityTone,
		sourceLabel
	} from '../updates.ts';

	const PAGE_LIMIT = 100;

	let {
		initialTenantId = '',
		initialSiteId = '',
		initialRing = '',
		initialState = '',
		initialServicing = '',
		initialQuery = ''
	}: {
		initialTenantId?: string;
		initialSiteId?: string;
		initialRing?: DeviceRing | '';
		initialState?: PatchDeviceState | '';
		initialServicing?: PatchServicingStatus | '';
		initialQuery?: string;
	} = $props();

	let tenantFilter = $state<string>('');
	let siteFilter = $state<string>('');
	let ringFilter = $state<DeviceRing | ''>('');
	let stateFilter = $state<PatchDeviceState | ''>('');
	let servicingFilter = $state<PatchServicingStatus | ''>('');
	let searchInput = $state<string>('');
	let appliedQuery = $state<string>('');
	let initialized = $state(false);

	let summary = $state.raw<PatchComplianceSummaryResponse | null>(null);
	let knownTenants = $state.raw<PatchComplianceSummaryResponse['tenants']>([]);
	let knownSites = $state.raw<PatchComplianceSummaryResponse['sites']>([]);
	let devices = $state.raw<PatchComplianceDeviceRow[]>([]);
	let totalMatching = $state(0);
	let nextCursor = $state<string | null>(null);
	let loading = $state(false);
	let loadingMore = $state(false);
	let errorMessage = $state<string | null>(null);
	let exportError = $state<string | null>(null);
	let exportNotice = $state<string | null>(null);
	let filterGeneration = $state(0);

	// Inline per-device latency & exceptions expansion (`P3.3` Criterion 3).
	let expandedDeviceIds = $state<Record<string, boolean>>({});
	let deviceHistories = $state<Record<string, DevicePatchHistoryResponse>>({});
	let deviceHistoryLoading = $state<Record<string, boolean>>({});
	let deviceHistoryError = $state<Record<string, string>>({});

	// Tenant latency targets (`MT-290`): loaded & editable when a single tenant is selected.
	let targets = $state.raw<PatchLatencyTargetsResponse | null>(null);
	let targetsLoading = $state(false);
	let targetsError = $state<string | null>(null);
	let targetsNotice = $state<string | null>(null);
	let targetsNoticeEl = $state<HTMLDivElement | null>(null);
	let targetsSaving = $state(false);
	let editingTargets = $state(false);
	let draftCritical = $state('');
	let draftImportant = $state('');
	let draftModerate = $state('');
	let draftLow = $state('');
	let draftNotRated = $state('');
	let targetFieldErrors = $state<Record<string, string>>({});

	let activeController: AbortController | null = null;
	let targetsController: AbortController | null = null;
	let requestSeq = 0;
	let targetsSeq = 0;

	const session = $derived(consoleStore.session);
	const allTenants = $derived(summary?.tenants ?? []);
	const allSites = $derived(summary?.sites ?? []);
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
	const filteredTenantRecord = $derived(
		tenantFilter !== ''
			? (consoleStore.tenants.find((t) => t.tenant_id === tenantFilter) ?? null)
			: null
	);
	const filteredTenantArchived = $derived(filteredTenantRecord?.archived ?? false);
	const canEditTargets = $derived(
		tenantFilter !== '' && canManagePatchTargets(session, tenantFilter, filteredTenantArchived)
	);
	const allowExport = $derived(
		canExportReports(session, tenantFilter === '' ? null : tenantFilter, filteredTenantArchived)
	);
	const hasActiveFilters = $derived(
		tenantFilter !== '' ||
			siteFilter !== '' ||
			ringFilter !== '' ||
			stateFilter !== '' ||
			servicingFilter !== '' ||
			appliedQuery !== ''
	);
	const showEsuCaveat = $derived(
		summary !== null &&
			(summary.servicing.esu_covered > 0 ||
				summary.servicing.out_of_servicing > 0 ||
				devices.some((d) => d.servicing.consumer_esu_caveat))
	);

	onMount(() => {
		tenantFilter = initialTenantId;
		siteFilter = initialSiteId;
		ringFilter = initialRing;
		stateFilter = initialState;
		servicingFilter = initialServicing;
		searchInput = initialQuery;
		appliedQuery = initialQuery;
		initialized = true;
		return () => {
			activeController?.abort();
			targetsController?.abort();
		};
	});

	$effect(() => {
		if (!initialized) return;
		if (consoleStore.status !== 'signed_in') {
			activeController?.abort();
			activeController = null;
			targetsController?.abort();
			targetsController = null;
			summary = null;
			knownTenants = [];
			knownSites = [];
			devices = [];
			totalMatching = 0;
			nextCursor = null;
			loading = false;
			loadingMore = false;
			errorMessage = null;
			targets = null;
			editingTargets = false;
			return;
		}
		const t = tenantFilter;
		const s = siteFilter;
		const r = ringFilter;
		const st = stateFilter;
		const sv = servicingFilter;
		const q = appliedQuery;
		void loadDashboard({
			tenantId: t,
			siteId: s,
			ring: r,
			state: st,
			servicing: sv,
			q,
			after: undefined,
			append: false
		});
	});

	$effect(() => {
		if (!initialized || consoleStore.status !== 'signed_in') return;
		const t = tenantFilter;
		editingTargets = false;
		targetsNotice = null;
		targetsError = null;
		targetFieldErrors = {};
		if (t === '') {
			targetsController?.abort();
			targetsController = null;
			targets = null;
			targetsLoading = false;
			return;
		}
		void loadTargets(t);
	});

	async function loadTargets(forTenantId: string) {
		targetsController?.abort();
		const controller = new AbortController();
		targetsController = controller;
		const seq = ++targetsSeq;
		targetsLoading = true;
		targetsError = null;
		try {
			const res = await consoleStore.api.getPatchLatencyTargets(forTenantId, controller.signal);
			if (seq !== targetsSeq) return;
			targets = res;
		} catch (error) {
			if (error instanceof RequestCancelledError || seq !== targetsSeq) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			targetsError =
				error instanceof ConsoleApiError ? error.message : 'Could not load tenant patch targets.';
		} finally {
			if (seq === targetsSeq) targetsLoading = false;
		}
	}

	async function loadDashboard(opts: {
		tenantId: string;
		siteId: string;
		ring: DeviceRing | '';
		state: PatchDeviceState | '';
		servicing: PatchServicingStatus | '';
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
			if (opts.append) {
				const devicesRes =
					opts.tenantId !== ''
						? await consoleStore.api.getTenantPatchComplianceDevices(
								opts.tenantId,
								{
									siteId: opts.siteId || undefined,
									ring: opts.ring || undefined,
									state: opts.state || undefined,
									servicing: opts.servicing || undefined,
									q: opts.q || undefined,
									after: opts.after,
									limit: PAGE_LIMIT
								},
								controller.signal
							)
						: await consoleStore.api.getFleetPatchComplianceDevices(
								{
									siteId: opts.siteId || undefined,
									ring: opts.ring || undefined,
									state: opts.state || undefined,
									servicing: opts.servicing || undefined,
									q: opts.q || undefined,
									after: opts.after,
									limit: PAGE_LIMIT
								},
								controller.signal
							);
				if (seq !== requestSeq) return;
				const seen = new Set(devices.map((d) => d.device_id));
				devices = [...devices, ...devicesRes.devices.filter((d) => !seen.has(d.device_id))];
				totalMatching = devicesRes.total_matching;
				nextCursor = devicesRes.next_cursor;
				return;
			}

			const [summaryRes, devicesRes] =
				opts.tenantId !== ''
					? await Promise.all([
							consoleStore.api.getTenantPatchComplianceSummary(
								opts.tenantId,
								{
									siteId: opts.siteId || undefined,
									ring: opts.ring || undefined,
									state: opts.state || undefined,
									servicing: opts.servicing || undefined
								},
								controller.signal
							),
							consoleStore.api.getTenantPatchComplianceDevices(
								opts.tenantId,
								{
									siteId: opts.siteId || undefined,
									ring: opts.ring || undefined,
									state: opts.state || undefined,
									servicing: opts.servicing || undefined,
									q: opts.q || undefined,
									limit: PAGE_LIMIT
								},
								controller.signal
							)
						])
					: await Promise.all([
							consoleStore.api.getFleetPatchComplianceSummary(
								{
									siteId: opts.siteId || undefined,
									ring: opts.ring || undefined,
									state: opts.state || undefined,
									servicing: opts.servicing || undefined
								},
								controller.signal
							),
							consoleStore.api.getFleetPatchComplianceDevices(
								{
									siteId: opts.siteId || undefined,
									ring: opts.ring || undefined,
									state: opts.state || undefined,
									servicing: opts.servicing || undefined,
									q: opts.q || undefined,
									limit: PAGE_LIMIT
								},
								controller.signal
							)
						]);

			if (seq !== requestSeq) return;
			summary = summaryRes;
			if (opts.tenantId === '' && opts.siteId === '') {
				knownTenants = summaryRes.tenants;
				knownSites = summaryRes.sites;
			} else if (opts.tenantId !== '' && opts.siteId === '' && knownSites.length === 0) {
				knownSites = summaryRes.sites;
			}
			devices = devicesRes.devices;
			totalMatching = devicesRes.total_matching;
			nextCursor = devicesRes.next_cursor;
			filterGeneration += 1;
		} catch (error) {
			if (error instanceof RequestCancelledError || seq !== requestSeq) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			errorMessage =
				error instanceof ConsoleApiError
					? error.message
					: 'Could not load patch compliance dashboard.';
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

	function handleRingSelect(event: Event) {
		ringFilter = (event.currentTarget as HTMLSelectElement).value as DeviceRing | '';
	}

	function handleStateSelect(event: Event) {
		stateFilter = (event.currentTarget as HTMLSelectElement).value as PatchDeviceState | '';
	}

	function handleServicingSelect(event: Event) {
		servicingFilter = (event.currentTarget as HTMLSelectElement).value as PatchServicingStatus | '';
	}

	function toggleStateCard(state: PatchDeviceState) {
		stateFilter = stateFilter === state ? '' : state;
	}

	function toggleServicingPill(status: PatchServicingStatus) {
		servicingFilter = servicingFilter === status ? '' : status;
	}

	function selectTenantRollup(id: string) {
		if (tenantFilter === id && siteFilter === '') {
			tenantFilter = '';
		} else {
			tenantFilter = id;
			siteFilter = '';
		}
	}

	function selectSiteRollup(tId: string, sId: string) {
		if (tenantFilter === tId && siteFilter === sId) {
			siteFilter = '';
		} else {
			tenantFilter = tId;
			siteFilter = sId;
		}
	}

	function selectRingRollup(ring: DeviceRing) {
		ringFilter = ringFilter === ring ? '' : ring;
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
		stateFilter = '';
		servicingFilter = '';
		searchInput = '';
		appliedQuery = '';
	}

	function refreshNow() {
		exportError = null;
		exportNotice = null;
		void loadDashboard({
			tenantId: tenantFilter,
			siteId: siteFilter,
			ring: ringFilter,
			state: stateFilter,
			servicing: servicingFilter,
			q: appliedQuery,
			after: undefined,
			append: false
		});
		if (tenantFilter !== '') {
			void loadTargets(tenantFilter);
		}
	}

	async function toggleDeviceLatencyDetail(device: PatchComplianceDeviceRow) {
		const id = device.device_id;
		if (expandedDeviceIds[id]) {
			expandedDeviceIds = { ...expandedDeviceIds, [id]: false };
			return;
		}
		expandedDeviceIds = { ...expandedDeviceIds, [id]: true };
		if (deviceHistories[id] || deviceHistoryLoading[id]) return;
		deviceHistoryLoading = { ...deviceHistoryLoading, [id]: true };
		deviceHistoryError = { ...deviceHistoryError, [id]: '' };
		try {
			const detail = await consoleStore.api.getDevicePatchHistory(
				device.tenant_id,
				device.device_id
			);
			deviceHistories = { ...deviceHistories, [id]: detail };
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			deviceHistoryError = {
				...deviceHistoryError,
				[id]:
					error instanceof ConsoleApiError
						? error.message
						: 'Could not load device latency and exceptions.'
			};
		} finally {
			deviceHistoryLoading = { ...deviceHistoryLoading, [id]: false };
		}
	}

	function loadMore() {
		if (!nextCursor || loadingMore || loading) return;
		void loadDashboard({
			tenantId: tenantFilter,
			siteId: siteFilter,
			ring: ringFilter,
			state: stateFilter,
			servicing: servicingFilter,
			q: appliedQuery,
			after: nextCursor,
			append: true
		});
	}

	function openTargetEditor() {
		if (!targets) return;
		draftCritical = targets.critical_days === null ? '' : String(targets.critical_days);
		draftImportant = targets.important_days === null ? '' : String(targets.important_days);
		draftModerate = targets.moderate_days === null ? '' : String(targets.moderate_days);
		draftLow = targets.low_days === null ? '' : String(targets.low_days);
		draftNotRated = targets.not_rated_days === null ? '' : String(targets.not_rated_days);
		targetFieldErrors = {};
		targetsError = null;
		targetsNotice = null;
		editingTargets = true;
	}

	async function saveTargets(event: SubmitEvent) {
		event.preventDefault();
		if (!tenantFilter || targetsSaving) return;
		const parsedCritical = parseTargetDaysInput(draftCritical);
		const parsedImportant = parseTargetDaysInput(draftImportant);
		const parsedModerate = parseTargetDaysInput(draftModerate);
		const parsedLow = parseTargetDaysInput(draftLow);
		const parsedNotRated = parseTargetDaysInput(draftNotRated);

		const errs: Record<string, string> = {};
		if (!parsedCritical.ok) errs.critical = parsedCritical.error;
		if (!parsedImportant.ok) errs.important = parsedImportant.error;
		if (!parsedModerate.ok) errs.moderate = parsedModerate.error;
		if (!parsedLow.ok) errs.low = parsedLow.error;
		if (!parsedNotRated.ok) errs.not_rated = parsedNotRated.error;
		targetFieldErrors = errs;
		if (
			!parsedCritical.ok ||
			!parsedImportant.ok ||
			!parsedModerate.ok ||
			!parsedLow.ok ||
			!parsedNotRated.ok
		) {
			return;
		}

		const forTenant = tenantFilter;
		targetsSaving = true;
		targetsError = null;
		targetsNotice = null;
		try {
			const updated = await consoleStore.api.setPatchLatencyTargets(forTenant, {
				critical_days: parsedCritical.value,
				important_days: parsedImportant.value,
				moderate_days: parsedModerate.value,
				low_days: parsedLow.value,
				not_rated_days: parsedNotRated.value
			});
			if (tenantFilter !== forTenant) return;
			targets = updated;
			editingTargets = false;
			targetsNotice = 'Saved patch latency targets and refreshed compliance counts.';
			await tick();
			targetsNoticeEl?.focus();
			refreshNow();
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			targetsError =
				error instanceof ConsoleApiError ? error.message : 'Could not save patch latency targets.';
		} finally {
			targetsSaving = false;
		}
	}
</script>

<div
	class="patch-dashboard"
	data-patch-compliance-page="true"
	data-loading={loading ? 'true' : 'false'}
	data-filter-generation={filterGeneration}
>
	<div class="sub-head">
		<p class="text-muted">
			Fleet-wide and per-tenant Windows patch compliance, Microsoft servicing status, and 12-month
			patch latency. Only verified complete Microsoft scans with zero missing updates count as
			<strong>Current</strong>. Manage approvals, holds, and declines on the
			<a href={resolve('/updates')}>Windows updates</a> page.
		</p>
		<div class="head-actions">
			{#if allowExport}
				<ExportButtons
					scopeTag="patch-compliance"
					disabled={loading}
					onExport={(format) =>
						consoleStore.api.exportPatchCompliance({
							format,
							tenantId: tenantFilter || undefined,
							siteId: siteFilter || undefined,
							ring: ringFilter || undefined,
							state: stateFilter || undefined,
							servicing: servicingFilter || undefined,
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
		<div class="notice notice-critical" role="alert" data-export-error="patch-compliance">
			{exportError}
		</div>
	{/if}

	{#if exportNotice}
		<div class="notice notice-ok" role="status" data-export-notice="patch-compliance">
			{exportNotice}
		</div>
	{/if}

	{#if selectedTenantRecord?.archived && tenantFilter !== selectedTenantRecord.tenant_id}
		<div class="notice notice-info" role="status">
			Archived tenant <strong>{selectedTenantRecord.name}</strong> is excluded from active fleet
			totals.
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

	<!-- 8-state patch compliance summary cards -->
	<section class="section-grid" aria-labelledby="patch-summary-heading">
		<div class="section-head">
			<h2 id="patch-summary-heading">Patch state summary</h2>
			{#if summary}
				<p
					class="field-hint numeric"
					role="status"
					aria-live="polite"
					data-patch-totals-meta="true"
				>
					{summary.totals.total_devices.toLocaleString()}
					{summary.totals.total_devices === 1 ? 'device' : 'devices'} in scope · Lifecycle table
					<code>{summary.lifecycle_table_version}</code> · Evaluated
					{formatDateTime(summary.evaluated_at_ms)}
				</p>
			{/if}
		</div>

		<div class="status-grid" role="group" aria-label="Filter by patch compliance state">
			{#each PATCH_DEVICE_STATES as entry (entry.state)}
				{const count = $derived(summary ? patchStateCount(summary.totals, entry.state) : 0)}
				{const active = $derived(stateFilter === entry.state)}
				<button
					type="button"
					class={['status-card', active && 'status-card-active']}
					data-patch-state-card={entry.state}
					aria-pressed={active}
					onclick={() => toggleStateCard(entry.state)}
				>
					<span class="status-card-head">
						<span class={badgeClass(entry.tone)}>{entry.label}</span>
					</span>
					<span class="status-card-count numeric" data-patch-state-count={entry.state}>
						{count.toLocaleString()}
					</span>
					<span class="status-card-desc">{entry.shortDescription}</span>
				</button>
			{/each}
		</div>
	</section>

	<!-- Servicing & commercial ESU breakdown -->
	<section class="panel section-grid" aria-labelledby="patch-servicing-heading">
		<div class="section-head">
			<h2 id="patch-servicing-heading">Microsoft servicing &amp; ESU coverage</h2>
			{#if summary}
				<p class="field-hint numeric">
					All four servicing buckets reconcile to {summary.totals.total_devices.toLocaleString()}
					{summary.totals.total_devices === 1 ? 'device' : 'devices'}.
				</p>
			{/if}
		</div>

		<div class="pill-row" role="group" aria-label="Filter by servicing status">
			{#each PATCH_SERVICING_STATUSES as entry (entry.status)}
				{const count = $derived(summary ? patchServicingCount(summary.servicing, entry.status) : 0)}
				{const active = $derived(servicingFilter === entry.status)}
				<button
					type="button"
					class={['filter-pill', active && 'filter-pill-active']}
					data-servicing-pill={entry.status}
					aria-pressed={active}
					onclick={() => toggleServicingPill(entry.status)}
				>
					<span class={badgeClass(entry.tone)}>{entry.label}</span>
					<span class="pill-count numeric" data-servicing-count={entry.status}>
						{count.toLocaleString()}
					</span>
				</button>
			{/each}
		</div>

		{#if showEsuCaveat}
			<p class="field-hint" data-testid="esu-commercial-caveat">{COMMERCIAL_ESU_CAVEAT}</p>
		{/if}
	</section>

	<!-- Filter bar -->
	<section class="panel section-grid" aria-labelledby="patch-filters-heading">
		<div class="section-head">
			<h2 id="patch-filters-heading">Filters</h2>
			{#if hasActiveFilters}
				<button type="button" class="button" onclick={resetFilters} data-patch-reset-filters="true">
					Reset filters
				</button>
			{/if}
		</div>

		<div class="filter-bar">
			<div class="field">
				<label for="patch-tenant-filter">Tenant</label>
				<select id="patch-tenant-filter" value={tenantFilter} onchange={handleTenantSelect}>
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
				<label for="patch-site-filter">Site</label>
				<select id="patch-site-filter" value={siteFilter} onchange={handleSiteSelect}>
					<option value="">All sites ({visibleFilterSites.length})</option>
					{#each visibleFilterSites as site (site.site_id)}
						<option value={site.site_id}>
							{tenantFilter === '' ? `${site.tenant_name} — ` : ''}{site.site_name} ({site.counts
								.total_devices})
						</option>
					{/each}
				</select>
			</div>

			<div class="field">
				<label for="patch-ring-filter">Ring</label>
				<select id="patch-ring-filter" value={ringFilter} onchange={handleRingSelect}>
					<option value="">All rings</option>
					{#each RINGS as ring (ring)}
						<option value={ring}>{ringLabel(ring)}</option>
					{/each}
				</select>
			</div>

			<div class="field">
				<label for="patch-state-filter">Patch state</label>
				<select id="patch-state-filter" value={stateFilter} onchange={handleStateSelect}>
					<option value="">All states</option>
					{#each PATCH_DEVICE_STATES as entry (entry.state)}
						<option value={entry.state}>{entry.label}</option>
					{/each}
				</select>
			</div>

			<div class="field">
				<label for="patch-servicing-filter">Servicing</label>
				<select
					id="patch-servicing-filter"
					value={servicingFilter}
					onchange={handleServicingSelect}
				>
					<option value="">All servicing states</option>
					{#each PATCH_SERVICING_STATUSES as entry (entry.status)}
						<option value={entry.status}>{entry.label}</option>
					{/each}
				</select>
			</div>

			<form class="search-form" onsubmit={handleSearchSubmit}>
				<div class="field">
					<label for="patch-hostname-search">Hostname</label>
					<div class="search-row">
						<input
							id="patch-hostname-search"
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

	<!-- 12-month rolling patch latency + tenant target editor -->
	{#if summary}
		<section class="panel section-grid" aria-labelledby="patch-latency-heading">
			<div class="section-head">
				<div>
					<h2 id="patch-latency-heading">12-month rolling patch latency</h2>
					<p class="field-hint">
						Updates released in the last 365 days judged against each tenant’s targets. When no
						updates have met or missed a target, share is shown as <strong>No data</strong> and never
						100%. Exceptions never convert missed updates into met.
					</p>
				</div>
				{#if tenantFilter !== '' && canEditTargets && targets && !editingTargets}
					<button
						type="button"
						class="button"
						onclick={openTargetEditor}
						data-testid="edit-latency-targets"
					>
						Edit latency targets
					</button>
				{/if}
			</div>

			{#if targetsNotice}
				<div
					class="notice notice-ok"
					role="status"
					tabindex="-1"
					bind:this={targetsNoticeEl}
					data-testid="latency-targets-notice"
				>
					{targetsNotice}
				</div>
			{/if}

			{#if targetsError}
				<div class="notice notice-critical" role="alert">{targetsError}</div>
			{/if}

			{#if tenantFilter === ''}
				<p class="field-hint">
					Select a specific tenant above to view or edit that tenant’s latency targets in days.
				</p>
			{:else if targetsLoading && !targets}
				<p class="text-muted" role="status">Loading tenant latency targets…</p>
			{:else if editingTargets && canEditTargets}
				<form
					class="targets-form"
					novalidate
					aria-label="Edit tenant patch latency targets"
					onsubmit={saveTargets}
				>
					<p class="field-hint">
						Set targets in days from 1 to 365, or leave blank for no target. Unrated security and
						critical updates automatically use the Critical target.
					</p>
					<div class="targets-inputs">
						<div class="field">
							<label for="target-critical-days">Critical (days)</label>
							<input
								id="target-critical-days"
								type="text"
								inputmode="numeric"
								placeholder="14"
								aria-invalid={targetFieldErrors.critical ? 'true' : undefined}
								aria-describedby={targetFieldErrors.critical ? 'target-critical-error' : undefined}
								bind:value={draftCritical}
							/>
							{#if targetFieldErrors.critical}
								<p id="target-critical-error" class="field-error" role="alert">
									{targetFieldErrors.critical}
								</p>
							{/if}
						</div>

						<div class="field">
							<label for="target-important-days">Important (days)</label>
							<input
								id="target-important-days"
								type="text"
								inputmode="numeric"
								placeholder="30"
								aria-invalid={targetFieldErrors.important ? 'true' : undefined}
								aria-describedby={targetFieldErrors.important
									? 'target-important-error'
									: undefined}
								bind:value={draftImportant}
							/>
							{#if targetFieldErrors.important}
								<p id="target-important-error" class="field-error" role="alert">
									{targetFieldErrors.important}
								</p>
							{/if}
						</div>

						<div class="field">
							<label for="target-moderate-days">Moderate (days)</label>
							<input
								id="target-moderate-days"
								type="text"
								inputmode="numeric"
								placeholder="No target"
								aria-invalid={targetFieldErrors.moderate ? 'true' : undefined}
								aria-describedby={targetFieldErrors.moderate ? 'target-moderate-error' : undefined}
								bind:value={draftModerate}
							/>
							{#if targetFieldErrors.moderate}
								<p id="target-moderate-error" class="field-error" role="alert">
									{targetFieldErrors.moderate}
								</p>
							{/if}
						</div>

						<div class="field">
							<label for="target-low-days">Low (days)</label>
							<input
								id="target-low-days"
								type="text"
								inputmode="numeric"
								placeholder="No target"
								aria-invalid={targetFieldErrors.low ? 'true' : undefined}
								aria-describedby={targetFieldErrors.low ? 'target-low-error' : undefined}
								bind:value={draftLow}
							/>
							{#if targetFieldErrors.low}
								<p id="target-low-error" class="field-error" role="alert">
									{targetFieldErrors.low}
								</p>
							{/if}
						</div>

						<div class="field">
							<label for="target-not-rated-days">Other not rated (days)</label>
							<input
								id="target-not-rated-days"
								type="text"
								inputmode="numeric"
								placeholder="No target"
								aria-invalid={targetFieldErrors.not_rated ? 'true' : undefined}
								aria-describedby={targetFieldErrors.not_rated
									? 'target-not-rated-error'
									: undefined}
								bind:value={draftNotRated}
							/>
							{#if targetFieldErrors.not_rated}
								<p id="target-not-rated-error" class="field-error" role="alert">
									{targetFieldErrors.not_rated}
								</p>
							{/if}
						</div>
					</div>

					<div class="form-actions">
						<button type="submit" class="button button-primary" disabled={targetsSaving}>
							{targetsSaving ? 'Saving…' : 'Save targets'}
						</button>
						<button
							type="button"
							class="button"
							disabled={targetsSaving}
							onclick={() => {
								editingTargets = false;
								targetFieldErrors = {};
							}}
						>
							Cancel
						</button>
					</div>
				</form>
			{:else if targets && !canEditTargets}
				<p class="field-hint" data-testid="latency-targets-readonly">
					Targets are read-only for your role{filteredTenantArchived ? ' (archived tenant)' : ''}.
				</p>
			{/if}

			<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
			<div class="table-scroll" role="region" aria-labelledby="patch-latency-heading" tabindex="0">
				<table class="data-table" data-patch-latency-table="true">
					<thead>
						<tr>
							<th scope="col">Severity</th>
							{#if targets}
								<th scope="col" class="numeric">Target</th>
							{/if}
							<th scope="col" class="numeric">Met</th>
							<th scope="col" class="numeric">Missed</th>
							<th scope="col" class="numeric">Not due</th>
							<th scope="col" class="numeric">Outside targets</th>
							<th scope="col">Exceptions</th>
							<th scope="col" class="numeric">12-month share</th>
						</tr>
					</thead>
					<tbody>
						{#each LATENCY_SEVERITY_ROWS as row (row.key)}
							{const counts = $derived(summary.latency[row.key])}
							<tr data-latency-row={row.key}>
								<th scope="row">
									<div class="cell-stack">
										<span>{row.label}</span>
										{#if row.note}
											<span class="field-hint">{row.note}</span>
										{/if}
									</div>
								</th>
								{#if targets}
									<td class="numeric">
										{row.targetKey ? formatTargetDays(targets[row.targetKey]) : '—'}
									</td>
								{/if}
								<td class="numeric">{counts.met.toLocaleString()}</td>
								<td class="numeric">{counts.missed.toLocaleString()}</td>
								<td class="numeric">{counts.not_due.toLocaleString()}</td>
								<td class="numeric">{counts.outside.toLocaleString()}</td>
								<td>{formatExceptionSummary(counts)}</td>
								<td class="numeric">
									<span class={badgeClass(latencyShareTone(counts))} data-latency-share={row.key}>
										{formatLatencyShare(counts)}
									</span>
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		</section>
	{/if}

	<!-- Paginated device compliance table -->
	<section class="section-grid" aria-labelledby="patch-devices-heading">
		<div class="section-head">
			<h2 id="patch-devices-heading">Devices</h2>
			<p
				class="field-hint numeric"
				role="status"
				aria-live="polite"
				data-patch-devices-summary="true"
			>
				{#if loading}
					Updating patch compliance…
				{:else}
					Showing {devices.length.toLocaleString()} of {totalMatching.toLocaleString()} matching
					{totalMatching === 1 ? 'device' : 'devices'}{nextCursor ? ' (more available)' : ''}
				{/if}
			</p>
		</div>

		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<div class="table-scroll" role="region" aria-labelledby="patch-devices-heading" tabindex="0">
			<table class="data-table" data-patch-devices-table="true">
				<thead>
					<tr>
						<th scope="col">Device</th>
						<th scope="col">Patch state</th>
						<th scope="col">Servicing &amp; ESU</th>
						<th scope="col">Last complete scan &amp; latest attempt</th>
						<th scope="col">Source, manager &amp; windows</th>
						<th scope="col" class="numeric">Missing &amp; 12-mo share</th>
					</tr>
				</thead>
				<tbody>
					{#each devices as device (device.device_id)}
						{const stateMeta = $derived(patchDeviceStateMeta(device.state))}
						{const servMeta = $derived(patchServicingMeta(device.servicing.status))}
						{const conn = $derived(
							deviceStatus({
								connected: device.connected,
								revoked_ms: device.revoked_ms,
								agent_removed_ms: device.agent_removed_ms
							})
						)}
						{const unverifiedNotes = $derived(unverifiedDetailNotes(device))}
						{const esuNote = $derived(esuCoverageDetail(device.servicing))}
						{const expanded = $derived(Boolean(expandedDeviceIds[device.device_id]))}
						{const detailHistory = $derived(deviceHistories[device.device_id])}
						{const detailLoading = $derived(Boolean(deviceHistoryLoading[device.device_id]))}
						{const detailErr = $derived(deviceHistoryError[device.device_id] ?? '')}
						<tr data-patch-device-row={device.device_id} data-patch-device-state={device.state}>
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
									<div>
										<span class={badgeClass(stateMeta.tone)}>{stateMeta.label}</span>
									</div>
									{#each unverifiedNotes as note (note)}
										<span class="reason-text">{note}</span>
									{/each}
									{#if device.state === 'stale' && !device.snapshot_current}
										<span class="reason-text">Snapshot is older than the freshness threshold.</span>
									{/if}
								</div>
							</td>
							<td>
								<div class="cell-stack">
									<div>
										<span class={badgeClass(servMeta.tone)}>
											{servMeta.label}{device.servicing.status === 'esu_covered' &&
											device.servicing.esu_year !== null
												? ` · Year ${device.servicing.esu_year}`
												: ''}
										</span>
									</div>
									<span class="reason-text">{formatServicingRelease(device.servicing)}</span>
									{#if device.servicing.servicing_end_date}
										<span class="field-hint numeric">
											Standard end: {device.servicing.servicing_end_date}
										</span>
									{/if}
									{#if esuNote}
										<span class="reason-text">{esuNote}</span>
									{/if}
									{#if device.servicing.consumer_esu_caveat}
										<span class="field-hint">
											Commercial ESU check only (consumer or cloud ESU reads out of servicing).
										</span>
									{/if}
								</div>
							</td>
							<td>
								<div class="cell-stack">
									<span class="numeric">
										<strong>Complete scan:</strong>
										{#if device.last_complete_scan_observed_ms !== null && summary}
											{formatDateTime(device.last_complete_scan_observed_ms)}
											<span class="text-muted">
												({formatElapsedFrom(
													device.last_complete_scan_observed_ms,
													summary.evaluated_at_ms
												)})
											</span>
										{:else}
											Never
										{/if}
									</span>
									{#if device.last_complete_scan_time_source}
										<span class="field-hint">
											Clock: {timeSourceLabel(device.last_complete_scan_time_source)}
										</span>
									{/if}
									{#if device.latest_attempt}
										{const attemptMeta = $derived(scanResultLabel(device.latest_attempt.result))}
										<span class="numeric">
											<strong>Latest attempt:</strong>
											<span class={badgeClass(attemptMeta.tone)}>{attemptMeta.label}</span>
											{formatDateTime(device.latest_attempt.finished_ms)}
											{#if device.latest_attempt.hresult !== null}
												<code>{hresultText(device.latest_attempt.hresult)}</code>
											{/if}
										</span>
									{:else}
										<span class="field-hint">No scan attempt recorded</span>
									{/if}
								</div>
							</td>
							<td>
								<div class="cell-stack">
									<span>
										{device.source ? sourceLabel(device.source) : 'Source unknown'}
									</span>
									<span class="reason-text">{updateManagerLabel(device.manager)}</span>
									<span class="field-hint">
										{patchControlLabel(device.control, device.control_held_reason)} ·
										{restartPolicyLabel(device.restart_policy)}
									</span>
									{#if device.next_window}
										<span class="field-hint numeric">
											Next window: {formatDateTime(device.next_window.start_ms)}
										</span>
									{/if}
									{#if device.missed_window}
										<span class="reason-text numeric">
											Missed window: {formatDateTime(device.missed_window.start_ms)}
										</span>
									{/if}
								</div>
							</td>
							<td class="numeric">
								<div class="cell-stack numeric-end">
									<span>
										<strong>{device.missing_count.toLocaleString()}</strong> missing
										{#if device.missing_past_target_count > 0}
											({device.missing_past_target_count.toLocaleString()} past target)
										{/if}
									</span>
									<div>
										<span class={badgeClass(latencyShareTone(device.latency))}>
											{formatLatencyShare(device.latency)}
										</span>
									</div>
									{#if device.latency.missed > 0}
										<span class="field-hint">
											Exceptions: {formatExceptionSummary(device.latency)}
										</span>
									{/if}
									<div>
										<button
											type="button"
											class="button button-compact"
											aria-expanded={expanded}
											data-patch-device-detail-toggle={device.device_id}
											onclick={() => void toggleDeviceLatencyDetail(device)}
										>
											{expanded ? 'Hide details' : 'Latency & exceptions'}
										</button>
									</div>
								</div>
							</td>
						</tr>
						{#if expanded}
							<tr class="detail-expand-row" data-patch-device-detail={device.device_id}>
								<td colspan="6">
									<div class="detail-expand-panel">
										{#if detailLoading && !detailHistory}
											<p class="text-muted" role="status">Loading latency and exceptions…</p>
										{:else if detailErr}
											<div class="notice notice-critical" role="alert">{detailErr}</div>
										{:else if detailHistory}
											{const trackedUpdates = $derived(
												detailHistory.updates.filter((u) => u.in_scope)
											)}
											<div class="detail-section">
												<h3>12-month latency by severity</h3>
												<div class="table-scroll">
													<table class="data-table">
														<thead>
															<tr>
																<th scope="col">Severity</th>
																<th scope="col" class="numeric">Target</th>
																<th scope="col" class="numeric">Met</th>
																<th scope="col" class="numeric">Missed</th>
																<th scope="col">Exceptions</th>
																<th scope="col" class="numeric">12-mo share</th>
															</tr>
														</thead>
														<tbody>
															{#each LATENCY_SEVERITY_ROWS as lrow (lrow.key)}
																{const lcounts = $derived(
																	detailHistory.latency_by_severity[lrow.key]
																)}
																<tr>
																	<th scope="row">{lrow.label}</th>
																	<td class="numeric">
																		{lrow.targetKey
																			? formatTargetDays(detailHistory.targets[lrow.targetKey])
																			: '—'}
																	</td>
																	<td class="numeric">{lcounts.met.toLocaleString()}</td>
																	<td class="numeric">{lcounts.missed.toLocaleString()}</td>
																	<td>{formatExceptionSummary(lcounts)}</td>
																	<td class="numeric">
																		<span class={badgeClass(latencyShareTone(lcounts))}>
																			{formatLatencyShare(lcounts)}
																		</span>
																	</td>
																</tr>
															{/each}
														</tbody>
													</table>
												</div>
											</div>

											<div class="detail-section">
												<h3>Updates &amp; days to verified install ({trackedUpdates.length})</h3>
												{#if trackedUpdates.length === 0}
													<p class="text-muted">
														No in-scope rolling-year updates recorded for this PC yet.
													</p>
												{:else}
													<div class="table-scroll">
														<table class="data-table">
															<thead>
																<tr>
																	<th scope="col">Update</th>
																	<th scope="col">Severity</th>
																	<th scope="col">Target</th>
																	<th scope="col" class="numeric">Days to install</th>
																	<th scope="col">Outcome</th>
																</tr>
															</thead>
															<tbody>
																{#each trackedUpdates as u (u.update_id)}
																	{const bMeta = $derived(latencyBucketMeta(u.latency_bucket))}
																	<tr>
																		<th scope="row" class="text-cell">
																			{u.title || `Update ${shortId(u.update_id)}`}
																			{#if u.kb_numbers.length > 0}
																				<span class="field-hint">
																					({u.kb_numbers.map((n) => `KB${n}`).join(', ')})
																				</span>
																			{/if}
																		</th>
																		<td>
																			{#if u.severity}
																				<span class={badgeClass(severityTone(u.severity))}>
																					{severityLabel(u.severity)}
																				</span>
																			{:else}
																				<span class="badge">Not rated</span>
																			{/if}
																		</td>
																		<td class="numeric">{formatTargetDays(u.target_days)}</td>
																		<td class="numeric">{formatLatencyDays(u.latency_days)}</td>
																		<td>
																			<span class={badgeClass(bMeta.tone)}>{bMeta.label}</span>
																		</td>
																	</tr>
																{/each}
															</tbody>
														</table>
													</div>
												{/if}
											</div>

											<div class="detail-section">
												<h3>Exceptions &amp; holds ({detailHistory.exceptions.length})</h3>
												{#if detailHistory.exceptions.length === 0}
													<p class="text-muted">No exceptions or holds recorded for this PC.</p>
												{:else}
													<ul class="exception-list">
														{#each detailHistory.exceptions as ex (ex.id)}
															<li class="exception-item">
																<span class="badge badge-info">
																	{exceptionSourceLabel(ex.source)}{ex.active
																		? ''
																		: ' (historical)'}
																</span>
																<code>{ex.key}</code>
																<span>
																	Recorded by
																	<strong>{ex.actor_display_name ?? shortId(ex.actor_id)}</strong>
																	on {formatDateTime(ex.recorded_ms)}: {ex.reason}
																</span>
															</li>
														{/each}
													</ul>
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
								{loading ? 'Loading patch compliance…' : 'No devices match the current filters.'}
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

	<!-- Rollup tables: Ring, Tenant, Site -->
	{#if summary}
		<details class="panel section-grid" open>
			<summary class="disclosure-summary">
				Rollups by ring, tenant, and site ({summary.rings.length} rings, {allTenants.length}
				{allTenants.length === 1 ? 'tenant' : 'tenants'}, {visibleSites.length}
				{visibleSites.length === 1 ? 'site' : 'sites'})
			</summary>

			{#if summary.sites_truncated}
				<p class="notice notice-warn" role="status">
					Site rollup table is capped at 2,000 sites; filter by tenant to inspect additional sites.
					Overall totals and ring rollups remain exact across all scoped devices.
				</p>
			{/if}

			<div class="rollup-tables">
				<!-- By ring -->
				<div class="section-grid">
					<h3 id="patch-rings-heading">By ring</h3>
					<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
					<div
						class="table-scroll"
						role="region"
						aria-labelledby="patch-rings-heading"
						tabindex="0"
					>
						<table class="data-table" data-patch-ring-rollups="true">
							<thead>
								<tr>
									<th scope="col">Ring</th>
									<th scope="col" class="numeric">Total</th>
									<th scope="col" class="numeric">Current</th>
									<th scope="col" class="numeric">Waiting</th>
									<th scope="col" class="numeric">Restart</th>
									<th scope="col" class="numeric">Behind</th>
									<th scope="col" class="numeric">Unverified</th>
									<th scope="col" class="numeric">Stale</th>
									<th scope="col" class="numeric">Never scanned</th>
									<th scope="col" class="numeric">Out of servicing</th>
									<th scope="col" class="numeric">ESU</th>
									<th scope="col" class="numeric">12-mo share</th>
								</tr>
							</thead>
							<tbody>
								{#each summary.rings as row (row.ring)}
									<tr data-ring-rollup={row.ring}>
										<th scope="row">
											<button
												type="button"
												class="link-button"
												aria-pressed={ringFilter === row.ring}
												onclick={() => selectRingRollup(row.ring)}
											>
												{ringLabel(row.ring)}
											</button>
										</th>
										<td class="numeric">{row.counts.total_devices.toLocaleString()}</td>
										<td class="numeric">{row.counts.current.toLocaleString()}</td>
										<td class="numeric">{row.counts.waiting.toLocaleString()}</td>
										<td class="numeric">{row.counts.restart_pending.toLocaleString()}</td>
										<td class="numeric">{row.counts.behind.toLocaleString()}</td>
										<td class="numeric">{row.counts.unverified.toLocaleString()}</td>
										<td class="numeric">{row.counts.stale.toLocaleString()}</td>
										<td class="numeric">{row.counts.never_scanned.toLocaleString()}</td>
										<td class="numeric">{row.counts.out_of_servicing.toLocaleString()}</td>
										<td class="numeric">{row.servicing.esu_covered.toLocaleString()}</td>
										<td class="numeric">{formatLatencyShare(row.latency)}</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				</div>

				<!-- By tenant -->
				{#if allTenants.length > 0}
					<div class="section-grid">
						<h3 id="patch-tenants-heading">By tenant</h3>
						<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
						<div
							class="table-scroll"
							role="region"
							aria-labelledby="patch-tenants-heading"
							tabindex="0"
						>
							<table class="data-table" data-patch-tenant-rollups="true">
								<thead>
									<tr>
										<th scope="col">Tenant</th>
										<th scope="col" class="numeric">Total</th>
										<th scope="col" class="numeric">Current</th>
										<th scope="col" class="numeric">Waiting</th>
										<th scope="col" class="numeric">Restart</th>
										<th scope="col" class="numeric">Behind</th>
										<th scope="col" class="numeric">Unverified</th>
										<th scope="col" class="numeric">Stale</th>
										<th scope="col" class="numeric">Never scanned</th>
										<th scope="col" class="numeric">Out of servicing</th>
										<th scope="col" class="numeric">ESU</th>
										<th scope="col" class="numeric">12-mo share</th>
									</tr>
								</thead>
								<tbody>
									{#each allTenants as tenant (tenant.tenant_id)}
										<tr data-tenant-rollup={tenant.tenant_id}>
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
											<td class="numeric">{tenant.counts.current.toLocaleString()}</td>
											<td class="numeric">{tenant.counts.waiting.toLocaleString()}</td>
											<td class="numeric">{tenant.counts.restart_pending.toLocaleString()}</td>
											<td class="numeric">{tenant.counts.behind.toLocaleString()}</td>
											<td class="numeric">{tenant.counts.unverified.toLocaleString()}</td>
											<td class="numeric">{tenant.counts.stale.toLocaleString()}</td>
											<td class="numeric">{tenant.counts.never_scanned.toLocaleString()}</td>
											<td class="numeric">{tenant.counts.out_of_servicing.toLocaleString()}</td>
											<td class="numeric">{tenant.servicing.esu_covered.toLocaleString()}</td>
											<td class="numeric">{formatLatencyShare(tenant.latency)}</td>
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
					</div>
				{/if}

				<!-- By site -->
				{#if visibleSites.length > 0}
					<div class="section-grid">
						<h3 id="patch-sites-heading">By site</h3>
						<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
						<div
							class="table-scroll"
							role="region"
							aria-labelledby="patch-sites-heading"
							tabindex="0"
						>
							<table class="data-table" data-patch-site-rollups="true">
								<thead>
									<tr>
										<th scope="col">Site</th>
										<th scope="col">Tenant</th>
										<th scope="col" class="numeric">Total</th>
										<th scope="col" class="numeric">Current</th>
										<th scope="col" class="numeric">Waiting</th>
										<th scope="col" class="numeric">Restart</th>
										<th scope="col" class="numeric">Behind</th>
										<th scope="col" class="numeric">Unverified</th>
										<th scope="col" class="numeric">Stale</th>
										<th scope="col" class="numeric">Never scanned</th>
										<th scope="col" class="numeric">Out of servicing</th>
										<th scope="col" class="numeric">ESU</th>
										<th scope="col" class="numeric">12-mo share</th>
									</tr>
								</thead>
								<tbody>
									{#each visibleSites as site (site.site_id)}
										<tr data-site-rollup={site.site_id}>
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
											<td class="numeric">{site.counts.current.toLocaleString()}</td>
											<td class="numeric">{site.counts.waiting.toLocaleString()}</td>
											<td class="numeric">{site.counts.restart_pending.toLocaleString()}</td>
											<td class="numeric">{site.counts.behind.toLocaleString()}</td>
											<td class="numeric">{site.counts.unverified.toLocaleString()}</td>
											<td class="numeric">{site.counts.stale.toLocaleString()}</td>
											<td class="numeric">{site.counts.never_scanned.toLocaleString()}</td>
											<td class="numeric">{site.counts.out_of_servicing.toLocaleString()}</td>
											<td class="numeric">{site.servicing.esu_covered.toLocaleString()}</td>
											<td class="numeric">{formatLatencyShare(site.latency)}</td>
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
					</div>
				{/if}
			</div>
		</details>
	{/if}
</div>

<style>
	.patch-dashboard {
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
		flex-wrap: wrap;
		align-items: center;
		gap: 0.5rem;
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

	h3 {
		margin: 0;
		font-size: 1rem;
		font-weight: 650;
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

	.pill-row {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
	}

	.filter-pill {
		display: inline-flex;
		align-items: center;
		gap: 0.5rem;
		min-height: 2.5rem;
		padding: 0.25rem 0.75rem;
		border: 1px solid var(--line-strong);
		border-radius: var(--radius-control);
		background-color: var(--surface);
		color: var(--ink);
		font-size: 0.875rem;
		cursor: pointer;
	}

	.filter-pill:hover {
		background-color: var(--accent-soft);
	}

	.filter-pill-active {
		border-color: var(--accent);
		box-shadow: inset 0 0 0 1px var(--accent);
		background-color: var(--accent-soft);
	}

	.pill-count {
		font-weight: 700;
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

	.targets-form {
		display: grid;
		gap: 0.85rem;
		padding: 1rem;
		border: 1px solid var(--line);
		border-radius: var(--radius-control);
		background-color: var(--surface);
	}

	.targets-inputs {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(10rem, 1fr));
		gap: 0.75rem;
	}

	.form-actions {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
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

	.disclosure-summary {
		font-weight: 600;
		cursor: pointer;
		padding: 0.25rem 0;
	}

	.rollup-tables {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1.25rem;
		min-width: 0;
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

	.button-compact {
		min-height: 2rem;
		padding: 0.2rem 0.65rem;
		font-size: 0.8125rem;
	}

	.detail-expand-row td {
		background-color: var(--surface-sunken);
		padding: 1rem;
	}

	.detail-expand-panel {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1rem;
		min-width: 0;
	}

	.detail-section {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.5rem;
		min-width: 0;
	}

	.text-cell {
		white-space: normal;
		overflow-wrap: anywhere;
	}

	.exception-list {
		display: grid;
		gap: 0.45rem;
		margin: 0;
		padding: 0;
		list-style: none;
	}

	.exception-item {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.45rem;
		font-size: 0.875rem;
		white-space: normal;
		overflow-wrap: anywhere;
	}
</style>
