<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { resolve } from '$app/paths';
	import type {
		BackupDeviceHealth,
		BackupDeviceRow,
		BackupMonitorSettingsResponse,
		BackupSummaryResponse
	} from '#lib/api/types.ts';
	import { ConsoleApiError, DuplicateSubmissionError, RequestCancelledError } from '../api.ts';
	import {
		BACKUP_DEVICE_HEALTHS,
		BACKUP_MONITOR_MODES,
		backupDeviceHealthMeta,
		backupErrorCategoryLabel,
		backupMonitorModeLabel,
		backupRecoveryBadge,
		backupStatusCount,
		formatBackupAgeMs,
		formatBackupPlaces,
		MOVED_DATA_FOLDER_GUIDANCE,
		RECOVERY_UNTESTED_NOTE,
		validateBackupMonitorSettings,
		type BackupSettingsDraft
	} from '../backups.ts';
	import { badgeClass, deviceStatus, formatDateTime, shortId } from '../format.ts';
	import { canManageBackupSettings } from '../permissions.ts';
	import { consoleStore } from '../store.svelte.ts';

	const PAGE_LIMIT = 100;

	let {
		initialTenantId = '',
		initialSiteId = '',
		initialStatus = '',
		initialQuery = ''
	}: {
		initialTenantId?: string;
		initialSiteId?: string;
		initialStatus?: BackupDeviceHealth | '';
		initialQuery?: string;
	} = $props();

	let tenantFilter = $state<string>('');
	let siteFilter = $state<string>('');
	let statusFilter = $state<BackupDeviceHealth | ''>('');
	let searchInput = $state<string>('');
	let appliedQuery = $state<string>('');
	let initialized = $state(false);

	let summary = $state.raw<BackupSummaryResponse | null>(null);
	let knownTenants = $state.raw<BackupSummaryResponse['tenants']>([]);
	let knownSites = $state.raw<BackupSummaryResponse['sites']>([]);
	let devices = $state.raw<BackupDeviceRow[]>([]);
	let nextCursor = $state<string | null>(null);
	let loading = $state(false);
	let loadingMore = $state(false);
	let errorMessage = $state<string | null>(null);
	let filterGeneration = $state(0);

	// Per-tenant backup monitor settings (`MT-307`, `BK-19`, `Q-269`)
	let settings = $state.raw<BackupMonitorSettingsResponse | null>(null);
	let settingsLoading = $state(false);
	let settingsError = $state<string | null>(null);
	let settingsNotice = $state<string | null>(null);
	let settingsNoticeEl = $state<HTMLDivElement | null>(null);
	let settingsSaving = $state(false);
	let editingSettings = $state(false);
	let draftMode = $state<string>('detected');
	let draftOverdueHours = $state('36');
	let draftStaleHours = $state('3');
	let draftTransientHours = $state('6');
	let draftGraceHours = $state('3');
	let settingsFieldErrors = $state<Partial<Record<keyof BackupSettingsDraft, string>>>({});

	let activeController: AbortController | null = null;
	let settingsController: AbortController | null = null;
	let requestSeq = 0;
	let settingsSeq = 0;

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
	const settingsTenantId = $derived.by(() => {
		if (tenantFilter !== '') return tenantFilter;
		if (allTenants.length === 1) return allTenants[0]!.tenant_id;
		return '';
	});
	const settingsTenantName = $derived.by(() => {
		if (settingsTenantId === '') return '';
		const fromSummary = filterTenants.find((t) => t.tenant_id === settingsTenantId);
		if (fromSummary) return fromSummary.tenant_name;
		const fromStore = consoleStore.tenants.find((t) => t.tenant_id === settingsTenantId);
		return fromStore?.name ?? shortId(settingsTenantId);
	});
	const settingsTenantArchived = $derived(
		settingsTenantId !== '' &&
			consoleStore.tenants.some((t) => t.tenant_id === settingsTenantId && t.archived === true)
	);
	const canEditSettings = $derived(
		settingsTenantId !== '' &&
			canManageBackupSettings(session, settingsTenantId, settingsTenantArchived)
	);
	const summaryRecoveryBadge = $derived(
		backupRecoveryBadge(summary?.recovery_status ?? 'untested')
	);
	const hasActiveFilters = $derived(
		tenantFilter !== '' || siteFilter !== '' || statusFilter !== '' || appliedQuery !== ''
	);

	onMount(() => {
		tenantFilter = initialTenantId;
		siteFilter = initialSiteId;
		statusFilter = initialStatus;
		searchInput = initialQuery;
		appliedQuery = initialQuery;
		initialized = true;
		return () => {
			activeController?.abort();
			settingsController?.abort();
		};
	});

	$effect(() => {
		if (!initialized) return;
		if (consoleStore.status !== 'signed_in') {
			activeController?.abort();
			activeController = null;
			settingsController?.abort();
			settingsController = null;
			summary = null;
			knownTenants = [];
			knownSites = [];
			devices = [];
			nextCursor = null;
			loading = false;
			loadingMore = false;
			errorMessage = null;
			settings = null;
			editingSettings = false;
			return;
		}
		const t = tenantFilter;
		const s = siteFilter;
		const st = statusFilter;
		const q = appliedQuery;
		void loadDashboard({
			tenantId: t,
			siteId: s,
			status: st,
			q,
			cursor: undefined,
			append: false
		});
	});

	$effect(() => {
		if (!initialized || consoleStore.status !== 'signed_in') return;
		const t = settingsTenantId;
		editingSettings = false;
		settingsNotice = null;
		settingsError = null;
		settingsFieldErrors = {};
		if (t === '') {
			settingsController?.abort();
			settingsController = null;
			settings = null;
			settingsLoading = false;
			return;
		}
		void loadSettings(t);
	});

	async function loadSettings(forTenantId: string) {
		settingsController?.abort();
		const controller = new AbortController();
		settingsController = controller;
		const seq = ++settingsSeq;
		settingsLoading = true;
		settingsError = null;
		try {
			const res = await consoleStore.api.getTenantBackupSettings(forTenantId, controller.signal);
			if (seq !== settingsSeq) return;
			settings = res;
		} catch (error) {
			if (error instanceof RequestCancelledError || seq !== settingsSeq) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			settingsError =
				error instanceof ConsoleApiError
					? error.message
					: 'Could not load tenant backup monitor settings.';
		} finally {
			if (seq === settingsSeq) settingsLoading = false;
		}
	}

	async function loadDashboard(opts: {
		tenantId: string;
		siteId: string;
		status: BackupDeviceHealth | '';
		q: string;
		cursor: string | undefined;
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
			const useTenantRoutes = opts.tenantId !== '' || isArchivedTenant;

			if (opts.append) {
				const devicesRes = useTenantRoutes
					? await consoleStore.api.listTenantBackupDevices(
							opts.tenantId,
							{
								siteId: opts.siteId || undefined,
								status: opts.status || undefined,
								q: opts.q || undefined,
								cursor: opts.cursor,
								limit: PAGE_LIMIT
							},
							controller.signal
						)
					: await consoleStore.api.listFleetBackupDevices(
							{
								siteId: opts.siteId || undefined,
								status: opts.status || undefined,
								q: opts.q || undefined,
								cursor: opts.cursor,
								limit: PAGE_LIMIT
							},
							controller.signal
						);
				if (seq !== requestSeq) return;
				const seen = new Set(devices.map((d) => d.device_id));
				devices = [...devices, ...devicesRes.items.filter((d) => !seen.has(d.device_id))];
				nextCursor = devicesRes.next_cursor;
				return;
			}

			const [summaryRes, devicesRes] = useTenantRoutes
				? await Promise.all([
						consoleStore.api.getTenantBackupSummary(
							opts.tenantId,
							{ siteId: opts.siteId || undefined },
							controller.signal
						),
						consoleStore.api.listTenantBackupDevices(
							opts.tenantId,
							{
								siteId: opts.siteId || undefined,
								status: opts.status || undefined,
								q: opts.q || undefined,
								limit: PAGE_LIMIT
							},
							controller.signal
						)
					])
				: await Promise.all([
						consoleStore.api.getFleetBackupSummary(
							{ siteId: opts.siteId || undefined },
							controller.signal
						),
						consoleStore.api.listFleetBackupDevices(
							{
								siteId: opts.siteId || undefined,
								status: opts.status || undefined,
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
			devices = devicesRes.items;
			nextCursor = devicesRes.next_cursor;
			filterGeneration += 1;
		} catch (error) {
			if (error instanceof RequestCancelledError || seq !== requestSeq) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			errorMessage =
				error instanceof ConsoleApiError
					? error.message
					: 'Could not load backup monitoring status.';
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

	function handleStatusSelect(event: Event) {
		statusFilter = (event.currentTarget as HTMLSelectElement).value as BackupDeviceHealth | '';
	}

	function toggleStatusCard(status: BackupDeviceHealth) {
		statusFilter = statusFilter === status ? '' : status;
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
		searchInput = '';
		appliedQuery = '';
	}

	function refreshNow() {
		void loadDashboard({
			tenantId: tenantFilter,
			siteId: siteFilter,
			status: statusFilter,
			q: appliedQuery,
			cursor: undefined,
			append: false
		});
		if (settingsTenantId !== '') {
			void loadSettings(settingsTenantId);
		}
	}

	function loadMore() {
		if (!nextCursor || loadingMore || loading) return;
		void loadDashboard({
			tenantId: tenantFilter,
			siteId: siteFilter,
			status: statusFilter,
			q: appliedQuery,
			cursor: nextCursor,
			append: true
		});
	}

	function startEditSettings() {
		if (!settings || !canEditSettings) return;
		draftMode = settings.mode;
		draftOverdueHours = String(settings.overdue_after_hours);
		draftStaleHours = String(settings.report_stale_after_hours);
		draftTransientHours = String(settings.transient_after_hours);
		draftGraceHours = String(settings.no_report_grace_hours);
		settingsFieldErrors = {};
		settingsError = null;
		settingsNotice = null;
		editingSettings = true;
	}

	function cancelEditSettings() {
		editingSettings = false;
		settingsFieldErrors = {};
		settingsError = null;
	}

	async function handleSaveSettings(event: SubmitEvent) {
		event.preventDefault();
		if (settingsTenantId === '' || !canEditSettings || settingsSaving) return;

		const validated = validateBackupMonitorSettings({
			mode: draftMode,
			overdue_after_hours: draftOverdueHours,
			report_stale_after_hours: draftStaleHours,
			transient_after_hours: draftTransientHours,
			no_report_grace_hours: draftGraceHours
		});
		if (!validated.ok) {
			settingsFieldErrors = validated.errors;
			return;
		}
		settingsFieldErrors = {};
		settingsError = null;
		settingsNotice = null;
		settingsSaving = true;

		const targetTenantId = settingsTenantId;
		try {
			const updated = await consoleStore.api.updateTenantBackupSettings(
				targetTenantId,
				validated.value
			);
			if (settingsTenantId !== targetTenantId) return;
			settings = updated;
			editingSettings = false;
			settingsNotice = `Backup monitor settings saved (${backupMonitorModeLabel(updated.mode)} mode, overdue after ${updated.overdue_after_hours}h).`;
			void loadDashboard({
				tenantId: tenantFilter,
				siteId: siteFilter,
				status: statusFilter,
				q: appliedQuery,
				cursor: undefined,
				append: false
			});
			await tick();
			settingsNoticeEl?.focus();
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError) {
				return;
			}
			if (error instanceof ConsoleApiError && error.status === 401) return;
			settingsError =
				error instanceof ConsoleApiError
					? error.message
					: 'Could not save backup monitor settings.';
		} finally {
			settingsSaving = false;
		}
	}
</script>

<div
	class="backups-root"
	data-backups-dashboard="true"
	data-loading={loading ? 'true' : 'false'}
	data-filter-generation={filterGeneration}
>
	<div class="sub-head">
		<div>
			<p class="text-muted">
				Local Duplicati backup monitoring across every authorized tenant, site, and device. Only
				fresh, complete reports where every configured job succeeded on time count as healthy.
			</p>
		</div>
		<div class="head-actions">
			<span
				class={badgeClass(summaryRecoveryBadge.tone)}
				data-backups-recovery-badge={summary?.recovery_status ?? 'untested'}
			>
				{summaryRecoveryBadge.label}
			</span>
			<a href="{resolve('/alerts')}?kind=backup_status" class="button">View backup alerts</a>
			<button type="button" class="button" onclick={refreshNow} disabled={loading}>
				{loading ? 'Refreshing…' : 'Refresh'}
			</button>
		</div>
	</div>

	<div class="notice notice-info" role="status" data-backups-recovery-note="true">
		<strong>{summaryRecoveryBadge.label}.</strong>
		{RECOVERY_UNTESTED_NOTE}
	</div>

	{#if selectedTenantRecord?.archived && tenantFilter !== selectedTenantRecord.tenant_id}
		<div class="notice notice-info" role="status">
			Archived tenant <strong>{selectedTenantRecord.name}</strong> is excluded from the active fleet
			view.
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

	{#if summary && summary.totals.program_present_not_found > 0}
		<div class="notice notice-warn" role="status" data-moved-folder-summary="true">
			{summary.totals.program_present_not_found.toLocaleString()}
			{summary.totals.program_present_not_found === 1 ? 'device has' : 'devices have'} Duplicati installed
			with no database in default locations. {MOVED_DATA_FOLDER_GUIDANCE}
		</div>
	{/if}

	<!-- Nine mutually exclusive device backup states -->
	<section class="section-grid" aria-labelledby="backup-summary-heading">
		<div class="section-head">
			<h2 id="backup-summary-heading">Backup status summary</h2>
			{#if summary}
				<p class="field-hint numeric" role="status" aria-live="polite" data-backups-totals="true">
					{summary.totals.total_devices.toLocaleString()} devices in scope ·
					{summary.totals.active_alerts.toLocaleString()} active
					{summary.totals.active_alerts === 1 ? 'alert' : 'alerts'} · Evaluated
					{formatDateTime(summary.evaluated_at_ms)}
				</p>
			{/if}
		</div>

		<div class="status-grid" role="group" aria-label="Filter by backup status">
			{#each BACKUP_DEVICE_HEALTHS as entry (entry.status)}
				{const count = $derived(summary ? backupStatusCount(summary.totals, entry.status) : 0)}
				{const active = $derived(statusFilter === entry.status)}
				<button
					type="button"
					class={['status-card', active && 'status-card-active']}
					data-backup-status-card={entry.status}
					aria-pressed={active}
					onclick={() => toggleStatusCard(entry.status)}
				>
					<span class="status-card-head">
						<span class={badgeClass(entry.tone)}>{entry.label}</span>
					</span>
					<span class="status-card-count numeric" data-backup-status-count={entry.status}>
						{count.toLocaleString()}
					</span>
					<span class="status-card-desc">{entry.shortDescription}</span>
				</button>
			{/each}
		</div>
	</section>

	<!-- Filter bar -->
	<section class="panel section-grid" aria-labelledby="backup-filters-heading">
		<div class="section-head">
			<h2 id="backup-filters-heading">Filters</h2>
			{#if hasActiveFilters}
				<button
					type="button"
					class="button"
					onclick={resetFilters}
					data-backup-reset-filters="true"
				>
					Reset filters
				</button>
			{/if}
		</div>

		<div class="filter-bar">
			<div class="field">
				<label for="backup-tenant-filter">Tenant</label>
				<select id="backup-tenant-filter" value={tenantFilter} onchange={handleTenantSelect}>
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
				<label for="backup-site-filter">Site</label>
				<select id="backup-site-filter" value={siteFilter} onchange={handleSiteSelect}>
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
				<label for="backup-status-filter">Backup status</label>
				<select id="backup-status-filter" value={statusFilter} onchange={handleStatusSelect}>
					<option value="">All backup statuses</option>
					{#each BACKUP_DEVICE_HEALTHS as entry (entry.status)}
						<option value={entry.status}>{entry.label}</option>
					{/each}
				</select>
			</div>

			<form class="search-form" onsubmit={handleSearchSubmit}>
				<div class="field">
					<label for="backup-hostname-search">Hostname</label>
					<div class="search-row">
						<input
							id="backup-hostname-search"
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

	<!-- Tenant backup monitor settings panel (`MT-307`, `BK-19`, `Q-269`) -->
	<section
		class="panel section-grid"
		aria-labelledby="backup-settings-heading"
		data-backup-settings-panel="true"
	>
		<div class="section-head">
			<div>
				<h2 id="backup-settings-heading">
					Backup monitor settings{#if settingsTenantName !== ''}
						— {settingsTenantName}{/if}
				</h2>
				<p class="field-hint">
					Controls how backup status alerts are opened for this tenant and when jobs or reports
					become overdue or stale.
				</p>
			</div>
			{#if settings && canEditSettings && !editingSettings}
				<button
					type="button"
					class="button"
					data-edit-backup-settings="true"
					onclick={startEditSettings}
				>
					Edit backup settings
				</button>
			{/if}
		</div>

		{#if settingsTenantId === ''}
			<p class="text-muted">
				Select a single tenant above to view or configure its backup monitor mode and thresholds.
			</p>
		{:else if settingsLoading && !settings}
			<p class="text-muted" role="status">Loading backup monitor settings…</p>
		{:else}
			{#if settingsError}
				<div class="notice notice-critical" role="alert">{settingsError}</div>
			{/if}
			{#if settingsNotice}
				<div
					bind:this={settingsNoticeEl}
					tabindex="-1"
					class="notice notice-ok"
					role="status"
					data-backup-settings-notice="true"
				>
					{settingsNotice}
				</div>
			{/if}

			{#if settings && !editingSettings}
				<dl class="kv-grid" data-backup-settings-summary="true">
					<div class="kv-item">
						<dt class="kv-label">Monitor mode</dt>
						<dd class="kv-value" data-backup-setting-mode={settings.mode}>
							<strong>{backupMonitorModeLabel(settings.mode)}</strong>
						</dd>
					</div>
					<div class="kv-item">
						<dt class="kv-label">Overdue threshold</dt>
						<dd class="kv-value numeric">{settings.overdue_after_hours} hours</dd>
					</div>
					<div class="kv-item">
						<dt class="kv-label">Stale report threshold</dt>
						<dd class="kv-value numeric">{settings.report_stale_after_hours} hours</dd>
					</div>
					<div class="kv-item">
						<dt class="kv-label">Sustained in-progress / busy</dt>
						<dd class="kv-value numeric">{settings.transient_after_hours} hours</dd>
					</div>
					<div class="kv-item">
						<dt class="kv-label">No-report grace (Required mode)</dt>
						<dd class="kv-value numeric">{settings.no_report_grace_hours} hours</dd>
					</div>
					<div class="kv-item">
						<dt class="kv-label">Last updated</dt>
						<dd class="kv-value">
							{settings.updated_ms !== null
								? formatDateTime(settings.updated_ms)
								: 'Default values'}
						</dd>
					</div>
				</dl>

				{#if !canEditSettings}
					<div class="notice notice-info" role="status" data-backup-settings-readonly="true">
						{#if settingsTenantArchived}
							This tenant is archived; backup monitor settings are read-only.
						{:else}
							Read-only access: only tenant administrators or super administrators can edit backup
							monitor settings.
						{/if}
					</div>
				{/if}
			{:else if settings && editingSettings}
				<form
					class="settings-form"
					data-backup-settings-form="true"
					novalidate
					onsubmit={(event) => void handleSaveSettings(event)}
				>
					<div class="field">
						<label for="backup-setting-mode">Monitor mode</label>
						<select
							id="backup-setting-mode"
							bind:value={draftMode}
							aria-invalid={settingsFieldErrors.mode ? 'true' : undefined}
							aria-describedby={settingsFieldErrors.mode ? 'backup-mode-error' : 'backup-mode-hint'}
						>
							{#each BACKUP_MONITOR_MODES as option (option.mode)}
								<option value={option.mode}>{option.label}</option>
							{/each}
						</select>
						{#if settingsFieldErrors.mode}
							<p id="backup-mode-error" class="field-error" role="alert">
								{settingsFieldErrors.mode}
							</p>
						{/if}
						<p id="backup-mode-hint" class="field-hint">
							{BACKUP_MONITOR_MODES.find((m) => m.mode === draftMode)?.description ?? ''}
						</p>
					</div>

					<div class="settings-inputs">
						<div class="field">
							<label for="backup-setting-overdue">Overdue threshold (hours)</label>
							<input
								id="backup-setting-overdue"
								type="text"
								inputmode="numeric"
								autocomplete="off"
								bind:value={draftOverdueHours}
								aria-invalid={settingsFieldErrors.overdue_after_hours ? 'true' : undefined}
								aria-describedby={settingsFieldErrors.overdue_after_hours
									? 'backup-overdue-error'
									: undefined}
							/>
							{#if settingsFieldErrors.overdue_after_hours}
								<p id="backup-overdue-error" class="field-error" role="alert">
									{settingsFieldErrors.overdue_after_hours}
								</p>
							{/if}
						</div>

						<div class="field">
							<label for="backup-setting-stale">Stale report threshold (hours)</label>
							<input
								id="backup-setting-stale"
								type="text"
								inputmode="numeric"
								autocomplete="off"
								bind:value={draftStaleHours}
								aria-invalid={settingsFieldErrors.report_stale_after_hours ? 'true' : undefined}
								aria-describedby={settingsFieldErrors.report_stale_after_hours
									? 'backup-stale-error'
									: undefined}
							/>
							{#if settingsFieldErrors.report_stale_after_hours}
								<p id="backup-stale-error" class="field-error" role="alert">
									{settingsFieldErrors.report_stale_after_hours}
								</p>
							{/if}
						</div>

						<div class="field">
							<label for="backup-setting-transient">Sustained busy / running (hours)</label>
							<input
								id="backup-setting-transient"
								type="text"
								inputmode="numeric"
								autocomplete="off"
								bind:value={draftTransientHours}
								aria-invalid={settingsFieldErrors.transient_after_hours ? 'true' : undefined}
								aria-describedby={settingsFieldErrors.transient_after_hours
									? 'backup-transient-error'
									: undefined}
							/>
							{#if settingsFieldErrors.transient_after_hours}
								<p id="backup-transient-error" class="field-error" role="alert">
									{settingsFieldErrors.transient_after_hours}
								</p>
							{/if}
						</div>

						<div class="field">
							<label for="backup-setting-grace">No-report grace period (hours)</label>
							<input
								id="backup-setting-grace"
								type="text"
								inputmode="numeric"
								autocomplete="off"
								bind:value={draftGraceHours}
								aria-invalid={settingsFieldErrors.no_report_grace_hours ? 'true' : undefined}
								aria-describedby={settingsFieldErrors.no_report_grace_hours
									? 'backup-grace-error'
									: undefined}
							/>
							{#if settingsFieldErrors.no_report_grace_hours}
								<p id="backup-grace-error" class="field-error" role="alert">
									{settingsFieldErrors.no_report_grace_hours}
								</p>
							{/if}
						</div>
					</div>

					<div class="form-actions">
						<button type="submit" class="button button-primary" disabled={settingsSaving}>
							{settingsSaving ? 'Saving…' : 'Save backup settings'}
						</button>
						<button
							type="button"
							class="button"
							disabled={settingsSaving}
							onclick={cancelEditSettings}
						>
							Cancel
						</button>
					</div>
				</form>
			{/if}
		{/if}
	</section>

	<!-- Devices table -->
	<section class="section-grid" aria-labelledby="backup-devices-heading">
		<div class="section-head">
			<h2 id="backup-devices-heading">Devices</h2>
			<p
				class="field-hint numeric"
				role="status"
				aria-live="polite"
				data-backup-devices-summary="true"
			>
				{#if loading}
					Updating backup monitor status…
				{:else}
					Showing {devices.length.toLocaleString()} matching {devices.length === 1
						? 'device'
						: 'devices'}{nextCursor ? ' (more available)' : ''}
				{/if}
			</p>
		</div>

		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<div class="table-scroll" role="region" aria-labelledby="backup-devices-heading" tabindex="0">
			<table class="data-table" data-backup-devices-table="true">
				<thead>
					<tr>
						<th scope="col">Device</th>
						<th scope="col">Tenant / Site</th>
						<th scope="col">Backup status</th>
						<th scope="col">Source &amp; last Duplicati result</th>
						<th scope="col">Jobs</th>
						<th scope="col">Recovery</th>
					</tr>
				</thead>
				<tbody>
					{#each devices as device (device.device_id)}
						{const stMeta = $derived(backupDeviceHealthMeta(device.status))}
						{const recBadge = $derived(backupRecoveryBadge(device.recovery_status))}
						{const conn = $derived(deviceStatus({ connected: device.connected }))}
						<tr data-backup-device-row={device.device_id} data-backup-device-status={device.status}>
							<th scope="row">
								<div class="cell-stack">
									<a
										href="{resolve('/devices/[tenantId]/[deviceId]', {
											tenantId: device.tenant_id,
											deviceId: device.device_id
										})}?tab=backups"
									>
										{device.hostname ?? `Unnamed (${shortId(device.device_id)})`}
									</a>
									<div class="cell-meta">
										<span class={badgeClass(conn.tone)}>{conn.label}</span>
										<span class="text-muted">
											Mode: {backupMonitorModeLabel(device.monitor_mode)}
										</span>
									</div>
								</div>
							</th>
							<td>
								<div class="cell-stack">
									<span>{device.tenant_name}</span>
									<span class="field-hint">{device.site_name}</span>
								</div>
							</td>
							<td>
								<div class="cell-stack">
									<div class="cell-meta">
										<span class={badgeClass(stMeta.tone)} data-backup-row-status={device.status}>
											{stMeta.label}
										</span>
										{#if device.report_stale}
											<span class="badge badge-warn">Stale report</span>
										{/if}
										{#if device.coverage_incomplete}
											<span class="badge badge-warn">Incomplete</span>
										{/if}
										{#if device.status === 'not_found' && device.program_present}
											<span class="badge badge-warn">Program present</span>
										{/if}
										{#if device.active_alert_id}
											<a
												href="{resolve('/alerts')}?scope=tenant&tenant_id={encodeURIComponent(
													device.tenant_id
												)}&alert_id={encodeURIComponent(device.active_alert_id)}"
												class="badge badge-critical"
											>
												Alert ({device.active_alert_status ?? 'open'})
											</a>
										{/if}
									</div>
									{#if device.worst_error_category}
										<span class="reason-text">
											Error: {backupErrorCategoryLabel(device.worst_error_category)}
										</span>
									{/if}
									{#if device.status === 'not_found' && device.program_present}
										<span class="reason-text">{MOVED_DATA_FOLDER_GUIDANCE}</span>
									{/if}
								</div>
							</td>
							<td>
								<div class="cell-stack">
									<span>{formatBackupPlaces(device.places)}</span>
									<span class="field-hint numeric">
										{#if device.report_received_ms !== null}
											Report: {formatDateTime(device.report_received_ms)}
											{#if device.report_age_ms !== null}
												({formatBackupAgeMs(device.report_age_ms)} ago)
											{/if}
										{:else}
											No report received
										{/if}
									</span>
									{#if device.estimated_last_completed_ms !== null}
										<span class="field-hint numeric">
											Last completed: {formatDateTime(device.estimated_last_completed_ms)}
											{#if device.last_completed_age_ms !== null}
												({formatBackupAgeMs(device.last_completed_age_ms)} ago)
											{/if}
										</span>
									{/if}
								</div>
							</td>
							<td class="numeric">
								{#if device.job_count > 0}
									<div class="cell-stack">
										<span>
											{device.job_count}
											{device.job_count === 1 ? 'job' : 'jobs'}
											({device.installation_count}
											{device.installation_count === 1 ? 'source' : 'sources'})
										</span>
										<span class="field-hint">
											{device.healthy_job_count} healthy
											{#if device.failing_job_count > 0}
												· {device.failing_job_count} failed
											{/if}
											{#if device.overdue_job_count > 0}
												· {device.overdue_job_count} overdue
											{/if}
											{#if device.warning_job_count > 0}
												· {device.warning_job_count} warning/other
											{/if}
										</span>
									</div>
								{:else}
									<span class="text-muted">0 jobs</span>
								{/if}
							</td>
							<td>
								<span
									class={badgeClass(recBadge.tone)}
									data-backup-row-recovery={device.recovery_status}
								>
									{recBadge.label}
								</span>
							</td>
						</tr>
					{:else}
						<tr>
							<td colspan="6" class="text-muted">
								{loading ? 'Loading backup status…' : 'No devices match the current filters.'}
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
					disabled={loadingMore || loading}
					onclick={loadMore}
					data-backup-load-more="true"
				>
					{loadingMore ? 'Loading more…' : 'Load more devices'}
				</button>
			</div>
		{/if}
	</section>

	<!-- Tenant & site rollups -->
	{#if summary && (allTenants.length > 0 || visibleSites.length > 0)}
		<section class="rollup-tables" aria-label="Backup summary by tenant and site">
			{#if allTenants.length > 0}
				<div class="panel section-grid">
					<h2 id="backup-tenants-heading">By tenant</h2>
					<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
					<div
						class="table-scroll"
						role="region"
						aria-labelledby="backup-tenants-heading"
						tabindex="0"
					>
						<table class="data-table">
							<thead>
								<tr>
									<th scope="col">Tenant</th>
									<th scope="col">Mode</th>
									<th scope="col" class="numeric">Total</th>
									<th scope="col" class="numeric">Healthy</th>
									<th scope="col" class="numeric">Failed</th>
									<th scope="col" class="numeric">Overdue</th>
									<th scope="col" class="numeric">Degraded</th>
									<th scope="col" class="numeric">Stale / No report</th>
									<th scope="col" class="numeric">Active alerts</th>
								</tr>
							</thead>
							<tbody>
								{#each allTenants as tenant (tenant.tenant_id)}
									<tr>
										<th scope="row">
											<button
												type="button"
												class="link-button"
												onclick={() => selectTenantRollup(tenant.tenant_id)}
											>
												{tenant.tenant_name}
											</button>
										</th>
										<td>{backupMonitorModeLabel(tenant.monitor_mode)}</td>
										<td class="numeric">{tenant.counts.total_devices.toLocaleString()}</td>
										<td class="numeric">{tenant.counts.healthy.toLocaleString()}</td>
										<td class="numeric">{tenant.counts.failed.toLocaleString()}</td>
										<td class="numeric">{tenant.counts.overdue.toLocaleString()}</td>
										<td class="numeric">{tenant.counts.degraded.toLocaleString()}</td>
										<td class="numeric">
											{(tenant.counts.stale + tenant.counts.no_report).toLocaleString()}
										</td>
										<td class="numeric">{tenant.counts.active_alerts.toLocaleString()}</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				</div>
			{/if}

			{#if visibleSites.length > 0}
				<div class="panel section-grid">
					<div class="section-head">
						<h2 id="backup-sites-heading">By site</h2>
						{#if summary.sites_truncated}
							<span class="field-hint">Showing first 2,000 sites; totals remain exact.</span>
						{/if}
					</div>
					<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
					<div
						class="table-scroll"
						role="region"
						aria-labelledby="backup-sites-heading"
						tabindex="0"
					>
						<table class="data-table">
							<thead>
								<tr>
									<th scope="col">Site</th>
									<th scope="col">Tenant</th>
									<th scope="col" class="numeric">Total</th>
									<th scope="col" class="numeric">Healthy</th>
									<th scope="col" class="numeric">Failed</th>
									<th scope="col" class="numeric">Overdue</th>
									<th scope="col" class="numeric">Active alerts</th>
								</tr>
							</thead>
							<tbody>
								{#each visibleSites as site (site.site_id)}
									<tr>
										<th scope="row">
											<button
												type="button"
												class="link-button"
												onclick={() => selectSiteRollup(site.tenant_id, site.site_id)}
											>
												{site.site_name}
											</button>
										</th>
										<td>{site.tenant_name}</td>
										<td class="numeric">{site.counts.total_devices.toLocaleString()}</td>
										<td class="numeric">{site.counts.healthy.toLocaleString()}</td>
										<td class="numeric">{site.counts.failed.toLocaleString()}</td>
										<td class="numeric">{site.counts.overdue.toLocaleString()}</td>
										<td class="numeric">{site.counts.active_alerts.toLocaleString()}</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				</div>
			{/if}
		</section>
	{/if}
</div>

<style>
	.backups-root {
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
		gap: 0.75rem 1.25rem;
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

	.status-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(11.5rem, 100%), 1fr));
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
		min-width: min(11rem, 100%);
		flex: 1 1 11rem;
	}

	.search-form {
		flex: 1 1 16rem;
		min-width: 0;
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

	.settings-form {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.85rem;
		padding: 1rem;
		border: 1px solid var(--line);
		border-radius: var(--radius-control);
		background-color: var(--surface);
	}

	.settings-inputs {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(11rem, 100%), 1fr));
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
</style>
