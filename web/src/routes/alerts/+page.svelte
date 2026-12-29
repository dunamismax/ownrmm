<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { resolve } from '$app/paths';
	import { AddressedTenant } from '#lib/console/addressed-tenant.svelte.ts';
	import type {
		AlertDetailResponse,
		AlertEffectiveStatus,
		AlertSeverity,
		AlertStatusCounts,
		AlertSummary,
		SiteInfo,
		SiteOfflineMemberInfo
	} from '#lib/api/types.ts';
	import {
		ACK_NOTE_MAX_BYTES,
		acknowledgeConflictMessage,
		ALERT_EFFECTIVE_STATUSES,
		ALERT_KINDS,
		ALERT_SEVERITIES,
		alertActorLabel,
		alertEffectiveStatusMeta,
		alertEventKindMeta,
		alertKindLabel,
		alertResolvedReasonLabel,
		alertSeverityMeta,
		alertStateLabel,
		filterAlertsBySearch,
		formatDetailEntries,
		orderEventsChronologically,
		siteOfflineMemberCursor,
		validateAcknowledgeNote
	} from '#lib/console/alerts.ts';
	import AlertDeliveriesPanel from '#lib/console/alerts/AlertDeliveriesPanel.svelte';
	import AlertRoutesPanel from '#lib/console/alerts/AlertRoutesPanel.svelte';
	import RemoteAccessPolicyPanel from '#lib/console/alerts/RemoteAccessPolicyPanel.svelte';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import {
		backupDeviceHealthMeta,
		backupErrorCategoryLabel,
		backupJobHealthMeta,
		backupOutcomeLabel,
		backupPlaceLabel,
		backupRecoveryBadge,
		backupUnknownReasonLabel,
		formatBackupAgeMs,
		MOVED_DATA_FOLDER_GUIDANCE,
		parseBackupAlertDetail,
		RECOVERY_UNTESTED_NOTE
	} from '#lib/console/backups.ts';
	import ConsoleShell from '#lib/console/ConsoleShell.svelte';
	import { badgeClass, formatDateTime, shortId } from '#lib/console/format.ts';
	import {
		canAcknowledgeAlert,
		canManageAlertRoutes,
		canManageRemoteAccessPolicy,
		canSeeAlertRoutes,
		canSeeRemoteAccessPolicy
	} from '#lib/console/permissions.ts';
	import {
		evidenceSourceLabel,
		parseUnapprovedRemoteAccessDetail,
		rustDeskStatusBadge,
		rustDeskVerdictBadge
	} from '#lib/console/remote-access.ts';
	import SignInView from '#lib/console/SignInView.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	const PAGE_LIMIT = 50;
	const MEMBERS_PAGE_LIMIT = 50;

	let ready = $state(false);
	// The tenant the address names, until it is the selected one. Every view but the fleet's shows the
	// selected tenant, so nothing is loaded before that.
	let addressTenantId = $state<string | null>(null);
	const addressedTenant = new AddressedTenant();
	let scope = $state<'fleet' | 'tenant' | 'routes' | 'remote_access'>('fleet');
	let tenantFilter = $state<string>('');
	let siteFilter = $state<string>('');
	let deviceFilter = $state<string>('');
	let statusFilter = $state<AlertEffectiveStatus | ''>('');
	let severityFilter = $state<AlertSeverity | ''>('');
	let kindFilter = $state<string>('');
	let searchInput = $state<string>('');
	let appliedQuery = $state<string>('');

	let totals = $state<AlertStatusCounts>({ open: 0, acknowledged: 0, suppressed: 0, resolved: 0 });
	let alerts = $state<AlertSummary[]>([]);
	let nextCursor = $state<string | null>(null);
	let loading = $state(false);
	let loadingMore = $state(false);
	let errorMessage = $state<string | null>(null);
	let fleetLimitConflict = $state(false);
	let filterGeneration = $state(0);

	// Sites for the active tenant filter so the Site dropdown displays human site names.
	let tenantSites = $state<SiteInfo[]>([]);

	// Selected incident detail drawer state.
	let selectedAlertKey = $state<{ tenantId: string; alertId: string } | null>(null);
	let detail = $state<AlertDetailResponse | null>(null);
	let detailLoading = $state(false);
	let detailError = $state<string | null>(null);
	let deliveriesRefreshNonce = $state(0);
	let timelineOrder = $state<'oldest_first' | 'newest_first'>('oldest_first');
	let detailHeadingEl = $state<HTMLHeadingElement | null>(null);

	// Site-offline members inspection & pagination state (`kind === 'device_offline'`).
	let members = $state<SiteOfflineMemberInfo[]>([]);
	let membersActiveOnly = $state(false);
	let membersNextCursor = $state<string | null>(null);
	let membersUsingInline = $state(true);
	let membersLoading = $state(false);
	let membersError = $state<string | null>(null);

	// Operator acknowledgement state (`AL-9`).
	let ackNoteInput = $state('');
	let ackNoteError = $state<string | null>(null);
	let ackSubmitting = $state(false);
	let ackNotice = $state<{ tone: 'ok' | 'warn' | 'critical'; text: string } | null>(null);

	let listController: AbortController | null = null;
	let detailController: AbortController | null = null;
	let membersController: AbortController | null = null;
	let listSeq = 0;
	let detailSeq = 0;
	let membersSeq = 0;
	let sitesSeq = 0;

	const session = $derived(consoleStore.session);
	const selectedTenantId = $derived(consoleStore.selectedTenantId);
	const knownTenants = $derived(consoleStore.tenants);
	const selectedTenantRecord = $derived(
		knownTenants.find((t) => t.tenant_id === selectedTenantId) ?? null
	);
	const canSeeRoutes = $derived(
		selectedTenantId !== null && canSeeAlertRoutes(session, selectedTenantId)
	);
	const canManageRoutes = $derived(
		selectedTenantId !== null &&
			canManageAlertRoutes(session, selectedTenantId, selectedTenantRecord?.archived === true)
	);
	const canSeeRemoteAccess = $derived(
		selectedTenantId !== null && canSeeRemoteAccessPolicy(session, selectedTenantId)
	);
	const canManageRemoteAccess = $derived(
		selectedTenantId !== null &&
			canManageRemoteAccessPolicy(
				session,
				selectedTenantId,
				selectedTenantRecord?.archived === true
			)
	);
	const effectiveScope = $derived<'fleet' | 'tenant' | 'routes' | 'remote_access'>(
		scope === 'routes' && canSeeRoutes && selectedTenantId !== null
			? 'routes'
			: scope === 'remote_access' && canSeeRemoteAccess && selectedTenantId !== null
				? 'remote_access'
				: scope === 'tenant' && selectedTenantId !== null
					? 'tenant'
					: 'fleet'
	);
	const activeSiteTenantId = $derived(
		effectiveScope === 'tenant'
			? selectedTenantId
			: effectiveScope === 'fleet' && tenantFilter !== ''
				? tenantFilter
				: null
	);

	// Site options come from listSites(tenantId) when scoped to one tenant, or from loaded incidents otherwise.
	const siteOptions = $derived.by(() => {
		if (activeSiteTenantId !== null && tenantSites.length > 0) {
			return tenantSites.map((s) => ({
				id: s.id,
				label: s.name
			}));
		}
		const seen: Record<string, string> = {};
		for (const item of alerts) {
			if (item.site_id && !(item.site_id in seen)) {
				const name = item.site_name ?? shortId(item.site_id);
				seen[item.site_id] =
					effectiveScope === 'fleet' && tenantFilter === ''
						? `${item.tenant_name} — ${name}`
						: name;
			}
		}
		return Object.entries(seen)
			.map(([id, label]) => ({ id, label }))
			.sort((a, b) => a.label.localeCompare(b.label));
	});

	// Include all built-in/direct kinds plus any unknown future kind observed in loaded incidents.
	const kindOptions = $derived.by(() => {
		const known: Record<string, true> = {};
		for (const entry of ALERT_KINDS) {
			known[entry.kind] = true;
		}
		const extras: Array<{ kind: string; label: string }> = [];
		for (const item of alerts) {
			if (!known[item.kind]) {
				known[item.kind] = true;
				extras.push({ kind: item.kind, label: alertKindLabel(item.kind) });
			}
		}
		return [...ALERT_KINDS, ...extras];
	});

	const visibleAlerts = $derived(filterAlertsBySearch(alerts, appliedQuery));
	const totalScopedCount = $derived(
		totals.open + totals.acknowledged + totals.suppressed + totals.resolved
	);
	const hasActiveFilters = $derived(
		tenantFilter !== '' ||
			siteFilter !== '' ||
			deviceFilter !== '' ||
			statusFilter !== '' ||
			severityFilter !== '' ||
			kindFilter !== '' ||
			appliedQuery !== ''
	);

	const detailTenantArchived = $derived(
		detail !== null &&
			knownTenants.some((t) => t.tenant_id === detail!.alert.tenant_id && t.archived === true)
	);
	const detailHasAckRole = $derived(
		detail !== null && canAcknowledgeAlert(session, detail.alert.tenant_id, detailTenantArchived)
	);
	const detailCanAcknowledge = $derived(
		detail !== null &&
			canAcknowledgeAlert(session, detail.alert.tenant_id, detailTenantArchived, detail.alert.state)
	);
	const orderedEvents = $derived(
		detail ? orderEventsChronologically(detail.events, timelineOrder) : []
	);
	const structuredDetailEntries = $derived(detail ? formatDetailEntries(detail.detail) : []);
	const unapprovedRemoteAccessDetail = $derived(
		detail && detail.alert.kind === 'unapproved_remote_access'
			? parseUnapprovedRemoteAccessDetail(detail.detail)
			: null
	);
	const backupStatusDetail = $derived(
		detail && detail.alert.kind === 'backup_status' ? parseBackupAlertDetail(detail.detail) : null
	);
	const rawDetailJson = $derived.by(() => {
		if (!detail) return '';
		try {
			return JSON.stringify(detail.detail, null, 2);
		} catch {
			return '{}';
		}
	});
	const showOfflineMembersSection = $derived(
		detail !== null && (detail.alert.kind === 'device_offline' || members.length > 0)
	);
	const membersHasMore = $derived(
		membersNextCursor !== null ||
			(membersUsingInline && detail !== null && detail.offline_members_truncated)
	);
	const ackNoteValidation = $derived(validateAcknowledgeNote(ackNoteInput));
	const displayedAckError = $derived(
		ackNoteError ?? (!ackNoteValidation.valid ? ackNoteValidation.error : null)
	);

	onMount(() => {
		ready = true;
		const params = new URLSearchParams(window.location.search);
		const urlScope = params.get('scope');
		const urlTab = params.get('tab');
		if (urlTab === 'routes' || urlScope === 'routes') {
			scope = 'routes';
		} else if (urlTab === 'remote_access' || urlScope === 'remote_access') {
			scope = 'remote_access';
		} else if (urlScope === 'tenant' || urlScope === 'fleet') {
			scope = urlScope;
		}
		const urlTenant = params.get('tenant_id') ?? '';
		const urlSite = params.get('site_id') ?? '';
		const urlDevice = params.get('device_id') ?? '';
		const urlStatus = params.get('status') ?? '';
		const urlSeverity = params.get('severity') ?? '';
		const urlKind = params.get('kind') ?? '';
		const urlQ = params.get('q') ?? '';
		const urlAlertId = params.get('alert_id') ?? '';

		if (urlTenant !== '') tenantFilter = urlTenant;
		if (urlTenant !== '' && scope !== 'fleet') addressTenantId = urlTenant;
		if (urlSite !== '') siteFilter = urlSite;
		if (urlDevice !== '') deviceFilter = urlDevice;
		if (ALERT_EFFECTIVE_STATUSES.some((s) => s.status === urlStatus)) {
			statusFilter = urlStatus as AlertEffectiveStatus;
		}
		if (ALERT_SEVERITIES.some((s) => s.severity === urlSeverity)) {
			severityFilter = urlSeverity as AlertSeverity;
		}
		if (urlKind !== '') kindFilter = urlKind;
		if (urlQ !== '') {
			searchInput = urlQ;
			appliedQuery = urlQ;
		}
		if (urlAlertId !== '' && urlTenant !== '') {
			selectedAlertKey = { tenantId: urlTenant, alertId: urlAlertId };
		}

		void consoleStore.ensureLoaded({ forceCheck: true });
		return () => {
			listController?.abort();
			detailController?.abort();
			membersController?.abort();
		};
	});

	$effect(() => {
		if (consoleStore.status !== 'signed_in' || addressTenantId === null) return;
		void addressedTenant.open(addressTenantId).then(() => {
			if (consoleStore.status === 'signed_in') addressTenantId = null;
		});
		return () => addressedTenant.forget();
	});

	// Populate site options whenever the scoped tenant changes.
	$effect(() => {
		if (consoleStore.status !== 'signed_in') {
			tenantSites = [];
			sitesSeq += 1;
			return;
		}
		const tid = activeSiteTenantId;
		if (!tid || addressTenantId !== null) {
			tenantSites = [];
			sitesSeq += 1;
			return;
		}
		const seq = ++sitesSeq;
		void (async () => {
			try {
				const page = await consoleStore.api.listSites(tid);
				if (seq !== sitesSeq) return;
				tenantSites = page.items;
				if (siteFilter !== '' && !page.items.some((s) => s.id === siteFilter)) {
					siteFilter = '';
				}
			} catch {
				if (seq !== sitesSeq) return;
				tenantSites = [];
			}
		})();
	});

	// Reload incidents whenever signed-in status, scope, selected tenant, or server filters change.
	$effect(() => {
		if (consoleStore.status !== 'signed_in') {
			listController?.abort();
			detailController?.abort();
			membersController?.abort();
			listController = null;
			detailController = null;
			membersController = null;
			totals = { open: 0, acknowledged: 0, suppressed: 0, resolved: 0 };
			alerts = [];
			nextCursor = null;
			loading = false;
			loadingMore = false;
			errorMessage = null;
			fleetLimitConflict = false;
			// While the session is still being checked, the incident the address names is kept.
			if (consoleStore.status === 'signed_out') selectedAlertKey = null;
			detail = null;
			detailError = null;
			members = [];
			membersNextCursor = null;
			ackNotice = null;
			return;
		}

		if (addressTenantId !== null) return;
		const activeScope = effectiveScope;
		if (activeScope === 'routes' || activeScope === 'remote_access') {
			return;
		}
		const selTenant = selectedTenantId;
		const tFilter = tenantFilter;
		const sFilter = siteFilter;
		const dFilter = deviceFilter;
		const stFilter = statusFilter;
		const sevFilter = severityFilter;
		const kFilter = kindFilter;

		// If the operator switched into Selected tenant scope for a different tenant, clear foreign detail.
		if (
			activeScope === 'tenant' &&
			selTenant !== null &&
			selectedAlertKey !== null &&
			selectedAlertKey.tenantId !== selTenant
		) {
			closeDetail();
		}

		void loadAlerts({
			scope: activeScope,
			selectedTenantId: selTenant,
			tenantFilter: tFilter,
			siteId: sFilter,
			deviceId: dFilter,
			status: stFilter,
			severity: sevFilter,
			kind: kFilter,
			after: undefined,
			append: false
		});
	});

	// Load incident detail whenever selectedAlertKey is set while signed in.
	$effect(() => {
		if (consoleStore.status !== 'signed_in' || addressTenantId !== null) return;
		const key = selectedAlertKey;
		if (!key) return;
		void loadAlertDetail(key.tenantId, key.alertId, { resetAckUi: true });
	});

	async function loadAlerts(opts: {
		scope: 'fleet' | 'tenant';
		selectedTenantId: string | null;
		tenantFilter: string;
		siteId: string;
		deviceId: string;
		status: AlertEffectiveStatus | '';
		severity: AlertSeverity | '';
		kind: string;
		after: string | undefined;
		append: boolean;
	}) {
		if (!opts.append) {
			listController?.abort();
		}
		const controller = new AbortController();
		if (!opts.append) {
			listController = controller;
		}
		const seq = ++listSeq;
		if (opts.append) {
			loadingMore = true;
		} else {
			loading = true;
			errorMessage = null;
			fleetLimitConflict = false;
		}

		try {
			const targetTenantId =
				opts.scope === 'tenant' ? opts.selectedTenantId : opts.tenantFilter || null;
			const isArchivedTarget =
				targetTenantId !== null &&
				knownTenants.some((t) => t.tenant_id === targetTenantId && t.archived === true);

			const response =
				(opts.scope === 'tenant' && targetTenantId !== null) || isArchivedTarget
					? await consoleStore.api.listTenantAlerts(
							targetTenantId!,
							{
								siteId: opts.siteId || undefined,
								deviceId: opts.deviceId || undefined,
								status: opts.status || undefined,
								severity: opts.severity || undefined,
								kind: opts.kind || undefined,
								after: opts.after,
								limit: PAGE_LIMIT
							},
							controller.signal
						)
					: await consoleStore.api.listFleetAlerts(
							{
								tenantId: opts.tenantFilter || undefined,
								siteId: opts.siteId || undefined,
								deviceId: opts.deviceId || undefined,
								status: opts.status || undefined,
								severity: opts.severity || undefined,
								kind: opts.kind || undefined,
								after: opts.after,
								limit: PAGE_LIMIT
							},
							controller.signal
						);

			if (seq !== listSeq) return;
			totals = response.totals;
			if (opts.append) {
				const existingIds = new Set(alerts.map((a) => a.id));
				alerts = [...alerts, ...response.alerts.filter((a) => !existingIds.has(a.id))];
			} else {
				alerts = response.alerts;
				filterGeneration += 1;
			}
			nextCursor = response.next_cursor;
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (seq !== listSeq) return;
			if (error instanceof ConsoleApiError) {
				if (opts.scope === 'fleet' && error.status === 409) {
					fleetLimitConflict = true;
					errorMessage =
						'Fleet-wide view supports up to 50 assigned tenants at once. Switch to Selected tenant to inspect incidents one tenant at a time.';
				} else {
					errorMessage = error.message;
				}
			} else {
				errorMessage = 'Could not load incidents.';
			}
		} finally {
			if (seq === listSeq) {
				loading = false;
				loadingMore = false;
			}
		}
	}

	async function loadAlertDetail(
		tenantId: string,
		alertId: string,
		options: { resetAckUi?: boolean; preserveMembersFilter?: boolean } = {}
	) {
		detailController?.abort();
		const controller = new AbortController();
		detailController = controller;
		const seq = ++detailSeq;
		detailLoading = true;
		detailError = null;
		if (options.resetAckUi) {
			ackNoteInput = '';
			ackNoteError = null;
			ackNotice = null;
		}

		try {
			const loaded = await consoleStore.api.getAlertDetail(tenantId, alertId, controller.signal);
			if (seq !== detailSeq) return;
			detail = loaded;
			if (!options.preserveMembersFilter) {
				membersActiveOnly = false;
				members = loaded.offline_members;
				membersNextCursor = null;
				membersUsingInline = true;
				membersError = null;
			}
			// Keep the list row synchronized with fresh detail summary.
			alerts = alerts.map((item) => (item.id === loaded.alert.id ? loaded.alert : item));
			deliveriesRefreshNonce += 1;
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (seq !== detailSeq) return;
			detailError =
				error instanceof ConsoleApiError ? error.message : 'Could not load incident details.';
		} finally {
			if (seq === detailSeq) {
				detailLoading = false;
			}
		}
	}

	async function fetchMembersPage(options: {
		activeOnly: boolean;
		after?: string;
		append: boolean;
	}) {
		if (!detail) return;
		if (!options.append) {
			membersController?.abort();
		}
		const controller = new AbortController();
		if (!options.append) {
			membersController = controller;
		}
		const seq = ++membersSeq;
		membersLoading = true;
		membersError = null;

		try {
			const page = await consoleStore.api.listSiteOfflineMembers(
				detail.alert.tenant_id,
				detail.alert.id,
				{
					activeOnly: options.activeOnly,
					after: options.after,
					limit: MEMBERS_PAGE_LIMIT
				},
				controller.signal
			);
			if (seq !== membersSeq) return;
			if (options.append) {
				const seen = new Set(members.map((m) => m.device_id));
				members = [...members, ...page.members.filter((m) => !seen.has(m.device_id))];
			} else {
				members = page.members;
			}
			membersNextCursor = page.next_cursor;
			membersUsingInline = false;
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (seq !== membersSeq) return;
			membersError =
				error instanceof ConsoleApiError
					? error.message
					: 'Could not load affected devices for this site incident.';
		} finally {
			if (seq === membersSeq) {
				membersLoading = false;
			}
		}
	}

	function handleMembersActiveOnlyToggle(event: Event) {
		const checked = (event.currentTarget as HTMLInputElement).checked;
		membersActiveOnly = checked;
		void fetchMembersPage({ activeOnly: checked, after: undefined, append: false });
	}

	function handleLoadMoreMembers() {
		if (membersLoading || !membersHasMore) return;
		let afterCursor = membersNextCursor ?? undefined;
		if (afterCursor === undefined && membersUsingInline && members.length > 0) {
			const last = members[members.length - 1]!;
			afterCursor = siteOfflineMemberCursor(last);
		}
		void fetchMembersPage({ activeOnly: membersActiveOnly, after: afterCursor, append: true });
	}

	async function inspectAlert(alert: AlertSummary) {
		const same =
			selectedAlertKey?.tenantId === alert.tenant_id && selectedAlertKey?.alertId === alert.id;
		selectedAlertKey = { tenantId: alert.tenant_id, alertId: alert.id };
		if (same) {
			await loadAlertDetail(alert.tenant_id, alert.id, { resetAckUi: false });
		}
		await tick();
		detailHeadingEl?.focus();
	}

	function closeDetail() {
		detailController?.abort();
		membersController?.abort();
		selectedAlertKey = null;
		detail = null;
		detailError = null;
		members = [];
		membersNextCursor = null;
		membersUsingInline = true;
		membersError = null;
		ackNoteInput = '';
		ackNoteError = null;
		ackNotice = null;
	}

	async function handleAcknowledgeSubmit(event: Event) {
		event.preventDefault();
		if (!detail || ackSubmitting || !detailCanAcknowledge) return;

		const validation = validateAcknowledgeNote(ackNoteInput);
		if (!validation.valid) {
			ackNoteError = validation.error;
			return;
		}
		ackNoteError = null;
		ackNotice = null;
		ackSubmitting = true;

		const tenantId = detail.alert.tenant_id;
		const alertId = detail.alert.id;
		try {
			const response = await consoleStore.api.acknowledgeAlert(
				tenantId,
				alertId,
				validation.note !== undefined ? { note: validation.note } : {}
			);
			ackNoteInput = '';
			ackNotice = {
				tone: 'ok',
				text: `Incident acknowledged (event #${response.event.seq}).`
			};
			// Refresh both detail timeline and scoped list/totals so every view stays exact.
			await Promise.all([
				loadAlertDetail(tenantId, alertId, {
					resetAckUi: false,
					preserveMembersFilter: detail.alert.kind === 'device_offline'
				}),
				refreshNow()
			]);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError) {
				return;
			}
			if (error instanceof ConsoleApiError && error.status === 409) {
				const recoveryMsg =
					acknowledgeConflictMessage(error.code) ??
					'This incident changed state before your acknowledgement arrived. The view has been refreshed.';
				ackNotice = { tone: 'warn', text: recoveryMsg };
				await Promise.all([
					loadAlertDetail(tenantId, alertId, {
						resetAckUi: false,
						preserveMembersFilter: detail.alert.kind === 'device_offline'
					}),
					refreshNow()
				]);
			} else if (error instanceof ConsoleApiError) {
				ackNotice = { tone: 'critical', text: error.message };
			} else {
				ackNotice = { tone: 'critical', text: 'Could not acknowledge this incident.' };
			}
		} finally {
			ackSubmitting = false;
		}
	}

	function setScope(next: 'fleet' | 'tenant' | 'routes' | 'remote_access') {
		if (scope === next) return;
		scope = next;
		if (next !== 'routes' && next !== 'remote_access') {
			siteFilter = '';
			if (next === 'tenant') {
				tenantFilter = '';
			}
		}
	}

	function openTenantRemoteAccessPolicy(tenantId: string) {
		if (consoleStore.selectedTenantId !== tenantId) {
			consoleStore.switchTenant(tenantId);
		}
		setScope('remote_access');
	}

	function handleScopeTabKeydown(event: KeyboardEvent) {
		const tabs: Array<'fleet' | 'tenant' | 'routes' | 'remote_access'> = ['fleet'];
		if (selectedTenantId !== null) tabs.push('tenant');
		if (canSeeRoutes) tabs.push('routes');
		if (canSeeRemoteAccess) tabs.push('remote_access');
		if (tabs.length < 2) return;
		const currentIndex = tabs.indexOf(effectiveScope);
		let nextIndex: number | null = null;
		if (event.key === 'ArrowRight' || event.key === 'ArrowDown') {
			nextIndex = (currentIndex + 1) % tabs.length;
		} else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') {
			nextIndex = (currentIndex - 1 + tabs.length) % tabs.length;
		} else if (event.key === 'Home') {
			nextIndex = 0;
		} else if (event.key === 'End') {
			nextIndex = tabs.length - 1;
		}
		if (nextIndex === null) return;
		event.preventDefault();
		const targetScope = tabs[nextIndex]!;
		setScope(targetScope);
		const el = document.getElementById(`alerts-scope-tab-${targetScope}`);
		el?.focus();
	}

	function toggleStatus(status: AlertEffectiveStatus) {
		statusFilter = statusFilter === status ? '' : status;
	}

	function handleTenantSelect(event: Event) {
		tenantFilter = (event.currentTarget as HTMLSelectElement).value;
		siteFilter = '';
	}

	function handleSiteSelect(event: Event) {
		siteFilter = (event.currentTarget as HTMLSelectElement).value;
	}

	function handleStatusSelect(event: Event) {
		statusFilter = (event.currentTarget as HTMLSelectElement).value as AlertEffectiveStatus | '';
	}

	function handleSeveritySelect(event: Event) {
		severityFilter = (event.currentTarget as HTMLSelectElement).value as AlertSeverity | '';
	}

	function handleKindSelect(event: Event) {
		kindFilter = (event.currentTarget as HTMLSelectElement).value;
	}

	function handleSearchSubmit(event: Event) {
		event.preventDefault();
		appliedQuery = searchInput.trim();
	}

	function handleSearchInput(event: Event) {
		searchInput = (event.currentTarget as HTMLInputElement).value;
		appliedQuery = searchInput.trim();
	}

	function clearSearch() {
		searchInput = '';
		appliedQuery = '';
	}

	function resetFilters() {
		tenantFilter = '';
		siteFilter = '';
		deviceFilter = '';
		statusFilter = '';
		severityFilter = '';
		kindFilter = '';
		searchInput = '';
		appliedQuery = '';
	}

	async function refreshNow() {
		if (effectiveScope === 'routes' || effectiveScope === 'remote_access') return;
		await loadAlerts({
			scope: effectiveScope,
			selectedTenantId,
			tenantFilter,
			siteId: siteFilter,
			deviceId: deviceFilter,
			status: statusFilter,
			severity: severityFilter,
			kind: kindFilter,
			after: undefined,
			append: false
		});
	}

	function loadMore() {
		if (
			effectiveScope === 'routes' ||
			effectiveScope === 'remote_access' ||
			!nextCursor ||
			loadingMore ||
			loading
		) {
			return;
		}
		void loadAlerts({
			scope: effectiveScope,
			selectedTenantId,
			tenantFilter,
			siteId: siteFilter,
			deviceId: deviceFilter,
			status: statusFilter,
			severity: severityFilter,
			kind: kindFilter,
			after: nextCursor,
			append: true
		});
	}

	function countForStatus(status: AlertEffectiveStatus): number {
		switch (status) {
			case 'open':
				return totals.open;
			case 'acknowledged':
				return totals.acknowledged;
			case 'suppressed':
				return totals.suppressed;
			case 'resolved':
				return totals.resolved;
		}
	}
</script>

<svelte:head>
	<title>Alerts — OwnRMM</title>
</svelte:head>

{#if !ready || consoleStore.status === 'loading'}
	<main class="loading-shell">
		<p class="text-muted" role="status">Checking session…</p>
	</main>
{:else if consoleStore.status === 'signed_out' || !session}
	<SignInView />
{:else}
	<ConsoleShell current="/alerts">
		<div
			class="page-head"
			data-alerts-page="true"
			data-loading={loading ? 'true' : 'false'}
			data-filter-generation={filterGeneration}
		>
			<div>
				<h1>Alerts &amp; incidents</h1>
				<p class="text-muted">
					Deduplicated fleet and tenant incidents with append-only transition timelines, flapping
					suppression, site-level offline device inspection, and audited operator acknowledgement.
				</p>
			</div>
			{#if effectiveScope !== 'routes' && effectiveScope !== 'remote_access'}
				<div class="head-actions">
					<button type="button" class="button" onclick={() => void refreshNow()} disabled={loading}>
						{loading ? 'Refreshing…' : 'Refresh'}
					</button>
				</div>
			{/if}
		</div>

		<!-- Scope & settings tabs: Fleet, Selected tenant, Notification routes, and Remote-access policy -->
		<div
			class="tabs"
			role="tablist"
			aria-label="Incident scope"
			tabindex="-1"
			onkeydown={handleScopeTabKeydown}
		>
			<button
				id="alerts-scope-tab-fleet"
				type="button"
				role="tab"
				class="tab"
				aria-selected={effectiveScope === 'fleet'}
				tabindex={effectiveScope === 'fleet' ? 0 : -1}
				onclick={() => setScope('fleet')}
			>
				All tenants (Fleet)
			</button>
			{#if selectedTenantId !== null}
				<button
					id="alerts-scope-tab-tenant"
					type="button"
					role="tab"
					class="tab"
					aria-selected={effectiveScope === 'tenant'}
					tabindex={effectiveScope === 'tenant' ? 0 : -1}
					onclick={() => setScope('tenant')}
				>
					Selected tenant{selectedTenantRecord ? `: ${selectedTenantRecord.name}` : ''}
				</button>
			{/if}
			{#if canSeeRoutes && selectedTenantId !== null}
				<button
					id="alerts-scope-tab-routes"
					type="button"
					role="tab"
					class="tab"
					aria-selected={effectiveScope === 'routes'}
					tabindex={effectiveScope === 'routes' ? 0 : -1}
					onclick={() => setScope('routes')}
				>
					Notification routes
				</button>
			{/if}
			{#if canSeeRemoteAccess && selectedTenantId !== null}
				<button
					id="alerts-scope-tab-remote_access"
					type="button"
					role="tab"
					class="tab"
					aria-selected={effectiveScope === 'remote_access'}
					tabindex={effectiveScope === 'remote_access' ? 0 : -1}
					onclick={() => setScope('remote_access')}
				>
					Remote-access policy
				</button>
			{/if}
		</div>

		{#if addressTenantId !== null}
			<p class="text-muted" role="status">Loading…</p>
		{:else if effectiveScope === 'routes' && selectedTenantId !== null && canSeeRoutes}
			<AlertRoutesPanel
				tenantId={selectedTenantId}
				tenantName={selectedTenantRecord?.name ?? shortId(selectedTenantId)}
				archived={selectedTenantRecord?.archived === true}
				canManage={canManageRoutes}
			/>
		{:else if effectiveScope === 'remote_access' && selectedTenantId !== null && canSeeRemoteAccess}
			<RemoteAccessPolicyPanel
				tenantId={selectedTenantId}
				tenantName={selectedTenantRecord?.name ?? shortId(selectedTenantId)}
				archived={selectedTenantRecord?.archived === true}
				canManage={canManageRemoteAccess}
			/>
		{:else}
			{#if selectedTenantRecord?.archived && effectiveScope === 'fleet' && tenantFilter !== selectedTenantRecord.tenant_id}
				<div class="notice notice-info" role="status">
					Archived tenant <strong>{selectedTenantRecord.name}</strong> is excluded from the active
					fleet view.
					<button type="button" class="button button-inline" onclick={() => setScope('tenant')}>
						Inspect archived tenant
					</button>
				</div>
			{/if}

			{#if errorMessage}
				<div class="notice notice-critical" role="alert">
					{errorMessage}
					{#if fleetLimitConflict && selectedTenantId !== null}
						<button type="button" class="button button-inline" onclick={() => setScope('tenant')}>
							Switch to Selected tenant
						</button>
					{/if}
				</div>
			{/if}

			<!-- Status summary cards (`AlertStatusCounts`: open, acknowledged, suppressed, resolved) -->
			<section class="section-grid" aria-labelledby="alerts-summary-heading">
				<div class="section-head">
					<h2 id="alerts-summary-heading">Incident summary</h2>
					<p class="field-hint numeric" role="status" aria-live="polite">
						{totalScopedCount.toLocaleString()}
						{totalScopedCount === 1 ? 'incident' : 'incidents'} matching current scope &amp; filters
					</p>
				</div>

				<div class="status-grid" role="group" aria-label="Filter by incident status">
					{#each ALERT_EFFECTIVE_STATUSES as entry (entry.status)}
						{const count = $derived(countForStatus(entry.status))}
						{const active = $derived(statusFilter === entry.status)}
						<button
							type="button"
							class={['status-card', active && 'status-card-active']}
							data-alert-status-card={entry.status}
							aria-pressed={active}
							onclick={() => toggleStatus(entry.status)}
						>
							<span class="status-card-head">
								<span class="status-card-label">{entry.label}</span>
								<span class={badgeClass(entry.tone)}>{entry.label}</span>
							</span>
							<span class="status-card-count numeric" data-alert-status-count={entry.status}>
								{count.toLocaleString()}
							</span>
							<span class="status-card-desc">{entry.shortDescription}</span>
						</button>
					{/each}
				</div>
			</section>

			<!-- Filters panel -->
			<section class="panel section-grid" aria-labelledby="alerts-filters-heading">
				<div class="section-head">
					<h2 id="alerts-filters-heading">Filters</h2>
					{#if hasActiveFilters}
						<button type="button" class="button" onclick={resetFilters} data-reset-filters="true">
							Reset filters
						</button>
					{/if}
				</div>

				<div class="filter-bar">
					{#if effectiveScope === 'fleet' && knownTenants.length > 0}
						<div class="field">
							<label for="alerts-tenant-filter">Tenant</label>
							<select id="alerts-tenant-filter" value={tenantFilter} onchange={handleTenantSelect}>
								<option value="">
									All active tenants ({knownTenants.filter((t) => !t.archived).length})
								</option>
								{#each knownTenants as tenant (tenant.tenant_id)}
									<option value={tenant.tenant_id}>
										{tenant.name}{tenant.archived ? ' (archived)' : ''}
									</option>
								{/each}
							</select>
						</div>
					{/if}

					<div class="field">
						<label for="alerts-site-filter">Site</label>
						<select
							id="alerts-site-filter"
							value={siteFilter}
							onchange={handleSiteSelect}
							disabled={siteOptions.length === 0 && siteFilter === ''}
						>
							<option value="">All sites ({siteOptions.length})</option>
							{#each siteOptions as site (site.id)}
								<option value={site.id}>{site.label}</option>
							{/each}
						</select>
					</div>

					<div class="field">
						<label for="alerts-status-filter">Status</label>
						<select id="alerts-status-filter" value={statusFilter} onchange={handleStatusSelect}>
							<option value="">All statuses</option>
							{#each ALERT_EFFECTIVE_STATUSES as entry (entry.status)}
								<option value={entry.status}>{entry.label}</option>
							{/each}
						</select>
					</div>

					<div class="field">
						<label for="alerts-severity-filter">Severity</label>
						<select
							id="alerts-severity-filter"
							value={severityFilter}
							onchange={handleSeveritySelect}
						>
							<option value="">All severities</option>
							{#each ALERT_SEVERITIES as entry (entry.severity)}
								<option value={entry.severity}>{entry.label}</option>
							{/each}
						</select>
					</div>

					<div class="field">
						<label for="alerts-kind-filter">Kind</label>
						<select id="alerts-kind-filter" value={kindFilter} onchange={handleKindSelect}>
							<option value="">All kinds</option>
							{#each kindOptions as entry (entry.kind)}
								<option value={entry.kind}>{entry.label}</option>
							{/each}
						</select>
					</div>

					<form class="search-form" onsubmit={handleSearchSubmit}>
						<div class="field">
							<label for="alerts-search-input">Search loaded incidents</label>
							<div class="search-row">
								<input
									id="alerts-search-input"
									type="search"
									maxlength="128"
									placeholder="Title, hostname, site, kind…"
									value={searchInput}
									oninput={handleSearchInput}
								/>
								<button type="submit" class="button">Filter</button>
								{#if appliedQuery !== ''}
									<button type="button" class="button" onclick={clearSearch}>Clear</button>
								{/if}
							</div>
							{#if appliedQuery !== '' && nextCursor !== null}
								<span class="field-hint">
									Filtering loaded incidents; load more pages to search older history.
								</span>
							{/if}
						</div>
					</form>
				</div>

				{#if deviceFilter !== ''}
					<div class="active-chip-row">
						<span class="badge badge-info">
							Device filter: <code>{shortId(deviceFilter)}</code>
						</span>
						<button
							type="button"
							class="button button-compact"
							onclick={() => {
								deviceFilter = '';
							}}
						>
							Clear device filter
						</button>
					</div>
				{/if}
			</section>

			<!-- Incident detail panel / drawer -->
			{#if selectedAlertKey !== null}
				<section
					class="panel section-grid detail-panel"
					aria-labelledby="alert-detail-heading"
					data-alert-detail-panel="true"
				>
					<div class="section-head">
						<div class="detail-title-block">
							<h2 id="alert-detail-heading" tabindex="-1" bind:this={detailHeadingEl}>
								{detail ? detail.alert.title : 'Loading incident…'}
							</h2>
							{#if detail}
								{const stMeta = $derived(alertEffectiveStatusMeta(detail.alert.effective_status))}
								{const sevMeta = $derived(alertSeverityMeta(detail.alert.severity))}
								<div class="badge-row">
									<span class={badgeClass(stMeta.tone)}>{stMeta.label}</span>
									<span class={badgeClass(sevMeta.tone)}>{sevMeta.label}</span>
									{#if detail.alert.flapping}
										<span class="badge badge-warn">Flapping</span>
									{/if}
									{#if detail.alert.observation_stale}
										<span class="badge badge-warn">Observation stale</span>
									{/if}
								</div>
							{/if}
						</div>
						<div class="detail-actions">
							{#if selectedAlertKey}
								<button
									type="button"
									class="button button-compact"
									disabled={detailLoading}
									onclick={() =>
										selectedAlertKey &&
										void loadAlertDetail(selectedAlertKey.tenantId, selectedAlertKey.alertId, {
											resetAckUi: false
										})}
								>
									{detailLoading ? 'Refreshing…' : 'Refresh incident'}
								</button>
							{/if}
							<button type="button" class="button button-compact" onclick={closeDetail}>
								Close detail
							</button>
						</div>
					</div>

					{#if detailError}
						<div class="notice notice-critical" role="alert">{detailError}</div>
					{:else if detailLoading && !detail}
						<p class="text-muted" role="status">Loading incident details…</p>
					{:else if detail}
						<!-- Metadata -->
						<dl class="kv-grid">
							<div class="kv-item">
								<dt class="kv-label">Incident ID</dt>
								<dd class="kv-value"><code>{detail.alert.id}</code></dd>
							</div>
							<div class="kv-item">
								<dt class="kv-label">Kind</dt>
								<dd class="kv-value">
									{alertKindLabel(detail.alert.kind)}
									<span class="field-hint"><code>{detail.alert.kind}</code></span>
								</dd>
							</div>
							<div class="kv-item">
								<dt class="kv-label">Tenant</dt>
								<dd class="kv-value">{detail.alert.tenant_name}</dd>
							</div>
							<div class="kv-item">
								<dt class="kv-label">Site</dt>
								<dd class="kv-value">{detail.alert.site_name ?? '—'}</dd>
							</div>
							<div class="kv-item">
								<dt class="kv-label">Target</dt>
								<dd class="kv-value">
									{#if detail.alert.device_id}
										<a
											href={resolve('/devices/[tenantId]/[deviceId]', {
												tenantId: detail.alert.tenant_id,
												deviceId: detail.alert.device_id
											})}
										>
											{detail.alert.device_hostname ??
												`Unnamed (${shortId(detail.alert.device_id)})`}
										</a>
									{:else if detail.alert.kind === 'device_offline'}
										Site-grouped ({detail.alert.offline_member_count.toLocaleString()} currently offline)
									{:else}
										Tenant / site scope
									{/if}
								</dd>
							</div>
							<div class="kv-item">
								<dt class="kv-label">Lifecycle state</dt>
								<dd class="kv-value">
									{alertStateLabel(detail.alert.state)}
									<span class="field-hint">· rev {detail.alert.version}</span>
								</dd>
							</div>
							<div class="kv-item">
								<dt class="kv-label">Opened</dt>
								<dd class="kv-value">{formatDateTime(detail.alert.opened_ms)}</dd>
							</div>
							<div class="kv-item">
								<dt class="kv-label">Last seen</dt>
								<dd class="kv-value">{formatDateTime(detail.alert.last_seen_ms)}</dd>
							</div>
							<div class="kv-item">
								<dt class="kv-label">Occurrences</dt>
								<dd class="kv-value">
									{detail.alert.occurrences.toLocaleString()}
									{#if detail.alert.reopen_count > 0}
										<span class="field-hint">
											· Reopened {detail.alert.reopen_count.toLocaleString()}×
										</span>
									{/if}
								</dd>
							</div>
							{#if detail.alert.flapping_since_ms !== null}
								<div class="kv-item">
									<dt class="kv-label">Flapping since</dt>
									<dd class="kv-value">{formatDateTime(detail.alert.flapping_since_ms)}</dd>
								</div>
							{/if}
							{#if detail.alert.observation_stale_ms !== null}
								<div class="kv-item">
									<dt class="kv-label">Observation stale since</dt>
									<dd class="kv-value">{formatDateTime(detail.alert.observation_stale_ms)}</dd>
								</div>
							{/if}
							{#if detail.alert.acknowledged_ms !== null}
								<div class="kv-item">
									<dt class="kv-label">Acknowledged</dt>
									<dd class="kv-value">
										{formatDateTime(detail.alert.acknowledged_ms)}
										{#if detail.alert.acknowledged_by}
											<span class="field-hint">
												by <code>{shortId(detail.alert.acknowledged_by)}</code>
											</span>
										{/if}
									</dd>
								</div>
							{/if}
							{#if detail.alert.resolved_ms !== null}
								<div class="kv-item">
									<dt class="kv-label">Resolved</dt>
									<dd class="kv-value">
										{formatDateTime(detail.alert.resolved_ms)}
										{#if detail.alert.resolved_reason}
											<span class="field-hint">
												({alertResolvedReasonLabel(detail.alert.resolved_reason)})
											</span>
										{/if}
									</dd>
								</div>
							{/if}
							{#if detail.alert.last_event_id}
								<div class="kv-item">
									<dt class="kv-label">Latest event</dt>
									<dd class="kv-value">
										#{detail.alert.last_event_seq} · <code>{detail.alert.last_event_id}</code>
									</dd>
								</div>
							{/if}
						</dl>

						<!-- Acknowledgement workflow / status -->
						<div class="sub-panel" aria-labelledby="alert-ack-heading">
							<h3 id="alert-ack-heading">Operator acknowledgement</h3>

							{#if ackNotice}
								<div
									class={ackNotice.tone === 'ok'
										? 'notice notice-ok'
										: ackNotice.tone === 'warn'
											? 'notice notice-warn'
											: 'notice notice-critical'}
									role={ackNotice.tone === 'critical' ? 'alert' : 'status'}
									data-ack-notice={ackNotice.tone}
								>
									{ackNotice.text}
								</div>
							{/if}

							{#if detail.alert.state === 'open'}
								{#if detailCanAcknowledge}
									<form
										class="ack-form"
										data-ack-form="true"
										onsubmit={(e) => void handleAcknowledgeSubmit(e)}
									>
										<div class="field">
											<label for="alert-ack-note">Acknowledgement note (optional)</label>
											<textarea
												id="alert-ack-note"
												rows="3"
												placeholder="Record who is investigating or what action is underway…"
												bind:value={ackNoteInput}
												aria-invalid={displayedAckError !== null ? 'true' : undefined}
												aria-describedby={displayedAckError !== null
													? 'alert-ack-note-error alert-ack-note-hint'
													: 'alert-ack-note-hint'}
												oninput={() => {
													ackNoteError = null;
												}}></textarea>
											{#if displayedAckError}
												<p id="alert-ack-note-error" class="field-error" role="alert">
													{displayedAckError}
												</p>
											{/if}
											<p id="alert-ack-note-hint" class="field-hint numeric">
												{ackNoteValidation.byteLength} / {ACK_NOTE_MAX_BYTES} UTF-8 bytes · Optional;
												tabs and newlines allowed. Written to the incident timeline and tenant audit log.
											</p>
										</div>
										<div class="ack-actions">
											<button type="submit" class="button button-primary" disabled={ackSubmitting}>
												{ackSubmitting ? 'Acknowledging…' : 'Acknowledge incident'}
											</button>
										</div>
									</form>
								{:else if !detailHasAckRole}
									<div class="notice notice-info" role="status" data-ack-readonly="true">
										{#if detailTenantArchived}
											This tenant is archived; incidents are read-only and cannot be acknowledged.
										{:else}
											Read-only access: your role in this tenant cannot acknowledge incidents.
										{/if}
									</div>
								{/if}
							{:else if detail.alert.state === 'acknowledged'}
								<div class="notice notice-info" role="status" data-ack-state="acknowledged">
									<span>
										Acknowledged {formatDateTime(detail.alert.acknowledged_ms)}
										{#if detail.alert.acknowledged_by}
											by <code>{shortId(detail.alert.acknowledged_by)}</code>
										{/if}.
									</span>
									{#if detail.acknowledged_note}
										<div class="ack-note-display" data-acknowledged-note="true">
											<strong>Note:</strong>
											{detail.acknowledged_note}
										</div>
									{/if}
								</div>
							{:else}
								<div class="notice notice-ok" role="status" data-ack-state="resolved">
									<span>
										Resolved {formatDateTime(detail.alert.resolved_ms)}
										{#if detail.alert.resolved_reason}
											({alertResolvedReasonLabel(detail.alert.resolved_reason)})
										{/if}.
									</span>
									{#if detail.alert.acknowledged_ms !== null}
										<div class="ack-note-display" data-acknowledged-note="true">
											Previously acknowledged {formatDateTime(
												detail.alert.acknowledged_ms
											)}{#if detail.acknowledged_note}:
												{detail.acknowledged_note}{/if}
										</div>
									{/if}
								</div>
							{/if}
						</div>

						<!-- Unapproved remote-access products summary (strictly plain text) -->
						{#if unapprovedRemoteAccessDetail}
							{const raDetail = $derived(unapprovedRemoteAccessDetail)}
							<div
								class="sub-panel"
								aria-labelledby="alert-remote-access-heading"
								data-unapproved-remote-access-detail="true"
							>
								<div class="section-head">
									<div>
										<h3 id="alert-remote-access-heading">
											Detected unapproved remote-access products ({raDetail.unapprovedProductCount.toLocaleString()})
										</h3>
										<p class="field-hint">
											{#if raDetail.catalogVersion}
												Catalog <code>{raDetail.catalogVersion}</code> ·
											{/if}
											All product evidence below is rendered strictly as plain text.
										</p>
									</div>
									{#if canSeeRemoteAccessPolicy(session, detail.alert.tenant_id)}
										<button
											type="button"
											class="button button-compact"
											onclick={() => openTenantRemoteAccessPolicy(detail!.alert.tenant_id)}
										>
											Manage tenant allowlist
										</button>
									{/if}
								</div>

								{#if raDetail.evidenceSources.length > 0}
									<div class="badge-row" aria-label="Evidence sources">
										<span class="field-hint">Triggered by:</span>
										{#each raDetail.evidenceSources as src (src)}
											<span class="badge badge-info">{evidenceSourceLabel(src)}</span>
										{/each}
									</div>
								{/if}

								{#if raDetail.products.length > 0}
									<ul class="ra-product-list">
										{#each raDetail.products as product (product.productId || product.displayName)}
											<li
												class="ra-product-item"
												data-unapproved-product={product.productId || product.displayName}
											>
												<div class="ra-product-head">
													<div>
														<strong>{product.displayName}</strong>
														{#if product.productId}
															<code class="ra-product-id">{product.productId}</code>
														{/if}
													</div>
													<div class="badge-row">
														{#each product.evidenceSources as src (src)}
															<span class="badge badge-warn">{evidenceSourceLabel(src)}</span>
														{/each}
														{#if product.rustdeskRelayVerdict}
															{const verdictMeta = $derived(
																rustDeskVerdictBadge(product.rustdeskRelayVerdict)
															)}
															<span class={badgeClass(verdictMeta.tone)}>{verdictMeta.label}</span>
														{/if}
														{#if product.rustdeskObservationStatus}
															{const statusMeta = $derived(
																rustDeskStatusBadge(product.rustdeskObservationStatus)
															)}
															<span class={badgeClass(statusMeta.tone)}>{statusMeta.label}</span>
														{/if}
													</div>
												</div>

												{#if product.rustdeskRelayVerdict}
													<p class="field-hint">
														{rustDeskVerdictBadge(product.rustdeskRelayVerdict).summary}
													</p>
												{/if}

												{#if product.evidence.length > 0}
													<ul class="ra-evidence-list">
														{#each product.evidence as line (line)}
															<li><code>{line}</code></li>
														{/each}
													</ul>
												{/if}
											</li>
										{/each}
									</ul>
								{/if}
							</div>
						{/if}

						<!-- Backup status detail summary (`kind === 'backup_status'`, AL-47, BK-27, BK-28) -->
						{#if backupStatusDetail}
							{const bkDetail = $derived(backupStatusDetail)}
							{const bkRec = $derived(backupRecoveryBadge(bkDetail.recoveryStatus))}
							<div
								class="sub-panel"
								aria-labelledby="alert-backup-status-heading"
								data-backup-status-alert-detail="true"
							>
								<div class="section-head">
									<div>
										<h3 id="alert-backup-status-heading">Backup monitor details</h3>
										<p class="field-hint">{RECOVERY_UNTESTED_NOTE}</p>
									</div>
									{#if detail.alert.device_id}
										<a
											href="{resolve('/devices/[tenantId]/[deviceId]', {
												tenantId: detail.alert.tenant_id,
												deviceId: detail.alert.device_id
											})}?tab=backups"
											class="button button-compact"
										>
											Open device backups
										</a>
									{/if}
								</div>

								<div class="badge-row">
									{#if bkDetail.deviceStatus}
										{const stMeta = $derived(backupDeviceHealthMeta(bkDetail.deviceStatus))}
										<span class={badgeClass(stMeta.tone)}>{stMeta.label}</span>
									{/if}
									<span
										class={badgeClass(bkRec.tone)}
										data-backup-alert-recovery={bkDetail.recoveryStatus}
									>
										{bkRec.label}
									</span>
									{#if bkDetail.reportStale}
										<span class="badge badge-warn">Report stale</span>
									{/if}
									{#if bkDetail.coverageIncomplete}
										<span class="badge badge-warn">Incomplete coverage</span>
									{/if}
									{#if bkDetail.programPresent && bkDetail.deviceStatus === 'not_found'}
										<span class="badge badge-warn">Program present</span>
									{/if}
								</div>

								{#if bkDetail.deviceStatus === 'not_found' && bkDetail.programPresent}
									<div class="notice notice-warn" role="status">{MOVED_DATA_FOLDER_GUIDANCE}</div>
								{/if}

								<dl class="kv-grid">
									<div class="kv-item">
										<dt class="kv-label">Last Duplicati report</dt>
										<dd class="kv-value">
											{#if bkDetail.reportReceivedMs !== null}
												{formatDateTime(bkDetail.reportReceivedMs)}
												{#if bkDetail.reportAgeMs !== null}
													<span class="field-hint">
														({formatBackupAgeMs(bkDetail.reportAgeMs)} ago)
													</span>
												{/if}
											{:else}
												Never received
											{/if}
										</dd>
									</div>
									{#if bkDetail.overdueAfterHours !== null}
										<div class="kv-item">
											<dt class="kv-label">Overdue threshold</dt>
											<dd class="kv-value numeric">
												{bkDetail.overdueAfterHours}
												{bkDetail.overdueAfterHours === 1 ? 'hour' : 'hours'}
											</dd>
										</div>
									{/if}
								</dl>

								{#if bkDetail.failingJobs.length > 0}
									<ul class="ra-product-list" aria-label="Affected backup jobs">
										{#each bkDetail.failingJobs as job (`${job.place ?? 'unknown'}:${job.sourceId}:${job.jobId}`)}
											<li class="ra-product-item">
												<div class="ra-product-head">
													<div>
														<strong>Job #{job.jobId}</strong>
														<span class="field-hint">
															· {job.place ? backupPlaceLabel(job.place) : 'Unknown source'}
														</span>
														{#if job.sourceId}
															<code class="ra-product-id">{job.sourceId}</code>
														{/if}
													</div>
													<div class="badge-row">
														{#if job.status}
															{const jMeta = $derived(backupJobHealthMeta(job.status))}
															<span class={badgeClass(jMeta.tone)}>{jMeta.label}</span>
														{/if}
														{#if job.isOverdue}
															<span class="badge badge-critical">Overdue</span>
														{/if}
														{#if job.errorCategory}
															<span class="badge badge-warn">
																{backupErrorCategoryLabel(job.errorCategory)}
															</span>
														{/if}
													</div>
												</div>
												<p class="field-hint">
													{#if job.outcome}
														Outcome: {backupOutcomeLabel(job.outcome)}
													{/if}
													{#if job.reason}
														· {backupUnknownReasonLabel(job.reason)}
													{/if}
													{#if job.lastCompletedAgeMs !== null}
														· Last completed {formatBackupAgeMs(job.lastCompletedAgeMs)} ago
													{/if}
												</p>
											</li>
										{/each}
									</ul>
								{/if}

								{#if bkDetail.unreadableInstallations.length > 0}
									<ul class="ra-product-list" aria-label="Unreadable Duplicati installations">
										{#each bkDetail.unreadableInstallations as inst (`${inst.place ?? 'unknown'}:${inst.sourceId}`)}
											<li class="ra-product-item">
												<strong>
													{inst.place ? backupPlaceLabel(inst.place) : 'Unknown source'}
												</strong>
												{#if inst.sourceId}
													<code class="ra-product-id">{inst.sourceId}</code>
												{/if}
												<span class="field-hint">
													— {inst.reason ? backupUnknownReasonLabel(inst.reason) : 'Unreadable'}
												</span>
											</li>
										{/each}
									</ul>
								{/if}

								{#if bkDetail.missingJobs.length > 0}
									<div class="notice notice-warn" role="status">
										{bkDetail.missingJobs.length} previously seen
										{bkDetail.missingJobs.length === 1 ? 'job was' : 'jobs were'} omitted from an incomplete
										report and kept active until a complete report confirms status.
									</div>
								{/if}
							</div>
						{/if}

						<!-- Structured details (strictly plain text, AL-2) -->
						<div class="sub-panel" aria-labelledby="alert-structured-detail-heading">
							<h3 id="alert-structured-detail-heading">Structured details</h3>
							{#if detail.alert.kind === 'defender_server_undeclared'}
								<div
									class="notice notice-info"
									role="status"
									data-defender-server-undeclared-hint="true"
								>
									Declare <code>server_primary_antivirus</code> as <code>defender</code> or
									<code>third_party</code> in a Defender policy for this device, tag, or site.
									<a href={resolve('/policies')}>Open policies</a>
								</div>
							{/if}
							{#if structuredDetailEntries.length > 0}
								<dl class="kv-grid" data-alert-structured-detail="true">
									{#each structuredDetailEntries as entry (entry.key)}
										<div class="kv-item">
											<dt class="kv-label">{entry.label}</dt>
											<dd class="kv-value">
												{#if entry.monospace}
													<code>{entry.value}</code>
												{:else}
													{entry.value}
												{/if}
											</dd>
										</div>
									{/each}
								</dl>
							{:else}
								<p class="text-muted">No structured detail fields recorded.</p>
							{/if}

							<details class="raw-json-disclosure">
								<summary class="disclosure-summary">Raw detail JSON (plain text)</summary>
								<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
								<pre class="code-block" tabindex="0">{rawDetailJson}</pre>
							</details>
						</div>

						<!-- Site-offline affected devices (`kind === 'device_offline'`, AL-17 / AL-19 / AL-20) -->
						{#if showOfflineMembersSection}
							<div
								class="sub-panel"
								aria-labelledby="alert-members-heading"
								data-site-offline-members="true"
							>
								<div class="section-head">
									<h3 id="alert-members-heading">
										Affected site devices ({members.length.toLocaleString()}{membersHasMore
											? '+'
											: ''})
									</h3>
									<label class="check">
										<input
											type="checkbox"
											checked={membersActiveOnly}
											disabled={membersLoading}
											onchange={handleMembersActiveOnlyToggle}
										/>
										Show currently offline devices only
									</label>
								</div>

								<p class="field-hint">
									Observation only: lists devices at this site that stopped checking in past the
									offline threshold. Devices that reconnect stay visible in history until the site
									incident resolves.
								</p>

								{#if membersError}
									<div class="notice notice-critical" role="alert">{membersError}</div>
								{/if}

								<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
								<div
									class="table-scroll"
									role="region"
									aria-labelledby="alert-members-heading"
									tabindex="0"
								>
									<table class="data-table">
										<thead>
											<tr>
												<th scope="col">Device</th>
												<th scope="col">Connectivity</th>
												<th scope="col">Offline since</th>
												<th scope="col">Last seen</th>
												<th scope="col">Recovered</th>
												<th scope="col" class="numeric">Drops</th>
											</tr>
										</thead>
										<tbody>
											{#each members as member (member.device_id)}
												<tr
													data-offline-member-row={member.device_id}
													data-member-active={member.recovered_ms === null ? 'true' : 'false'}
												>
													<th scope="row">
														<a
															href={resolve('/devices/[tenantId]/[deviceId]', {
																tenantId: detail.alert.tenant_id,
																deviceId: member.device_id
															})}
														>
															{member.hostname ?? `Unnamed (${shortId(member.device_id)})`}
														</a>
													</th>
													<td>
														{#if member.recovered_ms === null}
															<span class="badge badge-critical">Offline</span>
														{:else}
															<span class="badge badge-ok">Recovered</span>
														{/if}
													</td>
													<td class="numeric">{formatDateTime(member.offline_since_ms)}</td>
													<td class="numeric">{formatDateTime(member.last_seen_ms)}</td>
													<td class="numeric">
														{member.recovered_ms !== null
															? formatDateTime(member.recovered_ms)
															: 'Still offline'}
													</td>
													<td class="numeric">{member.drop_count.toLocaleString()}</td>
												</tr>
											{:else}
												<tr>
													<td colspan="6" class="text-muted">
														{membersLoading
															? 'Loading affected devices…'
															: membersActiveOnly
																? 'No devices are currently offline in this incident.'
																: 'No affected devices recorded.'}
													</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>

								{#if membersHasMore}
									<div class="pager-row">
										<button
											type="button"
											class="button"
											disabled={membersLoading}
											data-load-more-members="true"
											onclick={handleLoadMoreMembers}
										>
											{membersLoading ? 'Loading more devices…' : 'Load more affected devices'}
										</button>
									</div>
								{/if}
							</div>
						{/if}

						<!-- Chronological append-only event timeline (`AL-1`, `AL-4`) -->
						<div
							class="sub-panel"
							aria-labelledby="alert-timeline-heading"
							data-alert-timeline="true"
						>
							<div class="section-head">
								<h3 id="alert-timeline-heading">
									Event timeline ({orderedEvents.length.toLocaleString()})
								</h3>
								<button
									type="button"
									class="button button-compact"
									onclick={() => {
										timelineOrder =
											timelineOrder === 'oldest_first' ? 'newest_first' : 'oldest_first';
									}}
								>
									Order: {timelineOrder === 'oldest_first' ? 'Oldest first' : 'Newest first'}
								</button>
							</div>

							{#if detail.events_truncated}
								<div class="notice notice-info" role="status">
									Showing the latest 100 immutable transitions for this incident; earlier events are
									retained in PostgreSQL.
								</div>
							{/if}

							{#if orderedEvents.length > 0}
								<ol class="timeline-list">
									{#each orderedEvents as ev (ev.id)}
										{const evMeta = $derived(alertEventKindMeta(ev.event_kind))}
										{const evSev = $derived(alertSeverityMeta(ev.severity))}
										{const evDetails = $derived(formatDetailEntries(ev.detail))}
										<li
											class="timeline-item"
											data-timeline-seq={ev.seq}
											data-timeline-kind={ev.event_kind}
										>
											<div class="timeline-head">
												<div class="badge-row">
													<span class="timeline-seq numeric">#{ev.seq}</span>
													<span class={badgeClass(evMeta.tone)}>{evMeta.label}</span>
													<span class={badgeClass(evSev.tone)}>{evSev.label}</span>
													{#if ev.suppressed}
														<span class="badge badge-warn">Suppressed</span>
													{/if}
													{#if ev.notify_eligible}
														<span class="badge badge-info">Notify eligible</span>
													{/if}
												</div>
												<span class="field-hint numeric">{formatDateTime(ev.occurred_ms)}</span>
											</div>
											<div class="timeline-meta">
												<span>
													State after: <strong>{alertStateLabel(ev.state_after)}</strong>
												</span>
												<span>Actor: {alertActorLabel(ev.actor_kind, ev.actor_id)}</span>
												<span>Event ID: <code>{ev.id}</code></span>
											</div>
											{#if evDetails.length > 0}
												<dl class="timeline-detail-list">
													{#each evDetails as entry (entry.key)}
														<div class="timeline-detail-pair">
															<dt>{entry.label}:</dt>
															<dd>
																{#if entry.monospace}
																	<code>{entry.value}</code>
																{:else}
																	{entry.value}
																{/if}
															</dd>
														</div>
													{/each}
												</dl>
											{/if}
										</li>
									{/each}
								</ol>
							{:else}
								<p class="text-muted">No transition events recorded for this incident.</p>
							{/if}
						</div>

						<!-- Outbound notification delivery history (`AL-33`, visible to all 4 roles per Action::SeeDevices) -->
						<AlertDeliveriesPanel
							tenantId={detail.alert.tenant_id}
							alertId={detail.alert.id}
							refreshNonce={deliveriesRefreshNonce}
						/>
					{/if}
				</section>
			{/if}

			<!-- Incidents list table -->
			<section class="section-grid" aria-labelledby="alerts-list-heading">
				<div class="section-head">
					<h2 id="alerts-list-heading">Incidents</h2>
					<p class="field-hint numeric" role="status" aria-live="polite" data-alerts-summary="true">
						{#if loading}
							Updating incidents…
						{:else}
							Showing {visibleAlerts.length.toLocaleString()}
							{#if appliedQuery !== ''}
								of {alerts.length.toLocaleString()} loaded
							{/if}
							{visibleAlerts.length === 1 ? 'incident' : 'incidents'}{nextCursor
								? ' (more available)'
								: ''}
						{/if}
					</p>
				</div>

				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div class="table-scroll" role="region" aria-labelledby="alerts-list-heading" tabindex="0">
					<table class="data-table" data-alerts-table="true">
						<thead>
							<tr>
								<th scope="col">Incident</th>
								<th scope="col">Status</th>
								<th scope="col">Severity</th>
								<th scope="col">Scope / Target</th>
								<th scope="col" class="numeric">Occurrences</th>
								<th scope="col" class="numeric">Opened / Last seen</th>
								<th scope="col">Actions</th>
							</tr>
						</thead>
						<tbody>
							{#each visibleAlerts as alert (alert.id)}
								{const stMeta = $derived(alertEffectiveStatusMeta(alert.effective_status))}
								{const sevMeta = $derived(alertSeverityMeta(alert.severity))}
								{const isSelected = $derived(
									selectedAlertKey?.tenantId === alert.tenant_id &&
										selectedAlertKey?.alertId === alert.id
								)}
								<tr
									data-alert-row={alert.id}
									data-alert-status={alert.effective_status}
									data-alert-kind={alert.kind}
									aria-selected={isSelected ? 'true' : undefined}
								>
									<th scope="row" class="incident-title-cell">
										<div class="cell-stack">
											<span class="incident-title">{alert.title}</span>
											<div class="cell-meta">
												<span class="text-muted">{alertKindLabel(alert.kind)}</span>
												{#if alert.flapping}
													<span class="badge badge-warn">Flapping</span>
												{/if}
												{#if alert.observation_stale}
													<span class="badge badge-warn">Stale</span>
												{/if}
												{#if alert.kind === 'device_offline' && alert.offline_member_count > 0}
													<span class="badge badge-info">
														{alert.offline_member_count.toLocaleString()} offline
													</span>
												{/if}
												{#if alert.reopen_count > 0}
													<span class="numeric text-muted">
														Reopened {alert.reopen_count.toLocaleString()}×
													</span>
												{/if}
											</div>
										</div>
									</th>
									<td>
										<div class="cell-stack">
											<span class={badgeClass(stMeta.tone)}>{stMeta.label}</span>
											{#if alert.effective_status === 'suppressed' && alert.state === 'acknowledged'}
												<span class="field-hint">Acknowledged</span>
											{:else if alert.state === 'resolved' && alert.resolved_reason}
												<span class="field-hint">
													{alertResolvedReasonLabel(alert.resolved_reason)}
												</span>
											{/if}
										</div>
									</td>
									<td>
										<span class={badgeClass(sevMeta.tone)}>{sevMeta.label}</span>
									</td>
									<td>
										<div class="cell-stack">
											{#if effectiveScope === 'fleet'}
												<span>{alert.tenant_name}</span>
											{/if}
											{#if alert.site_name}
												<span class="text-muted">{alert.site_name}</span>
											{/if}
											{#if alert.device_id}
												<a
													href={resolve('/devices/[tenantId]/[deviceId]', {
														tenantId: alert.tenant_id,
														deviceId: alert.device_id
													})}
												>
													{alert.device_hostname ?? `Unnamed (${shortId(alert.device_id)})`}
												</a>
											{:else if alert.kind === 'device_offline'}
												<span class="text-muted">Site-level group</span>
											{/if}
										</div>
									</td>
									<td class="numeric">{alert.occurrences.toLocaleString()}</td>
									<td class="numeric">
										<div class="cell-stack">
											<span>{formatDateTime(alert.opened_ms)}</span>
											<span class="text-muted">Last {formatDateTime(alert.last_seen_ms)}</span>
										</div>
									</td>
									<td>
										<button
											type="button"
											class="button button-compact"
											aria-expanded={isSelected}
											data-inspect-alert={alert.id}
											onclick={() => void inspectAlert(alert)}
										>
											{isSelected ? 'Inspecting' : 'Inspect'}
										</button>
									</td>
								</tr>
							{:else}
								<tr>
									<td colspan="7" class="text-muted">
										{#if loading}
											Loading incidents…
										{:else if hasActiveFilters}
											No incidents match the active filters.
										{:else}
											No incidents recorded in this scope.
										{/if}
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
							data-load-more-alerts="true"
							onclick={loadMore}
						>
							{loadingMore ? 'Loading more…' : 'Load more incidents'}
						</button>
					</div>
				{/if}
			</section>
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
		min-width: 0;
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
		min-width: 0;
	}

	.section-head h2 {
		margin: 0;
		font-size: 1.125rem;
		overflow-wrap: anywhere;
	}

	.section-head h3 {
		margin: 0;
		font-size: 1rem;
	}

	.status-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 12rem), 1fr));
		gap: 0.75rem;
		min-width: 0;
	}

	.status-card {
		display: grid;
		gap: 0.35rem;
		padding: 0.85rem 1rem;
		min-width: 0;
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
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: 0.5rem;
	}

	.status-card-label {
		font-size: 0.875rem;
		font-weight: 600;
	}

	.status-card-count {
		font-size: 1.5rem;
		font-weight: 700;
		line-height: 1.2;
		font-variant-numeric: tabular-nums;
	}

	.status-card-desc {
		font-size: 0.8125rem;
		color: var(--muted);
		line-height: 1.35;
	}

	/* Keep WCAG AA contrast verified (`ink` on `accent-soft`: 14.54 light / 12.33 dark). */
	.status-card:hover .status-card-desc,
	.status-card-active .status-card-desc {
		color: var(--ink);
	}

	.filter-bar {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-end;
		gap: 0.85rem;
		min-width: 0;
	}

	.filter-bar .field {
		min-width: 0;
		flex: 1 1 11rem;
	}

	.search-form {
		min-width: 0;
		flex: 1 1 16rem;
		max-width: 100%;
	}

	.search-row {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
		min-width: 0;
	}

	.search-row input {
		flex: 1 1 9rem;
		min-width: 0;
	}

	.active-chip-row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.5rem;
	}

	.detail-panel {
		border-color: var(--line-strong);
	}

	.detail-title-block {
		display: grid;
		gap: 0.5rem;
		min-width: 0;
	}

	.detail-actions {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
	}

	.badge-row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.4rem;
	}

	.sub-panel {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.75rem;
		padding-top: 0.875rem;
		border-top: 1px solid var(--line);
		min-width: 0;
	}

	.sub-panel h3 {
		margin: 0;
		font-size: 1rem;
	}

	.ack-form {
		display: grid;
		gap: 0.75rem;
		min-width: 0;
	}

	.ack-actions {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
	}

	.ack-note-display {
		margin-top: 0.375rem;
		white-space: pre-wrap;
		overflow-wrap: anywhere;
	}

	.raw-json-disclosure {
		min-width: 0;
	}

	.disclosure-summary {
		font-size: 0.875rem;
		font-weight: 600;
		cursor: pointer;
		padding: 0.25rem 0;
	}

	.timeline-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		gap: 0.75rem;
		min-width: 0;
	}

	.timeline-item {
		display: grid;
		gap: 0.4rem;
		padding: 0.75rem 0.875rem;
		border: 1px solid var(--line);
		border-radius: var(--radius-control);
		background-color: var(--surface);
		color: var(--ink);
		min-width: 0;
	}

	.timeline-head {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: 0.5rem;
	}

	.timeline-seq {
		font-family: var(--font-mono);
		font-size: 0.8125rem;
		font-weight: 700;
		color: var(--muted);
	}

	.timeline-meta {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem 1rem;
		font-size: 0.8125rem;
		color: var(--muted);
		overflow-wrap: anywhere;
	}

	.timeline-meta strong {
		color: var(--ink);
	}

	.timeline-detail-list {
		margin: 0.25rem 0 0;
		padding: 0.5rem 0.75rem;
		border-radius: var(--radius-control);
		background-color: var(--surface-sunken);
		display: grid;
		gap: 0.25rem;
		font-size: 0.8125rem;
		min-width: 0;
	}

	.timeline-detail-pair {
		display: flex;
		flex-wrap: wrap;
		gap: 0.35rem;
		min-width: 0;
	}

	.timeline-detail-pair dt {
		font-weight: 600;
		color: var(--muted);
	}

	.timeline-detail-pair dd {
		margin: 0;
		color: var(--ink);
		overflow-wrap: anywhere;
	}

	.incident-title-cell {
		white-space: normal;
		min-width: 14rem;
	}

	.incident-title {
		overflow-wrap: anywhere;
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

	.button-compact {
		min-height: 2.25rem;
		padding: 0.2rem 0.7rem;
		font-size: 0.8125rem;
	}

	.button-inline {
		margin-left: 0.5rem;
		min-height: 2.25rem;
		padding: 0.2rem 0.75rem;
	}

	.pager-row {
		display: flex;
		flex-wrap: wrap;
		justify-content: flex-start;
		gap: 0.5rem;
	}

	.numeric {
		font-variant-numeric: tabular-nums;
	}

	.ra-product-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		gap: 0.65rem;
		min-width: 0;
	}

	.ra-product-item {
		display: grid;
		gap: 0.4rem;
		padding: 0.75rem 0.875rem;
		border: 1px solid var(--line);
		border-radius: var(--radius-control);
		background-color: var(--surface);
		color: var(--ink);
		min-width: 0;
	}

	.ra-product-head {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: 0.5rem;
		min-width: 0;
	}

	.ra-product-id {
		margin-left: 0.4rem;
		color: var(--muted);
	}

	.ra-evidence-list {
		margin: 0.15rem 0 0;
		padding-left: 1.25rem;
		display: grid;
		gap: 0.2rem;
		font-size: 0.8125rem;
		min-width: 0;
	}

	.ra-evidence-list li {
		overflow-wrap: anywhere;
	}
</style>
