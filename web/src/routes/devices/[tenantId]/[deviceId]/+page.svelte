<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import { AddressedTenant } from '#lib/console/addressed-tenant.svelte.ts';
	import type {
		Capability,
		CreatedSigningRequest,
		DeviceDefenderComplianceDetail,
		DeviceEffectivePolicy,
		DeviceInfo,
		DeviceInventory,
		DevicePlacementInfo,
		DeviceRing,
		InventoryHistoryEntry,
		InventorySection,
		Observed,
		PolicyPreviewResponse,
		PolicyStatementResponse,
		PolicySummary,
		SiteInfo,
		TagInfo,
		TenantInfo,
		TenantTerminalPolicy
	} from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import {
		complianceStatusMeta,
		df56StateMeta,
		formatComplianceValue,
		formatElapsedFrom,
		formatSettingLabel,
		formatStaleThresholdMinutes,
		policyOwnerLabel,
		staleReasonLabel,
		unknownReasonLabel
	} from '#lib/console/compliance.ts';
	import {
		backupDeviceHealthMeta,
		backupRecoveryBadge,
		formatBackupAgeMs,
		formatBackupPlaces,
		MOVED_DATA_FOLDER_GUIDANCE
	} from '#lib/console/backups.ts';
	import DeviceBackupsPanel from '#lib/console/backups/DeviceBackupsPanel.svelte';
	import ConsoleShell from '#lib/console/ConsoleShell.svelte';
	import {
		activationLabel,
		adapterKindLabel,
		adapterStatusBadge,
		badgeClass,
		bitLockerSummary,
		deviceStatus,
		esuStatusBadge,
		firmwareLabel,
		formatDateTime,
		formatKib,
		formatUninstallActor,
		formatUtcDate,
		isAgentRemoved,
		joinKindLabel,
		observationBadge,
		readinessCheckBadge,
		ringLabel,
		secureBootServicingLabel,
		serviceStartTypeLabel,
		serviceStateBadge,
		shortId,
		smartBadge,
		timeSourceLabel,
		triStateBadge,
		uninstallActorKindLabel,
		uninstallConflictMessage,
		uninstallMechanismLabel,
		uninstallRequestSummary,
		uninstallSourceLabel,
		type NumericInputValue
	} from '#lib/console/format.ts';
	import {
		canDecideUpdates,
		canManagePolicies,
		canManageSigningKeys,
		canOpenTerminal,
		canPlaceDevice,
		canRevokeDevice,
		canRunLibraryScript,
		canSeeRemoteAccessPolicy,
		canStartRustDesk,
		canUninstallAgent
	} from '#lib/console/permissions.ts';
	import {
		describeProtectionSigningError,
		parseStatementDays,
		STATEMENT_DAYS_DEFAULT,
		STATEMENT_DAYS_MAX,
		STATEMENT_DAYS_MIN
	} from '#lib/console/protection.ts';
	import {
		formatRustDeskEndpoint,
		isRemoteAccessObservationStale,
		rustDeskIdText,
		rustDeskRelayAttention,
		rustDeskServiceAttention,
		rustDeskServiceLabel,
		rustDeskStatusBadge,
		rustDeskVerdictBadge
	} from '#lib/console/remote-access.ts';
	import RustDeskConnectDialog, {
		type RustDeskConnectTarget
	} from '#lib/console/RustDeskConnectDialog.svelte';
	import {
		normalizeTagIds,
		samePlacementDraft,
		type PlacementDraftSnapshot
	} from '#lib/console/draft-lifecycle.ts';
	import {
		compileErrorLabel,
		DEFENDER_FAMILY,
		MAX_TAGS_PER_DEVICE,
		parseCompiledDefenderDocument,
		policyRefusalLabel,
		type PolicyNameResolvers
	} from '#lib/console/policy.ts';
	import EffectivePolicyView from '#lib/console/policy/EffectivePolicyView.svelte';
	import PcExceptionSigner from '#lib/console/protection/PcExceptionSigner.svelte';
	import DeviceAgentUpdate from '#lib/console/rollouts/DeviceAgentUpdate.svelte';
	import DeviceSignedModePanel from '#lib/console/signing/DeviceSignedModePanel.svelte';
	import SignPanel from '#lib/console/signing/SignPanel.svelte';
	import PolicyPreviewPanel from '#lib/console/policy/PolicyPreviewPanel.svelte';
	import UpdatePolicyView from '#lib/console/policy/UpdatePolicyView.svelte';
	import SignInView from '#lib/console/SignInView.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';
	import { parseCompiledUpdatePolicy } from '#lib/console/update-policy.ts';
	import DeviceUpdates from '#lib/console/updates/DeviceUpdates.svelte';

	const LIVE_POLL_MS = 2_500;

	type TabId =
		| 'hardware'
		| 'os'
		| 'network'
		| 'software'
		| 'services'
		| 'accounts'
		| 'capabilities'
		| 'policy'
		| 'updates'
		| 'backups';

	const TABS: ReadonlyArray<{ id: TabId; label: string }> = [
		{ id: 'hardware', label: 'Hardware' },
		{ id: 'os', label: 'OS & readiness' },
		{ id: 'network', label: 'Network' },
		{ id: 'software', label: 'Software' },
		{ id: 'services', label: 'Services' },
		{ id: 'accounts', label: 'Accounts' },
		{ id: 'capabilities', label: 'Capabilities' },
		{ id: 'policy', label: 'Policy' },
		{ id: 'updates', label: 'Updates' },
		{ id: 'backups', label: 'Backups' }
	];

	let ready = $state(false);
	let activeTab = $state<TabId>('services');
	let liveUpdates = $state(true);

	let tenantInfo = $state<TenantInfo | null>(null);
	let sites = $state<SiteInfo[]>([]);
	let device = $state<DeviceInfo | null>(null);
	let inventory = $state<DeviceInventory | null>(null);
	let terminalPolicy = $state<TenantTerminalPolicy | null>(null);
	let loading = $state(false);
	let errorMessage = $state<string | null>(null);
	let actionNotice = $state<string | null>(null);
	let actionError = $state<string | null>(null);
	let lastUpdatedAt = $state<string | null>(null);

	// Client-side filters for large per-device software and services tables.
	let softwareFilter = $state('');
	let serviceFilter = $state('');

	// Revoke device & remote uninstall confirmation dialogs
	let revokeDialog: HTMLDialogElement | undefined = $state();
	let revoking = $state(false);
	let uninstallDialog: HTMLDialogElement | undefined = $state();
	let uninstalling = $state(false);
	let removeAgentDays = $state<NumericInputValue>(String(STATEMENT_DAYS_DEFAULT));
	let removeAgentDaysError = $state<string | null>(null);
	let removeAgentSigningRequest = $state.raw<CreatedSigningRequest | null>(null);
	let showPcExceptionSigner = $state(false);
	let connectTarget = $state<RustDeskConnectTarget | null>(null);

	// Section history drawer
	let historySection = $state<InventorySection | null>(null);
	let historyEntries = $state<InventoryHistoryEntry[]>([]);
	let historyNextCursor = $state<string | null>(null);
	let loadingHistory = $state(false);
	let historyError = $state<string | null>(null);

	// Device effective policy, compliance & placement (loaded lazily when the Policy tab opens)
	let effectivePolicy = $state<DeviceEffectivePolicy | null>(null);
	let deviceCompliance = $state<DeviceDefenderComplianceDetail | null>(null);
	let placement = $state<DevicePlacementInfo | null>(null);
	let tenantTags = $state<TagInfo[]>([]);
	let tenantPolicies = $state<PolicySummary[]>([]);
	let loadingPolicy = $state(false);
	let policyLoadedFor = $state<string | null>(null);
	let policyError = $state<string | null>(null);
	let policyNotice = $state<string | null>(null);

	let draftSiteId = $state('');
	let draftRing = $state<DeviceRing>('standard');
	let draftTagIds = $state<string[]>([]);
	let placementPreview = $state<PolicyPreviewResponse | null>(null);
	let reviewedPlacement = $state<PlacementDraftSnapshot | null>(null);
	let placementPreviewRefreshedOut = $state(false);
	let placementPreviewConflict = $state<string | null>(null);
	let placementCommitError = $state<string | null>(null);
	let loadingPlacementPreview = $state(false);
	let committingPlacement = $state(false);

	let loadSeq = 0;
	let historySeq = 0;
	let policySeq = 0;
	let placementPreviewSeq = 0;
	const addressedTenant = new AddressedTenant();

	const routeTenantId = $derived(page.params.tenantId ?? '');
	const routeDeviceId = $derived(page.params.deviceId ?? '');
	const currentPlacementDraft = $derived<PlacementDraftSnapshot>({
		tenantId: routeTenantId,
		deviceId: routeDeviceId,
		siteId: draftSiteId,
		ring: draftRing,
		tagIds: draftTagIds
	});
	const placementPreviewStale = $derived(
		placementPreview !== null &&
			(placementPreviewRefreshedOut ||
				reviewedPlacement === null ||
				!samePlacementDraft(reviewedPlacement, currentPlacementDraft))
	);
	const session = $derived(consoleStore.session);
	const siteName = $derived(
		device ? (sites.find((s) => s.id === device?.site_id)?.name ?? shortId(device.site_id)) : '—'
	);
	const agentRemoved = $derived(device !== null && isAgentRemoved(device));
	const pendingUninstall = $derived(
		device !== null && device.revoked_ms === null && !agentRemoved
			? (device.pending_uninstall_request ?? null)
			: null
	);
	const allowRevoke = $derived(
		device !== null &&
			device.revoked_ms === null &&
			canRevokeDevice(session, routeTenantId, tenantInfo?.archived ?? false)
	);
	const allowUninstall = $derived(
		device !== null &&
			device.revoked_ms === null &&
			!agentRemoved &&
			canUninstallAgent(session, routeTenantId, tenantInfo?.archived ?? false)
	);
	const allowRunScript = $derived(
		device !== null &&
			device.revoked_ms === null &&
			!agentRemoved &&
			canRunLibraryScript(session, routeTenantId, tenantInfo?.archived ?? false)
	);
	/** RT-59, item 1: only where one can open. The page behind the link has the rest of the reasons. */
	const allowTerminal = $derived(
		device !== null &&
			device.revoked_ms === null &&
			!agentRemoved &&
			terminalPolicy !== null &&
			terminalPolicy.offered &&
			!terminalPolicy.signed_script_mode &&
			device.capabilities.conpty?.available !== false &&
			canOpenTerminal(
				session,
				routeTenantId,
				terminalPolicy.technician_terminals,
				tenantInfo?.archived ?? false
			)
	);
	/** RT-39, item 4, and MT-243: the server gives it until the PC has been restarted. */
	const terminalLeftMs = $derived(device?.terminal_tree_left_ms ?? null);
	const showDisabledRunScript = $derived(
		device !== null &&
			device.revoked_ms === null &&
			agentRemoved &&
			canRunLibraryScript(session, routeTenantId, tenantInfo?.archived ?? false)
	);
	const allowPlacement = $derived(
		device !== null &&
			device.revoked_ms === null &&
			!agentRemoved &&
			canPlaceDevice(session, routeTenantId, tenantInfo?.archived ?? false)
	);
	const canSignTenantExceptions = $derived(
		canManageSigningKeys(session, routeTenantId, tenantInfo?.archived ?? false)
	);
	const canSignDevicePolicy = $derived(
		device !== null &&
			device.revoked_ms === null &&
			!agentRemoved &&
			canManagePolicies(session, routeTenantId, tenantInfo?.archived ?? false)
	);
	const tenantInSignedMode = $derived(tenantInfo?.signed_script_mode ?? false);
	const allowSeeRemoteAccessPolicy = $derived(canSeeRemoteAccessPolicy(session, routeTenantId));
	const allowRustDeskConnect = $derived(
		device !== null &&
			device.revoked_ms === null &&
			!agentRemoved &&
			canStartRustDesk(session, routeTenantId, tenantInfo?.archived ?? false)
	);
	const remoteAccess = $derived(device?.remote_access ?? null);
	const deviceBackupSummary = $derived(device?.backup ?? null);
	const remoteAccessStale = $derived(
		remoteAccess !== null && isRemoteAccessObservationStale(remoteAccess.received_at_ms)
	);
	const remoteAccessRelayAttention = $derived(
		remoteAccess !== null && remoteAccess.rustdesk_status !== 'not_installed'
			? rustDeskRelayAttention(remoteAccess)
			: null
	);
	const remoteAccessServiceAttention = $derived(
		remoteAccess !== null &&
			remoteAccess.rustdesk_status !== 'not_installed' &&
			remoteAccess.rustdesk_service_state !== null &&
			remoteAccess.rustdesk_service_state !== undefined
			? rustDeskServiceAttention(remoteAccess.rustdesk_service_state)
			: null
	);
	const parsedEffectivePolicy = $derived(
		parseCompiledDefenderDocument(effectivePolicy?.effective_document ?? null)
	);
	const parsedUpdatePolicy = $derived(
		parseCompiledUpdatePolicy(effectivePolicy?.effective_document ?? null)
	);
	const policyNameResolvers = $derived.by((): PolicyNameResolvers => ({
		tenantName: tenantInfo?.name,
		policyNames: new Map(tenantPolicies.map((p) => [p.id, p.name])),
		siteNames: new Map(sites.map((s) => [s.id, s.name])),
		tagNames: new Map(tenantTags.map((t) => [t.id, t.name])),
		deviceNames: device
			? new Map([[device.id, device.hostname ?? `Unnamed (${shortId(device.id)})`]])
			: undefined
	}));
	const policySyncBadge = $derived.by(() => {
		if (!effectivePolicy) return null;
		if (effectivePolicy.policy_refused_reason !== null) {
			return { label: 'Refused by agent', tone: 'critical' as const };
		}
		if (
			effectivePolicy.compiled_sha256 !== null &&
			effectivePolicy.reported_policy_sha256 !== null &&
			effectivePolicy.compiled_sha256 === effectivePolicy.reported_policy_sha256
		) {
			return { label: 'Synced on agent', tone: 'ok' as const };
		}
		if (effectivePolicy.compiled_sha256 !== null) {
			return { label: 'Pending agent sync', tone: 'warn' as const };
		}
		return { label: 'Not compiled yet', tone: 'neutral' as const };
	});
	const awaitingFirstInventory = $derived(
		inventory !== null &&
			inventory.hardware === null &&
			inventory.os === null &&
			inventory.network === null &&
			inventory.software === null &&
			inventory.services === null &&
			inventory.accounts === null &&
			inventory.readiness === null
	);

	const filteredPackages = $derived.by(() => {
		const pkgs = inventory?.software?.data.packages.value ?? [];
		const q = softwareFilter.trim().toLowerCase();
		if (q === '') return pkgs;
		return pkgs.filter(
			(pkg) =>
				pkg.name.toLowerCase().includes(q) ||
				pkg.version.toLowerCase().includes(q) ||
				(pkg.publisher?.toLowerCase().includes(q) ?? false)
		);
	});

	const filteredServices = $derived.by(() => {
		const list = inventory?.services?.data.services.value ?? [];
		const q = serviceFilter.trim().toLowerCase();
		if (q === '') return list;
		return list.filter(
			(svc) =>
				svc.name.toLowerCase().includes(q) ||
				svc.display_name.toLowerCase().includes(q) ||
				svc.state.toLowerCase().includes(q)
		);
	});

	const capabilityEntries = $derived.by(() => {
		const merged: Record<string, Capability> = {
			...(device?.capabilities ?? {}),
			...(inventory?.os?.data.capabilities ?? {})
		};
		return Object.entries(merged).sort(([a], [b]) => a.localeCompare(b));
	});

	onMount(() => {
		ready = true;
		const tabParam = new URLSearchParams(window.location.search).get('tab');
		if (
			tabParam === 'hardware' ||
			tabParam === 'os' ||
			tabParam === 'network' ||
			tabParam === 'software' ||
			tabParam === 'services' ||
			tabParam === 'accounts' ||
			tabParam === 'capabilities' ||
			tabParam === 'policy' ||
			tabParam === 'updates' ||
			tabParam === 'backups'
		) {
			activeTab = tabParam;
		}
		void consoleStore.ensureLoaded({ forceCheck: true });
	});

	// If the operator switches to another tenant in the top bar while viewing this device, return to
	// /devices immediately so no previous-tenant device stays on screen.
	$effect(() => {
		if (consoleStore.status !== 'signed_in') return;
		if (addressedTenant.left(routeTenantId)) void goto(resolve('/devices'));
	});

	// Load device metadata, inventory, tenant info, and sites when route parameters change, in the
	// tenant the address names.
	$effect(() => {
		if (consoleStore.status !== 'signed_in') {
			loadSeq += 1;
			historySeq += 1;
			policySeq += 1;
			tenantInfo = null;
			sites = [];
			device = null;
			inventory = null;
			loading = false;
			errorMessage = null;
			actionNotice = null;
			actionError = null;
			historySection = null;
			historyEntries = [];
			historyNextCursor = null;
			clearPolicyState();
			return;
		}
		const tenantId = routeTenantId;
		const deviceId = routeDeviceId;
		if (tenantId === '' || deviceId === '') return;

		tenantInfo = null;
		sites = [];
		device = null;
		inventory = null;
		connectTarget = null;
		removeAgentSigningRequest = null;
		removeAgentDaysError = null;
		showPcExceptionSigner = false;
		errorMessage = null;
		actionNotice = null;
		actionError = null;
		historySection = null;
		historyEntries = [];
		historyNextCursor = null;
		clearPolicyState();
		// A load for the previous address may still be under way.
		loadSeq += 1;
		loading = true;
		void addressedTenant.open(tenantId).then((load) => {
			if (load) void loadDeviceAndInventory(tenantId, deviceId, false);
		});
		return () => addressedTenant.forget();
	});

	// Lazily load device effective policy & placement only when the Policy tab is opened.
	$effect(() => {
		if (consoleStore.status !== 'signed_in' || activeTab !== 'policy') return;
		const tenantId = routeTenantId;
		const deviceId = routeDeviceId;
		if (tenantId === '' || deviceId === '') return;
		if (!addressedTenant.ready(tenantId)) return;
		const key = `${tenantId}:${deviceId}`;
		if (policyLoadedFor === key || loadingPolicy) return;
		void loadDevicePolicyData(tenantId, deviceId);
	});

	// Live presence poll: read-only GET of device metadata (never renews session, Q-45).
	$effect(() => {
		if (consoleStore.status !== 'signed_in' || !liveUpdates) return;
		const tenantId = routeTenantId;
		const deviceId = routeDeviceId;
		if (tenantId === '' || deviceId === '') return;

		const timer = window.setInterval(() => {
			if (document.hidden || loading) return;
			void pollDeviceStatus(tenantId, deviceId);
		}, LIVE_POLL_MS);
		return () => window.clearInterval(timer);
	});

	async function loadDeviceAndInventory(tenantId: string, deviceId: string, silent: boolean) {
		const seq = ++loadSeq;
		if (!silent) {
			loading = true;
			errorMessage = null;
		}
		try {
			const [dev, inv, tInfo, sitePage, terminals] = await Promise.all([
				consoleStore.api.getDevice(tenantId, deviceId),
				consoleStore.api.getDeviceInventory(tenantId, deviceId),
				consoleStore.api.getTenant(tenantId).catch(() => null),
				consoleStore.api.listSites(tenantId).catch(() => ({ items: [], next_cursor: null })),
				consoleStore.api.getTerminalPolicy(tenantId).catch(() => null)
			]);
			if (seq !== loadSeq || routeTenantId !== tenantId || routeDeviceId !== deviceId) return;
			terminalPolicy = terminals;
			device = dev;
			inventory = inv;
			if (tInfo) tenantInfo = tInfo;
			sites = sitePage.items;
			errorMessage = null;
			lastUpdatedAt = new Date().toLocaleTimeString();
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== loadSeq) return;
			if (!silent) {
				errorMessage =
					error instanceof ConsoleApiError && error.status === 404
						? 'Device not found in this tenant.'
						: error instanceof ConsoleApiError
							? error.message
							: 'Could not load device details.';
			}
		} finally {
			if (!silent && seq === loadSeq) {
				loading = false;
			}
		}
	}

	function dismissPlacementPreview() {
		placementPreviewSeq += 1;
		loadingPlacementPreview = false;
		placementPreview = null;
		reviewedPlacement = null;
		placementPreviewRefreshedOut = false;
		placementPreviewConflict = null;
		placementCommitError = null;
	}

	function clearPolicyState() {
		policySeq += 1;
		effectivePolicy = null;
		deviceCompliance = null;
		placement = null;
		tenantTags = [];
		tenantPolicies = [];
		loadingPolicy = false;
		policyLoadedFor = null;
		policyError = null;
		policyNotice = null;
		draftSiteId = '';
		draftRing = 'standard';
		draftTagIds = [];
		showPcExceptionSigner = false;
		dismissPlacementPreview();
	}

	async function loadDevicePolicyData(tenantId: string, deviceId: string) {
		const seq = ++policySeq;
		loadingPolicy = true;
		policyError = null;
		try {
			const [eff, place, tagPage, policyPage, comp] = await Promise.all([
				consoleStore.api.getDevicePolicy(tenantId, deviceId),
				consoleStore.api.getDevicePlacement(tenantId, deviceId),
				consoleStore.api.listTags(tenantId).catch(() => ({ items: [], next_cursor: null })),
				consoleStore.api
					.listPolicies(tenantId, { family: DEFENDER_FAMILY })
					.catch(() => ({ items: [], next_cursor: null })),
				consoleStore.api.getDeviceDefenderCompliance(tenantId, deviceId).catch(() => null)
			]);
			if (seq !== policySeq || routeTenantId !== tenantId || routeDeviceId !== deviceId) return;
			effectivePolicy = eff;
			deviceCompliance = comp;
			placement = place;
			tenantTags = tagPage.items;
			tenantPolicies = policyPage.items;
			draftSiteId = place.site_id;
			draftRing = place.ring;
			draftTagIds = place.tags.map((t) => t.id);
			policyLoadedFor = `${tenantId}:${deviceId}`;
			// Refresh policy replaces draft fields and server revisions: drop any in-flight preview
			// from before the refresh and expire any open preview until re-previewed (H04-01).
			placementPreviewSeq += 1;
			loadingPlacementPreview = false;
			if (placementPreview !== null) {
				placementPreviewRefreshedOut = true;
			}
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== policySeq) return;
			policyError =
				error instanceof ConsoleApiError
					? error.message
					: 'Could not load effective policy for this device.';
		} finally {
			if (seq === policySeq) loadingPolicy = false;
		}
	}

	function toggleDraftTag(tagId: string, checked: boolean) {
		if (checked) {
			if (!draftTagIds.includes(tagId) && draftTagIds.length < MAX_TAGS_PER_DEVICE) {
				draftTagIds = [...draftTagIds, tagId];
			}
		} else {
			draftTagIds = draftTagIds.filter((id) => id !== tagId);
		}
	}

	async function handlePreviewPlacement(event?: SubmitEvent) {
		event?.preventDefault();
		const tenantId = routeTenantId;
		const deviceId = routeDeviceId;
		if (!tenantId || !deviceId || !allowPlacement || loadingPlacementPreview) return;
		if (draftSiteId === '') {
			policyError = 'Select a site for this device.';
			return;
		}
		const seq = ++placementPreviewSeq;
		const snapshot: PlacementDraftSnapshot = {
			tenantId,
			deviceId,
			siteId: draftSiteId,
			ring: draftRing,
			tagIds: normalizeTagIds(draftTagIds)
		};
		loadingPlacementPreview = true;
		policyError = null;
		policyNotice = null;
		placementPreviewConflict = null;
		placementCommitError = null;
		try {
			const preview = await consoleStore.api.previewPolicyChange(tenantId, {
				kind: 'place_device',
				device_id: deviceId,
				site_id: snapshot.siteId,
				ring: snapshot.ring,
				tag_ids: [...snapshot.tagIds]
			});
			if (seq !== placementPreviewSeq || routeTenantId !== tenantId || routeDeviceId !== deviceId)
				return;
			placementPreview = preview;
			reviewedPlacement = snapshot;
			placementPreviewRefreshedOut = false;
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== placementPreviewSeq || routeTenantId !== tenantId || routeDeviceId !== deviceId)
				return;
			policyError =
				error instanceof ConsoleApiError ? error.message : 'Could not preview placement change.';
		} finally {
			if (seq === placementPreviewSeq) loadingPlacementPreview = false;
		}
	}

	async function handleCommitPlacement() {
		const tenantId = routeTenantId;
		const deviceId = routeDeviceId;
		const preview = placementPreview;
		const reviewed = reviewedPlacement;
		if (
			!tenantId ||
			!deviceId ||
			!preview ||
			!reviewed ||
			reviewed.tenantId !== tenantId ||
			reviewed.deviceId !== deviceId ||
			committingPlacement ||
			placementPreviewStale ||
			!allowPlacement
		) {
			return;
		}
		committingPlacement = true;
		placementPreviewConflict = null;
		placementCommitError = null;
		policyNotice = null;
		try {
			const res = await consoleStore.api.updateDevicePlacement(tenantId, deviceId, {
				site_id: reviewed.siteId,
				ring: reviewed.ring,
				tag_ids: [...reviewed.tagIds],
				base_tenant_revision: preview.tenant_revision,
				base_global_version: preview.global_policy_version
			});
			if (routeTenantId !== tenantId || routeDeviceId !== deviceId) return;
			dismissPlacementPreview();
			placement = res.placement;
			if (device) {
				device = { ...device, site_id: res.placement.site_id, ring: res.placement.ring };
			}
			policyNotice = res.hash_changed
				? `Device placement saved. Effective policy recompiled (v${res.compiled_version ?? '?'}).`
				: 'Device placement saved. Effective policy was unchanged.';
			await loadDevicePolicyData(tenantId, deviceId);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (routeTenantId !== tenantId || routeDeviceId !== deviceId) return;
			if (error instanceof ConsoleApiError && error.status === 409) {
				placementPreviewConflict = error.message;
			} else {
				placementCommitError =
					error instanceof ConsoleApiError ? error.message : 'Could not save device placement.';
			}
		} finally {
			committingPlacement = false;
		}
	}

	async function pollDeviceStatus(tenantId: string, deviceId: string) {
		const seq = loadSeq;
		try {
			const dev = await consoleStore.api.getDevice(tenantId, deviceId);
			if (seq !== loadSeq || routeTenantId !== tenantId || routeDeviceId !== deviceId) return;
			device = dev;
			lastUpdatedAt = new Date().toLocaleTimeString();
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
		}
	}

	async function handleConfirmRevoke() {
		const tenantId = routeTenantId;
		const deviceId = routeDeviceId;
		if (revoking || !tenantId || !deviceId) return;
		revokeDialog?.close();
		actionError = null;
		actionNotice = null;
		revoking = true;
		try {
			const updated = await consoleStore.api.revokeDevice(tenantId, deviceId);
			if (routeTenantId === tenantId && routeDeviceId === deviceId) {
				device = updated;
			}
			actionNotice =
				'Device revoked. Any active connection was closed and unfinished jobs were ended.';
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			actionError =
				error instanceof ConsoleApiError ? error.message : 'Could not revoke this device.';
		} finally {
			revoking = false;
		}
	}

	async function handleConfirmUninstall() {
		const tenantId = routeTenantId;
		const deviceId = routeDeviceId;
		if (uninstalling || !tenantId || !deviceId) return;
		uninstallDialog?.close();
		actionError = null;
		actionNotice = null;
		uninstalling = true;
		try {
			const response = await consoleStore.api.uninstallDevice(tenantId, deviceId);
			if (routeTenantId === tenantId && routeDeviceId === deviceId && device !== null) {
				device = { ...device, pending_uninstall_request: response.request };
				void pollDeviceStatus(tenantId, deviceId);
			}
			actionNotice = uninstallRequestSummary(response);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (error instanceof ConsoleApiError && error.status === 409) {
				actionError = uninstallConflictMessage(error.code) ?? error.message;
				if (routeTenantId === tenantId && routeDeviceId === deviceId) {
					void pollDeviceStatus(tenantId, deviceId);
				}
			} else {
				actionError =
					error instanceof ConsoleApiError
						? error.message
						: 'Could not request agent uninstallation.';
			}
		} finally {
			uninstalling = false;
		}
	}

	async function handlePrepareSignedUninstall() {
		const tenantId = routeTenantId;
		const deviceId = routeDeviceId;
		if (uninstalling || !tenantId || !deviceId) return;
		const parsedDays = parseStatementDays(removeAgentDays);
		if (!parsedDays.ok) {
			removeAgentDaysError = parsedDays.error;
			return;
		}
		removeAgentDaysError = null;
		uninstallDialog?.close();
		actionError = null;
		actionNotice = null;
		uninstalling = true;
		try {
			removeAgentSigningRequest = await consoleStore.api.prepareRemoveAgent(tenantId, deviceId, {
				expires_in_days: parsedDays.days
			});
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			actionError =
				error instanceof ConsoleApiError
					? (uninstallConflictMessage(error.code) ?? describeProtectionSigningError(error))
					: 'Could not prepare the signed agent removal request.';
		} finally {
			uninstalling = false;
		}
	}

	async function handleApplySignedUninstall(): Promise<() => void> {
		const tenantId = routeTenantId;
		const deviceId = routeDeviceId;
		if (!removeAgentSigningRequest || !tenantId || !deviceId) return () => {};
		const response = await consoleStore.api.applyRemoveAgent(
			tenantId,
			deviceId,
			removeAgentSigningRequest.id
		);
		return () => {
			removeAgentSigningRequest = null;
			if (routeTenantId === tenantId && routeDeviceId === deviceId && device !== null) {
				device = { ...device, pending_uninstall_request: response.request };
				void pollDeviceStatus(tenantId, deviceId);
			}
			actionNotice = uninstallRequestSummary(response);
		};
	}

	function handleDevicePcStatementApplied(response: PolicyStatementResponse) {
		showPcExceptionSigner = false;
		policyError = null;
		policyNotice = `Attached signed per-PC policy exception (${response.exception_count} ${response.exception_count === 1 ? 'item' : 'items'}, key ${response.key_id}). The server will re-push the policy now.`;
		void loadDevicePolicyData(routeTenantId, routeDeviceId);
	}

	async function openHistory(section: InventorySection, after?: string) {
		const tenantId = routeTenantId;
		const deviceId = routeDeviceId;
		if (!tenantId || !deviceId) return;
		const seq = ++historySeq;
		historySection = section;
		if (!after) {
			historyEntries = [];
			historyNextCursor = null;
		}
		loadingHistory = true;
		historyError = null;
		try {
			const pageResult = await consoleStore.api.listDeviceInventoryHistory(
				tenantId,
				deviceId,
				section,
				after
			);
			if (seq !== historySeq || routeTenantId !== tenantId || routeDeviceId !== deviceId) return;
			if (after) {
				const seen = new Set(historyEntries.map((item) => item.id));
				historyEntries = [
					...historyEntries,
					...pageResult.items.filter((item) => !seen.has(item.id))
				];
			} else {
				historyEntries = pageResult.items;
			}
			historyNextCursor = pageResult.next_cursor;
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== historySeq) return;
			historyError =
				error instanceof ConsoleApiError ? error.message : 'Could not load inventory history.';
		} finally {
			if (seq === historySeq) {
				loadingHistory = false;
			}
		}
	}

	function handleTabKeydown(event: KeyboardEvent, index: number) {
		let nextIndex: number | null = null;
		if (event.key === 'ArrowRight') nextIndex = (index + 1) % TABS.length;
		else if (event.key === 'ArrowLeft') nextIndex = (index - 1 + TABS.length) % TABS.length;
		else if (event.key === 'Home') nextIndex = 0;
		else if (event.key === 'End') nextIndex = TABS.length - 1;
		if (nextIndex === null) return;
		event.preventDefault();
		const target = TABS[nextIndex];
		if (!target) return;
		activeTab = target.id;
		const el = document.getElementById(`device-tab-${target.id}`);
		el?.focus();
	}

	function observedText(obs: Observed<string>): string {
		if ((obs.status === 'ok' || obs.status === 'partial') && obs.value !== undefined) {
			return obs.value;
		}
		const label = observationBadge(obs.status).label;
		return obs.detail ? `${label}: ${obs.detail}` : label;
	}
</script>

<svelte:head>
	<title>{device?.hostname ? `${device.hostname} · ` : ''}Device · OwnRMM</title>
</svelte:head>

{#if consoleStore.status === 'signed_in' && session}
	<ConsoleShell current="/devices">
		<div class="breadcrumb">
			<a href={resolve('/devices')}>&larr; Back to devices</a>
		</div>

		{#if errorMessage}
			<div class="notice notice-critical" role="alert">{errorMessage}</div>
		{:else if loading && !device}
			<p class="text-muted" role="status">Loading device details…</p>
		{:else if device}
			{const status = $derived(deviceStatus(device))}
			<section class="panel section-grid" aria-labelledby="device-heading">
				<div class="heading-row">
					<div>
						<div class="title-row">
							<h1 id="device-heading">
								{device.hostname ?? `Unnamed (${shortId(device.id)})`}
							</h1>
							<span class={badgeClass(status.tone)} role="status">{status.label}</span>
						</div>
						<p class="text-muted">
							Device ID <code>{device.id}</code>
							{#if tenantInfo}
								· Tenant <strong>{tenantInfo.name}</strong>
							{/if}
						</p>
					</div>

					<div class="row-actions">
						{#if allowRustDeskConnect}
							<button
								type="button"
								class="button button-primary"
								data-rustdesk-connect-header="true"
								onclick={() => {
									if (!device) return;
									connectTarget = {
										tenantId: routeTenantId,
										deviceId: device.id,
										hostname: device.hostname,
										tenantName: tenantInfo?.name ?? null
									};
								}}
							>
								Connect
							</button>
						{/if}
						{#if allowRunScript}
							<a
								href="{resolve('/scripts')}?deviceId={encodeURIComponent(device.id)}"
								class="button button-primary"
							>
								Run script
							</a>
						{:else if showDisabledRunScript}
							<button type="button" class="button" disabled aria-describedby="agent-removed-notice">
								Run script
							</button>
						{/if}
						{#if allowTerminal}
							<a
								href={resolve('/devices/[tenantId]/[deviceId]/terminal', {
									tenantId: routeTenantId,
									deviceId: routeDeviceId
								})}
								class="button"
							>
								Open terminal
							</a>
						{/if}
						<a href="{resolve('/jobs')}?deviceId={encodeURIComponent(device.id)}" class="button">
							Device jobs
						</a>
						<button
							type="button"
							class="button"
							disabled={loading}
							onclick={() => void loadDeviceAndInventory(routeTenantId, routeDeviceId, false)}
						>
							Refresh
						</button>
						<label class="check">
							<input type="checkbox" bind:checked={liveUpdates} />
							Live status
						</label>
						{#if allowUninstall}
							<button
								type="button"
								class="button button-danger"
								disabled={uninstalling}
								onclick={() => uninstallDialog?.showModal()}
							>
								{uninstalling ? 'Requesting uninstall…' : 'Uninstall agent'}
							</button>
						{/if}
						{#if allowRevoke}
							<button
								type="button"
								class="button button-danger"
								disabled={revoking}
								onclick={() => revokeDialog?.showModal()}
							>
								{revoking ? 'Revoking…' : 'Revoke device'}
							</button>
						{/if}
					</div>
				</div>

				{#if actionError}
					<div class="notice notice-critical" role="alert">{actionError}</div>
				{/if}
				{#if actionNotice}
					<div class="notice notice-ok" role="status">{actionNotice}</div>
				{/if}

				{#if removeAgentSigningRequest}
					{#key removeAgentSigningRequest.id}
						<SignPanel
							tenantId={routeTenantId}
							request={removeAgentSigningRequest}
							subject="remove_agent"
							heading="h3"
							use={handleApplySignedUninstall}
							onclosed={() => {
								removeAgentSigningRequest = null;
							}}
						/>
					{/key}
				{/if}

				{#if terminalLeftMs !== null}
					<div class="notice notice-warn" role="status" data-testid="terminal-tree-left">
						A terminal ended on {formatDateTime(terminalLeftMs)}, and the agent did not see all its
						processes end. Something that was started in it may still run as <code>SYSTEM</code>.
						Restarting the PC ends it. Shutting it down and turning it on again may not.
					</div>
				{/if}

				{#if agentRemoved}
					<div
						id="agent-removed-notice"
						class="notice notice-warn"
						role="status"
						data-agent-removed-banner="true"
					>
						Agent removed on {formatDateTime(device.agent_removed_ms)}.
						{#if device.agent_removal}
							Removed by <strong>{formatUninstallActor(device.agent_removal.actor)}</strong>
							via
							{uninstallSourceLabel(device.agent_removal.source).toLowerCase()} ({uninstallMechanismLabel(
								device.agent_removal.mechanism
							).toLowerCase()}).
						{/if}
						New jobs cannot be queued on this device. Inventory below shows the last state observed before
						removal.
					</div>
				{:else if pendingUninstall}
					<div class="notice notice-warn" role="status" data-pending-uninstall-banner="true">
						<strong>Remote uninstall pending.</strong> Requested by
						<strong>
							{pendingUninstall.requested_by_display_name ??
								`Operator (${shortId(pendingUninstall.requested_by)})`}
						</strong>
						on {formatDateTime(pendingUninstall.requested_at_ms)}.
						{#if pendingUninstall.dispatched_at_ms !== null}
							Dispatched to the agent on {formatDateTime(pendingUninstall.dispatched_at_ms)}.
						{:else}
							Waiting for a compatible agent connection to receive the uninstall command.
						{/if}
						Device status stays {device.connected ? 'Online' : 'Offline'} until removal is confirmed.
					</div>
				{/if}

				{#if !device.connected && device.revoked_ms === null && !agentRemoved}
					<div class="notice notice-info" role="status">
						This device is currently offline. Inventory below shows the last state observed before
						it disconnected (last seen: {formatDateTime(device.last_seen_ms)}).
					</div>
				{/if}

				{#if awaitingFirstInventory}
					<div class="notice notice-info" role="status">
						Awaiting first inventory — this device is enrolled and has not yet reported its initial
						inventory sections.
					</div>
				{/if}

				<dl class="kv-grid">
					<div class="kv-item">
						<dt class="kv-label">Site</dt>
						<dd class="kv-value">{siteName}</dd>
					</div>
					<div class="kv-item">
						<dt class="kv-label">Update ring</dt>
						<dd class="kv-value">{ringLabel(device.ring)}</dd>
					</div>
					<div class="kv-item">
						<dt class="kv-label">Operating system</dt>
						<dd class="kv-value">
							{#if device.os_family}
								{device.os_family}{device.os_version ? ` ${device.os_version}` : ''}{device.arch
									? ` (${device.arch})`
									: ''}
							{:else}
								Not reported yet
							{/if}
						</dd>
					</div>
					<div class="kv-item">
						<dt class="kv-label">Agent version</dt>
						<dd class="kv-value">
							{#if device.agent_version}
								<code>{device.agent_version}</code>
							{:else}
								—
							{/if}
						</dd>
					</div>
					<div class="kv-item">
						<dt class="kv-label">Enrolled</dt>
						<dd class="kv-value">{formatDateTime(device.enrolled_ms)}</dd>
					</div>
					<div class="kv-item">
						<dt class="kv-label">Last seen</dt>
						<dd class="kv-value">
							{formatDateTime(device.last_seen_ms)}{lastUpdatedAt
								? ` (checked ${lastUpdatedAt})`
								: ''}
						</dd>
					</div>
					{#if device.agent_removed_ms !== undefined && device.agent_removed_ms !== null}
						<div class="kv-item">
							<dt class="kv-label">Agent removed</dt>
							<dd class="kv-value">{formatDateTime(device.agent_removed_ms)}</dd>
						</div>
					{/if}
					{#if device.revoked_ms !== null}
						<div class="kv-item">
							<dt class="kv-label">Revoked</dt>
							<dd class="kv-value">{formatDateTime(device.revoked_ms)}</dd>
						</div>
					{/if}
					{#if device.last_protocol_version !== null}
						<div class="kv-item">
							<dt class="kv-label">Protocol</dt>
							<dd class="kv-value"><code>v{device.last_protocol_version}</code></dd>
						</div>
					{/if}
				</dl>

				{#if device.agent_removal}
					{const removal = $derived(device.agent_removal)}
					<div
						class="subpanel"
						aria-labelledby="agent-removal-record-heading"
						data-agent-removal-details="true"
					>
						<div class="heading-row">
							<h2 id="agent-removal-record-heading">Confirmed agent removal</h2>
							<a
								href="{resolve('/alerts')}?scope=tenant&device_id={encodeURIComponent(
									device.id
								)}&kind=agent_removed"
								class="button"
							>
								View removal alert
							</a>
						</div>
						<dl class="kv-grid">
							<div class="kv-item">
								<dt class="kv-label">Removed by</dt>
								<dd class="kv-value">{formatUninstallActor(removal.actor)}</dd>
							</div>
							<div class="kv-item">
								<dt class="kv-label">Actor type</dt>
								<dd class="kv-value">{uninstallActorKindLabel(removal.actor.kind)}</dd>
							</div>
							{#if removal.actor.sid}
								<div class="kv-item">
									<dt class="kv-label">Account SID</dt>
									<dd class="kv-value"><code>{removal.actor.sid}</code></dd>
								</div>
							{/if}
							<div class="kv-item">
								<dt class="kv-label">Source</dt>
								<dd class="kv-value">{uninstallSourceLabel(removal.source)}</dd>
							</div>
							<div class="kv-item">
								<dt class="kv-label">Mechanism</dt>
								<dd class="kv-value">{uninstallMechanismLabel(removal.mechanism)}</dd>
							</div>
							<div class="kv-item">
								<dt class="kv-label">Confirmed at</dt>
								<dd class="kv-value">{formatDateTime(removal.confirmed_at_ms)}</dd>
							</div>
							<div class="kv-item">
								<dt class="kv-label">Reported at</dt>
								<dd class="kv-value">
									{formatDateTime(removal.reported_at_ms)} ({timeSourceLabel(removal.time_source)})
								</dd>
							</div>
							<div class="kv-item">
								<dt class="kv-label">Report ID</dt>
								<dd class="kv-value"><code>{removal.report_id}</code></dd>
							</div>
							{#if removal.uninstall_request_id}
								<div class="kv-item">
									<dt class="kv-label">Uninstall request ID</dt>
									<dd class="kv-value"><code>{removal.uninstall_request_id}</code></dd>
								</div>
							{/if}
						</dl>
					</div>
				{/if}
			</section>

			<DeviceAgentUpdate
				tenantId={routeTenantId}
				deviceId={routeDeviceId}
				isGone={device.revoked_ms !== null || agentRemoved}
				refresh={lastUpdatedAt}
			/>

			<DeviceSignedModePanel
				tenantId={routeTenantId}
				deviceId={routeDeviceId}
				refresh={lastUpdatedAt}
			/>

			<!-- Device remote-access & RustDesk observation summary (plain text) -->
			<section
				class="panel section-grid"
				aria-labelledby="device-remote-access-heading"
				data-device-remote-access="true"
			>
				<div class="heading-row">
					<div>
						<h2 id="device-remote-access-heading">Remote-access observation</h2>
						<p class="field-hint">
							Observed running-process basenames, RustDesk relay trust, and inventory evidence
							sources evaluated against the tenant remote-access policy.
						</p>
					</div>
					<div class="row-actions">
						{#if allowRustDeskConnect}
							<button
								type="button"
								class="button button-primary"
								data-rustdesk-connect-section="true"
								onclick={() => {
									if (!device) return;
									connectTarget = {
										tenantId: routeTenantId,
										deviceId: device.id,
										hostname: device.hostname,
										tenantName: tenantInfo?.name ?? null
									};
								}}
							>
								Connect
							</button>
						{/if}
						<a
							href="{resolve('/alerts')}?scope=tenant&device_id={encodeURIComponent(
								device.id
							)}&kind=unapproved_remote_access"
							class="button"
						>
							View remote-access alerts
						</a>
						{#if allowSeeRemoteAccessPolicy}
							<a href="{resolve('/alerts')}?tab=remote_access" class="button">
								Remote-access policy
							</a>
						{/if}
					</div>
				</div>

				{#if remoteAccess}
					{const procBadge = $derived(observationBadge(remoteAccess.processes_status))}
					{const rdStatus = $derived(rustDeskStatusBadge(remoteAccess.rustdesk_status))}
					{const rdVerdict = $derived(rustDeskVerdictBadge(remoteAccess.rustdesk_relay_verdict))}
					<div class="row-actions" data-device-remote-access-badges="true">
						<span class={badgeClass(procBadge.tone)}>Processes: {procBadge.label}</span>
						{#if remoteAccessStale}
							<span class="badge badge-warn" data-remote-access-freshness="stale">Stale</span>
						{:else}
							<span class="badge badge-ok" data-remote-access-freshness="fresh">Fresh</span>
						{/if}
						<span class={badgeClass(rdStatus.tone)}>RustDesk: {rdStatus.label}</span>
						<span
							class={badgeClass(rdVerdict.tone)}
							data-rustdesk-verdict={remoteAccess.rustdesk_relay_verdict}
						>
							{rdVerdict.label}
						</span>
					</div>

					{#if remoteAccess.rustdesk_status !== 'not_installed' && remoteAccess.rustdesk_relay_verdict !== 'trusted_match' && remoteAccess.rustdesk_relay_verdict !== 'no_tenant_relay_configured'}
						<div
							class={rdVerdict.tone === 'critical'
								? 'notice notice-critical'
								: 'notice notice-warn'}
							role="status"
							data-rustdesk-verdict-notice="true"
						>
							{remoteAccessRelayAttention?.message ?? rdVerdict.summary}
						</div>
					{/if}

					{#if remoteAccessServiceAttention && remoteAccess.rustdesk_service_state !== 'unknown'}
						<div
							class={remoteAccessServiceAttention.tone === 'critical'
								? 'notice notice-critical'
								: remoteAccessServiceAttention.tone === 'warn'
									? 'notice notice-warn'
									: 'notice notice-info'}
							role="status"
							data-rustdesk-service-notice="true"
						>
							{remoteAccessServiceAttention.message}
						</div>
					{/if}

					<dl class="kv-grid">
						<div class="kv-item">
							<dt class="kv-label">Running processes observed</dt>
							<dd class="kv-value numeric">
								{remoteAccess.running_process_count.toLocaleString()} executable
								{remoteAccess.running_process_count === 1 ? 'basename' : 'basenames'}
								({procBadge.label})
							</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Observed at</dt>
							<dd class="kv-value">
								{formatDateTime(remoteAccess.collected_at_ms)} ({timeSourceLabel(
									remoteAccess.time_source
								)})
							</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Received by server</dt>
							<dd class="kv-value">
								{formatDateTime(remoteAccess.received_at_ms)}{remoteAccessStale ? ' (stale)' : ''}
							</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">RustDesk configuration</dt>
							<dd class="kv-value">{rdStatus.label}</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">RustDesk relay trust</dt>
							<dd class="kv-value">{rdVerdict.label}</dd>
						</div>
						{#if remoteAccess.rustdesk_server_host}
							<div class="kv-item">
								<dt class="kv-label">Observed RustDesk server</dt>
								<dd class="kv-value">
									<code>
										{formatRustDeskEndpoint(
											remoteAccess.rustdesk_server_host,
											remoteAccess.rustdesk_server_port
										)}
									</code>
								</dd>
							</div>
						{/if}
						{#if remoteAccess.rustdesk_relay_host}
							<div class="kv-item">
								<dt class="kv-label">Observed explicit relay</dt>
								<dd class="kv-value"><code>{remoteAccess.rustdesk_relay_host}</code></dd>
							</div>
						{/if}
						{#if remoteAccess.rustdesk_public_key}
							<div class="kv-item">
								<dt class="kv-label">Observed public key</dt>
								<dd class="kv-value"><code>{remoteAccess.rustdesk_public_key}</code></dd>
							</div>
						{/if}
						{#if remoteAccess.rustdesk_client_id}
							<div class="kv-item">
								<dt class="kv-label">RustDesk ID</dt>
								<dd class="kv-value"><code>{remoteAccess.rustdesk_client_id}</code></dd>
							</div>
						{:else if rustDeskIdText(remoteAccess)}
							<div class="kv-item" data-testid="rustdesk-id-missing">
								<dt class="kv-label">RustDesk ID</dt>
								<dd class="kv-value">{rustDeskIdText(remoteAccess)}</dd>
							</div>
						{/if}
						{#if remoteAccess.rustdesk_service_state}
							<div class="kv-item" data-testid="rustdesk-service">
								<dt class="kv-label">RustDesk service</dt>
								<dd class="kv-value">
									{rustDeskServiceLabel(remoteAccess.rustdesk_service_state)}
								</dd>
							</div>
						{/if}
						{#if remoteAccess.rustdesk_service_version}
							<div class="kv-item">
								<dt class="kv-label">RustDesk version</dt>
								<dd class="kv-value"><code>{remoteAccess.rustdesk_service_version}</code></dd>
							</div>
						{/if}
						<div class="kv-item">
							<dt class="kv-label">Inventory evidence sources</dt>
							<dd class="kv-value">
								Installed software: {inventory?.software
									? `${observationBadge(inventory.software.data.packages.status).label} (${formatDateTime(inventory.software.received_at_ms)})`
									: 'Not reported yet'} · Windows services: {inventory?.services
									? `${observationBadge(inventory.services.data.services.status).label} (${formatDateTime(inventory.services.received_at_ms)})`
									: 'Not reported yet'}
							</dd>
						</div>
					</dl>
				{:else}
					<p class="text-muted" data-device-remote-access-empty="true">
						No running-process or RustDesk relay observation has been reported by this device yet.
						Installed software ({inventory?.software ? 'reported' : 'not reported'}) and Windows
						services ({inventory?.services ? 'reported' : 'not reported'}) are still evaluated
						automatically when inventory arrives.
					</p>
				{/if}
			</section>

			<!-- Device Duplicati backup summary beside Defender, patching, and remote access (`MT-305.4`, `BK-18`–`BK-28`) -->
			{#if deviceBackupSummary}
				{const bk = $derived(deviceBackupSummary)}
				{const bkMeta = $derived(backupDeviceHealthMeta(bk.status))}
				{const bkRec = $derived(backupRecoveryBadge(bk.recovery_status))}
				<section
					class="panel section-grid"
					aria-labelledby="device-backup-summary-heading"
					data-device-backup-summary="true"
				>
					<div class="heading-row">
						<div>
							<h2 id="device-backup-summary-heading">Backup status (Duplicati)</h2>
							<p class="field-hint">
								Latest evaluated Duplicati backup state alongside Defender policy and Windows Update
								patching.
							</p>
						</div>
						<div class="row-actions">
							<button
								type="button"
								class="button button-primary"
								data-open-device-backups-tab="true"
								onclick={() => {
									activeTab = 'backups';
									document.getElementById('device-tab-backups')?.focus();
								}}
							>
								Backup details
							</button>
							<button
								type="button"
								class="button"
								onclick={() => {
									activeTab = 'policy';
									document.getElementById('device-tab-policy')?.focus();
								}}
							>
								Defender policy
							</button>
							<button
								type="button"
								class="button"
								onclick={() => {
									activeTab = 'updates';
									document.getElementById('device-tab-updates')?.focus();
								}}
							>
								Patching
							</button>
							{#if bk.active_alert_id}
								<a
									href="{resolve('/alerts')}?scope=tenant&tenant_id={encodeURIComponent(
										routeTenantId
									)}&alert_id={encodeURIComponent(bk.active_alert_id)}"
									class="button"
								>
									View backup alert
								</a>
							{:else}
								<a
									href="{resolve('/alerts')}?scope=tenant&device_id={encodeURIComponent(
										device.id
									)}&kind=backup_status"
									class="button"
								>
									Backup alerts
								</a>
							{/if}
						</div>
					</div>

					<div class="row-actions" data-device-backup-summary-badges="true">
						<span class={badgeClass(bkMeta.tone)} data-device-backup-summary-status={bk.status}>
							{bkMeta.label}
						</span>
						<span
							class={badgeClass(bkRec.tone)}
							data-device-backup-summary-recovery={bk.recovery_status}
						>
							{bkRec.label}
						</span>
						{#if bk.report_stale}
							<span class="badge badge-warn">Report stale</span>
						{/if}
						{#if bk.coverage_incomplete}
							<span class="badge badge-warn">Incomplete coverage</span>
						{/if}
						{#if bk.status === 'not_found' && bk.program_present}
							<span class="badge badge-warn">Program present</span>
						{/if}
					</div>

					{#if bk.status === 'not_found' && bk.program_present}
						<div class="notice notice-warn" role="status">{MOVED_DATA_FOLDER_GUIDANCE}</div>
					{/if}

					<dl class="kv-grid">
						<div class="kv-item">
							<dt class="kv-label">Backup sources</dt>
							<dd class="kv-value">{formatBackupPlaces(bk.places)}</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Last Duplicati report</dt>
							<dd class="kv-value numeric">
								{#if bk.report_received_ms !== null}
									{formatDateTime(bk.report_received_ms)}
									{#if bk.report_age_ms !== null}
										({formatBackupAgeMs(bk.report_age_ms)} ago)
									{/if}
								{:else}
									Never received
								{/if}
							</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Last completed backup</dt>
							<dd class="kv-value numeric">
								{#if bk.estimated_last_completed_ms !== null}
									{formatDateTime(bk.estimated_last_completed_ms)}
									{#if bk.last_completed_age_ms !== null}
										({formatBackupAgeMs(bk.last_completed_age_ms)} ago)
									{/if}
								{:else}
									Never
								{/if}
							</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Jobs observed</dt>
							<dd class="kv-value numeric">
								{bk.job_count}
								{bk.job_count === 1 ? 'job' : 'jobs'} ({bk.healthy_job_count} healthy{#if bk.failing_job_count > 0},
									{bk.failing_job_count} failed{/if}{#if bk.overdue_job_count > 0},
									{bk.overdue_job_count} overdue{/if}{#if bk.warning_job_count > 0},
									{bk.warning_job_count} warning/other{/if})
							</dd>
						</div>
					</dl>
				</section>
			{/if}

			<section class="section-grid" aria-label="Device inventory">
				<div class="tabs" role="tablist" aria-label="Inventory sections">
					{#each TABS as tab, index (tab.id)}
						<button
							id="device-tab-{tab.id}"
							type="button"
							class="tab"
							role="tab"
							aria-selected={activeTab === tab.id}
							aria-controls="device-tabpanel-{tab.id}"
							tabindex={activeTab === tab.id ? 0 : -1}
							onclick={() => {
								activeTab = tab.id;
							}}
							onkeydown={(event) => handleTabKeydown(event, index)}
						>
							{tab.label}
						</button>
					{/each}
				</div>

				{#if activeTab === 'services'}
					{const snap = $derived(inventory?.services ?? null)}
					<div
						id="device-tabpanel-services"
						role="tabpanel"
						aria-labelledby="device-tab-services"
						class="panel section-grid"
					>
						<div class="heading-row">
							<div>
								<h2>Services</h2>
								{#if snap}
									<p class="field-hint">
										{#if !device.connected}
											Last observed while offline ·
										{/if}
										Collected {formatDateTime(snap.collected_at_ms)} ({timeSourceLabel(
											snap.time_source
										)}) · Received {formatDateTime(snap.received_at_ms)} · Gen {snap.generation}
									</p>
								{/if}
							</div>
							{#if snap}
								<button type="button" class="button" onclick={() => void openHistory('services')}>
									View history
								</button>
							{/if}
						</div>

						{#if !snap}
							<p class="text-muted">Awaiting first inventory for services.</p>
						{:else}
							{#if snap.data.services.status !== 'ok'}
								{const badge = $derived(observationBadge(snap.data.services.status))}
								<div class="notice notice-warn" role="status">
									<span class={badgeClass(badge.tone)}>{badge.label}</span>
									{#if snap.data.services.detail}
										<span>{snap.data.services.detail}</span>
									{/if}
								</div>
							{/if}

							{#if snap.data.services.value}
								<div class="field filter-input">
									<label for="device-service-filter">Filter services</label>
									<input
										id="device-service-filter"
										type="text"
										autocomplete="off"
										placeholder="Filter by service name, display name or state"
										bind:value={serviceFilter}
									/>
								</div>

								<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
								<div class="table-scroll" role="region" aria-label="Observed services" tabindex="0">
									<table class="data-table">
										<thead>
											<tr>
												<th scope="col">Service</th>
												<th scope="col">Display name</th>
												<th scope="col">State</th>
												<th scope="col">Start type</th>
												<th scope="col">Account</th>
												<th scope="col">Executable</th>
											</tr>
										</thead>
										<tbody>
											{#each filteredServices as svc (svc.name)}
												{const st = $derived(serviceStateBadge(svc.state))}
												<tr>
													<th scope="row"><code>{svc.name}</code></th>
													<td>{svc.display_name || '—'}</td>
													<td><span class={badgeClass(st.tone)}>{st.label}</span></td>
													<td>{serviceStartTypeLabel(svc.start_type)}</td>
													<td>{svc.account ?? '—'}</td>
													<td>
														{#if svc.executable_path}
															<code>{svc.executable_path}</code>
														{:else}
															<span class="text-muted">—</span>
														{/if}
													</td>
												</tr>
											{:else}
												<tr>
													<td colspan="6" class="text-muted">No services match this filter.</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
							{/if}
						{/if}
					</div>
				{:else if activeTab === 'software'}
					{const snap = $derived(inventory?.software ?? null)}
					<div
						id="device-tabpanel-software"
						role="tabpanel"
						aria-labelledby="device-tab-software"
						class="panel section-grid"
					>
						<div class="heading-row">
							<div>
								<h2>Installed software</h2>
								{#if snap}
									<p class="field-hint">
										Collected {formatDateTime(snap.collected_at_ms)} ({timeSourceLabel(
											snap.time_source
										)}) · Received {formatDateTime(snap.received_at_ms)} · Gen {snap.generation}
									</p>
								{/if}
							</div>
							{#if snap}
								<button type="button" class="button" onclick={() => void openHistory('software')}>
									View history
								</button>
							{/if}
						</div>

						{#if !snap}
							<p class="text-muted">Awaiting first inventory for installed software.</p>
						{:else}
							{const unloadedBadge = $derived(observationBadge(snap.data.unloaded_profiles.status))}
							<p class="field-hint">
								Unloaded user profiles:
								<span class={badgeClass(unloadedBadge.tone)}>{unloadedBadge.label}</span>
								({snap.data.unloaded_profiles.scanned_count} scanned,
								{snap.data.unloaded_profiles.failed_count} failed{snap.data.unloaded_profiles.detail
									? ` · ${snap.data.unloaded_profiles.detail}`
									: ''})
							</p>

							{#if snap.data.packages.status !== 'ok'}
								{const badge = $derived(observationBadge(snap.data.packages.status))}
								<div class="notice notice-warn" role="status">
									<span class={badgeClass(badge.tone)}>{badge.label}</span>
									{#if snap.data.packages.detail}
										<span>{snap.data.packages.detail}</span>
									{/if}
								</div>
							{/if}

							{#if snap.data.packages.value}
								<div class="field filter-input">
									<label for="device-software-filter">Filter packages</label>
									<input
										id="device-software-filter"
										type="text"
										autocomplete="off"
										placeholder="Filter by product name, version or publisher"
										bind:value={softwareFilter}
									/>
								</div>

								<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
								<div
									class="table-scroll"
									role="region"
									aria-label="Installed software packages"
									tabindex="0"
								>
									<table class="data-table">
										<thead>
											<tr>
												<th scope="col">Name</th>
												<th scope="col">Version</th>
												<th scope="col">Publisher</th>
												<th scope="col">Scope</th>
												<th scope="col">Source</th>
												<th scope="col" class="numeric">Installed</th>
											</tr>
										</thead>
										<tbody>
											{#each filteredPackages as pkg, idx (`${pkg.name}|${pkg.version}|${pkg.scope}|${pkg.account_sid ?? ''}|${idx}`)}
												<tr>
													<th scope="row">{pkg.name}</th>
													<td><code>{pkg.version || '—'}</code></td>
													<td>{pkg.publisher ?? '—'}</td>
													<td>
														{pkg.scope} ({pkg.arch}){pkg.account_name
															? ` · ${pkg.account_name}`
															: ''}
													</td>
													<td><code>{pkg.source}</code></td>
													<td class="numeric">{formatUtcDate(pkg.install_date_ms)}</td>
												</tr>
											{:else}
												<tr>
													<td colspan="6" class="text-muted">No packages match this filter.</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
							{/if}
						{/if}
					</div>
				{:else if activeTab === 'hardware'}
					{const snap = $derived(inventory?.hardware ?? null)}
					<div
						id="device-tabpanel-hardware"
						role="tabpanel"
						aria-labelledby="device-tab-hardware"
						class="panel section-grid"
					>
						<div class="heading-row">
							<div>
								<h2>Hardware</h2>
								{#if snap}
									<p class="field-hint">
										Collected {formatDateTime(snap.collected_at_ms)} ({timeSourceLabel(
											snap.time_source
										)}) · Received {formatDateTime(snap.received_at_ms)} · Gen {snap.generation}
									</p>
								{/if}
							</div>
							{#if snap}
								<button type="button" class="button" onclick={() => void openHistory('hardware')}>
									View history
								</button>
							{/if}
						</div>

						{#if !snap}
							<p class="text-muted">Awaiting first inventory for hardware.</p>
						{:else}
							<dl class="kv-grid">
								<div class="kv-item">
									<dt class="kv-label">Manufacturer</dt>
									<dd class="kv-value">{observedText(snap.data.manufacturer)}</dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">Model</dt>
									<dd class="kv-value">{observedText(snap.data.model)}</dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">Serial number</dt>
									<dd class="kv-value"><code>{observedText(snap.data.serial_number)}</code></dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">BIOS / UEFI</dt>
									<dd class="kv-value">
										{#if snap.data.bios.value}
											{snap.data.bios.value.vendor}
											<code>{snap.data.bios.value.version}</code>
											{#if snap.data.bios.value.release_date_ms}
												({formatUtcDate(snap.data.bios.value.release_date_ms)})
											{/if}
										{:else}
											{observationBadge(snap.data.bios.status).label}
										{/if}
									</dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">CPU</dt>
									<dd class="kv-value">
										{#if snap.data.cpu.value}
											{snap.data.cpu.value.name} ({snap.data.cpu.value.physical_cores}C /
											{snap.data.cpu.value.logical_cores}T, {snap.data.cpu.value.arch})
										{:else}
											{observationBadge(snap.data.cpu.status).label}
										{/if}
									</dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">Memory</dt>
									<dd class="kv-value">
										{#if snap.data.memory.value}
											{formatKib(snap.data.memory.value.total_kib)}
											{#if snap.data.memory.value.slots_total !== undefined}
												({snap.data.memory.value.slots_used ?? '?'} /
												{snap.data.memory.value.slots_total} DIMMs)
											{/if}
										{:else}
											{observationBadge(snap.data.memory.status).label}
										{/if}
									</dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">TPM</dt>
									<dd class="kv-value">
										{#if snap.data.tpm.value}
											{snap.data.tpm.value.present
												? `Present (${snap.data.tpm.value.spec_version ?? 'unknown version'}, enabled: ${snap.data.tpm.value.enabled})`
												: 'Not present'}
										{:else}
											{observationBadge(snap.data.tpm.status).label}
										{/if}
									</dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">Firmware &amp; Secure Boot</dt>
									<dd class="kv-value">
										{#if snap.data.firmware.value}
											{firmwareLabel(snap.data.firmware.value.kind)} · Capable:
											{snap.data.firmware.value.secure_boot_capable} · Enabled:
											{snap.data.firmware.value.secure_boot_enabled}
										{:else}
											{observationBadge(snap.data.firmware.status).label}
										{/if}
									</dd>
								</div>
							</dl>

							<h3>Physical disks</h3>
							{#if snap.data.disks.value && snap.data.disks.value.length > 0}
								<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
								<div class="table-scroll" role="region" aria-label="Physical disks" tabindex="0">
									<table class="data-table">
										<thead>
											<tr>
												<th scope="col">Model</th>
												<th scope="col">Interface</th>
												<th scope="col">Media</th>
												<th scope="col" class="numeric">Size</th>
												<th scope="col">SMART</th>
												<th scope="col">Serial</th>
											</tr>
										</thead>
										<tbody>
											{#each snap.data.disks.value as disk (disk.device_id)}
												{const sm = $derived(smartBadge(disk.smart_status))}
												<tr>
													<th scope="row">{disk.model}</th>
													<td>{disk.interface_type}</td>
													<td>{disk.media_type}</td>
													<td class="numeric">{formatKib(disk.size_kib)}</td>
													<td>
														<span class={badgeClass(sm.tone)}>{sm.label}</span>
														{#if disk.smart_detail}
															<span class="field-hint"> {disk.smart_detail}</span>
														{/if}
													</td>
													<td><code>{disk.serial_number ?? '—'}</code></td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
							{:else}
								<p class="text-muted">
									{observationBadge(snap.data.disks.status).label}
									{snap.data.disks.detail ? ` — ${snap.data.disks.detail}` : ''}
								</p>
							{/if}

							<h3>Volumes &amp; BitLocker</h3>
							{#if snap.data.volumes.value && snap.data.volumes.value.length > 0}
								<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
								<div class="table-scroll" role="region" aria-label="Logical volumes" tabindex="0">
									<table class="data-table">
										<thead>
											<tr>
												<th scope="col">Mount</th>
												<th scope="col">Filesystem</th>
												<th scope="col" class="numeric">Capacity</th>
												<th scope="col">BitLocker</th>
											</tr>
										</thead>
										<tbody>
											{#each snap.data.volumes.value as vol (vol.mount)}
												<tr>
													<th scope="row"><code>{vol.mount}</code></th>
													<td>{vol.filesystem ?? '—'}</td>
													<td class="numeric">{formatKib(vol.total_kib)}</td>
													<td>
														{#if vol.bitlocker.value}
															{bitLockerSummary(
																vol.bitlocker.value.conversion_status,
																vol.bitlocker.value.protection_status,
																vol.bitlocker.value.lock_status
															)}
														{:else}
															{const blObs = $derived(observationBadge(vol.bitlocker.status))}
															<span class={badgeClass(blObs.tone)}>{blObs.label}</span>
															{#if vol.bitlocker.detail}
																<span class="field-hint"> {vol.bitlocker.detail}</span>
															{/if}
														{/if}
													</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
							{:else}
								<p class="text-muted">
									{observationBadge(snap.data.volumes.status).label}
									{snap.data.volumes.detail ? ` — ${snap.data.volumes.detail}` : ''}
								</p>
							{/if}
						{/if}
					</div>
				{:else if activeTab === 'os'}
					{const osSnap = $derived(inventory?.os ?? null)}
					{const rdSnap = $derived(inventory?.readiness ?? null)}
					<div
						id="device-tabpanel-os"
						role="tabpanel"
						aria-labelledby="device-tab-os"
						class="panel section-grid"
					>
						<div class="heading-row">
							<div>
								<h2>Operating system</h2>
								{#if osSnap}
									<p class="field-hint">
										Collected {formatDateTime(osSnap.collected_at_ms)} ({timeSourceLabel(
											osSnap.time_source
										)}) · Received {formatDateTime(osSnap.received_at_ms)} · Gen {osSnap.generation}
									</p>
								{/if}
							</div>
							{#if osSnap}
								<button type="button" class="button" onclick={() => void openHistory('os')}>
									OS history
								</button>
							{/if}
						</div>

						{#if !osSnap}
							<p class="text-muted">Awaiting first inventory for operating system details.</p>
						{:else}
							<dl class="kv-grid">
								<div class="kv-item">
									<dt class="kv-label">OS</dt>
									<dd class="kv-value">
										{osSnap.data.os.name}
										{osSnap.data.os.edition}
										{#if osSnap.data.os.display_version}
											({osSnap.data.os.display_version})
										{/if}
									</dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">Build</dt>
									<dd class="kv-value">
										<code>
											{osSnap.data.os.build}{osSnap.data.os.ubr !== undefined
												? `.${osSnap.data.os.ubr}`
												: ''}
										</code>
									</dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">Activation</dt>
									<dd class="kv-value">
										{#if osSnap.data.activation.value}
											{activationLabel(osSnap.data.activation.value.status)} ({osSnap.data
												.activation.value.license_channel})
										{:else}
											{observationBadge(osSnap.data.activation.status).label}
										{/if}
									</dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">Directory join</dt>
									<dd class="kv-value">
										{#if osSnap.data.join.value}
											{joinKindLabel(osSnap.data.join.value.kind)}
											{#if osSnap.data.join.value.domain_name}
												· <code>{osSnap.data.join.value.domain_name}</code>
											{:else if osSnap.data.join.value.workgroup_name}
												· <code>{osSnap.data.join.value.workgroup_name}</code>
											{/if}
										{:else}
											{observationBadge(osSnap.data.join.status).label}
										{/if}
									</dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">Last boot</dt>
									<dd class="kv-value">
										{#if osSnap.data.boot_time_ms.value !== undefined}
											{formatDateTime(osSnap.data.boot_time_ms.value)}
										{:else}
											{observationBadge(osSnap.data.boot_time_ms.status).label}
										{/if}
									</dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">Pending reboot</dt>
									<dd class="kv-value">
										{#if osSnap.data.pending_reboot.value}
											<span
												class={badgeClass(
													osSnap.data.pending_reboot.value.required ? 'warn' : 'ok'
												)}
											>
												{osSnap.data.pending_reboot.value.required ? 'Reboot pending' : 'None'}
											</span>
											{#if osSnap.data.pending_reboot.value.reasons.length > 0}
												<span class="field-hint">
													({osSnap.data.pending_reboot.value.reasons.join(', ')})
												</span>
											{/if}
										{:else}
											{observationBadge(osSnap.data.pending_reboot.status).label}
										{/if}
									</dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">Timezone</dt>
									<dd class="kv-value">
										{osSnap.data.timezone.iana ?? 'Unknown'} (UTC{osSnap.data.timezone
											.utc_offset_s >= 0
											? '+'
											: ''}{Math.trunc(osSnap.data.timezone.utc_offset_s / 3600)})
									</dd>
								</div>
							</dl>
						{/if}

						<div class="subpanel">
							<div class="heading-row">
								<h3>Windows 11, ESU &amp; 2023 Secure Boot readiness</h3>
								{#if rdSnap}
									<button
										type="button"
										class="button"
										onclick={() => void openHistory('readiness')}
									>
										Readiness history
									</button>
								{/if}
							</div>

							{#if !rdSnap}
								<p class="text-muted">Awaiting first inventory for readiness checks.</p>
							{:else}
								{const w11Badge = $derived(triStateBadge(rdSnap.data.windows_11.eligible))}
								{const esuBadge = $derived(esuStatusBadge(rdSnap.data.esu.status))}
								{const fwCap = $derived(
									triStateBadge(rdSnap.data.secure_boot_2023.firmware_capable)
								)}
								{const certsPresent = $derived(
									triStateBadge(rdSnap.data.secure_boot_2023.certificates_present)
								)}
								<dl class="kv-grid">
									<div class="kv-item">
										<dt class="kv-label">Windows 11 hardware eligibility</dt>
										<dd class="kv-value">
											<span class={badgeClass(w11Badge.tone)}>{w11Badge.label}</span>
											{#if rdSnap.data.windows_11.detail}
												<span class="field-hint"> {rdSnap.data.windows_11.detail}</span>
											{/if}
										</dd>
									</div>
									<div class="kv-item">
										<dt class="kv-label">Windows 10 ESU licence</dt>
										<dd class="kv-value">
											<span class={badgeClass(esuBadge.tone)}>{esuBadge.label}</span>
											{#if rdSnap.data.esu.licensed_year !== undefined}
												<span> Year {rdSnap.data.esu.licensed_year}</span>
											{/if}
										</dd>
									</div>
									<div class="kv-item">
										<dt class="kv-label">2023 Secure Boot firmware capability</dt>
										<dd class="kv-value">
											<span class={badgeClass(fwCap.tone)}>{fwCap.label}</span>
										</dd>
									</div>
									<div class="kv-item">
										<dt class="kv-label">2023 Secure Boot CA certificates present</dt>
										<dd class="kv-value">
											<span class={badgeClass(certsPresent.tone)}>{certsPresent.label}</span>
											<span class="field-hint">
												({secureBootServicingLabel(rdSnap.data.secure_boot_2023.servicing_status)})
											</span>
										</dd>
									</div>
								</dl>

								{#if rdSnap.data.windows_11.applicable}
									{const checks = $derived(rdSnap.data.windows_11.checks)}
									<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
									<div
										class="table-scroll"
										role="region"
										aria-label="Windows 11 hardware checks"
										tabindex="0"
									>
										<table class="data-table">
											<thead>
												<tr>
													<th scope="col">Check</th>
													<th scope="col">Result</th>
													<th scope="col">Observed</th>
													<th scope="col">Detail</th>
												</tr>
											</thead>
											<tbody>
												{#each [['TPM 2.0', checks.tpm_2_0], ['UEFI Secure Boot', checks.uefi_secure_boot], ['Supported CPU', checks.cpu_supported], ['Memory (>= 4 GiB)', checks.memory_4gib], ['Storage (>= 64 GB)', checks.storage_64gb]] as const as [label, check] (label)}
													{const cb = $derived(readinessCheckBadge(check.status))}
													<tr>
														<th scope="row">{label}</th>
														<td><span class={badgeClass(cb.tone)}>{cb.label}</span></td>
														<td>{check.observed ?? '—'}</td>
														<td>{check.detail ?? '—'}</td>
													</tr>
												{/each}
											</tbody>
										</table>
									</div>
								{/if}
							{/if}
						</div>
					</div>
				{:else if activeTab === 'network'}
					{const snap = $derived(inventory?.network ?? null)}
					<div
						id="device-tabpanel-network"
						role="tabpanel"
						aria-labelledby="device-tab-network"
						class="panel section-grid"
					>
						<div class="heading-row">
							<div>
								<h2>Network adapters</h2>
								{#if snap}
									<p class="field-hint">
										Collected {formatDateTime(snap.collected_at_ms)} ({timeSourceLabel(
											snap.time_source
										)}) · Received {formatDateTime(snap.received_at_ms)} · Gen {snap.generation}
									</p>
								{/if}
							</div>
							{#if snap}
								<button type="button" class="button" onclick={() => void openHistory('network')}>
									View history
								</button>
							{/if}
						</div>

						{#if !snap}
							<p class="text-muted">Awaiting first inventory for network adapters.</p>
						{:else if snap.data.adapters.value && snap.data.adapters.value.length > 0}
							<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
							<div class="table-scroll" role="region" aria-label="Network adapters" tabindex="0">
								<table class="data-table">
									<thead>
										<tr>
											<th scope="col">Interface</th>
											<th scope="col">Kind</th>
											<th scope="col">Status</th>
											<th scope="col">MAC</th>
											<th scope="col">IPv4</th>
											<th scope="col">IPv6</th>
											<th scope="col">DNS</th>
										</tr>
									</thead>
									<tbody>
										{#each snap.data.adapters.value as adapter (adapter.name)}
											{const st = $derived(adapterStatusBadge(adapter.status))}
											<tr>
												<th scope="row">{adapter.name}</th>
												<td>{adapterKindLabel(adapter.kind)}</td>
												<td><span class={badgeClass(st.tone)}>{st.label}</span></td>
												<td><code>{adapter.mac_address ?? '—'}</code></td>
												<td><code>{adapter.ipv4_addresses.join(', ') || '—'}</code></td>
												<td><code>{adapter.ipv6_addresses.join(', ') || '—'}</code></td>
												<td><code>{adapter.dns_servers.join(', ') || '—'}</code></td>
											</tr>
										{/each}
									</tbody>
								</table>
							</div>
						{:else}
							<p class="text-muted">
								{observationBadge(snap.data.adapters.status).label}
								{snap.data.adapters.detail ? ` — ${snap.data.adapters.detail}` : ''}
							</p>
						{/if}
					</div>
				{:else if activeTab === 'accounts'}
					{const snap = $derived(inventory?.accounts ?? null)}
					<div
						id="device-tabpanel-accounts"
						role="tabpanel"
						aria-labelledby="device-tab-accounts"
						class="panel section-grid"
					>
						<div class="heading-row">
							<div>
								<h2>Accounts &amp; sessions</h2>
								{#if snap}
									<p class="field-hint">
										Collected {formatDateTime(snap.collected_at_ms)} ({timeSourceLabel(
											snap.time_source
										)}) · Received {formatDateTime(snap.received_at_ms)} · Gen {snap.generation}
									</p>
								{/if}
							</div>
							{#if snap}
								<button type="button" class="button" onclick={() => void openHistory('accounts')}>
									View history
								</button>
							{/if}
						</div>

						{#if !snap}
							<p class="text-muted">Awaiting first inventory for accounts.</p>
						{:else}
							<h3>Local administrators</h3>
							{#if snap.data.local_administrators.value && snap.data.local_administrators.value.length > 0}
								<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
								<div
									class="table-scroll"
									role="region"
									aria-label="Local administrators"
									tabindex="0"
								>
									<table class="data-table">
										<thead>
											<tr>
												<th scope="col">Account</th>
												<th scope="col">Type</th>
												<th scope="col">Authority</th>
												<th scope="col">Enabled</th>
												<th scope="col">SID</th>
											</tr>
										</thead>
										<tbody>
											{#each snap.data.local_administrators.value as admin (`${admin.name}|${admin.sid ?? ''}`)}
												<tr>
													<th scope="row">{admin.name}</th>
													<td>{admin.principal_type}</td>
													<td>{admin.source}</td>
													<td>
														{admin.enabled === undefined ? '—' : admin.enabled ? 'Yes' : 'No'}
													</td>
													<td><code>{admin.sid ?? '—'}</code></td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
							{:else}
								<p class="text-muted">
									{observationBadge(snap.data.local_administrators.status).label}
								</p>
							{/if}

							<h3>Signed-in users</h3>
							{#if snap.data.signed_in_users.value && snap.data.signed_in_users.value.length > 0}
								<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
								<div class="table-scroll" role="region" aria-label="Signed-in users" tabindex="0">
									<table class="data-table">
										<thead>
											<tr>
												<th scope="col">User</th>
												<th scope="col">Session</th>
												<th scope="col">State</th>
												<th scope="col" class="numeric">Logon time</th>
											</tr>
										</thead>
										<tbody>
											{#each snap.data.signed_in_users.value as user (`${user.domain ?? ''}|${user.username}|${user.session_kind}`)}
												<tr>
													<th scope="row">
														{user.domain ? `${user.domain}\\${user.username}` : user.username}
													</th>
													<td>{user.session_kind}</td>
													<td>{user.session_state}</td>
													<td class="numeric">{formatDateTime(user.logon_time_ms)}</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
							{:else}
								<p class="text-muted">No active interactive sessions reported.</p>
							{/if}

							<h3>Last signed-in user</h3>
							<p>
								{#if snap.data.last_signed_in_user.value?.user}
									{const last = $derived(snap.data.last_signed_in_user.value.user)}
									<strong>
										{last.domain ? `${last.domain}\\${last.username}` : last.username}
									</strong>
									{#if last.last_logon_ms !== undefined}
										· {formatDateTime(last.last_logon_ms)}
									{/if}
								{:else if snap.data.last_signed_in_user.status === 'ok'}
									<span class="text-muted">No logon record present.</span>
								{:else}
									<span class="text-muted">
										{observationBadge(snap.data.last_signed_in_user.status).label}
									</span>
								{/if}
							</p>
						{/if}
					</div>
				{:else if activeTab === 'capabilities'}
					<div
						id="device-tabpanel-capabilities"
						role="tabpanel"
						aria-labelledby="device-tab-capabilities"
						class="panel section-grid"
					>
						<h2>Capabilities</h2>
						{#if capabilityEntries.length === 0}
							<p class="text-muted">No capabilities reported yet.</p>
						{:else}
							<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
							<div class="table-scroll" role="region" aria-label="Device capabilities" tabindex="0">
								<table class="data-table">
									<thead>
										<tr>
											<th scope="col">Capability</th>
											<th scope="col">Available</th>
											<th scope="col">Value</th>
											<th scope="col">Detail</th>
										</tr>
									</thead>
									<tbody>
										{#each capabilityEntries as [capName, cap] (capName)}
											<tr>
												<th scope="row"><code>{capName}</code></th>
												<td>
													<span class={badgeClass(cap.available ? 'ok' : 'neutral')}>
														{cap.available ? 'Available' : 'Not applicable'}
													</span>
												</td>
												<td>{cap.value ?? '—'}</td>
												<td>{cap.detail ?? '—'}</td>
											</tr>
										{/each}
									</tbody>
								</table>
							</div>
						{/if}
					</div>
				{:else if activeTab === 'policy'}
					<div
						id="device-tabpanel-policy"
						role="tabpanel"
						aria-labelledby="device-tab-policy"
						class="panel section-grid"
					>
						<div class="heading-row">
							<div>
								<h2>Defender policy &amp; placement</h2>
								<p class="field-hint">
									Every Defender setting compiled for this device, with the cascade level, policy
									version, active locks, and any narrower values refused by a lock (MT-58).
								</p>
							</div>
							<div class="row-actions">
								<a href={resolve('/compliance')} class="button">Compliance matrix</a>
								<a href={resolve('/policies')} class="button">Manage policies</a>
								<button
									type="button"
									class="button"
									disabled={loadingPolicy}
									onclick={() => void loadDevicePolicyData(routeTenantId, routeDeviceId)}
								>
									Refresh policy
								</button>
							</div>
						</div>

						{#if policyError}
							<div class="notice notice-critical" role="alert">{policyError}</div>
						{/if}
						{#if policyNotice}
							<div class="notice notice-ok" role="status">{policyNotice}</div>
						{/if}

						{#if loadingPolicy && !effectivePolicy}
							<p class="text-muted" role="status">Loading effective Defender policy…</p>
						{:else if effectivePolicy}
							{#if effectivePolicy.compile_error}
								<div class="notice notice-critical" role="alert">
									<strong>Policy compilation error:</strong>
									{compileErrorLabel(effectivePolicy.compile_error)}
								</div>
							{/if}

							{#if effectivePolicy.policy_refused_reason}
								<div class="notice notice-critical" role="alert">
									<strong>Agent refused policy:</strong>
									{policyRefusalLabel(effectivePolicy.policy_refused_reason)}
									{#if effectivePolicy.policy_refused_sha256}
										(<code>{shortId(effectivePolicy.policy_refused_sha256)}</code>)
									{/if}
									{#if effectivePolicy.policy_refused_reason === 'below_floor'}
										{#if effectivePolicy.policy_refused_check}
											<span>
												— check <code>{effectivePolicy.policy_refused_check}</code>
												{#if effectivePolicy.policy_refused_detail}
													(<code>{effectivePolicy.policy_refused_detail}</code>)
												{/if}
											</span>
										{/if}
										{#if effectivePolicy.policy_refused_settings && effectivePolicy.policy_refused_settings.length > 0}
											<span>
												— weakened settings ({effectivePolicy.policy_refused_count ??
													effectivePolicy.policy_refused_settings.length}):
												{effectivePolicy.policy_refused_settings.join(', ')}
											</span>
										{/if}
										{#if canSignDevicePolicy && effectivePolicy.compiled_sha256 && !showPcExceptionSigner}
											<div class="row-actions">
												<button
													type="button"
													class="button button-primary"
													data-testid="device-sign-pc-exception-btn"
													onclick={() => {
														showPcExceptionSigner = true;
													}}
												>
													Sign per-PC exception
												</button>
											</div>
										{/if}
									{/if}
								</div>
							{/if}

							{#if showPcExceptionSigner && effectivePolicy.compiled_sha256}
								<PcExceptionSigner
									tenantId={routeTenantId}
									deviceId={routeDeviceId}
									hostname={device.hostname}
									policySha256={effectivePolicy.compiled_sha256}
									settingNames={effectivePolicy.policy_refused_settings ?? []}
									effectiveDocument={effectivePolicy.effective_document}
									onapplied={handleDevicePcStatementApplied}
									onclose={() => {
										showPcExceptionSigner = false;
									}}
								/>
							{/if}

							<dl class="kv-grid">
								<div class="kv-item">
									<dt class="kv-label">Sync status</dt>
									<dd class="kv-value">
										{#if policySyncBadge}
											<span class={badgeClass(policySyncBadge.tone)}>
												{policySyncBadge.label}
											</span>
										{:else}
											—
										{/if}
									</dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">Compiled version</dt>
									<dd class="kv-value">
										<code>
											{effectivePolicy.compiled_version !== null
												? `v${effectivePolicy.compiled_version}`
												: 'Not persisted'}
										</code>
									</dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">Effective SHA-256</dt>
									<dd class="kv-value" data-testid="device-effective-sha256">
										<code>{effectivePolicy.effective_sha256 ?? '—'}</code>
									</dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">Agent reported SHA-256</dt>
									<dd class="kv-value">
										<code>{effectivePolicy.reported_policy_sha256 ?? 'None reported'}</code>
									</dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">Snapshot revisions</dt>
									<dd class="kv-value">
										<code>
											tenant r{effectivePolicy.tenant_revision} · global v{effectivePolicy.global_policy_version}
											· built-in v{effectivePolicy.builtin_policy_version}
										</code>
									</dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">Last compiled</dt>
									<dd class="kv-value">{formatDateTime(effectivePolicy.compiled_ms)}</dd>
								</div>
							</dl>

							{#if deviceCompliance}
								{const compMeta = $derived(complianceStatusMeta(deviceCompliance.status))}
								<div class="subpanel section-grid" data-testid="device-defender-compliance">
									<h3>Defender compliance report</h3>
									<dl class="kv-grid">
										<div class="kv-item">
											<dt class="kv-label">Compliance status</dt>
											<dd class="kv-value">
												<span class={badgeClass(compMeta.tone)}>{compMeta.label}</span>
												{#if deviceCompliance.stale_reason}
													<span class="field-hint">
														{staleReasonLabel(deviceCompliance.stale_reason)}
													</span>
												{:else if deviceCompliance.unknown_reason}
													<span class="field-hint">
														{unknownReasonLabel(deviceCompliance.unknown_reason)}
													</span>
												{/if}
											</dd>
										</div>
										<div class="kv-item">
											<dt class="kv-label">Last Defender observation</dt>
											<dd class="kv-value numeric">
												{#if deviceCompliance.last_observation_received_ms !== null}
													{formatDateTime(deviceCompliance.last_observation_received_ms)}
													({formatElapsedFrom(
														deviceCompliance.last_observation_received_ms,
														deviceCompliance.evaluated_at_ms
													)})
													{#if deviceCompliance.last_observation_time_source}
														· {timeSourceLabel(deviceCompliance.last_observation_time_source)}
													{/if}
												{:else}
													Never reported
												{/if}
											</dd>
										</div>
										<div class="kv-item">
											<dt class="kv-label">Staleness threshold (Q-50)</dt>
											<dd class="kv-value numeric">
												{formatStaleThresholdMinutes(deviceCompliance.stale_after_ms)} ({deviceCompliance.drift_interval_minutes}
												min interval)
											</dd>
										</div>
										<div class="kv-item">
											<dt class="kv-label">Authorities (DF-39)</dt>
											<dd class="kv-value">
												{#if deviceCompliance.owners.length > 0}
													{deviceCompliance.owners.map((o) => policyOwnerLabel(o)).join(', ')}
												{:else}
													—
												{/if}
											</dd>
										</div>
									</dl>

									{#if deviceCompliance.settings.length > 0}
										<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
										<div
											class="table-scroll"
											role="region"
											aria-label="Reported Defender setting compliance"
											tabindex="0"
										>
											<table class="data-table">
												<thead>
													<tr>
														<th scope="col">Setting</th>
														<th scope="col">DF-56 state</th>
														<th scope="col">Authority</th>
														<th scope="col">Desired</th>
														<th scope="col">Actual</th>
														<th scope="col">Reason</th>
													</tr>
												</thead>
												<tbody>
													{#each deviceCompliance.settings as row (row.setting)}
														{const rowMeta = $derived(df56StateMeta(row.state))}
														<tr>
															<th scope="row">{formatSettingLabel(row.setting)}</th>
															<td>
																<span class={badgeClass(rowMeta.tone)}>{rowMeta.label}</span>
															</td>
															<td>{row.owner ? policyOwnerLabel(row.owner) : '—'}</td>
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

							{#if placement}
								<div class="subpanel">
									<h3>Device placement (site, ring &amp; tags)</h3>
									{#if allowPlacement}
										<form class="section-grid" onsubmit={handlePreviewPlacement} novalidate>
											<div class="placement-row">
												<div class="field">
													<label for="device-placement-site">Site</label>
													<select id="device-placement-site" bind:value={draftSiteId}>
														{#each sites as site (site.id)}
															<option value={site.id}>{site.name}</option>
														{/each}
													</select>
												</div>
												<div class="field">
													<label for="device-placement-ring">Update ring</label>
													<select id="device-placement-ring" bind:value={draftRing}>
														<option value="canary">Canary</option>
														<option value="standard">Standard</option>
														<option value="critical">Critical</option>
													</select>
												</div>
											</div>

											<fieldset class="tag-picker">
												<legend>
													Tags (ordered by cascade priority · {draftTagIds.length}/{MAX_TAGS_PER_DEVICE})
												</legend>
												{#if tenantTags.length === 0}
													<p class="field-hint">
														No tags exist in this tenant yet. Create tags on the Policies page.
													</p>
												{:else}
													<div class="tag-checks">
														{#each tenantTags as tag (tag.id)}
															<label class="check">
																<input
																	type="checkbox"
																	checked={draftTagIds.includes(tag.id)}
																	onchange={(event) =>
																		toggleDraftTag(
																			tag.id,
																			(event.currentTarget as HTMLInputElement).checked
																		)}
																/>
																{tag.name} (priority {tag.priority})
															</label>
														{/each}
													</div>
												{/if}
											</fieldset>

											<div class="row-actions">
												<button
													type="submit"
													class="button button-primary"
													disabled={loadingPlacementPreview || committingPlacement}
												>
													{loadingPlacementPreview
														? 'Generating preview…'
														: 'Preview placement change'}
												</button>
											</div>
										</form>
									{:else}
										<p class="field-hint">
											Tags:
											{#if placement.tags.length === 0}
												None
											{:else}
												{placement.tags.map((t) => `${t.name} (priority ${t.priority})`).join(', ')}
											{/if}
										</p>
									{/if}
								</div>
							{/if}

							{#if placementPreview}
								<PolicyPreviewPanel
									showsBoth
									actionTitle={`Update placement for ${device.hostname ?? shortId(device.id)}`}
									confirmLabel="Confirm placement"
									tenantPreview={placementPreview}
									tenantId={routeTenantId}
									canSignExceptions={canSignTenantExceptions}
									resolvers={policyNameResolvers}
									stale={placementPreviewStale}
									conflictMessage={placementPreviewConflict}
									commitError={placementCommitError}
									committing={committingPlacement}
									refreshing={loadingPlacementPreview}
									idPrefix="device-placement-preview"
									onconfirm={() => void handleCommitPlacement()}
									onrefresh={() => void handlePreviewPlacement()}
									ondismiss={dismissPlacementPreview}
								/>
							{/if}

							{#if parsedEffectivePolicy}
								<div class="subpanel">
									<EffectivePolicyView
										policy={parsedEffectivePolicy}
										resolvers={policyNameResolvers}
										title="Compiled Defender settings & provenance"
										idPrefix="device-effective"
									/>
								</div>
							{/if}
							{#if parsedUpdatePolicy}
								<div class="subpanel">
									<UpdatePolicyView
										policy={parsedUpdatePolicy}
										resolvers={policyNameResolvers}
										title="Compiled Windows Update settings & provenance"
										idPrefix="device-effective-updates"
									/>
								</div>
							{/if}
						{/if}
					</div>
				{:else if activeTab === 'updates'}
					<div
						id="device-tabpanel-updates"
						role="tabpanel"
						aria-labelledby="device-tab-updates"
						class="panel"
					>
						{#if addressedTenant.ready(routeTenantId)}
							<DeviceUpdates
								tenantId={routeTenantId}
								deviceId={routeDeviceId}
								deviceName={device.hostname ?? `Unnamed (${shortId(device.id)})`}
								canDecide={device.revoked_ms === null &&
									canDecideUpdates(session, routeTenantId, tenantInfo?.archived ?? false)}
								canLock={canManagePolicies(session, routeTenantId, tenantInfo?.archived ?? false)}
							/>
						{/if}
					</div>
				{:else if activeTab === 'backups'}
					<div
						id="device-tabpanel-backups"
						role="tabpanel"
						aria-labelledby="device-tab-backups"
						class="panel"
					>
						{#if addressedTenant.ready(routeTenantId)}
							<DeviceBackupsPanel tenantId={routeTenantId} deviceId={routeDeviceId} />
						{/if}
					</div>
				{/if}
			</section>

			{#if historySection !== null}
				<section class="panel section-grid" aria-labelledby="history-heading">
					<div class="heading-row">
						<h2 id="history-heading">Inventory history: {historySection}</h2>
						<button
							type="button"
							class="button"
							onclick={() => {
								historySection = null;
								historyEntries = [];
								historyNextCursor = null;
							}}
						>
							Close history
						</button>
					</div>

					{#if historyError}
						<div class="notice notice-critical" role="alert">{historyError}</div>
					{/if}

					<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
					<div class="table-scroll" role="region" aria-labelledby="history-heading" tabindex="0">
						<table class="data-table">
							<thead>
								<tr>
									<th scope="col" class="numeric">Generation</th>
									<th scope="col" class="numeric">Collected</th>
									<th scope="col" class="numeric">Received</th>
									<th scope="col">Time source</th>
									<th scope="col">SHA-256</th>
								</tr>
							</thead>
							<tbody>
								{#each historyEntries as entry (entry.id)}
									<tr>
										<th scope="row" class="numeric">{entry.generation}</th>
										<td class="numeric">{formatDateTime(entry.collected_at_ms)}</td>
										<td class="numeric">{formatDateTime(entry.received_at_ms)}</td>
										<td>{timeSourceLabel(entry.time_source)}</td>
										<td><code>{entry.section_sha256.slice(0, 16)}…</code></td>
									</tr>
								{:else}
									<tr>
										<td colspan="5" class="text-muted">
											{loadingHistory ? 'Loading history…' : 'No historical revisions recorded.'}
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>

					{#if historyNextCursor}
						<div class="row-actions">
							<button
								type="button"
								class="button"
								disabled={loadingHistory}
								onclick={() => {
									if (historySection && historyNextCursor) {
										void openHistory(historySection, historyNextCursor);
									}
								}}
							>
								Load older revisions
							</button>
						</div>
					{/if}
				</section>
			{/if}

			<dialog bind:this={uninstallDialog} class="dialog" aria-labelledby="uninstall-agent-title">
				<div class="section-grid">
					<h2 id="uninstall-agent-title">Uninstall agent</h2>
					<p>
						Request remote agent uninstallation on
						<strong>{device.hostname ?? shortId(device.id)}</strong>. Fresh second-factor
						verification is required.
					</p>
					{#if tenantInSignedMode}
						<div class="notice notice-info" role="note" data-testid="signed-uninstall-notice">
							<strong>Signed removal required in signed-script mode:</strong> A PC in signed-script
							mode refuses unsigned uninstall commands and remains in signed-script mode until
							removal completes. Prepare a signing code and sign it with
							<code>ownrmm-cli signing remove-agent</code>.
						</div>
						<div class="field">
							<label for="remove-agent-days">
								Signed removal valid for (days, {STATEMENT_DAYS_MIN}–{STATEMENT_DAYS_MAX})
							</label>
							<input
								id="remove-agent-days"
								type="number"
								inputmode="numeric"
								min={STATEMENT_DAYS_MIN}
								max={STATEMENT_DAYS_MAX}
								step="1"
								disabled={uninstalling}
								aria-invalid={removeAgentDaysError ? 'true' : undefined}
								aria-describedby={removeAgentDaysError ? 'remove-agent-days-error' : undefined}
								bind:value={removeAgentDays}
								oninput={() => {
									removeAgentDaysError = null;
								}}
							/>
							{#if removeAgentDaysError}
								<p id="remove-agent-days-error" class="field-error" role="alert">
									{removeAgentDaysError}
								</p>
							{/if}
						</div>
					{/if}
					{#if pendingUninstall}
						<p class="text-muted">
							An uninstall request is already pending for this device. Confirming will re-send the
							command if the agent is connected without creating a duplicate request.
						</p>
					{:else}
						<p class="text-muted">
							If the agent is connected, it will report removal and uninstall itself. If offline,
							the request stays queued until it reconnects. Device status changes to Agent removed
							only after the agent confirms removal.
						</p>
					{/if}
					<div class="row-actions">
						<button type="button" class="button" onclick={() => uninstallDialog?.close()}>
							Cancel
						</button>
						{#if tenantInSignedMode}
							<button
								type="button"
								class="button button-danger"
								disabled={uninstalling}
								data-testid="prepare-signed-uninstall-btn"
								onclick={() => void handlePrepareSignedUninstall()}
							>
								Prepare signed removal
							</button>
						{:else}
							<button
								type="button"
								class="button button-danger"
								disabled={uninstalling}
								onclick={handleConfirmUninstall}
							>
								Confirm uninstall
							</button>
						{/if}
					</div>
				</div>
			</dialog>

			<dialog bind:this={revokeDialog} class="dialog" aria-labelledby="revoke-device-title">
				<div class="section-grid">
					<h2 id="revoke-device-title">Revoke device</h2>
					<p>
						Revoking <strong>{device.hostname ?? shortId(device.id)}</strong> closes any active agent
						connection immediately, ends unfinished jobs, and prevents this device key from reconnecting.
					</p>
					<div class="row-actions">
						<button type="button" class="button" onclick={() => revokeDialog?.close()}>
							Cancel
						</button>
						<button
							type="button"
							class="button button-danger"
							disabled={revoking}
							onclick={handleConfirmRevoke}
						>
							Confirm revoke
						</button>
					</div>
				</div>
			</dialog>

			<RustDeskConnectDialog
				target={connectTarget}
				onclose={() => {
					connectTarget = null;
				}}
			/>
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

	.breadcrumb {
		font-size: 0.875rem;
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
		align-items: flex-start;
		justify-content: space-between;
		gap: 1rem;
	}

	.heading-row > * {
		min-width: 0;
		max-width: 100%;
	}

	.title-row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.75rem;
	}

	.row-actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.75rem;
	}

	.filter-input {
		max-width: 24rem;
	}

	.subpanel {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		min-width: 0;
		gap: 0.875rem;
		border-top: 1px solid var(--line);
		padding-top: 1rem;
	}

	.placement-row {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 14rem), 1fr));
		gap: 0.875rem;
		min-width: 0;
	}

	.tag-picker {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.5rem;
		min-width: 0;
		min-inline-size: 0;
		max-width: 100%;
		margin: 0;
		padding: 0.875rem 1rem;
		border: 1px solid var(--line);
		border-radius: var(--radius-control);
		background-color: var(--surface);
	}

	.tag-picker legend {
		padding: 0 0.375rem;
		font-size: 0.875rem;
		font-weight: 600;
		color: var(--ink);
	}

	.tag-checks {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem 1.25rem;
	}

	h1 {
		font-size: 2rem;
		font-weight: 650;
		letter-spacing: -0.03em;
		line-height: 1.2;
		overflow-wrap: anywhere;
	}

	h2 {
		font-size: 1.25rem;
		font-weight: 650;
		line-height: 1.3;
		overflow-wrap: anywhere;
	}

	h3 {
		font-size: 1rem;
		font-weight: 650;
		overflow-wrap: anywhere;
	}

	p {
		overflow-wrap: anywhere;
	}
</style>
