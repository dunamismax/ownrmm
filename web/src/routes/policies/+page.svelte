<script lang="ts">
	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';
	import type {
		ApiPolicyTarget,
		DeviceRing,
		DeviceSummary,
		GlobalPolicyInfo,
		GlobalPolicyPreviewResponse,
		PolicyAssignmentInfo,
		PolicyInfo,
		PolicyPreviewRequest,
		PolicyPreviewResponse,
		PolicySummary,
		SiteInfo,
		TagInfo
	} from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import ConsoleShell from '#lib/console/ConsoleShell.svelte';
	import {
		badgeClass,
		formatDateTime,
		parseBoundedIntegerInput,
		shortId,
		type NumericInputValue
	} from '#lib/console/format.ts';
	import {
		canEditGlobalPolicy,
		canManagePolicies,
		canManageSigningKeys,
		canManageTags,
		canSeePolicies
	} from '#lib/console/permissions.ts';
	import {
		isTenantPreviewCompatible,
		samePolicyDocument,
		sameTagDraft
	} from '#lib/console/draft-lifecycle.ts';
	import {
		countFamilyOverrides,
		documentToFamilyDraft,
		emptyFamilyDraft,
		familyDraftToDocument,
		parsePolicyFamily,
		POLICY_FAMILIES,
		policyFamilyName,
		type FamilyDraft,
		type PolicyFamily
	} from '#lib/console/policy-family.ts';
	import {
		DEFENDER_FAMILY,
		formatApiTarget,
		policyLevelLabel,
		policyLevelTone,
		type PolicyNameResolvers
	} from '#lib/console/policy.ts';
	import PolicyFamilyForm from '#lib/console/policy/PolicyFamilyForm.svelte';
	import PolicyPreviewPanel from '#lib/console/policy/PolicyPreviewPanel.svelte';
	import UpdateWarnings from '#lib/console/policy/UpdateWarnings.svelte';
	import ProtectionFloorPanel from '#lib/console/protection/ProtectionFloorPanel.svelte';
	import SignInView from '#lib/console/SignInView.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';
	import { WINDOWS_UPDATE_FAMILY } from '#lib/console/update-policy.ts';
	import AgentsNotice from '#lib/console/updates/AgentsNotice.svelte';

	type TabId = 'policies' | 'assignments' | 'tags' | 'protection' | 'global';

	type PendingTenantAction =
		| {
				kind: 'update_policy';
				policyId: string;
				name: string;
				document: Record<string, unknown>;
				title: string;
				confirmLabel: string;
				destructive: false;
		  }
		| {
				kind: 'delete_policy';
				policyId: string;
				policyName: string;
				fallbackVersion: number;
				title: string;
				confirmLabel: string;
				destructive: true;
		  }
		| {
				kind: 'assign_policy';
				policyId: string;
				target: ApiPolicyTarget;
				fallbackPolicyVersion: number;
				title: string;
				confirmLabel: string;
				destructive: false;
		  }
		| {
				kind: 'unassign_policy';
				assignmentId: string;
				title: string;
				confirmLabel: string;
				destructive: true;
		  }
		| {
				kind: 'update_tag';
				tagId: string;
				name: string;
				priority: number;
				title: string;
				confirmLabel: string;
				destructive: false;
		  }
		| {
				kind: 'delete_tag';
				tagId: string;
				tagName: string;
				title: string;
				confirmLabel: string;
				destructive: true;
		  };

	const INT32_MIN = -2_147_483_648;
	const INT32_MAX = 2_147_483_647;
	const utf8Encoder = new TextEncoder();

	let ready = $state(false);
	let activeTab = $state<TabId>('policies');
	let family = $state<PolicyFamily>(DEFENDER_FAMILY);

	// Tenant data
	let policies = $state<PolicySummary[]>([]);
	let policiesNextCursor = $state<string | null>(null);
	let assignments = $state<PolicyAssignmentInfo[]>([]);
	let assignmentsNextCursor = $state<string | null>(null);
	let assignmentLevelFilter = $state<'' | 'tenant' | 'site' | 'ring' | 'tag' | 'device'>('');
	let tags = $state<TagInfo[]>([]);
	let tagsNextCursor = $state<string | null>(null);
	let sites = $state<SiteInfo[]>([]);
	let devices = $state<DeviceSummary[]>([]);

	let loadingTenant = $state(false);
	let tenantError = $state<string | null>(null);
	let actionNotice = $state<string | null>(null);
	let actionError = $state<string | null>(null);

	// Selected policy editor
	let selectedPolicy = $state<PolicyInfo | null>(null);
	let loadingSelectedPolicy = $state(false);
	let editPolicyName = $state('');
	let editPolicyDraft = $state<FamilyDraft>(emptyFamilyDraft());
	let editPolicyErrors = $state<Record<string, string>>({});
	let editPolicyNameError = $state<string | null>(null);

	// Create new policy editor
	let showCreatePolicy = $state(false);
	let newPolicyName = $state('');
	let newPolicyNameError = $state<string | null>(null);
	let newPolicyDraft = $state<FamilyDraft>(emptyFamilyDraft());
	let newPolicyErrors = $state<Record<string, string>>({});
	let creatingPolicy = $state(false);

	// Assign policy form
	let assignLevel = $state<'tenant' | 'site' | 'ring' | 'tag' | 'device'>('tenant');
	let assignSiteId = $state('');
	let assignRing = $state<DeviceRing>('standard');
	let assignTagId = $state('');
	let assignDeviceId = $state('');
	let assignPolicyId = $state('');
	let assignFormError = $state<string | null>(null);

	// Tag create & edit forms
	let newTagName = $state('');
	let newTagPriority = $state<NumericInputValue>('10');
	let newTagError = $state<string | null>(null);
	let creatingTag = $state(false);

	let editingTagId = $state<string | null>(null);
	let editTagName = $state('');
	let editTagPriority = $state<NumericInputValue>('');
	let editTagError = $state<string | null>(null);

	// Tenant preview state (shared across policies / assignments / tags tabs)
	let pendingTenantAction = $state<PendingTenantAction | null>(null);
	let tenantPreview = $state<PolicyPreviewResponse | null>(null);
	let tenantPreviewStale = $state(false);
	let tenantPreviewConflict = $state<string | null>(null);
	let tenantPreviewError = $state<string | null>(null);
	let loadingTenantPreview = $state(false);
	let inFlightTenantActionKind = $state<PendingTenantAction['kind'] | null>(null);
	let committingTenantPreview = $state(false);

	// Global policy state (super_admin)
	let globalPolicy = $state<GlobalPolicyInfo | null>(null);
	let loadingGlobal = $state(false);
	let globalError = $state<string | null>(null);
	let globalDraft = $state<FamilyDraft>(emptyFamilyDraft());
	let globalDraftErrors = $state<Record<string, string>>({});
	let globalPreview = $state<GlobalPolicyPreviewResponse | null>(null);
	let globalPreviewDocument = $state<Record<string, unknown> | null>(null);
	let globalPreviewStale = $state(false);
	let globalPreviewConflict = $state<string | null>(null);
	let globalPreviewCommitError = $state<string | null>(null);
	let loadingGlobalPreview = $state(false);
	let committingGlobalPreview = $state(false);

	let tenantLoadSeq = 0;
	let policyLoadSeq = 0;
	let globalLoadSeq = 0;
	let tenantPreviewSeq = 0;
	let globalPreviewSeq = 0;

	const session = $derived(consoleStore.session);
	const selectedTenantId = $derived(consoleStore.selectedTenantId);
	const selectedTenant = $derived(consoleStore.selectedTenant);
	const isTenantArchived = $derived(selectedTenant?.archived ?? false);

	const canViewTenant = $derived(canSeePolicies(session, selectedTenantId));
	const canEditTenant = $derived(canManagePolicies(session, selectedTenantId, isTenantArchived));
	const canSignTenantExceptions = $derived(
		canManageSigningKeys(session, selectedTenantId, isTenantArchived)
	);
	const canEditTags = $derived(canManageTags(session, selectedTenantId, isTenantArchived));
	const canEditGlobal = $derived(canEditGlobalPolicy(session));

	const visibleTabs = $derived.by((): ReadonlyArray<{ id: TabId; label: string }> => {
		const list: Array<{ id: TabId; label: string }> = [];
		if (canViewTenant) {
			list.push(
				{ id: 'policies', label: 'Policies' },
				{ id: 'assignments', label: 'Assignments' },
				{ id: 'tags', label: 'Tags' },
				{ id: 'protection', label: 'Protection floor' }
			);
		}
		if (canEditGlobal) {
			list.push({ id: 'global', label: 'Global default' });
		}
		return list;
	});

	const effectiveTab = $derived.by((): TabId | null => {
		if (visibleTabs.some((t) => t.id === activeTab)) return activeTab;
		return visibleTabs[0]?.id ?? null;
	});

	const activeDevices = $derived(devices.filter((d) => d.revoked_ms === null));

	const nameResolvers = $derived.by((): PolicyNameResolvers => {
		return {
			tenantName: selectedTenant?.name,
			policyNames: new Map(policies.map((p) => [p.id, p.name])),
			siteNames: new Map(sites.map((s) => [s.id, s.name])),
			tagNames: new Map(tags.map((t) => [t.id, t.name])),
			deviceNames: new Map(devices.map((d) => [d.id, d.hostname ?? `Unnamed (${shortId(d.id)})`]))
		};
	});

	const filteredAssignments = $derived.by(() => {
		if (assignmentLevelFilter === '') return assignments;
		return assignments.filter((a) => a.target.level === assignmentLevelFilter);
	});

	const selectedPolicyAssignments = $derived.by(() => {
		if (!selectedPolicy) return [];
		return assignments.filter((a) => a.policy_id === selectedPolicy?.id);
	});

	onMount(() => {
		ready = true;
		const tabParam = new URLSearchParams(window.location.search).get('tab');
		if (
			tabParam === 'policies' ||
			tabParam === 'assignments' ||
			tabParam === 'tags' ||
			tabParam === 'protection' ||
			tabParam === 'global'
		) {
			activeTab = tabParam;
		}
		family = parsePolicyFamily(new URLSearchParams(window.location.search).get('family'));
		void consoleStore.ensureLoaded({ forceCheck: true });
	});

	const familyName = $derived(policyFamilyName(family));
	const isBusy = $derived(
		loadingTenantPreview ||
			committingTenantPreview ||
			creatingPolicy ||
			loadingGlobalPreview ||
			committingGlobalPreview
	);

	/** Shows the policies of the other family. What was loading or open for this one is dropped. */
	function switchFamily(next: PolicyFamily) {
		if (next === family || isBusy) return;
		family = next;
		globalLoadSeq += 1;
		loadingGlobal = false;
		clearGlobalState();
	}

	function dismissGlobalPreview() {
		globalPreviewSeq += 1;
		loadingGlobalPreview = false;
		globalPreview = null;
		globalPreviewDocument = null;
		globalPreviewStale = false;
		globalPreviewConflict = null;
		globalPreviewCommitError = null;
	}

	function clearGlobalState() {
		globalPolicy = null;
		globalDraft = emptyFamilyDraft();
		globalDraftErrors = {};
		dismissGlobalPreview();
		globalError = null;
	}

	// Reload tenant data whenever the signed-in session, the selected tenant or the family changes.
	$effect(() => {
		if (consoleStore.status !== 'signed_in') {
			tenantLoadSeq += 1;
			policyLoadSeq += 1;
			globalLoadSeq += 1;
			clearTenantState();
			clearGlobalState();
			return;
		}
		const tenantId = selectedTenantId;
		// `loadTenantPolicyWorkspace` reads it: name it here, so that this also runs without a tenant.
		void family;
		policyLoadSeq += 1;
		loadingSelectedPolicy = false;
		clearTenantState();
		if (tenantId && canViewTenant) {
			void loadTenantPolicyWorkspace(tenantId);
		}
	});

	// Load global policy when a super_admin opens the Global default tab.
	$effect(() => {
		if (consoleStore.status !== 'signed_in' || !canEditGlobal || effectiveTab !== 'global') return;
		if (globalPolicy === null && !loadingGlobal && globalError === null) {
			void loadGlobalPolicy();
		}
	});

	function clearTenantState() {
		policies = [];
		policiesNextCursor = null;
		assignments = [];
		assignmentsNextCursor = null;
		tags = [];
		tagsNextCursor = null;
		sites = [];
		devices = [];
		selectedPolicy = null;
		editPolicyName = '';
		editPolicyDraft = emptyFamilyDraft();
		editPolicyErrors = {};
		editPolicyNameError = null;
		showCreatePolicy = false;
		newPolicyName = '';
		newPolicyNameError = null;
		newPolicyDraft = emptyFamilyDraft();
		newPolicyErrors = {};
		assignSiteId = '';
		assignTagId = '';
		assignDeviceId = '';
		assignPolicyId = '';
		assignFormError = null;
		editingTagId = null;
		editTagName = '';
		editTagPriority = '';
		editTagError = null;
		dismissTenantPreview();
		tenantError = null;
		actionNotice = null;
		actionError = null;
	}

	function dismissTenantPreview() {
		tenantPreviewSeq += 1;
		loadingTenantPreview = false;
		inFlightTenantActionKind = null;
		pendingTenantAction = null;
		tenantPreview = null;
		tenantPreviewStale = false;
		tenantPreviewConflict = null;
		tenantPreviewError = null;
	}

	async function loadTenantPolicyWorkspace(tenantId: string, preservePolicyId?: string) {
		const seq = ++tenantLoadSeq;
		loadingTenant = true;
		tenantError = null;
		try {
			const [policyPage, assignPage, tagPage, sitePage, devicePage] = await Promise.all([
				consoleStore.api.listPolicies(tenantId, { family }),
				consoleStore.api.listPolicyAssignments(tenantId, { family }),
				consoleStore.api.listTags(tenantId),
				consoleStore.api.listSites(tenantId).catch(() => ({ items: [], next_cursor: null })),
				consoleStore.api
					.listTenantDevices(tenantId, { includeRevoked: true })
					.catch(() => ({ items: [], next_cursor: null }))
			]);
			if (seq !== tenantLoadSeq || consoleStore.selectedTenantId !== tenantId) return;

			policies = policyPage.items;
			policiesNextCursor = policyPage.next_cursor;
			assignments = assignPage.items;
			assignmentsNextCursor = assignPage.next_cursor;
			tags = tagPage.items;
			tagsNextCursor = tagPage.next_cursor;
			sites = sitePage.items;
			devices = devicePage.items;

			if (assignPolicyId === '' || !policies.some((p) => p.id === assignPolicyId)) {
				assignPolicyId = policies[0]?.id ?? '';
			}
			if (assignSiteId === '' || !sites.some((s) => s.id === assignSiteId)) {
				assignSiteId = sites[0]?.id ?? '';
			}
			if (assignTagId === '' || !tags.some((t) => t.id === assignTagId)) {
				assignTagId = tags[0]?.id ?? '';
			}
			const firstActive = devices.find((d) => d.revoked_ms === null);
			if (
				assignDeviceId === '' ||
				!devices.some((d) => d.id === assignDeviceId && d.revoked_ms === null)
			) {
				assignDeviceId = firstActive?.id ?? '';
			}

			const targetPolicyId =
				preservePolicyId && policies.some((p) => p.id === preservePolicyId)
					? preservePolicyId
					: selectedPolicy && policies.some((p) => p.id === selectedPolicy?.id)
						? selectedPolicy.id
						: (policies[0]?.id ?? null);

			if (targetPolicyId) {
				await loadPolicyDetail(tenantId, targetPolicyId);
			} else {
				selectedPolicy = null;
				if (
					pendingTenantAction?.kind === 'update_policy' ||
					inFlightTenantActionKind === 'update_policy'
				) {
					dismissTenantPreview();
				}
			}
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== tenantLoadSeq || consoleStore.selectedTenantId !== tenantId) return;
			tenantError =
				error instanceof ConsoleApiError ? error.message : 'Could not load tenant policies.';
		} finally {
			if (seq === tenantLoadSeq) loadingTenant = false;
		}
	}

	async function loadPolicyDetail(tenantId: string, policyId: string) {
		const seq = ++policyLoadSeq;
		loadingSelectedPolicy = true;
		try {
			const info = await consoleStore.api.getPolicy(tenantId, policyId);
			if (seq !== policyLoadSeq || consoleStore.selectedTenantId !== tenantId) return;
			if (
				pendingTenantAction?.kind === 'update_policy' ||
				inFlightTenantActionKind === 'update_policy'
			) {
				dismissTenantPreview();
			}
			selectedPolicy = info;
			editPolicyName = info.name;
			editPolicyDraft = documentToFamilyDraft(family, info.document);
			editPolicyErrors = {};
			editPolicyNameError = null;
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== policyLoadSeq) return;
			actionError =
				error instanceof ConsoleApiError ? error.message : 'Could not load policy document.';
		} finally {
			if (seq === policyLoadSeq) loadingSelectedPolicy = false;
		}
	}

	async function loadMorePolicies() {
		const tenantId = selectedTenantId;
		const wanted = family;
		if (!tenantId || !policiesNextCursor) return;
		try {
			const page = await consoleStore.api.listPolicies(tenantId, {
				family: wanted,
				after: policiesNextCursor
			});
			if (consoleStore.selectedTenantId !== tenantId || family !== wanted) return;
			const seen = new Set(policies.map((p) => p.id));
			policies = [...policies, ...page.items.filter((p) => !seen.has(p.id))];
			policiesNextCursor = page.next_cursor;
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			actionError =
				error instanceof ConsoleApiError ? error.message : 'Could not load more policies.';
		}
	}

	async function loadMoreAssignments() {
		const tenantId = selectedTenantId;
		const wanted = family;
		if (!tenantId || !assignmentsNextCursor) return;
		try {
			const page = await consoleStore.api.listPolicyAssignments(tenantId, {
				family: wanted,
				after: assignmentsNextCursor
			});
			if (consoleStore.selectedTenantId !== tenantId || family !== wanted) return;
			const seen = new Set(assignments.map((a) => a.id));
			assignments = [...assignments, ...page.items.filter((a) => !seen.has(a.id))];
			assignmentsNextCursor = page.next_cursor;
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			actionError =
				error instanceof ConsoleApiError ? error.message : 'Could not load more assignments.';
		}
	}

	async function loadMoreTags() {
		const tenantId = selectedTenantId;
		if (!tenantId || !tagsNextCursor) return;
		const parsedCursor = Number(tagsNextCursor);
		if (!Number.isSafeInteger(parsedCursor)) return;
		try {
			const page = await consoleStore.api.listTags(tenantId, parsedCursor);
			if (consoleStore.selectedTenantId !== tenantId) return;
			const seen = new Set(tags.map((t) => t.id));
			tags = [...tags, ...page.items.filter((t) => !seen.has(t.id))];
			tagsNextCursor = page.next_cursor;
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			actionError = error instanceof ConsoleApiError ? error.message : 'Could not load more tags.';
		}
	}

	function validateName(raw: string, maxBytes: number, label: string): string | null {
		const trimmed = raw.trim();
		if (trimmed === '') return `${label} is required.`;
		const bytes = utf8Encoder.encode(trimmed).byteLength;
		if (bytes > maxBytes) return `${label} must be at most ${maxBytes} UTF-8 bytes.`;
		for (let i = 0; i < trimmed.length; i += 1) {
			const code = trimmed.charCodeAt(i);
			if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) {
				return `${label} cannot contain control characters.`;
			}
		}
		return null;
	}

	async function handleCreatePolicy(event: SubmitEvent) {
		event.preventDefault();
		const tenantId = selectedTenantId;
		if (!tenantId || creatingPolicy || !canEditTenant) return;
		actionError = null;
		actionNotice = null;

		const nameErr = validateName(newPolicyName, 128, 'Policy name');
		newPolicyNameError = nameErr;
		const built = familyDraftToDocument(family, newPolicyDraft);
		newPolicyErrors = built.ok ? {} : built.errors;
		if (nameErr !== null || !built.ok) return;

		creatingPolicy = true;
		try {
			const created = await consoleStore.api.createPolicy(tenantId, {
				family,
				name: newPolicyName.trim(),
				document: built.document
			});
			if (consoleStore.selectedTenantId !== tenantId) return;
			showCreatePolicy = false;
			newPolicyName = '';
			newPolicyDraft = emptyFamilyDraft();
			newPolicyErrors = {};
			newPolicyNameError = null;
			dismissTenantPreview();
			actionNotice = `Policy "${created.name}" (v${created.version}) created. Assign it to a cascade level to apply it.`;
			await loadTenantPolicyWorkspace(tenantId, created.id);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			actionError = error instanceof ConsoleApiError ? error.message : 'Could not create policy.';
		} finally {
			creatingPolicy = false;
		}
	}

	/** PCs that a change does not reach for now (`MT-186`, item 8). */
	function keptText(count: number): string {
		return count === 0
			? ''
			: ` ${count} ${count === 1 ? 'keeps its' : 'keep their'} present policy for now: more is set there than a policy holds, or part of it cannot be read.`;
	}

	function buildPreviewRequest(action: PendingTenantAction): PolicyPreviewRequest {
		switch (action.kind) {
			case 'update_policy':
				return { kind: 'update_policy', policy_id: action.policyId, document: action.document };
			case 'delete_policy':
				return { kind: 'delete_policy', policy_id: action.policyId };
			case 'assign_policy':
				return { kind: 'assign_policy', policy_id: action.policyId, target: action.target };
			case 'unassign_policy':
				return { kind: 'unassign_policy', assignment_id: action.assignmentId };
			case 'update_tag':
				return { kind: 'update_tag', tag_id: action.tagId, priority: action.priority };
			case 'delete_tag':
				return { kind: 'delete_tag', tag_id: action.tagId };
		}
	}

	async function runTenantPreview(action: PendingTenantAction) {
		const tenantId = selectedTenantId;
		const wantedFamily = family;
		if (!tenantId || loadingTenantPreview) return;
		const seq = ++tenantPreviewSeq;
		loadingTenantPreview = true;
		inFlightTenantActionKind = action.kind;
		actionError = null;
		actionNotice = null;
		tenantPreviewConflict = null;
		tenantPreviewError = null;
		try {
			const preview = await consoleStore.api.previewPolicyChange(
				tenantId,
				buildPreviewRequest(action)
			);
			if (
				seq !== tenantPreviewSeq ||
				consoleStore.selectedTenantId !== tenantId ||
				family !== wantedFamily
			) {
				return;
			}
			if (
				!isTenantPreviewCompatible(action, {
					selectedPolicyId: selectedPolicy?.id ?? null,
					editingTagId
				})
			) {
				return;
			}
			pendingTenantAction = action;
			tenantPreview = preview;
			let isStale = false;
			if (action.kind === 'update_policy') {
				const built = familyDraftToDocument(wantedFamily, editPolicyDraft);
				isStale =
					editPolicyName.trim() !== action.name ||
					!built.ok ||
					!samePolicyDocument(built.document, action.document);
			} else if (action.kind === 'update_tag') {
				isStale = !sameTagDraft(action, {
					tagId: editingTagId,
					name: editTagName,
					priority: editTagPriority
				});
			}
			tenantPreviewStale = isStale;
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (
				seq !== tenantPreviewSeq ||
				consoleStore.selectedTenantId !== tenantId ||
				family !== wantedFamily
			) {
				return;
			}
			actionError = error instanceof ConsoleApiError ? error.message : 'Could not preview change.';
		} finally {
			if (seq === tenantPreviewSeq) {
				loadingTenantPreview = false;
				inFlightTenantActionKind = null;
			}
		}
	}

	function handlePreviewPolicyEdit(event: SubmitEvent) {
		event.preventDefault();
		if (!selectedPolicy || !canEditTenant) return;
		const nameErr = validateName(editPolicyName, 128, 'Policy name');
		editPolicyNameError = nameErr;
		const built = familyDraftToDocument(family, editPolicyDraft);
		editPolicyErrors = built.ok ? {} : built.errors;
		if (nameErr !== null || !built.ok) return;

		void runTenantPreview({
			kind: 'update_policy',
			policyId: selectedPolicy.id,
			name: editPolicyName.trim(),
			document: built.document,
			title: `Update policy "${editPolicyName.trim()}"`,
			confirmLabel: 'Confirm & save policy',
			destructive: false
		});
	}

	function handlePreviewPolicyDelete(policy: PolicyInfo) {
		if (!canEditTenant) return;
		void runTenantPreview({
			kind: 'delete_policy',
			policyId: policy.id,
			policyName: policy.name,
			fallbackVersion: policy.version,
			title: `Delete policy "${policy.name}"`,
			confirmLabel: 'Confirm delete policy',
			destructive: true
		});
	}

	function handlePreviewAssign(event: SubmitEvent) {
		event.preventDefault();
		assignFormError = null;
		if (!canEditTenant) return;
		const policy = policies.find((p) => p.id === assignPolicyId);
		if (!policy) {
			assignFormError = `Create and select a ${familyName} policy first.`;
			return;
		}
		let target: ApiPolicyTarget;
		if (assignLevel === 'tenant') {
			target = { level: 'tenant' };
		} else if (assignLevel === 'site') {
			if (assignSiteId === '') {
				assignFormError = 'Select a site to assign this policy to.';
				return;
			}
			target = { level: 'site', site_id: assignSiteId };
		} else if (assignLevel === 'ring') {
			target = { level: 'ring', ring: assignRing };
		} else if (assignLevel === 'tag') {
			if (assignTagId === '') {
				assignFormError = 'Create and select a tag first.';
				return;
			}
			target = { level: 'tag', tag_id: assignTagId };
		} else {
			if (assignDeviceId === '') {
				assignFormError = 'Select an active device to assign this policy to.';
				return;
			}
			target = { level: 'device', device_id: assignDeviceId };
		}

		void runTenantPreview({
			kind: 'assign_policy',
			policyId: policy.id,
			target,
			fallbackPolicyVersion: policy.version,
			title: `Assign "${policy.name}" to ${formatApiTarget(target, nameResolvers)}`,
			confirmLabel: 'Confirm assignment',
			destructive: false
		});
	}

	function handlePreviewUnassign(assignment: PolicyAssignmentInfo) {
		if (!canEditTenant) return;
		const policyName =
			nameResolvers.policyNames?.get(assignment.policy_id) ?? shortId(assignment.policy_id);
		void runTenantPreview({
			kind: 'unassign_policy',
			assignmentId: assignment.id,
			title: `Unassign "${policyName}" from ${formatApiTarget(assignment.target, nameResolvers)}`,
			confirmLabel: 'Confirm unassign',
			destructive: true
		});
	}

	async function handleCreateTag(event: SubmitEvent) {
		event.preventDefault();
		const tenantId = selectedTenantId;
		if (!tenantId || creatingTag || !canEditTags) return;
		newTagError = null;
		actionNotice = null;
		actionError = null;

		const nameErr = validateName(newTagName, 64, 'Tag name');
		if (nameErr !== null) {
			newTagError = nameErr;
			return;
		}
		const priorityParsed = parseBoundedIntegerInput(newTagPriority, {
			min: INT32_MIN,
			max: INT32_MAX
		});
		if (priorityParsed.status !== 'ok') {
			newTagError = 'Enter a whole integer priority.';
			return;
		}

		creatingTag = true;
		try {
			const created = await consoleStore.api.createTag(tenantId, {
				name: newTagName.trim(),
				priority: priorityParsed.value
			});
			if (consoleStore.selectedTenantId !== tenantId) return;
			newTagName = '';
			newTagPriority = String(created.priority + 10);
			actionNotice = `Tag "${created.name}" (priority ${created.priority}) created.`;
			await loadTenantPolicyWorkspace(tenantId);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			newTagError = error instanceof ConsoleApiError ? error.message : 'Could not create tag.';
		} finally {
			creatingTag = false;
		}
	}

	function startEditTag(tag: TagInfo) {
		editingTagId = tag.id;
		editTagName = tag.name;
		editTagPriority = String(tag.priority);
		editTagError = null;
		if (pendingTenantAction?.kind === 'update_tag' || inFlightTenantActionKind === 'update_tag') {
			dismissTenantPreview();
		}
	}

	function handlePreviewTagEdit(event: SubmitEvent) {
		event.preventDefault();
		if (!editingTagId || !canEditTags) return;
		editTagError = null;

		const nameErr = validateName(editTagName, 64, 'Tag name');
		if (nameErr !== null) {
			editTagError = nameErr;
			return;
		}
		const priorityParsed = parseBoundedIntegerInput(editTagPriority, {
			min: INT32_MIN,
			max: INT32_MAX
		});
		if (priorityParsed.status !== 'ok') {
			editTagError = 'Enter a whole integer priority.';
			return;
		}

		void runTenantPreview({
			kind: 'update_tag',
			tagId: editingTagId,
			name: editTagName.trim(),
			priority: priorityParsed.value,
			title: `Update tag "${editTagName.trim()}" (priority ${priorityParsed.value})`,
			confirmLabel: 'Confirm tag update',
			destructive: false
		});
	}

	function handlePreviewTagDelete(tag: TagInfo) {
		if (!canEditTags) return;
		void runTenantPreview({
			kind: 'delete_tag',
			tagId: tag.id,
			tagName: tag.name,
			title: `Delete tag "${tag.name}"`,
			confirmLabel: 'Confirm delete tag',
			destructive: true
		});
	}

	async function handleRefreshTenantPreview() {
		if (!pendingTenantAction) return;
		const tenantId = selectedTenantId;
		if (!tenantId) return;

		// If the operator edited the policy form or tag form after previewing, re-read their latest draft
		// only when the editor still targets the exact same policy/tag ID (W01-02).
		if (pendingTenantAction.kind === 'update_policy') {
			if (!selectedPolicy || selectedPolicy.id !== pendingTenantAction.policyId) {
				dismissTenantPreview();
				return;
			}
			const nameErr = validateName(editPolicyName, 128, 'Policy name');
			editPolicyNameError = nameErr;
			const built = familyDraftToDocument(family, editPolicyDraft);
			editPolicyErrors = built.ok ? {} : built.errors;
			if (nameErr !== null || !built.ok) return;
			await runTenantPreview({
				...pendingTenantAction,
				name: editPolicyName.trim(),
				document: built.document,
				title: `Update policy "${editPolicyName.trim()}"`
			});
			return;
		}

		if (pendingTenantAction.kind === 'update_tag') {
			if (editingTagId !== pendingTenantAction.tagId) {
				dismissTenantPreview();
				return;
			}
			const nameErr = validateName(editTagName, 64, 'Tag name');
			const priorityParsed = parseBoundedIntegerInput(editTagPriority, {
				min: INT32_MIN,
				max: INT32_MAX
			});
			if (nameErr !== null || priorityParsed.status !== 'ok') {
				editTagError = nameErr ?? 'Enter a whole integer priority.';
				return;
			}
			await runTenantPreview({
				...pendingTenantAction,
				name: editTagName.trim(),
				priority: priorityParsed.value,
				title: `Update tag "${editTagName.trim()}" (priority ${priorityParsed.value})`
			});
			return;
		}

		await runTenantPreview(pendingTenantAction);
	}

	async function handleCommitTenantPreview() {
		const tenantId = selectedTenantId;
		const action = pendingTenantAction;
		const preview = tenantPreview;
		if (!tenantId || !action || !preview || committingTenantPreview || tenantPreviewStale) return;
		if (
			!isTenantPreviewCompatible(action, {
				selectedPolicyId: selectedPolicy?.id ?? null,
				editingTagId
			})
		) {
			dismissTenantPreview();
			return;
		}

		committingTenantPreview = true;
		tenantPreviewError = null;
		tenantPreviewConflict = null;
		actionNotice = null;
		try {
			if (action.kind === 'update_policy') {
				const res = await consoleStore.api.updatePolicy(tenantId, action.policyId, {
					base_version: preview.policy_version ?? selectedPolicy?.version ?? 1,
					base_tenant_revision: preview.tenant_revision,
					base_global_version: preview.global_policy_version,
					name: action.name,
					document: action.document
				});
				if (consoleStore.selectedTenantId !== tenantId) return;
				dismissTenantPreview();
				actionNotice = `Saved "${res.policy.name}" (v${res.policy.version}). Recompiled ${res.compiled_devices} active device(s); ${res.changed_devices} changed.${keptText(res.kept_devices)}`;
				await loadTenantPolicyWorkspace(tenantId, res.policy.id);
			} else if (action.kind === 'delete_policy') {
				await consoleStore.api.deletePolicy(tenantId, action.policyId, {
					baseVersion: preview.policy_version ?? action.fallbackVersion,
					baseTenantRevision: preview.tenant_revision,
					baseGlobalVersion: preview.global_policy_version
				});
				if (consoleStore.selectedTenantId !== tenantId) return;
				dismissTenantPreview();
				selectedPolicy = null;
				actionNotice = `Deleted policy "${action.policyName}".`;
				await loadTenantPolicyWorkspace(tenantId);
			} else if (action.kind === 'assign_policy') {
				const res = await consoleStore.api.assignPolicy(tenantId, {
					policy_id: action.policyId,
					target: action.target,
					base_policy_version: preview.policy_version ?? action.fallbackPolicyVersion,
					base_tenant_revision: preview.tenant_revision,
					base_global_version: preview.global_policy_version
				});
				if (consoleStore.selectedTenantId !== tenantId) return;
				dismissTenantPreview();
				actionNotice = `Assigned policy to ${formatApiTarget(res.assignment.target, nameResolvers)}. Recompiled ${res.compiled_devices} active device(s); ${res.changed_devices} changed.${keptText(res.kept_devices)}`;
				await loadTenantPolicyWorkspace(tenantId);
			} else if (action.kind === 'unassign_policy') {
				await consoleStore.api.unassignPolicy(tenantId, action.assignmentId, {
					baseTenantRevision: preview.tenant_revision,
					baseGlobalVersion: preview.global_policy_version
				});
				if (consoleStore.selectedTenantId !== tenantId) return;
				dismissTenantPreview();
				actionNotice = 'Policy assignment removed.';
				await loadTenantPolicyWorkspace(tenantId);
			} else if (action.kind === 'update_tag') {
				const res = await consoleStore.api.updateTag(tenantId, action.tagId, {
					name: action.name,
					priority: action.priority,
					base_tenant_revision: preview.tenant_revision,
					base_global_version: preview.global_policy_version
				});
				if (consoleStore.selectedTenantId !== tenantId) return;
				editingTagId = null;
				dismissTenantPreview();
				actionNotice = `Updated tag "${res.tag.name}" (priority ${res.tag.priority}). Recompiled ${res.compiled_devices} active device(s); ${res.changed_devices} changed.${keptText(res.kept_devices)}`;
				await loadTenantPolicyWorkspace(tenantId);
			} else if (action.kind === 'delete_tag') {
				await consoleStore.api.deleteTag(tenantId, action.tagId, {
					baseTenantRevision: preview.tenant_revision,
					baseGlobalVersion: preview.global_policy_version
				});
				if (consoleStore.selectedTenantId !== tenantId) return;
				if (editingTagId === action.tagId) editingTagId = null;
				dismissTenantPreview();
				actionNotice = `Deleted tag "${action.tagName}".`;
				await loadTenantPolicyWorkspace(tenantId);
			}
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (error instanceof ConsoleApiError && error.status === 409) {
				tenantPreviewConflict = error.message;
			} else {
				tenantPreviewError =
					error instanceof ConsoleApiError ? error.message : 'Could not save policy change.';
			}
		} finally {
			committingTenantPreview = false;
		}
	}

	// ---- Global policy handlers (super_admin) ----

	async function loadGlobalPolicy() {
		const seq = ++globalLoadSeq;
		const wantedFamily = family;
		loadingGlobal = true;
		globalError = null;
		try {
			const info = await consoleStore.api.getGlobalPolicy(wantedFamily);
			if (seq !== globalLoadSeq || family !== wantedFamily) return;
			globalPolicy = info;
			globalDraft = documentToFamilyDraft(wantedFamily, info.document);
			globalDraftErrors = {};
			globalPreviewSeq += 1;
			loadingGlobalPreview = false;
			if (globalPreview !== null) {
				globalPreviewStale = true;
			}
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== globalLoadSeq) return;
			globalError =
				error instanceof ConsoleApiError
					? error.message
					: `Could not load global ${familyName} policy.`;
		} finally {
			if (seq === globalLoadSeq) loadingGlobal = false;
		}
	}

	async function handlePreviewGlobal(event?: SubmitEvent) {
		event?.preventDefault();
		if (!canEditGlobal || loadingGlobalPreview) return;
		globalError = null;
		globalPreviewConflict = null;
		globalPreviewCommitError = null;
		actionNotice = null;

		const wantedFamily = family;
		const built = familyDraftToDocument(wantedFamily, globalDraft);
		globalDraftErrors = built.ok ? {} : built.errors;
		if (!built.ok) return;

		const seq = ++globalPreviewSeq;
		loadingGlobalPreview = true;
		try {
			const preview = await consoleStore.api.previewGlobalPolicy(wantedFamily, {
				document: built.document
			});
			if (seq !== globalPreviewSeq || family !== wantedFamily) return;
			globalPreview = preview;
			globalPreviewDocument = built.document;
			const current = familyDraftToDocument(wantedFamily, globalDraft);
			globalPreviewStale = !current.ok || !samePolicyDocument(current.document, built.document);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== globalPreviewSeq || family !== wantedFamily) return;
			globalError =
				error instanceof ConsoleApiError ? error.message : 'Could not preview global policy.';
		} finally {
			if (seq === globalPreviewSeq) loadingGlobalPreview = false;
		}
	}

	async function handleCommitGlobal() {
		if (!globalPreview || !globalPreviewDocument || committingGlobalPreview || globalPreviewStale) {
			return;
		}
		const wantedFamily = family;
		committingGlobalPreview = true;
		globalPreviewConflict = null;
		globalPreviewCommitError = null;
		actionNotice = null;
		try {
			const res = await consoleStore.api.updateGlobalPolicy(wantedFamily, {
				base_version: globalPreview.current_version,
				document: globalPreviewDocument
			});
			if (family !== wantedFamily) return;
			globalPolicy = res.policy;
			globalDraft = documentToFamilyDraft(wantedFamily, res.policy.document);
			dismissGlobalPreview();
			actionNotice = `Saved global ${familyName} policy (v${res.policy.version}, platform global revision v${res.policy.global_policy_version}). Cross-tenant recompilation will update devices automatically.`;
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (error instanceof ConsoleApiError && error.status === 409) {
				globalPreviewConflict = error.message;
			} else {
				globalPreviewCommitError =
					error instanceof ConsoleApiError ? error.message : 'Could not save global policy.';
			}
		} finally {
			committingGlobalPreview = false;
		}
	}

	function handleTabKeydown(event: KeyboardEvent, index: number) {
		const count = visibleTabs.length;
		if (count <= 1) return;
		let nextIndex: number | null = null;
		if (event.key === 'ArrowRight') nextIndex = (index + 1) % count;
		else if (event.key === 'ArrowLeft') nextIndex = (index - 1 + count) % count;
		else if (event.key === 'Home') nextIndex = 0;
		else if (event.key === 'End') nextIndex = count - 1;
		if (nextIndex === null) return;
		event.preventDefault();
		const target = visibleTabs[nextIndex];
		if (!target) return;
		activeTab = target.id;
		document.getElementById(`policies-tab-${target.id}`)?.focus();
	}
</script>

<svelte:head>
	<title>Policies · OwnRMM</title>
</svelte:head>

{#if consoleStore.status === 'signed_in' && session}
	<ConsoleShell current="/policies">
		<div class="heading-row">
			<div>
				<h1>{familyName} policies</h1>
				<p class="text-muted">
					Edit policy at each cascade level (global, tenant, site, ring, tag, device), manage tenant
					tags, and preview every change with full provenance before saving.
				</p>
			</div>
			<div class="row-actions heading-controls">
				{#if visibleTabs.length > 0}
					<div class="field compact-select">
						<label for="policy-family">Policy family</label>
						<select
							id="policy-family"
							value={family}
							disabled={isBusy}
							onchange={(event) => switchFamily(parsePolicyFamily(event.currentTarget.value))}
						>
							{#each POLICY_FAMILIES as known (known.id)}
								<option value={known.id}>{known.name}</option>
							{/each}
						</select>
					</div>
				{/if}
				{#if selectedTenantId && canViewTenant}
					<button
						type="button"
						class="button"
						disabled={loadingTenant}
						onclick={() => void loadTenantPolicyWorkspace(selectedTenantId)}
					>
						Refresh
					</button>
				{/if}
			</div>
		</div>

		{#if family === WINDOWS_UPDATE_FAMILY}
			<AgentsNotice tenantId={effectiveTab === 'global' ? null : selectedTenantId}>
				{#snippet more()}
					To approve, hold or decline a single update, open <a href={resolve('/updates')}>
						Updates
					</a>.
				{/snippet}
			</AgentsNotice>
		{/if}

		{#if isTenantArchived && effectiveTab !== 'global'}
			<div class="notice notice-info" role="status">
				This tenant is archived. Policies, assignments, and tags are read-only (MT-7).
			</div>
		{/if}

		{#if actionError}
			<div class="notice notice-critical" role="alert">{actionError}</div>
		{/if}
		{#if actionNotice}
			<div class="notice notice-ok" role="status">{actionNotice}</div>
		{/if}
		{#if tenantError}
			<div class="notice notice-critical" role="alert">{tenantError}</div>
		{/if}

		{#if visibleTabs.length === 0}
			<section class="panel">
				<p class="text-muted">Select a tenant from the top bar to view or manage policies.</p>
			</section>
		{:else}
			<div class="tabs" role="tablist" aria-label="Policy sections">
				{#each visibleTabs as tab, index (tab.id)}
					<button
						id={`policies-tab-${tab.id}`}
						type="button"
						class="tab"
						role="tab"
						aria-selected={effectiveTab === tab.id}
						aria-controls={`policies-tabpanel-${tab.id}`}
						tabindex={effectiveTab === tab.id ? 0 : -1}
						onclick={() => {
							activeTab = tab.id;
						}}
						onkeydown={(event) => handleTabKeydown(event, index)}
					>
						{tab.label}
					</button>
				{/each}
			</div>

			{#if pendingTenantAction && tenantPreview && effectiveTab !== 'global' && effectiveTab !== 'protection'}
				<PolicyPreviewPanel
					actionTitle={pendingTenantAction.title}
					confirmLabel={pendingTenantAction.confirmLabel}
					destructive={pendingTenantAction.destructive}
					{tenantPreview}
					tenantId={selectedTenantId}
					canSignExceptions={canSignTenantExceptions}
					{family}
					showsBoth={pendingTenantAction.kind === 'update_tag' ||
						pendingTenantAction.kind === 'delete_tag'}
					resolvers={nameResolvers}
					stale={tenantPreviewStale}
					conflictMessage={tenantPreviewConflict}
					commitError={tenantPreviewError}
					committing={committingTenantPreview}
					refreshing={loadingTenantPreview}
					idPrefix="tenant-policy-preview"
					onconfirm={() => void handleCommitTenantPreview()}
					onrefresh={() => void handleRefreshTenantPreview()}
					ondismiss={dismissTenantPreview}
				/>
			{/if}

			{#if effectiveTab === 'policies' && selectedTenantId}
				<div
					id="policies-tabpanel-policies"
					role="tabpanel"
					aria-labelledby="policies-tab-policies"
					class="section-grid"
				>
					<section class="panel section-grid" aria-labelledby="tenant-policies-list-heading">
						<div class="heading-row">
							<div>
								<h2 id="tenant-policies-list-heading">Tenant {familyName} policies</h2>
								<p class="field-hint">
									A policy document becomes active once assigned to a tenant, site, ring, tag, or
									device slot in the Assignments tab.
								</p>
							</div>
							{#if canEditTenant}
								<button
									type="button"
									class="button button-primary"
									onclick={() => {
										showCreatePolicy = !showCreatePolicy;
										newPolicyNameError = null;
										newPolicyErrors = {};
									}}
								>
									{showCreatePolicy ? 'Close new policy form' : 'New policy'}
								</button>
							{/if}
						</div>

						{#if showCreatePolicy && canEditTenant}
							<form
								class="sub-panel section-grid"
								onsubmit={handleCreatePolicy}
								novalidate
								aria-labelledby="create-policy-heading"
							>
								<h3 id="create-policy-heading">Create {familyName} policy</h3>
								<div class="field narrow-field">
									<label for="new-policy-name">Policy name</label>
									<input
										id="new-policy-name"
										type="text"
										maxlength="128"
										placeholder="e.g. Clinic Standard Baseline"
										aria-invalid={newPolicyNameError ? 'true' : undefined}
										aria-describedby={newPolicyNameError ? 'new-policy-name-error' : undefined}
										bind:value={newPolicyName}
									/>
									{#if newPolicyNameError}
										<p id="new-policy-name-error" class="field-error" role="alert">
											{newPolicyNameError}
										</p>
									{/if}
								</div>

								<PolicyFamilyForm
									{family}
									bind:draft={newPolicyDraft}
									errors={newPolicyErrors}
									disabled={creatingPolicy}
									idPrefix="create-policy"
								/>

								<div class="row-actions">
									<button type="submit" class="button button-primary" disabled={creatingPolicy}>
										{creatingPolicy ? 'Creating…' : 'Create policy'}
									</button>
									<button
										type="button"
										class="button"
										disabled={creatingPolicy}
										onclick={() => {
											showCreatePolicy = false;
										}}
									>
										Cancel
									</button>
								</div>
							</form>
						{/if}

						{#if loadingTenant && policies.length === 0}
							<p class="text-muted" role="status">Loading policies…</p>
						{:else if policies.length === 0}
							<p class="text-muted">
								No custom {familyName} policies exist in this tenant yet. All devices currently inherit
								built-in floors and any global default policy.
							</p>
						{:else}
							<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
							<div
								class="table-scroll"
								role="region"
								aria-labelledby="tenant-policies-list-heading"
								tabindex="0"
							>
								<table class="data-table">
									<thead>
										<tr>
											<th scope="col">Name</th>
											<th scope="col" class="numeric">Version</th>
											<th scope="col" class="numeric">Assignments</th>
											<th scope="col">Updated</th>
											<th scope="col">Action</th>
										</tr>
									</thead>
									<tbody>
										{#each policies as policy (policy.id)}
											{const assignCount = $derived(
												assignments.filter((a) => a.policy_id === policy.id).length
											)}
											<tr aria-selected={selectedPolicy?.id === policy.id}>
												<th scope="row">{policy.name}</th>
												<td class="numeric"><code>v{policy.version}</code></td>
												<td class="numeric">{assignCount}</td>
												<td>{formatDateTime(policy.updated_ms)}</td>
												<td>
													<button
														type="button"
														class="button"
														onclick={() => {
															dismissTenantPreview();
															void loadPolicyDetail(selectedTenantId, policy.id);
														}}
													>
														{selectedPolicy?.id === policy.id ? 'Selected' : 'Inspect & edit'}
													</button>
												</td>
											</tr>
										{/each}
									</tbody>
								</table>
							</div>

							{#if policiesNextCursor}
								<div>
									<button type="button" class="button" onclick={() => void loadMorePolicies()}>
										Load more policies
									</button>
								</div>
							{/if}
						{/if}
					</section>

					{#if loadingSelectedPolicy}
						<p class="text-muted" role="status">Loading policy document…</p>
					{:else if selectedPolicy}
						<section class="panel section-grid" aria-labelledby="selected-policy-heading">
							<div class="heading-row">
								<div>
									<h2 id="selected-policy-heading">
										{selectedPolicy.name}
										<span class="badge badge-info">v{selectedPolicy.version}</span>
									</h2>
									<p class="field-hint">
										Policy ID <code>{selectedPolicy.id}</code> · {countFamilyOverrides(
											family,
											selectedPolicy.document
										)} configured override(s) · Tenant revision
										<code>r{selectedPolicy.tenant_revision}</code>
									</p>
								</div>
								{#if canEditTenant}
									<div class="row-actions">
										<button
											type="button"
											class="button button-danger"
											disabled={loadingTenantPreview || committingTenantPreview}
											onclick={() => selectedPolicy && handlePreviewPolicyDelete(selectedPolicy)}
										>
											Preview delete
										</button>
									</div>
								{/if}
							</div>

							<UpdateWarnings
								warnings={selectedPolicy.warnings}
								title="What to know about this policy as it is saved:"
								testId="selected-policy-warnings"
							/>

							{#if selectedPolicyAssignments.length > 0}
								<div class="notice notice-info">
									Assigned to:
									{#each selectedPolicyAssignments as a, idx (a.id)}
										{idx > 0 ? ', ' : ' '}<strong>
											{formatApiTarget(a.target, nameResolvers)}
										</strong>
									{/each}
								</div>
							{:else}
								<p class="field-hint">
									Not currently assigned to any cascade target. Assign it in the Assignments tab to
									apply it to devices.
								</p>
							{/if}

							<form class="section-grid" onsubmit={handlePreviewPolicyEdit} novalidate>
								<div class="field narrow-field">
									<label for="edit-policy-name">Policy name</label>
									<input
										id="edit-policy-name"
										type="text"
										maxlength="128"
										disabled={!canEditTenant || loadingTenantPreview}
										aria-invalid={editPolicyNameError ? 'true' : undefined}
										aria-describedby={editPolicyNameError ? 'edit-policy-name-error' : undefined}
										bind:value={editPolicyName}
										oninput={() => {
											if (pendingTenantAction?.kind === 'update_policy') {
												tenantPreviewStale = true;
											}
										}}
									/>
									{#if editPolicyNameError}
										<p id="edit-policy-name-error" class="field-error" role="alert">
											{editPolicyNameError}
										</p>
									{/if}
								</div>

								<PolicyFamilyForm
									{family}
									bind:draft={editPolicyDraft}
									errors={editPolicyErrors}
									disabled={!canEditTenant || loadingTenantPreview}
									idPrefix="edit-policy"
									onchange={() => {
										if (pendingTenantAction?.kind === 'update_policy') {
											tenantPreviewStale = true;
										}
									}}
								/>

								{#if canEditTenant}
									<div class="row-actions">
										<button
											type="submit"
											class="button button-primary"
											disabled={loadingTenantPreview || committingTenantPreview}
										>
											{loadingTenantPreview ? 'Generating preview…' : 'Preview changes'}
										</button>
									</div>
								{/if}
							</form>
						</section>
					{/if}
				</div>
			{/if}

			{#if effectiveTab === 'assignments' && selectedTenantId}
				<div
					id="policies-tabpanel-assignments"
					role="tabpanel"
					aria-labelledby="policies-tab-assignments"
					class="section-grid"
				>
					{#if canEditTenant}
						<section class="panel section-grid" aria-labelledby="assign-policy-heading">
							<div>
								<h2 id="assign-policy-heading">Assign policy to a cascade level</h2>
								<p class="field-hint">
									Cascade order: Built-in &rarr; Global &rarr; Tenant &rarr; Site &rarr; Ring &rarr;
									Tags (ascending priority) &rarr; Device (MT-50, MT-52). Each target holds at most
									one {familyName} policy (MT-51).
								</p>
							</div>

							{#if assignFormError}
								<div class="notice notice-critical" role="alert">{assignFormError}</div>
							{/if}

							<form class="inline-form" onsubmit={handlePreviewAssign} novalidate>
								<div class="field">
									<label for="assign-level">Cascade level</label>
									<select id="assign-level" bind:value={assignLevel}>
										<option value="tenant">Tenant (all devices in tenant)</option>
										<option value="site">Site</option>
										<option value="ring">Update ring</option>
										<option value="tag">Tag</option>
										<option value="device">Single device</option>
									</select>
								</div>

								{#if assignLevel === 'site'}
									<div class="field">
										<label for="assign-site-target">Target site</label>
										<select id="assign-site-target" bind:value={assignSiteId}>
											{#if sites.length === 0}
												<option value="">No sites in tenant</option>
											{:else}
												{#each sites as site (site.id)}
													<option value={site.id}>{site.name}</option>
												{/each}
											{/if}
										</select>
									</div>
								{:else if assignLevel === 'ring'}
									<div class="field">
										<label for="assign-ring-target">Target ring</label>
										<select id="assign-ring-target" bind:value={assignRing}>
											<option value="canary">Canary</option>
											<option value="standard">Standard</option>
											<option value="critical">Critical</option>
										</select>
									</div>
								{:else if assignLevel === 'tag'}
									<div class="field">
										<label for="assign-tag-target">Target tag</label>
										<select id="assign-tag-target" bind:value={assignTagId}>
											{#if tags.length === 0}
												<option value="">No tags created yet</option>
											{:else}
												{#each tags as tag (tag.id)}
													<option value={tag.id}>{tag.name} (priority {tag.priority})</option>
												{/each}
											{/if}
										</select>
									</div>
								{:else if assignLevel === 'device'}
									<div class="field">
										<label for="assign-device-target">Target device</label>
										<select id="assign-device-target" bind:value={assignDeviceId}>
											{#if activeDevices.length === 0}
												<option value="">No active devices in tenant</option>
											{:else}
												{#each activeDevices as dev (dev.id)}
													<option value={dev.id}>
														{dev.hostname ?? `Unnamed (${shortId(dev.id)})`}
													</option>
												{/each}
											{/if}
										</select>
									</div>
								{/if}

								<div class="field">
									<label for="assign-policy-select">Policy</label>
									<select id="assign-policy-select" bind:value={assignPolicyId}>
										{#if policies.length === 0}
											<option value="">No policies created yet</option>
										{:else}
											{#each policies as policy (policy.id)}
												<option value={policy.id}>{policy.name} (v{policy.version})</option>
											{/each}
										{/if}
									</select>
								</div>

								<div class="form-button-cell">
									<button
										type="submit"
										class="button button-primary"
										disabled={loadingTenantPreview ||
											committingTenantPreview ||
											policies.length === 0}
									>
										{loadingTenantPreview ? 'Previewing…' : 'Preview assignment'}
									</button>
								</div>
							</form>
						</section>
					{/if}

					<section class="panel section-grid" aria-labelledby="current-assignments-heading">
						<div class="heading-row">
							<h2 id="current-assignments-heading">Current assignments</h2>
							<div class="field compact-select">
								<label for="assignment-level-filter">Filter level</label>
								<select id="assignment-level-filter" bind:value={assignmentLevelFilter}>
									<option value="">All levels</option>
									<option value="tenant">Tenant</option>
									<option value="site">Site</option>
									<option value="ring">Ring</option>
									<option value="tag">Tag</option>
									<option value="device">Device</option>
								</select>
							</div>
						</div>

						{#if filteredAssignments.length === 0}
							<p class="text-muted">No {familyName} policy assignments match the current filter.</p>
						{:else}
							<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
							<div
								class="table-scroll"
								role="region"
								aria-labelledby="current-assignments-heading"
								tabindex="0"
							>
								<table class="data-table">
									<thead>
										<tr>
											<th scope="col">Level</th>
											<th scope="col">Target</th>
											<th scope="col">Policy</th>
											<th scope="col">Assigned</th>
											{#if canEditTenant}
												<th scope="col">Action</th>
											{/if}
										</tr>
									</thead>
									<tbody>
										{#each filteredAssignments as assignment (assignment.id)}
											{const policySummary = $derived(
												policies.find((p) => p.id === assignment.policy_id)
											)}
											<tr>
												<td>
													<span class={badgeClass(policyLevelTone(assignment.target.level))}>
														{policyLevelLabel(assignment.target.level)}
													</span>
												</td>
												<th scope="row">
													{#if assignment.target.level === 'device'}
														<a
															href={resolve('/devices/[tenantId]/[deviceId]', {
																tenantId: selectedTenantId,
																deviceId: assignment.target.device_id
															})}
														>
															{formatApiTarget(assignment.target, nameResolvers)}
														</a>
													{:else}
														{formatApiTarget(assignment.target, nameResolvers)}
													{/if}
												</th>
												<td>
													{policySummary
														? `${policySummary.name} (v${policySummary.version})`
														: shortId(assignment.policy_id)}
												</td>
												<td>{formatDateTime(assignment.assigned_ms)}</td>
												{#if canEditTenant}
													<td>
														<button
															type="button"
															class="button button-danger"
															disabled={loadingTenantPreview || committingTenantPreview}
															onclick={() => handlePreviewUnassign(assignment)}
														>
															Preview unassign
														</button>
													</td>
												{/if}
											</tr>
										{/each}
									</tbody>
								</table>
							</div>

							{#if assignmentsNextCursor}
								<div>
									<button type="button" class="button" onclick={() => void loadMoreAssignments()}>
										Load more assignments
									</button>
								</div>
							{/if}
						{/if}
					</section>
				</div>
			{/if}

			{#if effectiveTab === 'tags' && selectedTenantId}
				<div
					id="policies-tabpanel-tags"
					role="tabpanel"
					aria-labelledby="policies-tab-tags"
					class="section-grid"
				>
					{#if canEditTags}
						<section class="panel section-grid" aria-labelledby="create-tag-heading">
							<div>
								<h2 id="create-tag-heading">Create tenant tag</h2>
								<p class="field-hint">
									Tags have a unique integer cascade priority within the tenant (MT-4, MT-52).
									Higher priority numbers apply later in the cascade and override lower-priority
									tags unless locked.
								</p>
							</div>
							{#if newTagError}
								<div class="notice notice-critical" role="alert">{newTagError}</div>
							{/if}
							<form class="inline-form" onsubmit={handleCreateTag} novalidate>
								<div class="field">
									<label for="new-tag-name">Tag name</label>
									<input
										id="new-tag-name"
										type="text"
										maxlength="64"
										placeholder="e.g. Lab Workstations"
										bind:value={newTagName}
									/>
								</div>
								<div class="field">
									<label for="new-tag-priority">Cascade priority</label>
									<input
										id="new-tag-priority"
										type="number"
										inputmode="numeric"
										step="1"
										bind:value={newTagPriority}
									/>
								</div>
								<div class="form-button-cell">
									<button type="submit" class="button button-primary" disabled={creatingTag}>
										{creatingTag ? 'Creating…' : 'Create tag'}
									</button>
								</div>
							</form>
						</section>
					{/if}

					{#if editingTagId && canEditTags}
						<section class="panel section-grid" aria-labelledby="edit-tag-heading">
							<h2 id="edit-tag-heading">Edit tag</h2>
							{#if editTagError}
								<div class="notice notice-critical" role="alert">{editTagError}</div>
							{/if}
							<form class="inline-form" onsubmit={handlePreviewTagEdit} novalidate>
								<div class="field">
									<label for="edit-tag-name">Tag name</label>
									<input
										id="edit-tag-name"
										type="text"
										maxlength="64"
										bind:value={editTagName}
										oninput={() => {
											if (pendingTenantAction?.kind === 'update_tag') {
												tenantPreviewStale = true;
											}
										}}
									/>
								</div>
								<div class="field">
									<label for="edit-tag-priority">Cascade priority</label>
									<input
										id="edit-tag-priority"
										type="number"
										inputmode="numeric"
										step="1"
										bind:value={editTagPriority}
										oninput={() => {
											if (pendingTenantAction?.kind === 'update_tag') {
												tenantPreviewStale = true;
											}
										}}
									/>
								</div>
								<div class="form-button-cell row-actions">
									<button
										type="submit"
										class="button button-primary"
										disabled={loadingTenantPreview || committingTenantPreview}
									>
										Preview tag update
									</button>
									<button
										type="button"
										class="button"
										onclick={() => {
											editingTagId = null;
											if (
												pendingTenantAction?.kind === 'update_tag' ||
												inFlightTenantActionKind === 'update_tag'
											) {
												dismissTenantPreview();
											}
										}}
									>
										Cancel
									</button>
								</div>
							</form>
						</section>
					{/if}

					<section class="panel section-grid" aria-labelledby="tenant-tags-heading">
						<h2 id="tenant-tags-heading">Tenant tags (ordered by cascade priority)</h2>
						{#if tags.length === 0}
							<p class="text-muted">No tags exist in this tenant yet.</p>
						{:else}
							<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
							<div
								class="table-scroll"
								role="region"
								aria-labelledby="tenant-tags-heading"
								tabindex="0"
							>
								<table class="data-table">
									<thead>
										<tr>
											<th scope="col">Name</th>
											<th scope="col" class="numeric">Priority</th>
											<th scope="col">Created</th>
											{#if canEditTags}
												<th scope="col">Actions</th>
											{/if}
										</tr>
									</thead>
									<tbody>
										{#each tags as tag (tag.id)}
											<tr aria-selected={editingTagId === tag.id}>
												<th scope="row">{tag.name}</th>
												<td class="numeric"><code>{tag.priority}</code></td>
												<td>{formatDateTime(tag.created_ms)}</td>
												{#if canEditTags}
													<td>
														<div class="row-actions">
															<button
																type="button"
																class="button"
																onclick={() => startEditTag(tag)}
															>
																Edit
															</button>
															<button
																type="button"
																class="button button-danger"
																disabled={loadingTenantPreview || committingTenantPreview}
																onclick={() => handlePreviewTagDelete(tag)}
															>
																Preview delete
															</button>
														</div>
													</td>
												{/if}
											</tr>
										{/each}
									</tbody>
								</table>
							</div>

							{#if tagsNextCursor}
								<div>
									<button type="button" class="button" onclick={() => void loadMoreTags()}>
										Load more tags
									</button>
								</div>
							{/if}
						{/if}
					</section>
				</div>
			{/if}

			{#if effectiveTab === 'protection' && selectedTenantId}
				<div
					id="policies-tabpanel-protection"
					role="tabpanel"
					aria-labelledby="policies-tab-protection"
					class="section-grid"
				>
					<ProtectionFloorPanel
						tenantId={selectedTenantId}
						canManageExceptions={canSignTenantExceptions}
						canSignPcStatements={canEditTenant}
					/>
				</div>
			{/if}

			{#if effectiveTab === 'global' && canEditGlobal}
				<div
					id="policies-tabpanel-global"
					role="tabpanel"
					aria-labelledby="policies-tab-global"
					class="section-grid"
				>
					{#if globalError}
						<div class="notice notice-critical" role="alert">{globalError}</div>
					{/if}

					{#if globalPreview}
						<PolicyPreviewPanel
							actionTitle={`Save global ${familyName} default policy`}
							{family}
							confirmLabel="Confirm & save global policy"
							{globalPreview}
							stale={globalPreviewStale}
							conflictMessage={globalPreviewConflict}
							commitError={globalPreviewCommitError}
							committing={committingGlobalPreview}
							refreshing={loadingGlobalPreview}
							idPrefix="global-policy-preview"
							onconfirm={() => void handleCommitGlobal()}
							onrefresh={() => void handlePreviewGlobal()}
							ondismiss={dismissGlobalPreview}
						/>
					{/if}

					<section class="panel section-grid" aria-labelledby="global-policy-heading">
						<div class="heading-row">
							<div>
								<h2 id="global-policy-heading">Global default {familyName} policy</h2>
								<p class="text-muted">
									Applies to every device across every tenant above built-in floors (MT-50). Changes
									are judged setting-by-setting for weakening (MT-63) and recompiled asynchronously
									across tenants (MT-86, P2.5g).
								</p>
							</div>
							<button
								type="button"
								class="button"
								disabled={loadingGlobal}
								onclick={() => void loadGlobalPolicy()}
							>
								Refresh global policy
							</button>
						</div>

						{#if loadingGlobal && !globalPolicy}
							<p class="text-muted" role="status">Loading global {familyName} policy…</p>
						{:else if globalPolicy}
							<dl class="kv-grid">
								<div class="kv-item">
									<dt class="kv-label">Document version</dt>
									<dd class="kv-value">
										<code>
											{globalPolicy.version === 0 ? 'Unsaved (v0)' : `v${globalPolicy.version}`}
										</code>
									</dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">Platform global revision</dt>
									<dd class="kv-value"><code>v{globalPolicy.global_policy_version}</code></dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">Built-in baseline version</dt>
									<dd class="kv-value"><code>v{globalPolicy.builtin_policy_version}</code></dd>
								</div>
								<div class="kv-item">
									<dt class="kv-label">Last updated</dt>
									<dd class="kv-value">{formatDateTime(globalPolicy.updated_ms)}</dd>
								</div>
							</dl>

							<UpdateWarnings
								warnings={globalPolicy.warnings}
								title="What to know about the global policy as it is saved:"
							/>

							<form class="section-grid" onsubmit={handlePreviewGlobal} novalidate>
								<PolicyFamilyForm
									{family}
									bind:draft={globalDraft}
									errors={globalDraftErrors}
									disabled={loadingGlobalPreview || committingGlobalPreview}
									idPrefix="global-policy"
									onchange={() => {
										if (globalPreview) globalPreviewStale = true;
									}}
								/>
								<div class="row-actions">
									<button
										type="submit"
										class="button button-primary"
										disabled={loadingGlobalPreview || committingGlobalPreview}
									>
										{loadingGlobalPreview ? 'Generating preview…' : 'Preview global changes'}
									</button>
								</div>
							</form>
						{/if}
					</section>
				</div>
			{/if}
		{/if}
	</ConsoleShell>
{:else if consoleStore.status === 'loading'}
	<main class="loading-shell" data-ready={ready}>
		<p class="text-muted" role="status">Checking your session…</p>
	</main>
{:else}
	<SignInView />
{/if}

<style>
	.heading-row {
		display: flex;
		flex-wrap: wrap;
		align-items: start;
		justify-content: space-between;
		gap: 1rem;
	}

	h1 {
		font-size: 2rem;
		font-weight: 700;
		line-height: 1.2;
		margin: 0 0 0.25rem;
	}

	h2 {
		font-size: 1.25rem;
		font-weight: 650;
		margin: 0;
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.5rem;
	}

	h3 {
		font-size: 1.0625rem;
		font-weight: 650;
		margin: 0;
	}

	.section-grid {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 1.25rem;
		min-width: 0;
	}

	.sub-panel {
		padding: 1rem;
		border: 1px solid var(--line-strong);
		border-radius: var(--radius-panel);
		background-color: var(--surface);
	}

	.row-actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.5rem;
	}

	.heading-controls {
		align-items: end;
	}

	.narrow-field {
		max-width: 28rem;
	}

	.compact-select {
		min-width: 11rem;
	}

	.inline-form {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 14rem), 1fr));
		align-items: end;
		gap: 0.875rem;
		min-width: 0;
	}

	.form-button-cell {
		display: flex;
		align-items: end;
	}

	.loading-shell {
		min-height: 100dvh;
		display: grid;
		place-items: center;
		padding: 2rem;
	}
</style>
