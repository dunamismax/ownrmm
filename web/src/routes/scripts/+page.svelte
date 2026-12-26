<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import type {
		CreatedSigningRequest,
		CreateScriptRequest,
		CreateScriptVersionRequest,
		DeviceSummary,
		Interpreter,
		JobSummary,
		OsFamily,
		ParameterType,
		ScriptInfo,
		ScriptLibrary,
		ScriptParameter,
		ScriptVersionInfo,
		TenantSigningInfo
	} from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import ConsoleShell from '#lib/console/ConsoleShell.svelte';
	import {
		badgeClass,
		compatibleOsFamilies,
		deviceStatus,
		formatBytes,
		formatDateTime,
		generateRequestId,
		interpreterLabel,
		isAgentRemoved,
		jobAgentRemovedMessage,
		osFamilyLabel,
		parseBoundedIntegerInput,
		shortId,
		validateScriptParameterValue,
		type NumericInputValue
	} from '#lib/console/format.ts';
	import {
		canEditGlobalLibrary,
		canEditTenantLibrary,
		canCancelJob,
		canManageSigningKeys,
		canSetTerminalPolicy,
		canReadGlobalScriptLibrary,
		canReadScriptLibrary,
		canRunLibraryScript,
		canRunUnapprovedOrAdHoc
	} from '#lib/console/permissions.ts';
	import { canSignRuns, SIGNED_EXPIRES_IN_S, withoutSecrets } from '#lib/console/signing.ts';
	import SigningKeysPanel from '#lib/console/signing/SigningKeysPanel.svelte';
	import TechnicianTerminals from '#lib/console/terminal/TechnicianTerminals.svelte';
	import SignRunPanel from '#lib/console/signing/SignRunPanel.svelte';
	import SignInView from '#lib/console/SignInView.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	type ParamDraft = {
		key: number;
		name: string;
		type: ParameterType;
		description: string;
		required: boolean;
		secret: boolean;
		defaultValue: string;
		min: NumericInputValue;
		max: NumericInputValue;
		maxLen: NumericInputValue;
		choices: string;
	};

	const ALL_INTERPRETERS: ReadonlyArray<Interpreter> = [
		'powershell',
		'cmd',
		'bash',
		'sh',
		'zsh',
		'python3',
		'osascript'
	];

	let ready = $state(false);
	let activeLibrary = $state<ScriptLibrary>('tenant');

	// Scripts list
	let scripts = $state<ScriptInfo[]>([]);
	let scriptsNextCursor = $state<string | null>(null);
	let loadingScripts = $state(false);
	let scriptsError = $state<string | null>(null);

	// Selected script & versions
	let selectedScript = $state<ScriptInfo | null>(null);
	let versions = $state<ScriptVersionInfo[]>([]);
	let versionsNextCursor = $state<number | null>(null);
	let loadingVersions = $state(false);
	let versionsError = $state<string | null>(null);
	let selectedVersionId = $state<string | null>(null);

	// Approval / archive actions
	let actionNotice = $state<string | null>(null);
	let actionError = $state<string | null>(null);
	let togglingApprovalId = $state<string | null>(null);
	let archiveDialog: HTMLDialogElement | undefined = $state();
	let archivingScript = $state(false);

	// Create new script / new version editor
	let editorMode = $state<'closed' | 'create_script' | 'create_version'>('closed');
	let draftName = $state('');
	let draftDescription = $state('');
	let draftInterpreter = $state<Interpreter>('powershell');
	let draftOsFamilies = $state<OsFamily[]>(['windows']);
	let draftBody = $state('');
	let draftTimeoutS = $state<NumericInputValue>('300');
	let draftOutputCap = $state<NumericInputValue>('262144');
	let draftParams = $state<ParamDraft[]>([]);
	let savingDraft = $state(false);
	let draftError = $state<string | null>(null);
	let nextParamKey = 1;

	// Run library script state
	let tenantDevices = $state<DeviceSummary[]>([]);
	let loadingDevices = $state(false);
	let selectedDeviceIds = $state<string[]>([]);
	let paramValues = $state<Record<string, string>>({});
	let runTimeoutOverride = $state<NumericInputValue>('');
	let runOutputCapOverride = $state<NumericInputValue>('');
	let runExpiresInS = $state<NumericInputValue>('86400');
	let runningScript = $state(false);
	let runError = $state<string | null>(null);
	let createdJobs = $state<JobSummary[]>([]);

	// Signed runs (MT-163, MT-164)
	let signing = $state<TenantSigningInfo | null>(null);
	let signingFailed = $state(false);
	let signingRequest = $state<CreatedSigningRequest | null>(null);
	let signingLoadSeq = 0;

	let scriptsLoadSeq = 0;
	let versionsLoadSeq = 0;
	let devicesLoadSeq = 0;

	const session = $derived(consoleStore.session);
	const signable = $derived(canSignRuns(signing, Date.now()));
	const signedOnly = $derived(signing?.signed_script_mode ?? false);
	let withoutSignature = $state(false);
	/** SI-48: a run that will be signed asks for no secret here. */
	const forSigning = $derived(signedOnly || (signable && !withoutSignature));
	const selectedTenantId = $derived(consoleStore.selectedTenantId);
	const selectedTenant = $derived(consoleStore.selectedTenant);
	const isTenantArchived = $derived(selectedTenant?.archived ?? false);

	const canReadTenant = $derived(canReadScriptLibrary(session, selectedTenantId));
	const canReadGlobal = $derived(canReadGlobalScriptLibrary(session));
	/** Until it is known how this tenant runs scripts, there is no form: it would ask for a secret it must not have. */
	const signingUnknown = $derived(selectedTenantId !== null && canReadTenant && signing === null);
	const canReadAny = $derived(canReadTenant || canReadGlobal);
	const effectiveLibrary = $derived<ScriptLibrary | null>(
		activeLibrary === 'tenant' && canReadTenant
			? 'tenant'
			: activeLibrary === 'global' && canReadGlobal
				? 'global'
				: canReadTenant
					? 'tenant'
					: canReadGlobal
						? 'global'
						: null
	);

	const canEditCurrentLibrary = $derived(
		effectiveLibrary === 'global'
			? canEditGlobalLibrary(session)
			: canEditTenantLibrary(session, selectedTenantId, isTenantArchived)
	);

	const selectedVersion = $derived(
		versions.find((v) => v.id === selectedVersionId) ?? versions[0] ?? null
	);

	const canRunSelectedVersion = $derived(
		selectedVersion !== null &&
			selectedTenantId !== null &&
			!isTenantArchived &&
			canRunLibraryScript(session, selectedTenantId, isTenantArchived) &&
			(selectedVersion.approved_for_technicians ||
				canRunUnapprovedOrAdHoc(session, selectedTenantId, isTenantArchived))
	);

	const allowedOsForDraft = $derived(compatibleOsFamilies(draftInterpreter));

	onMount(() => {
		ready = true;
		void consoleStore.ensureLoaded({ forceCheck: true });
	});

	// Preselect device from `?deviceId=...` when present.
	$effect(() => {
		const requested = page.url.searchParams.get('deviceId');
		if (
			requested &&
			tenantDevices.some(
				(d) => d.id === requested && d.revoked_ms === null && !isAgentRemoved(d)
			) &&
			selectedDeviceIds.length === 0
		) {
			selectedDeviceIds = [requested];
		}
	});

	// Reset and load script list when library, tenant, or auth changes.
	$effect(() => {
		if (consoleStore.status !== 'signed_in') {
			scriptsLoadSeq += 1;
			versionsLoadSeq += 1;
			devicesLoadSeq += 1;
			scripts = [];
			scriptsNextCursor = null;
			selectedScript = null;
			versions = [];
			versionsNextCursor = null;
			selectedVersionId = null;
			tenantDevices = [];
			selectedDeviceIds = [];
			paramValues = {};
			createdJobs = [];
			editorMode = 'closed';
			actionNotice = null;
			actionError = null;
			runError = null;
			return;
		}
		const library = effectiveLibrary;
		const tenantId = selectedTenantId;
		selectedScript = null;
		versions = [];
		versionsNextCursor = null;
		selectedVersionId = null;
		editorMode = 'closed';
		actionNotice = null;
		actionError = null;
		runError = null;
		createdJobs = [];

		if (library === null) {
			scripts = [];
			scriptsNextCursor = null;
			return;
		}
		if (library === 'tenant' && !tenantId) {
			scripts = [];
			scriptsNextCursor = null;
			return;
		}
		void loadScripts(library, tenantId);
	});

	// Load active tenant devices for the Run Script target selector.
	$effect(() => {
		if (consoleStore.status !== 'signed_in') return;
		const tenantId = selectedTenantId;
		selectedDeviceIds = [];
		if (
			!tenantId ||
			isTenantArchived ||
			!canRunLibraryScript(session, tenantId, isTenantArchived)
		) {
			devicesLoadSeq += 1;
			tenantDevices = [];
			loadingDevices = false;
			return;
		}
		void loadTenantDevices(tenantId);
	});

	// Who may sign for this tenant, and so whether a run can be signed at all.
	$effect(() => {
		const tenantId = selectedTenantId;
		signingLoadSeq++;
		signing = null;
		signingFailed = false;
		signingRequest = null;
		if (consoleStore.status !== 'signed_in' || !tenantId || !canReadTenant) return;
		void loadSigning(tenantId);
	});

	async function loadSigning(tenantId: string) {
		const seq = ++signingLoadSeq;
		signingFailed = false;
		try {
			const found = await consoleStore.api.getTenantSigning(tenantId);
			if (seq === signingLoadSeq) setSigning(found);
		} catch {
			if (seq === signingLoadSeq) signingFailed = true;
		}
	}

	function setSigning(found: TenantSigningInfo) {
		signing = found;
	}

	// A signed run waits three days for a PC and any other one day, until somebody types something else.
	$effect(() => {
		const [usual, other] = forSigning
			? [String(SIGNED_EXPIRES_IN_S), '86400']
			: ['86400', String(SIGNED_EXPIRES_IN_S)];
		untrack(() => {
			if (String(runExpiresInS) === other) runExpiresInS = usual;
		});
	});

	// Initialize parameter values when the selected version changes.
	$effect(() => {
		const version = selectedVersion;
		if (!version) {
			paramValues = {};
			return;
		}
		const initial: Record<string, string> = {};
		for (const param of version.parameters) {
			if (!param.secret && param.default !== null && param.default !== undefined) {
				initial[param.name] = param.default;
			} else if (param.type === 'boolean') {
				initial[param.name] = 'false';
			} else if (param.type === 'choice' && param.choices && param.choices.length > 0) {
				initial[param.name] = param.choices[0] ?? '';
			} else {
				initial[param.name] = '';
			}
		}
		paramValues = initial;
		runError = null;
		createdJobs = [];
	});

	async function loadScripts(library: ScriptLibrary, tenantId: string | null, after?: string) {
		const seq = ++scriptsLoadSeq;
		loadingScripts = true;
		scriptsError = null;
		try {
			const result =
				library === 'global'
					? await consoleStore.api.listGlobalScripts(after)
					: await consoleStore.api.listTenantScripts(tenantId ?? '', after);
			if (seq !== scriptsLoadSeq || effectiveLibrary !== library) return;
			if (library === 'tenant' && consoleStore.selectedTenantId !== tenantId) return;
			if (after) {
				const seen = new Set(scripts.map((s) => s.id));
				scripts = [...scripts, ...result.items.filter((s) => !seen.has(s.id))];
			} else {
				scripts = result.items;
			}
			scriptsNextCursor = result.next_cursor;
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== scriptsLoadSeq) return;
			scriptsError =
				error instanceof ConsoleApiError ? error.message : 'Could not load script library.';
		} finally {
			if (seq === scriptsLoadSeq) loadingScripts = false;
		}
	}

	async function loadTenantDevices(tenantId: string) {
		const seq = ++devicesLoadSeq;
		loadingDevices = true;
		try {
			const result = await consoleStore.api.listTenantDevices(tenantId, { includeRevoked: false });
			if (seq !== devicesLoadSeq || consoleStore.selectedTenantId !== tenantId) return;
			tenantDevices = result.items.filter((d) => d.revoked_ms === null);
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq === devicesLoadSeq) tenantDevices = [];
		} finally {
			if (seq === devicesLoadSeq) loadingDevices = false;
		}
	}

	async function selectScript(script: ScriptInfo) {
		selectedScript = script;
		versions = [];
		versionsNextCursor = null;
		selectedVersionId = null;
		editorMode = 'closed';
		actionNotice = null;
		actionError = null;
		runError = null;
		createdJobs = [];
		await loadVersions(script);
	}

	async function loadVersions(script: ScriptInfo, before?: number) {
		const seq = ++versionsLoadSeq;
		loadingVersions = true;
		versionsError = null;
		const tenantId = selectedTenantId;
		try {
			const result =
				script.library === 'global'
					? await consoleStore.api.listGlobalScriptVersions(script.id, before)
					: await consoleStore.api.listTenantScriptVersions(tenantId ?? '', script.id, before);
			if (seq !== versionsLoadSeq || selectedScript?.id !== script.id) return;
			if (before !== undefined) {
				const seen = new Set(versions.map((v) => v.id));
				versions = [...versions, ...result.items.filter((v) => !seen.has(v.id))];
			} else {
				versions = result.items;
				selectedVersionId = result.items[0]?.id ?? null;
			}
			const parsedNext =
				result.next_cursor !== null && /^\d+$/.test(result.next_cursor)
					? Number(result.next_cursor)
					: null;
			versionsNextCursor = parsedNext;
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== versionsLoadSeq) return;
			versionsError =
				error instanceof ConsoleApiError ? error.message : 'Could not load script versions.';
		} finally {
			if (seq === versionsLoadSeq) loadingVersions = false;
		}
	}

	function openCreateScriptForm() {
		editorMode = 'create_script';
		draftName = '';
		draftDescription = '';
		draftInterpreter = 'powershell';
		draftOsFamilies = ['windows'];
		draftBody = '';
		draftTimeoutS = '300';
		draftOutputCap = '262144';
		draftParams = [];
		draftError = null;
	}

	function openCreateVersionForm() {
		if (!selectedScript) return;
		const base = selectedVersion;
		editorMode = 'create_version';
		draftInterpreter = base?.interpreter ?? 'powershell';
		draftOsFamilies = base ? [...base.os_families] : compatibleOsFamilies(draftInterpreter);
		draftBody = base?.body ?? '';
		draftTimeoutS = String(base?.timeout_s ?? 300);
		draftOutputCap = String(base?.output_cap_bytes ?? 262144);
		draftParams = (base?.parameters ?? []).map((p) => ({
			key: nextParamKey++,
			name: p.name,
			type: p.type,
			description: p.description,
			required: p.required,
			secret: p.secret,
			defaultValue: p.default ?? '',
			min: p.min !== null && p.min !== undefined ? String(p.min) : '',
			max: p.max !== null && p.max !== undefined ? String(p.max) : '',
			maxLen: p.max_len !== null && p.max_len !== undefined ? String(p.max_len) : '',
			choices: p.choices ? p.choices.join(', ') : ''
		}));
		draftError = null;
	}

	function handleDraftInterpreterChange(interpreter: Interpreter) {
		draftInterpreter = interpreter;
		const allowed = compatibleOsFamilies(interpreter);
		const kept = draftOsFamilies.filter((os) => allowed.includes(os));
		draftOsFamilies = kept.length > 0 ? kept : [...allowed];
	}

	function toggleDraftOs(os: OsFamily) {
		if (draftOsFamilies.includes(os)) {
			draftOsFamilies = draftOsFamilies.filter((item) => item !== os);
		} else {
			draftOsFamilies = [...draftOsFamilies, os];
		}
	}

	function addDraftParam() {
		draftParams = [
			...draftParams,
			{
				key: nextParamKey++,
				name: '',
				type: 'string',
				description: '',
				required: true,
				secret: false,
				defaultValue: '',
				min: '',
				max: '',
				maxLen: '',
				choices: ''
			}
		];
	}

	function removeDraftParam(key: number) {
		draftParams = draftParams.filter((p) => p.key !== key);
	}

	function buildScriptParameters():
		{ ok: true; parameters: ScriptParameter[] } | { ok: false; error: string } {
		const out: ScriptParameter[] = [];
		const seenNames: Record<string, true> = {};
		for (const draft of draftParams) {
			const name = draft.name.trim();
			if (name === '') {
				return { ok: false, error: 'Every parameter must have a name.' };
			}
			const lower = name.toLowerCase();
			if (seenNames[lower]) {
				return { ok: false, error: `Duplicate parameter name "${name}".` };
			}
			seenNames[lower] = true;

			const param: ScriptParameter = {
				name,
				type: draft.type,
				description: draft.description.trim(),
				required: draft.required,
				secret: draft.secret
			};

			if (!draft.secret && draft.defaultValue !== '') {
				param.default = draft.defaultValue;
			}
			if (draft.type === 'integer') {
				const parsedMin = parseBoundedIntegerInput(draft.min);
				if (parsedMin.status === 'invalid') {
					return { ok: false, error: `Minimum for "${name}" must be an integer.` };
				}
				if (parsedMin.status === 'ok') {
					param.min = parsedMin.value;
				}
				const parsedMax = parseBoundedIntegerInput(draft.max);
				if (parsedMax.status === 'invalid') {
					return { ok: false, error: `Maximum for "${name}" must be an integer.` };
				}
				if (parsedMax.status === 'ok') {
					param.max = parsedMax.value;
				}
			} else if (draft.type === 'string') {
				const parsedLen = parseBoundedIntegerInput(draft.maxLen, { min: 1, max: 4096 });
				if (parsedLen.status === 'invalid') {
					return { ok: false, error: `Max byte length for "${name}" must be 1 to 4,096.` };
				}
				if (parsedLen.status === 'ok') {
					param.max_len = parsedLen.value;
				}
			} else if (draft.type === 'choice') {
				const parsedChoices = draft.choices
					.split(',')
					.map((c) => c.trim())
					.filter((c) => c !== '');
				if (parsedChoices.length === 0) {
					return { ok: false, error: `Choice parameter "${name}" needs at least one option.` };
				}
				param.choices = parsedChoices;
			}
			out.push(param);
		}
		return { ok: true, parameters: out };
	}

	async function handleSaveDraft(event: SubmitEvent) {
		event.preventDefault();
		if (savingDraft || !effectiveLibrary) return;
		draftError = null;
		actionNotice = null;
		actionError = null;

		if (draftOsFamilies.length === 0) {
			draftError = 'Select at least one compatible operating system family.';
			return;
		}
		if (draftBody.trim() === '') {
			draftError = 'Enter the script body.';
			return;
		}
		const parsedTimeout = parseBoundedIntegerInput(draftTimeoutS, { min: 1, max: 86_400 });
		if (parsedTimeout.status !== 'ok') {
			draftError = 'Timeout must be between 1 and 86,400 seconds.';
			return;
		}
		const timeoutS = parsedTimeout.value;
		const parsedOutputCap = parseBoundedIntegerInput(draftOutputCap, { min: 0, max: 262_144 });
		if (parsedOutputCap.status !== 'ok') {
			draftError = 'Output cap must be between 0 and 262,144 bytes.';
			return;
		}
		const outputCap = parsedOutputCap.value;
		const builtParams = buildScriptParameters();
		if (!builtParams.ok) {
			draftError = builtParams.error;
			return;
		}

		savingDraft = true;
		try {
			if (editorMode === 'create_script') {
				const name = draftName.trim();
				if (name === '') {
					draftError = 'Enter a script name.';
					return;
				}
				const payload: CreateScriptRequest = {
					name,
					description: draftDescription.trim(),
					interpreter: draftInterpreter,
					body: draftBody,
					parameters: builtParams.parameters,
					os_families: [...draftOsFamilies],
					timeout_s: timeoutS,
					output_cap_bytes: outputCap
				};
				const created =
					effectiveLibrary === 'global'
						? await consoleStore.api.createGlobalScript(payload)
						: await consoleStore.api.createTenantScript(selectedTenantId ?? '', payload);
				scripts = [...scripts, created.script].sort((a, b) => a.name.localeCompare(b.name));
				selectedScript = created.script;
				versions = [created.version];
				versionsNextCursor = null;
				selectedVersionId = created.version.id;
				editorMode = 'closed';
				actionNotice = `Script "${created.script.name}" created with version 1 (unapproved for technicians).`;
			} else if (editorMode === 'create_version' && selectedScript) {
				const payload: CreateScriptVersionRequest = {
					interpreter: draftInterpreter,
					body: draftBody,
					parameters: builtParams.parameters,
					os_families: [...draftOsFamilies],
					timeout_s: timeoutS,
					output_cap_bytes: outputCap
				};
				const created =
					selectedScript.library === 'global'
						? await consoleStore.api.createGlobalScriptVersion(selectedScript.id, payload)
						: await consoleStore.api.createTenantScriptVersion(
								selectedTenantId ?? '',
								selectedScript.id,
								payload
							);
				versions = [created, ...versions];
				selectedVersionId = created.id;
				editorMode = 'closed';
				actionNotice = `Version v${created.version} added to "${selectedScript.name}" (starts unapproved for technicians).`;
			}
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			draftError = error instanceof ConsoleApiError ? error.message : 'Could not save script.';
		} finally {
			savingDraft = false;
		}
	}

	async function handleToggleApproval(version: ScriptVersionInfo) {
		if (!selectedScript || togglingApprovalId !== null) return;
		actionError = null;
		actionNotice = null;
		togglingApprovalId = version.id;
		const nextApproved = !version.approved_for_technicians;
		try {
			const updated =
				selectedScript.library === 'global'
					? await consoleStore.api.setGlobalScriptVersionApproval(selectedScript.id, version.id, {
							approved_for_technicians: nextApproved
						})
					: await consoleStore.api.setTenantScriptVersionApproval(
							selectedTenantId ?? '',
							selectedScript.id,
							version.id,
							{ approved_for_technicians: nextApproved }
						);
			versions = versions.map((item) => (item.id === updated.id ? updated : item));
			actionNotice = nextApproved
				? `Version v${updated.version} is now approved for technicians.`
				: `Technician approval withdrawn for version v${updated.version}. Jobs from it that had not started yet were cancelled.`;
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			actionError =
				error instanceof ConsoleApiError ? error.message : 'Could not update technician approval.';
		} finally {
			togglingApprovalId = null;
		}
	}

	async function handleConfirmArchiveScript() {
		if (!selectedScript || archivingScript) return;
		archiveDialog?.close();
		actionError = null;
		actionNotice = null;
		archivingScript = true;
		try {
			const archived =
				selectedScript.library === 'global'
					? await consoleStore.api.archiveGlobalScript(selectedScript.id)
					: await consoleStore.api.archiveTenantScript(selectedTenantId ?? '', selectedScript.id);
			selectedScript = archived;
			scripts = scripts.map((item) => (item.id === archived.id ? archived : item));
			editorMode = 'closed';
			actionNotice = `Script "${archived.name}" archived.`;
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			actionError = error instanceof ConsoleApiError ? error.message : 'Could not archive script.';
		} finally {
			archivingScript = false;
		}
	}

	function toggleTargetDevice(deviceId: string) {
		const target = tenantDevices.find((d) => d.id === deviceId);
		if (target && isAgentRemoved(target)) return;
		if (selectedDeviceIds.includes(deviceId)) {
			selectedDeviceIds = selectedDeviceIds.filter((id) => id !== deviceId);
		} else {
			selectedDeviceIds = [...selectedDeviceIds, deviceId];
		}
	}

	async function handleRunScript(event: SubmitEvent) {
		event.preventDefault();
		if (runningScript || !selectedVersion || !selectedTenantId) return;
		runError = null;
		createdJobs = [];

		if (selectedDeviceIds.length === 0) {
			runError = 'Select at least one target device.';
			return;
		}

		const parameters: Record<string, string> = {};
		for (const param of selectedVersion.parameters) {
			// The signing tool asks for a secret, and the server gets none before that.
			if (forSigning && param.secret) continue;
			const value = paramValues[param.name] ?? '';
			const problem = validateScriptParameterValue(param, value);
			if (problem) {
				runError = problem;
				return;
			}
			if (value !== '') {
				parameters[param.name] = value;
			}
		}

		const parsedTimeout = parseBoundedIntegerInput(runTimeoutOverride, { min: 1, max: 86_400 });
		if (parsedTimeout.status === 'invalid') {
			runError = 'Timeout override must be between 1 and 86,400 seconds.';
			return;
		}
		const timeoutS = parsedTimeout.status === 'ok' ? parsedTimeout.value : null;

		const parsedOutputCap = parseBoundedIntegerInput(runOutputCapOverride, {
			min: 0,
			max: 262_144
		});
		if (parsedOutputCap.status === 'invalid') {
			runError = 'Output cap override must be between 0 and 262,144 bytes.';
			return;
		}
		const outputCap = parsedOutputCap.status === 'ok' ? parsedOutputCap.value : null;

		const parsedExpires = parseBoundedIntegerInput(runExpiresInS, { min: 60, max: 2_592_000 });
		if (parsedExpires.status === 'invalid') {
			runError = 'Queue expiry must be between 60 and 2,592,000 seconds.';
			return;
		}
		const expiresInS = parsedExpires.status === 'ok' ? parsedExpires.value : null;

		runningScript = true;
		const tenantId = selectedTenantId;
		try {
			const run = {
				request_id: generateRequestId(),
				library: selectedVersion.library,
				script_version_id: selectedVersion.id,
				device_ids: [...selectedDeviceIds],
				parameters: forSigning
					? withoutSecrets(selectedVersion.parameters, parameters)
					: parameters,
				timeout_s: timeoutS,
				output_cap_bytes: outputCap,
				expires_in_s: expiresInS
			};
			if (forSigning) {
				signingRequest = await consoleStore.api.createSigningRequest(tenantId, run);
				return;
			}
			const result = await consoleStore.api.runLibraryScript(tenantId, run);
			// Clear secret parameter values from component state immediately after submission (TM-50).
			const cleared: Record<string, string> = { ...paramValues };
			for (const param of selectedVersion.parameters) {
				if (param.secret) cleared[param.name] = '';
			}
			paramValues = cleared;

			if (result.jobs.length === 1 && result.jobs[0]) {
				await goto(resolve('/jobs/[tenantId]/[jobId]', { tenantId, jobId: result.jobs[0].id }));
			} else {
				createdJobs = result.jobs;
			}
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (error instanceof ConsoleApiError && error.status === 409) {
				runError = jobAgentRemovedMessage(error.code) ?? error.message;
				if (error.code === 'device_agent_removed') {
					void loadTenantDevices(tenantId);
				} else if (error.code === 'signature_required') {
					// Somebody has turned it on since this page was read (MT-166).
					void loadSigning(tenantId);
				}
			} else {
				runError =
					error instanceof ConsoleApiError ? error.message : 'Could not queue the script run.';
			}
		} finally {
			runningScript = false;
		}
	}

	async function handleSignedRun(jobs: JobSummary[]) {
		const tenantId = selectedTenantId;
		signingRequest = null;
		if (jobs.length === 1 && jobs[0] && tenantId) {
			await goto(resolve('/jobs/[tenantId]/[jobId]', { tenantId, jobId: jobs[0].id }));
		} else {
			createdJobs = jobs;
		}
	}

	function handleLibraryTabKeydown(event: KeyboardEvent) {
		if (!canReadTenant || !canReadGlobal) return;
		if (
			event.key === 'ArrowRight' ||
			event.key === 'ArrowLeft' ||
			event.key === 'Home' ||
			event.key === 'End'
		) {
			event.preventDefault();
			const next: ScriptLibrary =
				event.key === 'Home'
					? 'tenant'
					: event.key === 'End'
						? 'global'
						: effectiveLibrary === 'tenant'
							? 'global'
							: 'tenant';
			activeLibrary = next;
			document.getElementById(`library-tab-${next}`)?.focus();
		}
	}
</script>

<svelte:head>
	<title>Script library · OwnRMM</title>
</svelte:head>

{#if consoleStore.status === 'signed_in' && session}
	<ConsoleShell current="/scripts">
		<div class="heading-row">
			<div>
				<h1>Script library</h1>
				<p class="text-muted">
					Versioned diagnostics and remediation scripts with typed parameters and explicit
					technician approval.
				</p>
			</div>
			{#if canEditCurrentLibrary && effectiveLibrary !== null}
				<button
					type="button"
					class="button button-primary"
					onclick={() =>
						editorMode === 'create_script' ? (editorMode = 'closed') : openCreateScriptForm()}
				>
					{editorMode === 'create_script' ? 'Close script editor' : 'New script'}
				</button>
			{/if}
		</div>

		{#if !canReadAny}
			<section class="panel section-grid" aria-labelledby="scripts-restricted">
				<h2 id="scripts-restricted">Script text restricted</h2>
				<p class="text-muted">
					Your role in this tenant does not include reading script text. You can inspect job status
					and output hashes on <a href={resolve('/jobs')}>Jobs</a> and review hash-chained records
					on
					<a href={resolve('/audit')}>Audit</a>.
				</p>
			</section>
		{:else}
			<div class="tabs" role="tablist" aria-label="Script library scope">
				{#if canReadTenant}
					<button
						id="library-tab-tenant"
						type="button"
						class="tab"
						role="tab"
						aria-selected={effectiveLibrary === 'tenant'}
						aria-controls="scripts-tabpanel"
						tabindex={effectiveLibrary === 'tenant' ? 0 : -1}
						onclick={() => {
							activeLibrary = 'tenant';
						}}
						onkeydown={handleLibraryTabKeydown}
					>
						Tenant library
					</button>
				{/if}
				{#if canReadGlobal}
					<button
						id="library-tab-global"
						type="button"
						class="tab"
						role="tab"
						aria-selected={effectiveLibrary === 'global'}
						aria-controls="scripts-tabpanel"
						tabindex={effectiveLibrary === 'global' ? 0 : -1}
						onclick={() => {
							activeLibrary = 'global';
						}}
						onkeydown={handleLibraryTabKeydown}
					>
						Global library
					</button>
				{/if}
			</div>

			{#if actionError}
				<div class="notice notice-critical" role="alert">{actionError}</div>
			{/if}
			{#if actionNotice}
				<div class="notice notice-ok" role="status">{actionNotice}</div>
			{/if}
			{#if scriptsError}
				<div class="notice notice-critical" role="alert">{scriptsError}</div>
			{/if}

			{#if editorMode !== 'closed'}
				<section class="panel section-grid" aria-labelledby="script-editor-heading">
					<h2 id="script-editor-heading">
						{editorMode === 'create_script'
							? `Create ${effectiveLibrary === 'global' ? 'global' : 'tenant'} script`
							: `Add version to ${selectedScript?.name ?? 'script'}`}
					</h2>

					<div class="notice notice-warn" role="note">
						<strong>Security warning (Q-29):</strong> Scripts and parameters are delivered to
						targeted machines, and non-secret parameter values are written permanently to the audit
						log. Do not embed secrets in script bodies or public parameters; mark unavoidable
						runtime secrets as
						<strong>Secret</strong> parameters so the server seals them only until delivery and records
						only their name in the audit log.
					</div>

					{#if draftError}
						<div class="notice notice-critical" role="alert">{draftError}</div>
					{/if}

					<form class="section-grid" onsubmit={handleSaveDraft} novalidate>
						{#if editorMode === 'create_script'}
							<div class="form-grid">
								<div class="field">
									<label for="script-name">Script name</label>
									<input
										id="script-name"
										type="text"
										autocomplete="off"
										disabled={savingDraft}
										bind:value={draftName}
									/>
								</div>
								<div class="field">
									<label for="script-desc">Description</label>
									<input
										id="script-desc"
										type="text"
										autocomplete="off"
										disabled={savingDraft}
										bind:value={draftDescription}
									/>
								</div>
							</div>
						{/if}

						<div class="form-grid">
							<div class="field">
								<label for="script-interpreter">Interpreter</label>
								<select
									id="script-interpreter"
									disabled={savingDraft}
									value={draftInterpreter}
									onchange={(e) =>
										handleDraftInterpreterChange(
											(e.currentTarget as HTMLSelectElement).value as Interpreter
										)}
								>
									{#each ALL_INTERPRETERS as interp (interp)}
										<option value={interp}>{interpreterLabel(interp)}</option>
									{/each}
								</select>
							</div>
							<div class="field">
								<label for="script-timeout">Default timeout (seconds)</label>
								<input
									id="script-timeout"
									type="number"
									min="1"
									max="86400"
									disabled={savingDraft}
									bind:value={draftTimeoutS}
								/>
							</div>
							<div class="field">
								<label for="script-cap">Default output cap (bytes)</label>
								<input
									id="script-cap"
									type="number"
									min="0"
									max="262144"
									disabled={savingDraft}
									bind:value={draftOutputCap}
								/>
							</div>
						</div>

						<fieldset class="os-fieldset">
							<legend>Allowed operating systems</legend>
							<div class="row-actions">
								{#each allowedOsForDraft as os (os)}
									<label class="check">
										<input
											type="checkbox"
											checked={draftOsFamilies.includes(os)}
											disabled={savingDraft}
											onchange={() => toggleDraftOs(os)}
										/>
										{osFamilyLabel(os)}
									</label>
								{/each}
							</div>
						</fieldset>

						<div class="field">
							<label for="script-body">Script body</label>
							<textarea
								id="script-body"
								class="code-input"
								rows="6"
								disabled={savingDraft}
								bind:value={draftBody}></textarea>
							<p class="field-hint">
								Parameters reach PowerShell and CMD scripts through environment variables, never the
								command line (PR-135).
							</p>
						</div>

						<div class="subpanel">
							<div class="heading-row">
								<h3>Typed parameters</h3>
								<button type="button" class="button" disabled={savingDraft} onclick={addDraftParam}>
									Add parameter
								</button>
							</div>
							{#each draftParams as param, idx (param.key)}
								<div class="param-editor">
									<div class="form-grid">
										<div class="field">
											<label for="param-name-{param.key}">Environment variable name</label>
											<input
												id="param-name-{param.key}"
												type="text"
												autocomplete="off"
												placeholder="TARGET_SERVICE"
												disabled={savingDraft}
												bind:value={param.name}
											/>
										</div>
										<div class="field">
											<label for="param-type-{param.key}">Type</label>
											<select
												id="param-type-{param.key}"
												disabled={savingDraft}
												bind:value={param.type}
											>
												<option value="string">String</option>
												<option value="integer">Integer</option>
												<option value="boolean">Boolean</option>
												<option value="choice">Choice</option>
											</select>
										</div>
										<div class="field">
											<label for="param-desc-{param.key}">Description</label>
											<input
												id="param-desc-{param.key}"
												type="text"
												autocomplete="off"
												disabled={savingDraft}
												bind:value={param.description}
											/>
										</div>
									</div>

									<div class="row-actions">
										<label class="check">
											<input type="checkbox" disabled={savingDraft} bind:checked={param.required} />
											Required
										</label>
										<label class="check">
											<input
												type="checkbox"
												disabled={savingDraft}
												bind:checked={param.secret}
												onchange={() => {
													if (param.secret) param.defaultValue = '';
												}}
											/>
											Secret (sealed until delivery, audited by name only)
										</label>
										<button
											type="button"
											class="button"
											disabled={savingDraft}
											onclick={() => removeDraftParam(param.key)}
										>
											Remove parameter {idx + 1}
										</button>
									</div>

									<div class="form-grid">
										{#if !param.secret}
											<div class="field">
												<label for="param-default-{param.key}">Default value (optional)</label>
												<input
													id="param-default-{param.key}"
													type="text"
													autocomplete="off"
													disabled={savingDraft}
													bind:value={param.defaultValue}
												/>
											</div>
										{/if}
										{#if param.type === 'string'}
											<div class="field">
												<label for="param-maxlen-{param.key}">Max UTF-8 bytes (optional)</label>
												<input
													id="param-maxlen-{param.key}"
													type="number"
													min="1"
													max="4096"
													disabled={savingDraft}
													bind:value={param.maxLen}
												/>
											</div>
										{:else if param.type === 'integer'}
											<div class="field">
												<label for="param-min-{param.key}">Minimum (optional)</label>
												<input
													id="param-min-{param.key}"
													type="number"
													disabled={savingDraft}
													bind:value={param.min}
												/>
											</div>
											<div class="field">
												<label for="param-max-{param.key}">Maximum (optional)</label>
												<input
													id="param-max-{param.key}"
													type="number"
													disabled={savingDraft}
													bind:value={param.max}
												/>
											</div>
										{:else if param.type === 'choice'}
											<div class="field">
												<label for="param-choices-{param.key}">
													Allowed values (comma-separated)
												</label>
												<input
													id="param-choices-{param.key}"
													type="text"
													autocomplete="off"
													placeholder="quick, full"
													disabled={savingDraft}
													bind:value={param.choices}
												/>
											</div>
										{/if}
									</div>
								</div>
							{:else}
								<p class="field-hint">No parameters declared for this version.</p>
							{/each}
						</div>

						<div class="row-actions">
							<button type="submit" class="button button-primary" disabled={savingDraft}>
								{savingDraft
									? 'Saving…'
									: editorMode === 'create_script'
										? 'Save script'
										: 'Save version'}
							</button>
							<button
								type="button"
								class="button"
								disabled={savingDraft}
								onclick={() => {
									editorMode = 'closed';
								}}
							>
								Cancel
							</button>
						</div>
					</form>
				</section>
			{/if}

			<div
				id="scripts-tabpanel"
				role="tabpanel"
				class="section-grid"
				aria-labelledby={effectiveLibrary === 'global'
					? 'library-tab-global'
					: 'library-tab-tenant'}
			>
				<div class="heading-row">
					<h2 id="scripts-table-heading">
						{effectiveLibrary === 'global' ? 'Global scripts' : 'Tenant scripts'}
					</h2>
					{#if effectiveLibrary !== null}
						<button
							type="button"
							class="button"
							disabled={loadingScripts}
							onclick={() => void loadScripts(effectiveLibrary, selectedTenantId)}
						>
							Refresh scripts
						</button>
					{/if}
				</div>

				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div
					class="table-scroll"
					role="region"
					aria-labelledby="scripts-table-heading"
					tabindex="0"
				>
					<table class="data-table">
						<thead>
							<tr>
								<th scope="col">Name</th>
								<th scope="col">Description</th>
								<th scope="col">Status</th>
								<th scope="col" class="numeric">Created</th>
								<th scope="col">Action</th>
							</tr>
						</thead>
						<tbody>
							{#each scripts as script (script.id)}
								<tr aria-selected={selectedScript?.id === script.id}>
									<th scope="row">{script.name}</th>
									<td class="wrap-cell">{script.description || '—'}</td>
									<td>
										<span class="badge {script.archived_ms !== null ? 'badge-warn' : 'badge-ok'}">
											{script.archived_ms !== null ? 'Archived' : 'Active'}
										</span>
									</td>
									<td class="numeric">{formatDateTime(script.created_ms)}</td>
									<td>
										<button type="button" class="button" onclick={() => void selectScript(script)}>
											{selectedScript?.id === script.id ? 'Selected' : 'Inspect & run'}
										</button>
									</td>
								</tr>
							{:else}
								<tr>
									<td colspan="5" class="text-muted">
										{loadingScripts
											? 'Loading scripts…'
											: effectiveLibrary === 'tenant' && !selectedTenantId
												? 'Select a tenant to browse its script library.'
												: 'No scripts in this library yet.'}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>

				{#if scriptsNextCursor && effectiveLibrary !== null}
					<div class="row-actions">
						<button
							type="button"
							class="button"
							disabled={loadingScripts}
							onclick={() =>
								void loadScripts(
									effectiveLibrary,
									selectedTenantId,
									scriptsNextCursor ?? undefined
								)}
						>
							Load more scripts
						</button>
					</div>
				{/if}
			</div>

			{#if selectedScript}
				<section class="panel section-grid" aria-labelledby="selected-script-heading">
					<div class="heading-row">
						<div>
							<h2 id="selected-script-heading">{selectedScript.name}</h2>
							<p class="text-muted">
								{selectedScript.description || 'No description.'} · Library:
								<strong>{selectedScript.library === 'global' ? 'Global' : 'Tenant'}</strong> · ID
								<code>{shortId(selectedScript.id)}</code>
							</p>
						</div>
						<div class="row-actions">
							{#if canEditCurrentLibrary && selectedScript.archived_ms === null}
								<button type="button" class="button" onclick={openCreateVersionForm}>
									Add version
								</button>
								<button
									type="button"
									class="button button-danger"
									disabled={archivingScript}
									onclick={() => archiveDialog?.showModal()}
								>
									Archive script
								</button>
							{/if}
						</div>
					</div>

					{#if versionsError}
						<div class="notice notice-critical" role="alert">{versionsError}</div>
					{/if}

					<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
					<div class="table-scroll" role="region" aria-label="Script versions" tabindex="0">
						<table class="data-table">
							<thead>
								<tr>
									<th scope="col" class="numeric">Version</th>
									<th scope="col">Interpreter</th>
									<th scope="col">OS families</th>
									<th scope="col">Technician approval</th>
									<th scope="col">Body SHA-256</th>
									<th scope="col">Actions</th>
								</tr>
							</thead>
							<tbody>
								{#each versions as version (version.id)}
									<tr aria-selected={selectedVersion?.id === version.id}>
										<th scope="row" class="numeric">v{version.version}</th>
										<td>{interpreterLabel(version.interpreter)}</td>
										<td>{version.os_families.map(osFamilyLabel).join(', ')}</td>
										<td>
											<span
												class="badge {version.approved_for_technicians ? 'badge-ok' : 'badge-warn'}"
											>
												{version.approved_for_technicians ? 'Approved' : 'Admin only'}
											</span>
										</td>
										<td><code>{shortId(version.body_sha256)}</code></td>
										<td>
											<div class="row-actions">
												<button
													type="button"
													class="button"
													onclick={() => {
														selectedVersionId = version.id;
													}}
												>
													{selectedVersion?.id === version.id ? 'Selected' : 'Select'}
												</button>
												{#if canEditCurrentLibrary && (selectedScript.archived_ms === null || version.approved_for_technicians)}
													<button
														type="button"
														class="button"
														disabled={togglingApprovalId === version.id}
														onclick={() => void handleToggleApproval(version)}
													>
														{togglingApprovalId === version.id
															? 'Saving…'
															: version.approved_for_technicians
																? 'Withdraw approval'
																: 'Approve for technicians'}
													</button>
												{/if}
											</div>
										</td>
									</tr>
								{:else}
									<tr>
										<td colspan="6" class="text-muted">
											{loadingVersions
												? 'Loading versions…'
												: 'No versions available for your role.'}
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>

					{#if versionsNextCursor !== null}
						<div class="row-actions">
							<button
								type="button"
								class="button"
								disabled={loadingVersions}
								onclick={() => void loadVersions(selectedScript!, versionsNextCursor ?? undefined)}
							>
								Load older versions
							</button>
						</div>
					{/if}

					{#if selectedVersion}
						<div class="subpanel">
							<h3>
								Version v{selectedVersion.version} source
								<span class="text-muted">
									({interpreterLabel(selectedVersion.interpreter)} · timeout {selectedVersion.timeout_s}s
									· cap {formatBytes(selectedVersion.output_cap_bytes)})
								</span>
							</h3>
							<p class="field-hint">
								Full SHA-256: <code>{selectedVersion.body_sha256}</code>
							</p>
							<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
							<pre class="code-block" tabindex="0">{selectedVersion.body}</pre>
						</div>

						{#if canRunSelectedVersion}
							<div class="subpanel">
								<h3>Run version v{selectedVersion.version}</h3>

								<div class="notice notice-warn" role="note" data-testid="q29-run-warning">
									<strong>Before entering parameters (Q-29):</strong> Do not place secrets in script
									bodies or non-secret parameters — public parameter values are stored permanently
									in the audit log and sent to targeted endpoints. Parameters marked
									<strong>Secret</strong> are sealed only until delivery, erased afterward, and recorded
									in the audit log by name only.
								</div>

								{#if !selectedVersion.approved_for_technicians}
									<div class="notice notice-info" role="note">
										This version is not approved for technicians. Running it requires admin
										authority and fresh step-up verification.
									</div>
								{/if}

								{#if runError}
									<div class="notice notice-critical" role="alert">{runError}</div>
								{/if}

								{#if createdJobs.length > 0 && selectedTenantId}
									<div class="notice notice-ok" role="status">
										<p>Queued {createdJobs.length} job(s):</p>
										<ul class="job-links">
											{#each createdJobs as created (created.id)}
												<li>
													<a
														href={resolve('/jobs/[tenantId]/[jobId]', {
															tenantId: selectedTenantId,
															jobId: created.id
														})}
													>
														Job {shortId(created.id)} on device {shortId(created.device_id)} ({created.state})
													</a>
												</li>
											{/each}
										</ul>
									</div>
								{/if}

								{#if signingRequest && selectedTenantId}
									{#key signingRequest.id}
										<SignRunPanel
											tenantId={selectedTenantId}
											request={signingRequest}
											onran={(jobs) => void handleSignedRun(jobs)}
											onclosed={() => (signingRequest = null)}
										/>
									{/key}
								{/if}

								{#if signingUnknown}
									{#if signingFailed}
										<div class="notice notice-critical" role="alert">
											<p>
												The server did not say whether this tenant runs signed scripts only, so
												nothing can be run from here.
											</p>
											<button
												type="button"
												class="button"
												onclick={() => selectedTenantId && void loadSigning(selectedTenantId)}
											>
												Try again
											</button>
										</div>
									{:else}
										<p class="text-muted" role="status">Looking up how this tenant runs scripts…</p>
									{/if}
								{/if}

								<form
									class="section-grid"
									onsubmit={handleRunScript}
									hidden={signingRequest !== null || signingUnknown}
									novalidate
								>
									<fieldset class="os-fieldset">
										<legend>Target devices ({selectedDeviceIds.length} selected)</legend>
										{#if loadingDevices}
											<p class="text-muted" role="status">Loading active devices…</p>
										{:else if tenantDevices.length === 0}
											<p class="text-muted">No active devices enrolled in this tenant yet.</p>
										{:else}
											<div class="device-checklist">
												{#each tenantDevices as dev (dev.id)}
													{const st = $derived(deviceStatus(dev))}
													{const removed = $derived(isAgentRemoved(dev))}
													<label class="check device-option">
														<input
															type="checkbox"
															checked={!removed && selectedDeviceIds.includes(dev.id)}
															disabled={runningScript || removed}
															onchange={() => toggleTargetDevice(dev.id)}
														/>
														<span>{dev.hostname ?? `Unnamed (${shortId(dev.id)})`}</span>
														<span class={badgeClass(st.tone)}>{st.label}</span>
													</label>
												{/each}
											</div>
											<p class="field-hint">
												Offline devices accept the job as queued until they reconnect or the queue
												expiry passes. Devices marked Agent removed cannot receive new jobs.
											</p>
										{/if}
									</fieldset>

									{#if signable && !signedOnly}
										<label class="check">
											<input
												type="checkbox"
												disabled={runningScript}
												bind:checked={withoutSignature}
											/>
											<span>Run without a signature</span>
										</label>
									{/if}

									{#if forSigning && selectedVersion.parameters.some((param) => param.secret)}
										<p class="field-hint" data-testid="secrets-in-the-tool">
											The signing tool asks for the secret parameters of this script. Do not type
											them anywhere on this page.
										</p>
									{/if}

									{#if selectedVersion.parameters.length > 0}
										<div class="form-grid">
											{#each selectedVersion.parameters.filter((one) => !(forSigning && one.secret)) as param (param.name)}
												<div class="field">
													<label for="run-param-{param.name}">
														{param.name}
														{#if param.required}
															<span class="text-muted">(required)</span>
														{/if}
														{#if param.secret}
															<span class="badge badge-warn">Secret · audited by name only</span>
														{/if}
													</label>
													{#if param.type === 'boolean'}
														<select
															id="run-param-{param.name}"
															disabled={runningScript}
															value={paramValues[param.name] ?? 'false'}
															onchange={(e) => {
																paramValues = {
																	...paramValues,
																	[param.name]: (e.currentTarget as HTMLSelectElement).value
																};
															}}
														>
															<option value="true">true</option>
															<option value="false">false</option>
														</select>
													{:else if param.type === 'choice' && param.choices}
														<select
															id="run-param-{param.name}"
															disabled={runningScript}
															value={paramValues[param.name] ?? ''}
															onchange={(e) => {
																paramValues = {
																	...paramValues,
																	[param.name]: (e.currentTarget as HTMLSelectElement).value
																};
															}}
														>
															{#each param.choices as choice (choice)}
																<option value={choice}>{choice}</option>
															{/each}
														</select>
													{:else if param.type === 'integer'}
														<input
															id="run-param-{param.name}"
															type="number"
															min={param.min ?? undefined}
															max={param.max ?? undefined}
															autocomplete="off"
															disabled={runningScript}
															value={paramValues[param.name] ?? ''}
															oninput={(e) => {
																paramValues = {
																	...paramValues,
																	[param.name]: (e.currentTarget as HTMLInputElement).value
																};
															}}
														/>
													{:else}
														<input
															id="run-param-{param.name}"
															type={param.secret ? 'password' : 'text'}
															autocomplete="off"
															disabled={runningScript}
															value={paramValues[param.name] ?? ''}
															oninput={(e) => {
																paramValues = {
																	...paramValues,
																	[param.name]: (e.currentTarget as HTMLInputElement).value
																};
															}}
														/>
													{/if}
													{#if param.description}
														<p class="field-hint">{param.description}</p>
													{/if}
												</div>
											{/each}
										</div>
									{/if}

									<div class="form-grid">
										<div class="field">
											<label for="run-timeout-override">Timeout override (s, optional)</label>
											<input
												id="run-timeout-override"
												type="number"
												min="1"
												max="86400"
												placeholder={String(selectedVersion.timeout_s)}
												disabled={runningScript}
												bind:value={runTimeoutOverride}
											/>
										</div>
										<div class="field">
											<label for="run-cap-override">Output cap override (bytes, optional)</label>
											<input
												id="run-cap-override"
												type="number"
												min="0"
												max="262144"
												placeholder={String(selectedVersion.output_cap_bytes)}
												disabled={runningScript}
												bind:value={runOutputCapOverride}
											/>
										</div>
										<div class="field">
											<label for="run-expires-in">Queue expiry (seconds)</label>
											<input
												id="run-expires-in"
												type="number"
												min="60"
												max="2592000"
												disabled={runningScript}
												bind:value={runExpiresInS}
											/>
										</div>
									</div>

									<div class="row-actions">
										{#if forSigning && !signable}
											<p class="notice notice-warn" role="note">
												This tenant runs signed scripts only, and has no list of signing keys that
												is good now.
											</p>
										{:else}
											<button
												type="submit"
												class="button button-primary"
												disabled={runningScript || selectedDeviceIds.length === 0}
											>
												{#if forSigning}
													{runningScript ? 'Preparing…' : 'Sign and run'}
												{:else}
													{runningScript ? 'Queueing run…' : 'Run script'}
												{/if}
											</button>
										{/if}
									</div>
								</form>
							</div>
						{/if}
					{/if}
				</section>
			{/if}

			{#if signing && selectedTenantId}
				<SigningKeysPanel
					tenantId={selectedTenantId}
					tenantName={selectedTenant?.name ?? 'this tenant'}
					{signing}
					canManage={canManageSigningKeys(session, selectedTenantId, isTenantArchived)}
					canTakeBack={canCancelJob(session, selectedTenantId, isTenantArchived)}
					onchanged={setSigning}
				/>
			{/if}

			{#if selectedTenantId}
				{#key `${selectedTenantId}:${signing?.signed_script_mode}`}
					<TechnicianTerminals
						tenantId={selectedTenantId}
						tenantName={selectedTenant?.name ?? 'this tenant'}
						canManage={canSetTerminalPolicy(session, selectedTenantId, isTenantArchived)}
					/>
				{/key}
			{/if}

			<dialog bind:this={archiveDialog} class="dialog" aria-labelledby="archive-script-title">
				<div class="section-grid">
					<h2 id="archive-script-title">Archive script</h2>
					<p>
						Archiving <strong>{selectedScript?.name ?? 'this script'}</strong> prevents adding new versions
						or approving unapproved versions. Existing jobs and audit records remain unchanged.
					</p>
					<div class="row-actions">
						<button type="button" class="button" onclick={() => archiveDialog?.close()}>
							Cancel
						</button>
						<button
							type="button"
							class="button button-danger"
							disabled={archivingScript}
							onclick={handleConfirmArchiveScript}
						>
							Confirm archive
						</button>
					</div>
				</div>
			</dialog>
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
		gap: 1rem;
	}

	.heading-row {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-start;
		justify-content: space-between;
		gap: 1rem;
		min-width: 0;
	}

	.heading-row > div {
		min-width: 0;
		max-width: 100%;
		overflow-wrap: anywhere;
	}

	.row-actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.75rem;
		min-width: 0;
		max-width: 100%;
	}

	.form-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 15rem), 1fr));
		gap: 1rem;
	}

	.subpanel {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.875rem;
		border-top: 1px solid var(--line);
		padding-top: 1rem;
	}

	.os-fieldset {
		display: grid;
		min-width: 0;
		max-width: 100%;
		gap: 0.5rem;
		border: 1px solid var(--line);
		border-radius: var(--radius-control);
		padding: 0.75rem 1rem;
		margin: 0;
	}

	.os-fieldset legend {
		padding: 0 0.375rem;
		font-size: 0.875rem;
		font-weight: 600;
	}

	.param-editor {
		display: grid;
		gap: 0.75rem;
		padding: 0.875rem 1rem;
		border: 1px solid var(--line);
		border-radius: var(--radius-control);
		background-color: var(--surface);
	}

	.device-checklist {
		display: flex;
		flex-wrap: wrap;
		gap: 0.75rem 1.25rem;
	}

	.device-option {
		gap: 0.5rem;
	}

	.wrap-cell {
		white-space: normal;
		min-width: 12rem;
		max-width: 24rem;
		overflow-wrap: anywhere;
	}

	.job-links {
		margin: 0.5rem 0 0 1.25rem;
		display: grid;
		gap: 0.25rem;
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

	h3 {
		font-size: 1rem;
		font-weight: 650;
		line-height: 1.3;
	}
</style>
