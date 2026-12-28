<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import type {
		CreatedSigningRequest,
		DeviceSummary,
		Interpreter,
		JobSummary,
		TenantSigningInfo
	} from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import ConsoleShell from '#lib/console/ConsoleShell.svelte';
	import {
		createEmptyAdHocDraft,
		DEFAULT_AD_HOC_INTERPRETER,
		DEFAULT_AD_HOC_OUTPUT_CAP,
		DEFAULT_AD_HOC_TIMEOUT_S,
		DEFAULT_UNSIGNED_EXPIRES_IN_S,
		type AdHocEnvDraft
	} from '#lib/console/draft-lifecycle.ts';
	import {
		badgeClass,
		deviceStatus,
		formatBytes,
		formatDateTime,
		generateRequestId,
		interpreterLabel,
		isAgentRemoved,
		isFinalJobState,
		jobAgentRemovedMessage,
		jobStateBadge,
		parseBoundedIntegerInput,
		shortId,
		type NumericInputValue
	} from '#lib/console/format.ts';
	import { installSourceLabel, installStateBadge, isInstall } from '#lib/console/installs.ts';
	import { isRestart, restartBadge } from '#lib/console/restarts.ts';
	import {
		canReadScriptLibrary,
		canRunUnapprovedOrAdHoc,
		canSeeJobs
	} from '#lib/console/permissions.ts';
	import { canSignRuns, describeJobSignature, SIGNED_EXPIRES_IN_S } from '#lib/console/signing.ts';
	import SignRunPanel from '#lib/console/signing/SignRunPanel.svelte';
	import SignInView from '#lib/console/SignInView.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	type EnvDraft = AdHocEnvDraft;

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
	let jobs = $state<JobSummary[]>([]);
	let nextCursor = $state<string | null>(null);
	let loadingJobs = $state(false);
	let jobsError = $state<string | null>(null);
	let deviceFilterId = $state('');
	let autoRefresh = $state(false);
	let devices = $state<DeviceSummary[]>([]);

	// Ad-hoc script runner (admin only, step-up required)
	let showAdHoc = $state(false);
	let adHocDeviceIds = $state<string[]>([]);
	let adHocInterpreter = $state<Interpreter>(DEFAULT_AD_HOC_INTERPRETER);
	let adHocBody = $state('');
	let adHocTimeoutS = $state<NumericInputValue>(DEFAULT_AD_HOC_TIMEOUT_S);
	let adHocOutputCap = $state<NumericInputValue>(DEFAULT_AD_HOC_OUTPUT_CAP);
	const UNSIGNED_EXPIRES_IN_S = DEFAULT_UNSIGNED_EXPIRES_IN_S;
	let adHocExpiresInS = $state<NumericInputValue>(UNSIGNED_EXPIRES_IN_S);
	let adHocEnv = $state<EnvDraft[]>([]);
	let runningAdHoc = $state(false);
	let adHocError = $state<string | null>(null);
	let createdAdHocJobs = $state<JobSummary[]>([]);
	let nextEnvKey = 1;
	/** Who may sign for this tenant, or `null` until the server has said it. */
	let signing = $state<TenantSigningInfo | null>(null);
	let signingFailed = $state(false);
	let signingLoadSeq = 0;
	let signingRequest = $state<CreatedSigningRequest | null>(null);
	let withoutSignature = $state(false);

	let jobsLoadSeq = 0;
	let devicesLoadSeq = 0;

	const session = $derived(consoleStore.session);
	const operatorId = $derived(session?.operator.id ?? null);
	const selectedTenantId = $derived(consoleStore.selectedTenantId);
	const isTenantArchived = $derived(consoleStore.selectedTenant?.archived ?? false);
	const allowJobs = $derived(canSeeJobs(session, selectedTenantId));
	const allowAdHoc = $derived(canRunUnapprovedOrAdHoc(session, selectedTenantId, isTenantArchived));
	const allowScripts = $derived(canReadScriptLibrary(session, selectedTenantId));

	const deviceMap = $derived.by(() => {
		const map: Record<string, DeviceSummary> = {};
		for (const dev of devices) map[dev.id] = dev;
		return map;
	});

	const signable = $derived(canSignRuns(signing, Date.now()));
	const signedOnly = $derived(signing?.signed_script_mode ?? false);
	/** SI-48: a run that will be signed asks for no secret here. */
	const forSigning = $derived(signedOnly || (signable && !withoutSignature));

	const activeDevices = $derived(devices.filter((d) => d.revoked_ms === null));

	onMount(() => {
		ready = true;
		const initialDevice = page.url.searchParams.get('deviceId');
		if (initialDevice) deviceFilterId = initialDevice;
		void consoleStore.ensureLoaded({ forceCheck: true });
	});

	function resetAdHocDraft() {
		const defaults = createEmptyAdHocDraft();
		showAdHoc = defaults.showAdHoc;
		adHocDeviceIds = defaults.deviceIds;
		adHocInterpreter = defaults.interpreter;
		adHocBody = defaults.body;
		adHocTimeoutS = defaults.timeoutS;
		adHocOutputCap = defaults.outputCap;
		adHocExpiresInS = defaults.expiresInS;
		adHocEnv = defaults.env;
		adHocError = defaults.error;
		createdAdHocJobs = defaults.createdJobs;
		withoutSignature = defaults.withoutSignature;
		signingRequest = null;
	}

	// Load tenant devices (for hostname resolution & filter/target selection) when tenant or operator changes.
	$effect(() => {
		if (consoleStore.status !== 'signed_in') {
			devicesLoadSeq += 1;
			jobsLoadSeq += 1;
			devices = [];
			jobs = [];
			nextCursor = null;
			loadingJobs = false;
			jobsError = null;
			autoRefresh = false;
			resetAdHocDraft();
			return;
		}
		// Track primitive operatorId alongside selectedTenantId so switching tenants or changing
		// operator session in the same tab clears all unsent ad-hoc draft fields and secrets
		// (F216, Q-29, TM-50) without resetting the open form on same-operator step-up refresh.
		void operatorId;
		const tenantId = selectedTenantId;
		resetAdHocDraft();
		if (!tenantId || !allowJobs) {
			devices = [];
			jobs = [];
			nextCursor = null;
			return;
		}
		void loadDevices(tenantId);
	});

	// How this tenant runs scripts, once somebody wants to run one here (MT-168).
	$effect(() => {
		const tenantId = selectedTenantId;
		signingLoadSeq++;
		signing = null;
		signingFailed = false;
		signingRequest = null;
		withoutSignature = false;
		if (consoleStore.status !== 'signed_in' || !tenantId || !showAdHoc || !allowAdHoc) return;
		void loadSigning(tenantId);
	});

	async function loadSigning(tenantId: string) {
		const seq = ++signingLoadSeq;
		signingFailed = false;
		try {
			const found = await consoleStore.api.getTenantSigning(tenantId);
			if (seq !== signingLoadSeq) return;
			signing = found;
		} catch {
			if (seq === signingLoadSeq) signingFailed = true;
		}
	}

	// A signed run waits three days for a PC and any other one day, until somebody types something else.
	$effect(() => {
		const [usual, other] = forSigning
			? [String(SIGNED_EXPIRES_IN_S), UNSIGNED_EXPIRES_IN_S]
			: [UNSIGNED_EXPIRES_IN_S, String(SIGNED_EXPIRES_IN_S)];
		untrack(() => {
			if (String(adHocExpiresInS) === other) adHocExpiresInS = usual;
		});
	});

	// Load jobs whenever tenant or device filter changes.
	$effect(() => {
		if (consoleStore.status !== 'signed_in') return;
		const tenantId = selectedTenantId;
		const filterId = deviceFilterId;
		if (!tenantId || !allowJobs) return;
		void loadJobs(tenantId, filterId === '' ? undefined : filterId);
	});

	// Optional read-only polling (GET only; never renews session per Q-45).
	$effect(() => {
		if (consoleStore.status !== 'signed_in' || !autoRefresh || !selectedTenantId || !allowJobs) {
			return;
		}
		const tenantId = selectedTenantId;
		const filterId = deviceFilterId === '' ? undefined : deviceFilterId;
		const handle = window.setInterval(() => {
			void loadJobs(tenantId, filterId, undefined, true);
		}, 4_000);
		return () => window.clearInterval(handle);
	});

	async function loadDevices(tenantId: string) {
		const seq = ++devicesLoadSeq;
		try {
			const result = await consoleStore.api.listTenantDevices(tenantId, { includeRevoked: true });
			if (seq !== devicesLoadSeq || consoleStore.selectedTenantId !== tenantId) return;
			devices = result.items;
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq === devicesLoadSeq) devices = [];
		}
	}

	async function loadJobs(tenantId: string, deviceId?: string, after?: string, quiet = false) {
		const seq = ++jobsLoadSeq;
		if (!quiet) {
			loadingJobs = true;
			jobsError = null;
		}
		try {
			const result = await consoleStore.api.listJobs(tenantId, { deviceId, after });
			if (seq !== jobsLoadSeq || consoleStore.selectedTenantId !== tenantId) return;
			if (after) {
				const seen = new Set(jobs.map((j) => j.id));
				jobs = [...jobs, ...result.items.filter((j) => !seen.has(j.id))];
			} else {
				jobs = result.items;
			}
			nextCursor = result.next_cursor;
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== jobsLoadSeq) return;
			jobsError = error instanceof ConsoleApiError ? error.message : 'Could not load jobs.';
		} finally {
			if (seq === jobsLoadSeq) loadingJobs = false;
		}
	}

	function jobSourceLabel(job: JobSummary): string {
		if (isInstall(job)) return installSourceLabel(job);
		if (isRestart(job)) return 'Restart of the PC';
		if (job.tenant_script_version_id)
			return `Tenant script (${shortId(job.tenant_script_version_id)})`;
		if (job.global_script_version_id)
			return `Global script (${shortId(job.global_script_version_id)})`;
		return 'Ad-hoc';
	}

	function deviceNameOf(deviceId: string): string {
		const dev = deviceMap[deviceId];
		if (dev?.hostname) return dev.hostname;
		return shortId(deviceId);
	}

	function toggleAdHocDevice(deviceId: string) {
		const target = deviceMap[deviceId];
		if (target && isAgentRemoved(target)) return;
		if (adHocDeviceIds.includes(deviceId)) {
			adHocDeviceIds = adHocDeviceIds.filter((id) => id !== deviceId);
		} else {
			adHocDeviceIds = [...adHocDeviceIds, deviceId];
		}
	}

	function addAdHocEnvRow() {
		adHocEnv = [...adHocEnv, { key: nextEnvKey++, name: '', value: '', secret: false }];
	}

	function removeAdHocEnvRow(key: number) {
		adHocEnv = adHocEnv.filter((row) => row.key !== key);
	}

	async function handleRunAdHoc(event: SubmitEvent) {
		event.preventDefault();
		if (runningAdHoc || !selectedTenantId) return;
		adHocError = null;
		createdAdHocJobs = [];

		if (adHocDeviceIds.length === 0) {
			adHocError = 'Select at least one target device.';
			return;
		}
		if (adHocBody.trim() === '') {
			adHocError = 'Enter a script body to run.';
			return;
		}
		const parsedTimeout = parseBoundedIntegerInput(adHocTimeoutS, { min: 1, max: 86_400 });
		if (parsedTimeout.status !== 'ok') {
			adHocError = 'Timeout must be between 1 and 86,400 seconds.';
			return;
		}
		const timeoutS = parsedTimeout.value;
		const parsedOutputCap = parseBoundedIntegerInput(adHocOutputCap, { min: 0, max: 262_144 });
		if (parsedOutputCap.status !== 'ok') {
			adHocError = 'Output cap must be between 0 and 262,144 bytes.';
			return;
		}
		const outputCap = parsedOutputCap.value;
		const parsedExpires = parseBoundedIntegerInput(adHocExpiresInS, { min: 60, max: 2_592_000 });
		if (parsedExpires.status !== 'ok') {
			adHocError = 'Queue expiry must be between 60 and 2,592,000 seconds.';
			return;
		}
		const expiresInS = parsedExpires.value;

		const env: Record<string, string> = {};
		const secretNames: string[] = [];
		for (const row of adHocEnv) {
			const name = row.name.trim();
			if (name === '') {
				adHocError = 'Every environment variable row needs a name.';
				return;
			}
			if (name in env || secretNames.includes(name)) {
				adHocError = `Duplicate environment variable "${name}".`;
				return;
			}
			if (row.secret) secretNames.push(name);
			if (!(row.secret && forSigning)) env[name] = row.value;
		}
		secretNames.sort();

		runningAdHoc = true;
		const tenantId = selectedTenantId;
		const startedOperatorId = operatorId;
		try {
			const run = {
				device_ids: [...adHocDeviceIds],
				interpreter: adHocInterpreter,
				body: adHocBody,
				args: [],
				env,
				secret_env: secretNames,
				stdin: null,
				timeout_s: timeoutS,
				output_cap_bytes: outputCap,
				expires_in_s: expiresInS
			};
			const prepared = forSigning
				? await consoleStore.api.createAdHocSigningRequest(tenantId, run)
				: null;
			const result = prepared
				? null
				: await consoleStore.api.runAdHocScript(tenantId, {
						request_id: generateRequestId(),
						...run
					});
			if (
				consoleStore.status !== 'signed_in' ||
				consoleStore.selectedTenantId !== tenantId ||
				operatorId !== startedOperatorId
			) {
				return;
			}
			// Clear secret values from component state immediately (TM-50).
			adHocEnv = adHocEnv.map((row) => (row.secret ? { ...row, value: '' } : row));
			signingRequest = prepared;
			if (result) await showCreated(tenantId, result.jobs);
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (
				consoleStore.status !== 'signed_in' ||
				consoleStore.selectedTenantId !== tenantId ||
				operatorId !== startedOperatorId
			) {
				return;
			}
			if (error instanceof ConsoleApiError && error.status === 409) {
				adHocError = jobAgentRemovedMessage(error.code) ?? error.message;
				if (error.code === 'device_agent_removed') {
					void loadDevices(tenantId);
				} else if (error.code === 'signature_required') {
					// Somebody has turned it on since this page was read (MT-166).
					void loadSigning(tenantId);
				}
			} else {
				adHocError =
					error instanceof ConsoleApiError ? error.message : 'Could not start ad-hoc script run.';
			}
		} finally {
			runningAdHoc = false;
		}
	}

	async function showCreated(tenantId: string, made: JobSummary[]) {
		signingRequest = null;
		if (made.length === 1 && made[0]) {
			await goto(resolve('/jobs/[tenantId]/[jobId]', { tenantId, jobId: made[0].id }));
		} else {
			createdAdHocJobs = made;
			void loadJobs(tenantId, deviceFilterId === '' ? undefined : deviceFilterId);
		}
	}
</script>

<svelte:head>
	<title>Jobs · OwnRMM</title>
</svelte:head>

{#if consoleStore.status === 'signed_in' && session}
	<ConsoleShell current="/jobs">
		<div class="heading-row">
			<div>
				<h1>Jobs</h1>
				<p class="text-muted">
					Inspect queued, running, completed, failed, expired and lost script runs in the selected
					tenant.
				</p>
			</div>
			<div class="row-actions">
				{#if allowScripts}
					<a href={resolve('/scripts')} class="button">Script library</a>
				{/if}
				{#if allowAdHoc}
					<button
						type="button"
						class="button button-primary"
						onclick={() => {
							showAdHoc = !showAdHoc;
						}}
					>
						{showAdHoc ? 'Close ad-hoc runner' : 'Run ad-hoc script'}
					</button>
				{/if}
			</div>
		</div>

		{#if !selectedTenantId || !allowJobs}
			<section class="panel" aria-labelledby="no-tenant-jobs">
				<h2 id="no-tenant-jobs">No tenant selected</h2>
				<p class="text-muted">Select a tenant in the top bar to view its jobs.</p>
			</section>
		{:else}
			{#if showAdHoc && allowAdHoc}
				<section class="panel section-grid" aria-labelledby="adhoc-heading">
					<h2 id="adhoc-heading">Run ad-hoc script</h2>

					<div class="notice notice-warn" role="note" data-testid="q29-adhoc-warning">
						<strong>Before entering parameters (Q-29):</strong> Ad-hoc scripts require fresh step-up
						verification and are recorded permanently in the audit log. Do not place secrets in the
						script body or public environment variables; mark unavoidable runtime secrets as
						<strong>Secret</strong> so the server seals them only until delivery and records only their
						name in the audit log.
					</div>

					{#if adHocError}
						<div class="notice notice-critical" role="alert">{adHocError}</div>
					{/if}

					{#if createdAdHocJobs.length > 0}
						<div class="notice notice-ok" role="status">
							<p>Queued {createdAdHocJobs.length} ad-hoc job(s):</p>
							<ul class="job-links">
								{#each createdAdHocJobs as created (created.id)}
									<li>
										<a
											href={resolve('/jobs/[tenantId]/[jobId]', {
												tenantId: selectedTenantId,
												jobId: created.id
											})}
										>
											Job {shortId(created.id)} on {deviceNameOf(created.device_id)} ({created.state})
										</a>
									</li>
								{/each}
							</ul>
						</div>
					{/if}

					{#if signingRequest}
						{const tenantId = $derived(selectedTenantId)}
						{#key signingRequest.id}
							<SignRunPanel
								{tenantId}
								heading="h3"
								request={signingRequest}
								onran={(made) => void showCreated(tenantId, made)}
								onclosed={() => (signingRequest = null)}
							/>
						{/key}
					{/if}

					{#if signing === null}
						{#if signingFailed}
							<div class="notice notice-critical" role="alert">
								<p>
									The server did not say whether this tenant runs signed scripts only, so nothing
									can be run from here.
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
						onsubmit={handleRunAdHoc}
						hidden={signing === null || signingRequest !== null}
						novalidate
					>
						<fieldset class="os-fieldset">
							<legend>Target devices ({adHocDeviceIds.length} selected)</legend>
							{#if activeDevices.length === 0}
								<p class="text-muted">No active devices enrolled in this tenant.</p>
							{:else}
								<div class="device-checklist">
									{#each activeDevices as dev (dev.id)}
										{const st = $derived(deviceStatus(dev))}
										{const removed = $derived(isAgentRemoved(dev))}
										<label class="check">
											<input
												type="checkbox"
												checked={!removed && adHocDeviceIds.includes(dev.id)}
												disabled={runningAdHoc || removed}
												onchange={() => toggleAdHocDevice(dev.id)}
											/>
											<span>{dev.hostname ?? `Unnamed (${shortId(dev.id)})`}</span>
											<span class={badgeClass(st.tone)}>{st.label}</span>
										</label>
									{/each}
								</div>
								{#if activeDevices.some((dev) => isAgentRemoved(dev))}
									<p class="field-hint">Devices marked Agent removed cannot receive new jobs.</p>
								{/if}
							{/if}
						</fieldset>

						<div class="form-grid">
							<div class="field">
								<label for="adhoc-interpreter">Interpreter</label>
								<select
									id="adhoc-interpreter"
									disabled={runningAdHoc}
									bind:value={adHocInterpreter}
								>
									{#each ALL_INTERPRETERS as interp (interp)}
										<option value={interp}>{interpreterLabel(interp)}</option>
									{/each}
								</select>
							</div>
							<div class="field">
								<label for="adhoc-timeout">Timeout (seconds)</label>
								<input
									id="adhoc-timeout"
									type="number"
									min="1"
									max="86400"
									disabled={runningAdHoc}
									bind:value={adHocTimeoutS}
								/>
							</div>
							<div class="field">
								<label for="adhoc-cap">Output cap (bytes)</label>
								<input
									id="adhoc-cap"
									type="number"
									min="0"
									max="262144"
									disabled={runningAdHoc}
									bind:value={adHocOutputCap}
								/>
							</div>
							<div class="field">
								<label for="adhoc-expires">Queue expiry (seconds)</label>
								<input
									id="adhoc-expires"
									type="number"
									min="60"
									max="2592000"
									disabled={runningAdHoc}
									bind:value={adHocExpiresInS}
								/>
							</div>
						</div>

						<div class="field">
							<label for="adhoc-body">Script body</label>
							<textarea
								id="adhoc-body"
								class="code-input"
								rows="5"
								disabled={runningAdHoc}
								bind:value={adHocBody}></textarea>
						</div>

						{#if signable && !signedOnly}
							<label class="check">
								<input type="checkbox" disabled={runningAdHoc} bind:checked={withoutSignature} />
								<span>Run without a signature</span>
							</label>
						{/if}

						<div class="subpanel">
							<div class="heading-row">
								<h3>Environment parameters</h3>
								<button
									type="button"
									class="button"
									disabled={runningAdHoc}
									onclick={addAdHocEnvRow}
								>
									Add variable
								</button>
							</div>
							{#each adHocEnv as row, idx (row.key)}
								<div class="env-row">
									<div class="field">
										<label for="adhoc-env-name-{row.key}">Variable name</label>
										<input
											id="adhoc-env-name-{row.key}"
											type="text"
											autocomplete="off"
											disabled={runningAdHoc}
											bind:value={row.name}
										/>
									</div>
									{#if row.secret && forSigning}
										<p class="field-hint" data-testid="secret-in-the-tool">
											The signing tool asks for this value. Do not type it anywhere on this page.
										</p>
									{:else}
										<div class="field">
											<label for="adhoc-env-val-{row.key}">
												Value
												{#if row.secret}
													<span class="badge badge-warn">Secret</span>
												{/if}
											</label>
											<input
												id="adhoc-env-val-{row.key}"
												type={row.secret ? 'password' : 'text'}
												autocomplete="off"
												disabled={runningAdHoc}
												bind:value={row.value}
											/>
										</div>
									{/if}
									<label class="check">
										<input type="checkbox" disabled={runningAdHoc} bind:checked={row.secret} />
										Secret
									</label>
									<button
										type="button"
										class="button"
										disabled={runningAdHoc}
										onclick={() => removeAdHocEnvRow(row.key)}
									>
										Remove {idx + 1}
									</button>
								</div>
							{:else}
								<p class="field-hint">No environment variables added.</p>
							{/each}
						</div>

						<div class="row-actions">
							{#if forSigning && !signable}
								<p class="notice notice-warn" role="note">
									This tenant runs signed scripts only, and has no list of signing keys that is good
									now.
								</p>
							{:else}
								<button
									type="submit"
									class="button button-primary"
									disabled={runningAdHoc || adHocDeviceIds.length === 0}
								>
									{#if forSigning}
										{runningAdHoc ? 'Preparing…' : 'Sign and run'}
									{:else}
										{runningAdHoc ? 'Queueing ad-hoc run…' : 'Queue ad-hoc script'}
									{/if}
								</button>
							{/if}
						</div>
					</form>
				</section>
			{/if}

			{#if jobsError}
				<div class="notice notice-critical" role="alert">{jobsError}</div>
			{/if}

			<section class="section-grid" aria-labelledby="jobs-table-heading">
				<div class="heading-row">
					<h2 id="jobs-table-heading">Tenant jobs</h2>
					<div class="row-actions">
						<div class="field filter-field">
							<label for="jobs-device-filter">Filter by device</label>
							<select id="jobs-device-filter" bind:value={deviceFilterId}>
								<option value="">All devices</option>
								{#each devices as dev (dev.id)}
									<option value={dev.id}>
										{dev.hostname ?? `Unnamed (${shortId(dev.id)})`}
									</option>
								{/each}
							</select>
						</div>
						<button
							type="button"
							class="button"
							disabled={loadingJobs}
							onclick={() =>
								void loadJobs(selectedTenantId, deviceFilterId === '' ? undefined : deviceFilterId)}
						>
							Refresh jobs
						</button>
						<label class="check">
							<input type="checkbox" bind:checked={autoRefresh} />
							Auto-refresh (4s)
						</label>
					</div>
				</div>

				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<div class="table-scroll" role="region" aria-labelledby="jobs-table-heading" tabindex="0">
					<table class="data-table">
						<thead>
							<tr>
								<th scope="col">Job</th>
								<th scope="col">Device</th>
								<th scope="col">Source</th>
								<th scope="col">Signature</th>
								<th scope="col">Interpreter</th>
								<th scope="col">Status</th>
								<th scope="col" class="numeric">Exit</th>
								<th scope="col" class="numeric">Kept output</th>
								<th scope="col" class="numeric">Created</th>
							</tr>
						</thead>
						<tbody>
							{#each jobs as job (job.id)}
								{const st = $derived(
									isInstall(job)
										? installStateBadge(job.state)
										: isRestart(job)
											? restartBadge(job.state, job.restart)
											: jobStateBadge(job.state, job.exit_code)
								)}
								{const sig = $derived(describeJobSignature(job))}
								<tr>
									<th scope="row">
										<a
											href={resolve('/jobs/[tenantId]/[jobId]', {
												tenantId: selectedTenantId,
												jobId: job.id
											})}
										>
											<code>{shortId(job.id)}</code>
										</a>
									</th>
									<td>{deviceNameOf(job.device_id)}</td>
									<td>
										{jobSourceLabel(job)}
										{#if job.rule_id}
											·
											<a href="{resolve('/rules')}?rule={encodeURIComponent(job.rule_id)}">Rule</a>
										{/if}
									</td>
									<td>
										{#if sig.state === 'signed'}
											{sig.signer} (<code>{sig.keyId}</code>)
										{:else if sig.state === 'signed_removed'}
											<code>{sig.keyId}</code>
										{:else if sig.state === 'unsigned'}
											Not signed
										{:else}
											—
										{/if}
									</td>
									<td>{job.interpreter === null ? '—' : interpreterLabel(job.interpreter)}</td>
									<td>
										<div class="status-cell">
											<span class={badgeClass(st.tone)}>{st.label}</span>
											{#if !isFinalJobState(job.state) && job.cancelled_ms !== null}
												<span class={badgeClass('warn')} data-testid="job-cancel-pending-badge">
													Cancel requested
												</span>
											{/if}
										</div>
									</td>
									<td class="numeric">{job.exit_code ?? '—'}</td>
									<td class="numeric">
										{isInstall(job) ? '—' : formatBytes(job.output_kept_bytes)}
									</td>
									<td class="numeric">{formatDateTime(job.created_ms)}</td>
								</tr>
							{:else}
								<tr>
									<td colspan="9" class="text-muted">
										{loadingJobs ? 'Loading jobs…' : 'No jobs found for this tenant.'}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>

				{#if nextCursor}
					<div class="row-actions">
						<button
							type="button"
							class="button"
							disabled={loadingJobs}
							onclick={() =>
								void loadJobs(
									selectedTenantId,
									deviceFilterId === '' ? undefined : deviceFilterId,
									nextCursor ?? undefined
								)}
						>
							Load older jobs
						</button>
					</div>
				{/if}
			</section>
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
		align-items: flex-end;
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
		align-items: flex-end;
		gap: 0.75rem;
		min-width: 0;
		max-width: 100%;
	}

	.filter-field {
		min-width: 0;
		width: min(100%, 16rem);
		max-width: 100%;
	}

	.form-grid {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(100%, 14rem), 1fr));
		gap: 1rem;
	}

	.subpanel {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: 0.75rem;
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

	.device-checklist {
		display: flex;
		flex-wrap: wrap;
		gap: 0.75rem 1.25rem;
	}

	.env-row {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-end;
		gap: 0.75rem;
	}

	.env-row .field {
		flex: 1 1 12rem;
		min-width: 0;
	}

	.job-links {
		margin: 0.5rem 0 0 1.25rem;
		display: grid;
		gap: 0.25rem;
	}

	.status-cell {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.375rem;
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
