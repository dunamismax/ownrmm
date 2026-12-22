<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import type { DeviceSummary, Interpreter, JobSummary } from '#lib/api/types.ts';
	import {
		ConsoleApiError,
		DuplicateSubmissionError,
		RequestCancelledError
	} from '#lib/console/api.ts';
	import ConsoleShell from '#lib/console/ConsoleShell.svelte';
	import {
		badgeClass,
		deviceStatus,
		formatBytes,
		formatDateTime,
		generateRequestId,
		interpreterLabel,
		isAgentRemoved,
		jobAgentRemovedMessage,
		jobStateBadge,
		parseBoundedIntegerInput,
		shortId,
		type NumericInputValue
	} from '#lib/console/format.ts';
	import {
		canReadScriptLibrary,
		canRunUnapprovedOrAdHoc,
		canSeeJobs
	} from '#lib/console/permissions.ts';
	import SignInView from '#lib/console/SignInView.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	type EnvDraft = {
		key: number;
		name: string;
		value: string;
		secret: boolean;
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
	let adHocInterpreter = $state<Interpreter>('powershell');
	let adHocBody = $state('');
	let adHocTimeoutS = $state<NumericInputValue>('300');
	let adHocOutputCap = $state<NumericInputValue>('262144');
	let adHocExpiresInS = $state<NumericInputValue>('86400');
	let adHocEnv = $state<EnvDraft[]>([]);
	let runningAdHoc = $state(false);
	let adHocError = $state<string | null>(null);
	let createdAdHocJobs = $state<JobSummary[]>([]);
	let nextEnvKey = 1;

	let jobsLoadSeq = 0;
	let devicesLoadSeq = 0;

	const session = $derived(consoleStore.session);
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

	const activeDevices = $derived(devices.filter((d) => d.revoked_ms === null));

	onMount(() => {
		ready = true;
		const initialDevice = page.url.searchParams.get('deviceId');
		if (initialDevice) deviceFilterId = initialDevice;
		void consoleStore.ensureLoaded({ forceCheck: true });
	});

	// Load tenant devices (for hostname resolution & filter/target selection) when tenant changes.
	$effect(() => {
		if (consoleStore.status !== 'signed_in') {
			devicesLoadSeq += 1;
			jobsLoadSeq += 1;
			devices = [];
			jobs = [];
			nextCursor = null;
			loadingJobs = false;
			jobsError = null;
			showAdHoc = false;
			adHocDeviceIds = [];
			adHocEnv = [];
			createdAdHocJobs = [];
			autoRefresh = false;
			return;
		}
		const tenantId = selectedTenantId;
		showAdHoc = false;
		adHocDeviceIds = [];
		createdAdHocJobs = [];
		adHocError = null;
		if (!tenantId || !allowJobs) {
			devices = [];
			jobs = [];
			nextCursor = null;
			return;
		}
		void loadDevices(tenantId);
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
			if (name in env) {
				adHocError = `Duplicate environment variable "${name}".`;
				return;
			}
			env[name] = row.value;
			if (row.secret) secretNames.push(name);
		}
		secretNames.sort();

		runningAdHoc = true;
		const tenantId = selectedTenantId;
		try {
			const result = await consoleStore.api.runAdHocScript(tenantId, {
				request_id: generateRequestId(),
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
			});
			// Clear secret values from component state immediately (TM-50).
			adHocEnv = adHocEnv.map((row) => (row.secret ? { ...row, value: '' } : row));

			if (result.jobs.length === 1 && result.jobs[0]) {
				await goto(resolve('/jobs/[tenantId]/[jobId]', { tenantId, jobId: result.jobs[0].id }));
			} else {
				createdAdHocJobs = result.jobs;
				void loadJobs(tenantId, deviceFilterId === '' ? undefined : deviceFilterId);
			}
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (error instanceof ConsoleApiError && error.status === 409) {
				adHocError = jobAgentRemovedMessage(error.code) ?? error.message;
				if (error.code === 'device_agent_removed') {
					void loadDevices(tenantId);
				}
			} else {
				adHocError =
					error instanceof ConsoleApiError ? error.message : 'Could not start ad-hoc script run.';
			}
		} finally {
			runningAdHoc = false;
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

					<form class="section-grid" onsubmit={handleRunAdHoc} novalidate>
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
							<button
								type="submit"
								class="button button-primary"
								disabled={runningAdHoc || adHocDeviceIds.length === 0}
							>
								{runningAdHoc ? 'Queueing ad-hoc run…' : 'Queue ad-hoc script'}
							</button>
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
								<th scope="col">Interpreter</th>
								<th scope="col">Status</th>
								<th scope="col" class="numeric">Exit</th>
								<th scope="col" class="numeric">Kept output</th>
								<th scope="col" class="numeric">Created</th>
							</tr>
						</thead>
						<tbody>
							{#each jobs as job (job.id)}
								{const st = $derived(jobStateBadge(job.state, job.exit_code))}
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
									<td>{interpreterLabel(job.interpreter)}</td>
									<td><span class={badgeClass(st.tone)}>{st.label}</span></td>
									<td class="numeric">{job.exit_code ?? '—'}</td>
									<td class="numeric">{formatBytes(job.output_kept_bytes)}</td>
									<td class="numeric">{formatDateTime(job.created_ms)}</td>
								</tr>
							{:else}
								<tr>
									<td colspan="8" class="text-muted">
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
