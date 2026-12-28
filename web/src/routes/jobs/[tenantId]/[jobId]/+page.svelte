<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import type {
		DeviceInfo,
		JobInfo,
		OfferedUpdateInfo,
		RequestedRestartInfo,
		TenantInfo
	} from '#lib/api/types.ts';
	import { AddressedTenant } from '#lib/console/addressed-tenant.svelte.ts';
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
		interpreterLabel,
		isFinalJobState,
		jobStateBadge,
		jobStateDescription,
		shortId
	} from '#lib/console/format.ts';
	import {
		JobOutputStreamClient,
		resolveEffectiveJobView,
		type OutputBufferSnapshot,
		type StreamPhase
	} from '#lib/console/job-stream.ts';
	import {
		awaitsReports,
		installEnding,
		installJobDescription,
		installStateBadge,
		isInstall
	} from '#lib/console/installs.ts';
	import {
		awaySessionsText,
		isRestart,
		restartBadge,
		restartJobDescription,
		restartNowText
	} from '#lib/console/restarts.ts';
	import { canCancelJob, canReadJobOutput, canReadTenantAudit } from '#lib/console/permissions.ts';
	import { describeCheck, describeJobSignature } from '#lib/console/signing.ts';
	import { kbList, updateTitle } from '#lib/console/updates.ts';
	import SignInView from '#lib/console/SignInView.svelte';
	import { consoleStore } from '#lib/console/store.svelte.ts';

	let ready = $state(false);
	let tenantInfo = $state<TenantInfo | null>(null);
	let job = $state<JobInfo | null>(null);
	let device = $state<DeviceInfo | null>(null);
	/** What the PC says that Windows offers it, for the names of the updates. */
	let offered = $state.raw<OfferedUpdateInfo[]>([]);
	/** How a restart stands that runs, by the last report of the PC. */
	let restartNow = $state.raw<RequestedRestartInfo | null>(null);
	/** When that report came. */
	let reportedMs = $state<number | null>(null);
	let loading = $state(false);
	let errorMessage = $state<string | null>(null);
	let cancelNotice = $state<string | null>(null);
	let cancelError = $state<string | null>(null);
	let cancelling = $state(false);
	let loadingStoredFallback = $state(false);

	let streamSnap = $state<OutputBufferSnapshot | null>(null);
	let activeStream: JobOutputStreamClient | null = null;
	let activeStreamKey: string | null = null;
	let streamMetaSeq = 0;
	let observedStateRev = 0;
	let observedEndRev = 0;
	let streamStateSeq = $state(0);
	let streamEndSeq = $state(0);
	let jobStartedAtStreamSeq = $state(0);

	let loadSeq = 0;
	const addressedTenant = new AddressedTenant();
	let destroyed = false;

	const routeTenantId = $derived(page.params.tenantId ?? '');
	const routeJobId = $derived(page.params.jobId ?? '');
	const session = $derived(consoleStore.session);
	const isTenantArchived = $derived(tenantInfo?.archived ?? false);
	const forUpdates = $derived(job !== null && isInstall(job));
	const forRestart = $derived(job !== null && isRestart(job));
	const allowOutput = $derived(
		job !== null &&
			!isInstall(job) &&
			!isRestart(job) &&
			canReadJobOutput(session, routeTenantId, job)
	);
	const allowCancel = $derived(
		job !== null && canCancelJob(session, routeTenantId, isTenantArchived, job)
	);
	const allowAudit = $derived(canReadTenantAudit(session, routeTenantId));

	const effectiveView = $derived(
		resolveEffectiveJobView(job, streamSnap, {
			jobStartedAtStreamSeq,
			streamStateSeq,
			streamEndSeq
		})
	);
	const effectiveState = $derived(effectiveView.state);
	const effectiveExitCode = $derived(effectiveView.exitCode);
	const effectiveOutputBytes = $derived(effectiveView.outputBytes);
	const effectiveKeptBytes = $derived(effectiveView.keptBytes);
	const effectiveOutputSha = $derived(effectiveView.outputSha);
	const effectiveMismatch = $derived(effectiveView.outputMismatch);

	function resetFreshness() {
		streamMetaSeq = 0;
		observedStateRev = 0;
		observedEndRev = 0;
		streamStateSeq = 0;
		streamEndSeq = 0;
		jobStartedAtStreamSeq = 0;
	}

	function stopStream() {
		if (activeStream) {
			activeStream.close();
			activeStream = null;
		}
		activeStreamKey = null;
	}

	onMount(() => {
		ready = true;
		void consoleStore.ensureLoaded({ forceCheck: true });
	});

	onDestroy(() => {
		destroyed = true;
		stopStream();
	});

	// If the operator switches tenants in the top bar while viewing this job, close any open
	// WebSocket stream immediately and navigate back to /jobs so no prior-tenant job stays visible.
	$effect(() => {
		if (consoleStore.status !== 'signed_in') return;
		if (addressedTenant.left(routeTenantId)) {
			stopStream();
			void goto(resolve('/jobs'));
		}
	});

	// Load job, tenant, and target device metadata when route parameters or session change.
	$effect(() => {
		if (consoleStore.status !== 'signed_in') {
			loadSeq += 1;
			stopStream();
			resetFreshness();
			streamSnap = null;
			tenantInfo = null;
			job = null;
			offered = [];
			device = null;
			loading = false;
			errorMessage = null;
			cancelNotice = null;
			cancelError = null;
			return;
		}
		const tenantId = routeTenantId;
		const jobId = routeJobId;
		if (!tenantId || !jobId) return;

		stopStream();
		resetFreshness();
		streamSnap = null;
		cancelNotice = null;
		cancelError = null;
		// A load for the previous address may still be under way.
		loadSeq += 1;
		loading = true;
		void addressedTenant.open(tenantId).then((load) => {
			if (load) void loadJob(tenantId, jobId);
		});
		return () => addressedTenant.forget();
	});

	// Open the read-only `ownrmm.operator.v1` live output stream whenever the operator is permitted
	// to read output for this job. Never opens for auditors (MT-88) or technicians on ad-hoc jobs.
	$effect(() => {
		if (consoleStore.status !== 'signed_in' || !job || !allowOutput) {
			stopStream();
			return;
		}
		const key = `${routeTenantId}:${job.id}`;
		if (activeStreamKey === key) return;
		stopStream();
		activeStreamKey = key;
		observedStateRev = 0;
		observedEndRev = 0;

		const client = new JobOutputStreamClient({
			locationOrigin: window.location.origin,
			tenantId: routeTenantId,
			jobId: job.id,
			onUpdate: (snap) => {
				if (activeStream === client) {
					const stateAdvanced = client.buffer.stateRevision > observedStateRev;
					const endAdvanced = client.buffer.endRevision > observedEndRev;
					if (stateAdvanced || endAdvanced) {
						streamMetaSeq += 1;
						if (stateAdvanced) {
							observedStateRev = client.buffer.stateRevision;
							streamStateSeq = streamMetaSeq;
						}
						if (endAdvanced) {
							observedEndRev = client.buffer.endRevision;
							streamEndSeq = streamMetaSeq;
						}
					}
					streamSnap = snap;
				}
			},
			onUnauthorized: () => {
				stopStream();
				consoleStore.handleUnauthorized();
			},
			onJobEnded: (end) => {
				// Refresh full JobInfo once a live stream reaches `end` so final timestamps and
				// refusal/cancel details populate. Skip when `job` already reflects the same
				// final summary (e.g. reopening a completed job or right after cancelJob) or after unmount.
				if (destroyed) return;
				if (
					job &&
					isFinalJobState(job.state) &&
					job.state === end.state &&
					job.output_sha256 === end.output_sha256 &&
					job.output_mismatch === end.output_mismatch
				) {
					return;
				}
				if (routeTenantId && routeJobId) {
					void loadJob(routeTenantId, routeJobId, true);
				}
			}
		});
		activeStream = client;
		streamSnap = client.buffer.snapshot();
		client.start();
	});

	async function loadJob(tenantId: string, jobId: string, quiet = false) {
		const seq = ++loadSeq;
		const reqStartStreamSeq = streamMetaSeq;
		if (!quiet) {
			loading = true;
			errorMessage = null;
		}
		try {
			const needTenant = !quiet || tenantInfo?.id !== tenantId;
			const [loadedJob, loadedTenant] = await Promise.all([
				consoleStore.api.getJob(tenantId, jobId),
				needTenant ? consoleStore.api.getTenant(tenantId).catch(() => null) : Promise.resolve(null)
			]);
			if (destroyed || seq !== loadSeq || routeTenantId !== tenantId || routeJobId !== jobId)
				return;
			job = loadedJob;
			jobStartedAtStreamSeq = reqStartStreamSeq;
			errorMessage = null;
			if (isInstall(loadedJob) && !quiet) void loadNames(tenantId, loadedJob.device_id, seq);
			if (isRestart(loadedJob)) void loadRestart(tenantId, loadedJob, seq);
			if (loadedTenant) tenantInfo = loadedTenant;
			if (!quiet || device?.id !== loadedJob.device_id) {
				try {
					const loadedDevice = await consoleStore.api.getDevice(tenantId, loadedJob.device_id);
					if (!destroyed && seq === loadSeq && routeTenantId === tenantId && routeJobId === jobId) {
						device = loadedDevice;
					}
				} catch {
					// Device details are supplementary; keep job view functional even if unavailable.
				}
			}
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (seq !== loadSeq) return;
			errorMessage = error instanceof ConsoleApiError ? error.message : 'Could not load job.';
		} finally {
			if (seq === loadSeq) loading = false;
		}
	}

	/** An update that is installed is no longer offered, and then only its identifier is known. */
	async function loadNames(tenantId: string, deviceId: string, seq: number) {
		try {
			const answer = await consoleStore.api.getDeviceUpdates(tenantId, deviceId);
			if (destroyed || seq !== loadSeq) return;
			offered = answer.snapshot?.updates.map((item) => item.update) ?? [];
		} catch {
			// The identifiers are shown.
		}
	}

	/** The PC has one request at a time, so what it says of one is about the job that runs. */
	async function loadRestart(tenantId: string, ofJob: JobInfo, seq: number) {
		if (ofJob.state !== 'running') {
			restartNow = null;
			return;
		}
		try {
			const answer = await consoleStore.api.getDeviceUpdates(tenantId, ofJob.device_id);
			if (!destroyed && seq === loadSeq) {
				restartNow = answer.requested_restart;
				reportedMs = answer.received_ms;
			}
		} catch {
			// The state of the job is shown.
		}
	}

	// A job of this kind has no output to follow, so the page looks again: until it has ended, and then, less often, until the
	// PC has said what became of each update.
	$effect(() => {
		if (!(forUpdates || forRestart) || !job) return;
		const isOver = isFinalJobState(job.state);
		if (isOver && !awaitsReports(job.updates ?? [])) return;
		const [tenantId, jobId] = [routeTenantId, job.id];
		const timer = setInterval(
			() => {
				if (!loading && !cancelling) void loadJob(tenantId, jobId, true);
			},
			isOver ? 20_000 : 5_000
		);
		return () => clearInterval(timer);
	});

	async function handleCancelJob() {
		if (!job || cancelling || !routeTenantId) return;
		cancelError = null;
		cancelNotice = null;
		cancelling = true;
		const reqStartStreamSeq = streamMetaSeq;
		try {
			const result = await consoleStore.api.cancelJob(routeTenantId, job.id);
			job = result.job;
			jobStartedAtStreamSeq = reqStartStreamSeq;
			if (!result.changed) {
				cancelNotice = 'Cancellation was already recorded or the job had already finished.';
			} else if (result.cancel_owed && result.job.state === 'cancelled') {
				cancelNotice =
					'Job cancelled before starting. Cleanup cancellation is awaiting delivery and resolution on the device.';
			} else if (result.cancel_owed) {
				cancelNotice = 'Cancellation requested. Awaiting delivery and resolution on the device.';
			} else {
				cancelNotice = 'Job cancelled before starting.';
			}
		} catch (error) {
			if (error instanceof DuplicateSubmissionError || error instanceof RequestCancelledError)
				return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			cancelError = error instanceof ConsoleApiError ? error.message : 'Could not cancel this job.';
		} finally {
			cancelling = false;
		}
	}

	async function handleReloadStoredOutput() {
		if (!job || !allowOutput || loadingStoredFallback || !routeTenantId) return;
		loadingStoredFallback = true;
		try {
			let offset = activeStream?.buffer.nextOffset ?? 0;
			for (let guard = 0; guard < 10; guard += 1) {
				const pageResult = await consoleStore.api.getJobOutput(routeTenantId, job.id, offset);
				if (activeStream) {
					streamSnap = activeStream.buffer.applyPage(pageResult);
				}
				if (pageResult.next_offset === null || pageResult.items.length === 0) break;
				offset = pageResult.next_offset;
			}
		} catch (error) {
			if (error instanceof RequestCancelledError) return;
			if (error instanceof ConsoleApiError && error.status === 401) return;
			if (activeStream && error instanceof ConsoleApiError && error.status === 403) {
				stopStream();
				streamSnap = {
					pieces: [],
					nextOffset: 0,
					totalDecodedBytes: 0,
					phase: 'forbidden',
					jobState: job.state,
					lagEvents: 0,
					lastLaggedOffset: null,
					endSummary: null,
					notice: error.message
				};
			}
		} finally {
			loadingStoredFallback = false;
		}
	}

	function streamStatusBadge(phase: StreamPhase): {
		label: string;
		tone: 'ok' | 'warn' | 'critical' | 'info' | 'neutral';
	} {
		switch (phase) {
			case 'live':
				return { label: 'Live stream', tone: 'ok' };
			case 'connecting':
			case 'replaying':
				return { label: 'Connecting…', tone: 'info' };
			case 'catching_up':
				return { label: 'Catching up…', tone: 'warn' };
			case 'reconnecting':
				return { label: 'Reconnecting…', tone: 'warn' };
			case 'ended':
				return { label: 'Stream complete', tone: 'neutral' };
			case 'forbidden':
				return { label: 'Output restricted', tone: 'warn' };
			case 'disconnected':
				return { label: 'Disconnected', tone: 'critical' };
			case 'idle':
				return { label: 'Idle', tone: 'neutral' };
		}
	}
</script>

<svelte:head>
	<title>{job ? `Job ${shortId(job.id)} · ` : ''}Job · OwnRMM</title>
</svelte:head>

{#if consoleStore.status === 'signed_in' && session}
	<ConsoleShell current="/jobs">
		<div class="breadcrumb">
			<a href={resolve('/jobs')}>&larr; Back to jobs</a>
		</div>

		{#if errorMessage}
			<div class="notice notice-critical" role="alert">{errorMessage}</div>
		{:else if loading && !job}
			<p class="text-muted" role="status">Loading job details…</p>
		{:else if job && effectiveState}
			{const badge = $derived(
				isInstall(job)
					? installStateBadge(effectiveState)
					: isRestart(job)
						? restartBadge(effectiveState, job.restart)
						: jobStateBadge(effectiveState, effectiveExitCode)
			)}
			{const explanation = $derived(
				isInstall(job)
					? installJobDescription(effectiveState, job)
					: isRestart(job)
						? restartJobDescription(effectiveState, job)
						: jobStateDescription(effectiveState, {
								refusal_reason: job.refusal_reason,
								check_reason: job.check_reason,
								restore_lost_ms: job.restore_lost_ms,
								cancelled_ms: job.cancelled_ms,
								cancel_resolved_ms: job.cancel_resolved_ms
							})
			)}
			{const signatureView = $derived(describeJobSignature(job))}
			<section class="panel section-grid" aria-labelledby="job-heading">
				<div class="heading-row">
					<div>
						<div class="title-row">
							<h1 id="job-heading">Job <code>{shortId(job.id)}</code></h1>
							<span class={badgeClass(badge.tone)} role="status" data-testid="job-state-badge">
								{badge.label}
							</span>
							{#if !isFinalJobState(effectiveState) && job.cancelled_ms !== null}
								<span class={badgeClass('warn')} data-testid="job-cancel-pending-badge">
									Cancel requested
								</span>
							{/if}
						</div>
						<p class="text-muted">
							Full ID <code>{job.id}</code>
							{#if tenantInfo}
								· Tenant <strong>{tenantInfo.name}</strong>
							{/if}
						</p>
					</div>
					<div class="row-actions">
						<button
							type="button"
							class="button"
							disabled={loading}
							onclick={() => void loadJob(routeTenantId, routeJobId, false)}
						>
							Refresh
						</button>
						{#if allowAudit}
							<a href={resolve('/audit')} class="button">View audit log</a>
						{/if}
						{#if allowCancel && !isFinalJobState(effectiveState)}
							<button
								type="button"
								class="button button-danger"
								disabled={cancelling}
								onclick={handleCancelJob}
							>
								{cancelling ? 'Cancelling…' : 'Cancel job'}
							</button>
						{/if}
					</div>
				</div>

				<p class="state-summary" data-testid="job-state-description">{explanation}</p>

				{#if cancelError}
					<div class="notice notice-critical" role="alert">{cancelError}</div>
				{/if}
				{#if cancelNotice}
					<div class="notice notice-ok" role="status">{cancelNotice}</div>
				{/if}
				{#if effectiveMismatch}
					<div class="notice notice-critical" role="alert">
						<strong>Output integrity mismatch (PR-129):</strong> The server-computed SHA-256 or byte count
						of stored output differed from the agent’s result frame. The server-computed hash is recorded
						as authoritative in the audit log.
					</div>
				{/if}

				<dl class="kv-grid">
					<div class="kv-item">
						<dt class="kv-label">Target device</dt>
						<dd class="kv-value">
							<a
								href={resolve('/devices/[tenantId]/[deviceId]', {
									tenantId: routeTenantId,
									deviceId: job.device_id
								})}
							>
								{device?.hostname ?? shortId(job.device_id)}
							</a>
							{#if device}
								{const devSt = $derived(deviceStatus(device))}
								<span class={badgeClass(devSt.tone)}>{devSt.label}</span>
							{/if}
						</dd>
					</div>
					{#if job.updates}
						<div class="kv-item">
							<dt class="kv-label">What it does</dt>
							<dd class="kv-value">Installs Windows updates by name</dd>
						</div>
					{:else if job.restart}
						<div class="kv-item">
							<dt class="kv-label">What it does</dt>
							<dd class="kv-value">
								Restarts the PC, with notice for the people who are signed in
							</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Somebody who is away</dt>
							<dd class="kv-value">{awaySessionsText(job.restart.away_sessions)}</dd>
						</div>
						{#if restartNow && effectiveState === 'running'}
							<div class="kv-item">
								<dt class="kv-label">By the PC’s report of {formatDateTime(reportedMs)}</dt>
								<dd class="kv-value" data-testid="restart-now">{restartNowText(restartNow)}</dd>
							</div>
						{/if}
					{:else}
						<div class="kv-item">
							<dt class="kv-label">Script version</dt>
							<dd class="kv-value">
								{#if job.tenant_script_version_id}
									Tenant library · <code>{job.tenant_script_version_id}</code>
								{:else if job.global_script_version_id}
									Global library · <code>{job.global_script_version_id}</code>
								{:else}
									Ad-hoc script
								{/if}
							</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Interpreter</dt>
							<dd class="kv-value">
								{job.interpreter === null ? '—' : interpreterLabel(job.interpreter)}
							</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Script body SHA-256</dt>
							<dd class="kv-value"><code>{job.body_sha256}</code></dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Exit code</dt>
							<dd class="kv-value" data-testid="job-exit-code">{effectiveExitCode ?? '—'}</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Output kept / produced</dt>
							<dd class="kv-value">
								{formatBytes(effectiveKeptBytes)} /
								{effectiveOutputBytes !== null ? formatBytes(effectiveOutputBytes) : '—'}
								(cap {formatBytes(job.output_cap_bytes)})
							</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Server output SHA-256</dt>
							<dd class="kv-value" data-testid="job-output-sha256">
								{#if effectiveOutputSha}
									<code>{effectiveOutputSha}</code>
								{:else}
									—
								{/if}
							</dd>
						</div>
						<div class="kv-item">
							<dt class="kv-label">Declared secret parameters</dt>
							<dd class="kv-value" data-testid="job-secret-names">
								{#if job.secret_env.length > 0}
									{job.secret_env.join(', ')} (names only; values erased)
								{:else}
									None
								{/if}
							</dd>
						</div>
						{#if signatureView.state !== 'not_applicable'}
							<div class="kv-item" data-testid="job-signature">
								<dt class="kv-label">Signature</dt>
								<dd class="kv-value">
									{#if signatureView.state === 'signed'}
										{signatureView.signer} (<code>{signatureView.keyId}</code>)
									{:else if signatureView.state === 'signed_removed'}
										Signed with key <code>{signatureView.keyId}</code> (not on current list)
									{:else}
										Not signed
									{/if}
								</dd>
							</div>
						{/if}
					{/if}
					<div class="kv-item">
						<dt class="kv-label">Created</dt>
						<dd class="kv-value">{formatDateTime(job.created_ms)}</dd>
					</div>
					<div class="kv-item">
						<dt class="kv-label">Queue expires</dt>
						<dd class="kv-value">{formatDateTime(job.expires_ms)}</dd>
					</div>
					<div class="kv-item">
						<dt class="kv-label">Started</dt>
						<dd class="kv-value">{formatDateTime(job.started_ms)}</dd>
					</div>
					<div class="kv-item">
						<dt class="kv-label">Finished</dt>
						<dd class="kv-value">{formatDateTime(job.finished_ms)}</dd>
					</div>
					<div class="kv-item">
						<dt class="kv-label">{job.rule_id ? 'Runs as operator' : 'Author operator'}</dt>
						<dd class="kv-value"><code>{job.author_operator_id}</code></dd>
					</div>
					<div class="kv-item">
						<dt class="kv-label">Started by</dt>
						<dd class="kv-value" data-testid="job-origin">
							{#if job.rule_id}
								<a href="{resolve('/rules')}?rule={encodeURIComponent(job.rule_id)}">
									Rule {shortId(job.rule_id)}
								</a>, by itself
							{:else}
								An operator
							{/if}
						</dd>
					</div>
					{#if job.timeout_s !== null}
						<div class="kv-item">
							<dt class="kv-label">Timeout</dt>
							<dd class="kv-value">{job.timeout_s} s</dd>
						</div>
					{/if}
					{#if job.refusal_reason}
						<div class="kv-item">
							<dt class="kv-label">Refusal reason</dt>
							<dd class="kv-value"><code>{job.refusal_reason}</code></dd>
						</div>
					{/if}
					{#if job.check_reason}
						<div class="kv-item" data-testid="job-check">
							<dt class="kv-label">What the PC says about the signature</dt>
							<dd class="kv-value">
								{describeCheck(job.check_reason, job.check_detail) ?? 'It refused the script.'}
								<code>{job.check_reason}{job.check_detail ? `: ${job.check_detail}` : ''}</code>
							</dd>
						</div>
					{/if}
					{#if job.cancelled_ms !== null}
						<div class="kv-item" data-testid="job-cancel-requested">
							<dt class="kv-label">Cancellation requested</dt>
							<dd class="kv-value">{formatDateTime(job.cancelled_ms)}</dd>
						</div>
						<div class="kv-item" data-testid="job-cancel-status">
							<dt class="kv-label">
								{job.cancel_resolved_ms !== null ? 'Cancellation resolved' : 'Cancellation status'}
							</dt>
							<dd class="kv-value">
								{#if job.cancel_resolved_ms !== null}
									{formatDateTime(job.cancel_resolved_ms)}
								{:else}
									Awaiting delivery and resolution on the device
								{/if}
							</dd>
						</div>
					{/if}
				</dl>
			</section>

			{#if job.updates}
				<section class="panel section-grid" aria-labelledby="updates-heading">
					<h2 id="updates-heading">Updates</h2>
					<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
					<div class="table-scroll" role="region" aria-labelledby="updates-heading" tabindex="0">
						<table class="data-table" data-testid="job-updates">
							<thead>
								<tr>
									<th scope="col">Update</th>
									<th scope="col">What became of it</th>
									<th scope="col">Why</th>
								</tr>
							</thead>
							<tbody>
								{#each job.updates as update (`${update.update_id}:${update.revision}`)}
									{const ending = $derived(installEnding(update, effectiveState))}
									{const known = $derived(
										offered.find(
											(one) =>
												one.update_id === update.update_id && one.revision === update.revision
										)
									)}
									<tr>
										<th scope="row" class="text-cell">
											{#if known}
												{updateTitle(known)}
												<span class="field-hint block">
													{kbList(known)} · revision {update.revision}
												</span>
											{:else}
												<code>{update.update_id}</code>
												<span class="field-hint block">revision {update.revision}</span>
											{/if}
										</th>
										<td><span class={badgeClass(ending.tone)}>{ending.label}</span></td>
										<td class="text-cell">{ending.detail ?? '—'}</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				</section>
			{:else if !isRestart(job)}
				<section class="panel section-grid" aria-labelledby="output-heading">
					<div class="heading-row">
						<div class="title-row">
							<h2 id="output-heading">Script output</h2>
							{#if allowOutput && streamSnap}
								{const stBadge = $derived(streamStatusBadge(streamSnap.phase))}
								<span class={badgeClass(stBadge.tone)} role="status" data-testid="stream-status">
									{stBadge.label}
								</span>
							{/if}
						</div>
						{#if allowOutput}
							<div class="row-actions">
								{#if streamSnap && !isFinalJobState(effectiveState) && (streamSnap.phase === 'disconnected' || streamSnap.phase === 'reconnecting')}
									<button type="button" class="button" onclick={() => activeStream?.reconnectNow()}>
										Reconnect stream
									</button>
								{/if}
								<button
									type="button"
									class="button"
									disabled={loadingStoredFallback}
									onclick={handleReloadStoredOutput}
								>
									{loadingStoredFallback ? 'Loading…' : 'Reload stored output'}
								</button>
							</div>
						{/if}
					</div>

					{#if !allowOutput}
						<div class="notice notice-info" role="status" data-testid="output-restricted-notice">
							<strong>Output restricted (MT-88):</strong> Your role can inspect job status,
							timestamps, declared secret parameter names, and the server-computed output hash
							above, but cannot read raw script output.
							{#if allowAudit}
								Inspect the immutable audit record on <a href={resolve('/audit')}>Audit log</a>.
							{/if}
						</div>
					{:else}
						{#if streamSnap?.notice}
							<div
								class="notice {streamSnap.phase === 'forbidden' ? 'notice-warn' : 'notice-info'}"
								role="status"
								data-testid="stream-notice"
							>
								{streamSnap.notice}
							</div>
						{/if}

						{#if streamSnap && streamSnap.lagEvents > 0}
							<p class="field-hint" data-testid="stream-lag-count">
								Catch-up recoveries: {streamSnap.lagEvents} (last lagged at byte
								{streamSnap.lastLaggedOffset ?? 0}).
							</p>
						{/if}

						<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
						<div
							class="output-log"
							role="region"
							aria-labelledby="output-heading"
							tabindex="0"
							data-testid="job-output-log"
						>
							{#if streamSnap && streamSnap.pieces.length > 0}
								{#each streamSnap.pieces as piece (piece.offset_bytes)}
									{#if piece.stream === 'stderr'}<span class="output-stderr">
											[stderr] {piece.text}
										</span>{:else}<span>{piece.text}</span>{/if}
								{/each}
							{:else if streamSnap?.phase === 'forbidden'}
								<span class="text-muted">Output unavailable for your role.</span>
							{:else if isFinalJobState(effectiveState)}
								<span class="text-muted">No output bytes were recorded for this job.</span>
							{:else}
								<span class="text-muted">Waiting for output from the device…</span>
							{/if}
						</div>
					{/if}
				</section>
			{/if}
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

	.title-row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.625rem;
	}

	.row-actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.75rem;
	}

	.state-summary {
		margin: 0;
		color: var(--ink);
	}

	.block {
		display: block;
	}

	.text-cell {
		min-width: 14rem;
		white-space: normal;
		overflow-wrap: anywhere;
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
</style>
